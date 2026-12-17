package tapreorg_test

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapdb"
	"github.com/lightninglabs/taproot-assets/tapreorg"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

// worldAnchoring is the model of one registered anchoring.
type worldAnchoring struct {
	id        tapreorg.AnchoringID
	name      string
	threshold uint32
	matchKey  []byte

	// triggers is the registered trigger set, and pending the
	// outpoints a later registration under the same match key
	// unions in.
	triggers []wire.OutPoint
	pending  []wire.OutPoint

	// forms are the satisfying transactions. A seed-only
	// registration has no triggers, and its seed is its only form.
	forms    map[chainhash.Hash]bool
	seedOnly bool

	// pinned is the key of the terminal phase the anchoring reached,
	// absorbing from then on.
	pinned string

	// recorded holds the forms the anchoring was observed to record
	// as satisfying candidates.
	recorded map[chainhash.Hash]bool
}

// edgeKey names a child's dependency edge on a parent.
type edgeKey struct {
	child, parent tapreorg.AnchoringID
}

// world is one rapid scenario: a set of transactions, the anchorings
// staked on them, and the evidence an oracle needs to judge the
// registry against the simulated chain.
//
// A transaction is mined only onto a chain on which each of its
// inputs exists, as an external outpoint or an output of a mined
// world transaction, and is unspent, so every chain the world builds
// is valid: one spender per outpoint, children after their parents.
type world struct {
	rt *rapid.T
	h  *harness

	// deep admits re-orgs beyond the contract. Otherwise no re-org
	// truncates a block that ever held threshold confirmations.
	deep bool

	// threshold is the contract's threshold; each anchoring carries
	// it or one more.
	threshold uint32

	// tag and seq make every outpoint the world invents unique
	// across scenarios sharing a harness, and roots counts the
	// root stakes.
	tag   uint32
	seq   uint16
	roots int

	txs  []*wire.MsgTx
	byID map[chainhash.Hash]*wire.MsgTx

	// names labels the world's transactions in phase keys and
	// failure reports.
	names map[chainhash.Hash]string

	// external maps the outpoints no world transaction creates to
	// the height at which they were invented.
	external map[wire.OutPoint]uint32

	// level is a transaction's depth in the spending chain: a root
	// form is at one, a form spending its output at two.
	level map[chainhash.Hash]int

	// parented holds the transactions a child has been staked on.
	parented map[chainhash.Hash]bool

	// seeded holds the registration keys of seeded anchorings.
	seeded map[string]bool

	anchorings []*worldAnchoring

	// certain holds the dependency edges known to exist.
	certain map[edgeKey]bool

	// maxConfs is the most confirmations each block ever held, and
	// everDeep the greatest depth each transaction location ever
	// reached.
	maxConfs map[chainhash.Hash]uint32
	everDeep map[string]uint32

	// stats counts what the scenarios exercised, across scenarios.
	stats map[string]int
}

// newWorld starts a scenario over the shared harness, drawing its
// contract's threshold.
func newWorld(rt *rapid.T, h *harness, deep bool, tag uint32,
	stats map[string]int) *world {

	w := &world{
		rt:        rt,
		h:         h,
		deep:      deep,
		threshold: uint32(rapid.IntRange(2, 4).Draw(rt, "threshold")),
		tag:       tag,
		byID:      make(map[chainhash.Hash]*wire.MsgTx),
		names:     make(map[chainhash.Hash]string),
		external:  make(map[wire.OutPoint]uint32),
		level:     make(map[chainhash.Hash]int),
		parented:  make(map[chainhash.Hash]bool),
		seeded:    make(map[string]bool),
		certain:   make(map[edgeKey]bool),
		maxConfs:  make(map[chainhash.Hash]uint32),
		everDeep:  make(map[string]uint32),
		stats:     stats,
	}
	w.observe()

	return w
}

// locKey renders a transaction location as phase evidence carries it.
func (w *world) locKey(txid, block chainhash.Hash, height,
	index uint32) string {

	name, ok := w.names[txid]
	if !ok {
		name = txid.String()
	}

	return fmt.Sprintf("%s@%v/%d/%d", name, block, height, index)
}

// witnessKey renders a witness's location.
func (w *world) witnessKey(wit tapreorg.Witness) string {
	return w.locKey(
		wit.TxHash(), wit.BlockHash(), wit.Height(), wit.TxIndex(),
	)
}

// phaseKey renders a phase with its full evidence, locations included,
// so that equal keys mean equal phases.
func (w *world) phaseKey(p tapreorg.Phase) string {
	switch phase := p.(type) {
	case tapreorg.Unwitnessed:
		return "unwitnessed"

	case tapreorg.Witnessed:
		return "witnessed:" + w.witnessKey(phase.W)

	case tapreorg.Conflicted:
		keys := make([]string, len(phase.Spends))
		for i, spend := range phase.Spends {
			keys[i] = w.witnessKey(spend.W)
		}
		sort.Strings(keys)

		return "conflicted:" + strings.Join(keys, ",")

	case tapreorg.Buried:
		return "buried:" + w.witnessKey(phase.W)

	case tapreorg.Abandoned:
		switch cause := phase.Cause.(type) {
		case tapreorg.ForeignBurial:
			return "abandoned:" + w.witnessKey(cause.Spend.W)

		case tapreorg.Foreclosed:
			return fmt.Sprintf("foreclosed:%d:%s", cause.Parent,
				w.witnessKey(cause.W))
		}
	}

	return fmt.Sprintf("unknown:%v", p)
}

// pick draws one of the given transactions, by name.
func (w *world) pick(label string, txs []*wire.MsgTx) *wire.MsgTx {
	var names []string
	byName := make(map[string]*wire.MsgTx, len(txs))
	for _, tx := range txs {
		name := w.names[tx.TxHash()]
		if _, ok := byName[name]; !ok {
			names = append(names, name)
			byName[name] = tx
		}
	}
	sort.Strings(names)

	return byName[rapid.SampledFrom(names).Draw(w.rt, label)]
}

// outpoint invents a fresh external outpoint.
func (w *world) outpoint() wire.OutPoint {
	w.seq++

	var hash chainhash.Hash
	hash[0] = byte(w.tag)
	hash[1] = byte(w.tag >> 8)
	hash[2] = byte(w.tag >> 16)
	hash[3] = byte(w.tag >> 24)
	hash[4] = byte(w.seq)
	hash[5] = byte(w.seq >> 8)
	hash[31] = 0xd7

	op := wire.OutPoint{Hash: hash}
	w.external[op] = w.h.sim.BestHeight()

	return op
}

// newTx adds a named world transaction spending the given outpoints.
func (w *world) newTx(name string, level int,
	ops ...wire.OutPoint) *wire.MsgTx {

	tx := w.h.spendTx(ops...)
	w.txs = append(w.txs, tx)
	w.byID[tx.TxHash()] = tx
	w.names[tx.TxHash()] = name
	w.level[tx.TxHash()] = level

	return tx
}

// location reports where a transaction sits on the current chain.
func (w *world) location(txid chainhash.Hash) (string, uint32, bool) {
	block, height, index, ok := w.h.sim.TxLocation(txid)
	if !ok {
		return "", 0, false
	}

	return w.locKey(txid, block, height, index), height, true
}

// depth reports a transaction's confirmations on the current chain.
func (w *world) depth(txid chainhash.Hash) (uint32, bool) {
	height, ok := w.h.sim.TxHeight(txid)
	if !ok {
		return 0, false
	}

	return w.h.sim.BestHeight() - height + 1, true
}

// observe records, after every chain mutation, how many confirmations
// each block holds and how deep each world transaction stands: the
// contract is stated over blocks' histories, and the deep runs' oracle
// over every location the notifier could have reported from.
func (w *world) observe() {
	hashes := w.h.sim.BlockHashes()
	for i, hash := range hashes {
		confs := uint32(len(hashes) - i)
		w.maxConfs[hash] = max(w.maxConfs[hash], confs)
	}

	for _, tx := range w.txs {
		key, _, ok := w.location(tx.TxHash())
		if !ok {
			continue
		}
		depth, _ := w.depth(tx.TxHash())
		w.everDeep[key] = max(w.everDeep[key], depth)
	}
}

// chainSet returns the world transactions on the current chain.
func (w *world) chainSet() map[chainhash.Hash]bool {
	set := make(map[chainhash.Hash]bool)
	for _, tx := range w.txs {
		if _, ok := w.h.sim.TxHeight(tx.TxHash()); ok {
			set[tx.TxHash()] = true
		}
	}

	return set
}

// spends reports whether the transaction spends the outpoint.
func spends(tx *wire.MsgTx, op wire.OutPoint) bool {
	for _, txIn := range tx.TxIn {
		if txIn.PreviousOutPoint == op {
			return true
		}
	}

	return false
}

// mineableIn lists the world transactions that can join a chain
// holding the given set.
func (w *world) mineableIn(set map[chainhash.Hash]bool) []*wire.MsgTx {
	var out []*wire.MsgTx
	for _, tx := range w.txs {
		if set[tx.TxHash()] {
			continue
		}

		ok := true
		for _, txIn := range tx.TxIn {
			op := txIn.PreviousOutPoint
			_, external := w.external[op]
			if !external && !set[op.Hash] {
				ok = false
				break
			}
			for _, other := range w.txs {
				if set[other.TxHash()] && spends(other, op) {
					ok = false
					break
				}
			}
		}
		if ok {
			out = append(out, tx)
		}
	}

	return out
}

// mine mines one block holding up to two mineable transactions, a
// quiet block when there are none.
func (w *world) mine(label string) {
	set := w.chainSet()
	var txs []*wire.MsgTx
	count := rapid.IntRange(1, 2).Draw(w.rt, label+".count")
	for i := 0; i < count; i++ {
		candidates := w.mineableIn(set)
		if len(candidates) == 0 {
			break
		}
		tx := w.pick(label+".tx", candidates)
		txs = append(txs, tx)
		set[tx.TxHash()] = true
	}

	w.h.sim.MineBlock(txs...)
	w.observe()
}

// quiet mines empty blocks.
func (w *world) quiet(n int) {
	w.h.sim.MineBlocks(n)
	w.observe()
}

// maxReorgDepth is the deepest re-org the run admits now: within the
// contract, none truncates a block that ever held threshold
// confirmations; beyond it, two blocks past the threshold.
func (w *world) maxReorgDepth() int {
	hashes := w.h.sim.BlockHashes()
	if w.deep {
		return min(len(hashes), int(w.threshold)+2)
	}

	depth := 0
	for i := len(hashes) - 1; i >= 0; i-- {
		if w.maxConfs[hashes[i]] >= w.threshold {
			break
		}
		depth++
	}

	return depth
}

// reorg replaces up to the deepest admitted number of blocks with
// one block fewer to one more, holding mineable transactions, those
// the re-org evicted included. With nothing to re-org it mines.
func (w *world) reorg(label string) {
	limit := w.maxReorgDepth()
	if limit == 0 {
		w.quiet(1)
		return
	}
	depth := rapid.IntRange(1, limit).Draw(w.rt, label+".depth")
	w.reorgTo(label, depth, nil)
}

// displace re-orgs a mined transaction out, as deep as the run admits,
// and mines a rival spending one of its inputs in its place: the shape
// that forecloses the transaction's dependents.
func (w *world) displace(label string) {
	limit := w.maxReorgDepth()
	set := w.chainSet()
	best := w.h.sim.BestHeight()

	var targets []*wire.MsgTx
	for _, tx := range w.txs {
		height, ok := w.h.sim.TxHeight(tx.TxHash())
		if ok && int(best-height) < limit {
			targets = append(targets, tx)
		}
	}
	if len(targets) == 0 {
		w.mine(label)
		return
	}

	// Mostly a form with dependents staked on it.
	var parents []*wire.MsgTx
	for _, tx := range targets {
		if w.parented[tx.TxHash()] {
			parents = append(parents, tx)
		}
	}
	if len(parents) > 0 && rapid.IntRange(0, 3).Draw(
		w.rt, label+".parented",
	) > 0 {

		targets = parents
	}
	target := w.pick(label+".target", targets)
	height, _ := w.h.sim.TxHeight(target.TxHash())
	depth := int(best - height + 1)

	// The rival must be mineable on the chain below the target's
	// block, which holds neither the target nor its dependents.
	below := make(map[chainhash.Hash]bool)
	for txid := range set {
		h, _ := w.h.sim.TxHeight(txid)
		if h < height {
			below[txid] = true
		}
	}
	var rivals []*wire.MsgTx
	for _, tx := range w.mineableIn(below) {
		if tx == target {
			continue
		}
		for _, txIn := range target.TxIn {
			if spends(tx, txIn.PreviousOutPoint) {
				rivals = append(rivals, tx)
				break
			}
		}
	}
	if len(rivals) == 0 {
		w.reorgTo(label, depth, nil)
		return
	}
	w.stats["displacements"]++
	w.reorgTo(label, depth, w.pick(label+".rival", rivals))
}

// reorgTo replaces depth blocks with one block fewer to one more,
// holding mineable transactions, first leading the first block.
func (w *world) reorgTo(label string, depth int, first *wire.MsgTx) {
	w.stats[fmt.Sprintf("re-orgs of depth %d", depth)]++
	if hashes := w.h.sim.BlockHashes(); depth <= len(hashes) &&
		w.maxConfs[hashes[len(hashes)-depth]] >= w.threshold {

		w.stats["re-orgs past the contract"]++
	}

	fork := w.h.sim.BestHeight() - uint32(depth)
	set := make(map[chainhash.Hash]bool)
	for _, tx := range w.txs {
		height, ok := w.h.sim.TxHeight(tx.TxHash())
		if ok && height <= fork {
			set[tx.TxHash()] = true
		}
	}

	n := rapid.IntRange(depth-1, depth+1).Draw(w.rt, label+".blocks")
	if first != nil {
		n = max(n, 1)
	}
	blocks := make([][]*wire.MsgTx, n)
	if first != nil {
		blocks[0] = []*wire.MsgTx{first}
		set[first.TxHash()] = true
	}
	for i := range blocks {
		count := rapid.IntRange(0, 2).Draw(
			w.rt, fmt.Sprintf("%s.block%d", label, i),
		)
		for j := 0; j < count; j++ {
			candidates := w.mineableIn(set)
			if len(candidates) == 0 {
				break
			}
			tx := w.pick(
				fmt.Sprintf("%s.block%d.tx", label, i),
				candidates,
			)
			blocks[i] = append(blocks[i], tx)
			set[tx.TxHash()] = true
		}
	}

	w.h.sim.Reorg(depth, blocks...)
	w.observe()
}

// down stops the watcher, moves the chain while it is down, and brings
// a fresh instance up over the same registry.
func (w *world) down(label string) {
	h := w.h
	require.NoError(w.rt, h.watcher.Stop())
	w.stats["restarts across chain moves"]++

	steps := rapid.IntRange(1, 3).Draw(w.rt, label+".steps")
	for i := 0; i < steps; i++ {
		step := fmt.Sprintf("%s.step%d", label, i)
		switch rapid.IntRange(0, 3).Draw(w.rt, step) {
		case 0:
			w.mine(step)
		case 1:
			w.reorg(step)
		case 2:
			w.displace(step)
		case 3:
			w.quiet(1)
		}
	}

	h.sim.FailNextCalls(0)
	h.registry.FailNextCalls(0, "")

	var err error
	for attempt := 0; attempt < 50; attempt++ {
		h.watcher = h.newWatcher()
		err = h.watcher.Start()
		if !errors.Is(err, tapdb.ErrRetriesExceeded) {
			break
		}
		require.NoError(w.rt, h.watcher.Stop())
		time.Sleep(settleTick)
	}
	require.NoError(w.rt, err)
}

// spec builds a registration over the given triggers, hinted at the
// given heights, satisfied by the given forms.
func (w *world) spec(name string, threshold uint32, ops []wire.OutPoint,
	hints []uint32, forms []*wire.MsgTx) tapreorg.RegistrationSpec {

	var matchData []byte
	for _, form := range forms {
		txid := form.TxHash()
		matchData = append(matchData, txid[:]...)
	}

	spec := tapreorg.RegistrationSpec{
		Site: testSiteID,
		MatchData: tapreorg.VersionedBlob{
			Version: 1,
			Data:    matchData,
		},
		Payload:   tapreorg.VersionedBlob{Version: 1},
		Threshold: threshold,
		MatchKey:  []byte(fmt.Sprintf("%d:%s", w.tag, name)),
	}
	if len(ops) == 0 {
		return spec
	}

	points := make([]tapreorg.TriggerOutPoint, len(ops))
	for i, op := range ops {
		points[i] = tapreorg.TriggerOutPoint{
			OutPoint:   op,
			PkScript:   stdScript(0x02),
			HeightHint: hints[i],
		}
	}
	triggers, err := tapreorg.NewTriggerSet(points)
	require.NoError(w.rt, err)
	spec.Triggers = triggers

	return spec
}

// creationHint is the height an outpoint was created at: the height
// it was invented at for an external one, its producer's confirmation
// height otherwise, as a receive hints a proof's inputs.
func (w *world) creationHint(op wire.OutPoint) uint32 {
	if height, ok := w.external[op]; ok {
		return height
	}
	height, ok := w.h.sim.TxHeight(op.Hash)
	require.True(w.rt, ok, "producer of %v not on chain", op)

	return height
}

// register registers the spec and adds the anchoring to the model.
func (w *world) register(spec tapreorg.RegistrationSpec,
	triggers, pending []wire.OutPoint, forms []*wire.MsgTx,
	seedOnly bool) *worldAnchoring {

	a := &worldAnchoring{
		name:      string(spec.MatchKey),
		threshold: spec.Threshold,
		matchKey:  spec.MatchKey,
		triggers:  triggers,
		pending:   pending,
		forms:     make(map[chainhash.Hash]bool),
		seedOnly:  seedOnly,
		recorded:  make(map[chainhash.Hash]bool),
	}
	for _, form := range forms {
		a.forms[form.TxHash()] = true
	}
	if spec.SeedCandidate != nil {
		a.recorded[spec.SeedCandidate.W.TxHash()] = true
	}

	a.id = w.h.registerSpec(spec, nil)
	w.anchorings = append(w.anchorings, a)
	w.stats["anchorings"]++
	if len(pending) > 0 {
		w.stats["staged for a union"]++
	}

	// Edges derive at registration from live parents that recorded
	// the form the trigger outpoints come from. The registry is
	// quiescent, so a parent live now was live at registration.
	for _, parent := range w.parentsOf(a) {
		anchoring, err := w.h.store.GetAnchoring(
			context.Background(), parent.id,
		)
		require.NoError(w.rt, err)
		if tapreorg.IsTerminal(anchoring.Phase) {
			continue
		}
		for _, op := range triggers {
			if parent.recorded[op.Hash] {
				w.certain[edgeKey{a.id, parent.id}] = true
			}
		}
	}

	return a
}

// registerRoot invents external outpoints, two satisfying forms that
// spend them all and foreign spends of each, and stakes them: as one
// anchoring satisfied by either form, or as two rival anchorings with
// one form each. With two outpoints the anchoring may first be staked
// on one, a later registration unioning in the other.
func (w *world) registerRoot(label string) {
	w.roots++
	root := fmt.Sprintf("r%d", w.roots)

	ops := []wire.OutPoint{w.outpoint()}
	if rapid.Bool().Draw(w.rt, label+".two") {
		ops = append(ops, w.outpoint())
	}

	formA := w.newTx(root+".A", 1, ops...)
	formB := w.newTx(root+".B", 1, ops...)
	for i, op := range ops {
		w.newTx(fmt.Sprintf("%s.x%d", root, i), 1, op)
	}

	sets := [][]*wire.MsgTx{{formA, formB}}
	names := []string{root}
	if rapid.Bool().Draw(w.rt, label+".rivals") {
		sets = [][]*wire.MsgTx{{formA}, {formB}}
		names = []string{root + ".A", root + ".B"}
	}

	for i, forms := range sets {
		name := names[i]
		threshold := w.threshold + uint32(rapid.IntRange(0, 1).Draw(
			w.rt, name+".threshold",
		))

		triggers, pending := ops, []wire.OutPoint(nil)
		if len(ops) == 2 && rapid.Bool().Draw(w.rt, name+".union") {
			triggers, pending = ops[:1], ops[1:]
		}

		// Staked before broadcast: hinted at the tip, as the
		// porter hints a parcel's inputs.
		hints := make([]uint32, len(triggers))
		for j := range hints {
			hints[j] = w.h.sim.BestHeight()
		}
		spec := w.spec(name, threshold, triggers, hints, forms)
		w.register(spec, triggers, pending, forms, false)
	}
}

// parentForms lists the satisfying forms of registered anchorings that can
// carry another level of dependents.
func (w *world) parentForms() []*wire.MsgTx {
	var out []*wire.MsgTx
	seen := make(map[chainhash.Hash]bool)
	for _, a := range w.anchorings {
		for txid := range a.forms {
			if seen[txid] || w.parented[txid] ||
				w.level[txid] >= 3 {

				continue
			}
			seen[txid] = true
			out = append(out, w.byID[txid])
		}
	}
	return out
}

// registerChild stakes a dependent on an output of a registered form,
// before or after the form confirms: forms spending the output and a
// foreign spend of it, hinted at the tip.
func (w *world) registerChild(label string) {
	candidates := w.parentForms()
	if len(candidates) == 0 {
		w.registerRoot(label)
		return
	}
	// Mostly on a mined form, as the porter spends the outputs a
	// witnessed transfer materialized; otherwise ahead of it, so the
	// edge derives once the form is recorded.
	set := w.chainSet()
	var mined []*wire.MsgTx
	for _, tx := range candidates {
		if set[tx.TxHash()] {
			mined = append(mined, tx)
		}
	}
	if len(mined) > 0 && rapid.IntRange(0, 3).Draw(
		w.rt, label+".mined",
	) > 0 {

		candidates = mined
	}
	w.registerChildOn(label, w.pick(label+".parent", candidates))
}

// registerChildOn stakes a dependent on the given form's output.
func (w *world) registerChildOn(label string, parent *wire.MsgTx) {
	w.parented[parent.TxHash()] = true

	op := wire.OutPoint{Hash: parent.TxHash()}
	level := w.level[parent.TxHash()] + 1
	base := w.names[parent.TxHash()]
	forms := []*wire.MsgTx{w.newTx(base+".c0", level, op)}
	if rapid.Bool().Draw(w.rt, label+".second") {
		forms = append(forms, w.newTx(base+".c1", level, op))
	}
	w.newTx(base+".x", level, op)

	name := "on:" + base
	w.stats[fmt.Sprintf("dependents at level %d", level)]++
	threshold := w.threshold + uint32(rapid.IntRange(0, 1).Draw(
		w.rt, name+".threshold",
	))
	ops := []wire.OutPoint{op}
	spec := w.spec(
		name, threshold, ops, []uint32{w.h.sim.BestHeight()}, forms,
	)
	w.register(spec, ops, nil, forms, false)
}

// registerSeed stakes a received transaction already on the chain,
// at any depth: as a receive does, with its inputs as triggers hinted
// at their creation heights, or, the genesis shape, on the seed alone.
func (w *world) registerSeed(label string) {
	set := w.chainSet()
	var candidates []*wire.MsgTx
	for _, a := range w.anchorings {
		for txid := range a.forms {
			if set[txid] {
				candidates = append(candidates, w.byID[txid])
			}
		}
	}
	if len(candidates) == 0 {
		w.mine(label)
		return
	}
	seed := w.pick(label+".seed", candidates)
	seedOnly := rapid.Bool().Draw(w.rt, label+".genesis")

	name := "receive:" + w.names[seed.TxHash()]
	if seedOnly {
		name = "genesis:" + w.names[seed.TxHash()]
	}
	depth, _ := w.depth(seed.TxHash())
	if depth > 1 {
		w.stats["seeds registered late"]++
	}
	if w.seeded[name] {
		return
	}
	w.seeded[name] = true

	var ops []wire.OutPoint
	var hints []uint32
	if !seedOnly {
		for _, txIn := range seed.TxIn {
			op := txIn.PreviousOutPoint
			ops = append(ops, op)
			hints = append(hints, w.creationHint(op))
		}
	}

	threshold := w.threshold + uint32(rapid.IntRange(0, 1).Draw(
		w.rt, label+".threshold",
	))
	forms := []*wire.MsgTx{seed}
	spec := w.spec(name, threshold, ops, hints, forms)

	blockHash, height, index, ok := w.h.sim.TxLocation(seed.TxHash())
	require.True(w.rt, ok)
	block, err := w.h.sim.GetBlock(context.Background(), blockHash)
	require.NoError(w.rt, err)
	witness, err := tapreorg.NewWitness(seed, blockHash, height, index)
	require.NoError(w.rt, err)
	header := block.Header
	spec.SeedCandidate = &tapreorg.CandidateSpend{
		Verdict:     tapreorg.VerdictSatisfies,
		W:           witness,
		OnChain:     true,
		BlockHeader: &header,
		MerkleProof: &proof.TxMerkleProof{},
	}

	w.register(spec, ops, nil, forms, seedOnly)
}

// union registers an anchoring again under its match key with the
// trigger outpoints it lacked, hinted at their creation heights, as a
// second received file revealing more inputs does. Only a live
// anchoring is extended.
func (w *world) union(label string) {
	var candidates []*worldAnchoring
	for _, a := range w.anchorings {
		if len(a.pending) > 0 && a.pinned == "" {
			candidates = append(candidates, a)
		}
	}
	if len(candidates) == 0 {
		w.registerRoot(label)
		return
	}
	names := make([]string, len(candidates))
	byName := make(map[string]*worldAnchoring, len(candidates))
	for i, candidate := range candidates {
		names[i] = candidate.name
		byName[candidate.name] = candidate
	}
	w.unionOf(byName[rapid.SampledFrom(names).Draw(
		w.rt, label+".anchoring",
	)])
}

// unionOf registers the anchoring again with its pending outpoints.
func (w *world) unionOf(a *worldAnchoring) {
	ops := append(append([]wire.OutPoint(nil), a.triggers...),
		a.pending...)
	hints := make([]uint32, len(ops))
	for i, op := range ops {
		hints[i] = w.creationHint(op)
	}
	spec := w.spec("", a.threshold, ops, hints, nil)
	spec.MatchKey = a.matchKey

	id := w.h.registerSpec(spec, nil)
	require.Equal(w.rt, a.id, id)
	a.triggers, a.pending = ops, nil
	w.stats["unions"]++
}

// parentsOf lists the anchorings the given one can depend on: those
// satisfied by the transaction creating one of its trigger outpoints.
func (w *world) parentsOf(a *worldAnchoring) []*worldAnchoring {
	var out []*worldAnchoring
	for _, p := range w.anchorings {
		if p == a || p.id == a.id {
			continue
		}
		for _, op := range a.triggers {
			if p.forms[op.Hash] {
				out = append(out, p)
				break
			}
		}
	}

	return out
}

// candidates splits the world transactions on the current chain that
// bear on the anchoring into satisfying and foreign ones, under the
// whole-set rule over its registered trigger set.
func (w *world) candidates(a *worldAnchoring) ([]*wire.MsgTx,
	[]*wire.MsgTx) {

	var satisfying, foreign []*wire.MsgTx
	for _, tx := range w.txs {
		if _, ok := w.h.sim.TxHeight(tx.TxHash()); !ok {
			continue
		}

		if a.seedOnly {
			if a.forms[tx.TxHash()] {
				satisfying = append(satisfying, tx)
			}
			continue
		}

		spent := 0
		for _, op := range a.triggers {
			if spends(tx, op) {
				spent++
			}
		}
		switch {
		case spent == 0:
		case spent == len(a.triggers) && a.forms[tx.TxHash()]:
			satisfying = append(satisfying, tx)
		default:
			foreign = append(foreign, tx)
		}
	}

	return satisfying, foreign
}

// foreclosing returns the transaction a parent's phase forecloses an
// edge pinned to the given form with, if any.
func (w *world) foreclosing(phase tapreorg.Phase,
	form chainhash.Hash) *wire.MsgTx {

	var txid chainhash.Hash
	switch p := phase.(type) {
	case tapreorg.Witnessed:
		txid = p.W.TxHash()
	case tapreorg.Buried:
		txid = p.W.TxHash()
	case tapreorg.Abandoned:
		return w.byID[p.Cause.Witness().TxHash()]
	default:
		return nil
	}
	if txid == form {
		return nil
	}

	return w.byID[txid]
}

// held reports whether the transaction holds the depth on the current
// chain now, and whether its current location ever held it.
func (w *world) held(tx *wire.MsgTx, depth uint32) (bool, bool) {
	now, ok := w.depth(tx.TxHash())
	if !ok {
		return false, false
	}
	key, _, _ := w.location(tx.TxHash())

	return now >= depth, w.everDeep[key] >= depth
}

// acceptable lists the phase keys the anchoring may stand at on the
// current chain within the contract, given its parents' phases: the
// oracle of the in-contract runs. Burial and abandonment are certain
// once evidence holds the threshold, since no in-contract re-org
// truncates it; below it the phase follows the chain. Evidence that
// held the threshold at its location before a re-org shortened the
// chain stands there for good, but its certification is certain only
// once it holds the threshold again: until then either reading is
// accepted.
func (w *world) acceptable(a *worldAnchoring,
	snap map[tapreorg.AnchoringID]*tapreorg.Anchoring) []string {

	key := func(tx *wire.MsgTx) string {
		key, _, _ := w.location(tx.TxHash())
		return key
	}

	var possible []string
	satisfying, foreign := w.candidates(a)
	for _, tx := range satisfying {
		now, ever := w.held(tx, a.threshold)
		if now {
			return []string{"buried:" + key(tx)}
		}
		if ever {
			possible = append(possible, "buried:"+key(tx))
		}
	}

	certain := false
	for _, tx := range foreign {
		now, ever := w.held(tx, a.threshold)
		if ever {
			possible = append(possible, "abandoned:"+key(tx))
		}
		certain = certain || now
	}
	if certain {
		return possible
	}

	// A dependent is foreclosed once its parent stands in another
	// form, or abandoned, and the foreclosing transaction holds the
	// dependent's threshold. An edge known to exist makes that
	// certain; one that may exist makes it possible.
	for _, parent := range w.parentsOf(a) {
		phase := snap[parent.id].Phase
		var tx *wire.MsgTx
		for _, op := range a.triggers {
			if parent.forms[op.Hash] {
				tx = w.foreclosing(phase, op.Hash)
			}
		}
		if tx == nil {
			continue
		}
		now, ever := w.held(tx, a.threshold)
		if !ever {
			continue
		}
		possible = append(possible, fmt.Sprintf("foreclosed:%d:%s",
			parent.id, key(tx)))
		if now && w.certain[edgeKey{a.id, parent.id}] {
			certain = true
		}
	}
	if certain {
		return possible
	}

	switch {
	case len(satisfying) > 0:
		possible = append(possible, "witnessed:"+key(satisfying[0]))

	case len(foreign) > 0:
		keys := make([]string, len(foreign))
		for i, tx := range foreign {
			keys[i] = key(tx)
		}
		sort.Strings(keys)
		possible = append(possible,
			"conflicted:"+strings.Join(keys, ","))

	default:
		possible = append(possible, "unwitnessed")
	}

	return possible
}

// sound reports why a phase could not have come from any chain the
// run built, or "" if it could: the deep runs' oracle. Evidence must
// be a candidate of the anchoring at a location the chain once held,
// and a terminal phase's evidence one that once held the threshold.
func (w *world) sound(a *worldAnchoring, phase tapreorg.Phase) string {
	held := func(wit tapreorg.Witness, depth uint32) bool {
		return w.everDeep[w.witnessKey(wit)] >= depth
	}
	satisfies := func(wit tapreorg.Witness) bool {
		return a.forms[wit.TxHash()]
	}
	bears := func(wit tapreorg.Witness) bool {
		tx := w.byID[wit.TxHash()]
		if tx == nil {
			return false
		}
		for _, op := range append(a.triggers, a.pending...) {
			if spends(tx, op) {
				return true
			}
		}

		return false
	}

	switch p := phase.(type) {
	case tapreorg.Unwitnessed:
		return ""

	case tapreorg.Witnessed:
		if satisfies(p.W) && held(p.W, 1) {
			return ""
		}

	case tapreorg.Conflicted:
		for _, spend := range p.Spends {
			if !bears(spend.W) || !held(spend.W, 1) {
				return "conflicted on a spend never seen"
			}
		}

		return ""

	case tapreorg.Buried:
		if satisfies(p.W) && held(p.W, a.threshold) {
			return ""
		}

	case tapreorg.Abandoned:
		switch cause := p.Cause.(type) {
		case tapreorg.ForeignBurial:
			if bears(cause.Spend.W) && !satisfies(cause.Spend.W) &&
				held(cause.Spend.W, a.threshold) {

				return ""
			}

		case tapreorg.Foreclosed:
			for _, parent := range w.parentsOf(a) {
				if parent.id == cause.Parent &&
					held(cause.W, a.threshold) {

					return ""
				}
			}
		}
	}

	return fmt.Sprintf("phase %v has no ground in any chain built", phase)
}

// snapshot reads every anchoring of the world.
func (w *world) snapshot() (map[tapreorg.AnchoringID]*tapreorg.Anchoring,
	error) {

	snap := make(map[tapreorg.AnchoringID]*tapreorg.Anchoring)
	for _, a := range w.anchorings {
		anchoring, err := w.h.store.GetAnchoring(
			context.Background(), a.id,
		)
		if err != nil {
			return nil, err
		}
		snap[a.id] = anchoring
	}

	return snap, nil
}

// mismatch reports why the snapshot is not yet settled, or "" if it
// is: every delivered phase equals its sensed phase, a pinned terminal
// is unchanged, and in-contract every phase is one the oracle accepts.
func (w *world) mismatch(
	snap map[tapreorg.AnchoringID]*tapreorg.Anchoring) string {

	for _, a := range w.anchorings {
		anchoring := snap[a.id]
		key := w.phaseKey(anchoring.Phase)
		if !tapreorg.PhaseEqual(anchoring.DeliveredPhase,
			anchoring.Phase) {

			return fmt.Sprintf("%s: delivered %v, sensed %v",
				a.name, anchoring.DeliveredPhase,
				anchoring.Phase)
		}
		if a.pinned != "" {
			if key != a.pinned {
				return fmt.Sprintf("%s: left terminal %s for "+
					"%s", a.name, a.pinned, key)
			}
			continue
		}
		if w.deep {
			continue
		}

		accepted := w.acceptable(a, snap)
		found := false
		for _, want := range accepted {
			found = found || want == key
		}
		if !found {
			return fmt.Sprintf("%s: registry %s, oracle %v",
				a.name, key, accepted)
		}
	}

	return ""
}

// settle waits until the registry agrees with the oracle, or in a deep
// run until delivery has caught up, and at the end of a deep run until
// the registry is quiet too; then it checks what holds in every run
// and updates the model.
func (w *world) settle() {
	w.settleUntil(false)
}

// settleUntil is settle, waiting for a quiet registry when final.
func (w *world) settleUntil(final bool) {
	deadline := time.Now().Add(settleTimeout)
	flushAt := time.Now().Add(settleTimeout / 3)

	var (
		snap    map[tapreorg.AnchoringID]*tapreorg.Anchoring
		reason  string
		last    string
		quietAt time.Time
	)
	for time.Now().Before(deadline) {
		if time.Now().After(flushAt) {
			w.h.flushPool()
			flushAt = time.Now().Add(settleTimeout / 3)
		}

		var err error
		snap, err = w.snapshot()
		if err != nil {
			transient := errors.Is(
				err, tapreorg.ErrAnchoringNotFound,
			) || errors.Is(err, tapdb.ErrRetriesExceeded)
			require.True(w.rt, transient, "unexpected error: %v",
				err)
			time.Sleep(settleTick)
			continue
		}

		reason = w.mismatch(snap)
		if reason != "" {
			time.Sleep(settleTick)
			continue
		}
		if !w.deep || !final {
			break
		}

		// Without an oracle to converge to, a deep run's last
		// settle waits for the registry to stop moving.
		var b strings.Builder
		for _, a := range w.anchorings {
			b.WriteString(w.phaseKey(snap[a.id].Phase))
		}
		if b.String() != last {
			last, quietAt = b.String(), time.Now()
		}
		if time.Since(quietAt) >= 10*settleTick {
			break
		}
		time.Sleep(settleTick)
	}
	if reason != "" || snap == nil {
		w.rt.Fatalf("never settled (deep=%v best=%d): %s", w.deep,
			w.h.sim.BestHeight(), reason)
	}

	for _, a := range w.anchorings {
		anchoring := snap[a.id]
		if w.deep {
			if why := w.sound(a, anchoring.Phase); why != "" {
				w.rt.Fatalf("%s: %s", a.name, why)
			}
		}

		// A delivered terminal is the last word: the site never
		// hears anything else about the anchoring afterwards.
		history := w.h.site.deliveries(a.id)
		for i, name := range history {
			if name != "buried" && name != "abandoned" {
				continue
			}
			for _, later := range history[i+1:] {
				if later != name {
					w.rt.Fatalf("%s: site heard %s after "+
						"%s: %v", a.name, later, name,
						history)
				}
			}
			break
		}

		if tapreorg.IsTerminal(anchoring.Phase) && a.pinned == "" {
			a.pinned = w.phaseKey(anchoring.Phase)
			kind, _, _ := strings.Cut(a.pinned, ":")
			w.stats["sensed "+kind]++
		}
		switch p := anchoring.Phase.(type) {
		case tapreorg.Witnessed:
			a.recorded[p.W.TxHash()] = true
		case tapreorg.Buried:
			a.recorded[p.W.TxHash()] = true
		}
	}

	// An edge exists once a live dependent and a live parent that
	// recorded the depended-upon form coexist: it derived either at
	// the dependent's registration or when the form was recorded.
	for _, a := range w.anchorings {
		if tapreorg.IsTerminal(snap[a.id].Phase) {
			continue
		}
		for _, parent := range w.parentsOf(a) {
			if tapreorg.IsTerminal(snap[parent.id].Phase) {
				continue
			}
			for _, op := range a.triggers {
				if parent.recorded[op.Hash] {
					w.certain[edgeKey{a.id, parent.id}] =
						true
				}
			}
		}
	}

	if err := w.h.escalation(); err != nil {
		w.rt.Fatalf("critical escalation: %v", err)
	}
}

// quiesce settles and clears pending injected registry faults.
func (w *world) quiesce() {
	w.settle()
	w.h.registry.FailNextCalls(0, "")
}

// cascade mines a form of the newest anchoring and stakes a dependent
// on it, once or twice over, building a chain of dependents on mined
// forms for the re-orgs to foreclose.
func (w *world) cascade(label string) {
	levels := rapid.IntRange(1, 2).Draw(w.rt, label+".levels")
	for i := 0; i < levels; i++ {
		step := fmt.Sprintf("%s.level%d", label, i)
		a := w.anchorings[len(w.anchorings)-1]

		var forms []*wire.MsgTx
		for _, tx := range w.mineableIn(w.chainSet()) {
			if a.forms[tx.TxHash()] && !w.parented[tx.TxHash()] {
				forms = append(forms, tx)
			}
		}
		if len(forms) == 0 {
			return
		}
		form := w.pick(step+".form", forms)
		w.h.sim.MineBlock(form)
		w.observe()

		w.quiesce()
		w.registerChildOn(step, form)
	}
}

// resolve mines every transaction that can still be mined, one per
// block, and buries the result, so that within the contract every
// anchoring's outcome is decided.
func (w *world) resolve() {
	for {
		candidates := w.mineableIn(w.chainSet())
		if len(candidates) == 0 {
			break
		}
		tx := w.pick("resolve.tx", candidates)
		w.h.sim.MineBlock(tx)
		w.observe()
	}
	w.quiet(int(w.threshold) + 1)
}

// run drives one scenario: registrations, chain moves, restarts across
// re-orgs and injected faults, settling at random points and always at
// the end, then resolves every outcome and settles once more.
func (w *world) run() {
	h := w.h
	w.quiet(int(w.threshold) + 2)
	w.registerRoot("start")
	if rapid.Bool().Draw(w.rt, "start.cascade") {
		w.cascade("start")
	}
	w.settle()

	// Mining, re-orgs and dependents weigh more than the rest: the
	// cascades need forms mined, dependents staked on them, and the
	// forms displaced again within the contract.
	numActions := rapid.IntRange(3, 10).Draw(w.rt, "numActions")
	for i := 0; i < numActions; i++ {
		label := fmt.Sprintf("action%d", i)

		switch rapid.IntRange(0, 20).Draw(w.rt, label) {
		case 0:
			w.quiet(rapid.IntRange(1, 2).Draw(w.rt, label+".n"))

		case 1, 2, 3:
			w.mine(label)

		case 4, 5:
			w.reorg(label)

		case 6, 7:
			w.displace(label)

		case 8:
			w.quiet(int(w.threshold) + 1)

		case 9:
			h.restart()

		case 10:
			w.down(label)

		case 11:
			h.sim.FailNextCalls(rapid.IntRange(1, 3).Draw(
				w.rt, label+".faults",
			))
			if rapid.Bool().Draw(w.rt, label+".sever") {
				h.sim.SeverSubscriptionStreams()
			} else {
				h.sim.ErrorSubscriptionStreams(
					errors.New("injected stream error"),
				)
			}

		case 12:
			h.sim.ReplayLastEvents()

		// A lagging consumer: the chain moves before any of
		// it is delivered.
		case 13:
			h.sim.HoldDeliveries()
			w.mine(label)
			if rapid.Bool().Draw(w.rt, label+".alsoReorg") {
				w.reorg(label + ".reorg")
			}
			h.sim.ReleaseDeliveries()

		case 14:
			h.registry.FailNextCalls(rapid.IntRange(1, 3).Draw(
				w.rt, label+".dbfaults",
			), "")

		// Registrations happen on a quiescent registry, so that
		// the model knows which edges they derive, and with no
		// injected registry fault pending, which would fail the
		// registration rather than a watcher path.
		case 15, 16:
			w.quiesce()
			w.registerChild(label)

		case 17:
			w.quiesce()
			w.registerSeed(label)

		case 18, 19:
			w.quiesce()
			w.union(label)

		case 20:
			w.quiesce()
			w.registerRoot(label)
		}

		if i == numActions-1 || rapid.Bool().Draw(
			w.rt, label+".settle",
		) {

			w.settle()
		}
	}

	// Unions still owed land now or never, before the outcomes are
	// decided.
	w.quiesce()
	for _, a := range w.anchorings {
		if len(a.pending) == 0 || a.pinned != "" {
			continue
		}
		if rapid.Bool().Draw(w.rt, "union."+a.name) {
			w.unionOf(a)
		}
	}

	w.resolve()
	w.settleUntil(true)

	snap, err := w.snapshot()
	require.NoError(w.rt, err)
	for _, a := range w.anchorings {
		kind, _, _ := strings.Cut(w.phaseKey(snap[a.id].Phase), ":")
		w.stats["ended "+kind]++
	}

	h.sim.FailNextCalls(0)
	h.registry.FailNextCalls(0, "")
}

// testWatcherWorld drives the watcher through rapid worlds of several
// anchorings: rival and multi-form stakes, dependents up to three
// levels deep whose edges derive at registration or later, seeded
// registrations of received transactions at any depth, trigger unions,
// restarts with the chain moving while the watcher is down, and the
// notifier and registry faults of TestWatcherRapid. Every trigger is
// hinted as the sites hint it, at the tip at registration or at its
// creation height, over the chain simulator's hint-bounded historical
// dispatch.
func testWatcherWorld(t *testing.T, deep bool) {
	h := newHarness(t)
	h.start()

	var scenario uint32
	stats := make(map[string]int)
	rapid.Check(t, func(rt *rapid.T) {
		scenario++
		newWorld(rt, h, deep, scenario, stats).run()
	})

	keys := make([]string, 0, len(stats))
	for key := range stats {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		t.Logf("%s: %d", key, stats[key])
	}
}

// TestWatcherWorldInContract holds every re-org within the contract:
// none truncates a block that ever held the threshold. The registry
// must then agree with the chain at every settle, block hash and
// height included: no false burial or abandonment, and terminal phases
// stand. Once every outcome is mined and buried, every
// anchoring must reach the terminal phase the chain decides, but for
// a seed-only stake whose seed left the chain and a dependent whose
// edge never derived, which the chain no longer decides.
func TestWatcherWorldInContract(t *testing.T) {
	testWatcherWorld(t, false)
}

// TestWatcherWorldDeep admits re-orgs past the threshold, outside the
// contract, and checks what the watcher still promises there: terminal
// phases absorb, delivery converges, no escalation, the site hears
// nothing after a terminal delivery, and every phase rests on evidence
// some chain of the run held: a terminal one on evidence that once
// held the threshold at the location it records.
func TestWatcherWorldDeep(t *testing.T) {
	testWatcherWorld(t, true)
}
