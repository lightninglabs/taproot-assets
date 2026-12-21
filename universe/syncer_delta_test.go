package universe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/asset/assetmock"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

// memUniverse is a single in-memory universe backed by a real MS-SMT
// tree, so roots and inclusion proofs are genuine.
type memUniverse struct {
	id     Identifier
	tree   mssmt.Tree
	keys   []LeafKey
	leaves map[[32]byte]*Leaf
}

// memUniverseSet implements DiffEngine, DeltaEngine and BatchRegistrar
// over a set of in-memory universes plus an insertion journal. It
// stands in for either side of a sync: the remote (diff/delta engine)
// or the local (diff engine and registrar).
type memUniverseSet struct {
	mu      sync.Mutex
	unis    map[IdentifierKey]*memUniverse
	uniIDs  []Identifier
	nextSeq uint64
	journal []DeltaLeafItem
}

func newMemUniverseSet() *memUniverseSet {
	return &memUniverseSet{
		unis: make(map[IdentifierKey]*memUniverse),
	}
}

// insert upserts a leaf. Re-inserting an existing (key, same content)
// pair is a no-op that produces no new journal entry, mirroring the
// production ON CONFLICT semantics.
func (m *memUniverseSet) insert(id Identifier, key LeafKey,
	leaf *Leaf) error {

	m.mu.Lock()
	defer m.mu.Unlock()

	idKey := id.Key()
	uni, ok := m.unis[idKey]
	if !ok {
		uni = &memUniverse{
			id:     id,
			tree:   mssmt.NewCompactedTree(mssmt.NewDefaultStore()),
			leaves: make(map[[32]byte]*Leaf),
		}
		m.unis[idKey] = uni
		m.uniIDs = append(m.uniIDs, id)
	}

	uniKey := key.UniverseKey()
	if existing, ok := uni.leaves[uniKey]; ok {
		if bytes.Equal(existing.RawProof, leaf.RawProof) {
			return nil
		}
	} else {
		uni.keys = append(uni.keys, key)
	}
	uni.leaves[uniKey] = leaf

	_, err := uni.tree.Insert(
		context.Background(), uniKey, leaf.SmtLeafNode(),
	)
	if err != nil {
		return err
	}

	m.nextSeq++
	m.journal = append(m.journal, DeltaLeafItem{
		Seq:  m.nextSeq,
		ID:   id,
		Key:  key,
		Leaf: leaf,
	})

	return nil
}

// rootLocked returns the universe root as a computed branch node,
// mirroring the RPC boundary (which transports only hash and sum).
// Handing out the tree's real linked root node would also make
// spew.Sdump trace statements in the syncer walk the entire empty
// subtree lattice.
func (m *memUniverseSet) rootLocked(uni *memUniverse) (mssmt.Node, error) {
	root, err := uni.tree.Root(context.Background())
	if err != nil {
		return nil, err
	}

	return mssmt.NewComputedBranch(root.NodeHash(), root.NodeSum()), nil
}

// RootNode returns the root of the given universe.
//
// NOTE: part of the DiffEngine interface.
func (m *memUniverseSet) RootNode(_ context.Context,
	id Identifier) (Root, error) {

	m.mu.Lock()
	defer m.mu.Unlock()

	uni, ok := m.unis[id.Key()]
	if !ok {
		return Root{}, ErrNoUniverseRoot
	}

	root, err := m.rootLocked(uni)
	if err != nil {
		return Root{}, err
	}

	return Root{ID: id, Node: root}, nil
}

// RootNodes returns a page of all universe roots.
//
// NOTE: part of the DiffEngine interface.
func (m *memUniverseSet) RootNodes(_ context.Context,
	q RootNodesQuery) ([]Root, error) {

	m.mu.Lock()
	defer m.mu.Unlock()

	var roots []Root
	for i := int(q.Offset); i < len(m.uniIDs); i++ {
		if q.Limit > 0 && len(roots) >= int(q.Limit) {
			break
		}

		id := m.uniIDs[i]
		uni := m.unis[id.Key()]
		root, err := m.rootLocked(uni)
		if err != nil {
			return nil, err
		}
		roots = append(roots, Root{ID: id, Node: root})
	}

	return roots, nil
}

// UniverseLeafKeys returns a page of the leaf entries of one universe,
// each carrying its canonical leaf node hash.
//
// NOTE: part of the DiffEngine interface.
func (m *memUniverseSet) UniverseLeafKeys(_ context.Context,
	q UniverseLeafKeysQuery) ([]LeafEntry, error) {

	m.mu.Lock()
	defer m.mu.Unlock()

	uni, ok := m.unis[q.Id.Key()]
	if !ok {
		return nil, nil
	}

	var entries []LeafEntry
	for i := int(q.Offset); i < len(uni.keys); i++ {
		if q.Limit > 0 && len(entries) >= int(q.Limit) {
			break
		}

		key := uni.keys[i]
		leaf := uni.leaves[key.UniverseKey()]
		entries = append(entries, LeafEntry{
			Key: key,
			NodeHash: fn.Some(
				leaf.SmtLeafNode().NodeHash(),
			),
		})
	}

	return entries, nil
}

// FetchProofLeaf returns the leaf at the given key together with its
// inclusion proof and the universe root.
//
// NOTE: part of the DiffEngine interface.
func (m *memUniverseSet) FetchProofLeaf(_ context.Context, id Identifier,
	key LeafKey) ([]*Proof, error) {

	m.mu.Lock()
	defer m.mu.Unlock()

	uni, ok := m.unis[id.Key()]
	if !ok {
		return nil, fmt.Errorf("%w: unknown universe",
			ErrNoUniverseProofFound)
	}

	leaf, ok := uni.leaves[key.UniverseKey()]
	if !ok {
		return nil, fmt.Errorf("%w: unknown leaf",
			ErrNoUniverseProofFound)
	}

	ctx := context.Background()
	root, err := m.rootLocked(uni)
	if err != nil {
		return nil, err
	}
	inclusionProof, err := uni.tree.MerkleProof(ctx, key.UniverseKey())
	if err != nil {
		return nil, err
	}

	return []*Proof{{
		LeafKey:                key,
		UniverseRoot:           root,
		UniverseInclusionProof: inclusionProof,
		Leaf:                   leaf,
	}}, nil
}

// SyncDelta returns the journal entries after sinceSeq with fresh
// inclusion proofs, plus the roots of the universes they touch.
//
// NOTE: part of the DeltaEngine interface.
func (m *memUniverseSet) SyncDelta(_ context.Context, sinceSeq uint64,
	pageSize int32) (*DeltaPage, error) {

	m.mu.Lock()
	defer m.mu.Unlock()

	page := &DeltaPage{
		Roots:     make(map[IdentifierKey]Root),
		LatestSeq: sinceSeq,
	}

	ctx := context.Background()
	for _, entry := range m.journal {
		if entry.Seq <= sinceSeq {
			continue
		}
		if pageSize > 0 && len(page.Items) >= int(pageSize) {
			break
		}

		uni := m.unis[entry.ID.Key()]
		inclusionProof, err := uni.tree.MerkleProof(
			ctx, entry.Key.UniverseKey(),
		)
		if err != nil {
			return nil, err
		}

		item := entry
		item.InclusionProof = inclusionProof
		page.Items = append(page.Items, item)
		page.LatestSeq = entry.Seq

		idKey := entry.ID.Key()
		if _, ok := page.Roots[idKey]; !ok {
			root, err := m.rootLocked(uni)
			if err != nil {
				return nil, err
			}
			page.Roots[idKey] = Root{ID: entry.ID, Node: root}
		}
	}

	// Mirror the production tail semantics: an empty page reports the
	// committed journal tail, which sits below sinceSeq when the
	// caller's cursor lies beyond this journal.
	if len(page.Items) == 0 {
		page.LatestSeq = 0
		if len(m.journal) > 0 {
			page.LatestSeq = m.journal[len(m.journal)-1].Seq
		}
	}

	return page, nil
}

// UpsertProofLeaf inserts a single leaf.
//
// NOTE: part of the BatchRegistrar interface.
func (m *memUniverseSet) UpsertProofLeaf(_ context.Context, id Identifier,
	key LeafKey, leaf *Leaf) (*Proof, error) {

	if err := m.insert(id, key, leaf); err != nil {
		return nil, err
	}

	return nil, nil
}

// UpsertProofLeafBatch inserts a batch of leaves in order.
//
// NOTE: part of the BatchRegistrar interface.
func (m *memUniverseSet) UpsertProofLeafBatch(_ context.Context,
	items []*Item) error {

	for _, item := range items {
		if err := m.insert(item.ID, item.Key, item.Leaf); err != nil {
			return err
		}
	}

	return nil
}

// UpsertVerifiableProofLeafBatch inserts a batch of leaves in order. The
// in-memory universes don't verify proofs, so no item is rejected.
//
// NOTE: part of the SyncRegistrar interface.
func (m *memUniverseSet) UpsertVerifiableProofLeafBatch(ctx context.Context,
	items []*Item) ([]RejectedItem, error) {

	return nil, m.UpsertProofLeafBatch(ctx, items)
}

func (m *memUniverseSet) Close() error { return nil }

var (
	_ DiffEngine    = (*memUniverseSet)(nil)
	_ DeltaEngine   = (*memUniverseSet)(nil)
	_ SyncRegistrar = (*memUniverseSet)(nil)
)

// maxSeq returns the current journal high-water mark.
func (m *memUniverseSet) maxSeq() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nextSeq
}

// diffOnlyEngine hides the DeltaEngine implementation of the wrapped
// engine, modeling a remote that predates delta sync.
type diffOnlyEngine struct {
	inner DiffEngine
}

func (d *diffOnlyEngine) RootNode(ctx context.Context,
	id Identifier) (Root, error) {

	return d.inner.RootNode(ctx, id)
}

func (d *diffOnlyEngine) RootNodes(ctx context.Context,
	q RootNodesQuery) ([]Root, error) {

	return d.inner.RootNodes(ctx, q)
}

func (d *diffOnlyEngine) UniverseLeafKeys(ctx context.Context,
	q UniverseLeafKeysQuery) ([]LeafEntry, error) {

	return d.inner.UniverseLeafKeys(ctx, q)
}

func (d *diffOnlyEngine) FetchProofLeaf(ctx context.Context,
	id Identifier, key LeafKey) ([]*Proof, error) {

	return d.inner.FetchProofLeaf(ctx, id, key)
}

func (d *diffOnlyEngine) Close() error { return d.inner.Close() }

// corruptDeltaEngine passes everything through but strips the
// inclusion proofs from delta items of one target universe, modeling a
// remote whose delta cannot be verified for that universe.
type corruptDeltaEngine struct {
	*memUniverseSet

	target IdentifierKey
}

func (c *corruptDeltaEngine) SyncDelta(ctx context.Context,
	sinceSeq uint64, pageSize int32) (*DeltaPage, error) {

	page, err := c.memUniverseSet.SyncDelta(ctx, sinceSeq, pageSize)
	if err != nil {
		return nil, err
	}

	for i := range page.Items {
		if page.Items[i].ID.Key() == c.target {
			page.Items[i].InclusionProof = nil
		}
	}

	return page, nil
}

// deltaLeafGen generates a random universe leaf holding an ungrouped asset,
// for insertion under an asset ID universe.
var deltaLeafGen = rapid.Custom(func(t *rapid.T) *Leaf {
	gen := assetmock.GenesisGen.Draw(t, "genesis")
	scriptKey := assetmock.ScriptKeyGen.Draw(t, "script_key")
	a := assetmock.AssetGenWithValues(t, gen, nil, scriptKey)
	rawProof := rapid.SliceOfN(
		rapid.Byte(), 8, 32,
	).Draw(t, "raw_proof")

	return &Leaf{
		GenesisWithGroup: GenesisWithGroup{Genesis: gen},
		RawProof:         rawProof,
		Asset:            a,
		Amt:              rapid.Uint64Range(1, 1_000).Draw(t, "amt"),
	}
})

// deltaUniIDGen generates a random issuance- or transfer-typed
// universe identifier.
var deltaUniIDGen = rapid.Custom(func(t *rapid.T) Identifier {
	return Identifier{
		AssetID: assetmock.AssetIDGen.Draw(t, "asset_id"),
		ProofType: rapid.SampledFrom([]ProofType{
			ProofTypeIssuance, ProofTypeTransfer,
		}).Draw(t, "proof_type"),
	}
})

// allowAllConfigs enables global insert and export for both proof
// types.
func allowAllConfigs() SyncConfigs {
	return SyncConfigs{
		GlobalSyncConfigs: []*FedGlobalSyncConfig{
			{
				ProofType:       ProofTypeIssuance,
				AllowSyncInsert: true,
				AllowSyncExport: true,
			},
			{
				ProofType:       ProofTypeTransfer,
				AllowSyncInsert: true,
				AllowSyncExport: true,
			},
		},
	}
}

// newMemSyncer builds a SimpleSyncer whose local side is the given
// universe set and whose remote diff engine is served by remoteFn.
func newMemSyncer(local *memUniverseSet,
	remoteFn func() DiffEngine, batchSize int) *SimpleSyncer {

	return NewSimpleSyncer(SimpleSyncCfg{
		LocalDiffEngine: local,
		LocalRegistrar:  local,
		NewRemoteDiffEngine: func(_ ServerAddr) (DiffEngine, error) {
			return remoteFn(), nil
		},
		SyncBatchSize:       batchSize,
		SyncRootConcurrency: 2,
	})
}

// requireConverged asserts that the local set holds exactly the same
// universes with exactly the same roots as the remote set.
func requireConverged(t require.TestingT, local, remote *memUniverseSet) {
	ctx := context.Background()

	remoteRoots, err := remote.RootNodes(ctx, RootNodesQuery{})
	require.NoError(t, err)

	for _, remoteRoot := range remoteRoots {
		localRoot, err := local.RootNode(ctx, remoteRoot.ID)
		require.NoError(t, err)
		require.True(
			t, mssmt.IsEqualNode(localRoot.Node, remoteRoot.Node),
			"universe %v diverged", remoteRoot.ID.String(),
		)
	}
}

// TestSyncUniverseDeltaEquivalence is the core invariant of delta sync:
// for any remote population and any honest cursor position (the local
// side holds everything at or below the cursor, and possibly more),
// delta sync with root-check fallback converges the local side to
// exactly the same state as full enumeration sync, and advances the
// cursor to the remote's high-water mark.
func TestSyncUniverseDeltaEquivalence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cfg := allowAllConfigs()

	rapid.Check(t, func(rt *rapid.T) {
		remote := newMemUniverseSet()

		// Populate 1-3 universes with 1-6 leaves each.
		numUnis := rapid.IntRange(1, 3).Draw(rt, "num_unis")
		for u := 0; u < numUnis; u++ {
			id := deltaUniIDGen.Draw(rt, fmt.Sprintf("uni_%d", u))
			numLeaves := rapid.IntRange(1, 6).Draw(
				rt, fmt.Sprintf("num_leaves_%d", u),
			)
			for l := 0; l < numLeaves; l++ {
				key := baseLeafKeyGen.Draw(
					rt, fmt.Sprintf("key_%d_%d", u, l),
				)
				leaf := deltaLeafGen.Draw(
					rt, fmt.Sprintf("leaf_%d_%d", u, l),
				)
				require.NoError(rt, remote.insert(
					id, key, leaf,
				))
			}
		}

		// Pick an honest cursor: both locals hold every journal
		// entry at or below it, plus a random subset of the later
		// ones (modeling re-delivery tolerance).
		cursor := rapid.Uint64Range(0, remote.maxSeq()).Draw(
			rt, "cursor",
		)

		localDelta := newMemUniverseSet()
		localEnum := newMemUniverseSet()
		for _, entry := range remote.journal {
			have := entry.Seq <= cursor || rapid.Bool().Draw(
				rt, fmt.Sprintf("have_%d", entry.Seq),
			)
			if !have {
				continue
			}

			require.NoError(rt, localDelta.insert(
				entry.ID, entry.Key, entry.Leaf,
			))
			require.NoError(rt, localEnum.insert(
				entry.ID, entry.Key, entry.Leaf,
			))
		}

		batchSize := rapid.SampledFrom([]int{1, 3, 50}).Draw(
			rt, "batch_size",
		)

		// Delta sync one local; enumeration sync the other.
		deltaSyncer := newMemSyncer(
			localDelta, func() DiffEngine { return remote },
			batchSize,
		)
		res, err := deltaSyncer.SyncUniverseDelta(
			ctx, ServerAddr{}, cursor, cfg,
		)
		require.NoError(rt, err)
		require.Equal(rt, remote.maxSeq(), res.NewCursor)

		enumSyncer := newMemSyncer(
			localEnum, func() DiffEngine { return remote },
			batchSize,
		)
		_, err = enumSyncer.SyncUniverse(
			ctx, ServerAddr{}, SyncFull, cfg,
		)
		require.NoError(rt, err)

		// Both must converge to the remote state exactly.
		requireConverged(rt, localDelta, remote)
		requireConverged(rt, localEnum, remote)
	})
}

// TestSyncUniverseDeltaUnsupported pins the fallback signal: a remote
// engine that does not implement DeltaEngine yields
// ErrDeltaUnsupported.
func TestSyncUniverseDeltaUnsupported(t *testing.T) {
	t.Parallel()

	remote := newMemUniverseSet()
	local := newMemUniverseSet()

	syncer := newMemSyncer(local, func() DiffEngine {
		return &diffOnlyEngine{inner: remote}
	}, 50)

	_, err := syncer.SyncUniverseDelta(
		context.Background(), ServerAddr{}, 0, allowAllConfigs(),
	)
	require.ErrorIs(t, err, ErrDeltaUnsupported)
}

// TestSyncUniverseDeltaInsertFilter pins that universes with insert
// disabled are skipped without blocking cursor advancement.
func TestSyncUniverseDeltaInsertFilter(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	remote := newMemUniverseSet()

	allowedID := Identifier{ProofType: ProofTypeIssuance}
	allowedID.AssetID[0] = 1
	blockedID := Identifier{ProofType: ProofTypeIssuance}
	blockedID.AssetID[0] = 2

	insertRandomLeaves := func(id Identifier, n int) {
		for i := 0; i < n; i++ {
			key := randomTestLeafKey(t)
			leaf := randomTestLeaf(t)
			require.NoError(t, remote.insert(id, key, leaf))
		}
	}
	insertRandomLeaves(allowedID, 3)
	insertRandomLeaves(blockedID, 2)
	insertRandomLeaves(allowedID, 1)

	// Insert is enabled globally for issuance, but disabled
	// specifically for the blocked universe.
	cfg := allowAllConfigs()
	cfg.UniSyncConfigs = []*FedUniSyncConfig{{
		UniverseID:      blockedID,
		AllowSyncInsert: false,
		AllowSyncExport: true,
	}}

	local := newMemUniverseSet()
	syncer := newMemSyncer(
		local, func() DiffEngine { return remote }, 50,
	)

	res, err := syncer.SyncUniverseDelta(ctx, ServerAddr{}, 0, cfg)
	require.NoError(t, err)

	// The cursor covers the blocked universe's entries too.
	require.Equal(t, remote.maxSeq(), res.NewCursor)

	// The allowed universe converged; the blocked one was never
	// created locally.
	allowedRoot, err := local.RootNode(ctx, allowedID)
	require.NoError(t, err)
	remoteRoot, err := remote.RootNode(ctx, allowedID)
	require.NoError(t, err)
	require.True(t, mssmt.IsEqualNode(allowedRoot.Node, remoteRoot.Node))

	_, err = local.RootNode(ctx, blockedID)
	require.ErrorIs(t, err, ErrNoUniverseRoot)
}

// TestSyncUniverseDeltaTaintFallback pins the demotion path: when a
// universe's delta items fail inclusion-proof verification, the
// universe is synced via enumeration instead, and the run still
// converges and advances the cursor.
func TestSyncUniverseDeltaTaintFallback(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	remote := newMemUniverseSet()

	goodID := Identifier{ProofType: ProofTypeIssuance}
	goodID.AssetID[0] = 1
	badID := Identifier{ProofType: ProofTypeTransfer}
	badID.AssetID[0] = 2

	for i := 0; i < 3; i++ {
		require.NoError(t, remote.insert(
			goodID, randomTestLeafKey(t), randomTestLeaf(t),
		))
		require.NoError(t, remote.insert(
			badID, randomTestLeafKey(t), randomTestLeaf(t),
		))
	}

	local := newMemUniverseSet()
	syncer := newMemSyncer(local, func() DiffEngine {
		return &corruptDeltaEngine{
			memUniverseSet: remote,
			target:         badID.Key(),
		}
	}, 50)

	res, err := syncer.SyncUniverseDelta(
		ctx, ServerAddr{}, 0, allowAllConfigs(),
	)
	require.NoError(t, err)
	require.Equal(t, remote.maxSeq(), res.NewCursor)

	// Both universes converged: the good one via the delta, the bad
	// one via fallback enumeration.
	requireConverged(t, local, remote)
}

// leafRef refers to a leaf of a universe.
type leafRef struct {
	id  Identifier
	key LeafKey
}

// dependentRegistrar is a local registrar over in-memory universes that
// rejects a leaf whose predecessor it doesn't hold, the way the archive does.
type dependentRegistrar struct {
	*memUniverseSet

	// preds maps a leaf to its predecessor.
	preds map[UniverseKey]leafRef
}

// UpsertVerifiableProofLeafBatch inserts the leaves of a batch whose
// predecessor is held, in order, and returns the rest.
func (r *dependentRegistrar) UpsertVerifiableProofLeafBatch(
	ctx context.Context, items []*Item) ([]RejectedItem, error) {

	errNotHeld := fmt.Errorf("%w: predecessor not held",
		ErrNoUniverseProofFound)

	var rejected []RejectedItem
	for _, item := range items {
		pred, ok := r.preds[item.Key.UniverseKey()]
		if ok {
			_, err := r.FetchProofLeaf(ctx, pred.id, pred.key)
			if err != nil {
				rejected = append(rejected, RejectedItem{
					Item: item,
					Err:  errNotHeld,
				})
				continue
			}
		}

		err := r.insert(item.ID, item.Key, item.Leaf)
		if err != nil {
			return nil, err
		}
	}

	return rejected, nil
}

// TestSyncUniverseDeltaSeeksIssuance tests that a delta sync seeks the
// issuance universe of a transfer whose predecessor it doesn't hold, if the
// issuance predates the cursor: the fallback enumerates the issuance universe
// first, so the transfer verifies.
func TestSyncUniverseDeltaSeeksIssuance(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	remote := newMemUniverseSet()

	issuanceID := Identifier{ProofType: ProofTypeIssuance}
	issuanceID.AssetID[0] = 1
	transferID := issuanceID
	transferID.ProofType = ProofTypeTransfer

	issuanceKey := randomTestLeafKey(t)
	require.NoError(t, remote.insert(
		issuanceID, issuanceKey, randomTestLeaf(t),
	))

	// The cursor is past the issuance, as if the remote hadn't exported
	// it until after the local side had synced past it.
	cursor := remote.maxSeq()

	transferKey := randomTestLeafKey(t)
	require.NoError(t, remote.insert(
		transferID, transferKey, randomTestLeaf(t),
	))

	local := newMemUniverseSet()
	syncer := NewSimpleSyncer(SimpleSyncCfg{
		LocalDiffEngine: local,
		LocalRegistrar: &dependentRegistrar{
			memUniverseSet: local,
			preds: map[UniverseKey]leafRef{
				transferKey.UniverseKey(): {
					id:  issuanceID,
					key: issuanceKey,
				},
			},
		},
		NewRemoteDiffEngine: func(ServerAddr) (DiffEngine, error) {
			return remote, nil
		},
		SyncBatchSize:       2,
		SyncRootConcurrency: 2,
	})

	res, err := syncer.SyncUniverseDelta(
		ctx, ServerAddr{}, cursor, allowAllConfigs(),
	)
	require.NoError(t, err)
	require.Equal(t, remote.maxSeq(), res.NewCursor)
	requireConverged(t, local, remote)
	require.Len(t, res.Diffs, 2)
}

// TestSyncUniverseRemoteBehind tests that a sync with a remote that lacks
// some of the leaves we hold, and holds none we don't, reports no diff and
// notifies no subscriber, as nothing changes locally.
func TestSyncUniverseRemoteBehind(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	remote := newMemUniverseSet()
	local := newMemUniverseSet()

	id := Identifier{ProofType: ProofTypeIssuance}
	id.AssetID[0] = 1
	for i := 0; i < 2; i++ {
		key, leaf := randomTestLeafKey(t), randomTestLeaf(t)
		require.NoError(t, remote.insert(id, key, leaf))
		require.NoError(t, local.insert(id, key, leaf))
	}
	require.NoError(t, local.insert(
		id, randomTestLeafKey(t), randomTestLeaf(t),
	))

	syncer := newMemSyncer(local, func() DiffEngine {
		return remote
	}, 2)

	receiver := fn.NewEventReceiver[fn.Event](fn.DefaultQueueSize)
	require.NoError(t, syncer.RegisterSubscriber(receiver, false, false))
	t.Cleanup(func() {
		require.NoError(t, syncer.RemoveSubscriber(receiver))
	})

	diffs, err := syncer.SyncUniverse(
		ctx, ServerAddr{}, SyncFull, allowAllConfigs(),
	)
	require.NoError(t, err)
	require.Empty(t, diffs)

	numDiffs, err := syncer.SyncUniverseCount(
		ctx, ServerAddr{}, SyncFull, allowAllConfigs(),
	)
	require.NoError(t, err)
	require.Zero(t, numDiffs)

	select {
	case event := <-receiver.NewItemCreated.ChanOut():
		t.Fatalf("unexpected sync event: %v", event)

	case <-time.After(100 * time.Millisecond):
	}
}

// errUnverifiable is the reason rejectingRegistrar rejects a leaf.
var errUnverifiable = errors.New("unable to fetch previous proof")

// rejectingRegistrar is a local registrar over in-memory universes that
// rejects the given leaves, the way the archive rejects a leaf that doesn't
// verify because nobody holds its predecessor.
type rejectingRegistrar struct {
	*memUniverseSet

	reject map[UniverseKey]struct{}
}

// UpsertProofLeafBatch inserts a batch of leaves, or fails it if it holds a
// leaf that doesn't verify.
func (r *rejectingRegistrar) UpsertProofLeafBatch(ctx context.Context,
	items []*Item) error {

	for _, item := range items {
		if _, ok := r.reject[item.Key.UniverseKey()]; ok {
			return errUnverifiable
		}
	}

	return r.memUniverseSet.UpsertProofLeafBatch(ctx, items)
}

// UpsertVerifiableProofLeafBatch inserts the leaves of a batch that verify
// and returns the rest.
func (r *rejectingRegistrar) UpsertVerifiableProofLeafBatch(
	ctx context.Context, items []*Item) ([]RejectedItem, error) {

	var (
		rejected []RejectedItem
		verified []*Item
	)
	for _, item := range items {
		if _, ok := r.reject[item.Key.UniverseKey()]; ok {
			rejected = append(rejected, RejectedItem{
				Item: item,
				Err:  errUnverifiable,
			})
			continue
		}

		verified = append(verified, item)
	}

	return rejected, r.memUniverseSet.UpsertProofLeafBatch(ctx, verified)
}

// TestSyncUniverseUnverifiableLeaf tests that a remote leaf that doesn't
// verify, such as one whose predecessor nobody holds, holds up neither delta
// nor enumeration sync: every other leaf is inserted, the run succeeds, and
// the delta cursor advances past the leaf. The sync diffs report every leaf
// inserted and the local root the sync attained.
func TestSyncUniverseUnverifiableLeaf(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	remote := newMemUniverseSet()

	goodID := Identifier{ProofType: ProofTypeIssuance}
	goodID.AssetID[0] = 1
	badID := Identifier{ProofType: ProofTypeIssuance}
	badID.AssetID[0] = 2

	var badKeys []LeafKey
	for i := 0; i < 3; i++ {
		require.NoError(t, remote.insert(
			goodID, randomTestLeafKey(t), randomTestLeaf(t),
		))

		badKey := randomTestLeafKey(t)
		require.NoError(t, remote.insert(
			badID, badKey, randomTestLeaf(t),
		))
		badKeys = append(badKeys, badKey)
	}

	// The first leaf of the bad universe doesn't verify.
	unverifiable := badKeys[0].UniverseKey()

	newLocal := func() (*memUniverseSet, *SimpleSyncer) {
		local := newMemUniverseSet()
		syncer := NewSimpleSyncer(SimpleSyncCfg{
			LocalDiffEngine: local,
			LocalRegistrar: &rejectingRegistrar{
				memUniverseSet: local,
				reject: map[UniverseKey]struct{}{
					unverifiable: {},
				},
			},
			NewRemoteDiffEngine: func(ServerAddr) (DiffEngine,
				error) {

				return remote, nil
			},
			SyncBatchSize:       2,
			SyncRootConcurrency: 2,
		})

		return local, syncer
	}

	// requireAllButUnverifiable asserts that the local side holds every
	// remote leaf except the one that doesn't verify.
	requireAllButUnverifiable := func(t *testing.T,
		local *memUniverseSet) {

		for _, id := range []Identifier{goodID, badID} {
			keys, err := remote.UniverseLeafKeys(
				ctx, UniverseLeafKeysQuery{Id: id},
			)
			require.NoError(t, err)

			for _, entry := range keys {
				_, err := local.FetchProofLeaf(
					ctx, id, entry.Key,
				)
				if entry.Key.UniverseKey() == unverifiable {
					require.ErrorIs(
						t, err, ErrNoUniverseProofFound,
					)
					continue
				}
				require.NoError(t, err)
			}
		}
	}

	// requireDiffs asserts that there's a diff for each universe that
	// reports the leaves inserted into it and the local root the sync
	// attained, which is short of the remote root for the bad universe.
	requireDiffs := func(t *testing.T, local *memUniverseSet,
		diffs []AssetSyncDiff) {

		require.Len(t, diffs, 2)
		for _, diff := range diffs {
			id := diff.NewUniverseRoot.ID
			localRoot, err := local.RootNode(ctx, id)
			require.NoError(t, err)
			require.True(t, mssmt.IsEqualNode(
				localRoot.Node, diff.NewUniverseRoot.Node,
			))

			if id.Key() == goodID.Key() {
				require.Len(t, diff.NewLeafProofs, 3)
				continue
			}

			require.Equal(t, badID.Key(), id.Key())
			require.Len(t, diff.NewLeafProofs, 2)

			remoteRoot, err := remote.RootNode(ctx, id)
			require.NoError(t, err)
			require.False(t, mssmt.IsEqualNode(
				remoteRoot.Node, diff.NewUniverseRoot.Node,
			))
		}
	}

	t.Run("delta", func(t *testing.T) {
		local, syncer := newLocal()

		res, err := syncer.SyncUniverseDelta(
			ctx, ServerAddr{}, 0, allowAllConfigs(),
		)
		require.NoError(t, err)
		require.Equal(t, remote.maxSeq(), res.NewCursor)
		requireAllButUnverifiable(t, local)
		requireDiffs(t, local, res.Diffs)
	})

	t.Run("enumeration", func(t *testing.T) {
		local, syncer := newLocal()

		diffs, err := syncer.SyncUniverse(
			ctx, ServerAddr{}, SyncFull, allowAllConfigs(),
		)
		require.NoError(t, err)
		requireAllButUnverifiable(t, local)
		requireDiffs(t, local, diffs)
	})
}

// TestSyncUniverseCount tests that a sync that only counts the universes it
// changes still syncs every universe and notifies subscribers of each one.
func TestSyncUniverseCount(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	remote := newMemUniverseSet()

	const numUniverses, numLeaves = 2, 3
	for i := 0; i < numUniverses; i++ {
		id := Identifier{ProofType: ProofTypeIssuance}
		id.AssetID[0] = byte(i + 1)

		for j := 0; j < numLeaves; j++ {
			require.NoError(t, remote.insert(
				id, randomTestLeafKey(t), randomTestLeaf(t),
			))
		}
	}

	local := newMemUniverseSet()
	syncer := newMemSyncer(local, func() DiffEngine {
		return remote
	}, 2)

	receiver := fn.NewEventReceiver[fn.Event](fn.DefaultQueueSize)
	require.NoError(t, syncer.RegisterSubscriber(receiver, false, false))
	t.Cleanup(func() {
		require.NoError(t, syncer.RemoveSubscriber(receiver))
	})

	numDiffs, err := syncer.SyncUniverseCount(
		ctx, ServerAddr{}, SyncFull, allowAllConfigs(),
	)
	require.NoError(t, err)
	require.Equal(t, numUniverses, numDiffs)
	requireConverged(t, local, remote)

	for i := 0; i < numUniverses; i++ {
		select {
		case event := <-receiver.NewItemCreated.ChanOut():
			diffEvent, ok := event.(*SyncDiffEvent)
			require.True(t, ok)
			require.Len(
				t, diffEvent.SyncDiff.NewLeafProofs, numLeaves,
			)

		case <-time.After(time.Second):
			t.Fatalf("missing sync diff event %d", i)
		}
	}
}

// TestSyncSkipsGroupedLeavesUnderAssetID tests that enumeration and delta
// sync skip remote leaves holding a grouped asset in an asset ID universe,
// and converge on and report sync diffs for the remaining universes only.
func TestSyncSkipsGroupedLeavesUnderAssetID(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	remote := newMemUniverseSet()

	goodID := Identifier{ProofType: ProofTypeIssuance}
	goodID.AssetID[0] = 1

	groupedIssuanceID := Identifier{ProofType: ProofTypeIssuance}
	groupedIssuanceID.AssetID[0] = 2
	groupedTransferID := groupedIssuanceID
	groupedTransferID.ProofType = ProofTypeTransfer
	groupedIDs := []Identifier{groupedIssuanceID, groupedTransferID}

	groupedLeaf := func() *Leaf {
		a := asset.RandAsset(t, asset.Normal)
		require.NotNil(t, a.GroupKey)

		return &Leaf{
			GenesisWithGroup: GenesisWithGroup{
				Genesis:  a.Genesis,
				GroupKey: a.GroupKey,
			},
			RawProof: test.RandBytes(24),
			Asset:    a,
			Amt:      a.Amount,
		}
	}

	for i := 0; i < 3; i++ {
		require.NoError(t, remote.insert(
			goodID, randomTestLeafKey(t), randomTestLeaf(t),
		))
		for _, id := range groupedIDs {
			require.NoError(t, remote.insert(
				id, randomTestLeafKey(t), groupedLeaf(),
			))
		}
	}

	requireSkipped := func(t *testing.T, local *memUniverseSet,
		diffs []AssetSyncDiff) {

		require.Len(t, diffs, 1)
		require.Equal(t, goodID, diffs[0].NewUniverseRoot.ID)
		require.Len(t, diffs[0].NewLeafProofs, 3)

		localRoot, err := local.RootNode(ctx, goodID)
		require.NoError(t, err)
		remoteRoot, err := remote.RootNode(ctx, goodID)
		require.NoError(t, err)
		require.True(
			t, mssmt.IsEqualNode(localRoot.Node, remoteRoot.Node),
		)

		for _, id := range groupedIDs {
			_, err := local.RootNode(ctx, id)
			require.ErrorIs(t, err, ErrNoUniverseRoot)
		}
	}

	t.Run("enumeration", func(t *testing.T) {
		t.Parallel()

		local := newMemUniverseSet()
		syncer := newMemSyncer(
			local, func() DiffEngine { return remote }, 50,
		)

		diffs, err := syncer.SyncUniverse(
			ctx, ServerAddr{}, SyncFull, allowAllConfigs(),
		)
		require.NoError(t, err)

		requireSkipped(t, local, diffs)
	})

	t.Run("delta", func(t *testing.T) {
		t.Parallel()

		local := newMemUniverseSet()
		syncer := newMemSyncer(
			local, func() DiffEngine { return remote }, 50,
		)

		res, err := syncer.SyncUniverseDelta(
			ctx, ServerAddr{}, 0, allowAllConfigs(),
		)
		require.NoError(t, err)
		require.Equal(t, remote.maxSeq(), res.NewCursor)

		requireSkipped(t, local, res.Diffs)
	})
}

// randomTestLeafKey returns a random leaf key outside a rapid context.
func randomTestLeafKey(t *testing.T) LeafKey {
	t.Helper()

	return BaseLeafKey{
		OutPoint:  test.RandOp(t),
		ScriptKey: fn.Ptr(asset.NewScriptKey(test.RandPubKey(t))),
	}
}

// randomTestLeaf returns a random leaf holding an ungrouped asset outside a
// rapid context, for insertion under an asset ID universe.
func randomTestLeaf(t *testing.T) *Leaf {
	t.Helper()

	a := asset.RandAssetWithValues(
		t, asset.RandGenesis(t, asset.Normal), nil,
		asset.RandScriptKey(t),
	)
	return &Leaf{
		GenesisWithGroup: GenesisWithGroup{Genesis: a.Genesis},
		RawProof:         test.RandBytes(24),
		Asset:            a,
		Amt:              a.Amount,
	}
}

// stubDeltaEngine serves scripted latest_seq values with empty pages,
// modeling a remote that violates the paging protocol.
type stubDeltaEngine struct {
	*memUniverseSet

	latest func(sinceSeq uint64) uint64
}

func (s *stubDeltaEngine) SyncDelta(_ context.Context, sinceSeq uint64,
	_ int32) (*DeltaPage, error) {

	return &DeltaPage{
		Roots:     make(map[IdentifierKey]Root),
		LatestSeq: s.latest(sinceSeq),
	}, nil
}

// TestSyncUniverseDeltaJournalRewind tests that a cursor beyond the
// remote's journal tail is detected and surfaced as ErrJournalRewind
// rather than silently reported as an empty, successful delta.
func TestSyncUniverseDeltaJournalRewind(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	remote := newMemUniverseSet()
	id := Identifier{ProofType: ProofTypeIssuance}
	id.AssetID[0] = 7
	for i := 0; i < 3; i++ {
		require.NoError(t, remote.insert(
			id, randomTestLeafKey(t), randomTestLeaf(t),
		))
	}

	local := newMemUniverseSet()
	syncer := newMemSyncer(
		local, func() DiffEngine { return remote }, 50,
	)
	addr := NewServerAddrFromStr("rewound-peer:10029")

	tail := remote.maxSeq()
	cursor := tail + 5
	_, err := syncer.SyncUniverseDelta(ctx, addr, cursor, allowAllConfigs())

	var rewindErr *ErrJournalRewind
	require.ErrorAs(t, err, &rewindErr)
	require.Equal(t, cursor, rewindErr.Cursor)
	require.Equal(t, tail, rewindErr.Tail)
}

// TestSyncUniverseDeltaNonMonotoneRemote tests that a remote whose
// latest_seq answers regress mid-run terminates the paging loop with
// the rewind error instead of cycling indefinitely.
func TestSyncUniverseDeltaNonMonotoneRemote(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// Flip-flop remote: a low cursor is answered with 100, a high one
	// with 5. Unguarded, these answers alternate forever.
	stub := &stubDeltaEngine{
		memUniverseSet: newMemUniverseSet(),
		latest: func(sinceSeq uint64) uint64 {
			if sinceSeq < 100 {
				return 100
			}
			return 5
		},
	}

	local := newMemUniverseSet()
	syncer := newMemSyncer(
		local, func() DiffEngine { return stub }, 50,
	)
	addr := NewServerAddrFromStr("flip-flop-peer:10029")

	_, err := syncer.SyncUniverseDelta(ctx, addr, 0, allowAllConfigs())

	var rewindErr *ErrJournalRewind
	require.ErrorAs(t, err, &rewindErr)
	require.Equal(t, uint64(100), rewindErr.Cursor)
	require.Equal(t, uint64(5), rewindErr.Tail)
}

// TestSyncUniverseDeltaPageCap tests that a remote advancing the
// cursor indefinitely without ever converging is cut off by the page
// bound rather than holding the sync (and its global lock) forever, and
// that the run returns the cursor it reached.
func TestSyncUniverseDeltaPageCap(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	stub := &stubDeltaEngine{
		memUniverseSet: newMemUniverseSet(),
		latest: func(sinceSeq uint64) uint64 {
			return sinceSeq + 1
		},
	}

	local := newMemUniverseSet()
	syncer := newMemSyncer(
		local, func() DiffEngine { return stub }, 50,
	)
	addr := NewServerAddrFromStr("endless-peer:10029")

	res, err := syncer.SyncUniverseDelta(
		ctx, addr, 0, allowAllConfigs(),
	)
	require.NoError(t, err)
	require.Equal(t, uint64(maxDeltaPages), res.NewCursor)
	require.Empty(t, res.Diffs)
}

// TestSyncUniverseDeltaPageCapResumes tests that an honest backlog
// longer than the page bound is drained across runs: a run that reaches
// the bound returns the cursor it reached, and the next run resumes from
// there. The backlog's leaves belong to a universe without insert
// enabled, so the retention budget never ends a run before the bound.
func TestSyncUniverseDeltaPageCapResumes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	pageSize := uint64(RequestPageSize)

	remote := newRepeatingDeltaEngine(t, maxDeltaPages+1, 64)
	cfg := allowAllConfigs()
	cfg.UniSyncConfigs = []*FedUniSyncConfig{{
		UniverseID:      remote.id,
		AllowSyncInsert: false,
	}}

	local := newMemUniverseSet()
	syncer := newMemSyncer(
		local, func() DiffEngine { return remote }, 200,
	)
	addr := NewServerAddrFromStr("backlogged-peer:10029")

	res, err := syncer.SyncUniverseDelta(ctx, addr, 0, cfg)
	require.NoError(t, err)
	require.Equal(t, maxDeltaPages, remote.calls)
	require.Equal(t, maxDeltaPages*pageSize, res.NewCursor)
	require.Empty(t, res.Diffs)

	// The next run picks up the last full page and the empty tail page
	// after it.
	res, err = syncer.SyncUniverseDelta(ctx, addr, res.NewCursor, cfg)
	require.NoError(t, err)
	require.Equal(t, maxDeltaPages+2, remote.calls)
	require.Equal(t, (maxDeltaPages+1)*pageSize, res.NewCursor)
	require.Empty(t, res.Diffs)
}

// repeatingDeltaEngine serves full pages of one verifying leaf, each
// page advancing latest_seq by the page size, for a scripted number of
// pages (unbounded when zero). After that it reports an empty page at
// the cursor, modeling a remote that feeds endless verifying leaves
// without ever adding new state.
type repeatingDeltaEngine struct {
	*memUniverseSet

	id    Identifier
	key   LeafKey
	leaf  *Leaf
	root  Root
	proof *mssmt.Proof
	pages int
	calls int
}

func newRepeatingDeltaEngine(t *testing.T, pages int,
	rawProofSize int) *repeatingDeltaEngine {

	t.Helper()

	ctx := context.Background()

	id := Identifier{ProofType: ProofTypeIssuance}
	id.AssetID[0] = 9

	leaf := randomTestLeaf(t)
	leaf.RawProof = make([]byte, rawProofSize)
	key := randomTestLeafKey(t)

	tree := mssmt.NewCompactedTree(mssmt.NewDefaultStore())
	_, err := tree.Insert(ctx, key.UniverseKey(), leaf.SmtLeafNode())
	require.NoError(t, err)

	proof, err := tree.MerkleProof(ctx, key.UniverseKey())
	require.NoError(t, err)

	root, err := tree.Root(ctx)
	require.NoError(t, err)

	return &repeatingDeltaEngine{
		memUniverseSet: newMemUniverseSet(),
		id:             id,
		key:            key,
		leaf:           leaf,
		root: Root{
			ID: id,
			Node: mssmt.NewComputedBranch(
				root.NodeHash(), root.NodeSum(),
			),
		},
		proof: proof,
		pages: pages,
	}
}

func (r *repeatingDeltaEngine) SyncDelta(_ context.Context,
	sinceSeq uint64, pageSize int32) (*DeltaPage, error) {

	r.calls++
	if r.pages > 0 && r.calls > r.pages {
		return &DeltaPage{
			Roots:     make(map[IdentifierKey]Root),
			LatestSeq: sinceSeq,
		}, nil
	}

	page := &DeltaPage{
		Roots:     map[IdentifierKey]Root{r.id.Key(): r.root},
		LatestSeq: sinceSeq + uint64(pageSize),
	}
	for i := int32(0); i < pageSize; i++ {
		page.Items = append(page.Items, DeltaLeafItem{
			Seq:            sinceSeq + uint64(i) + 1,
			ID:             r.id,
			Key:            r.key,
			Leaf:           r.leaf,
			InclusionProof: r.proof,
		})
	}

	return page, nil
}

// retainedProofBytes sums the raw proof bytes held by the diffs.
func retainedProofBytes(diffs []AssetSyncDiff) int {
	var total int
	for _, diff := range diffs {
		for _, leaf := range diff.NewLeafProofs {
			total += len(leaf.RawProof)
		}
	}

	return total
}

// TestSyncUniverseDeltaRetentionBudget tests that a remote feeding
// endless pages of verifying leaves ends the run once the retention
// budget is spent, with a non-zero cursor and a bounded diff, while a
// remote with a backlog under the budget is drained in one run.
func TestSyncUniverseDeltaRetentionBudget(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	const (
		rawProofSize = 64 * 1024
		pageSize     = int(RequestPageSize)
	)
	pageBytes := pageSize * (rawProofSize + deltaLeafOverheadBytes)
	budgetPages := (maxDeltaRetainedBytes + pageBytes - 1) / pageBytes

	t.Run("endless remote", func(t *testing.T) {
		t.Parallel()

		evil := newRepeatingDeltaEngine(t, 0, rawProofSize)
		local := newMemUniverseSet()
		syncer := newMemSyncer(
			local, func() DiffEngine { return evil }, 200,
		)
		addr := NewServerAddrFromStr("endless-leaves:10029")

		res, err := syncer.SyncUniverseDelta(
			ctx, addr, 0, allowAllConfigs(),
		)
		require.NoError(t, err)

		// The run ends at the page boundary where the budget was
		// spent, never one page later, and hands back the cursor
		// reached so the next run resumes from there.
		require.Equal(t, budgetPages, evil.calls)
		require.Equal(
			t, uint64(budgetPages*pageSize), res.NewCursor,
		)
		require.Len(t, res.Diffs, 1)
		require.Len(
			t, res.Diffs[0].NewLeafProofs, budgetPages*pageSize,
		)
		require.LessOrEqual(
			t, retainedProofBytes(res.Diffs),
			maxDeltaRetainedBytes,
		)

		// Everything applied converged against the remote root.
		localRoot, err := local.RootNode(ctx, evil.id)
		require.NoError(t, err)
		require.True(t, mssmt.IsEqualNode(
			localRoot.Node, evil.root.Node,
		))
	})

	t.Run("backlog under budget", func(t *testing.T) {
		t.Parallel()

		pages := budgetPages - 1
		remote := newRepeatingDeltaEngine(t, pages, rawProofSize)
		local := newMemUniverseSet()
		syncer := newMemSyncer(
			local, func() DiffEngine { return remote }, 200,
		)
		addr := NewServerAddrFromStr("bounded-leaves:10029")

		res, err := syncer.SyncUniverseDelta(
			ctx, addr, 0, allowAllConfigs(),
		)
		require.NoError(t, err)

		// The remote's empty tail page is fetched, so the run
		// drains the backlog and stops on its own.
		require.Equal(t, pages+1, remote.calls)
		require.Equal(t, uint64(pages*pageSize), res.NewCursor)
		require.Len(t, res.Diffs, 1)
		require.Len(t, res.Diffs[0].NewLeafProofs, pages*pageSize)
	})
}
