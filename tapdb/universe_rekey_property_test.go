package tapdb

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"math/rand"
	"slices"
	"sync"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/lightninglabs/taproot-assets/universe"
	"github.com/stretchr/testify/require"
)

// rekeyWrite is a universe leaf as releases before migration 75 stored it:
// keyed by its outpoint and script key only.
type rekeyWrite struct {
	id     universe.Identifier
	key    universe.BaseLeafKey
	leaf   *universe.Leaf
	height uint32
}

// v1Key returns the asset ID leaf key of the write.
func (w rekeyWrite) v1Key() [32]byte {
	return universe.NewAssetLeafKey(w.key, w.leaf.Asset.ID()).UniverseKey()
}

// sameProofLeaf returns a copy of the given leaf whose proof has different
// bytes: an unknown odd record is appended, which decoding keeps aside, so
// the copy holds the same asset at the same outpoint.
func sameProofLeaf(t *testing.T, leaf *universe.Leaf) *universe.Leaf {
	t.Helper()

	// Type 1001, length 1, value 0x01.
	raw := append(bytes.Clone(leaf.RawProof), 0xfd, 0x03, 0xe9, 0x01, 0x01)

	var p proof.Proof
	require.NoError(t, p.Decode(bytes.NewReader(raw)))
	require.Equal(t, leaf.Asset.ID(), p.Asset.ID())

	return &universe.Leaf{
		GenesisWithGroup: leaf.GenesisWithGroup,
		RawProof:         raw,
		Asset:            leaf.Asset,
		Amt:              leaf.Amt,
	}
}

// newGroupKey returns a random group key.
func newGroupKey(t *testing.T) *btcec.PublicKey {
	t.Helper()

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	return priv.PubKey()
}

// randGroupWrites appends the writes of a random group of the given proof
// type to writes. Half the leaves share an outpoint and script key with an
// earlier leaf of the group. Most leaves are stored in the group universe,
// and copies of many in their asset's ID universe: identical, with other
// bytes, or another proof at another height. Some groups only have leaves in
// their assets' ID universes.
func randGroupWrites(t *testing.T, rng *rand.Rand,
	proofType universe.ProofType, writes []rekeyWrite) []rekeyWrite {

	t.Helper()

	groupKey := newGroupKey(t)
	idGroup := universe.Identifier{GroupKey: groupKey, ProofType: proofType}
	mirrorOnly := rng.Intn(4) == 0

	var keys []universe.BaseLeafKey
	newKey := func() universe.BaseLeafKey {
		if len(keys) > 0 && rng.Intn(2) == 0 {
			return keys[rng.Intn(len(keys))]
		}

		key := randLeafKey(t).(universe.BaseLeafKey)
		keys = append(keys, key)

		return key
	}

	for range 1 + rng.Intn(3) {
		gen := asset.RandGenesis(t, asset.Normal)
		idAsset := universe.Identifier{
			AssetID:   gen.ID(),
			ProofType: proofType,
		}

		for range 1 + rng.Intn(3) {
			key := newKey()
			leaf := randMintingLeaf(t, gen, groupKey)
			height := uint32(rng.Intn(3))

			inGroup := !mirrorOnly && rng.Intn(5) != 0
			if inGroup {
				writes = append(writes, rekeyWrite{
					idGroup, key, &leaf, height,
				})
			}
			if inGroup && rng.Intn(3) == 0 {
				continue
			}

			mirror, mirrorHeight := &leaf, height
			switch rng.Intn(4) {
			case 0:
				mirror = sameProofLeaf(t, &leaf)

			case 1:
				other := randMintingLeaf(t, gen, groupKey)
				mirror = &other
				mirrorHeight = uint32(rng.Intn(3))
			}
			writes = append(writes, rekeyWrite{
				idAsset, key, mirror, mirrorHeight,
			})
		}
	}

	return writes
}

// randRekeyWrites returns the writes of a random population of universes as
// releases before migration 75 stored them, for both proof types: random
// groups (see randGroupWrites) and ungrouped assets, in random order.
func randRekeyWrites(t *testing.T, rng *rand.Rand) []rekeyWrite {
	t.Helper()

	var writes []rekeyWrite
	for _, proofType := range []universe.ProofType{
		universe.ProofTypeIssuance, universe.ProofTypeTransfer,
	} {
		for range rng.Intn(5) {
			writes = randGroupWrites(t, rng, proofType, writes)
		}

		for range 1 + rng.Intn(4) {
			gen := asset.RandGenesis(t, asset.Normal)
			id := universe.Identifier{
				AssetID:   gen.ID(),
				ProofType: proofType,
			}
			for range 1 + rng.Intn(3) {
				key := randLeafKey(t).(universe.BaseLeafKey)
				leaf := ungroupedMintingLeaf(t, gen)
				writes = append(writes, rekeyWrite{
					id, key, &leaf, uint32(rng.Intn(3)),
				})
			}
		}
	}

	rng.Shuffle(len(writes), func(i, j int) {
		writes[i], writes[j] = writes[j], writes[i]
	})

	return writes
}

// pageRekeyWrites returns writes whose universes meet the migration's page
// size: a group universe holding one leaf more than a page, and an asset ID
// universe folded into it holding exactly a page, of copies of the group
// universe's leaves and leaves of its own. To keep the test fast, the leaves
// of an asset are drawn from a few proofs.
func pageRekeyWrites(t *testing.T) []rekeyWrite {
	t.Helper()

	proofType := universe.ProofTypeTransfer
	groupKey := newGroupKey(t)
	idGroup := universe.Identifier{GroupKey: groupKey, ProofType: proofType}

	gens := []asset.Genesis{
		asset.RandGenesis(t, asset.Normal),
		asset.RandGenesis(t, asset.Normal),
	}
	idFirst := universe.Identifier{
		AssetID:   gens[0].ID(),
		ProofType: proofType,
	}

	const poolSize = 8
	pools := make([][]*universe.Leaf, len(gens))
	for i, gen := range gens {
		for range poolSize {
			leaf := randMintingLeaf(t, gen, groupKey)
			pools[i] = append(pools[i], &leaf)
		}
	}
	sameProofs := make([]*universe.Leaf, poolSize)
	for i, leaf := range pools[0] {
		sameProofs[i] = sameProofLeaf(t, leaf)
	}

	var writes, mirrors []rekeyWrite
	for i := range rekeyPageSize + 1 {
		key := randLeafKey(t).(universe.BaseLeafKey)
		leaf := pools[i%2][i%poolSize]
		height := uint32(i % 3)

		writes = append(writes, rekeyWrite{idGroup, key, leaf, height})
		if i%2 != 0 {
			continue
		}

		mirror, mirrorHeight := leaf, height
		switch i % 3 {
		case 1:
			mirror = sameProofs[i%poolSize]

		case 2:
			mirror = pools[0][(i+1)%poolSize]
			mirrorHeight = uint32(i % 5)
		}
		mirrors = append(mirrors, rekeyWrite{
			idFirst, key, mirror, mirrorHeight,
		})
	}

	for i := 0; len(mirrors) < rekeyPageSize; i++ {
		key := randLeafKey(t).(universe.BaseLeafKey)
		leaf := pools[0][i%poolSize]
		mirrors = append(mirrors, rekeyWrite{idFirst, key, leaf, 1})
	}

	return append(writes, mirrors...)
}

// v0Row is a universe leaf row as releases before migration 75 left it: the
// first write at an outpoint and script key of a universe created the row,
// and each later one replaced the leaf and its height, while the row kept
// the genesis of the asset written first.
type v0Row struct {
	rekeyWrite

	// first is the leaf written first.
	first *universe.Leaf
}

// v0Universe is a universe as releases before migration 75 left it.
type v0Universe struct {
	id    universe.Identifier
	rows  []*v0Row
	byKey map[[32]byte]*v0Row
}

// storedV0 returns the universes releases before migration 75 left after the
// writes, in the order they were created, with their rows in the order they
// were created.
func storedV0(writes []rekeyWrite) []*v0Universe {
	var (
		universes []*v0Universe
		byNS      = make(map[string]*v0Universe)
	)
	for _, w := range writes {
		ns := w.id.String()
		u, ok := byNS[ns]
		if !ok {
			u = &v0Universe{
				id:    w.id,
				byKey: make(map[[32]byte]*v0Row),
			}
			byNS[ns] = u
			universes = append(universes, u)
		}

		key := w.key.UniverseKey()
		if row, ok := u.byKey[key]; ok {
			row.leaf, row.height = w.leaf, w.height
			continue
		}

		row := &v0Row{rekeyWrite: w, first: w.leaf}
		u.rows = append(u.rows, row)
		u.byKey[key] = row
	}

	return universes
}

// storeV0Universe stores the given universe as releases before migration 75
// did: its tree holds its leaves under their outpoint and script key, its
// rows are created in order, and its multiverse leaf commits to its root.
// The genesis IDs of stored assets are cached in genesisIDs.
func storeV0Universe(ctx context.Context, q BaseUniverseStore, u *v0Universe,
	genesisIDs map[asset.ID]int64) error {

	genesisID := func(leaf *universe.Leaf) (int64, error) {
		assetID := leaf.Asset.ID()
		if id, ok := genesisIDs[assetID]; ok {
			return id, nil
		}

		p, err := leaf.DecodedProof()
		if err != nil {
			return 0, err
		}

		id, err := upsertAssetGen(
			ctx, q, leaf.Genesis, leaf.GroupKey, p,
		)
		if err != nil {
			return 0, err
		}
		genesisIDs[assetID] = id

		return id, nil
	}

	ns := u.id.String()
	var groupKey []byte
	if u.id.GroupKey != nil {
		groupKey = schnorr.SerializePubKey(u.id.GroupKey)
	}
	rootID, err := q.UpsertUniverseRoot(ctx, NewUniverseRoot{
		NamespaceRoot: ns,
		AssetID:       fn.ByteSlice(u.rows[0].first.ID()),
		GroupKey:      groupKey,
		ProofType:     sqlStr(u.id.ProofType.String()),
	})
	if err != nil {
		return err
	}

	leaves := make(map[[32]byte]*mssmt.LeafNode)
	for _, row := range u.rows {
		// The genesis of a leaf that replaced another was stored when
		// it was written.
		if _, err := genesisID(row.leaf); err != nil {
			return err
		}
		genID, err := genesisID(row.first)
		if err != nil {
			return err
		}

		key := row.key.UniverseKey()
		leaves[key] = row.leaf.SmtLeafNode()

		mintingPoint, err := encodeOutpoint(row.key.OutPoint)
		if err != nil {
			return err
		}
		scriptKey := schnorr.SerializePubKey(row.key.ScriptKey.PubKey)
		_, err = q.UpsertUniverseLeaf(ctx, UpsertUniverseLeaf{
			AssetGenesisID:    genID,
			ScriptKeyBytes:    scriptKey,
			UniverseRootID:    rootID,
			LeafNodeKey:       key[:],
			LeafNodeNamespace: ns,
			MintingPoint:      mintingPoint,
			BlockHeight:       sqlInt32(row.height),
		})
		if err != nil {
			return err
		}
	}

	tree := mssmt.NewCompactedTree(newTreeStoreWrapperTx(q, ns))
	if _, err := tree.InsertMany(ctx, leaves); err != nil {
		return err
	}
	root, err := tree.Root(ctx)
	if err != nil {
		return err
	}

	return upsertMultiverseLeafEntry(ctx, q, u.id, root)
}

// storeRekeyWrites stores the universes releases before migration 75 left
// after the writes, in a single transaction.
func storeRekeyWrites(t *testing.T, db *BaseDB, writes []rekeyWrite) {
	t.Helper()

	ctx := context.Background()
	txer := NewTransactionExecutor(
		db, func(tx *sql.Tx) BaseUniverseStore {
			return db.WithTx(tx)
		},
	)

	var writeTx BaseUniverseStoreOptions
	err := txer.ExecTx(ctx, &writeTx, func(q BaseUniverseStore) error {
		genesisIDs := make(map[asset.ID]int64)
		for _, u := range storedV0(writes) {
			err := storeV0Universe(ctx, q, u, genesisIDs)
			if err != nil {
				return err
			}
		}

		return nil
	})
	require.NoError(t, err)
}

// rekeyedUniverse is a universe the migration leaves, with the leaves it holds
// by asset ID leaf key.
type rekeyedUniverse struct {
	id     universe.Identifier
	leaves map[[32]byte]rekeyWrite
}

// rekeyCoverage counts the cases of migration 75 a set of writes exercises.
type rekeyCoverage struct {
	// collapsed counts rows whose leaf earlier releases replaced with a
	// sibling asset's leaf at the same outpoint and script key, so that
	// the row names the asset written first.
	collapsed int

	// folded counts asset ID universes folded into group universes.
	folded int

	// created counts group universes made from folded universes alone.
	created int

	// identical counts copies dropped for being identical.
	identical int

	// higher counts copies that replace a lower one.
	higher int

	// tied counts differing copies at the same height, where the earlier
	// is kept.
	tied int
}

// add adds the counts of other to c.
func (c *rekeyCoverage) add(other rekeyCoverage) {
	c.collapsed += other.collapsed
	c.folded += other.folded
	c.created += other.created
	c.identical += other.identical
	c.higher += other.higher
	c.tied += other.tied
}

// expectRekey returns the universes migration 75 makes of the writes, keyed
// by namespace, and the cases the writes exercise.
//
// Each universe starts from what releases before migration 75 stored (see
// storedV0). A universe whose first leaf holds a grouped asset is folded into
// its group universe. A universe's leaves are taken from the universe itself
// first, then from the universes folded into it in namespace order, each in
// the order its rows were created. Of two leaves at one asset ID leaf key, an
// identical one is dropped, a higher one replaces the earlier, and otherwise
// the earlier is kept.
func expectRekey(writes []rekeyWrite) (map[string]*rekeyedUniverse,
	rekeyCoverage) {

	var cov rekeyCoverage

	type source struct {
		ns   string
		own  bool
		rows []*v0Row
	}
	var (
		sources = make(map[string][]source)
		ids     = make(map[string]universe.Identifier)
	)
	for _, u := range storedV0(writes) {
		for _, row := range u.rows {
			if row.first.Asset.ID() != row.leaf.Asset.ID() {
				cov.collapsed++
			}
		}

		ns := u.id.String()
		target, own := u.id, true
		first := u.rows[0].leaf.Asset
		if u.id.GroupKey == nil && first.GroupKey != nil {
			target = universe.Identifier{
				GroupKey:  &first.GroupKey.GroupPubKey,
				ProofType: u.id.ProofType,
			}
			own = false
			cov.folded++
		}

		targetNS := target.String()
		ids[targetNS] = target
		sources[targetNS] = append(sources[targetNS], source{
			ns: ns, own: own, rows: u.rows,
		})
	}

	universes := make(map[string]*rekeyedUniverse)
	for targetNS, srcs := range sources {
		slices.SortFunc(srcs, func(a, b source) int {
			switch {
			case a.own != b.own && a.own:
				return -1

			case a.own != b.own:
				return 1
			}

			return bytes.Compare([]byte(a.ns), []byte(b.ns))
		})

		if !srcs[0].own {
			cov.created++
		}

		u := &rekeyedUniverse{
			id:     ids[targetNS],
			leaves: make(map[[32]byte]rekeyWrite),
		}
		for _, src := range srcs {
			for _, row := range src.rows {
				key := row.v1Key()
				prev, ok := u.leaves[key]
				switch {
				case !ok:

				case prev.leaf.SmtLeafNode().NodeHash() ==
					row.leaf.SmtLeafNode().NodeHash():

					cov.identical++
					continue

				case row.height == prev.height:
					cov.tied++
					continue

				case row.height < prev.height:
					continue

				default:
					cov.higher++
				}

				u.leaves[key] = row.rekeyWrite
			}
		}
		universes[targetNS] = u
	}

	return universes, cov
}

// queryStrings returns the rows of the given query, each formatted by
// hexJoin, in sorted order.
func queryStrings(t *testing.T, db *BaseDB, query string) []string {
	t.Helper()

	rows, err := db.QueryContext(context.Background(), query)
	require.NoError(t, err)
	defer rows.Close()

	cols, err := rows.Columns()
	require.NoError(t, err)

	var out []string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		require.NoError(t, rows.Scan(ptrs...))

		out = append(out, hexJoin(vals...))
	}
	require.NoError(t, rows.Err())

	slices.Sort(out)

	return out
}

// hexJoin formats the given column values in hex, joined by "|", with "null"
// for a null value.
func hexJoin(cols ...any) string {
	var row string
	for i, c := range cols {
		if i > 0 {
			row += "|"
		}
		switch c := c.(type) {
		case nil:
			row += "null"

		case []byte:
			if c == nil {
				row += "null"
			} else {
				row += fmt.Sprintf("%x", c)
			}

		case string:
			row += fmt.Sprintf("%x", []byte(c))

		default:
			row += fmt.Sprintf("%x", c)
		}
	}

	return row
}

// rekeyState queries what migration 75 writes: universe roots, leaf rows,
// keyed tree leaves, tree roots and multiverse leaves.
func rekeyState(t *testing.T, db *BaseDB) map[string][]string {
	t.Helper()

	treeNS := func(col string) string {
		return fmt.Sprintf(`(%[1]s LIKE 'issuance-%%' OR
			%[1]s LIKE 'transfer-%%' OR %[1]s LIKE 'rekey-%%' OR
			%[1]s LIKE 'multiverse-%%')`, col)
	}

	return map[string][]string{
		"universe roots": queryStrings(t, db, `
			SELECT namespace_root, proof_type, group_key
			FROM universe_roots
		`),
		"leaf rows": queryStrings(t, db, `
			SELECT leaves.leaf_node_namespace,
			       leaves.leaf_node_key, gen.asset_id,
			       leaves.minting_point, leaves.script_key_bytes,
			       roots.namespace_root
			FROM universe_leaves AS leaves
			JOIN genesis_assets AS gen
			    ON leaves.asset_genesis_id = gen.gen_asset_id
			JOIN universe_roots AS roots
			    ON leaves.universe_root_id = roots.id
		`),
		"tree leaves": queryStrings(t, db, `
			SELECT namespace, key, value, sum FROM mssmt_nodes
			WHERE key IS NOT NULL AND `+treeNS("namespace")),
		"tree namespaces": queryStrings(t, db, `
			SELECT DISTINCT namespace FROM mssmt_nodes
			WHERE `+treeNS("namespace")),
		"tree roots": queryStrings(t, db, `
			SELECT roots.namespace, roots.root_hash, nodes.sum
			FROM mssmt_roots AS roots
			JOIN mssmt_nodes AS nodes
			    ON nodes.hash_key = roots.root_hash
			       AND nodes.namespace = roots.namespace
			WHERE `+treeNS("roots.namespace")),
		"multiverse leaves": queryStrings(t, db, `
			SELECT leaf_node_namespace, leaf_node_key, asset_id,
			       group_key
			FROM multiverse_leaves
		`),
	}
}

// expectedRekeyState returns the state rekeyState should find after migration
// 75, built from the expected universes with in-memory trees.
func expectedRekeyState(t *testing.T,
	universes map[string]*rekeyedUniverse) map[string][]string {

	t.Helper()

	ctx := context.Background()
	state := make(map[string][]string)
	add := func(table string, row string) {
		state[table] = append(state[table], row)
	}

	multiverses := map[universe.ProofType]mssmt.Tree{
		universe.ProofTypeIssuance: mssmt.NewCompactedTree(
			mssmt.NewDefaultStore(),
		),
		universe.ProofTypeTransfer: mssmt.NewCompactedTree(
			mssmt.NewDefaultStore(),
		),
	}

	for ns, u := range universes {
		var groupKey []byte
		if u.id.GroupKey != nil {
			groupKey = schnorr.SerializePubKey(u.id.GroupKey)
		}
		add("universe roots", hexJoin(
			ns, u.id.ProofType.String(), groupKey,
		))

		tree := mssmt.NewCompactedTree(mssmt.NewDefaultStore())
		for key, w := range u.leaves {
			mintingPoint, err := encodeOutpoint(w.key.OutPoint)
			require.NoError(t, err)
			assetID := w.leaf.Asset.ID()

			add("leaf rows", hexJoin(
				ns, key[:], assetID[:], mintingPoint,
				schnorr.SerializePubKey(w.key.ScriptKey.PubKey),
				ns,
			))

			node := w.leaf.SmtLeafNode()
			add("tree leaves", hexJoin(
				ns, key[:], node.Value,
				int64(node.NodeSum()),
			))

			_, err = tree.Insert(ctx, key, node)
			require.NoError(t, err)
		}

		root, err := tree.Root(ctx)
		require.NoError(t, err)
		rootHash := root.NodeHash()
		add("tree namespaces", hexJoin(ns))
		add("tree roots", hexJoin(
			ns, rootHash[:], int64(root.NodeSum()),
		))

		multiverseNS, err := namespaceForProof(u.id.ProofType)
		require.NoError(t, err)
		idKey := u.id.Bytes()
		var assetID []byte
		if u.id.GroupKey == nil {
			assetID = u.id.AssetID[:]
		}
		add("multiverse leaves", hexJoin(
			multiverseNS, idKey[:], assetID, groupKey,
		))

		multiverseLeaf := multiverseLeafNode(u.id, root)
		add("tree leaves", hexJoin(
			multiverseNS, idKey[:], multiverseLeaf.Value,
			int64(multiverseLeaf.NodeSum()),
		))

		_, err = multiverses[u.id.ProofType].Insert(
			ctx, idKey, multiverseLeaf,
		)
		require.NoError(t, err)
	}

	for proofType, tree := range multiverses {
		root, err := tree.Root(ctx)
		require.NoError(t, err)
		if root.NodeHash() == mssmt.EmptyTreeRootHash {
			continue
		}

		ns, err := namespaceForProof(proofType)
		require.NoError(t, err)
		rootHash := root.NodeHash()
		add("tree namespaces", hexJoin(ns))
		add("tree roots", hexJoin(
			ns, rootHash[:], int64(root.NodeSum()),
		))
	}

	for table := range state {
		slices.Sort(state[table])
	}

	return state
}

// assertRekeyEquivalence stores the writes as releases before migration 75
// did, runs the migrations, and asserts that the result is what a node
// storing the leaves the migration keeps under asset ID leaf keys holds, and
// that re-keying it again changes nothing. It returns the cases the writes
// exercise.
func assertRekeyEquivalence(t *testing.T,
	writes []rekeyWrite) rekeyCoverage {

	t.Helper()

	db := NewTestDBWithVersion(t, Migration75UniverseAssetLeafKeys-1)
	storeRekeyWrites(t, db.BaseDB, writes)

	universes, cov := expectRekey(writes)
	require.NotEmpty(t, universes)

	err := db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)

	// Every table must match, so a mismatch names the table.
	expected := expectedRekeyState(t, universes)
	migrated := rekeyState(t, db.BaseDB)
	for table, rows := range expected {
		require.Equal(t, rows, migrated[table], table)
	}
	for table, rows := range migrated {
		if _, ok := expected[table]; !ok {
			require.Empty(t, rows, table)
		}
	}

	// Re-keying the migrated universes changes nothing, down to the leaf
	// row IDs.
	rowIDs := func() []string {
		return queryStrings(t, db.BaseDB, `
			SELECT id, leaf_node_namespace, leaf_node_key
			FROM universe_leaves
		`)
	}
	idsBefore := rowIDs()

	txer := NewTransactionExecutor(db, func(tx *sql.Tx) sqlc.Querier {
		return db.WithTx(tx)
	})
	var writeTx AssetStoreTxOptions
	err = txer.ExecTx(
		context.Background(), &writeTx, func(q sqlc.Querier) error {
			return migrateUniverseLeafKeys(context.Background(), q)
		},
	)
	require.NoError(t, err)

	require.Equal(t, migrated, rekeyState(t, db.BaseDB))
	require.Equal(t, idsBefore, rowIDs())

	return cov
}

// TestMigration75RandomUniverses tests that migration 75 turns random
// universes written by earlier releases into the universes a node holds by
// storing the leaves it keeps under asset ID leaf keys, and that re-keying
// the result changes nothing.
func TestMigration75RandomUniverses(t *testing.T) {
	t.Parallel()

	// The populations together must exercise every case.
	var (
		mu    sync.Mutex
		total rekeyCoverage
	)
	record := func(cov rekeyCoverage) {
		mu.Lock()
		defer mu.Unlock()

		total.add(cov)
	}
	t.Cleanup(func() {
		if t.Failed() {
			return
		}

		t.Logf("coverage: %+v", total)
		require.Positive(t, total.collapsed)
		require.Positive(t, total.folded)
		require.Positive(t, total.created)
		require.Positive(t, total.identical)
		require.Positive(t, total.higher)
		require.Positive(t, total.tied)
	})

	for seed := int64(1); seed <= 8; seed++ {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			t.Parallel()

			rng := rand.New(rand.NewSource(seed))
			writes := randRekeyWrites(t, rng)
			record(assertRekeyEquivalence(t, writes))
		})
	}

	t.Run("page boundaries", func(t *testing.T) {
		t.Parallel()

		record(assertRekeyEquivalence(t, pageRekeyWrites(t)))
	})
}
