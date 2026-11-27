package tapdb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/lightninglabs/taproot-assets/universe"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/stretchr/testify/require"
)

// insertBaseKeyedLeaf stores a universe leaf the way releases before
// migration 75 did: keyed by its outpoint and script key only, with the
// multiverse updated to the new universe root.
func insertBaseKeyedLeaf(t *testing.T, db *BaseDB, id universe.Identifier,
	key universe.BaseLeafKey, leaf universe.Leaf, blockHeight uint32) {

	t.Helper()

	ctx := context.Background()
	txer := NewTransactionExecutor(
		db, func(tx *sql.Tx) BaseUniverseStore {
			return db.WithTx(tx)
		},
	)

	mintingPoint, err := encodeOutpoint(key.OutPoint)
	require.NoError(t, err)
	scriptKey := schnorr.SerializePubKey(key.ScriptKey.PubKey)

	// Those releases refreshed only the block height of a row whose
	// outpoint and script key were already stored, so the row kept the
	// genesis of the asset stored first.
	var prevGenesisID sql.NullInt64
	err = db.QueryRowContext(ctx, `
		SELECT asset_genesis_id FROM universe_leaves
		WHERE leaf_node_namespace = $1 AND minting_point = $2
		  AND script_key_bytes = $3
	`, id.String(), mintingPoint, scriptKey).Scan(&prevGenesisID)
	if !errors.Is(err, sql.ErrNoRows) {
		require.NoError(t, err)
	}

	var writeTx BaseUniverseStoreOptions
	err = txer.ExecTx(ctx, &writeTx, func(q BaseUniverseStore) error {
		uniProof, _, err := universeUpsertProofLeaf(
			ctx, q, id.String(), id.ProofType, id.GroupKey, key,
			&leaf, nil, lfn.Some(blockHeight),
		)
		if err != nil {
			return err
		}

		return upsertMultiverseLeafEntry(
			ctx, q, id, uniProof.UniverseRoot,
		)
	})
	require.NoError(t, err)

	if prevGenesisID.Valid {
		_, err = db.ExecContext(ctx, `
			UPDATE universe_leaves SET asset_genesis_id = $1
			WHERE leaf_node_namespace = $2 AND minting_point = $3
			  AND script_key_bytes = $4
		`, prevGenesisID.Int64, id.String(), mintingPoint, scriptKey)
		require.NoError(t, err)
	}
}

// ungroupedMintingLeaf returns a random issuance leaf of an ungrouped asset
// with the given genesis.
func ungroupedMintingLeaf(t *testing.T, gen asset.Genesis) universe.Leaf {
	t.Helper()

	proofAsset := asset.RandAssetWithValues(
		t, gen, nil, asset.RandScriptKey(t),
	)
	mintingProof := randProof(t, proofAsset)
	mintingProof.GenesisReveal = &gen

	proofBytes, err := mintingProof.Bytes()
	require.NoError(t, err)

	return universe.Leaf{
		GenesisWithGroup: universe.GenesisWithGroup{
			Genesis: gen,
		},
		RawProof: proofBytes,
		Asset:    &mintingProof.Asset,
		Amt:      mintingProof.Asset.Amount,
	}
}

// countRows returns the number of rows the given query counts.
func countRows(t *testing.T, db *BaseDB, query string, args ...any) int {
	t.Helper()

	var count int
	err := db.QueryRowContext(context.Background(), query, args...).Scan(
		&count,
	)
	require.NoError(t, err)

	return count
}

// assertMigratedLeaf asserts that the universe holds the given leaf at its
// asset ID leaf key, with an inclusion proof against the universe root.
func assertMigratedLeaf(t *testing.T, multiverse *MultiverseStore,
	id universe.Identifier, key universe.BaseLeafKey, leaf universe.Leaf) {

	t.Helper()

	assetKey := universe.NewAssetLeafKey(key, leaf.Asset.ID())
	proofs, err := multiverse.FetchProofLeaf(
		context.Background(), id, assetKey,
	)
	require.NoError(t, err)
	require.Len(t, proofs, 1)

	p := proofs[0]
	require.Equal(t, []byte(leaf.RawProof), []byte(p.Leaf.RawProof))
	require.Equal(t, assetKey.UniverseKey(), p.LeafKey.UniverseKey())
	require.True(t, p.VerifyRoot(p.UniverseRoot))
}

// TestMigration75UniverseAssetLeafKeys tests that migration 75 keys universe
// leaves by asset ID, folds grouped assets' asset ID universes into their group
// universes, and rebuilds the multiverse.
func TestMigration75UniverseAssetLeafKeys(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := NewTestDBWithVersion(t, 74)

	issuance := func(id universe.Identifier) universe.Identifier {
		id.ProofType = universe.ProofTypeIssuance
		return id
	}

	// An ungrouped asset has its own asset ID universe.
	genA := asset.RandGenesis(t, asset.Normal)
	idA := issuance(universe.Identifier{AssetID: genA.ID()})
	keyA := randLeafKey(t).(universe.BaseLeafKey)
	leafA := ungroupedMintingLeaf(t, genA)
	insertBaseKeyedLeaf(t, db.BaseDB, idA, keyA, leafA, 100)

	// Two grouped assets share an outpoint and script key. The group
	// universe holds only the leaf written last, under a row that still
	// names the asset written first, while each asset's ID universe holds
	// a copy of its own leaf.
	groupPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	groupKey := groupPriv.PubKey()
	idGroup := issuance(universe.Identifier{GroupKey: groupKey})

	keyB := randLeafKey(t).(universe.BaseLeafKey)
	genB1 := asset.RandGenesis(t, asset.Normal)
	genB2 := asset.RandGenesis(t, asset.Normal)
	leafB1 := randMintingLeaf(t, genB1, groupKey)
	leafB2 := randMintingLeaf(t, genB2, groupKey)
	idB1 := issuance(universe.Identifier{AssetID: genB1.ID()})
	idB2 := issuance(universe.Identifier{AssetID: genB2.ID()})

	insertBaseKeyedLeaf(t, db.BaseDB, idGroup, keyB, leafB1, 200)
	insertBaseKeyedLeaf(t, db.BaseDB, idGroup, keyB, leafB2, 200)
	insertBaseKeyedLeaf(t, db.BaseDB, idB1, keyB, leafB1, 200)
	insertBaseKeyedLeaf(t, db.BaseDB, idB2, keyB, leafB2, 200)

	// The asset ID universe of B1 has an event and a sync config.
	var rootB1 int64
	err = db.QueryRowContext(ctx, `
		SELECT id FROM universe_roots WHERE namespace_root = $1
	`, idB1.String()).Scan(&rootB1)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO universe_events (
			event_type, universe_root_id, event_time
		) VALUES ('NEW_PROOF', $1, $2)
	`, rootB1, time.Now().UTC())
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		INSERT INTO federation_uni_sync_config (
			namespace, asset_id, proof_type, allow_sync_insert,
			allow_sync_export
		) VALUES ($1, $2, 'issuance', TRUE, TRUE)
	`, idB1.String(), fn.ByteSlice(genB1.ID()))
	require.NoError(t, err)

	require.Equal(t, 4, countRows(
		t, db.BaseDB, `SELECT COUNT(*) FROM universe_roots`,
	))

	err = db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)

	// Only the ungrouped asset's and the group's universes remain.
	require.Equal(t, 2, countRows(
		t, db.BaseDB, `SELECT COUNT(*) FROM universe_roots`,
	))
	require.Zero(t, countRows(t, db.BaseDB, `
		SELECT COUNT(*) FROM universe_leaves
		WHERE leaf_node_namespace IN ($1, $2)
	`, idB1.String(), idB2.String()))

	// The group universe holds both siblings, each at its own key.
	multiverse, _ := newTestMultiverseWithDb(t, db.BaseDB)
	assertMigratedLeaf(t, multiverse, idA, keyA, leafA)
	assertMigratedLeaf(t, multiverse, idGroup, keyB, leafB1)
	assertMigratedLeaf(t, multiverse, idGroup, keyB, leafB2)

	_, err = multiverse.FetchProofLeaf(ctx, idGroup, keyB)
	require.ErrorIs(t, err, universe.ErrAmbiguousLeafKey)

	groupRoot, err := multiverse.UniverseRootNode(ctx, idGroup)
	require.NoError(t, err)
	require.Equal(t, leafB1.Amt+leafB2.Amt, groupRoot.Node.NodeSum())

	// The rows describe the proofs the tree holds.
	require.Equal(t, 2, countRows(t, db.BaseDB, `
		SELECT COUNT(DISTINCT leaves.asset_genesis_id)
		FROM universe_leaves AS leaves
		WHERE leaves.leaf_node_namespace = $1
	`, idGroup.String()))

	// The event moved to the group universe, and the sync config of the
	// folded universe is gone.
	require.Equal(t, 1, countRows(t, db.BaseDB, `
		SELECT COUNT(*) FROM universe_events AS events
		JOIN universe_roots AS roots
		    ON events.universe_root_id = roots.id
		WHERE roots.namespace_root = $1
	`, idGroup.String()))
	require.Zero(t, countRows(t, db.BaseDB, `
		SELECT COUNT(*) FROM federation_uni_sync_config
		WHERE namespace = $1
	`, idB1.String()))

	// The issuance multiverse holds the two remaining universes.
	leaves, err := multiverse.FetchLeaves(
		ctx, nil, universe.ProofTypeIssuance,
	)
	require.NoError(t, err)
	require.Len(t, leaves, 2)
	assertIDInList(t, leaves, idA)
	assertIDInList(t, leaves, idGroup)

	// Storing a held leaf again doesn't create another one.
	_, inserted, err := multiverse.UpsertProofLeaf(
		ctx, idGroup, keyB, &leafB1, nil,
	)
	require.NoError(t, err)
	require.False(t, inserted)

	// No tree is left in a temporary namespace.
	require.Zero(t, countRows(t, db.BaseDB, `
		SELECT COUNT(*) FROM mssmt_nodes
		WHERE namespace LIKE 'rekey-%'
	`))
}

// TestMigration75FoldConflict tests that when a group universe and an asset ID
// universe hold different proofs at one key, migration 75 keeps the one
// anchored higher, and the group universe's on a tie.
func TestMigration75FoldConflict(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		groupHeight  uint32
		mirrorHeight uint32
		keepMirror   bool
	}{{
		name:         "higher mirror",
		groupHeight:  100,
		mirrorHeight: 200,
		keepMirror:   true,
	}, {
		name:         "higher group",
		groupHeight:  200,
		mirrorHeight: 100,
	}, {
		name:         "tie",
		groupHeight:  100,
		mirrorHeight: 100,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			db := NewTestDBWithVersion(t, 74)

			groupPriv, err := btcec.NewPrivateKey()
			require.NoError(t, err)
			groupKey := groupPriv.PubKey()

			gen := asset.RandGenesis(t, asset.Normal)
			key := randLeafKey(t).(universe.BaseLeafKey)
			groupLeaf := randMintingLeaf(t, gen, groupKey)
			mirrorLeaf := randMintingLeaf(t, gen, groupKey)

			idGroup := universe.Identifier{
				GroupKey:  groupKey,
				ProofType: universe.ProofTypeIssuance,
			}
			idMirror := universe.Identifier{
				AssetID:   gen.ID(),
				ProofType: universe.ProofTypeIssuance,
			}
			insertBaseKeyedLeaf(
				t, db.BaseDB, idGroup, key, groupLeaf,
				tc.groupHeight,
			)
			insertBaseKeyedLeaf(
				t, db.BaseDB, idMirror, key, mirrorLeaf,
				tc.mirrorHeight,
			)

			err = db.ExecuteMigrations(
				TargetLatest, WithProgrammaticMigrations(
					makeProgrammaticMigrations(
						db, programmaticMigrations,
						true,
					),
				),
			)
			require.NoError(t, err)

			kept := groupLeaf
			if tc.keepMirror {
				kept = mirrorLeaf
			}

			multiverse, _ := newTestMultiverseWithDb(t, db.BaseDB)
			assertMigratedLeaf(t, multiverse, idGroup, key, kept)

			require.Equal(t, 1, countRows(t, db.BaseDB, `
				SELECT COUNT(*) FROM universe_leaves
			`))
			require.Zero(t, countRows(t, db.BaseDB, `
				SELECT COUNT(*) FROM universe_roots
				WHERE namespace_root = $1
			`, idMirror.String()))
		})
	}
}

// insertAssetKeyedLeaf stores a universe leaf keyed by its outpoint, script key
// and asset ID, with the multiverse updated to the new universe root.
func insertAssetKeyedLeaf(t *testing.T, db *BaseDB, id universe.Identifier,
	key universe.BaseLeafKey, leaf universe.Leaf, blockHeight uint32) {

	t.Helper()

	ctx := context.Background()
	txer := NewTransactionExecutor(
		db, func(tx *sql.Tx) BaseUniverseStore {
			return db.WithTx(tx)
		},
	)

	assetKey := universe.NewAssetLeafKey(key, leaf.Asset.ID())

	var writeTx BaseUniverseStoreOptions
	err := txer.ExecTx(ctx, &writeTx, func(q BaseUniverseStore) error {
		uniProof, _, err := universeUpsertProofLeaf(
			ctx, q, id.String(), id.ProofType, id.GroupKey,
			assetKey, &leaf, nil, lfn.Some(blockHeight),
		)
		if err != nil {
			return err
		}

		return upsertMultiverseLeafEntry(
			ctx, q, id, uniProof.UniverseRoot,
		)
	})
	require.NoError(t, err)
}

// universeState returns the universe and multiverse state of the given
// database as sorted rows: every tree root, every universe leaf with its
// asset, every universe root and every multiverse leaf.
func universeState(t *testing.T, db *BaseDB) [][]string {
	t.Helper()

	queries := []string{`
		SELECT roots.namespace, nodes.hash_key, nodes.sum
		FROM mssmt_roots AS roots
		JOIN mssmt_nodes AS nodes
		    ON nodes.hash_key = roots.root_hash
		       AND nodes.namespace = roots.namespace
	`, `
		SELECT leaves.leaf_node_namespace, leaves.leaf_node_key,
		       gen.asset_id, leaves.minting_point,
		       leaves.script_key_bytes
		FROM universe_leaves AS leaves
		JOIN genesis_assets AS gen
		    ON leaves.asset_genesis_id = gen.gen_asset_id
	`, `
		SELECT namespace_root, proof_type, group_key
		FROM universe_roots
	`, `
		SELECT leaf_node_namespace, leaf_node_key, asset_id, group_key
		FROM multiverse_leaves
	`}

	var state [][]string
	for _, query := range queries {
		state = append(state, queryRows(t, db, query))
	}

	return state
}

// queryRows returns the rows of the given query, each formatted as a string,
// in sorted order.
func queryRows(t *testing.T, db *BaseDB, query string) []string {
	t.Helper()

	rows, err := db.QueryContext(context.Background(), query)
	require.NoError(t, err)
	defer rows.Close()

	cols, err := rows.Columns()
	require.NoError(t, err)

	var table []string
	for rows.Next() {
		ptrs := make([]any, len(cols))
		for i := range ptrs {
			ptrs[i] = new(any)
		}
		require.NoError(t, rows.Scan(ptrs...))

		row := make([]string, len(ptrs))
		for i, ptr := range ptrs {
			row[i] = fmt.Sprintf("%x", *ptr.(*any))
		}
		table = append(table, fmt.Sprint(row))
	}
	require.NoError(t, rows.Err())

	slices.Sort(table)

	return table
}

// TestMigration75Equivalence tests that migration 75 turns the universes
// written by earlier releases into the universes a node builds by storing the
// same proofs under asset ID leaf keys.
func TestMigration75Equivalence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	type write struct {
		id     universe.Identifier
		key    universe.BaseLeafKey
		leaf   universe.Leaf
		height uint32
	}

	// writes are the universe leaves earlier releases store, and canonical
	// the leaves a node stores under asset ID leaf keys.
	var writes, canonical []write
	add := func(id universe.Identifier, key universe.BaseLeafKey,
		leaf universe.Leaf, height uint32,
		mirrors ...universe.Identifier) {

		w := write{id, key, leaf, height}
		writes = append(writes, w)
		for _, mirror := range mirrors {
			w.id = mirror
			writes = append(writes, w)
		}
		canonical = append(canonical, write{id, key, leaf, height})
	}

	newGroupKey := func() *btcec.PublicKey {
		priv, err := btcec.NewPrivateKey()
		require.NoError(t, err)

		return priv.PubKey()
	}
	randKey := func() universe.BaseLeafKey {
		return randLeafKey(t).(universe.BaseLeafKey)
	}

	for _, proofType := range []universe.ProofType{
		universe.ProofTypeIssuance, universe.ProofTypeTransfer,
	} {
		assetUni := func(gen asset.Genesis) universe.Identifier {
			return universe.Identifier{
				AssetID:   gen.ID(),
				ProofType: proofType,
			}
		}
		groupUni := func(key *btcec.PublicKey) universe.Identifier {
			return universe.Identifier{
				GroupKey:  key,
				ProofType: proofType,
			}
		}

		// An ungrouped asset.
		genA := asset.RandGenesis(t, asset.Normal)
		add(assetUni(genA), randKey(), ungroupedMintingLeaf(t, genA), 1)

		// Two assets of a group share an outpoint and script key, with
		// copies of their leaves in their asset ID universes. The group
		// universe holds only the leaf written last.
		groupG := newGroupKey()
		genB1 := asset.RandGenesis(t, asset.Normal)
		genB2 := asset.RandGenesis(t, asset.Normal)
		leafB1 := randMintingLeaf(t, genB1, groupG)
		leafB2 := randMintingLeaf(t, genB2, groupG)
		leafB3 := randMintingLeaf(t, genB1, groupG)
		keyB := randKey()
		add(groupUni(groupG), keyB, leafB1, 2, assetUni(genB1))
		add(groupUni(groupG), keyB, leafB2, 2, assetUni(genB2))
		add(groupUni(groupG), randKey(), leafB3, 3, assetUni(genB1))

		// An asset of a group whose universe doesn't exist yet, with
		// its leaf only in its asset ID universe.
		groupH := newGroupKey()
		genC := asset.RandGenesis(t, asset.Normal)
		leafC := randMintingLeaf(t, genC, groupH)
		keyC := randKey()
		writes = append(writes, write{assetUni(genC), keyC, leafC, 4})
		canonical = append(
			canonical, write{groupUni(groupH), keyC, leafC, 4},
		)
	}

	// The node building universes under asset ID leaf keys stores each
	// proof once, in the universe that holds its asset's leaves.
	dbV1 := NewTestDB(t)
	for _, w := range canonical {
		insertAssetKeyedLeaf(
			t, dbV1.BaseDB, w.id, w.key, w.leaf, w.height,
		)
	}

	// The earlier release stores the same proofs, plus a leaf row without a
	// tree leaf in a universe holding another leaf, and one in a universe
	// holding no other leaf.
	dbV0 := NewTestDBWithVersion(t, 74)
	for _, w := range writes {
		insertBaseKeyedLeaf(
			t, dbV0.BaseDB, w.id, w.key, w.leaf, w.height,
		)
	}

	dropTreeLeaf := func(id universe.Identifier, key universe.BaseLeafKey) {
		smtKey := key.UniverseKey()
		_, err := dbV0.ExecContext(ctx, `
			DELETE FROM mssmt_nodes
			WHERE namespace = $1 AND key = $2
		`, id.String(), smtKey[:])
		require.NoError(t, err)
	}

	genD := asset.RandGenesis(t, asset.Normal)
	idD := universe.Identifier{
		AssetID:   genD.ID(),
		ProofType: universe.ProofTypeIssuance,
	}
	keyD, leafD := randKey(), ungroupedMintingLeaf(t, genD)
	insertBaseKeyedLeaf(t, dbV0.BaseDB, idD, keyD, leafD, 5)
	insertAssetKeyedLeaf(t, dbV1.BaseDB, idD, keyD, leafD, 5)

	keyDJunk := randKey()
	insertBaseKeyedLeaf(
		t, dbV0.BaseDB, idD, keyDJunk, ungroupedMintingLeaf(t, genD), 5,
	)
	dropTreeLeaf(idD, keyDJunk)

	genE := asset.RandGenesis(t, asset.Normal)
	idE := universe.Identifier{
		AssetID:   genE.ID(),
		ProofType: universe.ProofTypeIssuance,
	}
	keyE := randKey()
	insertBaseKeyedLeaf(
		t, dbV0.BaseDB, idE, keyE, ungroupedMintingLeaf(t, genE), 6,
	)
	dropTreeLeaf(idE, keyE)

	err := dbV0.ExecuteMigrations(
		TargetLatest, WithProgrammaticMigrations(
			makeProgrammaticMigrations(
				dbV0, programmaticMigrations, true,
			),
		),
	)
	require.NoError(t, err)

	state := universeState(t, dbV0.BaseDB)
	for _, table := range state {
		require.NotEmpty(t, table)
	}
	require.Equal(t, universeState(t, dbV1.BaseDB), state)
}

// TestMigration75RekeyLeafKey tests that the leaf key the migration derives
// from a stored row matches the universe's asset ID leaf key.
func TestMigration75RekeyLeafKey(t *testing.T) {
	t.Parallel()

	key := randLeafKey(t).(universe.BaseLeafKey)
	assetID := asset.RandID(t)

	mintingPoint, err := encodeOutpoint(key.OutPoint)
	require.NoError(t, err)

	row := sqlc.FetchUniverseLeavesToRekeyRow{
		MintingPoint:   mintingPoint,
		ScriptKeyBytes: schnorr.SerializePubKey(key.ScriptKey.PubKey),
	}
	require.Equal(
		t, universe.NewAssetLeafKey(key, assetID).UniverseKey(),
		rekeyLeafKey(row, assetID),
	)
}
