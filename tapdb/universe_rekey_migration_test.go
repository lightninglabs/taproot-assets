package tapdb

import (
	"context"
	"database/sql"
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

	var writeTx BaseUniverseStoreOptions
	err := txer.ExecTx(ctx, &writeTx, func(q BaseUniverseStore) error {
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
	// universe holds only the leaf written last, while each asset's ID
	// universe holds a copy of its own leaf.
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

	siblings, err := multiverse.FetchProofLeaf(ctx, idGroup, keyB)
	require.NoError(t, err)
	require.Len(t, siblings, 2)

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
