package tapdb

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/stretchr/testify/require"
)

const (
	// OldScriptKeyTypeMigr was the old version of the programmatic
	// migration that runs the script key type detection/backfill. It was
	// previously executed directly after the SQL migration of the same
	// version had been applied.
	OldScriptKeyTypeMigr = 33

	// OldInsertAssetBurnsMigr was the old version of the programmatic
	// migration that inserts the asset burns into the specific asset burns
	// table by querying all assets and detecting burns from their
	// witnesses. It was previously executed directly after the SQL
	// migration of the same version had been applied.
	OldInsertAssetBurnsMigr = 37
)

// transformByteLiterals converts SQLite hex literal formatting in a SQL query
// into Postgres-compatible hex literal formatting if the configured database
// backend is Postgres. In particular, it transforms occurrences of hex literals
// formatted as X'...' into the format '\x...'.
func transformByteLiterals(t *testing.T, db *BaseDB, query string) string {
	if db.Backend() == sqlc.BackendTypePostgres {
		re := regexp.MustCompile(`X'([0-9A-Fa-f]+?)'`)
		query = re.ReplaceAllString(query, `'\x$1'`)
	}
	return query
}

// TestMigrationSteps is an example test that illustrates how to test database
// migrations by selectively applying only some migrations, inserting dummy data
// and then applying the remaining migrations.
func TestMigrationSteps(t *testing.T) {
	ctx := context.Background()

	// As a first step, we create a new database but only migrate to
	// version 1, which only contains the macaroon tables.
	db := NewTestDBWithVersion(t, 1)

	// If we create an assets store now, there should be no tables for the
	// managed UTXOs yet.
	newAssetStoreFromDB(db.BaseDB)

	// Use a narrow query that should always be valid, independent of
	// changes to the managed_utxos table or the related queries.
	fetchManagedUtxoIds := func() ([]int64, error) {
		utxoIdQuery := `
	                SELECT utxo_id
                        FROM managed_utxos utxos
                        JOIN internal_keys keys
                            ON utxos.internal_key_id = keys.key_id
			`

		rows, err := db.QueryContext(ctx, utxoIdQuery)
		if err != nil {
			return nil, err
		}

		defer rows.Close()
		var utxoIds []int64
		for rows.Next() {
			var utxoId int64
			if err = rows.Scan(&utxoId); err != nil {
				return nil, err
			}
			utxoIds = append(utxoIds, utxoId)
		}
		if err = rows.Close(); err != nil {
			return nil, err
		}
		if err = rows.Err(); err != nil {
			return nil, err
		}

		return utxoIds, nil
	}

	_, err := fetchManagedUtxoIds()
	require.True(t, IsSchemaError(MapSQLError(err)))

	// We now migrate to a later but not yet latest version.
	err = db.ExecuteMigrations(TargetVersion(11))
	require.NoError(t, err)

	// Now there should be a managed UTXOs table.
	_, err = fetchManagedUtxoIds()
	require.NoError(t, err)

	// Assuming the next version does some changes to the data within the
	// asset table, we now add some dummy data to the assets related tables,
	// so we could then test that migration.
	InsertTestdata(t, db.BaseDB, "migrations_test_00011_dummy_data.sql")

	// Make sure we now have actual UTXOs in the database.
	utxoIds, err := fetchManagedUtxoIds()
	require.NoError(t, err)
	require.Len(t, utxoIds, 2)

	// And now that we have test data inserted, we can migrate to the latest
	// version.
	err = db.ExecuteMigrations(TargetLatest)
	require.NoError(t, err)

	// Here we would now test that the migration to the latest version did
	// what we expected it to do. But this is just an example, illustrating
	// the steps that can be taken to test migrations, so we are done for
	// this test.
}

// TestMigration15 tests that the migration to version 15 works as expected.
func TestMigration15(t *testing.T) {
	ctx := context.Background()

	db := NewTestDBWithVersion(t, 14)

	// We need to insert some test data that will be affected by the
	// migration number 15.
	InsertTestdata(t, db.BaseDB, "migrations_test_00015_dummy_data.sql")

	// And now that we have test data inserted, we can migrate to the latest
	// version.
	err := db.ExecuteMigrations(TargetLatest)
	require.NoError(t, err)

	// Make sure the single asset that was inserted actually has two
	// witnesses with the correct order.
	_, assetStore := newAssetStoreFromDB(db.BaseDB)
	assets, err := assetStore.FetchAllAssets(ctx, false, false, nil)
	require.NoError(t, err)

	require.Len(t, assets, 1)
	require.Len(t, assets[0].PrevWitnesses, 2)
	require.Equal(
		t, wire.TxWitness{{0xaa}}, assets[0].PrevWitnesses[0].TxWitness,
	)
	require.Equal(
		t, wire.TxWitness{{0xbb}}, assets[0].PrevWitnesses[1].TxWitness,
	)
}

// TestMigrationDowngrade tests that downgrading the database is prevented.
func TestMigrationDowngrade(t *testing.T) {
	// For this test, with the current hard coded latest version.
	db := NewTestDBWithVersion(t, LatestMigrationVersion)

	// We'll now attempt to execute migrations, targeting the latest
	// version. But we'll have the DB think the latest version is actually
	// less than the current version. This simulates downgrading.
	err := db.ExecuteMigrations(TargetLatest, WithLatestVersion(1))
	require.ErrorIs(t, err, ErrMigrationDowngrade)
}

// findDbBackupFilePath walks the directory of the given database file path and
// returns the path to the backup file.
func findDbBackupFilePath(t *testing.T, dbFilePath string) string {
	var dbBackupFilePath string
	dir := filepath.Dir(dbFilePath)

	err := filepath.Walk(
		dir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}

			hasSuffix := strings.HasSuffix(info.Name(), ".backup")
			if !info.IsDir() && hasSuffix {
				dbBackupFilePath = path
			}
			return nil
		},
	)
	require.NoError(t, err)

	return dbBackupFilePath
}

// TestSqliteMigrationBackup tests that the sqlite database backup and migration
// functionality works.
//
// In this test we will load from file a database that is at version 14. The
// on file database is already populated with asset data. We will create a
// database backup, migrate the source db, and then check the following:
//
// 1. The asset data is present in the migrated database.
// 2. The asset data is present in the backup database.
func TestSqliteMigrationBackup(t *testing.T) {
	ctx := context.Background()

	db := NewTestSqliteDBWithVersion(t, 14)

	// We need to insert some test data that will be affected by the
	// migration number 15.
	InsertTestdata(t, db.BaseDB, "migrations_test_00015_dummy_data.sql")

	// And now that we have test data inserted, we can create a backup and
	// migrate to the latest version.
	err := db.ExecuteMigrations(db.backupAndMigrate)
	require.NoError(t, err)

	// Inspect the migrated database. Make sure the single asset that was
	// inserted actually has two witnesses with the correct order.
	_, assetStore := newAssetStoreFromDB(db.BaseDB)
	assets, err := assetStore.FetchAllAssets(ctx, false, false, nil)
	require.NoError(t, err)

	require.Len(t, assets, 1)
	require.Len(t, assets[0].PrevWitnesses, 2)
	require.Equal(
		t, wire.TxWitness{{0xaa}}, assets[0].PrevWitnesses[0].TxWitness,
	)
	require.Equal(
		t, wire.TxWitness{{0xbb}}, assets[0].PrevWitnesses[1].TxWitness,
	)

	// Now we will inspect the backup database (which should not have been
	// modified by the migration).
	//
	// Find the backup database file.
	dbBackupFilePath := findDbBackupFilePath(t, db.cfg.DatabaseFileName)

	// Construct a new database handle for the backup database.
	backupDb := NewTestSqliteDbHandleFromPath(t, dbBackupFilePath)
	require.NoError(t, err)

	// Inspect the backup database.
	_, assetStore = newAssetStoreFromDB(backupDb.BaseDB)
	assets, err = assetStore.FetchAllAssets(ctx, false, false, nil)
	require.NoError(t, err)

	require.Len(t, assets, 1)
	require.Len(t, assets[0].PrevWitnesses, 2)
	require.Equal(
		t, wire.TxWitness{{0xaa}}, assets[0].PrevWitnesses[0].TxWitness,
	)
	require.Equal(
		t, wire.TxWitness{{0xbb}}, assets[0].PrevWitnesses[1].TxWitness,
	)
}

// TestMigration20 tests that the migration to version 20 works as expected.
// We start at version 19, then insert some test data that simulate duplicated
// assets that might have been created for certain users due to TAP address self
// transfers. The migration with version 20 is then applied, which contains
// SQL queries to de-duplicate the assets, with the goal of then applying a new
// unique constraint on the asset table.
func TestMigration20(t *testing.T) {
	ctx := context.Background()

	db := NewTestDBWithVersion(t, 19)

	// We need to insert some test data that will be affected by the
	// migration number 20.
	InsertTestdata(t, db.BaseDB, "migrations_test_00020_dummy_data.sql")

	// And now that we have test data inserted, we can migrate to the latest
	// version.
	err := db.ExecuteMigrations(TargetLatest)
	require.NoError(t, err)

	// The migration should have de-duplicated the assets, so we should now
	// only have two valid/distinct assets with two witnesses and one proof
	// each. So we're just asserting the expected state _after_ the
	// migration has run.
	_, assetStore := newAssetStoreFromDB(db.BaseDB)
	assets, err := assetStore.FetchAllAssets(ctx, true, false, nil)
	require.NoError(t, err)

	require.Len(t, assets, 2)
	require.Len(t, assets[0].PrevWitnesses, 2)
	require.False(t, assets[0].IsSpent)
	require.Equal(
		t, wire.TxWitness{{0xaa}}, assets[0].PrevWitnesses[0].TxWitness,
	)
	require.Equal(
		t, wire.TxWitness{{0xbb}}, assets[0].PrevWitnesses[1].TxWitness,
	)

	require.Len(t, assets[1].PrevWitnesses, 2)
	require.True(t, assets[1].IsSpent)
	require.Equal(
		t, wire.TxWitness{{0xcc}}, assets[1].PrevWitnesses[0].TxWitness,
	)
	require.Equal(
		t, wire.TxWitness{{0xdd}}, assets[1].PrevWitnesses[1].TxWitness,
	)

	asset1Locator := proof.Locator{
		ScriptKey: *assets[0].ScriptKey.PubKey,
	}
	asset1Key := asset.ToSerialized(&asset1Locator.ScriptKey)
	asset2Locator := proof.Locator{
		ScriptKey: *assets[1].ScriptKey.PubKey,
	}
	asset2Key := asset.ToSerialized(&asset2Locator.ScriptKey)

	p1, err := assetStore.FetchAssetProofs(ctx, asset1Locator)
	require.NoError(t, err)

	require.Contains(t, p1, asset1Key)
	blob1 := p1[asset1Key]
	require.Equal(t, []byte{0xaa, 0xaa}, []byte(blob1))

	p2, err := assetStore.FetchAssetProofs(ctx, asset2Locator)
	require.NoError(t, err)

	require.Contains(t, p2, asset2Key)
	blob2 := p2[asset2Key]
	require.Equal(t, []byte{0xee, 0xee}, []byte(blob2))
}

// TestMigration29 tests that the migration to version 29 works as expected.
// It verifies the migration of existing data and the insertion of new rows
// using the new proof types "burn" and "ignore".
func TestMigration29(t *testing.T) {
	ctx := context.Background()

	// Create a test database at a version prior to migration 29 (e.g.
	// version 28).
	db := NewTestDBWithVersion(t, 28)

	// Insert dummy data representing the pre-migration state.
	// This should minimally populate the tables that will be affected by
	InsertTestdata(t, db.BaseDB, "migrations_test_00029_dummy_data.sql")

	// Run the migration to the latest version.
	err := db.ExecuteMigrations(TargetLatest)
	require.NoError(t, err)

	// First, we'll Verify pre-existing dummy data was migrated correctly.

	// Check universe_roots: the dummy row should keep its original
	// proof_type.
	var proofType string
	err = db.QueryRowContext(ctx, `
		SELECT proof_type FROM universe_roots WHERE id = 1
	`).Scan(&proofType)
	require.NoError(t, err)
	require.Equal(t, "issuance", proofType)

	// Check federation_global_sync_config dummy data.
	err = db.QueryRowContext(ctx, `
		SELECT proof_type
		FROM federation_global_sync_config LIMIT 1
	`).Scan(&proofType)
	require.NoError(t, err)
	require.Equal(t, "transfer", proofType)

	// Check federation_uni_sync_config dummy data.
	err = db.QueryRowContext(ctx, `
		SELECT proof_type 
		FROM federation_uni_sync_config LIMIT 1
	`).Scan(&proofType)
	require.NoError(t, err)
	require.Equal(t, "issuance", proofType)

	// Next, we'll insert new rows that use the newly allowed values "burn"
	// and "ignore".
	//
	// For the 'burn' proof type:
	//   - Insert a unique mssmt_nodes row and a corresponding mssmt_roots
	//   row with namespace 'ns_burn'.
	//
	//   - Then insert a universe_roots row referencing namespace 'ns_burn'
	_, err = db.ExecContext(ctx, transformByteLiterals(t, db.BaseDB, ` 
	  INSERT INTO mssmt_nodes (
	      hash_key, l_hash_key, r_hash_key, key, value, sum, namespace
	  )
	  VALUES (
	    X'1111111111111111111111111111111111111111111111111111111111111111',
	    NULL, NULL, X'00', X'00', 0, 'ns_burn'
	  )
	`))
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, transformByteLiterals(t, db.BaseDB, `
	  INSERT INTO mssmt_roots (namespace, root_hash)
	  VALUES (
	    'ns_burn', 
	    X'1111111111111111111111111111111111111111111111111111111111111111')
	`))
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, transformByteLiterals(t, db.BaseDB, ` 
	  INSERT INTO universe_roots (
		id, namespace_root, asset_id, group_key, proof_type)
	  VALUES (
	    2,'ns_burn', NULL, 
	    X'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
	    'burn')
	`))
	require.NoError(t, err)

	// For the 'ignore' proof type:
	//
	//   - Insert a unique mssmt_nodes row and a corresponding mssmt_roots
	//   row with namespace 'ns_ignore'.
	//
	//   - Then insert a universe_roots row referencing namespace
	//   'ns_ignore' with proof_type 'ignore'.
	_, err = db.ExecContext(ctx, transformByteLiterals(t, db.BaseDB, `
	  INSERT INTO mssmt_nodes (
	      hash_key, l_hash_key, r_hash_key, key, value, sum, namespace
	  )
	  VALUES (
	    X'2222222222222222222222222222222222222222222222222222222222222222',
	    NULL, NULL, X'00', X'00', 0, 'ns_ignore'
	  )
	`))
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, transformByteLiterals(t, db.BaseDB, `
	  INSERT INTO mssmt_roots (namespace, root_hash)
	  VALUES (
	    'ns_ignore', 
	    X'2222222222222222222222222222222222222222222222222222222222222222')
	`))
	require.NoError(t, err)
	//nolint:lll
	_, err = db.ExecContext(ctx, transformByteLiterals(t, db.BaseDB, `
	  INSERT INTO universe_roots (
		id, namespace_root, asset_id, group_key, proof_type)
	  VALUES (
	    3,'ns_ignore', NULL, 
	    X'00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF', 
	    'ignore')
	`))
	require.NoError(t, err)

	// Verify that the two newly inserted rows exist.
	var count int
	err = db.QueryRowContext(ctx, `
	  SELECT COUNT(*) FROM universe_roots 
		WHERE proof_type IN ('burn', 'ignore')
	`).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 2, count)

	// For federation_global_sync_config, insert a new row with proof_type
	// "burn".
	_, err = db.ExecContext(ctx, `
	  INSERT INTO federation_global_sync_config (
		proof_type, allow_sync_insert, allow_sync_export)
	  VALUES ('burn', true, false)
	`)
	require.NoError(t, err)
	err = db.QueryRowContext(ctx, `
	  SELECT proof_type FROM federation_global_sync_config 
		WHERE proof_type = 'burn'
	`).Scan(&proofType)
	require.NoError(t, err)
	require.Equal(t, "burn", proofType)

	// For federation_uni_sync_config, insert a new row with proof_type
	// "ignore". Note: The schema requires a valid 33-byte group_key. Here
	// we use a hard-coded hex value.
	_, err = db.ExecContext(ctx, transformByteLiterals(t, db.BaseDB, `
	  INSERT INTO federation_uni_sync_config (
		namespace, group_key, proof_type, allow_sync_insert, 
		allow_sync_export)
	  VALUES (
	  'test', 
	  X'00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00',
	  'ignore', false, true)
	`))
	require.NoError(t, err)
	err = db.QueryRowContext(ctx, `
	  SELECT proof_type FROM federation_uni_sync_config 
		WHERE proof_type = 'ignore' LIMIT 1
	`).Scan(&proofType)
	require.NoError(t, err)
	require.Equal(t, "ignore", proofType)
}

// TestMigration31 tests the migration that changes the UNIQUE index on the
// universe_leaves table from two columns (minting_point, script_key_bytes) to
// three columns (minting_point, script_key_bytes, leaf_node_namespace).
func TestMigration31(t *testing.T) {
	ctx := context.Background()

	// Create a test DB at the pre-migration state (version 30).
	db := NewTestDBWithVersion(t, 30)

	// Insert test data from file.
	InsertTestdata(t, db.BaseDB, "migrations_test_00031_dummy_data.sql")

	// Attempt to insert a duplicate leaf row (same minting_point and
	// script_key_bytes) but with a different leaf_node_namespace "test_ns".
	// Under the old unique constraint, this should error.
	//
	//nolint:lll
	const dupLeafStmt = `
	INSERT INTO universe_leaves (
		id, asset_genesis_id, minting_point, script_key_bytes,
		universe_root_id, leaf_node_key, leaf_node_namespace
	) VALUES (
		%d, 1, X'0A0B0C', X'00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF',
		999, X'BB', 'test_ns'
	)
	`

	dupQuery := transformByteLiterals(
		t, db.BaseDB, fmt.Sprintf(dupLeafStmt, 101),
	)
	_, err := db.ExecContext(ctx, dupQuery)
	require.Error(
		t, err,
		"duplicate insert should fail under the old unique constraint",
	)

	// Check error message, which differs between SQLite and Postgres
	errMsg := err.Error()
	switch db.Backend() {
	case sqlc.BackendTypeSqlite:
		require.Contains(
			t, errMsg,
			"constraint failed: UNIQUE constraint failed: "+
				"universe_leaves.minting_point, "+
				"universe_leaves.script_key_bytes",
			"SQLite error should contain the expected unique "+
				"constraint failure")
	case sqlc.BackendTypePostgres:
		require.Contains(
			t, errMsg, "duplicate key value violates unique "+
				"constraint", "postgres error should mention "+
				"duplicate key violation")
	default:
		t.Fatalf("unknown database backend: %v", db.Backend())
	}

	// Run migration 31 (apply the up migration that updates the unique
	// constraint).
	err = db.ExecuteMigrations(TargetVersion(31))
	require.NoError(t, err)

	// Verify that the dummy row inserted from the testdata file was
	// migrated properly.
	var ns string
	err = db.QueryRowContext(ctx, transformByteLiterals(t, db.BaseDB, `
		SELECT leaf_node_namespace FROM universe_leaves WHERE id = 100
	`)).Scan(&ns)
	require.NoError(t, err)
	require.Equal(
		t, "old_ns", ns, "pre-existing leaf should have its namespace "+
			"unchanged",
	)

	// Now, with the new three-column unique constraint in place, attempting
	// to insert a row with the same minting_point and script_key_bytes but
	// a different namespace ("test_ns") should succeed.
	dupQuery2 := transformByteLiterals(
		t, db.BaseDB, fmt.Sprintf(dupLeafStmt, 102),
	)
	_, err = db.ExecContext(ctx, dupQuery2)
	require.NoError(
		t, err,
		"duplicate insert should now succeed with the new unique "+
			"constraint",
	)
}

// TestMigration33 tests that the Golang based programmatic migration for the
// script key type detection works as expected. It verifies that the script key
// types are detected correctly and that the migration to version 31 works as
// expected.
func TestMigration33(t *testing.T) {
	ctx := context.Background()

	db := NewTestDBWithVersion(t, 32)

	// We need to insert some test data that will be affected by the
	// migration number 31.
	InsertTestdata(t, db.BaseDB, "migrations_test_00033_dummy_data.sql")

	// And now that we have test data inserted, we can migrate to the latest
	// version.
	// NOTE: the programmatic migration was originally run at migration
	// version 33, but was later moved to version 50. Targeting the latest
	// migration will execute the programmatic migration at version 50
	// instead of 33.
	err := db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)

	// The migration should have de-duplicated the assets, so we should now
	// only have two valid/distinct assets with two witnesses and one proof
	// each. So we're just asserting the expected state _after_ the
	// migration has run.
	unknownKey, _ := hex.DecodeString(
		"039c571fffcac1a1a7cd3372bd202ad8562f28e48b90f8a4eb714eca062f" +
			"576ee6",
	)
	unknownScriptKey, err := db.BaseDB.FetchScriptKeyByTweakedKey(
		ctx, unknownKey,
	)
	require.NoError(t, err)
	require.Equal(
		t, asset.ScriptKeyUnknown, extractSqlInt16[asset.ScriptKeyType](
			unknownScriptKey.ScriptKey.KeyType,
		),
	)

	bip86Key, _ := hex.DecodeString(
		"029c571fffcac1a1a7cd3372bd202ad8562f28e48b90f8a4eb714eca062f" +
			"576ee6",
	)
	bip86ScriptKey, err := db.BaseDB.FetchScriptKeyByTweakedKey(
		ctx, bip86Key,
	)
	require.NoError(t, err)
	require.EqualValues(
		t, asset.ScriptKeyBip86,
		extractSqlInt16[asset.ScriptKeyType](
			bip86ScriptKey.ScriptKey.KeyType,
		),
	)

	scriptedKey, _ := hex.DecodeString(
		"03f9cdf1ff7c9fbb0ea3c8533cd7048994f41ea20a79764469c22aa18aa6" +
			"696169",
	)
	scriptedScriptKey, err := db.BaseDB.FetchScriptKeyByTweakedKey(
		ctx, scriptedKey,
	)
	require.NoError(t, err)
	require.EqualValues(
		t, asset.ScriptKeyScriptPathExternal,
		extractSqlInt16[asset.ScriptKeyType](
			scriptedScriptKey.ScriptKey.KeyType,
		),
	)

	tombstoneKey, _ := hex.DecodeString(
		"027c79b9b26e463895eef5679d8558942c86c4ad2233adef01bc3e6d540b" +
			"3653fe",
	)
	tombstoneScriptKey, err := db.BaseDB.FetchScriptKeyByTweakedKey(
		ctx, tombstoneKey,
	)
	require.NoError(t, err)
	require.EqualValues(
		t, asset.ScriptKeyTombstone,
		extractSqlInt16[asset.ScriptKeyType](
			tombstoneScriptKey.ScriptKey.KeyType,
		),
	)

	channelKey, _ := hex.DecodeString(
		"0350aaeb166f4234650d84a2d8a130987aeaf6950206e0905401ee74ff3f" +
			"8d18e6",
	)
	channelScriptKey, err := db.BaseDB.FetchScriptKeyByTweakedKey(
		ctx, channelKey,
	)
	require.NoError(t, err)
	require.EqualValues(
		t, asset.ScriptKeyScriptPathChannel,
		extractSqlInt16[asset.ScriptKeyType](
			channelScriptKey.ScriptKey.KeyType,
		),
	)

	burnKey, _ := hex.DecodeString(
		"02248bca7dbb12dcf0b490263a1d521691691aa2541842b7472c83acac0e" +
			"88443b",
	)
	burnScriptKey, err := db.BaseDB.FetchScriptKeyByTweakedKey(
		ctx, burnKey,
	)
	require.NoError(t, err)
	require.EqualValues(
		t, asset.ScriptKeyBurn,
		extractSqlInt16[asset.ScriptKeyType](
			burnScriptKey.ScriptKey.KeyType,
		),
	)
}

// TestMigration50ScriptKeyTypeReplay makes sure that if the script key type
// backfill already ran for a user (originally at migration 33), the replay at
// migration 50 is a no-op and doesn't rewrite any data.
func TestMigration50ScriptKeyTypeReplay(t *testing.T) {
	ctx := context.Background()

	db := NewTestDBWithVersion(t, 32)

	InsertTestdata(t, db.BaseDB, "migrations_test_00033_dummy_data.sql")

	// We simulate that a user previously ran migration 33, which at the
	// time contained both the SQL and the programmatic migration. To avoid
	// mixing SQL and programmatic migrations in the same version as that
	// is no longer allowed by the migrate dependency, we first run only the
	// SQL migrations up to version 33, then execute the programmatic
	// migration manually.
	err := db.ExecuteMigrations(TargetVersion(OldScriptKeyTypeMigr))
	require.NoError(t, err)

	// Manually execute the programmatic migration, which was initially run
	// at migration version 33 (post the SQL migration).
	txDb := NewTransactionExecutor(
		db, func(tx *sql.Tx) sqlc.Querier { return db.WithTx(tx) },
	)
	err = txDb.ExecTx(
		ctx, &AssetStoreTxOptions{},
		func(q sqlc.Querier) error {
			return determineAndAssignScriptKeyType(ctx, q)
		},
	)
	require.NoError(t, err)

	const (
		key1 = "039c571fffcac1a1a7cd3372bd202ad8562f28e48b90f8a4eb714" +
			"eca062f576ee6"
		key2 = "029c571fffcac1a1a7cd3372bd202ad8562f28e48b90f8a4eb714" +
			"eca062f576ee6"
		key3 = "03f9cdf1ff7c9fbb0ea3c8533cd7048994f41ea20a79764469c22" +
			"aa18aa6696169"
		key4 = "027c79b9b26e463895eef5679d8558942c86c4ad2233adef01bc3" +
			"e6d540b3653fe"
		key5 = "0350aaeb166f4234650d84a2d8a130987aeaf6950206e0905401e" +
			"e74ff3f8d18e6"
		key6 = "02248bca7dbb12dcf0b490263a1d521691691aa2541842b7472c8" +
			"3acac0e88443b"
	)

	expectedKeyTypes := map[string]asset.ScriptKeyType{
		key1: asset.ScriptKeyUnknown,
		key2: asset.ScriptKeyBip86,
		key3: asset.ScriptKeyScriptPathExternal,
		key4: asset.ScriptKeyTombstone,
		key5: asset.ScriptKeyScriptPathChannel,
		key6: asset.ScriptKeyBurn,
	}

	// fetchTypes returns the script key types currently persisted in the
	// database keyed by their tweaked hex representation.
	fetchTypes := func() map[string]asset.ScriptKeyType {
		currentTypes := make(map[string]asset.ScriptKeyType)

		for keyHex := range expectedKeyTypes {
			keyBytes, err := hex.DecodeString(keyHex)
			require.NoError(t, err)

			dbKey, err := db.BaseDB.FetchScriptKeyByTweakedKey(
				ctx, keyBytes,
			)
			require.NoError(t, err)

			currentTypes[keyHex] =
				extractSqlInt16[asset.ScriptKeyType](
					dbKey.ScriptKey.KeyType,
				)
		}

		return currentTypes
	}

	// Verify that the database contains the expected script keys after the
	// first migration has been run.
	require.Equal(t, expectedKeyTypes, fetchTypes())

	// Now let's change the ScriptKey type for one of the entries, to an
	// incorrect value. When the programmatic migration is rerun, this value
	// should not be changed despite being incorrect, as the replay of the
	// programmatic migration won't act on values which have already been
	// assigned.
	keyBytes, err := hex.DecodeString(key5)
	require.NoError(t, err)

	dbKey, err := db.BaseDB.FetchScriptKeyByTweakedKey(
		ctx, keyBytes,
	)
	require.NoError(t, err)

	_, err = db.BaseDB.UpsertScriptKey(ctx, NewScriptKey{
		InternalKeyID:    dbKey.InternalKey.KeyID,
		TweakedScriptKey: dbKey.ScriptKey.TweakedScriptKey,
		Tweak:            dbKey.ScriptKey.Tweak,
		KeyType:          sqlInt16(asset.ScriptKeyBip86),
	})
	require.NoError(t, err)

	// Executing the programmatic migration again (now at migration 50)
	// should not change or add any new values than the values assigned when
	// the programmatic migration was run for migration version 33.
	err = db.ExecuteMigrations(TargetVersion(Migration50ScriptKeyType),
		WithProgrammaticMigrations(
			makeProgrammaticMigrations(
				db, programmaticMigrations, true,
			),
		),
	)
	require.NoError(t, err)

	// As we changed the value for key5 to an incorrect value, we expect
	// that the db still contains that, hence not being equal to the
	// expectedKeyTypes.
	require.NotEqual(t, expectedKeyTypes, fetchTypes())

	// If we change the expectedKeyTypes to contain the incorrect value,
	// they should however be equal.
	expectedKeyTypes[key5] = asset.ScriptKeyBip86
	require.Equal(t, expectedKeyTypes, fetchTypes())
}

// TestMigration37 tests that the Golang based programmatic migration for the
// asset burn insertion works as expected.
func TestMigration37(t *testing.T) {
	ctx := context.Background()

	db := NewTestDBWithVersion(t, 36)

	// We need to insert some test data that will be affected by the
	// migration number 37.
	InsertTestdata(t, db.BaseDB, "migrations_test_00037_dummy_data.sql")

	// And now that we have test data inserted, we can migrate to the latest
	// version.
	// NOTE: the programmatic migration was originally run at migration
	// version 37, but was later moved to version 51. Targeting the latest
	// migration will execute the programmatic migration at version 51
	// instead of 37.
	err := db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)

	burns, err := db.QueryBurns(ctx, QueryBurnsFilters{})
	require.NoError(t, err)

	require.Len(t, burns, 5)
}

// TestMigration51BurnReplay makes sure that if the asset burn programmatic
// migration already ran for a user (originally at migration 37), the replay at
// migration 51 is a no-op and doesn't insert duplicate burns.
func TestMigration51BurnReplay(t *testing.T) {
	ctx := context.Background()

	db := NewTestDBWithVersion(t, 36)

	InsertTestdata(t, db.BaseDB, "migrations_test_00037_dummy_data.sql")

	// The test data inserts 3 burns into the database before the migration
	// is run. After the migration is run, 2 more entries will be added.
	burnsBefore, err := db.QueryBurns(ctx, QueryBurnsFilters{})
	require.NoError(t, err)
	require.Len(t, burnsBefore, 3)

	// We simulate that a user previously ran migration 37, which at the
	// time contained both the SQL and the programmatic migration. To avoid
	// mixing SQL and programmatic migrations in the same version as that is
	// no longer allowed by the migrate dependency, we first run only the
	// SQL migrations up to version 37, then execute the programmatic
	// migration manually.
	err = db.ExecuteMigrations(TargetVersion(OldInsertAssetBurnsMigr))
	require.NoError(t, err)

	// Manually execute the programmatic migration, which was initially run
	// at migration version 37 (post the SQL migration).
	txDb := NewTransactionExecutor(
		db, func(tx *sql.Tx) sqlc.Querier { return db.WithTx(tx) },
	)
	err = txDb.ExecTx(
		ctx, &AssetStoreTxOptions{},
		func(q sqlc.Querier) error {
			return insertAssetBurns(ctx, q)
		},
	)
	require.NoError(t, err)

	// Since the migration was insertAssetBurns programmatic migration was
	// run for version 37, the database should now contain 5 entries.
	burnsAfterFirstMigration, err := db.QueryBurns(ctx, QueryBurnsFilters{})
	require.NoError(t, err)
	require.Len(t, burnsAfterFirstMigration, 5)

	normalizeBurns := func(burns []sqlc.QueryBurnsRow) []string {
		result := make([]string, 0, len(burns))

		for _, burn := range burns {
			result = append(result, fmt.Sprintf("%x:%x:%x:%d",
				burn.AnchorTxid, burn.AssetID, burn.GroupKey,
				burn.Amount))
		}

		sort.Strings(result)

		return result
	}

	// Execute the rest of the migrations, which will trigger the migration
	// version 51 programmatic migration.
	err = db.ExecuteMigrations(TargetVersion(Migration51InsertAssetBurns),
		WithProgrammaticMigrations(
			makeProgrammaticMigrations(
				db, programmaticMigrations, true,
			),
		),
	)
	require.NoError(t, err)

	burnsAfter, err := db.QueryBurns(ctx, QueryBurnsFilters{})
	require.NoError(t, err)

	// Despite that the programmatic migration in migration version 51 was
	// executed once more, the asset burns persisted in the database should
	// not have changed.
	require.Equal(
		t, normalizeBurns(burnsAfterFirstMigration),
		normalizeBurns(burnsAfter),
	)
}

// TestMigration53Roundtrip tests that migration 53 (peer-accepted buy) can be
// applied, reverted, and re-applied without errors. It also verifies that the
// down migration correctly deletes peer-accepted buy rows while preserving
// sale and purchase policies.
func TestMigration53Roundtrip(t *testing.T) {
	ctx := context.Background()

	// Start at version 52 (just before our migration).
	db := NewTestDBWithVersion(t, 52)

	// Insert a sale policy at version 52.
	//nolint:lll
	_, err := db.ExecContext(ctx, transformByteLiterals(t, db.BaseDB, `
		INSERT INTO rfq_policies (
			policy_type, scid, rfq_id, peer, asset_id,
			rate_coefficient, rate_scale, expiry, agreed_at
		) VALUES (
			'RFQ_POLICY_TYPE_SALE', 100,
			X'0101010101010101010101010101010101010101010101010101010101010101',
			X'020202020202020202020202020202020202020202020202020202020202020202',
			X'0303030303030303030303030303030303030303030303030303030303030303',
			X'01', 0, 9999999999, 1700000000
		)
	`))
	require.NoError(t, err)

	// Migrate UP to version 53.
	err = db.ExecuteMigrations(
		TargetVersion(53), WithLatestVersion(53),
	)
	require.NoError(t, err)

	//nolint:lll
	_, err = db.ExecContext(ctx, transformByteLiterals(t, db.BaseDB, `
		INSERT INTO rfq_policies (
			policy_type, scid, rfq_id, peer, asset_id,
			rate_coefficient, rate_scale, expiry, agreed_at
		) VALUES (
			'RFQ_POLICY_TYPE_PEER_ACCEPTED_BUY', 200,
			X'0404040404040404040404040404040404040404040404040404040404040404',
			X'050505050505050505050505050505050505050505050505050505050505050505',
			X'0606060606060606060606060606060606060606060606060606060606060606',
			X'01', 0, 9999999999, 1700000000
		)
	`))
	require.NoError(t, err)

	// Verify both rows exist.
	var count int
	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM rfq_policies
	`).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 2, count)

	// Migrate DOWN to version 52.
	err = db.ExecuteMigrations(TargetVersion(52))
	require.NoError(t, err)

	// The peer-accepted buy row should have been deleted by the
	// down migration. Only the sale row should remain.
	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM rfq_policies
	`).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 1, count)

	var policyType string
	err = db.QueryRowContext(ctx, `
		SELECT policy_type FROM rfq_policies LIMIT 1
	`).Scan(&policyType)
	require.NoError(t, err)
	require.Equal(t, "RFQ_POLICY_TYPE_SALE", policyType)

	// Migrate UP again to version 53.
	err = db.ExecuteMigrations(
		TargetVersion(53), WithLatestVersion(53),
	)
	require.NoError(t, err)

	// The sale row should still be intact.
	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM rfq_policies
	`).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 1, count)

	//nolint:lll
	_, err = db.ExecContext(ctx, transformByteLiterals(t, db.BaseDB, `
		INSERT INTO rfq_policies (
			policy_type, scid, rfq_id, peer, asset_id,
			rate_coefficient, rate_scale, expiry, agreed_at
		) VALUES (
			'RFQ_POLICY_TYPE_PEER_ACCEPTED_BUY', 300,
			X'0707070707070707070707070707070707070707070707070707070707070707',
			X'080808080808080808080808080808080808080808080808080808080808080808',
			X'0909090909090909090909090909090909090909090909090909090909090909',
			X'01', 0, 9999999999, 1700000000
		)
	`))
	require.NoError(t, err)
}

// TestDirtySqliteVersion tests that if a migration fails and leaves an Sqlite
// database backend in a dirty state, any attempts of re-executing migrations on
// the db (i.e. restart tapd), will fail with an error indicating that the
// database is in a dirty state. This is regardless of whether the failing
// migration is the targeted migration or an intermediate migration.
//
// NOTE: This test defines custom programmatic migrations for version 50 & 51,
// with the resetVersionOnError flag set to false, simulating that the
// programmatic migrations at those version errors, leaving the DB in a
// dirty state.
func TestDirtySqliteVersion(t *testing.T) {
	var (
		err       error
		testError = errors.New("test error")

		// testProgrammaticMigrations1 is a map that will trigger a
		// programmatic for migration 50 which always returns an
		// error. This is used to simulate an intermediate migration
		// that fails and leaves the db in a dirty state.
		testProgrammaticMigrations1 = map[uint]programmaticMigration{
			Migration50ScriptKeyType: func(ctx context.Context,
				q sqlc.Querier) error {

				return testError
			},
		}

		// testProgrammaticMigrations2 is a map that will trigger a
		// migration callback for the targeted migration (i.e. latest)
		// which always returns an error. This is used to simulate that
		// the latest migration fails and leaves the db in a dirty
		// state.
		testProgrammaticMigrations2 = map[uint]programmaticMigration{
			Migration51InsertAssetBurns: func(ctx context.Context,
				q sqlc.Querier) error {

				return testError
			},
		}
	)

	// First, we'll test that intermediate migration that fails and leaves
	// the db in a dirty state is detected on subsequent migration attempts.
	// Note that this test only targets Sqlite database backends, and
	// therefore we create a new Sqlite test db for this.
	db1 := NewTestSqliteDBWithVersion(t, 1)

	// As intend that the failing migration version should be an
	// intermediate migration, we use the testProgrammaticMigrations1 when
	// executing the migration. Note that we use the `backupAndMigrate` func
	// as the MigrationTarget, to simulate what is used in production for
	// Sqlite database backends. As set the migration version 51 as the
	// latest migration version, that version will be targeted.
	err = db1.ExecuteMigrations(db1.backupAndMigrate,
		WithProgrammaticMigrations(
			makeProgrammaticMigrations(
				db1, testProgrammaticMigrations1, false,
			),
		),
		WithLatestVersion(Migration51InsertAssetBurns),
	)
	require.ErrorIs(t, err, testError)

	// If we now attempt to execute migrations again, it should fail with an
	// error indicating that the db is in a dirty state.
	err = db1.ExecuteMigrations(db1.backupAndMigrate,
		WithProgrammaticMigrations(
			makeProgrammaticMigrations(
				db1, testProgrammaticMigrations1, false,
			),
		),
		WithLatestVersion(Migration51InsertAssetBurns),
	)
	require.ErrorContains(t, err, "database is in a dirty state")

	// Next, we'll test that if the **latest** migration fails and leaves
	// the db in a dirty state, that this is also detected on subsequent
	// migration attempts.
	db2 := NewTestSqliteDBWithVersion(t, 1)

	// As we intend that the failing migration version should be the latest
	// migration, we now use the testProgrammaticMigrations2 when executing
	// the migration.
	// Note that we're targeting the same version that the programmatic
	// migration is defined for, i.e. and is therefore the latest version.
	err = db2.ExecuteMigrations(db2.backupAndMigrate,
		WithProgrammaticMigrations(
			makeProgrammaticMigrations(
				db2, testProgrammaticMigrations2, false,
			),
		),
		WithLatestVersion(Migration51InsertAssetBurns),
	)
	require.ErrorIs(t, err, testError)

	// If we now attempt to execute migrations again, it should fail with an
	// error indicating that the db is in a dirty state.
	err = db2.ExecuteMigrations(db2.backupAndMigrate,
		WithProgrammaticMigrations(
			makeProgrammaticMigrations(
				db2, testProgrammaticMigrations2, false,
			),
		),
		WithLatestVersion(Migration51InsertAssetBurns),
	)
	require.ErrorContains(t, err, "database is in a dirty state")
}

// TestMigration54 tests that migration 54 adds ON DELETE CASCADE to
// the federation_proof_sync_log foreign keys referencing
// universe_leaves and universe_roots.
func TestMigration54(t *testing.T) {
	ctx := context.Background()

	// Create a DB at version 53 (pre-CASCADE).
	db := NewTestDBWithVersion(t, 53)

	// Insert dummy data: a universe root, leaf, server, and two
	// federation_proof_sync_log rows referencing them.
	InsertTestdata(
		t, db.BaseDB,
		"migrations_test_00054_dummy_data.sql",
	)

	// Verify the sync log rows exist.
	var count int
	err := db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM federation_proof_sync_log
	`).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 2, count)

	// Pre-migration: deleting the universe leaf should fail due
	// to the FK constraint from federation_proof_sync_log.
	_, err = db.ExecContext(ctx, `
		DELETE FROM universe_leaves WHERE id = 1
	`)
	require.Error(t, err, "delete should fail before migration")

	// Apply migration 54.
	err = db.ExecuteMigrations(TargetLatest)
	require.NoError(t, err)

	// Verify data survived the table recreation in the
	// up-migration (CREATE new → copy → DROP old → RENAME).
	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM federation_proof_sync_log
	`).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 2, count, "sync log rows must survive "+
		"up-migration table recreation")

	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM universe_leaves
	`).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 1, count, "universe leaf must survive "+
		"up-migration table recreation")

	// Post-migration: deleting the universe leaf should CASCADE
	// and remove the sync log rows.
	_, err = db.ExecContext(ctx, `
		DELETE FROM universe_leaves WHERE id = 1
	`)
	require.NoError(t, err)

	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM federation_proof_sync_log
	`).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 0, count)

	// Verify the universe leaf is gone too.
	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM universe_leaves
	`).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 0, count)

	// Re-insert the universe leaf (the CASCADE deleted it along
	// with the sync log rows, but the parent rows survived).
	// Use a second test data file to avoid hex-literal
	// incompatibilities between SQLite and Postgres.
	InsertTestdata(
		t, db.BaseDB,
		"migrations_test_00054_re_insert_leaf.sql",
	)
	require.NoError(t, err)

	// Verify that new sync log rows can be inserted without PK
	// collisions (exercises the Postgres BIGSERIAL sequence).
	_, err = db.ExecContext(ctx, `
		INSERT INTO federation_proof_sync_log (
			status, timestamp, attempt_counter,
			sync_direction, proof_leaf_id,
			universe_root_id, servers_id
		) VALUES (
			'pending', '2024-02-01', 0,
			'push', 1, 1, 1
		)
	`)
	require.NoError(t, err)
}

// TestMigration54Down tests that reverting migration 54 removes
// the ON DELETE CASCADE constraints: deleting a universe leaf
// should fail when sync log entries reference it.
func TestMigration54Down(t *testing.T) {
	ctx := context.Background()

	// Start at latest (includes migration 54 with CASCADE).
	db := NewTestDBWithVersion(t, 54)

	// Insert test data.
	InsertTestdata(
		t, db.BaseDB,
		"migrations_test_00054_dummy_data.sql",
	)

	// Downgrade to version 53 (reverts CASCADE).
	err := db.ExecuteMigrations(TargetVersion(53))
	require.NoError(t, err)

	// Verify data survived the table recreation in the
	// down-migration.
	var count int
	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM federation_proof_sync_log
	`).Scan(&count)
	require.NoError(t, err)
	require.Equal(t, 2, count, "sync log rows must survive "+
		"down-migration table recreation")

	// Without CASCADE, deleting the leaf should fail.
	_, err = db.ExecContext(ctx, `
		DELETE FROM universe_leaves WHERE id = 1
	`)
	require.Error(t, err,
		"delete should fail after reverting CASCADE",
	)
}

// TestSequenceConsistency is a Postgres-only test that verifies every
// auto-increment sequence is consistent with its table's max ID after
// all migrations have run. This catches migrations that copy rows with
// explicit IDs (e.g. INSERT INTO new_t (id, ...) SELECT id, ... FROM
// old_t) without advancing the sequence.
func TestSequenceConsistency(t *testing.T) {
	ctx := context.Background()

	db := NewTestDBWithVersion(t, 30)

	if db.Backend() != sqlc.BackendTypePostgres {
		t.Skip("sequence consistency only applies to Postgres")
	}

	// Seed a universe_leaves row with an explicit id = 100.
	// Migration 31 will copy this row (with its explicit ID)
	// into a recreated table, which won't advance the sequence.
	InsertTestdata(
		t, db.BaseDB,
		"migrations_test_00031_dummy_data.sql",
	)

	// Reset every sequence to match its table's current max so
	// that only desyncs introduced by migrations are detected.
	_, err := db.ExecContext(ctx, `
		DO $$
		DECLARE
			r RECORD;
		BEGIN
			FOR r IN
				SELECT
					seq.relname  AS seq_name,
					tbl.relname  AS tbl_name,
					a.attname    AS col_name
				FROM pg_class seq
				JOIN pg_depend d
					ON d.objid = seq.oid
				JOIN pg_class tbl
					ON d.refobjid = tbl.oid
				JOIN pg_attribute a
					ON a.attrelid = tbl.oid
					AND a.attnum = d.refobjsubid
				WHERE seq.relkind = 'S'
				  AND d.deptype  = 'a'
			LOOP
				EXECUTE format(
					'SELECT setval(%L, COALESCE('
					  || '(SELECT MAX(%I) FROM %I),'
					  || ' 1))',
					r.seq_name, r.col_name,
					r.tbl_name
				);
			END LOOP;
		END
		$$;
	`)
	require.NoError(t, err)

	// Run all remaining migrations.
	err = db.ExecuteMigrations(TargetLatest)
	require.NoError(t, err)

	// Find all sequences owned by table columns.
	rows, err := db.QueryContext(ctx, `
		SELECT
			seq.relname  AS sequence_name,
			tbl.relname  AS table_name,
			a.attname    AS column_name
		FROM pg_class seq
		JOIN pg_depend d    ON d.objid = seq.oid
		JOIN pg_class tbl   ON d.refobjid = tbl.oid
		JOIN pg_attribute a ON a.attrelid = tbl.oid
		                   AND a.attnum = d.refobjsubid
		WHERE seq.relkind = 'S'
		  AND d.deptype = 'a'
	`)
	require.NoError(t, err)

	defer rows.Close()

	type seqInfo struct {
		seqName string
		table   string
		column  string
	}

	var sequences []seqInfo
	for rows.Next() {
		var s seqInfo
		err := rows.Scan(&s.seqName, &s.table, &s.column)
		require.NoError(t, err)
		sequences = append(sequences, s)
	}
	require.NoError(t, rows.Err())
	require.NotEmpty(t, sequences, "expected at least one sequence")

	for _, s := range sequences {
		var lastValue int64
		err := db.QueryRowContext(ctx, fmt.Sprintf(
			"SELECT last_value FROM %s", s.seqName,
		)).Scan(&lastValue)
		require.NoError(t, err)

		var maxID int64
		err = db.QueryRowContext(ctx, fmt.Sprintf(
			"SELECT COALESCE(MAX(%s), 0) FROM %s",
			s.column, s.table,
		)).Scan(&maxID)
		require.NoError(t, err)

		require.GreaterOrEqual(
			t, lastValue, maxID,
			"sequence %s on %s.%s is behind: "+
				"last_value=%d, max(%s)=%d",
			s.seqName, s.table, s.column,
			lastValue, s.column, maxID,
		)
	}
}

// TestMigration65BackfillSupplyUpdateEventKeys verifies that the
// programmatic migration at version 65 fills the event_key column for
// every supply_update_events row created before the column existed.
// Migration 64 added the column nullable; rows inserted at version 64
// (or earlier) have event_key=NULL, and the dedup invariant only kicks
// in once the backfill has run.
func TestMigration65BackfillSupplyUpdateEventKeys(t *testing.T) {
	ctx := context.Background()

	// Start at version 64: the event_key column exists, the unique
	// index exists (and tolerates multiple NULLs), but no rows have
	// been hashed yet.
	db := NewTestDBWithVersion(t, 64)

	// Insert three rows with NULL event_key. update_type_id values
	// match the rows seeded by migration 40 (0=mint, 1=burn,
	// 2=ignore). Distinct event_data so the backfilled hashes do
	// not collide.
	groupKey := make([]byte, 32)
	for i := range groupKey {
		groupKey[i] = byte(i + 1)
	}

	type seed struct {
		typeID int32
		data   []byte
	}
	seeds := []seed{
		{typeID: 0, data: []byte("event-payload-mint")},
		{typeID: 1, data: []byte("event-payload-burn")},
		{typeID: 2, data: []byte("event-payload-ignore")},
	}

	for _, s := range seeds {
		// EventKey is intentionally nil so the row mimics what a
		// legacy database holds before migration 65's backfill.
		_, err := db.InsertSupplyUpdateEvent(
			ctx, sqlc.InsertSupplyUpdateEventParams{
				GroupKey:     groupKey,
				TransitionID: sql.NullInt64{},
				UpdateTypeID: s.typeID,
				EventData:    s.data,
				EventKey:     nil,
			},
		)
		require.NoError(t, err)
	}

	// Verify event_key is NULL before the backfill.
	preRows, err := db.QueryContext(ctx, `
		SELECT update_type_id, event_data, event_key
		FROM supply_update_events
		ORDER BY update_type_id
	`)
	require.NoError(t, err)
	defer preRows.Close()
	for preRows.Next() {
		var typeID int32
		var data, key []byte
		require.NoError(t, preRows.Scan(&typeID, &data, &key))
		require.Nil(t, key, "event_key must be NULL pre-backfill")
	}
	require.NoError(t, preRows.Err())
	require.NoError(t, preRows.Close())

	// Advance to latest -- the programmatic migration at 65 runs the
	// backfill.
	err = db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)

	// After the backfill, each row's event_key must equal the
	// expected SHA-256 over (group_key || update_type_id || data).
	postRows, err := db.QueryContext(ctx, `
		SELECT update_type_id, event_data, event_key
		FROM supply_update_events
		ORDER BY update_type_id
	`)
	require.NoError(t, err)
	defer postRows.Close()

	seen := 0
	for postRows.Next() {
		var typeID int32
		var data, key []byte
		require.NoError(t, postRows.Scan(&typeID, &data, &key))

		expected := supplyUpdateEventKey(groupKey, typeID, data)
		require.Equal(t, expected, key,
			"event_key mismatch for type %d", typeID)
		require.Len(t, key, 32)
		seen++
	}
	require.NoError(t, postRows.Err())
	require.NoError(t, postRows.Close())
	require.Equal(t, len(seeds), seen)
}

// TestMigration65BackfillDedupesLegacyDuplicates simulates the legacy
// failure mode this PR closes: pre-migration databases could contain
// multiple supply_update_events rows with identical content. The
// migration 65 backfill must drop the duplicates rather than fail on
// the unique index added in migration 64.
func TestMigration65BackfillDedupesLegacyDuplicates(t *testing.T) {
	ctx := context.Background()

	db := NewTestDBWithVersion(t, 64)

	groupKey := bytes.Repeat([]byte{0x42}, 32)
	payload := []byte("event-payload-duplicate")

	// Insert the same logical event three times. NULL event_key is
	// distinct from NULL under both backends, so all three rows
	// land without tripping the unique index.
	for i := 0; i < 3; i++ {
		_, err := db.InsertSupplyUpdateEvent(
			ctx, sqlc.InsertSupplyUpdateEventParams{
				GroupKey:     groupKey,
				TransitionID: sql.NullInt64{},
				UpdateTypeID: 0,
				EventData:    payload,
				EventKey:     nil,
			},
		)
		require.NoError(t, err)
	}

	var preCount int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM supply_update_events
	`).Scan(&preCount))
	require.Equal(t, 3, preCount)

	// Run the backfill. The unique index added in migration 64
	// would reject the naive UPDATE for the second and third
	// rows; the backfill must dedupe before writing.
	err := db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)

	// Exactly one row should survive, and its event_key should
	// match the hash of the duplicated content. MAX(bytea) is not
	// defined in Postgres, so fetch count and key separately.
	var postCount int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM supply_update_events
	`).Scan(&postCount))
	require.Equal(t, 1, postCount)

	var survivingKey []byte
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM supply_update_events
	`).Scan(&postCount))
	require.Equal(t, 1, postCount)

	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT event_key FROM supply_update_events LIMIT 1
	`).Scan(&survivingKey))
	require.Equal(t,
		supplyUpdateEventKey(groupKey, 0, payload),
		survivingKey,
	)
}

// TestMigration65BackfillPrefersAttachedDuplicate verifies that when
// legacy duplicates split between a row attached to a finalized
// transition and a dangling row, the backfill preserves the attached
// row. Otherwise a finalized transition could be left without the
// events it depends on.
func TestMigration65BackfillPrefersAttachedDuplicate(t *testing.T) {
	ctx := context.Background()

	db := NewTestDBWithVersion(t, 64)

	groupKey := bytes.Repeat([]byte{0x24}, 32)
	payload := []byte("event-payload-attached-vs-dangling")

	// Seed the state machine and a finalized transition so an
	// event row can carry a non-null transition_id.
	_, err := db.ExecContext(ctx, transformByteLiterals(
		t, db.BaseDB, fmt.Sprintf(`
		INSERT INTO supply_commit_state_machines (
			group_key, current_state_id
		) VALUES (X'%x', 1)
		`, groupKey),
	))
	require.NoError(t, err)

	var transitionID int64
	if db.Backend() == sqlc.BackendTypeSqlite {
		res, err := db.ExecContext(ctx, transformByteLiterals(
			t, db.BaseDB, fmt.Sprintf(`
			INSERT INTO supply_commit_transitions (
				state_machine_group_key, finalized, frozen,
				creation_time
			) VALUES (X'%x', 1, 0, 0)
			`, groupKey),
		))
		require.NoError(t, err)
		transitionID, err = res.LastInsertId()
		require.NoError(t, err)
	} else {
		err := db.QueryRowContext(ctx, fmt.Sprintf(`
			INSERT INTO supply_commit_transitions (
				state_machine_group_key, finalized, frozen,
				creation_time
			) VALUES (decode('%x', 'hex'), TRUE, FALSE, 0)
			RETURNING transition_id
			`, groupKey),
		).Scan(&transitionID)
		require.NoError(t, err)
	}

	// Insert the dangling row FIRST (lower event_id). Under the
	// naive ORDER BY event_id ASC the dangling row would win and
	// the attached row would be deleted. The migration's ORDER BY
	// puts attached rows first regardless of event_id, so the
	// attached row survives.
	_, err = db.InsertSupplyUpdateEvent(
		ctx, sqlc.InsertSupplyUpdateEventParams{
			GroupKey:     groupKey,
			TransitionID: sql.NullInt64{},
			UpdateTypeID: 0,
			EventData:    payload,
			EventKey:     nil,
		},
	)
	require.NoError(t, err)

	_, err = db.InsertSupplyUpdateEvent(
		ctx, sqlc.InsertSupplyUpdateEventParams{
			GroupKey: groupKey,
			TransitionID: sql.NullInt64{
				Int64: transitionID,
				Valid: true,
			},
			UpdateTypeID: 0,
			EventData:    payload,
			EventKey:     nil,
		},
	)
	require.NoError(t, err)

	err = db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)

	// The row still in the table must be the attached one.
	var (
		postCount         int
		survivingAttached sql.NullInt64
	)
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM supply_update_events
	`).Scan(&postCount))
	require.Equal(t, 1, postCount)

	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT transition_id FROM supply_update_events LIMIT 1
	`).Scan(&survivingAttached))
	require.True(t, survivingAttached.Valid,
		"backfill kept dangling row instead of attached row")
	require.Equal(t, transitionID, survivingAttached.Int64)
}

// TestMigration65BackfillHealsEmptiedPendingTransition covers the
// duplicate shape a legacy double-count bug leaves behind: event E1
// attached to a finalized transition T1, and a byte-identical E2
// attached to a still-pending transition T2 (created when a restarted
// minter re-fired the same event). The dedup keeps E1 -- the finalized
// side must not lose the row it depends on -- which empties T2. An
// empty pending transition would freeze on the next tick and broadcast
// a supply commitment that commits nothing, so the backfill must
// delete it and reset the state machine to DefaultState.
func TestMigration65BackfillHealsEmptiedPendingTransition(t *testing.T) {
	ctx := context.Background()

	db := NewTestDBWithVersion(t, 64)

	groupKey := bytes.Repeat([]byte{0x33}, 32)
	payload := []byte("event-payload-refired-after-finalize")

	// State machine parked in UpdatesPendingState (id 1), as it would
	// be right after the re-fire created the duplicate.
	_, err := db.ExecContext(ctx, transformByteLiterals(
		t, db.BaseDB, fmt.Sprintf(`
		INSERT INTO supply_commit_state_machines (
			group_key, current_state_id
		) VALUES (X'%x', 1)
		`, groupKey),
	))
	require.NoError(t, err)

	insertTransition := func(finalized bool) int64 {
		var transitionID int64
		if db.Backend() == sqlc.BackendTypeSqlite {
			res, err := db.ExecContext(ctx, transformByteLiterals(
				t, db.BaseDB, fmt.Sprintf(`
				INSERT INTO supply_commit_transitions (
					state_machine_group_key, finalized,
					frozen, creation_time
				) VALUES (X'%x', %t, 0, 0)
				`, groupKey, finalized),
			))
			require.NoError(t, err)
			transitionID, err = res.LastInsertId()
			require.NoError(t, err)
		} else {
			err := db.QueryRowContext(ctx, fmt.Sprintf(`
				INSERT INTO supply_commit_transitions (
					state_machine_group_key, finalized,
					frozen, creation_time
				) VALUES (decode('%x', 'hex'), %t, FALSE, 0)
				RETURNING transition_id
				`, groupKey, finalized),
			).Scan(&transitionID)
			require.NoError(t, err)
		}

		return transitionID
	}

	finalizedID := insertTransition(true)
	pendingID := insertTransition(false)

	insertEvent := func(transitionID int64) {
		_, err := db.InsertSupplyUpdateEvent(
			ctx, sqlc.InsertSupplyUpdateEventParams{
				GroupKey: groupKey,
				TransitionID: sql.NullInt64{
					Int64: transitionID,
					Valid: true,
				},
				UpdateTypeID: 0,
				EventData:    payload,
				EventKey:     nil,
			},
		)
		require.NoError(t, err)
	}

	// E1 on the finalized transition first (lower event_id), then the
	// duplicate E2 on the pending one -- the order the legacy bug
	// produces.
	insertEvent(finalizedID)
	insertEvent(pendingID)

	err = db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)

	// The finalized transition keeps its event.
	var survivorTransition sql.NullInt64
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT transition_id FROM supply_update_events
	`).Scan(&survivorTransition))
	require.True(t, survivorTransition.Valid)
	require.Equal(t, finalizedID, survivorTransition.Int64)

	// The emptied pending transition is gone entirely.
	var pendingCount int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM supply_commit_transitions
		WHERE finalized = FALSE
	`).Scan(&pendingCount))
	require.Equal(t, 0, pendingCount)

	// And the state machine is parked back in DefaultState, ready to
	// accept genuinely new updates.
	var currentStateID int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT current_state_id FROM supply_commit_state_machines
	`).Scan(&currentStateID))
	require.Equal(t, 0, currentStateID)
}

// TestMigration65BackfillPrefersFinalizedDuplicate pins the backfill's
// preference for finalized transitions structurally rather than as an
// accident of insertion order: the duplicate attached to the pending
// transition is inserted FIRST (lower event_id), so a backfill that
// ordered attached rows by event_id alone would keep the pending row
// and strip the finalized transition of the event it depends on.
func TestMigration65BackfillPrefersFinalizedDuplicate(t *testing.T) {
	ctx := context.Background()

	db := NewTestDBWithVersion(t, 64)

	groupKey := bytes.Repeat([]byte{0x55}, 32)
	payload := []byte("event-payload-pending-precedes-finalized")

	_, err := db.ExecContext(ctx, transformByteLiterals(
		t, db.BaseDB, fmt.Sprintf(`
		INSERT INTO supply_commit_state_machines (
			group_key, current_state_id
		) VALUES (X'%x', 1)
		`, groupKey),
	))
	require.NoError(t, err)

	insertTransition := func(finalized bool) int64 {
		var transitionID int64
		if db.Backend() == sqlc.BackendTypeSqlite {
			res, err := db.ExecContext(ctx, transformByteLiterals(
				t, db.BaseDB, fmt.Sprintf(`
				INSERT INTO supply_commit_transitions (
					state_machine_group_key, finalized,
					frozen, creation_time
				) VALUES (X'%x', %t, 0, 0)
				`, groupKey, finalized),
			))
			require.NoError(t, err)
			transitionID, err = res.LastInsertId()
			require.NoError(t, err)
		} else {
			err := db.QueryRowContext(ctx, fmt.Sprintf(`
				INSERT INTO supply_commit_transitions (
					state_machine_group_key, finalized,
					frozen, creation_time
				) VALUES (decode('%x', 'hex'), %t, FALSE, 0)
				RETURNING transition_id
				`, groupKey, finalized),
			).Scan(&transitionID)
			require.NoError(t, err)
		}

		return transitionID
	}

	finalizedID := insertTransition(true)
	pendingID := insertTransition(false)

	insertEvent := func(transitionID int64) {
		_, err := db.InsertSupplyUpdateEvent(
			ctx, sqlc.InsertSupplyUpdateEventParams{
				GroupKey: groupKey,
				TransitionID: sql.NullInt64{
					Int64: transitionID,
					Valid: true,
				},
				UpdateTypeID: 0,
				EventData:    payload,
				EventKey:     nil,
			},
		)
		require.NoError(t, err)
	}

	// Pending row first: it gets the lower event_id, so only the
	// explicit finalized-first ordering can save the finalized row.
	insertEvent(pendingID)
	insertEvent(finalizedID)

	err = db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)

	// The finalized transition keeps its event despite the higher
	// event_id, and the emptied pending transition is healed away.
	var survivorTransition sql.NullInt64
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT transition_id FROM supply_update_events
	`).Scan(&survivorTransition))
	require.True(t, survivorTransition.Valid)
	require.Equal(t, finalizedID, survivorTransition.Int64)

	var pendingCount int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM supply_commit_transitions
		WHERE finalized = FALSE
	`).Scan(&pendingCount))
	require.Equal(t, 0, pendingCount)
}

// TestMigration65BackfillPagesLargeTables seeds more rows than the
// backfill's page size (32) so the loop must take several passes, with
// each duplicate landing in a later page than its original. This pins
// the two paging invariants: refetching the first page after each pass
// still visits every row exactly once, and the seen-hash dedup spans
// page boundaries.
func TestMigration65BackfillPagesLargeTables(t *testing.T) {
	ctx := context.Background()

	db := NewTestDBWithVersion(t, 64)

	groupKey := bytes.Repeat([]byte{0x66}, 32)

	// 48 distinct payloads inserted twice, originals first and then
	// all duplicates: every original/duplicate pair straddles at
	// least one page boundary.
	const numDistinct = 48
	payload := func(i int) []byte {
		return fmt.Appendf(nil, "event-payload-paged-%03d", i)
	}

	insertEvent := func(data []byte) {
		_, err := db.InsertSupplyUpdateEvent(
			ctx, sqlc.InsertSupplyUpdateEventParams{
				GroupKey:     groupKey,
				TransitionID: sql.NullInt64{},
				UpdateTypeID: 0,
				EventData:    data,
				EventKey:     nil,
			},
		)
		require.NoError(t, err)
	}

	for i := range numDistinct {
		insertEvent(payload(i))
	}
	for i := range numDistinct {
		insertEvent(payload(i))
	}

	err := db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)

	// One row per distinct payload survives, each carrying the
	// expected content hash.
	var postCount int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM supply_update_events
	`).Scan(&postCount))
	require.Equal(t, numDistinct, postCount)

	var nullKeys int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM supply_update_events
		WHERE event_key IS NULL
	`).Scan(&nullKeys))
	require.Equal(t, 0, nullKeys)

	rows, err := db.QueryContext(ctx, `
		SELECT event_data, event_key FROM supply_update_events
	`)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var data, key []byte
		require.NoError(t, rows.Scan(&data, &key))
		require.Equal(
			t, supplyUpdateEventKey(groupKey, 0, data), key,
		)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
}

// seedLegacyAssets temporarily supplies the column the current writer
// expects. Drop it before upgrading to reproduce the pre-77 data loss.
func seedLegacyAssets(t *testing.T, db *BaseDB, seed func()) {
	t.Helper()

	_, err := db.Exec(
		"ALTER TABLE assets ADD COLUMN unknown_odd_types BYTEA",
	)
	require.NoError(t, err)
	seed()
	_, err = db.Exec("ALTER TABLE assets DROP COLUMN unknown_odd_types")
	require.NoError(t, err)
}

// TestMigration72BackfillsProofProvenance exercises the real upgrade boundary:
// migration 71 has created an empty reverse index, a legacy/raw write leaves
// its row unindexed, and migration 72 derives the index before startup.
func TestMigration72BackfillsProofProvenance(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := NewTestDBWithVersion(t, 71)
	seedLegacyAssets(t, db.BaseDB, func() {
		_, assetStore := newAssetStoreFromDB(db.BaseDB)

		assetGen := newAssetGenerator(t, 1, 1)
		assetGen.genAssets(t, assetStore, []assetDesc{{
			assetGen:    assetGen.assetGens[0],
			anchorPoint: assetGen.anchorPoints[0],
			amt:         10,
		}})
	})

	var (
		assetID int64
		blob    []byte
	)
	err := db.QueryRowContext(
		ctx, "SELECT asset_id, proof_file FROM asset_proofs LIMIT 1",
	).Scan(&assetID, &blob)
	require.NoError(t, err)

	// Mimic a proof written by a pre-index binary after migration 71's
	// schema exists but before its provenance has been derived.
	require.NoError(t, db.UpsertAssetProofByID(ctx, ProofUpdateByID{
		AssetID:   assetID,
		ProofFile: blob,
	}))
	unindexed, err := db.FetchUnindexedAssetProofs(
		ctx, sqlc.FetchUnindexedAssetProofsParams{RowLimit: 10},
	)
	require.NoError(t, err)
	require.Len(t, unindexed, 1)

	err = db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)

	unindexed, err = db.FetchUnindexedAssetProofs(
		ctx, sqlc.FetchUnindexedAssetProofsParams{RowLimit: 10},
	)
	require.NoError(t, err)
	require.Empty(t, unindexed)

	var anchorCount int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM asset_proof_anchors
	`).Scan(&anchorCount))
	require.Positive(t, anchorCount)
}

// TestMigration72SkipsUndecodableProofs tests that migration 72 leaves a
// legacy proof blob it can't decode unindexed, and still indexes the blobs
// that follow it.
func TestMigration72SkipsUndecodableProofs(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := NewTestDBWithVersion(t, 71)
	seedLegacyAssets(t, db.BaseDB, func() {
		_, assetStore := newAssetStoreFromDB(db.BaseDB)

		assetGen := newAssetGenerator(t, 2, 1)
		assetGen.genAssets(t, assetStore, []assetDesc{{
			assetGen:    assetGen.assetGens[0],
			anchorPoint: assetGen.anchorPoints[0],
			amt:         10,
		}, {
			assetGen:    assetGen.assetGens[1],
			anchorPoint: assetGen.anchorPoints[1],
			amt:         10,
		}})
	})

	type storedProof struct {
		proofID int64
		assetID int64
		blob    []byte
	}
	rows, err := db.QueryContext(ctx, `
		SELECT proof_id, asset_id, proof_file
		FROM asset_proofs
		ORDER BY proof_id
	`)
	require.NoError(t, err)
	defer rows.Close()

	var stored []storedProof
	for rows.Next() {
		var p storedProof
		require.NoError(t, rows.Scan(&p.proofID, &p.assetID, &p.blob))
		stored = append(stored, p)
	}
	require.NoError(t, rows.Err())
	require.Len(t, stored, 2)

	// Mimic two proofs written by a pre-index binary, the first of which
	// is truncated, over the empty index migration 71 creates.
	_, err = db.ExecContext(ctx, "DELETE FROM asset_proof_anchors")
	require.NoError(t, err)

	bad, good := stored[0], stored[1]
	require.NoError(t, db.UpsertAssetProofByID(ctx, ProofUpdateByID{
		AssetID:   bad.assetID,
		ProofFile: bad.blob[:len(bad.blob)/2],
	}))
	require.NoError(t, db.UpsertAssetProofByID(ctx, ProofUpdateByID{
		AssetID:   good.assetID,
		ProofFile: good.blob,
	}))

	err = db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)

	unindexed, err := db.FetchUnindexedAssetProofs(
		ctx, sqlc.FetchUnindexedAssetProofsParams{RowLimit: 10},
	)
	require.NoError(t, err)
	require.Len(t, unindexed, 1)
	require.Equal(t, bad.proofID, unindexed[0].ProofID)

	anchorCount := func(proofID int64) int {
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM asset_proof_anchors
			WHERE proof_id = $1
		`, proofID).Scan(&count))

		return count
	}
	require.Zero(t, anchorCount(bad.proofID))
	require.Positive(t, anchorCount(good.proofID))
}

// TestMigration61CancelsDuplicatePreBroadcastBatches verifies that the
// legacy-DB self-heal step in migration 61 preserves the most recent
// pre-broadcast batch and cancels the rest before the partial unique
// index is applied. Without the self-heal, a database that already
// held duplicate rows in {Pending, Frozen} would fail the migration
// with a raw unique-index error and force a manual repair step. Two
// of the seeded rows share the most recent creation time, so the
// survivor is decided by the raw-batch-key tie-break in the
// migration's ORDER BY.
func TestMigration61CancelsDuplicatePreBroadcastBatches(t *testing.T) {
	ctx := context.Background()

	// Start at version 60: the singleton index does not yet exist,
	// so we can seed the DB with several pre-broadcast rows to
	// simulate the legacy failure mode.
	db := NewTestDBWithVersion(t, 60)

	// Seed four internal_keys and four asset_minting_batches rows:
	// two Pending (state=0) with distinct creation times and two
	// Frozen (state=1) sharing the most recent creation time. Of
	// the latter pair, the one with the greater raw batch key must
	// be the preserved row after migration 61 runs, per the
	// tie-break.
	type seed struct {
		batchID     int
		keyBytes    string
		state       int
		createdUnix int64
	}
	seeds := []seed{
		{
			batchID:  1,
			keyBytes: "02" + strings.Repeat("01", 32),
			state:    0, // BatchStatePending
			// oldest
			createdUnix: 1_000_000_000,
		},
		{
			batchID:  2,
			keyBytes: "02" + strings.Repeat("02", 32),
			state:    0, // BatchStatePending
			// middle
			createdUnix: 1_000_000_050,
		},
		{
			batchID:  3,
			keyBytes: "02" + strings.Repeat("03", 32),
			state:    1, // BatchStateFrozen
			// most recent, but loses the tie-break: its
			// raw key is below batch 4's
			createdUnix: 1_000_000_100,
		},
		{
			batchID:  4,
			keyBytes: "03" + strings.Repeat("03", 32),
			state:    1, // BatchStateFrozen
			// most recent, wins the tie-break on raw key
			// -- must be preserved
			createdUnix: 1_000_000_100,
		},
	}

	insertBatch := `
		INSERT INTO asset_minting_batches (
			batch_id, batch_state, height_hint,
			creation_time_unix
		) VALUES ($1, $2, 0, $3)
	`
	if db.Backend() == sqlc.BackendTypeSqlite {
		insertBatch = `
		INSERT INTO asset_minting_batches (
			batch_id, batch_state, height_hint,
			creation_time_unix
		) VALUES (?, ?, 0, ?)
		`
	}

	for _, s := range seeds {
		_, err := db.ExecContext(ctx, transformByteLiterals(
			t, db.BaseDB, fmt.Sprintf(`
			INSERT INTO internal_keys (
				key_id, raw_key, key_family, key_index
			) VALUES (%d, X'%s', 0, %d)
			`, s.batchID, s.keyBytes, s.batchID),
		))
		require.NoError(t, err)

		_, err = db.ExecContext(
			ctx, insertBatch, s.batchID, s.state,
			time.Unix(s.createdUnix, 0).UTC(),
		)
		require.NoError(t, err)
	}

	// Migrate to latest -- the self-heal in 61 runs before the
	// index creation, so the migration must succeed.
	err := db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)

	// The single remaining pre-broadcast row must be batch_id=4
	// (Frozen, most recent, greater raw key), and it must retain
	// its original batch_state so the planter can resume it.
	var (
		preCount    int
		survivingID int
		survivingSt int
	)
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM asset_minting_batches
		WHERE batch_state IN (0, 1)
	`).Scan(&preCount))
	require.Equal(t, 1, preCount)

	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT batch_id, batch_state
		FROM asset_minting_batches
		WHERE batch_state IN (0, 1)
	`).Scan(&survivingID, &survivingSt))
	require.Equal(t, 4, survivingID)
	require.Equal(t, 1, survivingSt)

	// The three other rows must have moved to
	// BatchStateSeedlingCancelled = 6.
	var cancelledCount int
	require.NoError(t, db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM asset_minting_batches
		WHERE batch_state = 6
	`).Scan(&cancelledCount))
	require.Equal(t, 3, cancelledCount)
}

// TestMigration67UniverseStatsFromLeaves tests that the universe stats view
// starts reporting the number of leaves held rather than the number of
// NEW_PROOF events logged, and that it does so for a database that already
// accumulated duplicate events. It also checks that supply commitment
// sub-tree leaves, which live in the same table, stay excluded.
func TestMigration67UniverseStatsFromLeaves(t *testing.T) {
	ctx := context.Background()

	// Start just before the migration under test.
	db := NewTestDBWithVersion(t, 66)

	// Build a universe holding two leaves, with the NEW_PROOF event log
	// inflated to five entries the way a pre-fix node's would be, plus a
	// burn sub-tree root with a leaf of its own.
	_, err := db.ExecContext(ctx, transformByteLiterals(t, db.BaseDB, `
	  INSERT INTO mssmt_nodes (
	      hash_key, l_hash_key, r_hash_key, key, value, sum, namespace
	  ) VALUES (
	    X'2222222222222222222222222222222222222222222222222222222222222222',
	    NULL, NULL, X'00', X'00', 0, 'ns_issuance'
	  ), (
	    X'3333333333333333333333333333333333333333333333333333333333333333',
	    NULL, NULL, X'00', X'00', 0, 'ns_burn'
	  );

	  INSERT INTO mssmt_roots (namespace, root_hash) VALUES (
	    'ns_issuance',
	    X'2222222222222222222222222222222222222222222222222222222222222222'
	  ), (
	    'ns_burn',
	    X'3333333333333333333333333333333333333333333333333333333333333333'
	  );

	  INSERT INTO genesis_points (genesis_id, prev_out)
	  VALUES (1, X'0011');

	  INSERT INTO genesis_assets (
	      gen_asset_id, asset_id, asset_tag, output_index, asset_type,
	      genesis_point_id
	  ) VALUES (
	    1,
	    X'4444444444444444444444444444444444444444444444444444444444444444',
	    'stats-asset', 0, 0, 1
	  );

	  INSERT INTO universe_roots (
	      id, namespace_root, asset_id, group_key, proof_type
	  ) VALUES (
	    1, 'ns_issuance',
	    X'4444444444444444444444444444444444444444444444444444444444444444',
	    NULL, 'issuance'
	  ), (
	    2, 'ns_burn',
	    X'4444444444444444444444444444444444444444444444444444444444444444',
	    NULL, 'burn'
	  );

	  INSERT INTO universe_leaves (
	      id, asset_genesis_id, minting_point, script_key_bytes,
	      universe_root_id, leaf_node_key, leaf_node_namespace
	  ) VALUES
(1, 1, X'0011',
X'0101010101010101010101010101010101010101010101010101010101010101',
1, X'aa', 'ns_issuance'),
(2, 1, X'0011',
X'0202020202020202020202020202020202020202020202020202020202020202',
1, X'bb', 'ns_issuance'),
(3, 1, X'0011',
X'0303030303030303030303030303030303030303030303030303030303030303',
2, X'cc', 'ns_burn');

	  INSERT INTO universe_events (
	      event_id, event_type, universe_root_id, event_time,
	      event_timestamp
	  ) VALUES
	    (1, 'NEW_PROOF', 1, '2024-01-01 00:00:00', 1704067200),
	    (2, 'NEW_PROOF', 1, '2024-01-01 00:00:00', 1704067200),
	    (3, 'NEW_PROOF', 1, '2024-01-01 00:00:00', 1704067200),
	    (4, 'NEW_PROOF', 1, '2024-01-01 00:00:00', 1704067200),
	    (5, 'NEW_PROOF', 1, '2024-01-01 00:00:00', 1704067200),
	    (6, 'SYNC', 1, '2024-01-01 00:00:00', 1704067200),
	    (7, 'SYNC', 1, '2024-01-01 00:00:00', 1704067200);
	`))
	require.NoError(t, err)

	// Before the migration the view counts the five event rows.
	var preProofs, preSyncs int64
	err = db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(total_asset_proofs), 0),
		       COALESCE(SUM(total_asset_syncs), 0)
		FROM universe_stats
	`).Scan(&preProofs, &preSyncs)
	require.NoError(t, err)
	require.EqualValues(t, 5, preProofs)
	require.EqualValues(t, 2, preSyncs)

	// Migrate.
	require.NoError(t, db.ExecuteMigrations(TargetLatest))

	// The proof count now reflects the two leaves we actually hold. The
	// burn sub-tree leaf is not counted, and the sync count is untouched.
	var postProofs, postSyncs int64
	err = db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(total_asset_proofs), 0),
		       COALESCE(SUM(total_asset_syncs), 0)
		FROM universe_stats
	`).Scan(&postProofs, &postSyncs)
	require.NoError(t, err)
	require.EqualValues(t, 2, postProofs)
	require.EqualValues(t, 2, postSyncs)

	// The event rows are left alone: QueryAssetStatsPerDay still reads
	// them, so the migration must not delete history.
	var events int64
	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM universe_events
		WHERE event_type = 'NEW_PROOF'
	`).Scan(&events)
	require.NoError(t, err)
	require.EqualValues(t, 5, events)

	// The burn root is absent from the view entirely, as before: it has no
	// sync events and its leaves aren't counted.
	var burnRows int64
	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM universe_stats WHERE proof_type = 'burn'
	`).Scan(&burnRows)
	require.NoError(t, err)
	require.Zero(t, burnRows)

	// Downgrading restores the event-derived count, so an operator rolling
	// back to an older tapd gets the view that release expects.
	require.NoError(t, db.ExecuteMigrations(TargetVersion(66)))

	err = db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(total_asset_proofs), 0),
		       COALESCE(SUM(total_asset_syncs), 0)
		FROM universe_stats
	`).Scan(&preProofs, &preSyncs)
	require.NoError(t, err)
	require.EqualValues(t, 5, preProofs)
	require.EqualValues(t, 2, preSyncs)
}

// TestMigration73DropsOrphanedMailboxClaims makes sure that migration 73
// drops the mailbox outpoint claims whose message row was deleted, and keeps
// those that still have one.
func TestMigration73DropsOrphanedMailboxClaims(t *testing.T) {
	ctx := context.Background()

	db := NewTestDBWithVersion(t, 72)

	// Two claimed outpoints, of which only the first still has its
	// message.
	_, err := db.ExecContext(ctx, transformByteLiterals(t, db.BaseDB, `
	  INSERT INTO tx_proof_claimed_outpoints (
	      outpoint, block_hash, block_height, internal_key
	  ) VALUES (
	    X'01', X'aa', 100,
X'020000000000000000000000000000000000000000000000000000000000000001'
	  ), (
	    X'02', X'aa', 100,
X'020000000000000000000000000000000000000000000000000000000000000002'
	  );

	  INSERT INTO authmailbox_messages (
	      id, claimed_outpoint, receiver_key, encrypted_payload,
	      arrival_timestamp
	  ) VALUES (
	    1, X'01',
X'030000000000000000000000000000000000000000000000000000000000000003',
	    X'ff', 1704067200
	  );
	`))
	require.NoError(t, err)

	require.NoError(t, db.ExecuteMigrations(TargetLatest))

	var outpoints [][]byte
	rows, err := db.QueryContext(ctx, `
		SELECT outpoint FROM tx_proof_claimed_outpoints
	`)
	require.NoError(t, err)
	defer rows.Close()

	for rows.Next() {
		var op []byte
		require.NoError(t, rows.Scan(&op))
		outpoints = append(outpoints, op)
	}
	require.NoError(t, rows.Err())
	require.Equal(t, [][]byte{{0x01}}, outpoints)

	var messages int64
	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM authmailbox_messages
	`).Scan(&messages)
	require.NoError(t, err)
	require.EqualValues(t, 1, messages)
}
