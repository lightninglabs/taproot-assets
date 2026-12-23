package tapdb

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/lightninglabs/taproot-assets/tapscript"
	"github.com/lightningnetwork/lnd/clock"
)

const (
	// Migration50ScriptKeyType is the version of the programmatic migration
	// that runs the script key type detection/backfill.
	Migration50ScriptKeyType = 50

	// Migration51InsertAssetBurns is the version of the programmatic
	// migration that inserts the asset burns into the specific asset burns
	// table by querying all assets and detecting burns from their
	// witnesses.
	Migration51InsertAssetBurns = 51

	// Migration65BackfillEventKeys is the version of the
	// programmatic migration that computes the dedup content-hash for
	// every supply_update_events row that pre-dates the event_key
	// column. SQLite has no native SHA-256, so the work cannot be
	// expressed as portable SQL.
	Migration65BackfillEventKeys = 65

	// Migration72BackfillProofProvenance is the version of the
	// programmatic migration that derives the anchor transaction index
	// for proof files written before the index existed. Proof files are
	// recursive values, so this cannot be expressed as portable SQL.
	Migration72BackfillProofProvenance = 72

	// Migration75UniverseAssetLeafKeys is the version of the programmatic
	// migration that keys universe leaves by asset ID and folds grouped
	// assets' asset ID universes into their group universes. The leaf
	// keys hash data decoded from the stored proofs, so this cannot be
	// expressed as portable SQL.
	Migration75UniverseAssetLeafKeys = 75

	// Migration78OddTypes recovers committed asset records from proofs.
	Migration78OddTypes = 78
)

// programmaticMigration is a function type for a function that performs a
// Golang-based migration on the database.
type programmaticMigration func(context.Context, sqlc.Querier) error

var (
	// programmaticMigrations is a map of functions that are run in the
	// database migration stream with the version specified in the key.
	// These functions are used to perform additional checks on the
	// database state that are not fully expressible in SQL.
	programmaticMigrations = map[uint]programmaticMigration{
		Migration50ScriptKeyType: determineAndAssignScriptKeyType,

		Migration51InsertAssetBurns: insertAssetBurns,

		Migration65BackfillEventKeys: backfillSupplyUpdateEventKeys,

		Migration72BackfillProofProvenance: backfillProofProvenance,

		Migration75UniverseAssetLeafKeys: migrateUniverseLeafKeys,

		Migration78OddTypes: backfillOddTypes,
	}
)

const proofProvenanceBackfillPageSize = 128

// backfillProofProvenance rebuilds the derived transaction-to-proof index for
// every legacy proof blob. It runs inside the migration's single transaction,
// in bounded pages that keep memory flat. A blob that doesn't decode is logged
// and left unindexed, which excludes it from reverse lookups; any other error
// rolls back the whole migration.
func backfillProofProvenance(ctx context.Context, q sqlc.Querier) error {
	var afterProofID int64
	for {
		rows, err := q.FetchUnindexedAssetProofs(
			ctx, sqlc.FetchUnindexedAssetProofsParams{
				AfterProofID: afterProofID,
				RowLimit:     proofProvenanceBackfillPageSize,
			},
		)
		if err != nil {
			return fmt.Errorf(
				"fetching unindexed proof files: %w", err,
			)
		}
		if len(rows) == 0 {
			return nil
		}

		for _, row := range rows {
			afterProofID = row.ProofID

			indexed, err := NewIndexedProofFile(row.ProofFile)
			if err != nil {
				log.Warnf("Leaving legacy proof %d unindexed: "+
					"%v", row.ProofID, err)

				continue
			}

			err = IndexStoredAssetProof(
				ctx, q, row.ProofID, indexed,
			)
			if err != nil {
				return fmt.Errorf(
					"storing legacy proof %d index: %w",
					row.ProofID, err,
				)
			}
		}
	}
}

// makeProgrammaticMigrations turns the programmatic migrations into a map of
// ProgrammaticMigrEntry instances that can be used with the migrate package.
// The keys of the map are the migration versions, and the values are the
// programmatic migrations that will be executed as part of the migration with
// the corresponding version.
func makeProgrammaticMigrations(db DatabaseBackend,
	migrations map[uint]programmaticMigration,
	resetVersionOnError bool) map[uint]migrate.ProgrammaticMigrEntry {

	var (
		ctx  = context.Background()
		txDb = NewTransactionExecutor(
			db, func(tx *sql.Tx) sqlc.Querier {
				return db.WithTx(tx)
			},
		)
		writeTxOpts AssetStoreTxOptions
	)

	programmaticMigrEntries := make(map[uint]migrate.ProgrammaticMigrEntry)

	for version, migration := range migrations {
		version := version
		migration := migration

		runMigration := func(_ *migrate.Migration,
			q sqlc.Querier) error {

			log.Infof("Running programmatic migration "+
				"for version %d", version)
			start := time.Now()

			err := migration(ctx, q)
			if err != nil {
				return fmt.Errorf("programmatic "+
					"migration failed for version "+
					"%d: %w", version, err)
			}

			log.Infof("Programmatic migration for version "+
				"%d completed in %v", version,
				time.Since(start))

			return nil
		}

		// We ignore the actual driver that's being returned here, since
		// we use migrate.NewWithInstance() to create the migration
		// instance from our already instantiated database backend that
		// is also passed into this function.
		programmaticMigrEntries[version] =
			migrate.ProgrammaticMigrEntry{
				ResetVersionOnError: resetVersionOnError,
				ProgrammaticMigr: func(m *migrate.Migration,
					_ database.Driver) error {

					return txDb.ExecTx(
						ctx, &writeTxOpts,
						func(q sqlc.Querier) error {
							return runMigration(
								m, q,
							)
						},
					)
				},
			}
	}

	return programmaticMigrEntries
}

// legacyMigrationAssets preserves the projection used before migration 77.
func legacyMigrationAssets(ctx context.Context, q sqlc.Querier) (
	[]ConfirmedAsset, assetWitnesses, error) {

	rows, err := q.LegacyAssetsForMigration(ctx)
	if err != nil {
		return nil, nil, err
	}
	assets := make([]ConfirmedAsset, len(rows))
	ids := make([]int64, len(rows))
	for i, row := range rows {
		assets[i] = ConfirmedAsset(row)
		ids[i] = row.AssetPrimaryKey
	}
	witnesses, err := fetchAssetWitnesses(ctx, q, ids)
	return assets, witnesses, err
}

// determineAndAssignScriptKeyType attempts to detect the type of the script
// keys that don't have a type set yet.
func determineAndAssignScriptKeyType(ctx context.Context,
	q sqlc.Querier) error {

	defaultClock := clock.NewDefaultClock()

	log.Debugf("Detecting script key types")

	// We start by fetching all assets, even the spent ones. We then collect
	// a list of the burn keys from the assets (because burn keys can only
	// be calculated from the asset's witness).
	dbAssets, assetWitnesses, err := legacyMigrationAssets(ctx, q)
	if err != nil {
		return fmt.Errorf("error fetching assets: %w", err)
	}

	chainAssets, err := dbAssetsToChainAssets(
		dbAssets, assetWitnesses, defaultClock,
	)
	if err != nil {
		return fmt.Errorf("error converting assets: %w", err)
	}

	burnAssets := fn.Filter(chainAssets, func(a *asset.ChainAsset) bool {
		return a.IsBurn()
	})
	burnKeys := make(map[asset.SerializedKey]struct{})
	for _, a := range burnAssets {
		serializedKey := asset.ToSerialized(a.ScriptKey.PubKey)
		burnKeys[serializedKey] = struct{}{}
	}

	untypedKeys, err := q.FetchUnknownTypeScriptKeys(ctx)
	if err != nil {
		return fmt.Errorf("error fetching script keys: %w", err)
	}

	channelFundingKey := asset.NewScriptKey(
		tapscript.NewChannelFundingScriptTree().TaprootKey,
	).PubKey

	for _, k := range untypedKeys {
		scriptKey, err := parseScriptKey(k.InternalKey, k.ScriptKey)
		if err != nil {
			return fmt.Errorf("error parsing script key: %w", err)
		}

		// We ignore the parity bit when comparing it to other keys, as
		// we generally don't know how it might be stored in the DB.
		schnorrScriptKey, _ := schnorr.ParsePubKey(
			schnorr.SerializePubKey(scriptKey.PubKey),
		)

		serializedKey := asset.ToSerialized(scriptKey.PubKey)
		newType := asset.ScriptKeyUnknown

		if _, ok := burnKeys[serializedKey]; ok {
			newType = asset.ScriptKeyBurn
		} else {
			assumedType := scriptKey.DetermineType(nil)

			switch {
			// If we're sure that a key is BIP-86 or the well-known
			// NUMS (tombstone) key, we mark it as such.
			case assumedType == asset.ScriptKeyBip86 ||
				assumedType == asset.ScriptKeyTombstone:

				newType = assumedType

			// Previous channel funding script keys (OP_TRUE) can
			// be detected, since they are the same key. New, unique
			// script keys for grouped asset channels are only
			// introduced with the same version as this migration
			// ships in, so they should be stored with the correct
			// type already.
			case assumedType == asset.ScriptKeyScriptPathExternal &&
				schnorrScriptKey.IsEqual(channelFundingKey):

				newType = asset.ScriptKeyScriptPathChannel

			// We'll want to not show scripted keys by default in
			// the balances. So any key that is not a burn key and
			// not a channel funding key, but has a script path, we
			// mark as external script path.
			case assumedType == asset.ScriptKeyScriptPathExternal:
				newType = asset.ScriptKeyScriptPathExternal
			}
		}

		// If we weren't able to identify the key type, we can't do much
		// more than log it. We won't update the key type, since
		// "unknown" is already the default value.
		if newType == asset.ScriptKeyUnknown {
			log.Warnf("Unable to determine script key type for "+
				"key %x, internal key %x", serializedKey[:],
				scriptKey.RawKey.PubKey.SerializeCompressed())

			continue
		}

		// If we were able to identify the key type, we update the key
		// in the database.
		_, err = q.UpsertScriptKey(ctx, NewScriptKey{
			InternalKeyID:    k.InternalKey.KeyID,
			TweakedScriptKey: k.ScriptKey.TweakedScriptKey,
			Tweak:            k.ScriptKey.Tweak,
			KeyType:          sqlInt16(newType),
		})
		if err != nil {
			return fmt.Errorf("error updating script key type: %w",
				err)
		}
	}

	return nil
}

// insertAssetBurns queries all assets and detects burns from their witnesses,
// then inserts the asset burns into the specific asset burns table.
func insertAssetBurns(ctx context.Context, q sqlc.Querier) error {
	defaultClock := clock.NewDefaultClock()

	log.Debugf("Detecting script key types")

	// We start by fetching all assets, even the spent ones. We then collect
	// a list of the burn keys from the assets (because burn keys can only
	// be calculated from the asset's witness).
	dbAssets, assetWitnesses, err := legacyMigrationAssets(ctx, q)
	if err != nil {
		return fmt.Errorf("error fetching assets: %w", err)
	}

	chainAssets, err := dbAssetsToChainAssets(
		dbAssets, assetWitnesses, defaultClock,
	)
	if err != nil {
		return fmt.Errorf("error converting assets: %w", err)
	}

	burnAssets := fn.Filter(chainAssets, func(a *asset.ChainAsset) bool {
		return a.IsBurn()
	})

	burnsInTable, err := q.QueryBurns(ctx, sqlc.QueryBurnsParams{})
	if err != nil {
		return err
	}

	burnsMatch := func(b sqlc.QueryBurnsRow, a *asset.ChainAsset) bool {
		txMatch := (chainhash.Hash(b.AnchorTxid)) == a.AnchorTx.TxHash()
		assetIDMatch := (asset.ID(b.AssetID)) == a.ID()
		amountMatch := uint64(b.Amount) == a.Amount
		return txMatch && assetIDMatch && amountMatch
	}
	burnAssetsNotInTable := fn.Filter(
		burnAssets, func(a *asset.ChainAsset) bool {
			return fn.NotAny(
				burnsInTable, func(b sqlc.QueryBurnsRow) bool {
					return burnsMatch(b, a)
				},
			)
		},
	)

	log.Debugf("Found %d asset burns not in burn table, adding them now",
		len(burnAssetsNotInTable))
	for _, burnAsset := range burnAssetsNotInTable {
		assetTransfers, err := q.QueryAssetTransfers(ctx, TransferQuery{
			AnchorTxHash: fn.ByteSlice(burnAsset.AnchorTx.TxHash()),
		})
		if err != nil {
			return fmt.Errorf("unable to query asset transfers: %w",
				err)
		}
		if len(assetTransfers) != 1 {
			log.Warnf("Found %d asset transfers for burn asset "+
				"%s, expected 1: %v", len(assetTransfers),
				burnAsset.ID(), assetTransfers)

			continue
		}
		assetTransfer := assetTransfers[0]

		var groupKeyBytes []byte
		if burnAsset.GroupKey != nil {
			gk := burnAsset.GroupKey.GroupPubKey
			groupKeyBytes = gk.SerializeCompressed()
		}

		_, err = q.InsertBurn(ctx, sqlc.InsertBurnParams{
			TransferID: assetTransfer.ID,
			AssetID:    fn.ByteSlice(burnAsset.ID()),
			GroupKey:   groupKeyBytes,
			Amount:     int64(burnAsset.Amount),
		})
		if err != nil {
			return fmt.Errorf("error inserting burn: %w", err)
		}
	}

	return nil
}

// backfillSupplyUpdateEventKeys computes a content-hash for every
// supply_update_events row that pre-dates the event_key column (added
// in migration 000064) and stores it in the new column. After this
// migration runs every row holds a hash, and the unique index on
// event_key enforces the no-duplicates invariant for new inserts.
//
// Legacy databases may already contain duplicate rows (the bug this
// PR fixes -- restart re-fires of the same logical event). Two rows
// with identical content hash to the same key, so the second
// SetSupplyUpdateEventKey would violate the unique index added in
// migration 000064. We dedupe in-memory by tracking the hashes we've
// already assigned and dropping any row whose hash we've seen.
//
// FetchSupplyUpdateEventsForBackfill returns rows attached to a
// transition before dangling rows, and among attached rows those of
// finalized transitions first, so among any set of duplicates the
// first-seen row is the one a finalized transition depends on (if
// any exists). This ensures the dedup never drops such a row. The
// flip side: when duplicates span a finalized and a still-pending
// transition, the finalized row wins, and the pending transition
// may be left with no events at all. The final pass below deletes
// any such emptied pending transition and resets its state machine,
// so the migrated database satisfies the same invariant the insert
// path enforces.
//
// Rows are processed in pages of backfillPageSize so that at most
// one page of event_data payloads (each a full issuance proof for
// mint events) is held in memory at once. Every fetched row is
// either deleted or has its event_key set, both of which remove it
// from the query's result set, so refetching the first page after
// each pass walks the whole table. The dedup ordering is preserved
// across pages because the query's ORDER BY is deterministic and
// the seen-hash set spans the entire loop.
func backfillSupplyUpdateEventKeys(ctx context.Context,
	q sqlc.Querier) error {

	// Bounds the event_data payloads resident per page; issuance
	// proofs can run to megabytes each for assets with large
	// in-band metadata.
	const backfillPageSize = 32

	seen := make(map[string]struct{})
	totalRows := 0
	for {
		rows, err := q.FetchSupplyUpdateEventsForBackfill(
			ctx, backfillPageSize,
		)
		if err != nil {
			return fmt.Errorf("error fetching supply update "+
				"events for backfill: %w", err)
		}

		if len(rows) == 0 {
			break
		}
		totalRows += len(rows)

		for _, row := range rows {
			key := supplyUpdateEventKey(
				row.GroupKey, row.UpdateTypeID, row.EventData,
			)

			if _, dup := seen[string(key)]; dup {
				// A prior row in this loop already claimed
				// this hash, so the current row is a
				// duplicate of an earlier logical event.
				// Drop it; the unique index in migration
				// 000064 would otherwise reject the UPDATE
				// below.
				log.Debugf("Dropping duplicate supply "+
					"update event %d during backfill",
					row.EventID)

				err := q.DeleteSupplyUpdateEvent(
					ctx, row.EventID,
				)
				if err != nil {
					return fmt.Errorf("error deleting "+
						"duplicate event %d: %w",
						row.EventID, err)
				}

				continue
			}
			seen[string(key)] = struct{}{}

			err := q.SetSupplyUpdateEventKey(
				ctx, sqlc.SetSupplyUpdateEventKeyParams{
					EventKey: key,
					EventID:  row.EventID,
				},
			)
			if err != nil {
				return fmt.Errorf("error setting event_key "+
					"for event %d: %w", row.EventID, err)
			}
		}
	}

	log.Debugf("Backfilled event_key for %d supply update events",
		totalRows)

	// Dropping a duplicate can empty the pending transition it was
	// attached to: among attached duplicates the finalized transition's
	// row always carries the lower event_id and wins, so the loser is
	// the row attached to the still-pending transition. A pending
	// transition with no events would freeze on the next tick and
	// broadcast a supply commitment that commits nothing, so we delete
	// any such transition and park its state machine back in the
	// default state, matching the invariant the insert path enforces
	// (a non-frozen pending transition always has at least one event).
	empties, err := q.QueryEmptySupplyCommitTransitions(ctx)
	if err != nil {
		return fmt.Errorf("error querying empty supply commit "+
			"transitions: %w", err)
	}

	for _, transition := range empties {
		log.Debugf("Deleting empty pending supply commit transition "+
			"%d during backfill", transition.TransitionID)

		err := q.DeleteSupplyCommitTransition(
			ctx, transition.TransitionID,
		)
		if err != nil {
			return fmt.Errorf("error deleting empty transition "+
				"%d: %w", transition.TransitionID, err)
		}

		// "DefaultState" is the name seeded by migration 000040; the
		// literal is used so this migration stays pinned to the
		// historical schema.
		_, err = q.UpsertSupplyCommitStateMachine(
			ctx, sqlc.UpsertSupplyCommitStateMachineParams{
				GroupKey: transition.StateMachineGroupKey,
				StateName: sql.NullString{
					String: "DefaultState",
					Valid:  true,
				},
			},
		)
		if err != nil {
			return fmt.Errorf("error resetting state machine "+
				"for group %x: %w",
				transition.StateMachineGroupKey, err)
		}
	}

	return nil
}
