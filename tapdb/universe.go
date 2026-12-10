package tapdb

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/lightninglabs/taproot-assets/universe"
	"github.com/lightninglabs/taproot-assets/universe/supplycommit"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/keychain"
)

type (
	// UniverseRoot is the root of a universe tree.
	UniverseRoot = sqlc.FetchUniverseRootRow

	// UpsertUniverseLeaf is used to upsert universe leaves.
	UpsertUniverseLeaf = sqlc.UpsertUniverseLeafParams

	// InsertUniverseLeafJournal is used to append universe leaves to the
	// insertion journal.
	InsertUniverseLeafJournal = sqlc.InsertUniverseLeafJournalParams

	// UniverseLeafIDQuery is used to look up the primary key of a single
	// universe leaf.
	UniverseLeafIDQuery = sqlc.QueryUniverseLeafIDParams

	// NewUniverseRoot is used to insert a new universe root.
	NewUniverseRoot = sqlc.UpsertUniverseRootParams

	// UniverseLeafQuery allows callers to query for a set of leaves based
	// on the minting point or the script key.
	UniverseLeafQuery = sqlc.QueryUniverseLeavesParams

	// UniverseKeys is the set of leaf keys inserted into a universe.
	UniverseKeys = sqlc.FetchUniverseKeysRow

	// UniverseLeaf is a universe leaf.
	UniverseLeaf = sqlc.QueryUniverseLeavesRow

	// UniverseLeafKeysQuery is used to query for the set of keys that are
	// currently stored for a given namespace.
	UniverseLeafKeysQuery = sqlc.FetchUniverseKeysParams

	// UpsertMultiverseRoot is used to upsert a multiverse root.
	UpsertMultiverseRoot = sqlc.UpsertMultiverseRootParams

	// UpsertMultiverseLeaf is used to upsert a multiverse leaf.
	UpsertMultiverseLeaf = sqlc.UpsertMultiverseLeafParams

	// DeleteMultiverseLeaf is used to delete a multiverse leaf.
	DeleteMultiverseLeaf = sqlc.DeleteMultiverseLeafParams

	// DeleteUniverseLeafParams is used to delete a single universe
	// leaf.
	DeleteUniverseLeafParams = sqlc.DeleteUniverseLeafParams

	// UpsertUniverseSupplyRoot is used to upsert a universe supply root.
	UpsertUniverseSupplyRoot = sqlc.UpsertUniverseSupplyRootParams

	// UpsertUniverseSupplyLeaf is used to upsert a universe supply leaf.
	UpsertUniverseSupplyLeaf = sqlc.UpsertUniverseSupplyLeafParams

	// QuerySupplyLeavesByHeightParams is used to query for supply leaves
	// by height.
	QuerySupplyLeavesByHeightParams = sqlc.QuerySupplyLeavesByHeightParams
)

const (
	// noLeavesLimit is a sentinel limit value used when a caller
	// wants all universe leaves without pagination.
	noLeavesLimit = int32(2147483647)
)

// BaseUniverseStore is the main interface for the Taproot Asset universe store.
// This is a composite of the capabilities to insert new asset genesis, update
// the SMT tree, and finally fetch a genesis. We then combine that with Universe
// specific information to implement all the required interaction.
type BaseUniverseStore interface {
	UpsertAssetStore

	TreeStore

	FetchGenesisStore

	GroupStore

	// QueryUniverseLeaves is used to query for the set of leaves that
	// reside in a universe tree.
	QueryUniverseLeaves(ctx context.Context,
		arg UniverseLeafQuery) ([]UniverseLeaf, error)

	// DeleteUniverseLeaves is used to delete leaves that reside in a
	// universe tree.
	DeleteUniverseLeaves(ctx context.Context, namespace string) error

	// DeleteUniverseLeaf is used to delete a single leaf from a
	// universe tree.
	DeleteUniverseLeaf(ctx context.Context,
		arg DeleteUniverseLeafParams) error

	// DeleteUniverseRoot is used to delete the root of a universe tree.
	DeleteUniverseRoot(ctx context.Context, namespace string) error

	// DeleteUniverseEvents is used to delete a universe sync event.
	DeleteUniverseEvents(ctx context.Context, namespace string) error

	// FetchUniverseRoot fetches the root of a universe based on the
	// namespace key, which is a function of the asset ID and the group
	// key.
	FetchUniverseRoot(ctx context.Context,
		namespace string) (UniverseRoot, error)

	// QueryUniverseLeafID returns the primary key of the universe leaf
	// identified by the given namespace, minting point and script key. It
	// returns sql.ErrNoRows if no such leaf exists.
	QueryUniverseLeafID(ctx context.Context,
		arg UniverseLeafIDQuery) (int64, error)

	// UpsertUniverseLeaf upserts a Universe leaf in the database,
	// returning the leaf's primary key.
	UpsertUniverseLeaf(ctx context.Context, arg UpsertUniverseLeaf) (int64,
		error)

	// BumpUniverseLeafJournalTail reserves a contiguous range of leaf
	// journal seq values ending at the returned tail. The row lock taken
	// by the bump is held until the transaction commits, serializing
	// journal appends in commit order.
	BumpUniverseLeafJournalTail(ctx context.Context, delta int64) (int64,
		error)

	// InsertUniverseLeafJournal appends a universe leaf to the insertion
	// journal at the given seq. A leaf already journaled keeps its
	// original seq.
	InsertUniverseLeafJournal(ctx context.Context,
		arg InsertUniverseLeafJournal) error

	// UpsertUniverseRoot attempts to insert a universe root, returning the
	// existing primary key of the root if already exists.
	UpsertUniverseRoot(ctx context.Context, arg NewUniverseRoot) (int64,
		error)

	// FetchUniverseKeys fetches the set of keys that are currently stored
	// for a given namespace.
	FetchUniverseKeys(ctx context.Context,
		arg UniverseLeafKeysQuery) ([]UniverseKeys, error)

	// UpsertMultiverseRoot upserts a multiverse root in the database.
	UpsertMultiverseRoot(ctx context.Context,
		arg UpsertMultiverseRoot) (int64, error)

	// UpsertMultiverseLeaf upserts a multiverse leaf in the database.
	UpsertMultiverseLeaf(ctx context.Context,
		arg UpsertMultiverseLeaf) (int64, error)

	// DeleteMultiverseLeaf deletes a multiverse leaf from the database.
	DeleteMultiverseLeaf(ctx context.Context,
		arg DeleteMultiverseLeaf) error

	// DeleteMultiverseRoot deletes an orphaned multiverse root.
	DeleteMultiverseRoot(ctx context.Context,
		namespaceRoot string) error

	// UpsertUniverseSupplyLeaf attempts to upsert a supply leaf into the
	// supply tree for a given asset.
	UpsertUniverseSupplyLeaf(ctx context.Context,
		arg UpsertUniverseSupplyLeaf) (int64, error)

	// UpsertUniverseSupplyRoot attempts to upsert a supply root into the
	// supply tree for a given asset.
	UpsertUniverseSupplyRoot(ctx context.Context,
		arg UpsertUniverseSupplyRoot) (int64, error)

	// QuerySupplyLeavesByHeight is used to query for supply leaves by
	// height.
	QuerySupplyLeavesByHeight(ctx context.Context,
		arg QuerySupplyLeavesByHeightParams) (
		[]sqlc.QuerySupplyLeavesByHeightRow, error)

	// InsertSupplySyncerPushLog inserts a supply syncer push log entry to
	// track a successful push to a remote universe server.
	InsertSupplySyncerPushLog(ctx context.Context,
		arg sqlc.InsertSupplySyncerPushLogParams) error

	// FetchSupplySyncerPushLogs fetches all push log entries for
	// a given asset group, ordered by creation time (newest first).
	FetchSupplySyncerPushLogs(ctx context.Context,
		groupKey []byte) ([]sqlc.SupplySyncerPushLog, error)

	// FetchSupplySyncerPushedServers fetches the addresses of the
	// servers a given supply commitment has already been pushed to.
	FetchSupplySyncerPushedServers(ctx context.Context,
		arg sqlc.FetchSupplySyncerPushedServersParams) ([]string,
		error)
}

// getUniverseTreeSum retrieves the sum of a universe tree specified by its
// identifier.
func getUniverseTreeSum(ctx context.Context, db BatchedUniverseTree,
	namespace string) universe.SumQueryResp {

	var sumOpt lfn.Option[uint64]

	readTx := NewBaseUniverseReadTx()
	txErr := db.ExecTx(ctx, &readTx, func(dbtx BaseUniverseStore) error {
		tree := mssmt.NewCompactedTree(
			newTreeStoreWrapperTx(dbtx, namespace),
		)

		// Get the root of the tree to retrieve the sum.
		root, err := tree.Root(ctx)
		if err != nil {
			return err
		}

		// If root is empty, return empty sum.
		if root.NodeHash() == mssmt.EmptyTreeRootHash {
			return nil
		}

		// Return the sum from the root.
		sumOpt = lfn.Some(root.NodeSum())
		return nil
	})
	if txErr != nil {
		return lfn.Err[lfn.Option[uint64]](txErr)
	}

	// If sumOpt was never set (empty tree), return None explicitly.
	if !sumOpt.IsSome() {
		return lfn.Ok(lfn.None[uint64]())
	}

	return lfn.Ok(sumOpt)
}

// uniKey is a type alias for a 32-byte array used as a key in the universe
// tree.
type uniKey = [32]byte

// universeLeafQueryFunc defines the function signature for retrieving
// UniverseLeaf records based on specific query parameters.
type universeLeafQueryFunc[QueryType any] func(context.Context,
	BaseUniverseStore, asset.Specifier, ...QueryType,
) ([]UniverseLeaf, error)

// universeLeafDecodeFunc defines the function signature for decoding a raw
// proof from a UniverseLeaf into a specific type and extracting the universe
// key.
type universeLeafDecodeFunc[DecodedLeafType any] func(
	UniverseLeaf,
) (DecodedLeafType, uniKey, error)

// authProofBuilder defines the function signature for constructing the final
// authenticated proof structure using the decoded leaf, the SMT proof, and the
// SMT root.
type authProofBuilder[DecodedLeafType any, AuthProofType any] func(
	DecodedLeafType, *mssmt.Proof, mssmt.Node,
) AuthProofType

// queryUniverseLeavesAndProofs executes a query against universe leaves,
// fetches their inclusion proofs, and builds authenticated results.
//
// The LeafType is the concrete type of the leaf, AuthType is the
// type of the wrapper of the LeafType that includes MS-SMT merkle proof
// info, and finally the QueryType is the type that is used to query the leaves.
func queryUniverseLeavesAndProofs[LeafType any, AuthType any, QueryType any](
	ctx context.Context, db BatchedUniverseTree, assetSpec asset.Specifier,
	namespace string, leafQuery universeLeafQueryFunc[QueryType],
	leafDecode universeLeafDecodeFunc[LeafType],
	proofBuild authProofBuilder[LeafType, AuthType],
	queryParams ...QueryType) lfn.Result[lfn.Option[[]AuthType]] {

	var (
		resultAuths []AuthType
		foundAny    bool
	)

	readTx := NewBaseUniverseReadTx()
	txErr := db.ExecTx(ctx, &readTx, func(dbtx BaseUniverseStore) error {
		tree := mssmt.NewCompactedTree(
			newTreeStoreWrapperTx(dbtx, namespace),
		)

		root, err := tree.Root(ctx)
		if err != nil {
			return fmt.Errorf("unable to get tree root: %w", err)
		}

		// If the root is the empty hash, there are no leaves.
		if root.NodeHash() == mssmt.EmptyTreeRootHash {
			return nil
		}

		// First, we'll query for the set of leaves using the query
		// params.
		leavesToQuery, err := leafQuery(
			ctx, dbtx, assetSpec, queryParams...,
		)
		if err != nil {
			// It's okay if no leaves match the query.
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return fmt.Errorf("error querying leaves: %w", err)
		}

		if len(leavesToQuery) == 0 {
			return nil
		}

		// Mark that we found leaves matching the query.
		foundAny = true

		// At this point, we have responses, so we'll decode them,
		// generate a merkle proof using the leaf key, then finally
		// assembled the final result which includes the merkle proofs.
		for _, dbLeaf := range leavesToQuery {
			decodedLeaf, leafKey, err := leafDecode(dbLeaf)
			if err != nil {
				return fmt.Errorf("error decoding "+
					"leaf: %w", err)
			}

			inclusionProof, err := tree.MerkleProof(ctx, leafKey)
			if err != nil {
				// If proof generation fails for a specific key,
				// it might indicate inconsistency. Return
				// error.
				return fmt.Errorf("error generating proof for "+
					"smt key %x: %w", leafKey, err)
			}

			authResult := proofBuild(
				decodedLeaf, inclusionProof, root,
			)

			resultAuths = append(resultAuths, authResult)
		}

		return nil
	})
	if txErr != nil {
		return lfn.Err[lfn.Option[[]AuthType]](txErr)
	}

	if !foundAny {
		return lfn.Ok(lfn.None[[]AuthType]())
	}

	return lfn.Ok(lfn.Some(resultAuths))
}

// listUniverseLeaves retrieves and decodes all leaves within a universe
// namespace.
//
// We accept and return an abstract type T, which can be created by reading the
// raw value of the universe leaf, and decoding that.
//
// decodeFunc decodes the raw proof bytes from a UniverseLeaf into the
// desired domain-specific type.
func listUniverseLeaves[T any](ctx context.Context, db BatchedUniverseTree,
	namespace string, decodeFunc func(UniverseLeaf) (T, error),
) lfn.Result[lfn.Option[[]T]] {

	var results []T

	readTx := NewBaseUniverseReadTx()
	txErr := db.ExecTx(ctx, &readTx, func(dbtx BaseUniverseStore) error {
		universeLeaves, err := dbtx.QueryUniverseLeaves(
			ctx, UniverseLeafQuery{
				Namespace: namespace,
				NumLimit:  noLeavesLimit,
			},
		)

		// If no leaves are found, return successfully with empty
		// results.
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("error querying universe leaves: %w",
				err)
		}

		for _, dbLeaf := range universeLeaves {
			decodedResult, err := decodeFunc(dbLeaf)
			if err != nil {
				// If decoding fails for one leaf, return error.
				return fmt.Errorf(
					"error decoding leaf: %w", err,
				)
			}
			results = append(results, decodedResult)
		}

		return nil
	})
	if txErr != nil {
		return lfn.Err[lfn.Option[[]T]](txErr)
	}

	if len(results) == 0 {
		return lfn.Ok(lfn.None[[]T]())
	}

	return lfn.Ok(lfn.Some(results))
}

// BaseUniverseStoreOptions is the set of options for universe tree queries.
type BaseUniverseStoreOptions struct {
	readOnly bool
}

// ReadOnly returns true if the transaction is read-only.
func (b *BaseUniverseStoreOptions) ReadOnly() bool {
	return b.readOnly
}

// NewBaseUniverseReadTx creates a new read-only transaction for the base
// universe.
func NewBaseUniverseReadTx() BaseUniverseStoreOptions {
	return BaseUniverseStoreOptions{
		readOnly: true,
	}
}

// BatchedUniverseTree is a wrapper around the base universe tree that allows us
// to perform batch queries with all the relevant query interfaces.
type BatchedUniverseTree interface {
	BaseUniverseStore

	BatchedTx[BaseUniverseStore]
}

// BaseUniverseTree implements the persistent storage for the universe for
// a given asset. The minting outpoints stored of the asset are used to key
// into the universe tree.
//
// NOTE: This implements the universe.StorageBackend interface.
type BaseUniverseTree struct {
	db BatchedUniverseTree

	id universe.Identifier

	smtNamespace string
}

// NewBaseUniverseTree creates a new base Universe tree.
func NewBaseUniverseTree(db BatchedUniverseTree,
	id universe.Identifier) *BaseUniverseTree {

	return &BaseUniverseTree{
		db:           db,
		id:           id,
		smtNamespace: id.String(),
	}
}

// RootNode returns the root node of a universe tree.
func (b *BaseUniverseTree) RootNode(ctx context.Context) (mssmt.Node, string,
	error) {

	var universeRoot UniverseRoot

	readTx := NewBaseUniverseReadTx()

	dbErr := b.db.ExecTx(ctx, &readTx, func(db BaseUniverseStore) error {
		dbRoot, err := db.FetchUniverseRoot(ctx, b.smtNamespace)
		if err != nil {
			return err
		}

		universeRoot = dbRoot
		return nil
	})
	switch {
	case errors.Is(dbErr, sql.ErrNoRows):
		return nil, "", universe.ErrNoUniverseRoot
	case dbErr != nil:
		return nil, "", dbErr
	}

	var nodeHash mssmt.NodeHash
	copy(nodeHash[:], universeRoot.RootHash[:])

	return mssmt.NewComputedNode(
		nodeHash, uint64(universeRoot.RootSum),
	), universeRoot.AssetName, nil
}

// treeStoreWrapperTx is a wrapper around the BaseUniverseStore that allows us
// to re-use the internal transaction with the transaction SMT store.
type treeStoreWrapperTx struct {
	universeTx BaseUniverseStore
	namespace  string
}

// newTreeStoreWrapperTx makes a new wrapper tx.
func newTreeStoreWrapperTx(universeTx BaseUniverseStore,
	namespace string) *treeStoreWrapperTx {

	return &treeStoreWrapperTx{
		universeTx: universeTx,
		namespace:  namespace,
	}
}

// Update re-uses an existing transaction to update the SMT tree.
func (t *treeStoreWrapperTx) Update(ctx context.Context,
	update func(tx mssmt.TreeStoreUpdateTx) error) error {

	updateTx := &taprootAssetTreeStoreTx{
		ctx:       ctx,
		dbTx:      t.universeTx,
		namespace: t.namespace,
	}

	return update(updateTx)
}

// View re-uses an existing transaction to view the SMT tree.
func (t *treeStoreWrapperTx) View(ctx context.Context,
	view func(tx mssmt.TreeStoreViewTx) error) error {

	viewTx := &taprootAssetTreeStoreTx{
		ctx:       ctx,
		dbTx:      t.universeTx,
		namespace: t.namespace,
	}

	return view(viewTx)
}

// applyGroupKeyReveal fills in the derivation parameters of a group key from
// the group anchor's key reveal: the raw key, the tapscript root and, for a V1
// reveal, the version and custom subtree root. Storing a V1 group without its
// version would read it back as V0 and no longer derive the tweaked key.
func applyGroupKeyReveal(groupKey *asset.GroupKey,
	reveal asset.GroupKeyReveal) error {

	rawKey, err := reveal.RawKey().ToPubKey()
	if err != nil {
		return err
	}

	groupKey.RawKey = keychain.KeyDescriptor{PubKey: rawKey}
	groupKey.TapscriptRoot = reveal.TapscriptRoot()

	if v1, ok := reveal.(*asset.GroupKeyRevealV1); ok {
		groupKey.Version = asset.GroupKeyV1
		groupKey.CustomTapscriptRoot = v1.CustomSubtreeRoot()
	}

	return nil
}

// upsertAssetGen attempts to insert an asset genesis if it doesn't already
// exist. Otherwise, the primary key of the existing asset ID is returned.
func upsertAssetGen(ctx context.Context, db UpsertAssetStore,
	assetGen asset.Genesis, groupKey *asset.GroupKey,
	genesisProof *proof.Proof) (int64, error) {

	// First, given the genesis point in the passed genesis, we'll insert a
	// new genesis point in the DB.
	genPointID, err := upsertGenesisPoint(ctx, db, assetGen.FirstPrevOut)
	if err != nil {
		return 0, err
	}

	// With the genesis point inserted, we can now insert a genesis for the
	// given asset.
	genAssetID, err := upsertGenesis(ctx, db, genPointID, assetGen)
	if err != nil {
		return 0, err
	}

	// Finally, if there's a group key associated with the asset, then
	// we'll insert that now as well.
	if groupKey != nil {
		// Every group-related issuance must be accompanied by a group
		// witness.
		groupWitness := genesisProof.Asset.PrevWitnesses[0].TxWitness
		fullGroupKey := &asset.GroupKey{
			GroupPubKey: groupKey.GroupPubKey,
			Witness:     groupWitness,
		}

		// If a group key reveal is present, then this asset is a group
		// anchor and we must insert extra information about the group
		// key.
		if genesisProof.GroupKeyReveal != nil {
			err := applyGroupKeyReveal(
				fullGroupKey, genesisProof.GroupKeyReveal,
			)
			if err != nil {
				return 0, err
			}
		}
		_, err = upsertGroupKey(
			ctx, fullGroupKey, db, genPointID, genAssetID,
		)
		if err != nil {
			return 0, err
		}
	}

	txBytes, err := fn.Serialize(&genesisProof.AnchorTx)
	if err != nil {
		return 0, fmt.Errorf("unable to serialize anchor tx: %w", err)
	}

	genTXID := genesisProof.AnchorTx.TxHash()
	genBlockHash := genesisProof.BlockHeader.BlockHash()
	chainTXID, err := db.UpsertChainTx(ctx, ChainTxParams{
		Txid:        genTXID[:],
		RawTx:       txBytes,
		BlockHeight: sqlInt32(genesisProof.BlockHeight),
		BlockHash:   genBlockHash[:],
	})
	if err != nil {
		return 0, fmt.Errorf("unable to upsert chain tx: %w", err)
	}

	// Finally, we'll anchor the genesis point to link to the chain
	// transaction we upserted above.
	genesisPoint, err := encodeOutpoint(assetGen.FirstPrevOut)
	if err != nil {
		return 0, fmt.Errorf("unable to encode genesis point: %w", err)
	}
	if err := db.AnchorGenesisPoint(ctx, GenesisPointAnchor{
		PrevOut:    genesisPoint,
		AnchorTxID: sqlInt64(chainTXID),
	}); err != nil {
		return 0, fmt.Errorf("unable to anchor genesis tx: %w", err)
	}

	// TODO(roasbeef): need to mark that this is a imported gen?

	return genAssetID, nil
}

// shouldInsertPreCommit determines whether a supply pre-commitment
// output should be inserted for a given issuance proof.
func shouldInsertPreCommit(proofType universe.ProofType,
	issuanceProof proof.Proof, metaReveal *proof.MetaReveal) bool {

	// Only issuance proofs can carry supply pre-commitment outputs.
	if proofType != universe.ProofTypeIssuance {
		return false
	}

	// Supply pre-commitment outputs apply only to asset groups.
	if issuanceProof.Asset.GroupKey == nil {
		return false
	}

	// Without metadata, we can't determine pre-commitment support.
	if metaReveal == nil {
		return false
	}

	// If the metadata indicates no supply commitment support, stop here.
	if !metaReveal.UniverseCommitments {
		return false
	}

	// A delegation key is mandatory for supply pre-commitment outputs.
	if metaReveal.DelegationKey.IsNone() {
		return false
	}

	return true
}

// upsertSupplyPreCommit upserts a supply pre-commitment into the database.
func upsertSupplyPreCommit(ctx context.Context, dbTx UpsertAssetStore,
	preCommit supplycommit.PreCommitment) error {

	// Encode the group key, taproot internal key, and pre-commit outpoint.
	groupKeyBytes := schnorr.SerializePubKey(&preCommit.GroupPubKey)
	taprootInternalKeyBytes :=
		preCommit.InternalKey.PubKey.SerializeCompressed()

	outPointBytes, err := encodeOutpoint(preCommit.OutPoint())
	if err != nil {
		return fmt.Errorf("unable to encode supply pre-commit "+
			"outpoint: %w", err)
	}

	// Try to fetch an existing chain tx row from the database. We fetch
	// first instead of blindly upserting to avoid overwriting existing data
	// with null values.
	var chainTxDbID fn.Option[int64]

	txIDBytes := fn.ByteSlice(preCommit.MintingTxn.TxHash())
	chainTxn, err := dbTx.FetchChainTx(ctx, txIDBytes)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// No existing chain tx, we'll insert a new one below.

	case err != nil:
		return fmt.Errorf("unable to fetch chain tx: %w", err)

	default:
		// We found an existing chain tx. If it has a valid block
		// height, then we'll use it. Otherwise, we'll insert a new one
		// below.
		if chainTxn.BlockHeight.Valid {
			chainTxDbID = fn.Some(chainTxn.TxnID)
		}
	}

	// If we didn't find an existing chain tx, then we'll insert a new
	// one now.
	if chainTxDbID.IsNone() {
		txBytes, err := fn.Serialize(preCommit.MintingTxn)
		if err != nil {
			return fmt.Errorf("failed to serialize tx: %w", err)
		}

		txDbID, err := dbTx.UpsertChainTx(ctx, ChainTxParams{
			Txid:        txIDBytes,
			RawTx:       txBytes,
			BlockHeight: sqlInt32(preCommit.BlockHeight),
		})
		if err != nil {
			return fmt.Errorf("unable to upsert chain tx: %w", err)
		}

		chainTxDbID = fn.Some(txDbID)
	}

	txDbID, err := chainTxDbID.UnwrapOrErr(
		errors.New("missing chain tx db id"),
	)
	if err != nil {
		return err
	}

	_, err = dbTx.UpsertSupplyPreCommit(
		ctx, sqlc.UpsertSupplyPreCommitParams{
			TaprootInternalKey: taprootInternalKeyBytes,
			GroupKey:           groupKeyBytes,
			Outpoint:           outPointBytes,
			ChainTxnDbID:       txDbID,
		},
	)
	if err != nil {
		return fmt.Errorf("unable to upsert supply pre-commit: %w", err)
	}

	return nil
}

// maybeUpsertSupplyPreCommit inserts a supply pre-commitment output if the
// asset group supports supply commitments and this is an issuance proof.
func maybeUpsertSupplyPreCommit(ctx context.Context, dbTx UpsertAssetStore,
	proofType universe.ProofType, issuanceProof proof.Proof,
	metaReveal *proof.MetaReveal) error {

	if !shouldInsertPreCommit(proofType, issuanceProof, metaReveal) {
		return nil
	}

	delegationKey, err := metaReveal.DelegationKey.UnwrapOrErr(
		errors.New("missing delegation key"),
	)
	if err != nil {
		return err
	}

	preCommit, err := supplycommit.NewPreCommitFromProof(
		issuanceProof, delegationKey,
	)
	if err != nil {
		return fmt.Errorf("unable to extract pre-commit "+
			"output: %w", err)
	}

	err = upsertSupplyPreCommit(ctx, dbTx, preCommit)
	if err != nil {
		return fmt.Errorf("unable to upsert supply pre-commit: %w", err)
	}

	return nil
}

// UpsertProofLeaf inserts or updates a proof leaf within the universe tree,
// stored at the base key. The metaReveal type is purely optional, and should be
// specified if the genesis proof committed to a non-zero meta hash.
//
// NOTE: This method writes the shared multiverse namespaces inline,
// bypassing MultiverseStore's root coalescer, multiverse write lock and
// caches. No production write path uses it; run concurrently with a
// MultiverseStore on the same database, the trees stay consistent under
// serializable isolation, but that store's caches are left stale.
func (b *BaseUniverseTree) UpsertProofLeaf(ctx context.Context,
	key universe.LeafKey, leaf *universe.Leaf,
	metaReveal *proof.MetaReveal) (*universe.Proof, error) {

	var (
		writeTx  BaseUniverseStoreOptions
		uniProof *universe.Proof
	)
	dbErr := b.db.ExecTx(ctx, &writeTx, func(dbTx BaseUniverseStore) error {
		namespace := b.id.String()

		// The block height is extracted from the decoded proof by
		// universeUpsertProofLeaf itself.
		issuanceProof, res, err := universeUpsertProofLeaf(
			ctx, dbTx, namespace, b.id.ProofType,
			b.id.GroupKey, universeLeafKey(b.id, key, leaf), leaf,
			metaReveal, lfn.None[uint32](),
		)
		if err != nil {
			return fmt.Errorf("failed universe upsert: %w", err)
		}
		err = upsertMultiverseLeafEntry(
			ctx, dbTx, b.id, issuanceProof.UniverseRoot,
		)
		if err != nil {
			return fmt.Errorf("failed multiverse upsert: %w", err)
		}

		multiRoot, multiProof, err := multiverseRootAndProof(
			ctx, dbTx, b.id,
		)
		if err != nil {
			return fmt.Errorf("failed multiverse root fetch: %w",
				err)
		}

		issuanceProof.MultiverseRoot = multiRoot
		issuanceProof.MultiverseInclusionProof = multiProof

		if shouldJournalLeaf(b.id) {
			err = journalUniverseLeaves(
				ctx, dbTx, []int64{res.leafID},
			)
			if err != nil {
				return err
			}
		}

		uniProof = issuanceProof
		return nil
	})
	if dbErr != nil {
		return nil, dbErr
	}

	return uniProof, nil
}

// multiverseLeafNode builds the multiverse leaf committing to the given
// universe root. For issuance proofs, the leaf sum is always 1 (one asset or
// group). For transfers, it's the universe root's actual amount.
func multiverseLeafNode(id universe.Identifier,
	universeRoot mssmt.Node) *mssmt.LeafNode {

	universeRootHash := universeRoot.NodeHash()
	assetGroupSum := universeRoot.NodeSum()

	if id.ProofType == universe.ProofTypeIssuance {
		assetGroupSum = 1
	}

	return mssmt.NewLeafNode(universeRootHash[:], assetGroupSum)
}

// upsertMultiverseLeafEntry inserts the universe root into the main multiverse
// tree. This should be called *after* universeUpsertProofLeaf if the proof
// needs to be added to the main issuance/transfer multiverse. The resulting
// multiverse root and inclusion proof can be fetched separately with
// multiverseRootAndProof.
//
// NOTE: This function accepts a db transaction, as it's used when making
// broader DB updates.
func upsertMultiverseLeafEntry(ctx context.Context, dbTx BaseUniverseStore,
	id universe.Identifier, universeRoot mssmt.Node) error {

	// Determine the multiverse namespace based on the proof type.
	multiverseNS, err := namespaceForProof(id.ProofType)
	if err != nil {
		return err
	}

	// Retrieve a handle to the multiverse tree.
	multiverseTree := mssmt.NewCompactedTree(
		newTreeStoreWrapperTx(dbTx, multiverseNS),
	)

	// Construct a leaf node for insertion into the multiverse tree.
	uniLeafNode := multiverseLeafNode(id, universeRoot)

	// Use asset ID (or asset group hash) as the upper tree leaf node key.
	uniLeafNodeKey := id.Bytes()

	_, err = multiverseTree.Insert(ctx, uniLeafNodeKey, uniLeafNode)
	if err != nil {
		return fmt.Errorf("multiverse tree insert failed: %w", err)
	}

	// Ensure the corresponding multiverse roots and leaves DB entries
	// exist.
	multiverseRootID, err := dbTx.UpsertMultiverseRoot(
		ctx, UpsertMultiverseRoot{
			NamespaceRoot: multiverseNS,
			ProofType:     id.ProofType.String(),
		},
	)
	if err != nil {
		return fmt.Errorf("unable to upsert multiverse root: %w", err)
	}

	var assetIDBytes, groupKeyBytes []byte
	if id.GroupKey == nil {
		assetIDBytes = id.AssetID[:]
	} else {
		groupKeyBytes = schnorr.SerializePubKey(id.GroupKey)
	}

	_, err = dbTx.UpsertMultiverseLeaf(ctx, UpsertMultiverseLeaf{
		MultiverseRootID:  multiverseRootID,
		AssetID:           assetIDBytes,
		GroupKey:          groupKeyBytes,
		LeafNodeKey:       uniLeafNodeKey[:],
		LeafNodeNamespace: multiverseNS,
	})
	if err != nil {
		return fmt.Errorf("unable to upsert multiverse leaf: %w", err)
	}

	return nil
}

// multiverseLeafRefresh pairs a universe with the root its multiverse
// leaf must commit to.
type multiverseLeafRefresh struct {
	id   universe.Identifier
	root mssmt.Node
}

// upsertMultiverseLeafEntries refreshes the multiverse leaf of every
// given universe. The tree writes are grouped by proof type — each
// proof type is one multiverse tree — and applied through InsertMany,
// so internal nodes shared by the batch are computed once per call
// rather than once per universe; per-universe cost otherwise grows
// superlinearly with the batch. The relational multiverse root and
// leaf rows are upserted as in upsertMultiverseLeafEntry.
//
// NOTE: This function accepts a db transaction, as it's used when
// making broader DB updates.
func upsertMultiverseLeafEntries(ctx context.Context,
	dbTx BaseUniverseStore, refreshes []multiverseLeafRefresh) error {

	type proofTypeGroup struct {
		ns      string
		leaves  map[[32]byte]*mssmt.LeafNode
		entries []multiverseLeafRefresh
	}

	groups := make(map[universe.ProofType]*proofTypeGroup, 2)
	for _, refresh := range refreshes {
		group, ok := groups[refresh.id.ProofType]
		if !ok {
			ns, err := namespaceForProof(refresh.id.ProofType)
			if err != nil {
				return err
			}

			group = &proofTypeGroup{
				ns:     ns,
				leaves: make(map[[32]byte]*mssmt.LeafNode),
			}
			groups[refresh.id.ProofType] = group
		}

		group.leaves[refresh.id.Bytes()] = multiverseLeafNode(
			refresh.id, refresh.root,
		)
		group.entries = append(group.entries, refresh)
	}

	for proofType, group := range groups {
		multiverseTree := mssmt.NewCompactedTree(
			newTreeStoreWrapperTx(dbTx, group.ns),
		)
		_, err := multiverseTree.InsertMany(ctx, group.leaves)
		if err != nil {
			return fmt.Errorf("multiverse tree insert "+
				"failed: %w", err)
		}

		// One multiverse root row covers every universe of the
		// proof type.
		multiverseRootID, err := dbTx.UpsertMultiverseRoot(
			ctx, UpsertMultiverseRoot{
				NamespaceRoot: group.ns,
				ProofType:     proofType.String(),
			},
		)
		if err != nil {
			return fmt.Errorf("unable to upsert multiverse "+
				"root: %w", err)
		}

		for _, entry := range group.entries {
			var assetIDBytes, groupKeyBytes []byte
			if entry.id.GroupKey == nil {
				assetIDBytes = entry.id.AssetID[:]
			} else {
				groupKeyBytes = schnorr.SerializePubKey(
					entry.id.GroupKey,
				)
			}

			leafNodeKey := entry.id.Bytes()
			_, err = dbTx.UpsertMultiverseLeaf(
				ctx, UpsertMultiverseLeaf{
					MultiverseRootID:  multiverseRootID,
					AssetID:           assetIDBytes,
					GroupKey:          groupKeyBytes,
					LeafNodeKey:       leafNodeKey[:],
					LeafNodeNamespace: group.ns,
				},
			)
			if err != nil {
				return fmt.Errorf("unable to upsert "+
					"multiverse leaf: %w", err)
			}
		}
	}

	return nil
}

// multiverseRootAndProof returns the current root of the multiverse tree for
// the given universe's proof type, along with the inclusion proof for the
// universe's leaf within it.
//
// NOTE: This function accepts a db transaction, as it's used when making
// broader DB updates.
func multiverseRootAndProof(ctx context.Context, dbTx BaseUniverseStore,
	id universe.Identifier) (mssmt.Node, *mssmt.Proof, error) {

	// Determine the multiverse namespace based on the proof type.
	multiverseNS, err := namespaceForProof(id.ProofType)
	if err != nil {
		return nil, nil, err
	}

	// Retrieve a handle to the multiverse tree.
	multiverseTree := mssmt.NewCompactedTree(
		newTreeStoreWrapperTx(dbTx, multiverseNS),
	)

	multiverseRoot, err := multiverseTree.Root(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get multiverse "+
			"root: %w", err)
	}

	multiverseInclusionProof, err := multiverseTree.MerkleProof(
		ctx, id.Bytes(),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get multiverse "+
			"proof: %w", err)
	}

	return multiverseRoot, multiverseInclusionProof, nil
}

// universeRootStatus indicates whether upserting a proof leaf into a
// universe tree created that tree or updated an existing one. The distinction
// drives cache invalidation: creating a universe changes which roots appear
// on which page of paginated root queries, while an update only changes the
// value of a single, already placed root.
type universeRootStatus uint8

const (
	// universeRootCreated indicates that the upsert inserted the first
	// leaf of the universe tree, creating it. This is deliberately the
	// zero value, so that a status that was never explicitly set drives
	// the safe, over-invalidating cache path (a full page cache wipe)
	// rather than the targeted one.
	universeRootCreated universeRootStatus = iota

	// universeRootUpdated indicates that the universe tree already
	// existed before the upsert.
	universeRootUpdated
)

// universeUpsertResult reports what an upsert of a proof leaf changed within
// its universe tree. Both fields are deliberately safe in their zero value,
// so an error return that never sets them drives the conservative path:
// a full cache wipe, and no new proof event.
type universeUpsertResult struct {
	// rootStatus indicates whether the upsert created the universe tree
	// or updated one that already existed.
	rootStatus universeRootStatus

	// leafInserted is true if the upsert created a new universe leaf, and
	// false if it replaced the proof of a leaf the universe already held.
	// Callers use this to avoid counting a re-registration of a leaf we
	// already have as a new proof.
	leafInserted bool

	// leafID is the primary key of the upserted universe leaf. It is only
	// set when the upsert succeeds.
	leafID int64
}

// universeLeafKey returns the tree key of the given leaf in the given universe.
// Issuance and transfer universes key a leaf by its asset ID as well as its
// outpoint and script key. Other universes keep the given key.
func universeLeafKey(id universe.Identifier, key universe.LeafKey,
	leaf *universe.Leaf) universe.LeafKey {

	switch id.ProofType {
	case universe.ProofTypeIssuance, universe.ProofTypeTransfer:
		return universe.NewAssetLeafKey(key, leaf.Asset.ID())

	default:
		return key
	}
}

// universeUpsertProofLeaf upserts a proof leaf within the universe tree (stored
// at the proof leaf key). It handles the insertion into the specific universe's
// SMT and updates the relevant database tables for that universe.
//
// This function returns the inserted/updated proof leaf, whether the upsert
// created the universe tree, whether it created the leaf itself, and the
// leaf's database id. It does NOT insert into the top-level multiverse tree.
//
// NOTE: This function accepts a db transaction, as it's used when making
// broader DB updates.
func universeUpsertProofLeaf(ctx context.Context, dbTx BaseUniverseStore,
	namespace string, proofType universe.ProofType,
	groupKey *btcec.PublicKey,
	key universe.LeafKey, leaf *universe.Leaf, metaReveal *proof.MetaReveal,
	blockHeight lfn.Option[uint32]) (*universe.Proof, universeUpsertResult,
	error) {

	// With the tree store created, we'll now obtain byte representation of
	// the minting key, as that'll be the key in the SMT itself.
	smtKey := key.UniverseKey()

	// The value stored in the MS-SMT will be the serialized Leaf, so we'll
	// convert that into raw bytes now.
	leafNode := leaf.SmtLeafNode()

	var groupKeyBytes []byte
	if groupKey != nil {
		groupKeyBytes = schnorr.SerializePubKey(groupKey)
	}

	// res reports what this upsert changed. Its zero value is the safe,
	// over-invalidating universeRootCreated with no leaf insertion, which
	// is what all error returns below hand back; the result is only
	// meaningful when the upsert succeeds.
	var res universeUpsertResult

	mintingPointBytes, err := encodeOutpoint(key.LeafOutPoint())
	if err != nil {
		return nil, res, err
	}

	scriptKeyBytes := schnorr.SerializePubKey(key.LeafScriptKey().PubKey)

	var (
		leafInclusionProof *mssmt.Proof
		universeRoot       mssmt.Node
	)

	// First, we'll instantiate a new compact tree instance from the backing
	// tree store.
	universeTree := mssmt.NewCompactedTree(
		newTreeStoreWrapperTx(dbTx, namespace),
	)

	// Determine whether this upsert creates the universe tree, at the
	// cost of one extra tree root read per upsert. An empty root is
	// equivalent to the tree being absent: deleting the last leaf of a
	// universe removes the whole tree (see
	// MultiverseStore.DeleteProofLeaf), so an existing tree always has a
	// non-empty root.
	existingRoot, err := universeTree.Root(ctx)
	if err != nil {
		return nil, res, err
	}
	if existingRoot.NodeHash() != mssmt.EmptyTreeRootHash {
		res.rootStatus = universeRootUpdated
	}

	// Whether we're about to create the leaf or replace the proof of one
	// we already hold decides if this counts as a new proof for the
	// universe stats. A universe tree that didn't exist can't have held
	// the leaf, so the lookup is only needed for an existing tree.
	var leafInserted bool
	switch res.rootStatus {
	case universeRootCreated:
		leafInserted = true

	case universeRootUpdated:
		_, err := dbTx.QueryUniverseLeafID(ctx, UniverseLeafIDQuery{
			Namespace:   namespace,
			LeafNodeKey: smtKey[:],
		})
		switch {
		case errors.Is(err, sql.ErrNoRows):
			leafInserted = true

		case err != nil:
			return nil, res, fmt.Errorf("unable to query "+
				"universe leaf: %w", err)
		}
	}

	// Now that we have a tree instance linked to this DB transaction, we'll
	// insert the leaf into the tree based on its SMT key.
	_, err = universeTree.Insert(ctx, smtKey, leafNode)
	if err != nil {
		return nil, res, err
	}

	// Next, we'll upsert the universe root in the DB, which gives us the
	// root ID that we'll use to insert the universe leaf overlay.
	universeRootID, err := dbTx.UpsertUniverseRoot(ctx, NewUniverseRoot{
		NamespaceRoot: namespace,
		AssetID:       fn.ByteSlice(leaf.ID()),
		GroupKey:      groupKeyBytes,
		ProofType:     sqlStr(proofType.String()),
	})
	if err != nil {
		return nil, res, err
	}

	// Before we insert the asset genesis, we'll insert the meta first. The
	// reveal may or may not be populated, which'll also insert the opaque
	// meta blob on disk.
	_, err = maybeUpsertAssetMeta(ctx, dbTx, &leaf.Genesis, metaReveal)
	if err != nil {
		return nil, res, err
	}

	// On the ingest path the archive has already decoded and memoized the
	// proof, so this avoids re-decoding the raw blob inside the write
	// transaction.
	leafProof, err := leaf.DecodedProof()
	if err != nil {
		return nil, res, err
	}

	// Upsert into the DB: the genesis point, asset genesis,
	// group key reveal, and the anchoring transaction for the issuance or
	// transfer.
	assetGenID, err := upsertAssetGen(
		ctx, dbTx, leaf.Genesis, leaf.GroupKey, leafProof,
	)
	if err != nil {
		return nil, res, err
	}

	// If the asset group supports supply commitments and this is an
	// issuance proof, then we may need to log the supply pre-commitment
	// output.
	err = maybeUpsertSupplyPreCommit(
		ctx, dbTx, proofType, *leafProof, metaReveal,
	)
	if err != nil {
		return nil, res, fmt.Errorf("unable to upsert supply "+
			"pre-commit: %w", err)
	}

	// If the block height isn't specified, then we'll attempt to extract it
	// from the proof itself.
	if blockHeight.IsNone() && leafProof.BlockHeight > 0 {
		blockHeight = lfn.Some(leafProof.BlockHeight)
	}

	sqlBlockHeight := lfn.MapOptionZ(
		blockHeight, func(num uint32) sql.NullInt32 {
			return sql.NullInt32{
				Int32: int32(num),
				Valid: true,
			}
		},
	)

	leafID, err := dbTx.UpsertUniverseLeaf(ctx, UpsertUniverseLeaf{
		AssetGenesisID:    assetGenID,
		ScriptKeyBytes:    scriptKeyBytes,
		UniverseRootID:    universeRootID,
		LeafNodeKey:       smtKey[:],
		LeafNodeNamespace: namespace,
		MintingPoint:      mintingPointBytes,
		BlockHeight:       sqlBlockHeight,
	})
	if err != nil {
		return nil, res, err
	}

	// Finally, we'll obtain the merkle proof from the tree for the leaf we
	// just inserted.
	leafInclusionProof, err = universeTree.MerkleProof(ctx, smtKey)
	if err != nil {
		return nil, res, err
	}

	// With the insertion complete, we'll now fetch the root of the tree as
	// it stands and return it to the caller.
	universeRoot, err = universeTree.Root(ctx)
	if err != nil {
		return nil, res, err
	}

	// The upsert succeeded, so the leaf-level outcome is now meaningful.
	res.leafInserted = leafInserted
	res.leafID = leafID

	// Return the proof containing only universe-level information.
	// Multiverse details will be added by the caller if needed.
	return &universe.Proof{
		LeafKey:                key,
		UniverseRoot:           universeRoot,
		UniverseInclusionProof: leafInclusionProof,
		Leaf:                   leaf,
	}, res, nil
}

// FetchProof retrieves a universe proof corresponding to the given key. If the
// key omits a script key, all proofs for the specified minting outpoint will be
// returned. If both the script key and minting outpoint are omitted, proofs for
// all inserted leaves in the universe will be returned.
func (b *BaseUniverseTree) FetchProof(ctx context.Context,
	universeKey universe.LeafKey) ([]*universe.Proof, error) {

	var (
		readTx = NewBaseUniverseReadTx()
		proofs []*universe.Proof
	)

	dbErr := b.db.ExecTx(ctx, &readTx, func(dbTx BaseUniverseStore) error {
		var err error
		proofs, err = universeFetchProofLeaf(
			ctx, b.id, universeKey, dbTx,
		)
		return err
	})
	if dbErr != nil {
		return nil, dbErr
	}

	return proofs, nil
}

// leafKeyFilter returns the script key and asset ID that select the leaves
// matching the given key at its outpoint. Either is nil when the key leaves it
// open: a key without a script key matches every leaf at its outpoint, and a
// key without an asset ID matches every leaf at its outpoint and script key.
func leafKeyFilter(key universe.LeafKey) ([]byte, []byte) {
	switch key := key.(type) {
	case universe.BaseLeafKey:
		if key.ScriptKey == nil {
			return nil, nil
		}

		return schnorr.SerializePubKey(key.ScriptKey.PubKey), nil

	case universe.AssetLeafKey:
		var scriptKey []byte
		if key.ScriptKey != nil {
			scriptKey = schnorr.SerializePubKey(
				key.ScriptKey.PubKey,
			)
		}

		return scriptKey, fn.ByteSlice(key.AssetID)

	default:
		scriptKey := key.LeafScriptKey()

		return schnorr.SerializePubKey(scriptKey.PubKey), nil
	}
}

// universeFetchProofLeaf returns proof leaves for the target universe.
//
// If the given universe leaf key doesn't have a script key specified, then a
// proof will be returned for each minting outpoint. A key with a script key
// but no asset ID must match a single leaf, or ErrAmbiguousLeafKey is
// returned.
//
// NOTE: This function accepts a database transaction and is called when making
// broader DB updates.
func universeFetchProofLeaf(ctx context.Context,
	id universe.Identifier, universeKey universe.LeafKey,
	dbTx BaseUniverseStore) ([]*universe.Proof, error) {

	namespace := id.String()

	// Depending on the universeKey, we'll either be fetching the details of
	// a specific issuance, or each issuance for that minting outpoint.
	targetScriptKey, targetAssetID := leafKeyFilter(universeKey)

	mintingPointBytes, err := encodeOutpoint(universeKey.LeafOutPoint())
	if err != nil {
		return nil, err
	}

	var proofs []*universe.Proof

	// First, we'll make a new instance of the universe tree, as we'll query
	// it directly to obtain the set of leaves we care about.
	universeTree := mssmt.NewCompactedTree(
		newTreeStoreWrapperTx(dbTx, namespace),
	)

	// Each response will include a merkle proof of inclusion for the root,
	// so we'll obtain that now.
	rootNode, err := universeTree.Root(ctx)
	if err != nil {
		return nil, err
	}

	// Now that we have the tree, we'll query the set of Universe leaves we
	// have directly to determine which ones we care about.
	//
	// If the script key is blank, then we'll fetch all the leaves in the
	// tree. A key without an asset ID can match the leaves of several
	// assets of a group at one outpoint and script key, and names a
	// single leaf only if it matches one, so two leaves are enough to
	// tell.
	numLimit := noLeavesLimit
	byLocation := targetScriptKey != nil && targetAssetID == nil
	if byLocation {
		numLimit = 2
	}
	universeLeaves, err := dbTx.QueryUniverseLeaves(ctx, UniverseLeafQuery{
		MintingPointBytes: mintingPointBytes,
		ScriptKeyBytes:    targetScriptKey,
		AssetID:           targetAssetID,
		Namespace:         namespace,
		NumLimit:          numLimit,
	})
	if err != nil {
		return nil, err
	}

	switch {
	case len(universeLeaves) == 0:
		return nil, fmt.Errorf("%w (uni=%v, outpoint=%v, "+
			"script_key=%x)", universe.ErrNoUniverseProofFound,
			id.StringForLog(), universeKey.LeafOutPoint().String(),
			targetScriptKey)

	case byLocation && len(universeLeaves) > 1:
		return nil, fmt.Errorf("%w (uni=%v, outpoint=%v, "+
			"script_key=%x)", universe.ErrAmbiguousLeafKey,
			id.StringForLog(), universeKey.LeafOutPoint().String(),
			targetScriptKey)
	}

	// Now that we have all the leaves we need to query, we'll look each up
	// them up in the universe tree, obtaining a merkle proof for each of
	// them along the way.
	err = fn.ForEachErr(universeLeaves, func(leaf UniverseLeaf) error {
		scriptPub, err := schnorr.ParsePubKey(leaf.ScriptKeyBytes)
		if err != nil {
			return err
		}
		scriptKey := asset.NewScriptKey(scriptPub)

		var assetID asset.ID
		copy(assetID[:], leaf.AssetID)

		// Next, we'll fetch the leaf node from the tree and also obtain
		// a merkle proof for the leaf alongside it.
		leafKey := universe.AssetLeafKey{
			BaseLeafKey: universe.BaseLeafKey{
				OutPoint:  universeKey.LeafOutPoint(),
				ScriptKey: &scriptKey,
			},
			AssetID: assetID,
		}
		var smtKey [32]byte
		copy(smtKey[:], leaf.LeafNodeKey)
		leafProof, err := universeTree.MerkleProof(ctx, smtKey)
		if err != nil {
			return err
		}

		leafAssetGen, err := fetchGenesis(ctx, dbTx, leaf.GenAssetID)
		if err != nil {
			return err
		}

		// We only need to obtain the asset at this point, so we'll do
		// a sparse decode here to decode only the asset record.
		var leafAsset asset.Asset
		assetRecord := proof.AssetLeafRecord(&leafAsset)
		err = proof.SparseDecode(
			bytes.NewReader(leaf.GenesisProof), assetRecord,
		)
		if err != nil {
			return fmt.Errorf("unable to decode proof: %w", err)
		}

		issuanceProof := &universe.Proof{
			LeafKey:                leafKey,
			UniverseRoot:           rootNode,
			UniverseInclusionProof: leafProof,
			Leaf: &universe.Leaf{
				GenesisWithGroup: universe.GenesisWithGroup{
					Genesis: leafAssetGen,
				},
				RawProof: leaf.GenesisProof,
				Asset:    &leafAsset,
				Amt:      uint64(leaf.SumAmt),
			},
		}
		if id.GroupKey != nil {
			leafAssetGroup, err := fetchGroupByGenesis(
				ctx, dbTx, leaf.GenAssetID,
			)
			if err != nil {
				return err
			}

			issuanceProof.Leaf.GroupKey = &asset.GroupKey{
				GroupPubKey: *id.GroupKey,
				Witness:     leafAssetGroup.Witness,
			}
		}

		proofs = append(proofs, issuanceProof)

		return nil
	})
	if err != nil {
		return nil, err
	}

	return proofs, nil
}

// mintingKeys returns all the leaf entries in the target universe,
// each pairing a universe key with the MS-SMT node hash that
// commits to the leaf's content.
func mintingKeys(ctx context.Context, dbTx BaseUniverseStore,
	q universe.UniverseLeafKeysQuery,
	namespace string) ([]universe.LeafEntry, error) {

	universeKeys, err := dbTx.FetchUniverseKeys(
		ctx, UniverseLeafKeysQuery{
			Namespace:     namespace,
			SortDirection: sqlInt16(q.SortDirection),
			NumOffset:     q.Offset,
			NumLimit: func() int32 {
				if q.Limit == 0 {
					return universe.RequestPageSize
				}

				return q.Limit
			}(),
		},
	)
	if err != nil {
		return nil, err
	}

	var entries []universe.LeafEntry
	err = fn.ForEachErr(universeKeys, func(key UniverseKeys) error {
		scriptKeyPub, err := schnorr.ParsePubKey(
			key.ScriptKeyBytes,
		)
		if err != nil {
			return err
		}
		scriptKey := asset.NewScriptKey(scriptKeyPub)

		var genPoint wire.OutPoint
		err = readOutPoint(
			bytes.NewReader(key.MintingPoint), 0, 0,
			&genPoint,
		)
		if err != nil {
			return err
		}

		// The canonical leaf hash H(value || sum) commits to the
		// leaf's content independently of tree shape, unlike the
		// compacted-leaf hash_key stored in mssmt_nodes (which
		// commits to the subtree root at the leaf's height and so
		// varies with the enclosing tree). Reconstruct it from
		// the leaf's stored value + sum.
		nodeHash := mssmt.NewLeafNode(
			key.LeafValue, uint64(key.LeafSum),
		).NodeHash()

		var assetID asset.ID
		copy(assetID[:], key.AssetID)

		entries = append(entries, universe.LeafEntry{
			Key: universe.AssetLeafKey{
				BaseLeafKey: universe.BaseLeafKey{
					OutPoint:  genPoint,
					ScriptKey: &scriptKey,
				},
				AssetID: assetID,
			},
			NodeHash: fn.Some(nodeHash),
		})

		return nil
	})
	if err != nil {
		return nil, err
	}

	return entries, nil
}

// FetchKeys retrieves all leaf entries from the universe tree.
func (b *BaseUniverseTree) FetchKeys(ctx context.Context,
	q universe.UniverseLeafKeysQuery) ([]universe.LeafEntry, error) {

	var leafKeys []universe.LeafEntry

	readTx := NewBaseUniverseReadTx()
	dbErr := b.db.ExecTx(ctx, &readTx, func(db BaseUniverseStore) error {
		dbLeaves, err := mintingKeys(ctx, db, q, b.smtNamespace)
		if err != nil {
			return err
		}

		leafKeys = dbLeaves

		return nil
	})
	if dbErr != nil {
		return nil, dbErr
	}

	return leafKeys, nil
}

// FetchLeaves retrieves leaves from the universe tree, paginated
// according to the given query.
func (b *BaseUniverseTree) FetchLeaves(ctx context.Context,
	q universe.FetchLeavesQuery) ([]universe.Leaf, error) {

	var leaves []universe.Leaf

	readTx := NewBaseUniverseReadTx()
	dbErr := b.db.ExecTx(ctx, &readTx, func(db BaseUniverseStore) error {
		limit := q.Limit
		if limit == 0 {
			limit = universe.RequestPageSize
		}

		universeLeaves, err := db.QueryUniverseLeaves(
			ctx, UniverseLeafQuery{
				Namespace:     b.smtNamespace,
				SortDirection: sqlInt16(q.SortDirection),
				NumOffset:     q.Offset,
				NumLimit:      limit,
			},
		)
		if err != nil {
			return err
		}

		return fn.ForEachErr(universeLeaves, func(dbLeaf UniverseLeaf) error {
			// For each leaf, we'll decode the proof, and then also
			// fetch the genesis asset information for that leaf.
			leafAssetGen, err := fetchGenesis(
				ctx, db, dbLeaf.GenAssetID,
			)
			if err != nil {
				return err
			}

			var genProof proof.Proof
			err = genProof.Decode(bytes.NewReader(
				dbLeaf.GenesisProof,
			))
			if err != nil {
				return fmt.Errorf("unable to decode proof: %w",
					err)
			}

			// Now that we have the leaves, we'll encode them all
			// into the set of minting leaves.
			leaf := universe.Leaf{
				GenesisWithGroup: universe.GenesisWithGroup{
					Genesis: leafAssetGen,
				},
				RawProof: dbLeaf.GenesisProof,
				Asset:    &genProof.Asset,
				Amt:      uint64(dbLeaf.SumAmt),
			}
			if b.id.GroupKey != nil {
				leaf.GroupKey = &asset.GroupKey{
					GroupPubKey: *b.id.GroupKey,
				}
			}

			leaves = append(leaves, leaf)

			return nil
		})
	})
	if dbErr != nil {
		return nil, dbErr
	}

	return leaves, nil
}

// universeDeleteProofLeaf deletes a single proof leaf from the universe
// tree. It removes the leaf from the MSSMT and deletes the corresponding
// universe_leaves row. A key without an asset ID must match a single leaf.
// The new universe root is returned.
//
// NOTE: This function accepts a db transaction, as it's used when making
// broader DB updates.
func universeDeleteProofLeaf(ctx context.Context,
	dbTx BaseUniverseStore, namespace string,
	key universe.LeafKey) (mssmt.Node, error) {

	mintingPointBytes, err := encodeOutpoint(key.LeafOutPoint())
	if err != nil {
		return nil, err
	}

	// Only leaves the universe holds are deleted, so the tree never
	// deletes a key it doesn't contain.
	scriptKeyBytes, assetIDBytes := leafKeyFilter(key)
	leaves, err := dbTx.QueryUniverseLeaves(ctx, UniverseLeafQuery{
		MintingPointBytes: mintingPointBytes,
		ScriptKeyBytes:    scriptKeyBytes,
		AssetID:           assetIDBytes,
		Namespace:         namespace,
		NumLimit:          noLeavesLimit,
	})
	if err != nil {
		return nil, err
	}
	switch {
	case len(leaves) == 0:
		return nil, fmt.Errorf("%w (namespace=%v, outpoint=%v)",
			universe.ErrNoUniverseProofFound, namespace,
			key.LeafOutPoint())

	// A key without an asset ID names a single leaf only if the universe
	// holds one leaf at its outpoint and script key.
	case assetIDBytes == nil && len(leaves) > 1:
		return nil, fmt.Errorf("%w (namespace=%v, outpoint=%v)",
			universe.ErrAmbiguousLeafKey, namespace,
			key.LeafOutPoint())
	}

	universeTree := mssmt.NewCompactedTree(
		newTreeStoreWrapperTx(dbTx, namespace),
	)

	for _, leaf := range leaves {
		var smtKey [32]byte
		copy(smtKey[:], leaf.LeafNodeKey)

		// Delete the leaf from the MSSMT by inserting an empty leaf.
		_, err := universeTree.Delete(ctx, smtKey)
		if err != nil {
			return nil, fmt.Errorf("unable to delete MSSMT "+
				"leaf: %w", err)
		}

		// Delete the corresponding universe_leaves row.
		err = dbTx.DeleteUniverseLeaf(ctx, DeleteUniverseLeafParams{
			Namespace:   namespace,
			LeafNodeKey: leaf.LeafNodeKey,
		})
		if err != nil {
			return nil, fmt.Errorf("unable to delete universe "+
				"leaf row: %w", err)
		}
	}

	// Return the new root after deletion.
	newRoot, err := universeTree.Root(ctx)
	if err != nil {
		return nil, fmt.Errorf("unable to get tree root: %w",
			err)
	}

	return newRoot, nil
}

// DeleteProofLeaf deletes a single proof leaf from the universe tree.
func (b *BaseUniverseTree) DeleteProofLeaf(ctx context.Context,
	key universe.LeafKey) (string, error) {

	var writeTx BaseUniverseStoreOptions

	dbErr := b.db.ExecTx(
		ctx, &writeTx, func(dbTx BaseUniverseStore) error {
			_, err := universeDeleteProofLeaf(
				ctx, dbTx, b.id.String(), key,
			)
			return err
		},
	)

	return b.smtNamespace, dbErr
}

// deleteUniverses deletes the entire universe for a given namespace.
func deleteUniverseTree(ctx context.Context,
	db BaseUniverseStore, id universe.Identifier) error {

	namespace := id.String()

	// Instantiate a compact tree so we can delete the MS-SMT
	// backing the universe.
	universeTree := mssmt.NewCompactedTree(
		newTreeStoreWrapperTx(db, namespace),
	)

	// Delete all MS-SMT nodes backing the universe tree.
	err := universeTree.DeleteAllNodes(ctx)
	if err != nil {
		return fmt.Errorf("failed to delete universe MS-SMT"+
			"nodes: %w", err)
	}

	// Delete all leaves in the universe table.
	err = db.DeleteUniverseLeaves(ctx, namespace)
	if err != nil {
		return fmt.Errorf("failed to delete universe leaves: %w",
			err)
	}

	// Delete the root node of the MS-SMT backing the universe.
	err = universeTree.DeleteRoot(ctx)
	if err != nil {
		return fmt.Errorf("failed to delete universe MS-SMT"+
			"tree root: %w", err)
	}

	// Delete any events related to this universe.
	err = db.DeleteUniverseEvents(ctx, namespace)
	if err != nil {
		return fmt.Errorf("failed to delete universe events: "+
			"%w", err)
	}

	// Delete the universe root from the universe table.
	err = db.DeleteUniverseRoot(ctx, namespace)
	if err != nil {
		return fmt.Errorf("failed to delete universe root: %w",
			err)
	}

	multiverseNS, err := namespaceForProof(id.ProofType)
	if err != nil {
		return err
	}
	err = db.DeleteMultiverseLeaf(ctx, DeleteMultiverseLeaf{
		Namespace:   multiverseNS,
		LeafNodeKey: fn.ByteSlice(id.Bytes()),
	})
	if err != nil {
		return fmt.Errorf("unable to delete multiverse "+
			"leaf: %w", err)
	}

	err = db.DeleteMultiverseRoot(ctx, multiverseNS)
	if err != nil {
		return fmt.Errorf("unable to delete multiverse "+
			"root: %w", err)
	}

	return nil
}

// DeleteUniverse deletes the entire universe tree.
//
// NOTE: This method writes the shared multiverse namespaces inline,
// without MultiverseStore's multiverse write lock; the same caveat as
// on UpsertProofLeaf applies.
func (b *BaseUniverseTree) DeleteUniverse(ctx context.Context) (string, error) {
	var writeTx BaseUniverseStoreOptions

	dbErr := b.db.ExecTx(ctx, &writeTx, func(db BaseUniverseStore) error {
		return deleteUniverseTree(ctx, db, b.id)
	})

	return b.smtNamespace, dbErr
}

var _ universe.StorageBackend = (*BaseUniverseTree)(nil)
