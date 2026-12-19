package tapdb

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/lightninglabs/taproot-assets/universe"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
)

const (
	// issuanceMultiverseNS is the namespace used for the multiverse
	// transfer proofs.
	issuanceMultiverseNS = "multiverse-issuance"

	// transferMultiverseNS is the namespace used for the multiverse
	// issuance proofs.
	transferMultiverseNS = "multiverse-transfer"
)

var (
	// ErrNoMultiverseRoot is returned when no universe root is found for
	// the target proof type.
	ErrNoMultiverseRoot = errors.New("no multiverse root found")

	// ErrMultiverseInconsistent is returned when a fetched multiverse
	// proof repeatedly fails to commit to the universe root fetched
	// in the same snapshot, even after awaiting multiverse flushes of
	// the universe. It marks transient contention — concurrent
	// inserts into the universe holding the inconsistency window open
	// — not corruption: the fetch is retryable, and the RPC layer
	// maps this error to a transient status rather than a permanent
	// failure.
	ErrMultiverseInconsistent = errors.New(
		"multiverse proof inconsistent with universe root",
	)
)

const (
	// maxFetchAttempts bounds the number of snapshot reads a proof
	// fetch performs before reporting the universe as transiently
	// inconsistent.
	maxFetchAttempts = 5

	// fetchRetryInitialBackoff is the delay before the second proof
	// fetch attempt. It doubles per attempt, up to
	// fetchRetryMaxBackoff.
	fetchRetryInitialBackoff = 20 * time.Millisecond

	// fetchRetryMaxBackoff caps the backoff between proof fetch
	// attempts.
	fetchRetryMaxBackoff = 250 * time.Millisecond
)

type (
	// BaseUniverseRoot is the type returned from the UniverseRoots query.
	BaseUniverseRoot = sqlc.UniverseRootsRow

	// UniverseRootsParams are the parameters for the UniverseRoots query.
	UniverseRootsParams = sqlc.UniverseRootsParams

	// MultiverseRoot is the root of a multiverse tree. Two trees exist:
	// issuance and transfers.
	MultiverseRoot = sqlc.FetchMultiverseRootRow

	// MultiverseLeaf is a leaf in a multiverse.
	MultiverseLeaf = sqlc.QueryMultiverseLeavesRow

	// QueryMultiverseLeaves is used to query for a set of leaves based on
	// the proof type and asset ID (or group key)
	QueryMultiverseLeaves = sqlc.QueryMultiverseLeavesParams

	// UniverseLeavesSinceQuery is used to query for the insertion-ordered
	// set of leaves inserted after a given sequence number.
	UniverseLeavesSinceQuery = sqlc.FetchUniverseLeavesSinceParams

	// UniverseLeafDeltaRow is one row of the insertion-ordered leaf
	// delta query.
	UniverseLeafDeltaRow = sqlc.FetchUniverseLeavesSinceRow
)

// BaseMultiverseStore is used to interact with a set of base universe
// roots, also known as a multiverse.
type BaseMultiverseStore interface {
	BaseUniverseStore

	// UniverseRoots returns the set of active universe roots for a given
	// Multiverse type.
	UniverseRoots(ctx context.Context,
		params UniverseRootsParams) ([]BaseUniverseRoot, error)

	// UniverseRootsAfterID returns a page of universe roots ordered
	// by their table id, starting after the given id. Unlike the
	// offset pagination of UniverseRoots, this keyset form costs the
	// same for every page.
	UniverseRootsAfterID(ctx context.Context,
		arg sqlc.UniverseRootsAfterIDParams) (
		[]sqlc.UniverseRootsAfterIDRow, error)

	// QueryMultiverseLeaves is used to query for the set of leaves that
	// reside in a multiverse tree.
	QueryMultiverseLeaves(ctx context.Context,
		arg QueryMultiverseLeaves) ([]MultiverseLeaf, error)

	// QueryMultiverseLeafByKey returns the universe root committed to by
	// the multiverse leaf with the given key in the given multiverse
	// namespace, using the index on the leaf's key.
	QueryMultiverseLeafByKey(ctx context.Context,
		arg sqlc.QueryMultiverseLeafByKeyParams) (
		[]sqlc.QueryMultiverseLeafByKeyRow, error)

	// FetchMultiverseRoot returns the root of the multiverse tree for a
	// given target namespace (proof type in this case).
	FetchMultiverseRoot(ctx context.Context,
		proofNamespace string) (MultiverseRoot, error)

	// FetchUniverseLeavesSince returns leaves inserted after the given
	// sequence number, in insertion order, across all issuance and
	// transfer universes.
	FetchUniverseLeavesSince(ctx context.Context,
		arg UniverseLeavesSinceQuery) ([]UniverseLeafDeltaRow, error)

	// MaxUniverseLeafJournalSeq returns the highest committed leaf
	// journal seq, or zero for an empty journal.
	MaxUniverseLeafJournalSeq(ctx context.Context) (int64, error)
}

// BaseMultiverseOptions is the set of options for multiverse queries.
type BaseMultiverseOptions struct {
	readOnly bool
}

// ReadOnly returns true if the transaction is read-only.
func (b *BaseMultiverseOptions) ReadOnly() bool {
	return b.readOnly
}

// NewBaseMultiverseReadTx creates a new read-only transaction for the
// multiverse.
func NewBaseMultiverseReadTx() BaseMultiverseOptions {
	return BaseMultiverseOptions{
		readOnly: true,
	}
}

// BatchedMultiverse is a wrapper around the base multiverse that allows us to
// perform batch transactional database queries with all the relevant query
// interfaces.
type BatchedMultiverse interface {
	BaseMultiverseStore

	BatchedTx[BaseMultiverseStore]
}

// MultiverseStoreConfig is the set of configuration options for the multiverse
// store.
type MultiverseStoreConfig struct {
	// Caches is the set of cache configurations for the multiverse store.
	Caches MultiverseCacheConfig
}

// DefaultMultiverseStoreConfig returns the default configuration for the
// multiverse store.
func DefaultMultiverseStoreConfig() *MultiverseStoreConfig {
	return &MultiverseStoreConfig{
		Caches: DefaultMultiverseCacheConfig(),
	}
}

// MultiverseStore implements the persistent storage for a multiverse.
//
// NOTE: This implements the universe.MultiverseArchive interface.
type MultiverseStore struct {
	db BatchedMultiverse

	cfg *MultiverseStoreConfig

	syncerCache *syncerRootNodeCache

	rootNodeCache *rootNodeCache

	proofCache *universeProofCache

	leafKeysCache *universeLeafPageCache

	// rootCoalescer batches all writes to the shared multiverse
	// trees, so proof insert transactions never touch rows that are
	// contended across universes.
	rootCoalescer *multiverseRootCoalescer

	// reconcileBatchSize is the number of universes repaired per
	// coalescer submission during startup reconciliation. It defaults
	// to defaultReconcileBatchSize and is only overridden in tests.
	reconcileBatchSize int

	// fetchRetryBackoff is the delay before the second proof fetch
	// attempt on an inconsistent snapshot. It defaults to
	// fetchRetryInitialBackoff and is only overridden in tests.
	fetchRetryBackoff time.Duration

	// reconcilePageSize is the number of universe roots the
	// reconciliation divergence scan reads per page. It defaults to
	// universe.RequestPageSize and is only overridden in tests.
	reconcilePageSize int32

	// multiverseWriteMu serializes all multiverse writes in this
	// process: the coalescer's flushes and the deletion paths. It
	// keeps the post-commit cache maintenance of those writers in
	// commit order, and keeps their transactions from aborting each
	// other under serializable isolation. It is not what makes
	// concurrent multiverse writes safe: that is the database's
	// serializable isolation, which also covers writers outside this
	// process, such as a second tapd sharing the database.
	multiverseWriteMu sync.Mutex

	// transferProofDistributor is an event distributor that will be used to
	// notify subscribers about new proof leaves that are added to the
	// multiverse. This is used to notify the custodian about new incoming
	// proofs. And since the custodian is only interested in transfer
	// proofs, we only signal on transfer proofs.
	transferProofDistributor *fn.EventDistributor[proof.Blob]
}

// NewMultiverseStore creates a new multiverse DB store handle.
func NewMultiverseStore(db BatchedMultiverse,
	cfg *MultiverseStoreConfig) (*MultiverseStore, error) {

	proofCacheSize, err := cfg.Caches.maxProofCacheSizeBytes()
	if err != nil {
		return nil, fmt.Errorf("parse max proof cache size: %w", err)
	}

	store := &MultiverseStore{
		db:  db,
		cfg: cfg,
		syncerCache: newSyncerRootNodeCache(
			cfg.Caches.SyncerCacheEnabled,
			cfg.Caches.SyncerCachePreAllocSize,
		),
		rootNodeCache: newRootNodeCache(
			cfg.Caches.RootNodePageCacheSize,
		),
		proofCache: newUniverseProofCache(proofCacheSize),
		leafKeysCache: newUniverseLeafPageCache(
			cfg.Caches.LeavesNumCachedUniverses,
			cfg.Caches.LeavesPerUniverse,
		),
		transferProofDistributor: fn.NewEventDistributor[proof.Blob](),
		reconcileBatchSize:       defaultReconcileBatchSize,
		reconcilePageSize:        universe.RequestPageSize,
		fetchRetryBackoff:        fetchRetryInitialBackoff,
	}
	store.rootCoalescer = newMultiverseRootCoalescer(
		db, &store.multiverseWriteMu,
	)

	// Install flushed roots into the syncer cache from the flush
	// callback: flushes run one at a time and derive the current
	// root, so installs done here arrive in commit order per
	// universe and can never regress a cached root, unlike installs
	// from the unordered post-commit sections of concurrent inserts.
	store.rootCoalescer.onRefresh = store.syncerCache.addOrReplace

	// A failed flush never reports its universes through onRefresh,
	// so their cached roots would stay stale until their universes
	// are written again. Rebuild the cache from the database instead.
	store.rootCoalescer.onFlushError = store.syncerCache.invalidate

	return store, nil
}

// Stop winds down the store's background multiverse flusher. A flush
// transaction already in flight completes or fails on its own; callers
// still awaiting a flush receive an error. Universe leaves already
// committed stay durable, and multiverse updates abandoned here are
// repaired by ReconcileMultiverse at the next startup.
func (b *MultiverseStore) Stop() {
	b.rootCoalescer.stop()
}

// namespaceForProof returns the multiverse namespace used for the given proof
// type.
func namespaceForProof(proofType universe.ProofType) (string, error) {
	switch proofType {
	case universe.ProofTypeIssuance:
		return issuanceMultiverseNS, nil

	case universe.ProofTypeTransfer:
		return transferMultiverseNS, nil

	default:
		return "", fmt.Errorf("unsupported proof type for "+
			"multiverse: %v",
			proofType)
	}
}

// CollectCacheStats collects the cache stats for the multiverse store and
// adds them to the provided hits and misses maps. The keys in the maps are
// prefixed with "multiverse_" to distinguish them from other caches.
func (b *MultiverseStore) CollectCacheStats(hits, misses map[string]int64) {
	caches := []*cacheLogger{
		b.syncerCache.cacheLogger, b.rootNodeCache.cacheLogger,
		b.proofCache.cacheLogger, b.leafKeysCache.cacheLogger,
	}
	for _, cache := range caches {
		if cache == nil {
			continue
		}

		hits["multiverse_"+cache.name] = cache.hit.Load()
		misses["multiverse_"+cache.name] = cache.miss.Load()
	}
}

// MultiverseRootNode returns the root multiverse node for the given proof
// type.
func (b *MultiverseStore) MultiverseRootNode(ctx context.Context,
	proofType universe.ProofType) (fn.Option[universe.MultiverseRoot],
	error) {

	none := fn.None[universe.MultiverseRoot]()

	multiverseNS, err := namespaceForProof(proofType)
	if err != nil {
		return none, err
	}

	var rootNode universe.MultiverseRoot

	readTx := NewBaseUniverseReadTx()
	dbErr := b.db.ExecTx(ctx, &readTx, func(db BaseMultiverseStore) error {
		multiverseRoot, err := db.FetchMultiverseRoot(ctx, multiverseNS)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return ErrNoMultiverseRoot

		case err != nil:
			return err
		}

		nodeHash, err := newKey(multiverseRoot.MultiverseRootHash[:])
		if err != nil {
			return err
		}

		smtRoot := mssmt.NewComputedBranch(
			nodeHash, uint64(multiverseRoot.MultiverseRootSum),
		)

		rootNode = universe.MultiverseRoot{
			Node:      smtRoot,
			ProofType: proofType,
		}

		return nil
	})
	if dbErr != nil {
		return none, dbErr
	}

	return fn.Some(rootNode), nil
}

// UniverseRootNode returns the Universe root node for the given asset ID.
func (b *MultiverseStore) UniverseRootNode(ctx context.Context,
	id universe.Identifier) (universe.Root, error) {

	// For an individual universe root node, we always fetch it from the
	// syncer cache, as that should have all root nodes that are currently
	// known. We never update the syncer cache on a cache miss of a single
	// root node, as that shouldn't happen (unless the cache is empty).
	// This will always return nil if the cache is disabled, so we don't
	// need an extra indentation for that check here.
	rootNode := b.syncerCache.fetchRoot(id)
	if rootNode != nil {
		return *rootNode, nil
	}

	// If the cache hasn't been filled yet, we'll populate it now,
	// given it is enabled. Fills are serialized internally, and the
	// filler holds no cache lock across its database reads, so
	// concurrent cache maintenance never stalls behind this.
	if b.syncerCache.needsFill() && b.cfg.Caches.SyncerCacheEnabled {
		err := b.fillSyncerCache(ctx)
		if err != nil {
			return universe.Root{}, fmt.Errorf("error filling "+
				"syncer cache: %w", err)
		}

		// We now try again to fetch the root node from the cache.
		rootNode = b.syncerCache.fetchRoot(id)
		if rootNode != nil {
			return *rootNode, nil
		}

		// Still no luck with the cache (a discarded fill, or a
		// universe unknown to the database), so we'll go to the
		// secondary cache or the disk to fetch it.
		log.Warnf("Fetching root node from disk for id %v, cache miss "+
			"even after filling the cache", id)
	}

	var universeRoot UniverseRoot

	universeNamespace := id.String()

	readTx := NewBaseUniverseReadTx()

	dbErr := b.db.ExecTx(ctx, &readTx, func(db BaseMultiverseStore) error {
		dbRoot, err := db.FetchUniverseRoot(ctx, universeNamespace)
		if err != nil {
			return err
		}

		universeRoot = dbRoot
		return nil
	})
	switch {
	case errors.Is(dbErr, sql.ErrNoRows):
		return universe.Root{}, universe.ErrNoUniverseRoot
	case dbErr != nil:
		return universe.Root{}, dbErr
	}

	var nodeHash mssmt.NodeHash
	copy(nodeHash[:], universeRoot.RootHash[:])
	smtNode := mssmt.NewComputedNode(
		nodeHash, uint64(universeRoot.RootSum),
	)

	dbRoot := universe.Root{
		ID:        id,
		Node:      smtNode,
		AssetName: universeRoot.AssetName,
	}

	return dbRoot, nil
}

// UniverseLeafKeys returns the set of leaf entries for the given
// universe. Each entry pairs the leaf's universe key with the
// MS-SMT node hash committing to its content.
func (b *MultiverseStore) UniverseLeafKeys(ctx context.Context,
	q universe.UniverseLeafKeysQuery) ([]universe.LeafEntry, error) {

	// First, check to see if we have the leaf entries cached.
	leafKeys := b.leafKeysCache.fetchLeafKeys(q)
	if len(leafKeys) > 0 {
		return leafKeys, nil
	}

	// The leaves weren't populated, so we'll go to disk to fetch it.
	b.leafKeysCache.Lock()
	defer b.leafKeysCache.Unlock()

	// While we were waiting for the lock, the cache might have been
	// populated, so we'll check that now.
	leafKeys = b.leafKeysCache.fetchLeafKeys(q)
	if len(leafKeys) > 0 {
		return leafKeys, nil
	}

	// Otherwise, we'll read it from disk, then add it to our cache.
	readTx := NewBaseUniverseReadTx()
	dbErr := b.db.ExecTx(ctx, &readTx, func(db BaseMultiverseStore) error {
		dbLeaves, err := mintingKeys(ctx, db, q, q.Id.String())
		if err != nil {
			return err
		}

		leafKeys = dbLeaves

		return nil
	})
	if dbErr != nil {
		return nil, dbErr
	}

	b.leafKeysCache.cacheLeafKeys(q, leafKeys)

	return leafKeys, nil
}

// RootNodes returns the complete set of known base universe root nodes for the
// set of base universes tracked in the multiverse.
func (b *MultiverseStore) RootNodes(ctx context.Context,
	q universe.RootNodesQuery) ([]universe.Root, error) {

	// Is this a query for the syncer cache (ascending and
	// WithAmountsById=false)? This cache is complete (all root nodes) and
	// can be directly sliced into, but it doesn't have any amounts by ID
	// and doesn't support descending order.
	if isQueryForSyncerCache(q) && b.cfg.Caches.SyncerCacheEnabled {
		// First, check to see if we have the root nodes cached in the
		// syncer cache.
		rootNodes, emptyPage := b.syncerCache.fetchRoots(q)
		if len(rootNodes) > 0 || emptyPage {
			return rootNodes, nil
		}

		// If the cache hasn't been filled yet, we'll populate it
		// now. Fills are serialized internally, and the filler holds
		// no cache lock across its database reads, so concurrent
		// cache maintenance never stalls behind this.
		if b.syncerCache.needsFill() {
			err := b.fillSyncerCache(ctx)
			if err != nil {
				return nil, fmt.Errorf("error filling syncer "+
					"cache: %w", err)
			}

			// We now try again to fetch the root nodes page from
			// the cache.
			rootNodes, emptyPage = b.syncerCache.fetchRoots(q)
			if len(rootNodes) > 0 || emptyPage {
				return rootNodes, nil
			}

			// Still no luck with the cache (a discarded fill, or
			// a page past the end), so we'll go to the secondary
			// cache or disk to fetch it.
			log.Warnf("Fetching root nodes page from disk for "+
				"query %v, cache miss even after filling the "+
				"cache", q)
		}
	}

	// Attempt to read directly from the root node cache next. This
	// secondary cache only contains the last few pages of root nodes that
	// were queried with parameters the syncer doesn't use. This might serve
	// some UI requests where the first few pages are queried multiple
	// times, so an LRU based cache that's smaller makes sense..
	rootNodes := b.rootNodeCache.fetchRoots(q, false)
	if len(rootNodes) > 0 {
		log.Tracef("read %d root nodes from cache", len(rootNodes))
		return rootNodes, nil
	}

	b.rootNodeCache.Lock()
	defer b.rootNodeCache.Unlock()

	// Check to see if the cache was populated while we were waiting for
	// the mutex.
	rootNodes = b.rootNodeCache.fetchRoots(q, true)
	if len(rootNodes) > 0 {
		log.Tracef("read %d root nodes from cache", len(rootNodes))
		return rootNodes, nil
	}

	now := time.Now()

	params := sqlc.UniverseRootsParams{
		SortDirection: sqlInt16(q.SortDirection),
		NumOffset:     q.Offset,
		NumLimit: func() int32 {
			if q.Limit == 0 {
				return universe.RequestPageSize
			}

			return q.Limit
		}(),
	}
	uniRoots, err := b.queryRootNodes(ctx, params, q.WithAmountsById)
	if err != nil {
		return nil, err
	}

	log.Debugf("Populating %v root nodes into cache, took=%v",
		len(uniRoots), time.Since(now))

	// Cache all the root nodes we just read from the database.
	b.rootNodeCache.cacheRoots(q, uniRoots)

	return uniRoots, nil
}

// queryRootNodes returns the set of root nodes for the given query parameters.
func (b *MultiverseStore) queryRootNodes(ctx context.Context,
	params sqlc.UniverseRootsParams,
	withAmountsByID bool) ([]universe.Root, error) {

	var (
		uniRoots []universe.Root
		readTx   = NewBaseMultiverseReadTx()
	)
	dbErr := b.db.ExecTx(ctx, &readTx, func(db BaseMultiverseStore) error {
		dbRoots, err := db.UniverseRoots(ctx, params)
		if err != nil {
			return err
		}

		for _, dbRoot := range dbRoots {
			var (
				id            universe.Identifier
				groupedAssets map[asset.ID]uint64
			)

			// Parse universe proof type and populate the universe
			// ID.
			id.ProofType, err = universe.ParseStrProofType(
				dbRoot.ProofType.String,
			)
			if err != nil {
				return err
			}

			if dbRoot.AssetID != nil {
				copy(id.AssetID[:], dbRoot.AssetID)
			}

			if dbRoot.GroupKey != nil {
				id.GroupKey, err = schnorr.ParsePubKey(
					dbRoot.GroupKey,
				)
				if err != nil {
					return err
				}
			}

			// We skip the grouped assets if that wasn't explicitly
			// requested by the user, saves us some calls for
			// grouped assets.
			if dbRoot.GroupKey != nil && withAmountsByID {
				groupLeaves, err := db.QueryUniverseLeaves(
					ctx, UniverseLeafQuery{
						Namespace: id.String(),
						NumLimit:  noLeavesLimit,
					},
				)
				if err != nil {
					return err
				}

				groupedAssets = make(
					map[asset.ID]uint64, len(groupLeaves),
				)
				for _, leaf := range groupLeaves {
					var id asset.ID
					copy(id[:], leaf.AssetID)
					groupedAssets[id] = uint64(leaf.SumAmt)
				}
			} else if withAmountsByID {
				// For non-grouped assets, there's exactly one
				// member, the asset itself.
				groupedAssets = map[asset.ID]uint64{
					id.AssetID: uint64(dbRoot.RootSum),
				}
			}

			var nodeHash mssmt.NodeHash
			copy(nodeHash[:], dbRoot.RootHash)
			uniRoot := universe.Root{
				ID: id,
				Node: mssmt.NewComputedBranch(
					nodeHash, uint64(dbRoot.RootSum),
				),
				AssetName:     dbRoot.AssetName,
				GroupedAssets: groupedAssets,
			}

			uniRoots = append(uniRoots, uniRoot)
		}

		return nil
	})
	if dbErr != nil {
		return nil, dbErr
	}

	return uniRoots, nil
}

// fillSyncerCache populates the syncer cache with all the root nodes that are
// currently known. This is used to quickly serve the syncer with the root nodes
// it needs to sync the multiverse.
//
// Concurrent fillers are serialized: the first performs the paginated
// database read and the rest wait for it, then return without reading
// again. The cache's own lock is never held across the reads —
// incremental maintenance arriving from the coalescer's flush
// callbacks or the deletion paths while the fill runs is buffered by
// the cache and replayed onto the snapshot when it is installed.
func (b *MultiverseStore) fillSyncerCache(ctx context.Context) error {
	b.syncerCache.fillMu.Lock()
	defer b.syncerCache.fillMu.Unlock()

	// Whoever held the fill lock before us may have completed the
	// fill already.
	if !b.syncerCache.needsFill() {
		return nil
	}

	now := time.Now()
	log.Infof("Populating syncer root cache...")

	gen := b.syncerCache.beginFill()

	params := sqlc.UniverseRootsParams{
		SortDirection: sqlInt16(universe.SortAscending),
		NumOffset:     0,
		NumLimit:      universe.RequestPageSize,
	}

	allRoots := make(
		[]universe.Root, 0, b.cfg.Caches.SyncerCachePreAllocSize,
	)
	for {
		newRoots, err := b.queryRootNodes(ctx, params, false)
		if err != nil {
			b.syncerCache.abortFill()
			return err
		}

		allRoots = append(allRoots, newRoots...)
		params.NumOffset += universe.RequestPageSize

		if len(newRoots) < universe.RequestPageSize {
			break
		}
	}

	if !b.syncerCache.completeFill(gen, allRoots) {
		// The cache was invalidated while the fill read: the
		// snapshot's pages may straddle the invalidating event, so
		// it was discarded. The next syncer query starts afresh.
		log.Debugf("Syncer cache fill discarded after concurrent " +
			"invalidation")

		return nil
	}

	log.Debugf("Populating %v root nodes into syncer cache, took=%v",
		len(allRoots), time.Since(now))

	return nil
}

// FetchProofLeaf returns a proof leaf for the target key. If the key doesn't
// have a script key specified, then all the proof leafs for the outpoint will
// be returned. If neither are specified, then all inserted proof
// leafs will be returned.
func (b *MultiverseStore) FetchProofLeaf(ctx context.Context,
	id universe.Identifier,
	universeKey universe.LeafKey) ([]*universe.Proof, error) {

	return b.fetchProofLeaf(ctx, id, universeKey, false)
}

// fetchProofLeaf implements FetchProofLeaf. With skipCache set, the
// proof cache is not consulted and the proofs are read from a fresh
// database snapshot; a consistent result is still installed into the
// cache. Callers that must observe their own committed writes — the
// superseded-receipt rebuild — need the bypass, because a concurrent
// reader may legitimately repopulate the cache from a snapshot
// predating those writes.
func (b *MultiverseStore) fetchProofLeaf(ctx context.Context,
	id universe.Identifier, universeKey universe.LeafKey,
	skipCache bool) ([]*universe.Proof, error) {

	// First, check the cache to see if we already have this proof.
	if !skipCache {
		proofsFromCache := b.proofCache.fetchProof(id, universeKey)
		if len(proofsFromCache) > 0 {
			return proofsFromCache, nil
		}
	}

	multiverseNS, err := namespaceForProof(id.ProofType)
	if err != nil {
		return nil, err
	}

	// A universe insert commits before its multiverse update is
	// flushed, so a snapshot taken in that window legitimately holds
	// the new universe root next to a stale (or missing) multiverse
	// leaf, and proofs assembled from it would not compose. On
	// detecting that, wait for a multiverse flush of this universe to
	// commit — outside the read transaction, whose snapshot would
	// never observe it — and read again from a fresh snapshot. Under
	// sustained same-universe ingest each healed snapshot can race the
	// next insert, so retry with backoff, checking the caller's
	// context between attempts, and report exhaustion with a typed,
	// retryable error rather than looping indefinitely.
	backoff := b.fetchRetryBackoff
	for attempt := 0; attempt < maxFetchAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			backoff = min(2*backoff, fetchRetryMaxBackoff)
		}

		proofs, err := b.fetchProofLeafSnapshot(
			ctx, id, universeKey, multiverseNS,
		)
		if err != nil {
			return nil, err
		}

		if multiverseProofsConsistent(id, proofs) {
			// Insert the proofs we just read up into the main
			// cache. Only consistent proofs are ever cached.
			b.proofCache.insertProofs(id, universeKey, proofs)

			return proofs, nil
		}

		err = b.rootCoalescer.updateRoots(
			ctx, []universe.Identifier{id},
		)
		if err != nil {
			return nil, fmt.Errorf("failed multiverse heal "+
				"for %v: %w", id.String(), err)
		}
	}

	return nil, fmt.Errorf("%w: universe %v", ErrMultiverseInconsistent,
		id.String())
}

// multiverseProofsConsistent reports whether the multiverse proof
// attached to each of the given fetched proofs commits to the universe
// root fetched in the same snapshot.
func multiverseProofsConsistent(id universe.Identifier,
	proofs []*universe.Proof) bool {

	for _, p := range proofs {
		// Proof types without a multiverse tree carry no
		// multiverse proof; there is nothing to compose.
		if p.MultiverseRoot == nil ||
			p.MultiverseInclusionProof == nil {

			continue
		}

		leaf := multiverseLeafNode(id, p.UniverseRoot)
		valid := mssmt.VerifyMerkleProof(
			id.Bytes(), leaf, p.MultiverseInclusionProof,
			p.MultiverseRoot,
		)
		if !valid {
			return false
		}
	}

	return true
}

// fetchProofLeafSnapshot reads the proofs for the given key, along with
// the multiverse root and inclusion proof for the universe, from a
// single database snapshot.
func (b *MultiverseStore) fetchProofLeafSnapshot(ctx context.Context,
	id universe.Identifier, universeKey universe.LeafKey,
	multiverseNS string) ([]*universe.Proof, error) {

	var (
		readTx = NewBaseUniverseReadTx()
		proofs []*universe.Proof
	)

	dbErr := b.db.ExecTx(ctx, &readTx, func(tx BaseMultiverseStore) error {
		var err error
		proofs, err = universeFetchProofLeaf(ctx, id, universeKey, tx)
		if err != nil {
			return err
		}

		// Populate multiverse specific fields of proofs. Re-check proof
		// type to decide if multiverse proof is needed.
		if id.ProofType != universe.ProofTypeIssuance &&
			id.ProofType != universe.ProofTypeTransfer {

			log.Tracef("Skipping multiverse proof fetch for "+
				"proof type %v", id.ProofType)
			return nil
		}

		// Now we know multiverseNS is valid and corresponds to issuance
		// or transfer. Retrieve a handle to the multiverse MS-SMT tree.
		multiverseTree := mssmt.NewCompactedTree(
			newTreeStoreWrapperTx(tx, multiverseNS),
		)

		multiverseRoot, err := multiverseTree.Root(ctx)
		if err != nil {
			return err
		}

		// Use asset ID (or asset group hash) as the upper tree leaf
		// node key. This is the same as the asset specific universe ID.
		leafNodeKey := id.Bytes()

		// Retrieve the multiverse inclusion proof for the asset
		// specific universe.
		multiverseInclusionProof, err := multiverseTree.MerkleProof(
			ctx, leafNodeKey,
		)
		if err != nil {
			return err
		}

		for i := range proofs {
			proofs[i].MultiverseRoot = multiverseRoot

			//nolint:lll
			proofs[i].MultiverseInclusionProof = multiverseInclusionProof
		}

		return err
	})
	if dbErr != nil {
		return nil, dbErr
	}

	return proofs, nil
}

// canonicalUniID resolves the given universe ID to the universe that holds
// the leaves of its asset. A grouped asset's leaves are held by its group
// universe, so a grouped asset's ID universe resolves to its group universe.
func (b *MultiverseStore) canonicalUniID(ctx context.Context,
	id universe.Identifier) (universe.Identifier, error) {

	if id.GroupKey != nil {
		return id, nil
	}

	var (
		readTx     = NewBaseUniverseReadTx()
		assetGroup *asset.AssetGroup
	)
	dbErr := b.db.ExecTx(ctx, &readTx, func(q BaseMultiverseStore) error {
		genID, err := q.FetchGenesisIDByAssetID(ctx, id.AssetID[:])
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return nil

		case err != nil:
			return err
		}

		assetGroup, err = fetchGroupByGenesis(ctx, q, genID)
		if errors.Is(err, address.ErrAssetGroupUnknown) {
			return nil
		}

		return err
	})
	if dbErr != nil {
		return id, dbErr
	}

	if assetGroup == nil || assetGroup.GroupKey == nil {
		return id, nil
	}

	return universe.Identifier{
		GroupKey:  &assetGroup.GroupPubKey,
		ProofType: id.ProofType,
	}, nil
}

// FetchProof fetches a proof for an asset uniquely identified by the passed
// Locator. The returned blob contains the encoded full proof file, representing
// the complete provenance of the asset.
//
// If a proof cannot be found, then ErrProofNotFound is returned.
//
// NOTE: This is part of the proof.NotifyArchiver interface.
func (b *MultiverseStore) FetchProof(ctx context.Context,
	originLocator proof.Locator) (proof.Blob, error) {

	// The universe only delivers a single proof at a time, so we need a
	// callback that we can feed into proof.FetchProofProvenance to assemble
	// the full proof file.
	fetchProof := func(ctx context.Context, loc proof.Locator) (proof.Blob,
		error) {

		uniID, err := b.canonicalUniID(ctx, universe.Identifier{
			AssetID:   *loc.AssetID,
			GroupKey:  loc.GroupKey,
			ProofType: universe.ProofTypeTransfer,
		})
		if err != nil {
			return nil, err
		}
		scriptKey := asset.NewScriptKey(&loc.ScriptKey)
		leafKey := universe.AssetLeafKey{
			BaseLeafKey: universe.BaseLeafKey{
				ScriptKey: &scriptKey,
			},
			AssetID: *loc.AssetID,
		}
		if loc.OutPoint != nil {
			leafKey.OutPoint = *loc.OutPoint
		}

		proofs, err := b.FetchProofLeaf(ctx, uniID, leafKey)
		if errors.Is(err, universe.ErrNoUniverseProofFound) {
			// If we didn't find a proof, maybe we arrived at the
			// issuance proof, in which case we need to adjust the
			// proof type.
			uniID.ProofType = universe.ProofTypeIssuance
			proofs, err = b.FetchProofLeaf(ctx, uniID, leafKey)

			// If we still didn't find a proof, then we'll return
			// the proof not found error, but the one from the proof
			// package, not the universe package, as the Godoc for
			// this method in the proof.NotifyArchiver states.
			if errors.Is(err, universe.ErrNoUniverseProofFound) {
				return nil, proof.ErrProofNotFound
			}
		}
		if err != nil {
			return nil, fmt.Errorf("error fetching proof from "+
				"archive: %w", err)
		}

		if len(proofs) > 1 {
			return nil, fmt.Errorf("expected only one proof, "+
				"got %d", len(proofs))
		}

		return proofs[0].Leaf.RawProof, nil
	}

	file, err := proof.FetchProofProvenance(
		ctx, nil, originLocator, fetchProof,
	)
	if err != nil {
		return nil, fmt.Errorf("error fetching proof from archive: %w",
			err)
	}

	var buf bytes.Buffer
	if err := file.Encode(&buf); err != nil {
		return nil, fmt.Errorf("error encoding proof file: %w", err)
	}

	return buf.Bytes(), nil
}

// shouldJournalLeaf reports whether leaves of the given universe are
// recorded in the insertion journal that cursor-based delta sync pages
// from. Only issuance and transfer universes take part in delta sync;
// other proof types flow through dedicated syncers.
func shouldJournalLeaf(id universe.Identifier) bool {
	return id.ProofType == universe.ProofTypeIssuance ||
		id.ProofType == universe.ProofTypeTransfer
}

// journalUniverseLeaves appends the given universe leaves to the
// insertion journal, reserving their seq range with a single tail
// bump. The tail row lock is held from the bump until the transaction
// commits, which orders journal appends by commit: a reader can never
// observe a seq while a lower unserved seq is still uncommitted. Bare
// sequence ids cannot give that guarantee on Postgres, where value
// allocation is non-transactional and independent of commit order.
//
// Callers must invoke this at the tail of the writing transaction so
// the lock window stays small; a concurrent writer that hits the
// locked row is serialized (or retried, under serializable isolation)
// only for that window rather than for the full transaction.
func journalUniverseLeaves(ctx context.Context, db BaseUniverseStore,
	leafIDs []int64) error {

	if len(leafIDs) == 0 {
		return nil
	}

	tail, err := db.BumpUniverseLeafJournalTail(
		ctx, int64(len(leafIDs)),
	)
	if err != nil {
		return fmt.Errorf("unable to bump leaf journal tail: %w", err)
	}

	// Already-journaled leaves keep their original seq (the insert is a
	// no-op), leaving a benign gap in the reserved range.
	seq := tail - int64(len(leafIDs)) + 1
	for _, leafID := range leafIDs {
		err := db.InsertUniverseLeafJournal(
			ctx, InsertUniverseLeafJournal{
				Seq:    seq,
				LeafID: leafID,
			},
		)
		if err != nil {
			return fmt.Errorf("unable to journal leaf %d: %w",
				leafID, err)
		}

		seq++
	}

	return nil
}

// UpsertProofLeaf upserts a proof leaf within the multiverse tree and the
// universe tree that corresponds to the given key.
//
// The universe leaf commits first, in its own transaction, and the
// shared multiverse tree is updated afterwards. An error wrapping
// universe.ErrMultiversePending therefore means the leaf is durably
// stored while its multiverse update is still outstanding; the
// coalescer retries the update in the background until it commits,
// and ReconcileMultiverse repairs any update abandoned by a shutdown
// at the next startup.
//
// The returned proof always composes: its multiverse proof commits to
// its universe root. If a concurrent insert into the same universe
// superseded this one before the multiverse update was flushed, the
// receipt is rebuilt from the newer state, so its universe root may be
// fresher than the root this call's own transaction committed.
//
// The returned boolean reports whether the upsert created a new universe leaf,
// as opposed to replacing the proof of one we already held. It is determined
// inside the write transaction, so it stays correct under concurrent inserts
// of the same leaf: serializable isolation makes exactly one of them the
// creator. It is set in the pending case too, as the leaf is committed by then.
func (b *MultiverseStore) UpsertProofLeaf(ctx context.Context,
	id universe.Identifier, key universe.LeafKey, leaf *universe.Leaf,
	metaReveal *proof.MetaReveal) (*universe.Proof, bool, error) {

	var (
		writeTx      BaseMultiverseOptions
		uniProof     *universe.Proof
		rootStatus   universeRootStatus
		leafInserted bool
	)

	execTxFunc := func(dbTx BaseMultiverseStore) error {
		// Register issuance in the asset (group) specific universe
		// tree. The block height is extracted from the decoded proof
		// by universeUpsertProofLeaf itself.
		var (
			res universeUpsertResult
			err error
		)
		uniProof, res, err = universeUpsertProofLeaf(
			ctx, dbTx, id.String(), id.ProofType,
			id.GroupKey, universeLeafKey(id, key, leaf), leaf,
			metaReveal, lfn.None[uint32](),
		)
		if err != nil {
			return fmt.Errorf("failed universe upsert: %w", err)
		}
		rootStatus = res.rootStatus
		leafInserted = res.leafInserted

		if shouldJournalLeaf(id) {
			err = journalUniverseLeaves(
				ctx, dbTx, []int64{res.leafID},
			)
			if err != nil {
				return err
			}
		}

		return nil
	}
	dbErr := b.db.ExecTx(ctx, &writeTx, execTxFunc)
	if dbErr != nil {
		return nil, leafInserted, dbErr
	}

	// The universe leaf is now durably committed, so run the
	// bookkeeping tied to that commit before the multiverse update: a
	// failed or slow multiverse flush must not leave caches stale or
	// keep the custodian from learning about a stored transfer proof.
	//
	// The root node page cache is wiped if the upsert created the
	// universe, and only has the pages containing the universe's root
	// evicted otherwise. Every previously cached proof under this
	// universe embeds the UniverseRoot at the time it was fetched;
	// inserting a new leaf changes the root, so all of the universe's
	// proofs and leaf keys are evicted, not just the one we wrote. The
	// syncer cache is deliberately absent here: it installs values
	// rather than evicting them, and the unordered post-commit
	// sections of concurrent inserts could install roots out of commit
	// order. It is fed from the coalescer's flush callback instead.
	newRoot := universe.Root{
		ID:        id,
		AssetName: leaf.Asset.Tag,
		Node:      uniProof.UniverseRoot,
	}
	b.rootNodeCache.handleRootUpdate(newRoot, rootStatus)
	b.proofCache.RemoveUniverseProofs(id)
	b.leafKeysCache.wipeCache(id.String())

	// Notify subscribers about the new proof leaf, now that we're sure we
	// have written it to the database. But we only care about transfer
	// proofs, as the events are received by the custodian to finalize
	// inbound transfers.
	if id.ProofType == universe.ProofTypeTransfer {
		b.transferProofDistributor.NotifySubscribers(leaf.RawProof)
	}

	// Now reflect the universe's new root in the shared multiverse tree,
	// through the root coalescer rather than the transaction above: the
	// multiverse rows are contended by every insert into every universe,
	// so writing them under the insert's own transaction would serialize
	// ingest across universes. If this fails, the universe leaf above
	// remains committed, and the coalescer keeps retrying the multiverse
	// update in the background.
	update, err := b.rootCoalescer.updateRoot(ctx, id)
	if err != nil {
		return nil, leafInserted, fmt.Errorf("failed multiverse "+
			"upsert: %w", err)
	}

	// If a concurrent insert into the same universe committed between
	// our transaction and the flush, the flush derived and committed
	// the newer root, and the multiverse proof it returned does not
	// compose with the universe proof assembled above. Rebuild the
	// whole receipt from one consistent snapshot instead, bypassing
	// the proof cache: a concurrent reader may have repopulated it,
	// after the eviction above, from a snapshot predating this call's
	// own insert, and that receipt would not reflect the leaf this
	// call committed.
	// Every rebuild failure below carries ErrMultiversePending: the
	// caller's leaf and the flushed multiverse update are both durable
	// by now, so an error here means only that a composing receipt
	// could not be assembled, never that the proof failed to store.
	if !mssmt.IsEqualNode(update.universeRoot, uniProof.UniverseRoot) {
		proofs, err := b.fetchProofLeaf(ctx, id, key, true)
		if err != nil {
			return nil, leafInserted, fmt.Errorf("%w: failed "+
				"superseded proof fetch: %w",
				universe.ErrMultiversePending, err)
		}
		if len(proofs) != 1 {
			return nil, leafInserted, fmt.Errorf("%w: expected "+
				"one proof for superseded upsert, got %d",
				universe.ErrMultiversePending, len(proofs))
		}

		return proofs[0], leafInserted, nil
	}

	// Populate the multiverse fields in the proof object now that the
	// update is complete.
	uniProof.MultiverseRoot = update.multiverseRoot
	uniProof.MultiverseInclusionProof = update.inclusionProof

	return uniProof, leafInserted, nil
}

// UpsertProofLeafBatch upserts a proof leaf batch within the multiverse tree
// and the universe tree that corresponds to the given key(s).
//
// The universe leaves commit first, in their own transaction, and the
// shared multiverse tree is updated afterwards. An error wrapping
// universe.ErrMultiversePending therefore means the leaves are durably
// stored while their multiverse updates are still outstanding; the
// coalescer retries the updates in the background until they commit,
// and ReconcileMultiverse repairs any update abandoned by a shutdown
// at the next startup.
//
// The returned slice holds the subset of items that resulted in a new universe
// leaf; items the universe already held are left out.
func (b *MultiverseStore) UpsertProofLeafBatch(ctx context.Context,
	items []*universe.Item) ([]*universe.Item, error) {

	var (
		writeTx      BaseMultiverseOptions
		uniProofs    []*universe.Proof
		rootStatuses []universeRootStatus
		newItems     []*universe.Item
	)
	// Track the universes the batch touches, in first-touch order, so
	// the shared multiverse tree is refreshed once per universe rather
	// than once per item.
	var dirtyUniverses []universe.Identifier

	dbErr := b.db.ExecTx(
		ctx, &writeTx, func(store BaseMultiverseStore) error {
			uniProofs = make([]*universe.Proof, len(items))
			rootStatuses = make(
				[]universeRootStatus, len(items),
			)
			newItems = make([]*universe.Item, 0, len(items))

			dirtyUniverses = make(
				[]universe.Identifier, 0, len(items),
			)
			seen := make(map[universeIDKey]struct{}, len(items))

			journalIDs := make([]int64, 0, len(items))
			for idx := range items {
				item := items[idx]

				// Upsert into the specific universe tree to
				// start with. The block height is extracted
				// from the decoded proof by
				// universeUpsertProofLeaf itself.
				leafKey := universeLeafKey(
					item.ID, item.Key, item.Leaf,
				)
				uniProof, res, err :=
					universeUpsertProofLeaf(
						ctx, store, item.ID.String(),
						item.ID.ProofType,
						item.ID.GroupKey, leafKey,
						item.Leaf, item.MetaReveal,
						lfn.None[uint32](),
					)
				if err != nil {
					return fmt.Errorf("failed universe "+
						"upsert for item %d: %w",
						idx, err)
				}
				uniProofs[idx] = uniProof
				rootStatuses[idx] = res.rootStatus

				if res.leafInserted {
					newItems = append(newItems, item)
				}

				key := item.ID.String()
				if _, ok := seen[key]; !ok {
					seen[key] = struct{}{}
					dirtyUniverses = append(
						dirtyUniverses, item.ID,
					)
				}

				if shouldJournalLeaf(item.ID) {
					journalIDs = append(
						journalIDs, res.leafID,
					)
				}
			}

			// Journal the batch in one reserved seq range, last so
			// the tail lock window stays small.
			return journalUniverseLeaves(ctx, store, journalIDs)
		},
	)
	if dbErr != nil {
		return nil, dbErr
	}

	// The universe leaves are now durably committed, so run the
	// bookkeeping tied to that commit before the multiverse update: a
	// failed or slow multiverse flush must not leave caches stale or
	// keep the custodian from learning about stored transfer proofs.
	//
	// If any of the inserted leaves created a new universe, the
	// composition of paginated root queries changed and the page cache as
	// a whole is stale. Pure updates only change the value of already
	// placed roots, so it's enough to evict the pages containing them,
	// which we do in one pass after the loop below.
	wiped := slices.Contains(rootStatuses, universeRootCreated)
	if wiped {
		b.rootNodeCache.wipeCache()
	}

	// Notify subscribers about the new proof leaves, now that we're sure we
	// have written them to the database. But we only care about transfer
	// proofs, as the events are received by the custodian to finalize
	// inbound transfers.
	newRoots := make([]universe.Root, len(items))
	for idx := range items {
		if items[idx].ID.ProofType == universe.ProofTypeTransfer {
			b.transferProofDistributor.NotifySubscribers(
				items[idx].Leaf.RawProof,
			)
		}

		// The syncer cache is deliberately not updated here: it
		// installs values rather than evicting them, and the
		// unordered post-commit sections of concurrent inserts
		// could install roots out of commit order. It is fed from
		// the coalescer's flush callback instead.
		newRoots[idx] = universe.Root{
			ID:        items[idx].ID,
			AssetName: items[idx].Leaf.Asset.Tag,
			Node:      uniProofs[idx].UniverseRoot,
		}
	}

	// Evict the cached pages that contain any of the updated roots. If
	// the cache was wiped above there is nothing to evict: any page
	// refilled since the wipe was read from post-commit state and is
	// already fresh.
	if !wiped {
		b.rootNodeCache.evictRoots(newRoots)
	}

	// Invalidate the proof and leaf key caches for all the universes we
	// just touched. Each insert changes the root of its universe tree,
	// which invalidates the UniverseRoot snapshot embedded in every
	// previously cached proof under that universe, so we evict by
	// universe id rather than per leaf key.
	seenIDs := make(map[universeIDKey]struct{}, len(items))
	for idx := range items {
		idStr := items[idx].ID.String()
		if _, ok := seenIDs[idStr]; ok {
			continue
		}
		seenIDs[idStr] = struct{}{}

		b.leafKeysCache.wipeCache(idStr)
		b.proofCache.RemoveUniverseProofs(items[idx].ID)
	}

	// Finally, reflect each universe's new root in the shared
	// multiverse tree, through the root coalescer rather than the
	// transaction above: the multiverse rows are contended by every
	// insert into every universe, so writing them under the batch's
	// own transaction would collide with concurrent inserts. If this
	// fails, the universe leaves above remain committed, and the
	// coalescer keeps retrying the multiverse updates in the
	// background.
	//
	// The new leaves are reported either way: they are committed, so they
	// count towards the universe stats even while their multiverse entry
	// is still outstanding.
	err := b.rootCoalescer.updateRoots(ctx, dirtyUniverses)
	if err != nil {
		return newItems, fmt.Errorf("failed multiverse upsert: %w", err)
	}

	return newItems, nil
}

// DeleteUniverse delete an entire universe sub-tree.
func (b *MultiverseStore) DeleteUniverse(ctx context.Context,
	id universe.Identifier) (string, error) {

	var writeTx BaseUniverseStoreOptions

	// Deleting touches the shared multiverse tree, so take the
	// multiverse write lock to stay mutually exclusive with the root
	// coalescer's flushes.
	b.multiverseWriteMu.Lock()
	defer b.multiverseWriteMu.Unlock()

	dbErr := b.db.ExecTx(ctx, &writeTx, func(tx BaseMultiverseStore) error {
		multiverseNS, err := namespaceForProof(id.ProofType)
		if err != nil {
			return err
		}

		multiverseTree := mssmt.NewCompactedTree(
			newTreeStoreWrapperTx(tx, multiverseNS),
		)

		multiverseLeafKey := id.Bytes()
		_, err = multiverseTree.Delete(ctx, multiverseLeafKey)
		if err != nil {
			return err
		}

		return deleteUniverseTree(ctx, tx, id)
	})
	if dbErr != nil {
		return "", dbErr
	}

	// Wipe the cache items from this node.
	b.rootNodeCache.wipeCache()

	b.proofCache.RemoveUniverseProofs(id)
	b.leafKeysCache.wipeCache(id.String())
	b.syncerCache.remove(id.Key())

	return id.String(), dbErr
}

// DeleteProofLeaf deletes a single proof leaf from the universe tree
// identified by the universe ID and leaf key. If the deleted leaf was
// the last one in the universe, the entire universe is cleaned up.
func (b *MultiverseStore) DeleteProofLeaf(ctx context.Context,
	id universe.Identifier,
	key universe.LeafKey) (string, error) {

	var writeTx BaseMultiverseOptions

	// Deleting touches the shared multiverse tree, so take the
	// multiverse write lock to stay mutually exclusive with the root
	// coalescer's flushes.
	b.multiverseWriteMu.Lock()
	defer b.multiverseWriteMu.Unlock()

	dbErr := b.db.ExecTx(
		ctx, &writeTx, func(tx BaseMultiverseStore) error {
			namespace := id.String()

			// Delete the leaf from the universe MSSMT and the
			// universe_leaves table.
			newRoot, err := universeDeleteProofLeaf(
				ctx, tx, namespace, key,
			)
			if err != nil {
				return fmt.Errorf("failed to delete "+
					"proof leaf: %w", err)
			}

			multiverseNS, err := namespaceForProof(
				id.ProofType,
			)
			if err != nil {
				return err
			}

			multiverseTree := mssmt.NewCompactedTree(
				newTreeStoreWrapperTx(tx, multiverseNS),
			)

			// If the universe is now empty, do a full cleanup
			// (same as DeleteUniverse).
			if newRoot.NodeHash() == mssmt.EmptyTreeRootHash {
				multiverseLeafKey := id.Bytes()
				_, err = multiverseTree.Delete(
					ctx, multiverseLeafKey,
				)
				if err != nil {
					return err
				}

				return deleteUniverseTree(ctx, tx, id)
			}

			// Otherwise, update the multiverse entry with the
			// new universe root.
			err = upsertMultiverseLeafEntry(
				ctx, tx, id, newRoot,
			)
			if err != nil {
				return fmt.Errorf("failed multiverse "+
					"update: %w", err)
			}

			return nil
		},
	)
	if dbErr != nil {
		return "", dbErr
	}

	// Invalidate caches. Deleting any leaf changes the root of the
	// universe tree, so every previously cached proof under this id
	// now embeds a stale UniverseRoot and must be evicted, not just
	// the entry for the leaf we deleted.
	b.rootNodeCache.wipeCache()
	b.proofCache.RemoveUniverseProofs(id)
	b.leafKeysCache.wipeCache(id.String())

	// The universe may or may not have survived the deletion: if the
	// deleted leaf was its last, the whole universe was cleaned up,
	// otherwise it lives on under a new root. Removing its syncer
	// cache entry unconditionally would make a surviving universe
	// invisible to syncers, so invalidate the cache wholesale and let
	// the next syncer query repopulate it from post-deletion state.
	// Deletions are rare enough that the refill cost is irrelevant.
	b.syncerCache.invalidate()

	return id.String(), nil
}

// FetchLeaves returns the set of multiverse leaves for the given proof type,
// asset ID, and group key. If both asset ID and group key is nil, all leaves
// for the given proof type will be returned.
func (b *MultiverseStore) FetchLeaves(ctx context.Context,
	universeTargets []universe.MultiverseLeafDesc,
	proofType universe.ProofType) ([]universe.MultiverseLeaf, error) {

	queries := make([]QueryMultiverseLeaves, 0, len(universeTargets))
	switch len(universeTargets) {
	// If we don't have any targets, then we'll have just a single query to
	// return all universe leaves for the proof type.
	case 0:
		queries = append(queries, QueryMultiverseLeaves{
			ProofType: proofType.String(),
		})

	// Otherwise, we'll do a query for each universe target specified.
	default:
		for _, uniTarget := range universeTargets {
			var assetIDBytes, groupKeyBytes []byte

			uniTarget.WhenLeft(func(a asset.ID) {
				assetIDBytes = a[:]
			})
			uniTarget.WhenRight(func(g btcec.PublicKey) {
				groupKeyBytes = schnorr.SerializePubKey(&g)
			})

			queries = append(queries, QueryMultiverseLeaves{
				ProofType: proofType.String(),
				AssetID:   assetIDBytes,
				GroupKey:  groupKeyBytes,
			})
		}
	}

	var (
		readTx = NewBaseUniverseReadTx()
		leaves []universe.MultiverseLeaf
	)
	dbErr := b.db.ExecTx(ctx, &readTx, func(q BaseMultiverseStore) error {
		leaves = nil

		for _, query := range queries {
			dbLeaves, err := q.QueryMultiverseLeaves(ctx, query)
			if err != nil {
				return err
			}

			for _, leaf := range dbLeaves {
				var id universe.Identifier

				id.ProofType = proofType
				if len(leaf.AssetID) > 0 {
					copy(id.AssetID[:], leaf.AssetID)
				}
				if len(leaf.GroupKey) > 0 {
					id.GroupKey, err = schnorr.ParsePubKey(
						leaf.GroupKey,
					)
					if err != nil {
						return err
					}
				}

				leaves = append(leaves, universe.MultiverseLeaf{
					ID: id,
					LeafNode: mssmt.NewLeafNode(
						leaf.UniverseRootHash,
						uint64(leaf.UniverseRootSum),
					),
				})
			}
		}
		return nil
	})
	if dbErr != nil {
		return nil, dbErr
	}

	return leaves, nil
}

// FetchLeavesSince returns up to limit leaves inserted after sinceSeq
// across all issuance and transfer universes, in insertion order, along
// with the highest sequence number seen. If no leaves qualify, the
// returned sequence number is the committed journal tail: equal to
// sinceSeq in the caught-up steady state, and below it when sinceSeq
// lies beyond the journal — the signal a client uses to detect that a
// server's journal has been rewound (restored from backup, or replaced
// by a different instance).
//
// NOTE: an upsert that rewrites an existing leaf (re-org replacement)
// keeps its original sequence number and is therefore invisible to this
// query. Callers must not treat the delta as the sole source of
// divergence; root comparison remains authoritative.
func (b *MultiverseStore) FetchLeavesSince(ctx context.Context,
	sinceSeq uint64, limit int32) ([]universe.DeltaLeafItem, uint64,
	error) {

	if limit <= 0 {
		limit = universe.RequestPageSize
	}

	var (
		readTx = NewBaseUniverseReadTx()
		items  []universe.DeltaLeafItem
		maxSeq = sinceSeq
	)
	dbErr := b.db.ExecTx(ctx, &readTx, func(q BaseMultiverseStore) error {
		var err error
		items, maxSeq, err = fetchLeavesSinceTx(ctx, q, sinceSeq, limit)
		return err
	})
	if dbErr != nil {
		return nil, 0, dbErr
	}

	return items, maxSeq, nil
}

// fetchLeavesSinceTx returns up to limit leaves inserted after sinceSeq
// in insertion order, along with the highest sequence number seen, all
// read within the given transaction.
func fetchLeavesSinceTx(ctx context.Context, q BaseMultiverseStore,
	sinceSeq uint64, limit int32) ([]universe.DeltaLeafItem, uint64,
	error) {

	var (
		items  []universe.DeltaLeafItem
		maxSeq = sinceSeq
	)

	rows, err := q.FetchUniverseLeavesSince(
		ctx, UniverseLeavesSinceQuery{
			SinceSeq: int64(sinceSeq),
			NumLimit: limit,
		},
	)
	if err != nil {
		return nil, 0, err
	}

	for _, row := range rows {
		item, err := unmarshalLeafDeltaRow(ctx, q, row)
		if err != nil {
			return nil, 0, err
		}

		items = append(items, *item)
		maxSeq = item.Seq
	}

	// An empty page means sinceSeq is at or beyond the journal
	// tail; report the tail itself so callers can distinguish
	// "caught up" (tail == sinceSeq) from "cursor beyond the
	// journal" (tail < sinceSeq). The tail is read within the
	// same snapshot as the page, and by the journal's commit
	// ordering every seq at or below it is committed.
	if len(rows) == 0 {
		tail, err := q.MaxUniverseLeafJournalSeq(ctx)
		if err != nil {
			return nil, 0, err
		}
		maxSeq = uint64(tail)
	}

	return items, maxSeq, nil
}

// FetchDeltaPage assembles one page of the insertion-ordered leaf
// delta — the leaves inserted after sinceSeq, each with the inclusion
// proof binding it to its universe root, plus the roots of the
// universes the page touches — within a single read transaction, so
// every proof and root in the page reflects the same snapshot. A
// write landing between two reads can therefore never produce a page
// whose proofs verify against a root other than the one it reports.
//
// The proof cache is deliberately bypassed: a cached proof reflects
// the snapshot of whatever transaction produced it, and mixing it
// with this page's roots would reintroduce exactly the cross-snapshot
// mismatch this method exists to prevent.
func (b *MultiverseStore) FetchDeltaPage(ctx context.Context,
	sinceSeq uint64, limit int32) (*universe.DeltaPage, error) {

	if limit <= 0 {
		limit = universe.RequestPageSize
	}

	var (
		readTx = NewBaseUniverseReadTx()
		page   *universe.DeltaPage
	)
	dbErr := b.db.ExecTx(ctx, &readTx, func(q BaseMultiverseStore) error {
		items, maxSeq, err := fetchLeavesSinceTx(
			ctx, q, sinceSeq, limit,
		)
		if err != nil {
			return err
		}

		page = &universe.DeltaPage{
			Roots: make(
				map[universe.IdentifierKey]universe.Root,
			),
			LatestSeq: maxSeq,
		}

		for i := range items {
			item := items[i]

			// A journal row's leaf cannot be absent within this
			// snapshot (journal entries cascade with their
			// leaves), so any failure here is fatal rather than
			// a skippable race.
			proofs, err := universeFetchProofLeaf(
				ctx, item.ID, item.Key, q,
			)
			if err != nil {
				return fmt.Errorf("unable to fetch proof "+
					"leaf (seq=%d): %w", item.Seq, err)
			}
			firstProof := proofs[0]

			item.InclusionProof = firstProof.UniverseInclusionProof
			page.Items = append(page.Items, item)

			idKey := item.ID.Key()
			if _, ok := page.Roots[idKey]; !ok {
				page.Roots[idKey] = universe.Root{
					ID:   item.ID,
					Node: firstProof.UniverseRoot,
				}
			}
		}

		return nil
	})
	if dbErr != nil {
		return nil, dbErr
	}

	return page, nil
}

// unmarshalLeafDeltaRow converts one row of the leaf delta query into a
// LeafDeltaItem.
func unmarshalLeafDeltaRow(ctx context.Context, q BaseMultiverseStore,
	row UniverseLeafDeltaRow) (*universe.DeltaLeafItem, error) {

	if !row.ProofType.Valid {
		return nil, fmt.Errorf("delta row %d: missing proof type",
			row.Seq)
	}

	uniID, err := universe.NewUniIDFromRawArgs(
		row.RootAssetID, row.RootGroupKey, row.ProofType.String,
	)
	if err != nil {
		return nil, fmt.Errorf("delta row %d: %w", row.Seq, err)
	}

	scriptKeyPub, err := schnorr.ParsePubKey(row.ScriptKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("delta row %d: %w", row.Seq, err)
	}
	scriptKey := asset.NewScriptKey(scriptKeyPub)

	var genPoint wire.OutPoint
	err = readOutPoint(bytes.NewReader(row.MintingPoint), 0, 0, &genPoint)
	if err != nil {
		return nil, fmt.Errorf("delta row %d: %w", row.Seq, err)
	}

	leafAssetGen, err := fetchGenesis(ctx, q, row.AssetGenesisID)
	if err != nil {
		return nil, fmt.Errorf("delta row %d: %w", row.Seq, err)
	}

	// We only need the asset record for the leaf, so sparse decode just
	// that from the raw proof.
	var leafAsset asset.Asset
	assetRecord := proof.AssetLeafRecord(&leafAsset)
	err = proof.SparseDecode(
		bytes.NewReader(row.GenesisProof), assetRecord,
	)
	if err != nil {
		return nil, fmt.Errorf("delta row %d: unable to decode "+
			"proof: %w", row.Seq, err)
	}

	leafKey := universe.AssetLeafKey{
		BaseLeafKey: universe.BaseLeafKey{
			OutPoint:  genPoint,
			ScriptKey: &scriptKey,
		},
		AssetID: leafAsset.ID(),
	}

	leaf := &universe.Leaf{
		GenesisWithGroup: universe.GenesisWithGroup{
			Genesis: leafAssetGen,
		},
		RawProof: row.GenesisProof,
		Asset:    &leafAsset,
		Amt:      uint64(row.SumAmt),
	}

	if uniID.GroupKey != nil {
		leafAssetGroup, err := fetchGroupByGenesis(
			ctx, q, row.AssetGenesisID,
		)
		if err != nil {
			return nil, fmt.Errorf("delta row %d: %w", row.Seq,
				err)
		}

		leaf.GroupKey = &asset.GroupKey{
			GroupPubKey: *uniID.GroupKey,
			Witness:     leafAssetGroup.Witness,
		}
	}

	return &universe.DeltaLeafItem{
		Seq:  uint64(row.Seq),
		ID:   uniID,
		Key:  leafKey,
		Leaf: leaf,
	}, nil
}

// RegisterSubscriber adds a new subscriber for receiving events. The
// deliverExisting boolean indicates whether already existing items should be
// sent to the NewItemCreated channel when the subscription is started. An
// optional deliverFrom can be specified to indicate from which timestamp/index/
// marker onward existing items should be delivered on startup. If deliverFrom
// is nil/zero/empty then all existing items will be delivered.
func (b *MultiverseStore) RegisterSubscriber(
	receiver *fn.EventReceiver[proof.Blob], deliverExisting bool,
	deliverFrom []*proof.Locator) error {

	b.transferProofDistributor.RegisterSubscriber(receiver)

	// No delivery of existing items requested, we're done here.
	if !deliverExisting {
		return nil
	}

	ctx := context.Background()
	for _, loc := range deliverFrom {
		if loc.AssetID == nil {
			return fmt.Errorf("missing asset ID")
		}

		id, err := b.canonicalUniID(ctx, universe.Identifier{
			AssetID:   *loc.AssetID,
			GroupKey:  loc.GroupKey,
			ProofType: universe.ProofTypeTransfer,
		})
		if err != nil {
			return err
		}
		scriptKey := asset.NewScriptKey(&loc.ScriptKey)
		key := universe.AssetLeafKey{
			BaseLeafKey: universe.BaseLeafKey{
				ScriptKey: &scriptKey,
			},
			AssetID: *loc.AssetID,
		}

		if loc.OutPoint != nil {
			key.OutPoint = *loc.OutPoint
		}

		leaves, err := b.FetchProofLeaf(ctx, id, key)
		if err != nil {
			return err
		}

		// Deliver the found leaves to the new item queue of the
		// subscriber.
		for idx := range leaves {
			rawProof := leaves[idx].Leaf.RawProof
			receiver.NewItemCreated.ChanIn() <- rawProof
		}
	}

	return nil
}

// RemoveSubscriber removes the given subscriber and also stops it from
// processing events.
func (b *MultiverseStore) RemoveSubscriber(
	subscriber *fn.EventReceiver[proof.Blob]) error {

	return b.transferProofDistributor.RemoveSubscriber(subscriber)
}

// A compile-time interface to ensure MultiverseStore meets the
// proof.NotifyArchiver interface.
var _ proof.NotifyArchiver = (*MultiverseStore)(nil)
