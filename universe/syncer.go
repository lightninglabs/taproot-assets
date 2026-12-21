package universe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/davecgh/go-spew/spew"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/taprpc/universerpc"
	"golang.org/x/sync/errgroup"
)

const (
	defaultPageSize = int32(RequestPageSize)

	// maxRootPages is the maximum number of pages of roots we fetch in a
	// single root enumeration of a remote universe, which bounds it at
	// about 512k universes.
	maxRootPages = 1_000

	// maxLeafKeyPages is the maximum number of pages of leaf keys we fetch
	// in a single leaf key enumeration of a remote universe, which bounds
	// it at about 2M leaves.
	maxLeafKeyPages = 4_000
)

var (
	// ErrUnsupportedSync is returned when a syncer is asked to async in a
	// way that it does not support.
	ErrUnsupportedSync = fmt.Errorf("unsupported sync type")
)

// SimpleSyncCfg contains all the configuration needed to create a new
// SimpleSyncer.
type SimpleSyncCfg struct {
	// LocalDiffEngine is the diff engine tied to a local Universe
	// instance.
	LocalDiffEngine DiffEngine

	// NewRemoteDiffEngine is a function that returns a new diff engine
	// tied to the remote Universe instance we want to sync with.
	NewRemoteDiffEngine func(ServerAddr) (DiffEngine, error)

	// LocalRegistrar is the registrar tied to a local Universe instance.
	// This is used to insert new proof into the local DB as a result of
	// the diff operation.
	LocalRegistrar SyncRegistrar

	// SyncBatchSize is the number of items to sync in a single batch.
	SyncBatchSize int

	// SyncRootConcurrency caps the number of universe roots syncRoots
	// processes at once. Left unset (or non-positive), it defaults to
	// 1 in NewSimpleSyncer. Kept internal for now — issue #2026's
	// reporter observed DB tx retry exhaustion at unbounded fan-out
	// and no retries at concurrency 2 in their environment; the
	// production wiring picks 2, and only the tests exercise other
	// values.
	SyncRootConcurrency int
}

// SyncDiffEvent is sent to subscribers after a universe sync completes,
// if a diff between the local and remote universe was detected.
type SyncDiffEvent struct {
	// timestamp is the time the event was created.
	timestamp time.Time

	// SyncDiff is the diff of the sync.
	SyncDiff AssetSyncDiff
}

// Timestamp returns the timestamp of the event.
func (e *SyncDiffEvent) Timestamp() time.Time {
	return e.timestamp
}

// A compile-time assertion to ensure that SyncDiffEvent implements the
// fn.Event interface.
var _ fn.Event = (*SyncDiffEvent)(nil)

// SimpleSyncer is a simple implementation of the Syncer interface. It's based
// on a set difference operation between the local and remote Universe.
type SimpleSyncer struct {
	cfg SimpleSyncCfg

	// isSyncing keeps track of whether we're currently syncing the local
	// Universe with a remote Universe. This is used to prevent concurrent
	// syncs.
	isSyncing atomic.Bool

	// eventDistributor is used to distribute sync events to subscribers.
	eventDistributor *fn.EventDistributor[fn.Event]

	// deltaRetainedBytes is the retention budget of a delta sync run,
	// maxDeltaRetainedBytes unless a test shrinks it to reach the
	// budget with a few leaves.
	deltaRetainedBytes int
}

// NewSimpleSyncer creates a new SimpleSyncer instance. Any
// non-positive SyncRootConcurrency is clamped up to 1 so the internal
// fan-out can trust the invariant "at least one worker."
func NewSimpleSyncer(cfg SimpleSyncCfg) *SimpleSyncer {
	if cfg.SyncRootConcurrency <= 0 {
		cfg.SyncRootConcurrency = 1
	}
	return &SimpleSyncer{
		cfg:                cfg,
		eventDistributor:   fn.NewEventDistributor[fn.Event](),
		deltaRetainedBytes: maxDeltaRetainedBytes,
	}
}

// RegisterSubscriber adds a new subscriber for receiving events.
//
// NOTE: This is part of the fn.EventPublisher interface.
func (s *SimpleSyncer) RegisterSubscriber(receiver *fn.EventReceiver[fn.Event],
	deliverExisting bool, _ bool) error {

	if deliverExisting {
		return fmt.Errorf("SimpleSyncer does not support delivering " +
			"existing events")
	}

	s.eventDistributor.RegisterSubscriber(receiver)
	return nil
}

// RemoveSubscriber removes the given subscriber and also stops it from
// processing events.
//
// NOTE: This is part of the fn.EventPublisher interface.
func (s *SimpleSyncer) RemoveSubscriber(
	subscriber *fn.EventReceiver[fn.Event]) error {

	return s.eventDistributor.RemoveSubscriber(subscriber)
}

// Ensure SimpleSyncer implements the fn.EventPublisher interface.
var _ fn.EventPublisher[fn.Event, bool] = (*SimpleSyncer)(nil)

// diffSink receives the sync diff of a universe as soon as the universe is
// synced. It may be called concurrently.
type diffSink func(AssetSyncDiff) error

// executeSync attempts to sync the local Universe with the remote diff engine.
// A simple approach where a set difference is used to find the set of assets
// that need to be synced is used. The diff of each universe is handed to
// onDiff as soon as the universe is synced.
func (s *SimpleSyncer) executeSync(ctx context.Context, diffEngine DiffEngine,
	syncType SyncType, syncConfigs SyncConfigs, idsToSync []Identifier,
	onDiff diffSink) error {

	// Prevent the syncer from running twice.
	if !s.isSyncing.CompareAndSwap(false, true) {
		return fmt.Errorf("sync is already in progress, please " +
			"wait for it to finish")
	}

	defer func() {
		s.isSyncing.Store(false)
	}()

	// Examine config to ascertain whether global insertion for either proof
	// type is allowed.
	globalInsertEnabled := syncConfigs.IsGlobalSyncInsertEnabled()

	// Define a custom filter function that will be used to filter for
	// Universes that we want to sync. This filter makes use of the
	// given syncType.
	uniIdSyncFilter := func(id Identifier) bool {
		// If we're syncing issuance proofs, then the universe must
		// relate to issuance proofs.
		if syncType == SyncIssuance &&
			id.ProofType != ProofTypeIssuance {

			return false
		}

		return syncConfigs.IsSyncInsertEnabled(id)
	}

	var (
		targetRoots []Root
		err         error
	)
	switch {
	// If we have been given a specific set of Universes to sync, then we'll
	// only fetch roots for those universes. We wont filter out any
	// Universes here as we assume that the caller has already done so.
	case len(idsToSync) != 0:
		targetRoots, err = fetchRootsForIDs(ctx, idsToSync, diffEngine)
		if err != nil {
			return err
		}

	// If global insert is enabled we'll just fetch all the roots from the
	// remote servers.
	case globalInsertEnabled:
		log.Infof("Fetching all roots for remote Universe server...")

		targetRoots, err = s.fetchAllRoots(ctx, diffEngine)
		if err != nil {
			return err
		}

		// Examine universe IDs of returned roots and filter out
		// universes that we don't want to sync.
		targetRoots = fn.Filter(
			targetRoots, func(r Root) bool {
				return uniIdSyncFilter(r.ID)
			},
		)

	// At this point, we know that global insert is disabled, and we don't
	// have any specific Universes to sync. We will therefore fetch roots
	// for all universes which have corresponding and enabled specific sync
	// configs.
	default:
		var uniIDs []Identifier

		for _, uniSyncCfg := range syncConfigs.UniSyncConfigs {
			// Check with the filter to ensure that the universe is
			// applicable for syncing. If not, we would have
			// retrieved the corresponding root in vain.
			if uniIdSyncFilter(uniSyncCfg.UniverseID) {
				uniIDs = append(
					uniIDs, uniSyncCfg.UniverseID,
				)
			}
		}

		// Retrieve roots for the gathered set of universes.
		targetRoots, err = fetchRootsForIDs(ctx, uniIDs, diffEngine)
		if err != nil {
			return err
		}
	}

	log.Infof("Obtained %v roots from remote Universe server",
		len(targetRoots))

	// Split the target roots by proof type. Issuance roots must land
	// first so that any transfer root referencing an issuance can find
	// its predecessor when the archive verifies the batch — otherwise
	// the transfer would surface a "no universe proof found" error
	// mid-batch and abort. See issue #2026 for the reported symptom.
	sorted := partitionByProofType(targetRoots)

	if err := s.syncRoots(
		ctx, sorted.Issuance, diffEngine, onDiff,
	); err != nil {
		return err
	}
	if err := s.syncRoots(
		ctx, sorted.Transfer, diffEngine, onDiff,
	); err != nil {
		return err
	}
	for _, r := range sorted.Other {
		log.Warnf("Syncing UniverseRoot(%v) with unusual proof "+
			"type %v through SimpleSyncer; dedicated syncers "+
			"exist for burn/ignore/mint-supply", r.ID.String(),
			r.ID.ProofType)
	}

	return s.syncRoots(ctx, sorted.Other, diffEngine, onDiff)
}

// SortedRoots is a proof-type-partitioned view of a set of Root
// values. The three fields are structurally distinct so a caller
// cannot accidentally interleave issuance, transfer, and unknown-
// type processing — each must be handled in its own phase.
type SortedRoots struct {
	Issuance []Root
	Transfer []Root

	// Other holds roots whose proof type is neither issuance nor
	// transfer (burn, ignore, mint-supply, unspecified). SimpleSyncer's
	// leaf-fetch path was designed for issuance and transfer, so these
	// roots are rare here in practice — they normally flow through
	// dedicated syncers. Retained rather than dropped so an explicit
	// idsToSync call driving an unusual proof type still produces some
	// visible effect (a warning) rather than a silent no-op.
	Other []Root
}

// partitionByProofType splits roots into issuance, transfer, and
// other buckets by their ID.ProofType. Relative order within each
// bucket is preserved.
func partitionByProofType(roots []Root) SortedRoots {
	var out SortedRoots
	for _, r := range roots {
		switch r.ID.ProofType {
		case ProofTypeIssuance:
			out.Issuance = append(out.Issuance, r)
		case ProofTypeTransfer:
			out.Transfer = append(out.Transfer, r)
		case ProofTypeUnspecified, ProofTypeIgnore, ProofTypeBurn,
			ProofTypeMintSupply:
			out.Other = append(out.Other, r)
		}
	}
	return out
}

// syncRoots is the shared per-root fan-out used by executeSync. Roots
// are processed by a worker pool bounded to cfg.SyncRootConcurrency.
// Bounded concurrency (rather than the previous unbounded fn.ParSlice)
// is what keeps DB transaction retries from exhausting themselves on
// large sync sets, per issue #2026.
func (s *SimpleSyncer) syncRoots(ctx context.Context, roots []Root,
	diffEngine DiffEngine, onDiff diffSink) error {

	eg, ctx := errgroup.WithContext(ctx)
	eg.SetLimit(s.cfg.SyncRootConcurrency)
	for _, r := range roots {
		r := r
		eg.Go(func() error {
			return s.syncRoot(ctx, r, diffEngine, onDiff)
		})
	}
	return eg.Wait()
}

// fetchRootsForIDs fetches the roots for a specific set of universe IDs.
func fetchRootsForIDs(ctx context.Context, idsToSync []Identifier,
	diffEngine DiffEngine) ([]Root, error) {

	log.Infof("Fetching %v roots", len(idsToSync))
	log.Tracef("Fetching %v roots for IDs: %v", len(idsToSync),
		spew.Sdump(idsToSync))

	// We'll use an error group to fetch each Universe root we need
	// as a series of parallel requests backed by a worker pool.
	rootsToSync := make(chan Root, len(idsToSync))
	err := fn.ParSlice(
		ctx, idsToSync,
		func(ctx context.Context, id Identifier) error {
			root, err := diffEngine.RootNode(ctx, id)
			switch {
			// We're potentially calling an RPC endpoint, so the
			// error cannot always be mapped directly using
			// errors.Is, so we use fn.IsRpcErr. If we do get the
			// ErrNoUniverseRoot it means the remote universe
			// doesn't know about that root, which is okay and not
			// a reason to abort the sync. This could either be the
			// case because the asset ID was configured manually
			// and isn't present in all universes, or because it's
			// actually an incorrect asset ID.
			case fn.IsRpcErr(err, ErrNoUniverseRoot):
				log.Debugf("UniverseRoot(%v) not found in "+
					"remote universe", id.String())
				return nil

			case err != nil:
				return err
			}

			// Older versions of the universe didn't return an error
			// when the root wasn't found. But the returned root is
			// empty in that case, so we can check for that.
			if !IsEmptyRoot(root) {
				rootsToSync <- root
			}

			return nil
		},
	)
	if err != nil {
		return nil, fmt.Errorf("unable to fetch roots for "+
			"universe sync: %w", err)
	}

	return fn.Collect(rootsToSync), nil
}

// syncRoot attempts to sync the local Universe with the remote diff engine for
// a specific base root.
func (s *SimpleSyncer) syncRoot(ctx context.Context, remoteRoot Root,
	diffEngine DiffEngine, onDiff diffSink) error {

	// First, we'll compare the remote root against the local root.
	uniID := remoteRoot.ID
	localRoot, err := s.cfg.LocalDiffEngine.RootNode(ctx, uniID)
	switch {
	// If we don't have this root, then we don't have anything to compare
	// to, so we'll proceed as normal.
	case errors.Is(err, ErrNoUniverseRoot):
		// Continue below, we don't have this root locally.

	// If the local root matches the remote root, then we're done here.
	case err == nil && mssmt.IsEqualNode(localRoot, remoteRoot):
		log.DebugS(ctx, "Universe roots match, no sync needed",
			"universe", uniID.StringForLog())

		return nil

	case err != nil:
		return fmt.Errorf("unable to fetch local root: %w", err)
	}

	log.Infof("UniverseRoot(%v) diverges, performing leaf diff...",
		uniID.String())

	// Fetch the leaf entries from both sides. Each entry pairs a
	// universe key with the leaf's MS-SMT node hash, so a
	// disagreement at either component surfaces in the diff.
	var (
		remoteEntries []LeafEntry
		localEntries  []LeafEntry
	)

	remoteEntries, err = s.fetchAllLeafEntries(
		ctx, diffEngine, uniID, maxLeafKeyPages,
	)
	if err != nil {
		return err
	}

	// Our own universe isn't bounded, so its size doesn't fail a sync.
	localEntries, err = s.fetchAllLeafEntries(
		ctx, s.cfg.LocalDiffEngine, uniID, 0,
	)
	if err != nil {
		return err
	}

	// The diff yields exactly the set of remote keys we must
	// fetch to converge: new keys, plus shared keys whose leaf
	// node hash disagrees with what we hold. Every other class of
	// divergence (peer strictly behind us, or divergence localized
	// to leaves the peer no longer advertises) is a no-op by
	// construction.
	keysToFetch := diffLeafEntries(remoteEntries, localEntries)

	log.Infof("UniverseRoot(%v): diff_size=%v", uniID.String(),
		len(keysToFetch))
	log.Tracef("UniverseRoot(%v): diff_size=%v, diff=%v", uniID.String(),
		len(keysToFetch), spew.Sdump(keysToFetch))

	// Roots diverge but the LeafEntry diff is empty: every remote
	// leaf is content-identical to what we already hold, so the
	// divergence lives in local-only entries and sync has no work
	// to do. Skip the fetch/batch scaffolding entirely to avoid the
	// no-op registrar call that CollectBatch would issue on the
	// closed empty channel. The local universe doesn't change, so
	// there's no diff to report either.
	if len(keysToFetch) == 0 {
		return nil
	}

	// Before we start fetching leaves, we already start our batch stream
	// for the new leaves. This allows us to stream the new leaves to the
	// local registrar as they're fetched.
	var (
		fetchedLeaves = make(chan *Item, len(keysToFetch))
		newLeafProofs = make([]*Leaf, 0, len(keysToFetch))
		batchSyncEG   errgroup.Group

		// newLeafProofsMtx guards newLeafProofs while the leaves are
		// fetched in parallel.
		newLeafProofsMtx sync.Mutex
	)

	// If this is a transfer tree, then we'll use these channels to sort
	// the contents before sending to the batch writer.
	isIssuanceTree := remoteRoot.ID.ProofType == ProofTypeIssuance
	transferLeafProofs := make(chan *Item, len(keysToFetch))

	// Now that we know where the divergence is, we can fetch the issuance
	// proofs from the remote party.
	fetchErrs, err := fn.ParSliceErrCollect(
		ctx, keysToFetch, func(ctx context.Context, key LeafKey) error {
			newProof, err := diffEngine.FetchProofLeaf(
				ctx, uniID, key,
			)
			if err != nil {
				return err
			}

			leafProof := newProof[0]

			// Now that we have this leaf proof, we want to ensure
			// that it's actually part of the remote root we were
			// given.
			validRoot := leafProof.VerifyRoot(remoteRoot)
			if !validRoot {
				return fmt.Errorf("proof leaf failed "+
					"universe root verification "+
					"(leaf_key=%v)", spew.Sdump(key))
			}

			// A grouped asset can only be inserted under its group
			// key, so a leaf holding one in an asset ID universe is
			// skipped.
			if uniID.GroupKey == nil &&
				leafProof.Leaf.Asset.GroupKey != nil {

				log.Warnf("UniverseRoot(%v): skipping grouped "+
					"asset leaf (leaf_key=%x)",
					uniID.String(), key.UniverseKey())

				return nil
			}

			// If this is an issuance proof, then we can send
			// things directly to the batch insertion goroutine.
			// Otherwise, we'll another step to the pipeline below
			// for sorting.
			if isIssuanceTree {
				// If this is an issuance proof _AND_ it has a
				// group key reveal, then we'll need to import
				// it right away. Otherwise, all other issuance
				// proofs in the batch might fail, as they might
				// reference the group key in this proof's
				// group key reveal.
				reg := s.cfg.LocalRegistrar
				if hasGroupKeyReveal(leafProof.Leaf.RawProof) {
					log.Debugf("UniverseRoot(%v): "+
						"Inserting new group key "+
						"reveal leaf", uniID.String())
					_, err = reg.UpsertProofLeaf(
						ctx, uniID, key, leafProof.Leaf,
					)
					if err != nil {
						return fmt.Errorf("unable to "+
							"register group "+
							"anchor proof: %w", err)
					}

					// Track this manually inserted proof in
					// the result.
					newLeafProofsMtx.Lock()
					newLeafProofs = append(
						newLeafProofs, leafProof.Leaf,
					)
					newLeafProofsMtx.Unlock()

					// No need to batch this further, we've
					// already inserted it.
					return nil
				}

				fetchedLeaves <- &Item{
					ID:   uniID,
					Key:  key,
					Leaf: leafProof.Leaf,
				}
			} else {
				transferLeafProofs <- &Item{
					ID:   uniID,
					Key:  key,
					Leaf: leafProof.Leaf,
				}
			}

			return nil
		})
	if err != nil {
		return err
	}

	// Report any errors encountered while fetching the leaves.
	for idx, fetchErr := range fetchErrs {
		leafKey := keysToFetch[idx]
		log.Errorf("Error fetching leaf (leaf_key=%x): %v",
			leafKey.UniverseKey(), fetchErr)
	}

	// We use an error group to simply the error handling of a goroutine.
	// This goroutine will handle reading in batches of new leaves to
	// insert into the DB. We'll fee the output of the goroutines below
	// into the input fetchedLeaves channel.
	batchSyncEG.Go(func() error {
		insertedProofs, err := s.batchStreamNewItems(
			ctx, uniID, fetchedLeaves, len(keysToFetch),
		)
		if err != nil {
			return err
		}

		newLeafProofs = append(newLeafProofs, insertedProofs...)

		return nil
	})

	// If this is a transfer tree, then we'll collect all the items as we
	// need to sort them to ensure we can validate them in dep order.
	if !isIssuanceTree {
		transferLeaves := fn.Collect(transferLeafProofs)
		sort.Slice(transferLeaves, func(i, j int) bool {
			// We'll need to decode the block heights from the
			// proof, so we'll make a record to do so.
			var iBlockHeight, jBlockHeight uint32

			iRecord := proof.BlockHeightRecord(&iBlockHeight)
			jRecord := proof.BlockHeightRecord(&jBlockHeight)

			_ = proof.SparseDecode(
				//nolint:lll
				bytes.NewReader(transferLeaves[i].Leaf.RawProof),
				iRecord,
			)

			_ = proof.SparseDecode(
				//nolint:lll
				bytes.NewReader(transferLeaves[j].Leaf.RawProof),
				jRecord,
			)

			return iBlockHeight < jBlockHeight
		})

		fn.SendAll(fetchedLeaves, transferLeaves...)
	}

	// And now we wait for the batch streamer to finish as well.
	close(fetchedLeaves)
	err = batchSyncEG.Wait()
	if err != nil {
		return err
	}

	// A universe with no imported leaves yields no sync diff.
	if len(newLeafProofs) == 0 {
		return nil
	}

	log.Infof("Universe sync for UniverseRoot(%v) complete, %d "+
		"new leaves inserted", uniID.String(), len(newLeafProofs))

	// The diff reports the local root the sync attained, which falls
	// short of the remote root if a leaf was skipped.
	newRoot, err := s.cfg.LocalDiffEngine.RootNode(ctx, uniID)
	if err != nil {
		return fmt.Errorf("unable to fetch local root: %w", err)
	}

	// To wrap up, we'll collect the set of leaves then convert them into a
	// final sync diff.
	err = onDiff(AssetSyncDiff{
		OldUniverseRoot: localRoot,
		NewUniverseRoot: newRoot,
		NewLeafProofs:   newLeafProofs,
	})
	if err != nil {
		return err
	}

	log.Infof("Sync for UniverseRoot(%v) complete!", uniID.String())
	log.Tracef("Sync for UniverseRoot(%v) complete! New "+
		"universe_root=%v", uniID.String(), spew.Sdump(newRoot))

	return nil
}

// hasGroupKeyReveal determines whether a proof has a group key reveal. This is
// used to determine whether we should insert the proof right away, or batch it
// with other proofs.
func hasGroupKeyReveal(rawProof []byte) bool {
	// We'll decode the proof to determine if it's a group key reveal.
	var dummyProof proof.Proof
	record := proof.GroupKeyRevealRecord(&dummyProof.GroupKeyReveal)

	proofReader := bytes.NewReader(rawProof)
	err := proof.SparseDecode(proofReader, record)
	if err != nil {
		return false
	}

	return dummyProof.GroupKeyReveal != nil
}

// batchStreamNewItems streams the set of new items to the local registrar in
// batches and returns the new leaf proofs.
func (s *SimpleSyncer) batchStreamNewItems(ctx context.Context,
	uniID Identifier, fetchedLeaves chan *Item,
	numTotal int) ([]*Leaf, error) {

	var (
		numItems      int
		newLeafProofs []*Leaf
	)
	err := fn.CollectBatch(
		ctx, fetchedLeaves, s.cfg.SyncBatchSize,
		func(ctx context.Context, batch []*Item) error {
			numItems += len(batch)

			log.Debugf("UniverseRoot(%v): Inserting %d new leaves "+
				"(%d of %d)", uniID.String(), len(batch),
				numItems, numTotal)

			reg := s.cfg.LocalRegistrar
			rejected, err := reg.UpsertVerifiableProofLeafBatch(
				ctx, batch,
			)
			switch {
			// The leaves are durably stored; only their
			// multiverse entries are still outstanding, and the
			// archive repairs those in the background. The sync
			// has done its job, so it must not be failed and
			// re-attempted for a batch that landed.
			case errors.Is(err, ErrMultiversePending):
				log.Warnf("UniverseRoot(%v): proofs stored "+
					"with multiverse updates pending: %v",
					uniID.String(), err)

			case err != nil:
				return fmt.Errorf("unable to register "+
					"proofs: %w", err)
			}

			inserted := withoutRejected(batch, rejected)
			if len(inserted) > 0 {
				log.Infof("UniverseRoot(%v): Inserted %d new "+
					"leaves (%d of %d)", uniID.String(),
					len(inserted), numItems, numTotal)
			}

			newLeaves := fn.Map(
				inserted, func(i *Item) *Leaf {
					return i.Leaf
				},
			)
			newLeafProofs = append(newLeafProofs, newLeaves...)

			return nil
		},
	)
	if err != nil {
		return nil, fmt.Errorf("unable to register proofs: %w", err)
	}

	return newLeafProofs, nil
}

// withoutRejected logs the items of a batch the local registrar rejected and
// returns the rest. A leaf that doesn't verify, for example because the
// remote doesn't hold its predecessor, is skipped rather than failing the
// sync: its universe simply doesn't converge until the leaf verifies.
func withoutRejected(batch []*Item, rejected []RejectedItem) []*Item {
	if len(rejected) == 0 {
		return batch
	}

	isRejected := make(map[*Item]struct{}, len(rejected))
	for _, r := range rejected {
		log.Warnf("UniverseRoot(%v): skipping leaf that doesn't "+
			"verify (leaf_key=%x): %v", r.Item.ID.String(),
			r.Item.Key.UniverseKey(), r.Err)

		isRejected[r.Item] = struct{}{}
	}

	return fn.Filter(batch, func(i *Item) bool {
		_, ok := isRejected[i]
		return !ok
	})
}

// SyncUniverse attempts to synchronize the local universe with the remote
// universe, governed by the sync type and the set of universe IDs to sync.
func (s *SimpleSyncer) SyncUniverse(ctx context.Context, host ServerAddr,
	syncType SyncType, syncConfigs SyncConfigs,
	idsToSync ...Identifier) ([]AssetSyncDiff, error) {

	var (
		diffsMtx sync.Mutex
		diffs    []AssetSyncDiff
	)
	err := s.syncUniverse(
		ctx, host, syncType, syncConfigs, idsToSync,
		func(diff AssetSyncDiff) error {
			diffsMtx.Lock()
			defer diffsMtx.Unlock()

			diffs = append(diffs, diff)

			return nil
		},
	)
	if err != nil {
		return nil, err
	}

	return diffs, nil
}

// SyncUniverseCount is SyncUniverse for callers that only need to know how
// many universes the sync changed. It doesn't keep the sync diffs, so the
// memory a sync holds doesn't grow with the leaves it inserts.
func (s *SimpleSyncer) SyncUniverseCount(ctx context.Context, host ServerAddr,
	syncType SyncType, syncConfigs SyncConfigs,
	idsToSync ...Identifier) (int, error) {

	var numDiffs atomic.Int64
	err := s.syncUniverse(
		ctx, host, syncType, syncConfigs, idsToSync,
		func(AssetSyncDiff) error {
			numDiffs.Add(1)

			return nil
		},
	)
	if err != nil {
		return 0, err
	}

	return int(numDiffs.Load()), nil
}

// syncUniverse synchronizes the local universe with the remote universe. The
// diff of each universe is handed to onDiff as soon as the universe is synced,
// once its subscribers have been notified of it.
func (s *SimpleSyncer) syncUniverse(ctx context.Context, host ServerAddr,
	syncType SyncType, syncConfigs SyncConfigs, idsToSync []Identifier,
	onDiff diffSink) error {

	log.Infof("Attempting to sync universe: host=%v, sync_type=%v, ids=%v",
		host.HostStr(), syncType, spew.Sdump(idsToSync))

	// Next, we'll attempt to create a new diff engine for the remote
	// Universe.
	diffEngine, err := s.cfg.NewRemoteDiffEngine(host)
	if err != nil {
		return fmt.Errorf("unable to create remote diff engine: %w",
			err)
	}
	defer diffEngine.Close()

	// Notify subscribers of each new sync diff where the old and new
	// Universe roots differ.
	notify := func(diff AssetSyncDiff) error {
		rootChange, err := diff.HasRootChanged()
		if err != nil {
			return fmt.Errorf("unable to determine if root has "+
				"changed: %w", err)
		}

		if rootChange {
			s.eventDistributor.NotifySubscribers(&SyncDiffEvent{
				timestamp: time.Now().UTC(),
				SyncDiff:  diff,
			})
		}

		return onDiff(diff)
	}

	// With the engine created, we can now sync the local Universe with the
	// remote instance.
	err = s.executeSync(
		ctx, diffEngine, syncType, syncConfigs, idsToSync, notify,
	)
	if err != nil {
		return fmt.Errorf("failed to execute sync: %w", err)
	}

	return nil
}

// fetchAllRoots fetches all the roots from the remote Universe. This function
// is used in order to isolate any logic related to the specifics of how we
// fetch the data from the universe server.
func (s *SimpleSyncer) fetchAllRoots(ctx context.Context,
	diffEngine DiffEngine) ([]Root, error) {

	offset := int32(0)
	pageSize := defaultPageSize
	roots := make([]Root, 0)
	seen := make(map[IdentifierKey]struct{})

	for pages := 0; ; pages++ {
		if pages >= maxRootPages {
			return nil, fmt.Errorf("root enumeration exceeded %d "+
				"pages", maxRootPages)
		}

		log.Debugf("Fetching roots in range: %v to %v", offset,
			offset+pageSize)

		tempRoots, err := diffEngine.RootNodes(
			ctx, RootNodesQuery{
				WithAmountsById: false,
				SortDirection:   SortAscending,
				Offset:          offset,
				Limit:           pageSize,
			},
		)
		if err != nil {
			return nil, err
		}

		// A remote may ignore the requested limit, so we refuse an
		// oversized page before we retain it.
		if len(tempRoots) > int(pageSize) {
			return nil, fmt.Errorf("root page at offset %d "+
				"exceeds requested limit %d", offset, pageSize)
		}

		newRoots := 0
		for i := range tempRoots {
			key := tempRoots[i].ID.Key()
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				newRoots++
			}
		}

		// A full page without new identifiers can't advance the
		// enumeration, so we fail rather than retain it again.
		if len(tempRoots) == int(pageSize) && newRoots == 0 {
			return nil, fmt.Errorf("root page at offset %d "+
				"contains no new identifiers", offset)
		}

		roots = append(roots, tempRoots...)

		// If we're getting a partial page, then we know we're done.
		if len(tempRoots) < int(pageSize) {
			break
		}

		offset += pageSize
	}

	return roots, nil
}

// fetchAllLeafEntries fetches every leaf entry the diff engine
// exposes for the given universe, paginating until a page comes back
// empty. Each entry pairs the leaf's universe key with the MS-SMT
// node hash committing to its content (unpopulated for entries
// sourced from a peer whose wire schema predates the field). It fails
// after maxPages pages, unless maxPages is zero.
func (s *SimpleSyncer) fetchAllLeafEntries(ctx context.Context,
	diffEngine DiffEngine, uniID Identifier,
	maxPages int) ([]LeafEntry, error) {

	offset := int32(0)
	pageSize := defaultPageSize
	entries := make([]LeafEntry, 0)

	for pages := 0; ; pages++ {
		if maxPages > 0 && pages >= maxPages {
			return nil, fmt.Errorf("leaf key enumeration of %v "+
				"exceeded %d pages", uniID.StringForLog(),
				maxPages)
		}

		page, err := diffEngine.UniverseLeafKeys(
			ctx, UniverseLeafKeysQuery{
				Id:            uniID,
				Offset:        offset,
				Limit:         pageSize,
				SortDirection: SortAscending,
			},
		)
		if err != nil {
			return nil, err
		}

		if len(page) == 0 {
			break
		}

		// A remote may ignore the requested limit, so we refuse an
		// oversized page before we retain it.
		if len(page) > int(pageSize) {
			return nil, fmt.Errorf("leaf key page at offset %d "+
				"exceeds requested limit %d", offset, pageSize)
		}

		entries = append(entries, page...)
		offset += pageSize
	}

	return entries, nil
}

// diffLeafEntries returns the leaf keys in remote whose content
// differs from local's, exhaustively over the three shapes of
// disagreement an MS-SMT can expose:
//
//   - universe key present remotely, absent locally → fetch (new
//     leaf).
//   - universe key present on both sides, node hashes disagree →
//     fetch (shared-key content divergence, e.g. a re-org rewriting
//     the leaf's proof).
//   - universe key absent remotely, present locally → no-op by
//     construction (sync pulls; it does not shrink).
//
// The result is a subsequence of remote in its original order, so
// error attribution in the parallel fetch loop lines up index-for-
// index. NodeHash comparison uses fn.Option semantics: when either
// side's hash is None (a legacy peer that predates the wire field),
// we fall back to key-only inclusion — the leaf is fetched only if
// the universe key is missing locally. That reduces to the pre-hash
// diff behavior and is strictly conservative: the mixed-cause case
// (behind AND re-org rewrite) can go undetected under a legacy peer,
// but that failure mode already existed and is bounded to peers
// running the older schema.
func diffLeafEntries(remote, local []LeafEntry) []LeafKey {
	type localEntry struct {
		hash fn.Option[mssmt.NodeHash]
	}

	localSet := make(map[[32]byte]localEntry, len(local))
	for _, e := range local {
		localSet[e.Key.UniverseKey()] = localEntry{hash: e.NodeHash}
	}

	diff := make([]LeafKey, 0, len(remote))
	for _, e := range remote {
		match, ok := localSet[e.Key.UniverseKey()]
		if !ok {
			// Remote-only key: fetch.
			diff = append(diff, e.Key)
			continue
		}

		// Shared key. If both sides carry a hash, compare on
		// content; a mismatch is a shared-key divergence and
		// must be refetched. When either hash is missing, the
		// key-only view says "already have it" and we skip.
		if !e.NodeHash.IsSome() || !match.hash.IsSome() {
			continue
		}
		var zero mssmt.NodeHash
		remoteHash := e.NodeHash.UnwrapOr(zero)
		localHash := match.hash.UnwrapOr(zero)
		if remoteHash != localHash {
			diff = append(diff, e.Key)
		}
	}

	return diff
}

// IsEmptyRoot return true if the given root does not have any values set.
func IsEmptyRoot(root Root) bool {
	return root.ID == Identifier{} && root.Node == nil &&
		root.AssetName == "" && len(root.GroupedAssets) == 0
}

// IsEmptyRootResponse returns true if the given root response does not have
// any values set.
func IsEmptyRootResponse(resp *universerpc.QueryRootResponse) bool {
	// If the response is nil, then it's empty by definition.
	if resp == nil {
		return true
	}

	// If none of the roots are set, then the response is empty. This is
	// not expected to be the case with the current version, as the roots
	// are always set, but their content is empty. But future versions might
	// set it that way.
	if resp.IssuanceRoot == nil && resp.TransferRoot == nil {
		return true
	}

	// If both roots are set, but their IDs are nil, then the response is
	// empty. This is what the current version returns when the roots are
	// empty.
	if resp.IssuanceRoot != nil && resp.TransferRoot != nil {
		return resp.IssuanceRoot.Id == nil &&
			resp.TransferRoot.Id == nil
	}

	// If only one of the roots is set, then the response is likely not
	// empty, or at least not as per our definition.
	return false
}
