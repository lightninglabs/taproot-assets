package universe

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/mssmt"
)

// DeltaSyncResult summarizes a successful delta sync run against a
// single remote server.
type DeltaSyncResult struct {
	// NewCursor is the cursor value the caller should persist for the
	// server. A successful run implies every universe the delta touched
	// ended the run verified — either directly, or via fallback
	// enumeration — so the cursor always reflects the final page.
	NewCursor uint64

	// Diffs describes the per-universe changes applied during the run.
	Diffs []AssetSyncDiff
}

// ErrJournalRewind reports that the remote's journal tail sits below
// the cursor the sync started from: the journal the cursor was
// recorded against no longer exists in that form, e.g. the remote was
// restored from a backup, or a different instance now answers at the
// same address. The caller should reset its cursor to Tail and run a
// full enumeration sync to reconcile.
type ErrJournalRewind struct {
	// Cursor is the cursor the delta sync started from.
	Cursor uint64

	// Tail is the journal tail the remote reported.
	Tail uint64
}

// Error implements the error interface.
func (e *ErrJournalRewind) Error() string {
	return fmt.Sprintf("remote journal tail %d below sync cursor %d",
		e.Tail, e.Cursor)
}

// maxDeltaPages bounds the number of pages a single delta sync run
// will consume, so that no run holds the sync lock indefinitely. An
// honest remote needs one page per RequestPageSize new leaves, so the
// bound only trips on a multi-million-leaf backlog — or on a remote
// feeding endless artificial pages. Either way the run stops at the
// page boundary and returns the cursor reached, as it does once the
// retention budget is spent, and the next run resumes from there.
const maxDeltaPages = 10_000

// maxDeltaRetainedBytes bounds the raw proof bytes a single delta sync
// run retains for its result. Every accepted leaf is held until the run
// ends so the caller can report it in the sync diff, and the page cap
// alone leaves room for gigabytes of verifying but repeated leaves from
// a hostile remote. Once the budget is spent the run stops at the page
// boundary and returns the cursor reached: everything up to it is
// verified and inserted, and the next run resumes from there.
const maxDeltaRetainedBytes = 128 << 20

// deltaLeafOverheadBytes is the fixed per-leaf charge against
// maxDeltaRetainedBytes on top of the raw proof, covering the decoded
// asset and the item bookkeeping.
const deltaLeafOverheadBytes = 4 << 10

// SyncUniverseDelta attempts a cursor-based delta sync against the given
// host: fetch the leaves inserted on the remote after sinceSeq, verify
// each against the remote's claimed universe roots, insert them locally
// in remote insertion order, and then verify convergence per universe by
// comparing the recomputed local root against the remote root. Universes
// that fail verification are demoted to the enumeration-based syncRoot
// path. If the remote does not support delta sync, ErrDeltaUnsupported
// is returned and the caller should use SyncUniverse instead.
//
// The delta is an optimization of enumeration sync, never a semantic
// change: the cursor is an unauthenticated hint, and every acceptance
// decision rests on the same inclusion-proof, chain-verification, and
// root-equality checks the enumeration path uses.
//
// One caveat follows from only examining universes the delta touches: a
// universe with no post-cursor activity is not root-checked, so local
// divergence in a quiet universe (e.g. an administrative delete, or a
// leaf skipped under a since-changed export config) heals only when
// that universe next gains a leaf, or when a full enumeration sync
// runs. The federation envoy bounds this by forcing a periodic
// enumeration audit per server (see FederationConfig.SyncAuditInterval)
// and by resetting the cursor on ErrJournalRewind, so divergence the
// delta cannot see survives at most one audit interval.
func (s *SimpleSyncer) SyncUniverseDelta(ctx context.Context,
	host ServerAddr, sinceSeq uint64,
	syncConfigs SyncConfigs) (*DeltaSyncResult, error) {

	log.Infof("Attempting delta sync: host=%v, since_seq=%v",
		host.HostStr(), sinceSeq)

	diffEngine, err := s.cfg.NewRemoteDiffEngine(host)
	if err != nil {
		return nil, fmt.Errorf("unable to create remote diff "+
			"engine: %w", err)
	}
	defer diffEngine.Close()

	deltaEngine, ok := diffEngine.(DeltaEngine)
	if !ok {
		return nil, ErrDeltaUnsupported
	}

	// Prevent concurrent syncs, mirroring executeSync. The flag also
	// acts as the global write-pressure throttle: at most one sync run
	// feeds the local registrar at a time.
	if !s.isSyncing.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("sync is already in progress, please " +
			"wait for it to finish")
	}
	defer func() {
		s.isSyncing.Store(false)
	}()

	// insertFilter mirrors executeSync's uniIdSyncFilter for a full
	// sync: only issuance and transfer universes with insert enabled
	// are accepted.
	insertFilter := func(id Identifier) bool {
		switch id.ProofType {
		case ProofTypeIssuance, ProofTypeTransfer:

		case ProofTypeUnspecified, ProofTypeIgnore, ProofTypeBurn,
			ProofTypeMintSupply:

			return false
		}

		return syncConfigs.IsSyncInsertEnabled(id)
	}

	var (
		cursor        = sinceSeq
		remoteRoots   = make(map[IdentifierKey]Root)
		tainted       = make(map[IdentifierKey]struct{})
		touched       = make(map[IdentifierKey]Identifier)
		oldLocalRoots = make(map[IdentifierKey]Root)
		newLeaves     = make(map[IdentifierKey][]*Leaf)
		retained      = 0
	)

	for pages := 0; ; pages++ {
		// The page bound is reached: every page so far is verified
		// and inserted, so the run ends here with the cursor it
		// reached, and the next run picks up the rest. Erroring out
		// instead would discard that cursor and have every later run
		// fetch the same pages again.
		if pages >= maxDeltaPages {
			log.Infof("Delta sync page bound reached after %d "+
				"pages, ending run at cursor=%d", pages,
				cursor)

			break
		}

		page, err := deltaEngine.SyncDelta(ctx, cursor, defaultPageSize)
		if err != nil {
			return nil, fmt.Errorf("unable to fetch delta page "+
				"(since_seq=%d): %w", cursor, err)
		}

		// Merge the page roots: later pages carry fresher roots for
		// universes that keep growing while we page.
		for key, root := range page.Roots {
			remoteRoots[key] = root
		}

		accepted := make([]*Item, 0, len(page.Items))
		for i := range page.Items {
			item := page.Items[i]
			idKey := item.ID.Key()

			if !insertFilter(item.ID) {
				continue
			}

			// A grouped asset can only be inserted under its group
			// key, so an item holding one in an asset ID universe
			// is skipped.
			if item.ID.GroupKey == nil &&
				item.Leaf.Asset.GroupKey != nil {

				log.Warnf("Delta item (seq=%d) skipped: "+
					"grouped asset in UniverseRoot(%v)",
					item.Seq, item.ID.String())

				continue
			}

			if _, isTainted := tainted[idKey]; isTainted {
				continue
			}

			// Record the universe's pre-sync local root the first
			// time the delta touches it, so the final diff reports
			// the actual transition.
			if _, seen := touched[idKey]; !seen {
				local := s.cfg.LocalDiffEngine
				localRoot, err := local.RootNode(
					ctx, item.ID,
				)
				switch {
				// This universe is new to us.
				case errors.Is(err, ErrNoUniverseRoot):

				case err != nil:
					return nil, fmt.Errorf("unable to "+
						"fetch local root: %w", err)

				default:
					oldLocalRoots[idKey] = localRoot
				}

				touched[idKey] = item.ID
			}

			// Verify the item's inclusion proof against the
			// remote's claimed root for its universe. A failure
			// taints the universe: its remaining items are
			// dropped and it is queued for fallback enumeration.
			root, haveRoot := remoteRoots[idKey]
			leafProof := &Proof{
				LeafKey:                item.Key,
				UniverseRoot:           root.Node,
				UniverseInclusionProof: item.InclusionProof,
				Leaf:                   item.Leaf,
			}
			if !haveRoot || item.InclusionProof == nil ||
				!leafProof.VerifyRoot(root.Node) {

				log.Warnf("Delta item (seq=%d) failed "+
					"universe root verification, "+
					"demoting UniverseRoot(%v) to "+
					"enumeration sync", item.Seq,
					item.ID.String())

				tainted[idKey] = struct{}{}
				continue
			}

			accepted = append(accepted, &Item{
				ID:   item.ID,
				Key:  item.Key,
				Leaf: item.Leaf,
			})
		}

		// Insert the accepted items in remote insertion order. That
		// order respects proof dependencies by construction: the
		// remote could only have inserted a leaf after the leaves it
		// depends on, so no re-sorting or proof-type partitioning is
		// needed here.
		err = s.insertDeltaItems(ctx, accepted)
		if err != nil {
			return nil, err
		}

		for _, item := range accepted {
			idKey := item.ID.Key()
			newLeaves[idKey] = append(newLeaves[idKey], item.Leaf)
			retained += len(item.Leaf.RawProof) +
				deltaLeafOverheadBytes
		}

		// The cursor no longer advancing means the remote has nothing
		// further for us. This also covers byte-budget-shortened
		// pages, which advance the cursor and simply require another
		// round trip. A page that made progress always reports a
		// strictly greater value, so anything at or below the cursor
		// terminates the loop; refusing to walk the cursor backwards
		// also denies a misbehaving remote an endless run.
		if page.LatestSeq <= cursor {
			// A tail strictly below the cursor means the journal
			// the cursor was recorded against is gone; hand the
			// caller the rewind signal so it can reset the
			// cursor and reconcile via enumeration sync. Items
			// applied earlier in the run were individually
			// verified, so no rollback is needed.
			if page.LatestSeq < cursor {
				return nil, &ErrJournalRewind{
					Cursor: cursor,
					Tail:   page.LatestSeq,
				}
			}

			break
		}
		cursor = page.LatestSeq

		// The retention budget is spent: stop here rather than
		// hold more leaves in memory. The page just applied is
		// fully verified and inserted, so the cursor may advance
		// past it and the next run picks up the remainder.
		if retained >= s.deltaRetainedBytes {
			log.Infof("Delta sync retention budget spent "+
				"(%d bytes) after %d pages, ending run at "+
				"cursor=%d", retained, pages+1, cursor)

			break
		}
	}

	// With the delta applied, verify convergence per touched universe:
	// the recomputed local root must equal the freshest remote root the
	// pages reported. Mismatches (tainted universes, in-place re-org
	// rewrites, journal anomalies) are demoted to enumeration sync.
	var (
		diffs   []AssetSyncDiff
		demoted []Root
	)
	for idKey, id := range touched {
		remoteRoot, haveRoot := remoteRoots[idKey]
		if !haveRoot {
			return nil, fmt.Errorf("no remote root reported for "+
				"universe %v", id.String())
		}

		localRoot, err := s.cfg.LocalDiffEngine.RootNode(ctx, id)
		if err == nil && mssmt.IsEqualNode(localRoot, remoteRoot) {
			// The diff reports the measured local root, so the
			// completion report is adequate to what was actually
			// attained.
			diffs = append(diffs, AssetSyncDiff{
				OldUniverseRoot: oldLocalRoots[idKey],
				NewUniverseRoot: localRoot,
				NewLeafProofs:   newLeaves[idKey],
			})
			continue
		}
		if err != nil && !errors.Is(err, ErrNoUniverseRoot) {
			return nil, fmt.Errorf("unable to fetch local "+
				"root: %w", err)
		}

		demoted = append(demoted, remoteRoot)
	}

	// Fallback: enumeration sync for the demoted universes, issuance
	// first, bounded by the usual root concurrency. Any failure here
	// fails the whole run, so a successful return always implies every
	// touched universe converged.
	if len(demoted) > 0 {
		log.Infof("Delta sync demoting %d universes to enumeration "+
			"sync", len(demoted))

		var diffsMtx sync.Mutex
		addDiff := func(diff AssetSyncDiff) error {
			diffsMtx.Lock()
			defer diffsMtx.Unlock()

			diffs = append(diffs, diff)

			return nil
		}

		sorted := partitionByProofType(demoted)
		for _, roots := range [][]Root{
			sorted.Issuance, sorted.Transfer, sorted.Other,
		} {
			err := s.syncRoots(ctx, roots, diffEngine, addDiff)
			if err != nil {
				return nil, fmt.Errorf("delta fallback "+
					"sync failed: %w", err)
			}
		}
	}

	result := &DeltaSyncResult{
		NewCursor: cursor,
		Diffs:     diffs,
	}

	// Notify subscribers of the universes whose roots changed.
	var events []fn.Event
	for idx := range diffs {
		diff := diffs[idx]

		rootChange, err := diff.HasRootChanged()
		if err != nil {
			return nil, fmt.Errorf("unable to determine if root "+
				"has changed: %w", err)
		}

		if rootChange {
			events = append(events, &SyncDiffEvent{
				timestamp: time.Now().UTC(),
				SyncDiff:  diff,
			})
		}
	}
	s.eventDistributor.NotifySubscribers(events...)

	log.Infof("Delta sync complete: host=%v, new_cursor=%v, "+
		"universes_synced=%d (%d via fallback)", host.HostStr(),
		cursor, len(touched), len(demoted))

	return result, nil
}

// insertDeltaItems feeds the given items to the local registrar in
// SyncBatchSize chunks, preserving their order.
func (s *SimpleSyncer) insertDeltaItems(ctx context.Context,
	items []*Item) error {

	batchSize := s.cfg.SyncBatchSize
	if batchSize <= 0 {
		batchSize = 200
	}

	for start := 0; start < len(items); start += batchSize {
		end := start + batchSize
		if end > len(items) {
			end = len(items)
		}

		err := s.cfg.LocalRegistrar.UpsertProofLeafBatch(
			ctx, items[start:end],
		)
		if err != nil {
			return fmt.Errorf("unable to register proofs: %w",
				err)
		}
	}

	return nil
}
