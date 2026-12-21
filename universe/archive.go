package universe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/davecgh/go-spew/spew"
	"github.com/lightninglabs/neutrino/cache/lru"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/proof"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
)

// ArchiveConfig is the main config for the archive. This includes all the items
// required to interact with the set of relevant universes.
type ArchiveConfig struct {
	// NewBaseTree returns a new base universe backend for the given
	// identifier. This method always returns a new universe instance, even
	// if the identifier has never been seen before.
	NewBaseTree func(id Identifier) StorageBackend

	// HeaderVerifier is used to verify the validity of the header for a
	// genesis proof.
	HeaderVerifier proof.HeaderVerifier

	// MerkleVerifier is used to verify the validity of the transaction
	// merkle proof.
	MerkleVerifier proof.MerkleVerifier

	// GroupVerifier is used to verify the validity of the group key for a
	// genesis proof.
	GroupVerifier proof.GroupVerifier

	// Multiverse is used to interact with the set of known base
	// universe trees, and also obtain associated metadata and statistics.
	Multiverse MultiverseArchive

	// UniverseStats is used to export statistics related to the set of
	// external/internal queries to the base universe instance.
	UniverseStats Telemetry

	// ChainLookupGenerator is the main interface for generating a chain
	// lookup interface that is required to validate proofs.
	ChainLookupGenerator proof.ChainLookupGenerator

	// IgnoreChecker is an optional function that can be used to check if
	// a proof should be ignored.
	IgnoreChecker lfn.Option[proof.IgnoreChecker]

	// TODO(roasbeef): query re genesis asset known?

	// TODO(roasbeef): load all at once, or lazy load dynamic?
}

const (
	// defaultMaxCachedUniverses is the maximum number of base
	// universe backends cached simultaneously. This bounds memory
	// usage against requests for arbitrary asset IDs.
	defaultMaxCachedUniverses = 10_000
)

// cachedUniBackend wraps a StorageBackend so it can be stored in an
// LRU cache that requires the cache.Value interface.
type cachedUniBackend struct {
	StorageBackend
}

// Size returns 1 so the LRU cache counts entries rather than bytes.
func (c *cachedUniBackend) Size() (uint64, error) {
	return 1, nil
}

// Archive is a persistence implementation of the universe interface. This is
// used by minting sub-systems to upsert new universe issuance proofs each time
// an asset is created. It can also be used to synchronize state amongst
// disparate universe instances, and also to serve as initial bootstrap for
// users wishing to send/receive assets.
//
// TODO(roasbeef): erect universe in front of?
type Archive struct {
	cfg ArchiveConfig

	// baseUniverses is a bounded LRU cache of base universe
	// backend instances, keyed by identifier.
	baseUniverses *lru.Cache[IdentifierKey, *cachedUniBackend]
}

// NewArchive creates a new universe archive based on the passed config.
func NewArchive(cfg ArchiveConfig) *Archive {
	return &Archive{
		cfg: cfg,
		baseUniverses: lru.NewCache[
			IdentifierKey, *cachedUniBackend,
		](defaultMaxCachedUniverses),
	}
}

// Close closes the archive, stopping all goroutines and freeing all resources.
func (a *Archive) Close() error {
	return nil
}

// fetchUniverse returns the base universe instance for the passed
// identifier. The universe will be loaded on demand if it has not
// been seen before. The LRU cache bounds the number of cached
// backends.
func (a *Archive) fetchUniverse(id Identifier) StorageBackend {
	idKey := id.Key()

	cached, err := a.baseUniverses.Get(idKey)
	if err == nil {
		return cached.StorageBackend
	}

	baseUni := a.cfg.NewBaseTree(id)
	wrapped := &cachedUniBackend{StorageBackend: baseUni}
	_, _ = a.baseUniverses.Put(idKey, wrapped)

	return baseUni
}

// uniFetcher takes a base universe ID, and returns the base universe
// backend associated with the ID.
type uniFetcher interface {
	fetchUniverse(id Identifier) StorageBackend
}

// uniAction is a function that takes a base universe backend, and does
// something to it, returning a type T and an error.
type uniAction[T any] func(StorageBackend) (T, error)

// withUni is a helper function that performs an action on a universe instance,
// returning a generic result.
func withUni[T any](fetcher uniFetcher, id Identifier,
	f uniAction[T]) (T, error) {

	uni := fetcher.fetchUniverse(id)
	return f(uni)
}

// RootNode returns the root node of the base universe corresponding to the
// passed ID.
func (a *Archive) RootNode(ctx context.Context,
	id Identifier) (Root, error) {

	log.TraceS(ctx, "Looking up universe root node", "universe",
		id.StringForLog())

	return a.cfg.Multiverse.UniverseRootNode(ctx, id)
}

// RootNodesQuery is a query struct used to fetch root nodes from the archive.
type RootNodesQuery struct {
	// WithAmountsById is a boolean that indicates whether to include
	// amounts by ID in the results. If true, then the results will
	// include the amounts by ID for each root node.
	WithAmountsById bool

	// SortDirection is the direction to sort the root nodes by.
	SortDirection SortDirection

	// Offset is the zero-based index of the first item in the returned
	// results. In other words, it specifies how many entries to skip before
	// including the first entry in the result set. This is useful for
	// pagination.
	Offset int32

	// Limit is the maximum number of root nodes to return. If this is
	// zero, then the default limit will be used.
	Limit int32
}

// RootNodes returns the set of root nodes for all known base universes assets.
func (a *Archive) RootNodes(ctx context.Context,
	q RootNodesQuery) ([]Root, error) {

	log.Tracef("Fetching all known Universe roots (with_amounts_by_id=%v"+
		", sort_direction=%v, offset=%v, limit=%v)", q.WithAmountsById,
		q.SortDirection, q.Offset, q.Limit)

	return a.cfg.Multiverse.RootNodes(ctx, q)
}

// MultiverseRoot returns the root node of the multiverse for the specified
// proof type. If the given list of universe IDs is non-empty, then the root
// will be calculated just for those universes.
func (a *Archive) MultiverseRoot(ctx context.Context, proofType ProofType,
	filterByIDs []Identifier) (fn.Option[MultiverseRoot], error) {

	log.Debugf("Fetching multiverse root for proof type: %v", proofType)

	none := fn.None[MultiverseRoot]()

	// If we don't have any IDs, then we'll return the multiverse root for
	// the given proof type.
	if len(filterByIDs) == 0 {
		rootNode, err := a.cfg.Multiverse.MultiverseRootNode(
			ctx, proofType,
		)
		if err != nil {
			return none, err
		}

		return rootNode, nil
	}

	// Otherwise, we'll run the query to fetch the multiverse leaf for each
	// of the specified assets.
	uniTargets := make([]MultiverseLeafDesc, len(filterByIDs))
	for idx, id := range filterByIDs {
		if id.GroupKey != nil {
			uniTargets[idx] = fn.NewRight[asset.ID](*id.GroupKey)
		} else {
			uniTargets[idx] = fn.NewLeft[asset.ID, btcec.PublicKey](
				id.AssetID,
			)
		}
	}

	multiverseLeaves, err := a.cfg.Multiverse.FetchLeaves(
		ctx, uniTargets, proofType,
	)
	if err != nil {
		return none, fmt.Errorf("unable to fetch multiverse "+
			"leaves: %w", err)
	}

	// Now that we have the leaves, we'll insert them into an in-memory
	// tree, so we can obtain the root for this unique combination.
	memStore := mssmt.NewDefaultStore()
	tree := mssmt.NewCompactedTree(memStore)

	for _, leaf := range multiverseLeaves {
		_, err = tree.Insert(ctx, leaf.ID.Bytes(), leaf.LeafNode)
		if err != nil {
			return none, fmt.Errorf("unable to insert "+
				"leaf: %w", err)
		}
	}

	customRoot, err := tree.Root(ctx)
	if err != nil {
		return none, fmt.Errorf("unable to obtain root: %w", err)
	}

	multiverseRoot := MultiverseRoot{
		ProofType: proofType,
		Node:      customRoot,
	}

	return fn.Some(multiverseRoot), nil
}

// UpsertProofLeaf attempts to upsert a proof for an asset issuance or transfer
// event. This method will return an error if the passed proof is invalid. If
// the leaf is already known, then no action is taken and the existing
// commitment proof returned.
func (a *Archive) UpsertProofLeaf(ctx context.Context, id Identifier,
	key LeafKey, leaf *Leaf) (*Proof, error) {

	log.Debugf("Inserting new proof into Universe: id=%v, base_key=%v",
		id.StringForLog(), spew.Sdump(key))

	// If universe proof type unspecified in universe ID, set based on the
	// provided asset proof.
	newAsset := leaf.Asset
	if id.ProofType == ProofTypeUnspecified {
		var err error
		id.ProofType, err = NewProofTypeFromAsset(newAsset)
		if err != nil {
			return nil, err
		}
	}

	// Ensure the proof is of the correct type for the target universe.
	err := ValidateProofUniverseType(newAsset, id)
	if err != nil {
		return nil, err
	}

	// A grouped asset's leaves are held by its group universe. A universe
	// leaf is keyed by its asset ID as well as its outpoint and script key.
	id = CanonicalUniID(id, newAsset)
	key = NewAssetLeafKey(key, newAsset.ID())

	// We need to decode the new proof now. The result is memoized on the
	// leaf, so the database layer below can reuse it instead of decoding
	// the raw proof again inside the write transaction.
	newProof, err := leaf.DecodedProof()
	if err != nil {
		return nil, err
	}

	// An asset without a script key can't be keyed or verified, so we
	// refuse it before we look up its predecessor.
	if newAsset.ScriptKey.PubKey == nil {
		return nil, fmt.Errorf("proof asset has no script key")
	}

	// We'll first check to see if we already know of this leaf within the
	// multiverse. If so, then we'll return the existing issuance proof.
	issuanceProofs, err := a.cfg.Multiverse.FetchProofLeaf(ctx, id, key)
	switch {
	case err == nil && len(issuanceProofs) > 0:
		issuanceProof := issuanceProofs[0]

		var existingProof proof.Proof
		if err := existingProof.Decode(bytes.NewReader(
			issuanceProof.Leaf.RawProof,
		)); err != nil {
			return nil, err
		}

		// The only valid case for an update of a proof is if the mint
		// TX was re-organized out of the chain. If the block hash is
		// still the same, we don't see this as an update and just
		// return the existing proof.
		if existingProof.BlockHeader.BlockHash() ==
			newProof.BlockHeader.BlockHash() {

			return issuanceProof, nil
		}

	case errors.Is(err, ErrNoUniverseProofFound):
		// Don't return an error if we don't find the proof. We will
		// continue on to insert the new proof.

	case err != nil:
		return nil, err
	}

	// Otherwise, this is a new proof, so we'll first perform validation of
	// the minting leaf to ensure it's a valid issuance proof.
	//
	//
	// TODO(roasbeef): add option to skip proof verification?

	// Before we can validate a non-issuance proof, we need to fetch the
	// previous asset snapshot.
	prevAssetSnapshot, err := a.getPrevAssetSnapshot(
		ctx, id, newAsset, nil,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to fetch previous asset "+
			"snapshot: %w", err)
	}

	assetSnapshot, err := a.verifyIssuanceProof(
		ctx, id, key, newProof, prevAssetSnapshot,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to verify proof: %w", err)
	}

	// Now that we know the proof is valid, we'll insert it into the base
	// multiverse backend, and return the new issuance proof.
	issuanceProof, leafInserted, err := a.cfg.Multiverse.UpsertProofLeaf(
		ctx, id, key, leaf, assetSnapshot.MetaReveal,
	)
	if err != nil && !errors.Is(err, ErrMultiversePending) {
		return nil, fmt.Errorf("unable to register new "+
			"issuance: %w", err)
	}
	upsertErr := err

	// Log a sync event for the newly inserted leaf in the background as an
	// async goroutine. This runs for the pending case too: the universe
	// leaf is durably stored, only its multiverse entry is still
	// outstanding.
	//
	// We skip it if we already held the leaf, since then the upsert only
	// replaced the proof of a leaf that's already counted in the stats.
	// The multiverse decides that inside its write transaction, so two
	// clients racing to register the same new leaf log exactly one event.
	if leafInserted {
		// The event is logged detached from the request context.
		//nolint:gosec
		go func() {
			err := a.cfg.UniverseStats.LogNewProofEvent(
				context.Background(), id, key,
			)
			if err != nil {
				log.Warnf("unable to log new proof event "+
					"(id=%v): %v", id.StringForLog(), err)
			}
		}()
	}

	// With the proof stored but its multiverse update outstanding, no
	// composing receipt exists to return; surface the typed error to
	// the caller.
	if upsertErr != nil {
		return nil, fmt.Errorf("unable to register new "+
			"issuance: %w", upsertErr)
	}

	return issuanceProof, nil
}

// verifyIssuanceProof verifies the passed minting leaf is a valid issuance
// proof, returning the asset snapshot if so.
func (a *Archive) verifyIssuanceProof(ctx context.Context, id Identifier,
	key LeafKey, newProof *proof.Proof,
	prevAssetSnapshot *proof.AssetSnapshot) (*proof.AssetSnapshot, error) {

	vCtx := proof.VerifierCtx{
		HeaderVerifier: a.cfg.HeaderVerifier,
		MerkleVerifier: a.cfg.MerkleVerifier,
		GroupVerifier:  a.cfg.GroupVerifier,
		ChainLookupGen: a.cfg.ChainLookupGenerator,
		IgnoreChecker:  a.cfg.IgnoreChecker,
	}

	// Keep the current proof's lookup semantics, adding only the primary
	// input's known confirmation height from the uncommitted batch.
	lookup, err := a.cfg.ChainLookupGenerator.GenProofChainLookup(newProof)
	if err != nil {
		return nil, fmt.Errorf("unable to generate chain "+
			"lookup: %w", err)
	}
	if prevAssetSnapshot != nil &&
		prevAssetSnapshot.AnchorBlockHeight != 0 {

		lookup = &predecessorChainLookup{
			ChainLookup: lookup,
			txID:        prevAssetSnapshot.OutPoint.Hash,
			height:      prevAssetSnapshot.AnchorBlockHeight,
		}
	}

	assetSnapshot, err := newProof.Verify(
		ctx, prevAssetSnapshot, lookup, vCtx,
	)
	if err != nil {
		var skBytes []byte
		scriptKey := key.LeafScriptKey()
		skBytes = scriptKey.PubKey.SerializeCompressed()
		return nil, fmt.Errorf("unable to verify proof (%v, "+
			"outpoint=%v, scriptKey=%x): %w", id.StringForLog(),
			key.LeafOutPoint().String(), skBytes, err)
	}

	newAsset := assetSnapshot.Asset

	// The final asset we extract from the proof should also match up with
	// both the universe ID and also the base key.
	switch {
	// An ungrouped asset carries no group key, so it can't belong to a
	// group key universe.
	case id.GroupKey != nil && newAsset.GroupKey == nil:
		return nil, fmt.Errorf("group key mismatch: expected %x, "+
			"got none", id.GroupKey.SerializeCompressed())

	// If the group key is present, then that should match the group key of
	// the universe.
	case id.GroupKey != nil && !bytes.Equal(
		schnorr.SerializePubKey(id.GroupKey),
		schnorr.SerializePubKey(&newAsset.GroupKey.GroupPubKey),
	):
		return nil, fmt.Errorf("group key mismatch: expected %x, "+
			"got %x", id.GroupKey.SerializeCompressed(),
			newAsset.GroupKey.GroupPubKey.SerializeCompressed())

	// If the group key is nil, then the asset ID should match.
	case id.GroupKey == nil && id.AssetID != newAsset.ID():
		return nil, fmt.Errorf("asset id mismatch: expected %v, got %v",
			id.AssetID, newAsset.ID())

	// The script key should also match exactly.
	case !newAsset.ScriptKey.PubKey.IsEqual(key.LeafScriptKey().PubKey):
		return nil, fmt.Errorf("script key mismatch: expected %v, got "+
			"%v", key.LeafScriptKey().PubKey.SerializeCompressed(),
			newAsset.ScriptKey.PubKey.SerializeCompressed())

	// The outpoint should match the anchor outpoint of the proof.
	case key.LeafOutPoint() != assetSnapshot.OutPoint:
		return nil, fmt.Errorf("outpoint mismatch: expected %v, got %v",
			key.LeafOutPoint(), assetSnapshot.OutPoint)
	}

	return assetSnapshot, nil
}

// predecessorChainLookup supplies the height of an uncommitted primary input.
// All other chain queries retain the generated lookup's behavior.
type predecessorChainLookup struct {
	asset.ChainLookup
	txID   chainhash.Hash
	height uint32
}

// TxBlockHeight returns the predecessor height or delegates to the lookup.
func (l *predecessorChainLookup) TxBlockHeight(ctx context.Context,
	txID chainhash.Hash) (uint32, error) {

	if txID == l.txID {
		return l.height, nil
	}
	return l.ChainLookup.TxBlockHeight(ctx, txID)
}

// batchProofKey identifies a proof leaf for a specific asset.
type batchProofKey struct {
	assetID asset.ID
	leaf    UniverseKey
}

// extractBatchDeps indexes every proof leaf in a batch by its asset and leaf
// keys. Retaining the leaf makes both the previous asset and its anchor height
// available while the batch is still uncommitted.
func extractBatchDeps(batch []*Item) map[batchProofKey]*Leaf {
	batchDeps := make(map[batchProofKey]*Leaf, len(batch))
	for _, item := range batch {
		assetID := item.Leaf.Asset.ID()
		key := batchProofKey{
			assetID: assetID,
			leaf: NewAssetLeafKey(
				item.Key, assetID,
			).UniverseKey(),
		}
		batchDeps[key] = item.Leaf
	}

	return batchDeps
}

// UpsertProofLeafBatch inserts a batch of proof leaves within the target
// universe tree. Leaves that we already hold are upserted as well, but they
// don't count towards the new proof events we log for the universe stats. An
// item that doesn't verify fails the batch.
func (a *Archive) UpsertProofLeafBatch(ctx context.Context,
	items []*Item) error {

	_, err := a.upsertProofLeafBatch(ctx, items, false)

	return err
}

// UpsertVerifiableProofLeafBatch inserts the items of a batch that verify,
// like UpsertProofLeafBatch, but returns the items known not to verify
// instead of failing the batch: malformed items, and items whose predecessor
// isn't held. An item whose predecessor in the batch is rejected is verified
// without it, so it's only inserted if its predecessor is already held. Any
// other verification error may be a failure to verify rather than a defect of
// the item, so it still fails the batch.
func (a *Archive) UpsertVerifiableProofLeafBatch(ctx context.Context,
	items []*Item) ([]RejectedItem, error) {

	return a.upsertProofLeafBatch(ctx, items, true)
}

// prepareBatchItem canonicalizes the universe ID and leaf key of a batch item,
// decodes its proof and reports whether it's a group anchor.
func prepareBatchItem(item *Item) (bool, error) {
	// If unspecified, set universe ID proof type based on leaf proof type.
	if item.ID.ProofType == ProofTypeUnspecified {
		var err error
		item.ID.ProofType, err = NewProofTypeFromAsset(item.Leaf.Asset)
		if err != nil {
			return false, err
		}
	}

	// Ensure that the target universe ID proof type corresponds to the
	// leaf proof type.
	err := ValidateProofUniverseType(item.Leaf.Asset, item.ID)
	if err != nil {
		return false, err
	}

	// A grouped asset's leaves are held by its group universe. A universe
	// leaf is keyed by its asset ID as well as its outpoint and script key.
	item.ID = CanonicalUniID(item.ID, item.Leaf.Asset)
	item.Key = NewAssetLeafKey(item.Key, item.Leaf.Asset.ID())

	// At this point, we'll need to decode the proof so we can partition
	// the batch. The result is memoized on the leaf, so verification and
	// the database layer can reuse it without decoding the raw proof
	// again.
	assetProof, err := item.Leaf.DecodedProof()
	if err != nil {
		return false, fmt.Errorf("unable to decode proof: %w", err)
	}

	// An asset without a script key can't be keyed or verified, so we
	// refuse it before we look up its predecessor.
	if item.Leaf.Asset.ScriptKey.PubKey == nil {
		return false, fmt.Errorf("proof asset has no script key")
	}

	// Any group anchor issuance proof must have a group key reveal
	// attached, so that can be used to partition anchor assets and
	// non-anchor assets.
	return assetProof.GroupKeyReveal != nil, nil
}

// upsertProofLeafBatch verifies and inserts a batch of proof leaves. If
// partial is set, the items that don't verify are returned and the rest of
// the batch is inserted. Otherwise the first item that doesn't verify fails
// the batch.
func (a *Archive) upsertProofLeafBatch(ctx context.Context, items []*Item,
	partial bool) ([]RejectedItem, error) {

	log.InfoS(ctx, "Verifying new proofs for insertion into Universe",
		"count", len(items))

	// The decoded proofs are only needed to verify and store the batch,
	// so they're released once it's done instead of being kept alive by
	// whoever holds on to the leaves.
	defer func() {
		for _, item := range items {
			item.Leaf.decodedProof = nil
		}
	}()

	var rejected []RejectedItem

	// reject records an item that doesn't verify. If the batch is only
	// inserted whole, the item's error fails it instead.
	reject := func(item *Item, err error) error {
		if !partial {
			return err
		}

		rejected = append(rejected, RejectedItem{
			Item: item,
			Err:  err,
		})

		return nil
	}

	// Issuance proofs that also create an asset group (a.k.a. group
	// anchors) must be verified and stored before any issuance proofs that
	// may be re-issuances into the same asset group. This is required for
	// proper verification of re-issuances, which may be in this batch.
	var anchorItems []*Item
	nonAnchorItems := make([]*Item, 0, len(items))
	for _, item := range items {
		isAnchor, err := prepareBatchItem(item)
		if err != nil {
			if err := reject(item, err); err != nil {
				return nil, err
			}

			continue
		}

		if isAnchor {
			anchorItems = append(anchorItems, item)
		} else {
			nonAnchorItems = append(nonAnchorItems, item)
		}
	}

	// verifyItems verifies each item, taking its predecessor from the
	// given batch items if it's among them, and returns the error of each
	// item that doesn't verify by its index.
	verifyItems := func(batchItems []*Item,
		batchDeps map[batchProofKey]*Leaf) (map[int]error, error) {

		return fn.ParSliceErrCollect(
			ctx, batchItems, func(ctx context.Context,
				i *Item) error {

				prevAsset, err := a.getPrevAssetSnapshot(
					ctx, i.ID, i.Leaf.Asset, batchDeps,
				)
				if err != nil {
					return fmt.Errorf("fetch previous "+
						"asset: %w", err)
				}

				// The decode was memoized when the items were
				// partitioned above, so this is a pure cache
				// read.
				assetProof, err := i.Leaf.DecodedProof()
				if err != nil {
					return fmt.Errorf("unable to decode "+
						"proof: %w", err)
				}

				assetSnapshot, err := a.verifyIssuanceProof(
					ctx, i.ID, i.Key, assetProof, prevAsset,
				)
				if err != nil {
					return err
				}

				i.MetaReveal = assetSnapshot.MetaReveal

				return nil
			},
		)
	}

	// verifyBatch returns the given items that verify, with otherItems the
	// rest of the batch still to be inserted. Once an item is rejected,
	// the remaining items are verified again without it, so that no item
	// is inserted on the strength of a predecessor that isn't.
	verifyBatch := func(batchItems, otherItems []*Item) ([]*Item, error) {
		for len(batchItems) > 0 {
			batchDeps := extractBatchDeps(
				append(slices.Clone(otherItems), batchItems...),
			)
			verifyErrs, err := verifyItems(batchItems, batchDeps)
			if err != nil {
				return nil, fmt.Errorf("unable to batch "+
					"verify issuance proofs: %w", err)
			}
			if len(verifyErrs) == 0 {
				break
			}

			// Only a predecessor that isn't held is known to be a
			// defect of the item itself, so only such an item is
			// rejected. Any other error may as well be a failure
			// to verify the item, such as an unavailable database
			// or chain backend, so it fails the batch to be
			// retried. It's only acted on once a pass rejects
			// nothing, though: until then, it may stem from a
			// predecessor in the batch that's about to be
			// rejected.
			var (
				remaining  = make([]*Item, 0, len(batchItems))
				numRejects int
				failErr    error
			)
			for idx, item := range batchItems {
				verifyErr, ok := verifyErrs[idx]
				if !ok {
					remaining = append(remaining, item)
					continue
				}

				verifyErr = fmt.Errorf("unable to batch "+
					"verify issuance proofs: %w", verifyErr)

				if !errors.Is(
					verifyErr, ErrNoUniverseProofFound,
				) {

					if failErr == nil {
						failErr = verifyErr
					}
					remaining = append(remaining, item)

					continue
				}

				err := reject(item, verifyErr)
				if err != nil {
					return nil, err
				}
				numRejects++
			}
			if numRejects == 0 {
				return nil, failErr
			}

			batchItems = remaining
		}

		return batchItems, nil
	}

	anchorItems, err := verifyBatch(anchorItems, nonAnchorItems)
	if err != nil {
		return nil, err
	}

	// A pending error from either upsert means its leaves are durably
	// stored with only their multiverse entries outstanding, which the
	// archive repairs in the background. The rest of the batch must
	// still be inserted and the proof events logged, so the error is
	// carried to the end instead of returned where it occurs.
	var upsertErr error

	log.InfoS(ctx, "Inserting verified group anchor proofs into Universe",
		"count", len(anchorItems))
	newAnchorItems, err := a.cfg.Multiverse.UpsertProofLeafBatch(
		ctx, anchorItems,
	)
	switch {
	case errors.Is(err, ErrMultiversePending):
		upsertErr = fmt.Errorf("upsert group anchor proof leaf "+
			"batch (count=%d): %w", len(anchorItems), err)

	case err != nil:
		return nil, fmt.Errorf("upsert group anchor proof leaf batch "+
			"(count=%d): %w", len(anchorItems), err)
	}

	nonAnchorItems, err = verifyBatch(nonAnchorItems, anchorItems)
	if err != nil {
		return nil, err
	}

	log.InfoS(ctx, "Inserting verified proofs into Universe",
		"count", len(nonAnchorItems))
	newNonAnchorItems, err := a.cfg.Multiverse.UpsertProofLeafBatch(
		ctx, nonAnchorItems,
	)
	switch {
	case errors.Is(err, ErrMultiversePending):
		upsertErr = fmt.Errorf("upsert proof leaf batch "+
			"(count=%d): %w", len(nonAnchorItems), err)

	case err != nil:
		return nil, fmt.Errorf("upsert proof leaf batch (count=%d): %w",
			len(nonAnchorItems), err)
	}

	// Log a sync event for each leaf that was actually new to us, in the
	// background as an async goroutine. This runs for the pending case
	// too: the universe leaves are durably stored, only their multiverse
	// entries are still outstanding.
	//
	// Items we already held are no-op upserts, and counting them would
	// inflate the total proof count reported by the universe stats.
	numNew := len(newAnchorItems) + len(newNonAnchorItems)
	if numNew == 0 {
		return rejected, upsertErr
	}

	newItems := make([]*Item, 0, numNew)
	newItems = append(newItems, newAnchorItems...)
	newItems = append(newItems, newNonAnchorItems...)

	ids := fn.Map(newItems, func(item *Item) Identifier {
		return item.ID
	})

	// The events are logged detached from the request context.
	//nolint:gosec
	go func() {
		err := a.cfg.UniverseStats.LogNewProofEvents(
			context.Background(), ids...,
		)
		if err != nil {
			log.Warnf("unable to log new proof events: %v", err)
		}
	}()

	return rejected, upsertErr
}

// UniverseKey represents the key used to locate an item within a universe.
type UniverseKey [32]byte

// NewUniverseKeyFromBytes creates a new universe key from the given byte slice.
func NewUniverseKeyFromBytes(b []byte) (UniverseKey, error) {
	var zero UniverseKey

	if len(b) != 32 {
		return zero, fmt.Errorf("invalid length for universe key, "+
			"expected 32 got %d", len(b))
	}

	var key UniverseKey
	copy(key[:], b)

	return key, nil
}

// getPrevAssetSnapshot returns the previous asset snapshot, including its
// height when it is in the uncommitted batch. Genesis proofs return nil.
func (a *Archive) getPrevAssetSnapshot(ctx context.Context,
	uniID Identifier, newAsset *asset.Asset,
	batchProofs map[batchProofKey]*Leaf) (*proof.AssetSnapshot, error) {

	// If this is a genesis proof, then there is no previous asset (and
	// therefore no previous asset snapshot).
	if newAsset.IsGenesisAsset() {
		return nil, nil
	}

	// Query for the proof associated with the previous asset.
	prevID, err := newAsset.PrimaryPrevID()
	if err != nil {
		return nil, err
	}

	if prevID == nil {
		return nil, fmt.Errorf("no previous asset ID found")
	}

	// Parse the script key for the previous asset.
	prevScriptKeyPubKey, err := btcec.ParsePubKey(prevID.ScriptKey[:])
	if err != nil {
		return nil, fmt.Errorf("unable to parse previous "+
			"script key: %w", err)
	}
	prevScriptKey := asset.NewScriptKey(prevScriptKeyPubKey)

	prevLeafKey := AssetLeafKey{
		BaseLeafKey: BaseLeafKey{
			OutPoint:  prevID.OutPoint,
			ScriptKey: &prevScriptKey,
		},
		AssetID: prevID.ID,
	}

	// First, check whether the previous proof is in the uncommitted batch.
	if batchProofs != nil {
		batchKey := batchProofKey{
			assetID: prevID.ID,
			leaf:    prevLeafKey.UniverseKey(),
		}
		inputLeaf, ok := batchProofs[batchKey]
		if ok {
			// Batch leaves were decoded before parallel validation.
			inputProof, err := inputLeaf.DecodedProof()
			if err != nil {
				return nil, fmt.Errorf("unable to decode "+
					"previous proof: %w", err)
			}

			newScriptKey :=
				newAsset.ScriptKey.PubKey.SerializeCompressed()
			log.Debugf("script_key=%x spends item in batch, "+
				"universe_key=%x using batch input",
				newScriptKey, prevLeafKey.UniverseKey())

			return &proof.AssetSnapshot{
				Asset:             inputLeaf.Asset,
				OutPoint:          prevID.OutPoint,
				AnchorBlockHeight: inputProof.BlockHeight,
			}, nil
		}
	}

	// If the previous proof isn't in the batch, query the local Universe.
	prevProofs, err := a.cfg.Multiverse.FetchProofLeaf(
		ctx, uniID, prevLeafKey,
	)

	// If the transfer Universe doesn't contain the previous proof, try the
	// issuance Universe.
	if uniID.ProofType == ProofTypeTransfer &&
		errors.Is(err, ErrNoUniverseProofFound) {

		uniID.ProofType = ProofTypeIssuance
		prevProofs, err = a.cfg.Multiverse.FetchProofLeaf(
			ctx, uniID, prevLeafKey,
		)
	}
	switch {
	case errors.Is(err, ErrNoUniverseProofFound):
		return nil, fmt.Errorf("unable to fetch previous "+
			"proof: %w, id=%v, leaf_key=%v, new_script_key=%x", err,
			spew.Sdump(uniID), spew.Sdump(prevLeafKey),
			newAsset.ScriptKey.PubKey.SerializeCompressed())

	// Any other error is a failure of the lookup rather than an answer to
	// it, so it isn't wrapped: a failed multiverse repair, for one,
	// carries ErrMultiversePending, which callers of the archive take to
	// mean that a write of theirs committed.
	case err != nil:
		return nil, fmt.Errorf("unable to fetch previous "+
			"proof: %s, id=%v, leaf_key=%v, new_script_key=%x",
			err.Error(), spew.Sdump(uniID), spew.Sdump(prevLeafKey),
			newAsset.ScriptKey.PubKey.SerializeCompressed())
	}
	if len(prevProofs) == 0 {
		return nil, fmt.Errorf("%w: no previous proof returned",
			ErrNoUniverseProofFound)
	}

	prevLeaf := prevProofs[0].Leaf
	if prevLeaf.Asset.ID() != prevID.ID {
		return nil, fmt.Errorf("previous asset ID mismatch: "+
			"expected %v, got %v", prevID.ID, prevLeaf.Asset.ID())
	}

	// Construct the minimal previous asset snapshot. The proof was already
	// verified when it entered the local Universe. Its anchor height is in
	// the asset store, so the chain lookup can use its database fallback.
	// Do not decode the stored leaf: it may be shared by the proof cache.
	return &proof.AssetSnapshot{
		Asset:    prevLeaf.Asset,
		OutPoint: prevID.OutPoint,
	}, nil
}

// SyncDelta returns the page of leaves inserted after sinceSeq, in
// insertion order, each with the inclusion proof binding it to its
// universe root. The page is assembled in a single storage snapshot,
// so its proofs and roots are mutually consistent even under
// concurrent writes.
//
// NOTE: proof export gating is an RPC-layer policy; this method serves
// every leaf. This is part of the universe.DeltaEngine interface.
func (a *Archive) SyncDelta(ctx context.Context, sinceSeq uint64,
	pageSize int32) (*DeltaPage, error) {

	log.Tracef("Fetching delta page since seq=%v (page_size=%v)",
		sinceSeq, pageSize)

	return a.cfg.Multiverse.FetchDeltaPage(ctx, sinceSeq, pageSize)
}

// A compile-time assertion to ensure Archive satisfies the DeltaEngine
// interface.
var _ DeltaEngine = (*Archive)(nil)

// FetchProofLeaf attempts to fetch a proof leaf for the target leaf key
// and given a universe identifier (assetID/groupKey).
func (a *Archive) FetchProofLeaf(ctx context.Context, id Identifier,
	key LeafKey) ([]*Proof, error) {

	log.Tracef("Retrieving Universe proof for: id=%v, base_key=%v",
		id.StringForLog(), spew.Sdump(key))

	return a.cfg.Multiverse.FetchProofLeaf(ctx, id, key)
}

// UniverseLeafKeysQuery is a query struct to fetch leaf keys from the archive.
type UniverseLeafKeysQuery struct {
	// Id is the universe identifier.
	Id Identifier

	// SortDirection is the sorting direction of the leaf keys in the
	// response.
	SortDirection SortDirection

	// Offset is the zero-based index of the first item in the returned
	// results. In other words, it specifies how many entries to skip before
	// including the first entry in the result set. This is useful for
	// pagination.
	Offset int32

	// Limit is the maximum number of leaf keys to return. If this is
	// zero, then the default limit will be used.
	Limit int32
}

// UniverseLeafKeys returns the set of leaf entries known for the
// specified universe identifier. Each entry pairs a leaf's universe
// key with the MS-SMT node hash committing to its content.
func (a *Archive) UniverseLeafKeys(ctx context.Context,
	q UniverseLeafKeysQuery) ([]LeafEntry, error) {

	log.Debugf("Retrieving all keys for Universe: id=%v",
		q.Id.StringForLog())

	return a.cfg.Multiverse.UniverseLeafKeys(ctx, q)
}

// FetchLeaves returns the set of leaves which correspond to the given universe
// identifier, paginated according to the given query.
func (a *Archive) FetchLeaves(ctx context.Context,
	id Identifier, q FetchLeavesQuery) ([]Leaf, error) {

	log.Debugf("Retrieving leaves for universe (id=%v, offset=%v, "+
		"limit=%v)", id.StringForLog(), q.Offset, q.Limit)

	// Verify the universe exists before allocating a cached
	// backend for it. This prevents unbounded cache growth from
	// requests with random asset IDs.
	_, err := a.cfg.Multiverse.UniverseRootNode(ctx, id)
	if errors.Is(err, ErrNoUniverseRoot) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return withUni(
		a, id, func(uni StorageBackend) ([]Leaf, error) {
			return uni.FetchLeaves(ctx, q)
		},
	)
}

// DeleteRoot deletes all universe leaves, and the universe root, for the
// specified base universe.
func (a *Archive) DeleteRoot(ctx context.Context,
	id Identifier) (string, error) {

	log.Debugf("Deleting universe tree for Universe: id=%v", id.String())

	uniStr, err := a.cfg.Multiverse.DeleteUniverse(ctx, id)
	if err != nil {
		log.Tracef("Failed to delete universe tree: %w", err)
	}

	return uniStr, err
}

// DeleteLeaf deletes a single proof leaf from the universe tree
// identified by the universe ID and leaf key.
func (a *Archive) DeleteLeaf(ctx context.Context, id Identifier,
	key LeafKey) (string, error) {

	log.Infof("Deleting universe leaf: id=%v, outpoint=%v, "+
		"script_key=%x", id.StringForLog(),
		key.LeafOutPoint(),
		key.LeafScriptKey().PubKey.SerializeCompressed())

	return a.cfg.Multiverse.DeleteProofLeaf(ctx, id, key)
}
