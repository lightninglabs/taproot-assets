package tapdb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
)

const (
	// rekeyPageSize is the number of universe leaves the re-key migration
	// reads at a time.
	rekeyPageSize = 512

	// rekeyNamespacePrefix prefixes the namespace a universe tree is
	// rebuilt in before it replaces the original tree.
	rekeyNamespacePrefix = "rekey-"
)

// rekeySource is a universe whose leaves a re-keyed universe tree is built
// from.
type rekeySource struct {
	// rootID is the universe's universe_roots row ID.
	rootID int64

	// namespace is the universe's tree namespace.
	namespace string
}

// rekeyTarget is a universe whose tree is rebuilt with asset ID leaf keys.
type rekeyTarget struct {
	// namespace is the universe's tree namespace.
	namespace string

	// proofType is the universe's proof type.
	proofType string

	// groupKey is the universe's 32-byte group key, nil for an asset ID
	// universe.
	groupKey []byte

	// assetID is the asset ID recorded on the universe's root row.
	assetID []byte

	// rootID is the universe's universe_roots row ID, zero if the
	// universe doesn't exist yet.
	rootID int64

	// sources are the universes whose leaves the tree is built from. The
	// universe itself comes first if it exists, followed by the asset ID
	// universes folded into it.
	sources []rekeySource
}

// rekeyLeaf is the leaf a rebuilt universe tree holds at one key.
type rekeyLeaf struct {
	// rowID is the leaf's universe_leaves row ID.
	rowID int64

	// blockHeight is the block height recorded on the leaf's row.
	blockHeight int32

	// nodeHash commits to the leaf's proof and sum.
	nodeHash mssmt.NodeHash

	// genesisID is the database ID of the genesis of the leaf's asset.
	genesisID int64
}

// migrateUniverseLeafKeys keys every issuance and transfer universe leaf by
// its asset ID as well as its outpoint and script key. A grouped asset's
// asset ID universe is folded into its group universe and removed. Both
// multiverse trees are then rebuilt from the new universe roots.
func migrateUniverseLeafKeys(ctx context.Context, q sqlc.Querier) error {
	roots, err := q.FetchUniverseRootsToRekey(ctx)
	if err != nil {
		return fmt.Errorf("fetching universe roots: %w", err)
	}

	targets, err := planUniverseRekey(ctx, q, roots)
	if err != nil {
		return err
	}

	for _, target := range targets {
		err := rekeyUniverse(ctx, q, target)
		if err != nil {
			return fmt.Errorf("re-keying universe %v: %w",
				target.namespace, err)
		}
	}

	return rebuildMultiverses(ctx, q)
}

// planUniverseRekey maps every universe to the universe tree its leaves are
// rebuilt into. The targets are returned in namespace order.
func planUniverseRekey(ctx context.Context, q sqlc.Querier,
	roots []sqlc.UniverseRoot) ([]*rekeyTarget, error) {

	targets := make(map[string]*rekeyTarget)
	target := func(namespace, proofType string, groupKey,
		assetID []byte) *rekeyTarget {

		t, ok := targets[namespace]
		if !ok {
			t = &rekeyTarget{
				namespace: namespace,
				proofType: proofType,
				groupKey:  groupKey,
				assetID:   assetID,
			}
			targets[namespace] = t
		}

		return t
	}

	for _, root := range roots {
		proofType := root.ProofType.String
		source := rekeySource{
			rootID:    root.ID,
			namespace: root.NamespaceRoot,
		}

		groupKey := root.GroupKey
		if groupKey == nil {
			var err error
			groupKey, err = universeLeafGroupKey(
				ctx, q, root.NamespaceRoot,
			)
			if err != nil {
				return nil, err
			}

			// A grouped asset's asset ID universe is folded into
			// its group universe.
			if groupKey != nil {
				namespace := fmt.Sprintf(
					"%s-%x", proofType,
					sha256.Sum256(groupKey),
				)
				t := target(
					namespace, proofType, groupKey,
					root.AssetID,
				)
				t.sources = append(t.sources, source)

				continue
			}
		}

		// The universe's own leaves come first, so that they win ties
		// against the copies folded into it.
		t := target(
			root.NamespaceRoot, proofType, root.GroupKey,
			root.AssetID,
		)
		t.rootID = root.ID
		t.assetID = root.AssetID
		t.sources = append([]rekeySource{source}, t.sources...)
	}

	namespaces := make([]string, 0, len(targets))
	for namespace := range targets {
		namespaces = append(namespaces, namespace)
	}
	slices.Sort(namespaces)

	ordered := make([]*rekeyTarget, 0, len(namespaces))
	for _, namespace := range namespaces {
		ordered = append(ordered, targets[namespace])
	}

	return ordered, nil
}

// universeLeafGroupKey returns the 32-byte group key of the asset held by the
// first leaf of the given asset ID universe, or nil if the asset isn't grouped
// or the universe holds no decodable leaf.
func universeLeafGroupKey(ctx context.Context, q sqlc.Querier,
	namespace string) ([]byte, error) {

	rows, err := q.FetchUniverseLeavesToRekey(
		ctx, sqlc.FetchUniverseLeavesToRekeyParams{
			Namespace: namespace,
			RowLimit:  1,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("fetching leaves of %v: %w", namespace,
			err)
	}
	if len(rows) == 0 || rows[0].LeafValue == nil {
		return nil, nil
	}

	var leafAsset asset.Asset
	err = proof.SparseDecode(
		bytes.NewReader(rows[0].LeafValue),
		proof.AssetLeafRecord(&leafAsset),
	)
	if err != nil {
		log.Warnf("Treating universe %v as ungrouped, its first leaf "+
			"doesn't decode: %v", namespace, err)

		return nil, nil
	}

	if leafAsset.GroupKey == nil {
		return nil, nil
	}

	return schnorr.SerializePubKey(&leafAsset.GroupKey.GroupPubKey), nil
}

// rekeyUniverse rebuilds the tree of the given universe from the leaves of its
// sources, keyed by asset ID. The tree is built in a temporary namespace that
// then replaces the source trees. The leaf rows are moved to the rebuilt
// universe, and folded universes are removed.
func rekeyUniverse(ctx context.Context, q sqlc.Querier,
	target *rekeyTarget) error {

	tmpNamespace := rekeyNamespacePrefix + target.namespace
	tree := mssmt.NewCompactedTree(newTreeStoreWrapperTx(q, tmpNamespace))

	var (
		leaves     = make(map[[32]byte]*rekeyLeaf)
		genesisIDs = make(map[asset.ID]int64)
		discarded  []int64
	)
	for _, source := range target.sources {
		var afterID int64
		for {
			rows, err := q.FetchUniverseLeavesToRekey(
				ctx, sqlc.FetchUniverseLeavesToRekeyParams{
					Namespace: source.namespace,
					AfterID:   afterID,
					RowLimit:  rekeyPageSize,
				},
			)
			if err != nil {
				return fmt.Errorf("fetching leaves of %v: %w",
					source.namespace, err)
			}
			if len(rows) == 0 {
				break
			}

			batch := make(map[[32]byte]*mssmt.LeafNode, len(rows))
			for _, row := range rows {
				// A row joins once per tree node with its key,
				// so a row can repeat.
				if row.ID == afterID {
					continue
				}
				afterID = row.ID

				// A row without a tree leaf can't be rebuilt.
				if row.LeafValue == nil || !row.LeafSum.Valid {
					log.Warnf("Dropping universe leaf row "+
						"%d of %v, which has no tree "+
						"leaf", row.ID,
						source.namespace)

					discarded = append(discarded, row.ID)

					continue
				}

				assetID := rekeyLeafAssetID(row)
				genesisID, err := rekeyGenesisID(
					ctx, q, genesisIDs, assetID, row,
				)
				if err != nil {
					return err
				}

				key := rekeyLeafKey(row, assetID)
				sum := uint64(row.LeafSum.Int64)
				node := mssmt.NewLeafNode(row.LeafValue, sum)
				leaf := &rekeyLeaf{
					rowID:       row.ID,
					blockHeight: row.BlockHeight.Int32,
					nodeHash:    node.NodeHash(),
					genesisID:   genesisID,
				}

				// Two proofs at one key are copies of one
				// asset at one location. The copy anchored
				// higher is kept, and on a tie the one read
				// first.
				prev, ok := leaves[key]
				switch {
				case !ok:

				case prev.nodeHash == leaf.nodeHash:
					discarded = append(discarded, row.ID)
					continue

				case leaf.blockHeight > prev.blockHeight:
					discarded = append(
						discarded, prev.rowID,
					)

				default:
					discarded = append(discarded, row.ID)
					continue
				}

				leaves[key] = leaf
				batch[key] = node
			}

			if len(batch) > 0 {
				_, err := tree.InsertMany(ctx, batch)
				if err != nil {
					return fmt.Errorf("inserting leaves: "+
						"%w", err)
				}
			}
		}
	}

	for _, rowID := range discarded {
		err := q.DeleteUniverseLeafByID(ctx, rowID)
		if err != nil {
			return fmt.Errorf("deleting leaf row %d: %w", rowID,
				err)
		}
	}

	for _, source := range target.sources {
		err := deleteTree(ctx, q, source.namespace)
		if err != nil {
			return err
		}
	}

	if len(leaves) == 0 {
		return removeEmptyUniverses(ctx, q, target)
	}

	root, err := tree.Root(ctx)
	if err != nil {
		return fmt.Errorf("fetching rebuilt root: %w", err)
	}
	rootHash := root.NodeHash()

	// The rebuilt tree takes over the universe's namespace.
	_, err = q.DeleteRoot(ctx, tmpNamespace)
	if err != nil {
		return fmt.Errorf("deleting rebuilt root: %w", err)
	}
	err = q.RenameTreeNamespace(ctx, sqlc.RenameTreeNamespaceParams{
		NewNamespace: target.namespace,
		OldNamespace: tmpNamespace,
	})
	if err != nil {
		return fmt.Errorf("renaming rebuilt tree: %w", err)
	}
	err = q.UpsertRootNode(ctx, sqlc.UpsertRootNodeParams{
		RootHash:  rootHash[:],
		Namespace: target.namespace,
	})
	if err != nil {
		return fmt.Errorf("storing rebuilt root: %w", err)
	}

	rootID := target.rootID
	if rootID == 0 {
		rootID, err = q.UpsertUniverseRoot(
			ctx, sqlc.UpsertUniverseRootParams{
				NamespaceRoot: target.namespace,
				AssetID:       target.assetID,
				GroupKey:      target.groupKey,
				ProofType:     sqlStr(target.proofType),
			},
		)
		if err != nil {
			return fmt.Errorf("creating universe root: %w", err)
		}
	}

	for key, leaf := range leaves {
		err := q.UpdateRekeyedUniverseLeaf(
			ctx, sqlc.UpdateRekeyedUniverseLeafParams{
				LeafNodeKey:       key[:],
				LeafNodeNamespace: target.namespace,
				UniverseRootID:    rootID,
				AssetGenesisID:    leaf.genesisID,
				ID:                leaf.rowID,
			},
		)
		if err != nil {
			return fmt.Errorf("updating leaf row %d: %w",
				leaf.rowID, err)
		}
	}

	// The folded universes no longer hold any leaves. Their references
	// are moved or removed before their roots.
	for _, source := range target.sources {
		if source.rootID == rootID {
			continue
		}

		err := q.MoveUniverseEvents(ctx, sqlc.MoveUniverseEventsParams{
			NewRootID: rootID,
			OldRootID: source.rootID,
		})
		if err != nil {
			return fmt.Errorf("moving events of %v: %w",
				source.namespace, err)
		}

		err = removeSyncConfig(ctx, q, source.namespace)
		if err != nil {
			return err
		}

		err = q.DeleteUniverseRoot(ctx, source.namespace)
		if err != nil {
			return fmt.Errorf("deleting universe root %v: %w",
				source.namespace, err)
		}
	}

	return nil
}

// rekeyLeafAssetID returns the asset ID of the given leaf row, taken from its
// proof's asset record. A row whose proof doesn't decode falls back to the
// asset ID of the row's genesis.
func rekeyLeafAssetID(row sqlc.FetchUniverseLeavesToRekeyRow) asset.ID {
	var assetID asset.ID

	var leafAsset asset.Asset
	err := proof.SparseDecode(
		bytes.NewReader(row.LeafValue),
		proof.AssetLeafRecord(&leafAsset),
	)
	if err != nil {
		log.Warnf("Keying universe leaf row %d by its genesis, its "+
			"proof doesn't decode: %v", row.ID, err)

		copy(assetID[:], row.GenesisAssetID)

		return assetID
	}

	return leafAsset.ID()
}

// rekeyLeafKey returns the asset ID leaf key of the given leaf row:
// sha256(outpoint || script_key || asset_id), with the outpoint and script key
// in the encodings the row stores them in.
func rekeyLeafKey(row sqlc.FetchUniverseLeavesToRekeyRow,
	assetID asset.ID) [32]byte {

	h := sha256.New()
	h.Write(row.MintingPoint)
	h.Write(row.ScriptKeyBytes)
	h.Write(assetID[:])

	var key [32]byte
	copy(key[:], h.Sum(nil))

	return key
}

// rekeyGenesisID returns the database ID of the genesis of the given asset.
// The row's own genesis is used if it matches, or if the asset's genesis isn't
// stored.
func rekeyGenesisID(ctx context.Context, q sqlc.Querier,
	cache map[asset.ID]int64, assetID asset.ID,
	row sqlc.FetchUniverseLeavesToRekeyRow) (int64, error) {

	if bytes.Equal(row.GenesisAssetID, assetID[:]) {
		return row.AssetGenesisID, nil
	}

	if genesisID, ok := cache[assetID]; ok {
		return genesisID, nil
	}

	genesisID, err := q.FetchGenesisIDByAssetID(ctx, assetID[:])
	switch {
	case errors.Is(err, sql.ErrNoRows):
		genesisID = row.AssetGenesisID

	case err != nil:
		return 0, fmt.Errorf("fetching genesis of %v: %w", assetID,
			err)
	}

	cache[assetID] = genesisID

	return genesisID, nil
}

// deleteTree deletes the tree stored under the given namespace.
func deleteTree(ctx context.Context, q sqlc.Querier, namespace string) error {
	_, err := q.DeleteAllNodes(ctx, namespace)
	if err != nil {
		return fmt.Errorf("deleting tree %v: %w", namespace, err)
	}

	_, err = q.DeleteRoot(ctx, namespace)
	if err != nil {
		return fmt.Errorf("deleting root %v: %w", namespace, err)
	}

	return nil
}

// removeSyncConfig deletes the federation sync config of the given universe,
// logging it if there was one.
func removeSyncConfig(ctx context.Context, q sqlc.Querier,
	namespace string) error {

	removed, err := q.DeleteUniverseSyncConfig(ctx, namespace)
	if err != nil {
		return fmt.Errorf("deleting sync config of %v: %w", namespace,
			err)
	}
	if removed > 0 {
		log.Infof("Removed the federation sync config of universe %v, "+
			"which was folded into its group universe", namespace)
	}

	return nil
}

// removeEmptyUniverses removes the universes of a target whose sources hold no
// rebuildable leaves.
func removeEmptyUniverses(ctx context.Context, q sqlc.Querier,
	target *rekeyTarget) error {

	for _, source := range target.sources {
		log.Warnf("Removing universe %v, which holds no rebuildable "+
			"leaves", source.namespace)

		err := q.DeleteUniverseEvents(ctx, source.namespace)
		if err != nil {
			return fmt.Errorf("deleting events of %v: %w",
				source.namespace, err)
		}

		if source.namespace != target.namespace {
			err = removeSyncConfig(ctx, q, source.namespace)
			if err != nil {
				return err
			}
		}

		err = q.DeleteUniverseRoot(ctx, source.namespace)
		if err != nil {
			return fmt.Errorf("deleting universe root %v: %w",
				source.namespace, err)
		}
	}

	return nil
}

// rebuildMultiverses rebuilds both multiverse trees from the universe roots.
func rebuildMultiverses(ctx context.Context, q sqlc.Querier) error {
	roots, err := q.FetchUniverseRootsToRekey(ctx)
	if err != nil {
		return fmt.Errorf("fetching universe roots: %w", err)
	}

	for _, proofType := range []string{"issuance", "transfer"} {
		err := rebuildMultiverse(ctx, q, proofType, roots)
		if err != nil {
			return fmt.Errorf("rebuilding %v multiverse: %w",
				proofType, err)
		}
	}

	return nil
}

// rebuildMultiverse rebuilds the multiverse tree of the given proof type from
// the universe roots of that type.
func rebuildMultiverse(ctx context.Context, q sqlc.Querier, proofType string,
	roots []sqlc.UniverseRoot) error {

	namespace := "multiverse-" + proofType

	err := q.DeleteMultiverseLeaves(ctx, namespace)
	if err != nil {
		return fmt.Errorf("deleting multiverse leaves: %w", err)
	}
	err = deleteTree(ctx, q, namespace)
	if err != nil {
		return err
	}

	tree := mssmt.NewCompactedTree(newTreeStoreWrapperTx(q, namespace))

	var (
		multiverseRootID int64
		numLeaves        int
		batch            = make(map[[32]byte]*mssmt.LeafNode)
	)
	for _, root := range roots {
		if root.ProofType.String != proofType {
			continue
		}

		node, err := q.FetchRootNode(ctx, root.NamespaceRoot)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			log.Warnf("Leaving universe %v out of the multiverse, "+
				"it has no tree root", root.NamespaceRoot)

			continue

		case err != nil:
			return fmt.Errorf("fetching root of %v: %w",
				root.NamespaceRoot, err)
		}

		// A universe is keyed by its asset ID, or by the hash of its
		// group key. An issuance leaf counts one universe, while a
		// transfer leaf carries the universe's sum.
		var (
			key        [32]byte
			assetIDKey []byte
		)
		if root.GroupKey != nil {
			key = sha256.Sum256(root.GroupKey)
		} else {
			copy(key[:], root.AssetID)
			assetIDKey = root.AssetID
		}

		sum := uint64(node.Sum)
		if proofType == "issuance" {
			sum = 1
		}
		batch[key] = mssmt.NewLeafNode(node.HashKey, sum)

		if multiverseRootID == 0 {
			multiverseRootID, err = q.UpsertMultiverseRoot(
				ctx, sqlc.UpsertMultiverseRootParams{
					NamespaceRoot: namespace,
					ProofType:     proofType,
				},
			)
			if err != nil {
				return fmt.Errorf("storing multiverse root: "+
					"%w", err)
			}
		}

		_, err = q.UpsertMultiverseLeaf(
			ctx, sqlc.UpsertMultiverseLeafParams{
				MultiverseRootID:  multiverseRootID,
				AssetID:           assetIDKey,
				GroupKey:          root.GroupKey,
				LeafNodeKey:       key[:],
				LeafNodeNamespace: namespace,
			},
		)
		if err != nil {
			return fmt.Errorf("storing multiverse leaf: %w", err)
		}
		numLeaves++

		if len(batch) == rekeyPageSize {
			_, err := tree.InsertMany(ctx, batch)
			if err != nil {
				return fmt.Errorf("inserting multiverse "+
					"leaves: %w", err)
			}
			batch = make(map[[32]byte]*mssmt.LeafNode)
		}
	}

	if len(batch) > 0 {
		_, err := tree.InsertMany(ctx, batch)
		if err != nil {
			return fmt.Errorf("inserting multiverse leaves: %w",
				err)
		}
	}

	// An empty multiverse has no tree root for its row to refer to.
	if numLeaves == 0 {
		err := q.DeleteMultiverseRoot(ctx, namespace)
		if err != nil {
			return fmt.Errorf("deleting multiverse root: %w", err)
		}
	}

	return nil
}
