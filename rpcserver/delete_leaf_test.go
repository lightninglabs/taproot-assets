package rpcserver

import (
	"context"
	"testing"

	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/proof"
	unirpc "github.com/lightninglabs/taproot-assets/taprpc/universerpc"
	"github.com/lightninglabs/taproot-assets/universe"
	"github.com/stretchr/testify/require"
)

// seedLeaf inserts a random leaf of the given asset into the given universe
// of the harness archive, and returns its key.
func seedLeaf(t *testing.T, h *syncDeltaHarness, id universe.Identifier,
	assetGen asset.Genesis) universe.BaseLeafKey {

	t.Helper()

	scriptKey := test.RandPubKey(t)
	p := proof.RandProof(t, assetGen, scriptKey, loadOddBlock(t), 0, 1)

	proofBytes, err := p.Bytes()
	require.NoError(t, err)

	leaf := &universe.Leaf{
		GenesisWithGroup: universe.GenesisWithGroup{
			Genesis: assetGen,
		},
		RawProof: proofBytes,
		Asset:    &p.Asset,
		Amt:      p.Asset.Amount,
	}
	key := universe.BaseLeafKey{
		OutPoint:  test.RandOp(t),
		ScriptKey: fn.Ptr(asset.NewScriptKey(scriptKey)),
	}

	_, _, err = h.mv.UpsertProofLeaf(
		context.Background(), id, key, leaf, nil,
	)
	require.NoError(t, err)

	return key
}

// TestDeleteAssetLeafUnspecifiedProofType tests that a leaf deletion without a
// proof type deletes the leaf from whichever tree holds it, and fails only if
// neither does.
func TestDeleteAssetLeafUnspecifiedProofType(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newSyncDeltaHarness(t)

	// The requests leave the proof type unspecified.
	deleteReq := func(assetID asset.ID,
		key universe.LeafKey) *unirpc.DeleteAssetLeafRequest {

		return &unirpc.DeleteAssetLeafRequest{
			Key: &unirpc.UniverseKey{
				Id: &unirpc.ID{
					Id: &unirpc.ID_AssetId{
						AssetId: assetID[:],
					},
				},
				LeafKey: marshalLeafKey(key),
			},
		}
	}

	for _, proofType := range []universe.ProofType{
		universe.ProofTypeIssuance, universe.ProofTypeTransfer,
	} {
		assetGen := asset.RandGenesis(t, asset.Normal)
		id := universe.Identifier{
			AssetID:   assetGen.ID(),
			ProofType: proofType,
		}
		key := seedLeaf(t, h, id, assetGen)

		_, err := h.rpc.DeleteAssetLeaf(
			ctx, deleteReq(assetGen.ID(), key),
		)
		require.NoError(t, err, proofType)

		_, err = h.arch.FetchProofLeaf(ctx, id, key)
		require.ErrorIs(t, err, universe.ErrNoUniverseProofFound)
	}

	// A leaf that neither tree holds is reported.
	_, err := h.rpc.DeleteAssetLeaf(
		ctx, deleteReq(asset.RandID(t), universe.BaseLeafKey{
			OutPoint: test.RandOp(t),
			ScriptKey: fn.Ptr(
				asset.NewScriptKey(test.RandPubKey(t)),
			),
		}),
	)
	require.ErrorIs(t, err, universe.ErrNoUniverseProofFound)
}

// TestDeleteAssetLeafGroupedSiblings tests that a leaf deletion names a single
// leaf among grouped siblings at one outpoint and script key: a deletion
// through an asset's ID universe resolves to that asset's leaf in the group
// universe, while a group deletion without an asset ID is refused.
func TestDeleteAssetLeafGroupedSiblings(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newSyncDeltaHarness(t)
	block := loadOddBlock(t)

	// Two assets of one group share an outpoint and script key.
	scriptKey := test.RandPubKey(t)
	key := universe.BaseLeafKey{
		OutPoint:  test.RandOp(t),
		ScriptKey: fn.Ptr(asset.NewScriptKey(scriptKey)),
	}

	var (
		groupKey *asset.GroupKey
		gens     []asset.Genesis
	)
	for i := 0; i < 2; i++ {
		gen := asset.RandGenesis(t, asset.Normal)
		p := proof.RandProof(t, gen, scriptKey, block, 0, 1)
		if groupKey == nil {
			groupKey = p.Asset.GroupKey
		}
		p.Asset.GroupKey = groupKey

		proofBytes, err := p.Bytes()
		require.NoError(t, err)

		leaf := &universe.Leaf{
			GenesisWithGroup: universe.GenesisWithGroup{
				Genesis:  gen,
				GroupKey: groupKey,
			},
			RawProof: proofBytes,
			Asset:    &p.Asset,
			Amt:      p.Asset.Amount,
		}
		_, _, err = h.mv.UpsertProofLeaf(ctx, universe.Identifier{
			GroupKey:  &groupKey.GroupPubKey,
			ProofType: universe.ProofTypeIssuance,
		}, key, leaf, nil)
		require.NoError(t, err)

		gens = append(gens, gen)
	}

	issuance := unirpc.ProofType_PROOF_TYPE_ISSUANCE
	groupID := &unirpc.ID{
		Id: &unirpc.ID_GroupKey{
			GroupKey: groupKey.GroupPubKey.SerializeCompressed(),
		},
		ProofType: issuance,
	}

	// The group universe holds two leaves at the key, so a deletion
	// without an asset ID is refused.
	_, err := h.rpc.DeleteAssetLeaf(ctx, &unirpc.DeleteAssetLeafRequest{
		Key: &unirpc.UniverseKey{
			Id:      groupID,
			LeafKey: marshalLeafKey(key),
		},
	})
	require.ErrorIs(t, err, universe.ErrAmbiguousLeafKey)

	// A deletion through the second asset's ID universe deletes only its
	// leaf in the group universe.
	assetID := gens[1].ID()
	_, err = h.rpc.DeleteAssetLeaf(ctx, &unirpc.DeleteAssetLeafRequest{
		Key: &unirpc.UniverseKey{
			Id: &unirpc.ID{
				Id: &unirpc.ID_AssetId{
					AssetId: assetID[:],
				},
				ProofType: issuance,
			},
			LeafKey: marshalLeafKey(key),
		},
	})
	require.NoError(t, err)

	proofs, err := h.arch.FetchProofLeaf(ctx, universe.Identifier{
		GroupKey:  &groupKey.GroupPubKey,
		ProofType: universe.ProofTypeIssuance,
	}, key)
	require.NoError(t, err)
	require.Len(t, proofs, 1)
	require.Equal(t, gens[0].ID(), proofs[0].Leaf.Asset.ID())
}
