package rpcserver

import (
	"context"
	"testing"

	"github.com/lightninglabs/taproot-assets/asset"
	unirpc "github.com/lightninglabs/taproot-assets/taprpc/universerpc"
	"github.com/lightninglabs/taproot-assets/universe"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestTreeVersionGate tests that a request enumerating universe leaf keys must
// name the tree version the server serves, while a request for universe roots
// needn't.
func TestTreeVersionGate(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newSyncDeltaHarness(t)

	// Roots can be read without naming the tree version.
	roots, err := h.rpc.AssetRoots(ctx, &unirpc.AssetRootRequest{})
	require.NoError(t, err)
	require.NotEmpty(t, roots.UniverseRoots)

	assetGen := asset.RandGenesis(t, asset.Normal)
	seedLeaf(t, h, universe.Identifier{
		AssetID:   assetGen.ID(),
		ProofType: universe.ProofTypeIssuance,
	}, assetGen)

	assetID := assetGen.ID()
	keysReq := func(version uint32) *unirpc.AssetLeafKeysRequest {
		return &unirpc.AssetLeafKeysRequest{
			Id: &unirpc.ID{
				Id: &unirpc.ID_AssetId{
					AssetId: assetID[:],
				},
				ProofType: unirpc.ProofType_PROOF_TYPE_ISSUANCE,
			},
			TreeVersion: version,
		}
	}

	// Leaf keys can only be enumerated by naming the tree version.
	for _, version := range []uint32{0, universe.TreeVersion + 1} {
		_, err = h.rpc.AssetLeafKeys(ctx, keysReq(version))
		require.Equal(t, codes.FailedPrecondition, status.Code(err))
	}

	keys, err := h.rpc.AssetLeafKeys(ctx, keysReq(universe.TreeVersion))
	require.NoError(t, err)
	require.Len(t, keys.AssetKeys, 1)
}
