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

// TestQueryProofGroupedSiblings tests that a proof query names a single leaf
// among grouped siblings at one outpoint and script key: a key without an asset
// ID is reported as not found, a query through an asset's ID universe resolves
// to that asset's leaf, and a key naming another asset than the universe's is
// refused.
func TestQueryProofGroupedSiblings(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newSyncDeltaHarness(t)
	s := seedGroupedSiblings(t, h)

	issuance := unirpc.ProofType_PROOF_TYPE_ISSUANCE
	groupID := &unirpc.ID{
		Id: &unirpc.ID_GroupKey{
			GroupKey: s.groupKey.GroupPubKey.SerializeCompressed(),
		},
		ProofType: issuance,
	}
	assetUniID := func(id asset.ID) *unirpc.ID {
		return &unirpc.ID{
			Id: &unirpc.ID_AssetId{
				AssetId: id[:],
			},
			ProofType: issuance,
		}
	}
	query := func(id *unirpc.ID, key universe.LeafKey) error {
		_, err := h.rpc.QueryProof(ctx, &unirpc.UniverseKey{
			Id:      id,
			LeafKey: marshalLeafKey(key),
		})

		return err
	}

	// fetch resolves and fetches the leaf as the query does, without
	// marshalling the response.
	fetch := func(id universe.Identifier,
		key universe.LeafKey) *universe.Proof {

		t.Helper()

		id, key, err := h.rpc.canonicalUniverseKey(ctx, id, key)
		require.NoError(t, err)

		p, err := h.rpc.queryProof(ctx, id, key)
		require.NoError(t, err)

		return p
	}

	id0 := s.leaves[0].Asset.ID()
	id1 := s.leaves[1].Asset.ID()

	// The key without an asset ID names neither leaf of the group
	// universe.
	err := query(groupID, s.key)
	require.Equal(t, codes.NotFound, status.Code(err))

	// The asset ID names a single leaf of the group universe.
	p := fetch(universe.Identifier{
		GroupKey:  &s.groupKey.GroupPubKey,
		ProofType: universe.ProofTypeIssuance,
	}, universe.NewAssetLeafKey(s.key, id0))
	require.Equal(t, id0, p.Leaf.Asset.ID())

	// A query through an asset's ID universe resolves to that asset's
	// leaf in the group universe.
	p = fetch(universe.Identifier{
		AssetID:   id1,
		ProofType: universe.ProofTypeIssuance,
	}, s.key)
	require.Equal(t, id1, p.Leaf.Asset.ID())

	// A key naming another asset than the universe's is refused.
	err = query(assetUniID(id1), universe.NewAssetLeafKey(s.key, id0))
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

// TestInsertProofAssetMismatch tests that a proof inserted under an asset's ID
// universe, or under a key that names an asset, is refused if it's a proof of
// another asset.
func TestInsertProofAssetMismatch(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newSyncDeltaHarness(t)
	s := seedGroupedSiblings(t, h)

	issuance := unirpc.ProofType_PROOF_TYPE_ISSUANCE
	id0 := s.leaves[0].Asset.ID()
	id1 := s.leaves[1].Asset.ID()

	insert := func(uniAssetID asset.ID, key universe.LeafKey) error {
		_, err := h.rpc.InsertProof(ctx, &unirpc.AssetProof{
			Key: &unirpc.UniverseKey{
				Id: &unirpc.ID{
					Id: &unirpc.ID_AssetId{
						AssetId: uniAssetID[:],
					},
					ProofType: issuance,
				},
				LeafKey: marshalLeafKey(key),
			},
			AssetLeaf: &unirpc.AssetLeaf{
				Proof: s.leaves[1].RawProof,
			},
		})

		return err
	}

	// The proof of the second asset under the first asset's ID universe.
	err := insert(id0, s.key)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	// The proof of the second asset under a key naming the first asset.
	err = insert(id1, universe.NewAssetLeafKey(s.key, id0))
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}
