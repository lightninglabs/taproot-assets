package rpcserver

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/tapconfig"
	unirpc "github.com/lightninglabs/taproot-assets/taprpc/universerpc"
	"github.com/lightninglabs/taproot-assets/universe/supplycommit"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/stretchr/testify/require"
)

// countingTree is an MS-SMT tree that counts its proof traversals.
type countingTree struct {
	mssmt.Tree
	proofs *atomic.Int64
}

func (c *countingTree) MerkleProof(ctx context.Context,
	key [32]byte) (*mssmt.Proof, error) {

	c.proofs.Add(1)
	return c.Tree.MerkleProof(ctx, key)
}

// emptySupplyTreeView is a supplycommit.SupplyTreeView that serves no supply
// leaves and empty in-memory subtrees.
type emptySupplyTreeView struct {
	proofs *atomic.Int64
}

func (e *emptySupplyTreeView) newTree() mssmt.Tree {
	return &countingTree{
		Tree:   mssmt.NewCompactedTree(mssmt.NewDefaultStore()),
		proofs: e.proofs,
	}
}

func (e *emptySupplyTreeView) FetchSubTree(context.Context, asset.Specifier,
	supplycommit.SupplySubTree) lfn.Result[mssmt.Tree] {

	return lfn.Ok(e.newTree())
}

func (e *emptySupplyTreeView) FetchSubTrees(context.Context, asset.Specifier,
	fn.Option[uint32]) lfn.Result[supplycommit.SupplyTrees] {

	return lfn.Ok(supplycommit.SupplyTrees{
		supplycommit.MintTreeType:   e.newTree(),
		supplycommit.BurnTreeType:   e.newTree(),
		supplycommit.IgnoreTreeType: e.newTree(),
	})
}

func (e *emptySupplyTreeView) FetchRootSupplyTree(context.Context,
	asset.Specifier) lfn.Result[mssmt.Tree] {

	return lfn.Ok(e.newTree())
}

func (e *emptySupplyTreeView) FetchSupplyLeavesByHeight(context.Context,
	asset.Specifier, uint32, uint32) lfn.Result[supplycommit.SupplyLeaves] {

	return lfn.Ok(supplycommit.SupplyLeaves{})
}

// TestFetchSupplyLeavesProofKeyCap tests that FetchSupplyLeaves serves
// inclusion proofs for up to maxSupplyLeafInclusionProofKeys leaf keys, and
// refuses a request for more keys across its lists before doing any work.
func TestFetchSupplyLeavesProofKeyCap(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	var proofCount atomic.Int64
	r := NewRPCServer()
	r.cfg = &tapconfig.Config{
		SupplyCommitManager: supplycommit.NewManager(
			supplycommit.ManagerCfg{
				TreeView: &emptySupplyTreeView{
					proofs: &proofCount,
				},
			},
		),
	}

	groupKey := &unirpc.FetchSupplyLeavesRequest_GroupKeyBytes{
		GroupKeyBytes: test.RandPubKey(t).SerializeCompressed(),
	}
	fetch := func(numKeys int) (*unirpc.FetchSupplyLeavesResponse,
		error) {

		var key [32]byte
		keys := make([][]byte, numKeys)
		for i := range keys {
			keys[i] = key[:]
		}

		// The keys are spread over the three lists, none of which
		// exceeds the cap on its own.
		third := numKeys / 3

		return r.FetchSupplyLeaves(
			ctx, &unirpc.FetchSupplyLeavesRequest{
				GroupKey:         groupKey,
				IssuanceLeafKeys: keys[:third],
				BurnLeafKeys:     keys[third : 2*third],
				IgnoreLeafKeys:   keys[2*third:],
			},
		)
	}

	resp, err := fetch(maxSupplyLeafInclusionProofKeys)
	require.NoError(t, err)
	numProofs := len(resp.IssuanceLeafInclusionProofs) +
		len(resp.BurnLeafInclusionProofs) +
		len(resp.IgnoreLeafInclusionProofs)
	require.Equal(t, maxSupplyLeafInclusionProofKeys, numProofs)
	require.EqualValues(
		t, maxSupplyLeafInclusionProofKeys, proofCount.Load(),
	)

	proofCount.Store(0)
	_, err = fetch(maxSupplyLeafInclusionProofKeys + 1)
	require.ErrorContains(t, err, "too many inclusion proof leaf keys")
	require.Zero(t, proofCount.Load())
}
