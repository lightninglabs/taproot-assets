package rpcserver

import (
	"context"
	"net"
	"testing"

	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/internal/test"
	unirpc "github.com/lightninglabs/taproot-assets/taprpc/universerpc"
	"github.com/lightninglabs/taproot-assets/universe"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

// deltaServerStub exposes only the SyncDelta method by delegating to
// the given handler function; every other universe RPC inherits the
// Unimplemented status.
type deltaServerStub struct {
	unirpc.UnimplementedUniverseServer

	syncDelta func(context.Context,
		*unirpc.SyncDeltaRequest) (*unirpc.SyncDeltaResponse, error)
}

func (s *deltaServerStub) SyncDelta(ctx context.Context,
	req *unirpc.SyncDeltaRequest) (*unirpc.SyncDeltaResponse, error) {

	return s.syncDelta(ctx, req)
}

// newDeltaClient spins up an in-process gRPC server for the given
// universe server implementation and returns an RpcUniverseDiff dialed
// into it over a bufconn.
func newDeltaClient(t *testing.T,
	srv unirpc.UniverseServer) *RpcUniverseDiff {

	t.Helper()

	lis := bufconn.Listen(1024 * 1024)
	grpcServer := grpc.NewServer()
	unirpc.RegisterUniverseServer(grpcServer, srv)

	go func() {
		_ = grpcServer.Serve(lis)
	}()
	t.Cleanup(grpcServer.Stop)

	//nolint:staticcheck
	conn, err := grpc.DialContext(
		context.Background(), "bufnet",
		grpc.WithContextDialer(func(ctx context.Context,
			_ string) (net.Conn, error) {

			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = conn.Close()
	})

	return &RpcUniverseDiff{
		conn: &universeClientConn{
			ClientConn:     conn,
			UniverseClient: unirpc.NewUniverseClient(conn),
		},
	}
}

// TestRpcUniverseDiffSyncDelta round-trips a delta page through the
// real SyncDelta handler over an in-process gRPC connection and checks
// the client-side unmarshaling, including inclusion proof validity
// against the returned roots.
func TestRpcUniverseDiffSyncDelta(t *testing.T) {
	ctx := context.Background()
	h := newSyncDeltaHarness(t)

	client := newDeltaClient(t, &deltaServerStub{
		syncDelta: h.rpc.SyncDelta,
	})

	page, err := client.SyncDelta(ctx, 0, 100)
	require.NoError(t, err)

	// The harness seeds 3 issuance universes x 4 leaves and 2 transfer
	// universes x 3 leaves, all exportable by default.
	require.Len(t, page.Items, 3*4+2*3)
	require.Len(t, page.Roots, 5)
	require.Equal(t, page.Items[len(page.Items)-1].Seq, page.LatestSeq)

	var lastSeq uint64
	for _, item := range page.Items {
		require.Greater(t, item.Seq, lastSeq)
		lastSeq = item.Seq

		root, ok := page.Roots[item.ID.Key()]
		require.True(t, ok)

		uniProof := &universe.Proof{
			LeafKey:                item.Key,
			UniverseRoot:           root.Node,
			UniverseInclusionProof: item.InclusionProof,
			Leaf:                   item.Leaf,
		}
		require.True(t, uniProof.VerifyRoot(root.Node))
	}

	// Resuming from the returned cursor yields an empty page with the
	// same cursor.
	empty, err := client.SyncDelta(ctx, page.LatestSeq, 100)
	require.NoError(t, err)
	require.Empty(t, empty.Items)
	require.Equal(t, page.LatestSeq, empty.LatestSeq)
}

// TestRpcUniverseDiffSyncDeltaUnsupported pins that a remote server
// without the SyncDelta RPC surfaces universe.ErrDeltaUnsupported, the
// signal for callers to fall back to enumeration-based sync.
func TestRpcUniverseDiffSyncDeltaUnsupported(t *testing.T) {
	client := newDeltaClient(
		t, &unirpc.UnimplementedUniverseServer{},
	)

	_, err := client.SyncDelta(context.Background(), 0, 100)
	require.ErrorIs(t, err, universe.ErrDeltaUnsupported)
}

// TestArchiveSyncDelta exercises the local (in-process) DeltaEngine
// implementation on the universe Archive, which serves pages without
// export gating.
func TestArchiveSyncDelta(t *testing.T) {
	ctx := context.Background()
	h := newSyncDeltaHarness(t)

	page, err := h.arch.SyncDelta(ctx, 0, 100)
	require.NoError(t, err)

	require.Len(t, page.Items, 3*4+2*3)
	require.Len(t, page.Roots, 5)
	require.Equal(t, page.Items[len(page.Items)-1].Seq, page.LatestSeq)

	for _, item := range page.Items {
		root, ok := page.Roots[item.ID.Key()]
		require.True(t, ok)

		uniProof := &universe.Proof{
			LeafKey:                item.Key,
			UniverseRoot:           root.Node,
			UniverseInclusionProof: item.InclusionProof,
			Leaf:                   item.Leaf,
		}
		require.True(t, uniProof.VerifyRoot(root.Node))
	}

	// Paging from the middle returns the suffix.
	mid := page.Items[8].Seq
	suffix, err := h.arch.SyncDelta(ctx, mid, 100)
	require.NoError(t, err)
	require.Len(t, suffix.Items, len(page.Items)-9)
	require.Equal(t, page.LatestSeq, suffix.LatestSeq)
}

// missingRootServerStub serves universe responses that leave out a universe
// root, or the merkle sum node of a root.
type missingRootServerStub struct {
	unirpc.UnimplementedUniverseServer
}

// missingRootID is a valid universe ID for the roots the stub serves.
var missingRootID = &unirpc.ID{
	Id: &unirpc.ID_AssetId{
		AssetId: make([]byte, 32),
	},
	ProofType: unirpc.ProofType_PROOF_TYPE_ISSUANCE,
}

func (s *missingRootServerStub) AssetRoots(context.Context,
	*unirpc.AssetRootRequest) (*unirpc.AssetRootResponse, error) {

	return &unirpc.AssetRootResponse{
		UniverseRoots: map[string]*unirpc.UniverseRoot{
			"root": {Id: missingRootID},
		},
	}, nil
}

func (s *missingRootServerStub) QueryAssetRoots(context.Context,
	*unirpc.AssetRootQuery) (*unirpc.QueryRootResponse, error) {

	return &unirpc.QueryRootResponse{
		TransferRoot: &unirpc.UniverseRoot{Id: missingRootID},
	}, nil
}

func (s *missingRootServerStub) QueryProof(context.Context,
	*unirpc.UniverseKey) (*unirpc.AssetProofResponse, error) {

	return &unirpc.AssetProofResponse{}, nil
}

func (s *missingRootServerStub) SyncDelta(context.Context,
	*unirpc.SyncDeltaRequest) (*unirpc.SyncDeltaResponse, error) {

	return &unirpc.SyncDeltaResponse{
		UniverseRoots: []*unirpc.UniverseRoot{{Id: missingRootID}},
	}, nil
}

// TestRpcUniverseMissingRoots tests that the universe RPC clients return an
// error, rather than a zero root, for a response that leaves out a universe
// root or the merkle sum node of a root.
func TestRpcUniverseMissingRoots(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	client := newDeltaClient(t, &missingRootServerStub{})

	_, err := client.RootNodes(ctx, universe.RootNodesQuery{})
	require.ErrorContains(t, err, "mssmt root must be set")

	// The issuance root is missing, the transfer root has no node.
	id := universe.Identifier{ProofType: universe.ProofTypeIssuance}
	_, err = client.RootNode(ctx, id)
	require.ErrorContains(t, err, "universe root must be set")

	id.ProofType = universe.ProofTypeTransfer
	_, err = client.RootNode(ctx, id)
	require.ErrorContains(t, err, "mssmt root must be set")

	scriptKey := asset.NewScriptKey(test.RandPubKey(t))
	leafKey := universe.BaseLeafKey{
		OutPoint:  test.RandOp(t),
		ScriptKey: &scriptKey,
	}
	_, err = client.FetchProofLeaf(ctx, id, leafKey)
	require.ErrorContains(t, err, "universe root must be set")

	_, err = client.SyncDelta(ctx, 0, 100)
	require.ErrorContains(t, err, "mssmt root must be set")

	// An insert response without a universe root, or without its node,
	// is refused by the registrar.
	uniKey := &unirpc.UniverseKey{
		LeafKey: marshalLeafKey(leafKey),
	}
	_, err = unmarshalIssuanceProof(uniKey, &unirpc.AssetProofResponse{})
	require.ErrorContains(t, err, "mssmt root must be set")

	_, err = unmarshalIssuanceProof(uniKey, &unirpc.AssetProofResponse{
		UniverseRoot: &unirpc.UniverseRoot{Id: missingRootID},
	})
	require.ErrorContains(t, err, "mssmt root must be set")
}
