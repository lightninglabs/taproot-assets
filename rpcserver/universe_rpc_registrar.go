package rpcserver

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/mssmt"
	unirpc "github.com/lightninglabs/taproot-assets/taprpc/universerpc"
	"github.com/lightninglabs/taproot-assets/taptls"
	"github.com/lightninglabs/taproot-assets/universe"
	"google.golang.org/grpc"
)

// RpcUniverseRegistrar is an implementation of the universe.Registrar interface
// that uses an RPC connection to target Universe.
type RpcUniverseRegistrar struct {
	conn *universeClientConn

	// pooled is true when the underlying connection is owned by a
	// UniverseConnPool. In that case Close is a no-op; the pool
	// manages the connection's lifecycle.
	pooled bool
}

// NewRpcUniverseRegistrar creates a new RpcUniverseRegistrar instance that
// dials out to the target remote universe server address under the given TLS
// policy.
func NewRpcUniverseRegistrar(tlsPolicy taptls.Policy,
	serverAddr universe.ServerAddr) (universe.Registrar, error) {

	conn, err := ConnectUniverse(tlsPolicy, serverAddr)
	if err != nil {
		return nil, fmt.Errorf("unable to connect to universe RPC "+
			"server: %w", err)
	}

	return &RpcUniverseRegistrar{
		conn: conn,
	}, nil
}

// NewPooledRpcUniverseRegistrar wraps a pool-owned *universeClientConn
// in a Registrar. The returned wrapper's Close is a no-op; the pool
// owns the underlying connection.
func NewPooledRpcUniverseRegistrar(
	conn *universeClientConn) universe.Registrar {

	return &RpcUniverseRegistrar{
		conn:   conn,
		pooled: true,
	}
}

// unmarshalIssuanceProof un-marshals an issuance proof response into a struct
// usable by the universe package.
func unmarshalIssuanceProof(uniKey *unirpc.UniverseKey,
	proofResp *unirpc.AssetProofResponse) (*universe.Proof, error) {

	leafKey, err := unmarshalLeafKey(uniKey.LeafKey)
	if err != nil {
		return nil, err
	}

	uniRoot, err := unmarshalMerkleSumNode(
		proofResp.GetUniverseRoot().GetMssmtRoot(),
	)
	if err != nil {
		return nil, fmt.Errorf("universe root: %w", err)
	}

	assetLeaf, err := unmarshalAssetLeaf(proofResp.AssetLeaf)
	if err != nil {
		return nil, err
	}

	var compressedProof mssmt.CompressedProof
	err = compressedProof.Decode(
		bytes.NewReader(proofResp.UniverseInclusionProof),
	)
	if err != nil {
		return nil, err
	}

	inclusionProof, err := compressedProof.Decompress()
	if err != nil {
		return nil, err
	}

	return &universe.Proof{
		LeafKey:                leafKey,
		UniverseRoot:           uniRoot,
		UniverseInclusionProof: inclusionProof,
		Leaf:                   assetLeaf,
	}, nil
}

// UpsertProofLeaf is an implementation of the universe.Registrar interface
// that uses a remote Universe server as the Registry instance.
func (r *RpcUniverseRegistrar) UpsertProofLeaf(ctx context.Context,
	id universe.Identifier, key universe.LeafKey,
	leaf *universe.Leaf) (*universe.Proof, error) {

	uniID, err := MarshalUniID(id)
	if err != nil {
		return nil, err
	}

	// First, we'll parse the proofs and key into their RPC counterparts.
	uniKey := &unirpc.UniverseKey{
		Id:      uniID,
		LeafKey: marshalLeafKey(key),
	}

	assetLeaf, err := marshalAssetLeaf(ctx, nil, leaf, fn.None[uint32]())
	if err != nil {
		return nil, err
	}

	// With the RPC req prepared, we'll now send it off to the remote
	// Universe serve as a new proof insertion request.
	proofResp, err := r.conn.InsertProof(ctx, &unirpc.AssetProof{
		Key:       uniKey,
		AssetLeaf: assetLeaf,
	})
	if err != nil {
		return nil, err
	}

	// Finally, we'll map the response back into the Proof we expect
	// as a response.
	return unmarshalIssuanceProof(uniKey, proofResp)
}

// Close closes the underlying RPC connection to the remote Universe server.
// When the registrar's connection is pool-owned, Close is a no-op.
func (r *RpcUniverseRegistrar) Close() error {
	if r.pooled {
		return nil
	}

	if err := r.conn.Close(); err != nil {
		tapdLog.Warnf("unable to close universe RPC "+
			"connection: %v", err)
		return err
	}

	return nil
}

// A compile time interface to ensure that RpcUniverseRegistrar implements the
// universe.Registrar interface.
var _ universe.Registrar = (*RpcUniverseRegistrar)(nil)

// CheckFederationServer attempts to connect to the target server under the
// given TLS policy and ensure that it is a valid federation server that isn't
// the local daemon.
func CheckFederationServer(tlsPolicy taptls.Policy, localRuntimeID int64,
	connectTimeout time.Duration, server universe.ServerAddr) error {

	srvrLog.Debugf("Attempting to connect to federation server %v",
		server.HostStr())

	// Resolving the address first to ensure that we can connect to it.
	resolvedAddr, err := server.Addr()
	if err != nil {
		return fmt.Errorf("error resolving server address %v: %w",
			server.HostStr(), err)
	}

	srvrLog.Debugf("Resolved federation server address: %v",
		resolvedAddr.String())

	conn, err := ConnectUniverse(tlsPolicy, server)
	if err != nil {
		return fmt.Errorf("error connecting to server %v: %w",
			server.HostStr(), err)
	}

	// We don't allow adding ourselves as a federation member.
	ctxb := context.Background()
	ctxt, cancel := context.WithTimeout(ctxb, connectTimeout)
	defer cancel()

	info, err := conn.Info(ctxt, &unirpc.InfoRequest{})
	if err != nil {
		return fmt.Errorf("error getting info from server %v: %w",
			server.HostStr(), err)
	}

	if info.RuntimeId == localRuntimeID {
		return fmt.Errorf("cannot add ourselves as a federation member")
	}

	return nil
}

// universeClientConn is a wrapper around a gRPC client connection that also
// includes the raw connection. This allows us to properly manage the lifecycle
// of the connection.
type universeClientConn struct {
	*grpc.ClientConn
	unirpc.UniverseClient
}

// ConnectUniverse connects to a remote Universe server using the provided
// server address, under the given TLS policy.
func ConnectUniverse(tlsPolicy taptls.Policy,
	serverAddr universe.ServerAddr) (*universeClientConn, error) {

	uniAddr := serverAddr.HostStr()

	// Create a dial options array.
	opts := []grpc.DialOption{
		tlsPolicy.DialOption(),
		grpc.WithDefaultCallOptions(MaxMsgReceiveSize),
	}

	srvrLog.Infof("Connecting to Universe server at %s", uniAddr)
	rawConn, err := grpc.NewClient(uniAddr, opts...)
	if err != nil {
		return nil, fmt.Errorf("unable to connect to RPC server: "+
			"%w", err)
	}

	return &universeClientConn{
		ClientConn:     rawConn,
		UniverseClient: unirpc.NewUniverseClient(rawConn),
	}, nil
}
