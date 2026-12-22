package rpcserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wtxmgr"
	"github.com/davecgh/go-spew/spew"
	proxy "github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/lightninglabs/lndclient"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/backup"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/mssmt/arith"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/rfq"
	"github.com/lightninglabs/taproot-assets/rfqmath"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	"github.com/lightninglabs/taproot-assets/rpcperms"
	"github.com/lightninglabs/taproot-assets/rpcutils"
	"github.com/lightninglabs/taproot-assets/tapchannel"
	"github.com/lightninglabs/taproot-assets/tapconfig"
	"github.com/lightninglabs/taproot-assets/tapcustody"
	"github.com/lightninglabs/taproot-assets/tapdb"
	"github.com/lightninglabs/taproot-assets/tapfreighter"
	"github.com/lightninglabs/taproot-assets/tapgarden"
	"github.com/lightninglabs/taproot-assets/tapnode"
	"github.com/lightninglabs/taproot-assets/tappsbt"
	"github.com/lightninglabs/taproot-assets/tapreorg"
	"github.com/lightninglabs/taproot-assets/taprpc"
	wrpc "github.com/lightninglabs/taproot-assets/taprpc/assetwalletrpc"
	"github.com/lightninglabs/taproot-assets/taprpc/mintrpc"
	"github.com/lightninglabs/taproot-assets/taprpc/priceoraclerpc"
	"github.com/lightninglabs/taproot-assets/taprpc/rfqrpc"
	tchrpc "github.com/lightninglabs/taproot-assets/taprpc/tapchannelrpc"
	"github.com/lightninglabs/taproot-assets/taprpc/tapdevrpc"
	unirpc "github.com/lightninglabs/taproot-assets/taprpc/universerpc"
	"github.com/lightninglabs/taproot-assets/tapscript"
	"github.com/lightninglabs/taproot-assets/tapsend"
	"github.com/lightninglabs/taproot-assets/universe"
	"github.com/lightninglabs/taproot-assets/universe/supplycommit"
	"github.com/lightninglabs/taproot-assets/universe/supplyverifier"
	"github.com/lightningnetwork/lnd/build"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnrpc/invoicesrpc"
	"github.com/lightningnetwork/lnd/lnrpc/routerrpc"
	"github.com/lightningnetwork/lnd/lnrpc/walletrpc"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/lightningnetwork/lnd/lnwallet/chainfee"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/multimutex"
	"github.com/lightningnetwork/lnd/record"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/lightningnetwork/lnd/signal"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/lightningnetwork/lnd/zpay32"
	"golang.org/x/exp/maps"
	"golang.org/x/time/rate"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

var (
	// MaxMsgReceiveSize is the largest message our client will receive. We
	// set this to 200MiB atm.
	MaxMsgReceiveSize = grpc.MaxCallRecvMsgSize(lnrpc.MaxGrpcMsgSize)

	// ServerMaxMsgReceiveSize is the largest message our server will
	// receive.
	ServerMaxMsgReceiveSize = grpc.MaxRecvMsgSize(lnrpc.MaxGrpcMsgSize)

	// P2TRChangeType is the type of change address that should be used for
	// funding PSBTs, as we'll always want to use P2TR change addresses.
	P2TRChangeType = walletrpc.ChangeAddressType_CHANGE_ADDRESS_TYPE_P2TR

	// errMacaroonDisabled is returned when macaroons are disabled.
	errMacaroonDisabled = fmt.Errorf("macaroon authentication disabled, " +
		"remove --no-macaroons flag to enable")
)

const (
	// AssetBurnConfirmationText is the text that needs to be set on the
	// RPC to confirm an asset burn.
	AssetBurnConfirmationText = "assets will be destroyed"

	// proofTypeSend is an alias for the proof type used for sending assets.
	proofTypeSend = tapdevrpc.ProofTransferType_PROOF_TRANSFER_TYPE_SEND

	// proofTypeReceive is an alias for the proof type used for receiving
	// assets.
	proofTypeReceive = tapdevrpc.ProofTransferType_PROOF_TRANSFER_TYPE_RECEIVE //nolint:lll

	// maxRfqHopHints is the maximum number of RFQ quotes that may be
	// encoded as hop hints in a bolt11 invoice.
	maxRfqHopHints = 20

	// multiRfqNegotiationTimeout is the timeout within which we expect our
	// peer and our node to reach an agreement over a quote. This timeout
	// is a bit shorter in the context of multi-RFQ in order to not block
	// the whole payment if only one of the peers is taking too long to
	// respond.
	multiRfqNegotiationTimeout = time.Second * 8

	// fetchTimeout is a generic timeout to use when fetching data from
	// the database during any RPC calls that don't have a parent context.
	fetchTimeout = time.Second * 30

	// proofCourierCheckTimeout is the amount of time we'll wait before we
	// time out an attempt to connect to a proof courier when checking the
	// configured address.
	proofCourierCheckTimeout = time.Second * 30

	// addrImportTimeout defines how long we wait for the RPC endpoint to
	// return feedback when importing an address into the wallet. The import
	// may continue in the background after the timeout expires.
	addrImportTimeout = 20 * time.Second
)

type (
	// devSendEventStream is a type alias for the asset send event
	// notification stream.
	devSendEventStream = tapdevrpc.TapDev_SubscribeSendAssetEventNtfnsServer

	// sendEventStream is a type alias for the asset send event notification
	// stream.
	sendEventStream = taprpc.TaprootAssets_SubscribeSendEventsServer

	// sendBackoff is a type alias for the backoff event that is sent when a
	// proof transfer receive process failed and needs to re-try.
	sendBackoff = tapdevrpc.SendAssetEvent_ProofTransferBackoffWaitEvent

	// sendExecute is a type alias for the complete event that is sent when
	// an asset is sent.
	sendExecute = tapdevrpc.SendAssetEvent_ExecuteSendStateEvent

	// devReceiveEventStream is a type alias for the asset receive event
	// notification stream.
	devReceiveEventStream = tapdevrpc.TapDev_SubscribeReceiveAssetEventNtfnsServer //nolint:lll

	// receiveEventStream is a type alias for the asset receive event
	// notification stream.
	receiveEventStream = taprpc.TaprootAssets_SubscribeReceiveEventsServer

	// mintEventStream is a type alias for the asset mint event notification
	// stream.
	mintEventStream = mintrpc.Mint_SubscribeMintEventsServer

	// receiveBackOff is a type alias for the backoff event that is sent
	// when a proof transfer process failed and needs to re-try.
	receiveBackoff = tapdevrpc.ReceiveAssetEvent_ProofTransferBackoffWaitEvent //nolint:lll

	// receiveComplete is a type alias for the complete event that is sent
	// when an asset is received.
	receiveComplete = tapdevrpc.ReceiveAssetEvent_AssetReceiveCompleteEvent

	// EventStream is a generic interface type for notification streams.
	EventStream[T any] interface {
		// Send sends an event object to the notification stream.
		Send(T) error
		grpc.ServerStream
	}

	// coinSelectExistingIndex is a type alias for the existing output index
	// used in the PSBT coin selection.
	coinSelectExistingIndex = walletrpc.PsbtCoinSelect_ExistingOutputIndex
)

// RPCServer is the main RPC server for the Taproot Assets daemon that handles
// gRPC/REST/Websockets incoming requests.
type RPCServer struct {
	started  int32
	shutdown int32

	taprpc.UnimplementedTaprootAssetsServer
	wrpc.UnimplementedAssetWalletServer
	mintrpc.UnimplementedMintServer
	rfqrpc.UnimplementedRfqServer
	tchrpc.UnimplementedTaprootAssetChannelsServer
	tapdevrpc.UnimplementedTapDevServer
	unirpc.UnimplementedUniverseServer

	interceptor signal.Interceptor

	cfg *tapconfig.Config

	proofQueryRateLimiter *rate.Limiter

	// publishMtx serializes PublishAndLogTransfer calls per anchor txid so
	// concurrent first submissions cannot race past the existing-transfer
	// lookup and start competing sends with differing options.
	publishMtx *multimutex.Mutex[chainhash.Hash]

	// ready is an atomic flag that is set to 1 once Start has finished
	// wiring up the server's dependencies (config, rate limiter, etc.). It
	// gates the Universe RPC surface so that calls arriving before the
	// server is fully initialized are rejected cleanly instead of panicking
	// on a half-built server. See checkReady and readyGatedRegistrar.
	ready int32

	quit chan struct{}
	wg   sync.WaitGroup
}

// NewRPCServer creates a new RPC sever.
func NewRPCServer() *RPCServer {
	return &RPCServer{
		publishMtx: multimutex.NewMutex[chainhash.Hash](),
		quit:       make(chan struct{}),
	}
}

// TODO(roasbeef): build in batching for asset creation?

// Start signals that the RPC server starts accepting requests.
func (r *RPCServer) Start(cfg *tapconfig.Config) error {
	if atomic.AddInt32(&r.started, 1) != 1 {
		return nil
	}

	if cfg == nil {
		return fmt.Errorf("RPC server config not provided in Start")
	}

	r.interceptor = cfg.SignalInterceptor
	r.cfg = cfg
	r.proofQueryRateLimiter = rate.NewLimiter(
		r.cfg.UniverseQueriesPerSecond, r.cfg.UniverseQueriesBurst,
	)

	// All of our dependencies are now wired up, so we can flip the ready
	// flag. This must happen last: the atomic store also acts as the
	// release barrier that publishes the writes above (config, rate
	// limiter) to any handler goroutine that observes ready via checkReady.
	atomic.StoreInt32(&r.ready, 1)

	rpcsLog.Infof("Starting Taproot Assets RPC Server")

	return nil
}

// Stop signals that the RPC server should attempt a graceful shutdown and
// cancel any outstanding requests.
func (r *RPCServer) Stop() error {
	if atomic.AddInt32(&r.shutdown, 1) != 1 {
		return nil
	}

	rpcsLog.Infof("Stopping Taproot Assets RPC Server")

	// Flip the ready flag back off so that any call arriving after Stop is
	// rejected with Unavailable rather than reaching a tearing-down server.
	// In-flight calls that already passed the gate are not affected and
	// finish against the tearing-down state on their own.
	atomic.StoreInt32(&r.ready, 0)

	close(r.quit)

	r.wg.Wait()

	return nil
}

// RegisterWithGrpcServer registers the RPCServer with the passed root gRPC
// server.
func (r *RPCServer) RegisterWithGrpcServer(
	registrar grpc.ServiceRegistrar) error {

	// In litd's integrated mode, our services are registered directly onto
	// lnd's gRPC server, and the Universe service is also reachable without
	// a macaroon when public access is enabled. That means a call can land
	// on a handler before Start has wired up the server's dependencies,
	// dereferencing a nil config or rate limiter. We register every service
	// through a gate that rejects calls with Unavailable until the server
	// is ready, rather than gating each handler individually.
	gated := newReadyGatedRegistrar(registrar, r)

	// Register the main RPC server.
	taprpc.RegisterTaprootAssetsServer(gated, r)
	wrpc.RegisterAssetWalletServer(gated, r)
	mintrpc.RegisterMintServer(gated, r)
	rfqrpc.RegisterRfqServer(gated, r)
	tchrpc.RegisterTaprootAssetChannelsServer(gated, r)
	unirpc.RegisterUniverseServer(gated, r)
	tapdevrpc.RegisterGrpcServer(gated, r)

	return nil
}

// checkReady returns a gRPC Unavailable error if the RPC server has not yet
// finished starting up. Once Start has completed wiring up the server's
// dependencies, this is a noop. It is the per-call equivalent of the rpcState
// interceptor used in standalone mode, but works in litd's integrated mode
// too, where tapd's handlers run under lnd's interceptor chain and so never see
// tapd's own state interceptor.
func (r *RPCServer) checkReady() error {
	if atomic.LoadInt32(&r.ready) == 1 {
		return nil
	}

	return status.Error(
		codes.Unavailable,
		"the RPC server is not ready to accept requests",
	)
}

// readyGatedRegistrar wraps a grpc.ServiceRegistrar so that every unary method
// and stream of a registered service is guarded by a readiness check. Calls
// that arrive before the gate opens are rejected with the gate's error instead
// of reaching a half-initialized handler.
type readyGatedRegistrar struct {
	grpc.ServiceRegistrar

	gate func() error
}

// newReadyGatedRegistrar wraps the passed registrar so that all services
// registered through it have their unary and stream handlers gated on the RPC
// server's readiness.
func newReadyGatedRegistrar(registrar grpc.ServiceRegistrar,
	r *RPCServer) *readyGatedRegistrar {

	return &readyGatedRegistrar{
		ServiceRegistrar: registrar,
		gate:             r.checkReady,
	}
}

// NewGatedRegistrar wraps the passed registrar so that all services registered
// through it have their unary and stream handlers gated on the passed check,
// which returns the error to refuse calls with until the service is ready.
func NewGatedRegistrar(registrar grpc.ServiceRegistrar,
	gate func() error) grpc.ServiceRegistrar {

	return &readyGatedRegistrar{
		ServiceRegistrar: registrar,
		gate:             gate,
	}
}

// RegisterService wraps each of the service's unary method and stream handlers
// with the readiness gate before delegating to the underlying registrar.
//
// NOTE: This is part of the grpc.ServiceRegistrar interface.
func (g *readyGatedRegistrar) RegisterService(desc *grpc.ServiceDesc,
	impl interface{}) {

	// Copy the descriptor so we don't mutate the package-level ServiceDesc
	// shared by every server in the process.
	gated := *desc
	gated.Methods = make([]grpc.MethodDesc, len(desc.Methods))

	for i, method := range desc.Methods {
		// Capture the original handler for this method so the closure
		// below dispatches to the right one.
		handler := method.Handler

		gated.Methods[i] = grpc.MethodDesc{
			MethodName: method.MethodName,
			Handler: func(srv interface{}, ctx context.Context,
				dec func(interface{}) error,
				interceptor grpc.UnaryServerInterceptor) (
				interface{}, error) {

				if err := g.gate(); err != nil {
					return nil, err
				}

				return handler(srv, ctx, dec, interceptor)
			},
		}
	}

	gated.Streams = make([]grpc.StreamDesc, len(desc.Streams))
	for i, stream := range desc.Streams {
		// Capture the original handler for this stream so the closure
		// below dispatches to the right one.
		handler := stream.Handler

		gated.Streams[i] = stream
		gated.Streams[i].Handler = func(srv interface{},
			serverStream grpc.ServerStream) error {

			if err := g.gate(); err != nil {
				return err
			}

			return handler(srv, serverStream)
		}
	}

	g.ServiceRegistrar.RegisterService(&gated, impl)
}

// RegisterWithRestProxy registers the RPC server with the given rest proxy.
func (r *RPCServer) RegisterWithRestProxy(restCtx context.Context,
	restMux *proxy.ServeMux, restDialOpts []grpc.DialOption,
	restProxyDest string) error {

	// With our custom REST proxy mux created, register our main RPC and
	// give all subservers a chance to register as well.
	err := taprpc.RegisterTaprootAssetsHandlerFromEndpoint(
		restCtx, restMux, restProxyDest, restDialOpts,
	)
	if err != nil {
		return err
	}

	err = wrpc.RegisterAssetWalletHandlerFromEndpoint(
		restCtx, restMux, restProxyDest, restDialOpts,
	)
	if err != nil {
		return err
	}

	err = mintrpc.RegisterMintHandlerFromEndpoint(
		restCtx, restMux, restProxyDest, restDialOpts,
	)
	if err != nil {
		return err
	}

	err = rfqrpc.RegisterRfqHandlerFromEndpoint(
		restCtx, restMux, restProxyDest, restDialOpts,
	)
	if err != nil {
		return err
	}

	err = tchrpc.RegisterTaprootAssetChannelsHandlerFromEndpoint(
		restCtx, restMux, restProxyDest, restDialOpts,
	)
	if err != nil {
		return err
	}

	err = unirpc.RegisterUniverseHandlerFromEndpoint(
		restCtx, restMux, restProxyDest, restDialOpts,
	)
	if err != nil {
		return err
	}

	return nil
}

// AllowCORS wraps the given http.Handler with a function that adds the
// Access-Control-Allow-Origin header to the response.
func AllowCORS(handler http.Handler, origins []string) http.Handler {
	allowHeaders := "Access-Control-Allow-Headers"
	allowMethods := "Access-Control-Allow-Methods"
	allowOrigin := "Access-Control-Allow-Origin"

	// If the user didn't supply any origins that means CORS is disabled
	// and we should return the original handler.
	if len(origins) == 0 {
		return handler
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")

		// Skip everything if the browser doesn't send the Origin field.
		if origin == "" {
			handler.ServeHTTP(w, r)
			return
		}

		// Set the static header fields first.
		w.Header().Set(
			allowHeaders,
			"Content-Type, Accept, Grpc-Metadata-Macaroon",
		)
		w.Header().Set(allowMethods, "GET, POST, DELETE")

		// Either we allow all origins or the incoming request matches
		// a specific origin in our list of allowed origins.
		for _, allowedOrigin := range origins {
			if allowedOrigin == "*" || origin == allowedOrigin {
				// Only set allowed origin to requested origin.
				w.Header().Set(allowOrigin, origin)

				break
			}
		}

		// For a pre-flight request we only need to send the headers
		// back. No need to call the rest of the chain.
		if r.Method == "OPTIONS" {
			return
		}

		// Everything's prepared now, we can pass the request along the
		// chain of handlers.
		handler.ServeHTTP(w, r)
	})
}

// StopDaemon will send a shutdown request to the interrupt handler, triggering
// a graceful shutdown of the daemon.
func (r *RPCServer) StopDaemon(_ context.Context,
	_ *taprpc.StopRequest) (*taprpc.StopResponse, error) {

	r.interceptor.RequestShutdown()
	return &taprpc.StopResponse{}, nil
}

// DebugLevel allows a caller to programmatically set the logging verbosity of
// tapd. The logging can be targeted according to a coarse daemon-wide logging
// level, or in a granular fashion to specify the logging for a target
// sub-system.
func (r *RPCServer) DebugLevel(ctx context.Context,
	req *taprpc.DebugLevelRequest) (*taprpc.DebugLevelResponse, error) {

	// If show is set, then we simply print out the list of available
	// sub-systems.
	if req.Show {
		return &taprpc.DebugLevelResponse{
			SubSystems: strings.Join(
				r.cfg.LogMgr.SupportedSubsystems(), " ",
			),
		}, nil
	}

	rpcsLog.Infof("[debuglevel] changing debug level to: %v", req.LevelSpec)

	// Otherwise, we'll attempt to set the logging level using the
	// specified level spec.
	err := build.ParseAndSetDebugLevels(req.LevelSpec, r.cfg.LogMgr)
	if err != nil {
		return nil, err
	}

	return &taprpc.DebugLevelResponse{}, nil
}

// GetInfo returns general information relating to the active daemon. For
// example: its version, network, and lnd version.
func (r *RPCServer) GetInfo(ctx context.Context,
	_ *taprpc.GetInfoRequest) (*taprpc.GetInfoResponse, error) {

	// Retrieve the best block hash and height from the chain backend.
	blockHash, blockHeight, err := r.cfg.Lnd.ChainKit.GetBestBlock(ctx)
	if err != nil {
		return nil, err
	}

	// Retrieve the current lnd node's info.
	info, err := r.cfg.Lnd.Client.GetInfo(context.Background())
	if err != nil {
		return nil, err
	}

	return &taprpc.GetInfoResponse{
		Version:           r.cfg.Version,
		LndVersion:        r.cfg.Lnd.Version.Version,
		Network:           r.cfg.ChainParams.Name,
		LndIdentityPubkey: r.cfg.Lnd.NodePubkey.String(),
		NodeAlias:         info.Alias,
		BlockHeight:       uint32(blockHeight),
		BlockHash:         blockHash.String(),
		SyncToChain:       info.SyncedToChain,
	}, nil
}

// BakeMacaroon allows the creation of a new macaroon with custom permissions.
// No first-party caveats are added since this can be done offline.
func (r *RPCServer) BakeMacaroon(ctx context.Context,
	req *taprpc.BakeMacaroonRequest) (*taprpc.BakeMacaroonResponse, error) {

	// If the --no-macaroons flag is used to start tapd, the macaroon
	// baker is not initialized. Therefore, we can't bake new macaroons.
	if r.cfg.MacaroonBaker == nil {
		return nil, errMacaroonDisabled
	}

	newMacaroon, err := r.cfg.MacaroonBaker.BakeMacaroon(
		ctx, unmarshalBakeMacaroonReq(req),
	)
	if err != nil {
		return nil, err
	}

	macaroonBytes, err := newMacaroon.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("unable to marshal macaroon into "+
			"binary: %w", err)
	}

	return &taprpc.BakeMacaroonResponse{
		Macaroon: hex.EncodeToString(macaroonBytes),
	}, nil
}

// unmarshalBakeMacaroonReq converts an RPC BakeMacaroonRequest into the
// internal rpcperms.BakeRequest representation.
func unmarshalBakeMacaroonReq(
	req *taprpc.BakeMacaroonRequest) rpcperms.BakeRequest {

	permissions := make([]rpcperms.Permission, len(req.Permissions))
	for idx, perm := range req.Permissions {
		permissions[idx] = rpcperms.Permission{
			Entity: perm.Entity,
			Action: perm.Action,
		}
	}

	return rpcperms.BakeRequest{
		Permissions:              permissions,
		RootKeyID:                req.RootKeyId,
		AllowExternalPermissions: req.AllowExternalPermissions,
	}
}

// MintAsset attempts to mint the set of assets (async by default to ensure
// proper batching) specified in the request.
func (r *RPCServer) MintAsset(ctx context.Context,
	req *mintrpc.MintAssetRequest) (*mintrpc.MintAssetResponse, error) {

	if req.Asset == nil {
		return nil, fmt.Errorf("asset cannot be nil")
	}

	err := asset.ValidateAssetName(req.Asset.Name)
	if err != nil {
		return nil, fmt.Errorf("invalid asset name: %w", err)
	}

	specificGroupKey := len(req.Asset.GroupKey) != 0
	specificGroupAnchor := len(req.Asset.GroupAnchor) != 0
	specificGroupInternalKey := req.Asset.GroupInternalKey != nil
	groupTapscriptRootSize := len(req.Asset.GroupTapscriptRoot)

	// A group tapscript root must be 32 bytes.
	if groupTapscriptRootSize != 0 &&
		groupTapscriptRootSize != sha256.Size {

		return nil, fmt.Errorf("group tapscript root must be %d bytes",
			sha256.Size)
	}

	switch {
	// New grouped asset and grouped asset cannot both be set.
	case req.Asset.NewGroupedAsset && req.Asset.GroupedAsset:
		return nil, fmt.Errorf("cannot set both new grouped asset " +
			"and grouped asset",
		)

	// Using a specific group key or anchor implies disabling emission.
	case req.Asset.NewGroupedAsset:
		if specificGroupKey || specificGroupAnchor {
			return nil, fmt.Errorf("must not create new grouped " +
				"asset to specify an existing group")
		}

	// A group tapscript root cannot be specified if emission is disabled.
	case !req.Asset.NewGroupedAsset && groupTapscriptRootSize != 0:
		return nil, fmt.Errorf("cannot specify a group tapscript root" +
			"when not creating a new grouped asset")

	// A group internal key cannot be specified if emission is disabled.
	case !req.Asset.NewGroupedAsset && specificGroupInternalKey:
		return nil, fmt.Errorf("cannot specify a group internal key" +
			"when not creating a new grouped asset")

	// If the asset is intended to be part of an existing group, a group key
	// or anchor must be specified, but not both. Neither a group tapscript
	// root nor group internal key can be specified.
	case req.Asset.GroupedAsset:
		if !specificGroupKey && !specificGroupAnchor {
			return nil, fmt.Errorf("must specify a group key or" +
				"group anchor")
		}

		if specificGroupKey && specificGroupAnchor {
			return nil, fmt.Errorf("cannot specify both a group " +
				"key and a group anchor")
		}

		if groupTapscriptRootSize != 0 {
			return nil, fmt.Errorf("cannot specify a group " +
				"tapscript root when not creating a new " +
				"grouped asset")
		}

		if specificGroupInternalKey {
			return nil, fmt.Errorf("cannot specify a group " +
				"internal key when not creating a new " +
				"grouped asset")
		}

	// A group was specified without GroupedAsset being set.
	case specificGroupKey || specificGroupAnchor:
		return nil, fmt.Errorf("must set grouped asset to mint into " +
			"a specific group")
	}

	assetVersion, err := rpcutils.UnmarshalAssetVersion(
		req.Asset.AssetVersion,
	)
	if err != nil {
		return nil, err
	}

	// If a custom decimal display is set, but the user didn't specify an
	// asset meta, then we'll assume an opaque type.
	if req.Asset.DecimalDisplay != 0 && req.Asset.AssetMeta == nil {
		rpcsLog.Infof("No asset meta specified, using opaque type "+
			"for decimal display %d", req.Asset.DecimalDisplay)

		req.Asset.AssetMeta = &taprpc.AssetMeta{}
	}

	// Decimal display doesn't really make sense for collectibles.
	if req.Asset.DecimalDisplay != 0 &&
		req.Asset.AssetType == taprpc.AssetType_COLLECTIBLE {

		return nil, fmt.Errorf("decimal display is not supported for " +
			"collectibles")
	}

	// TODO(ffranr): Move seedling MetaReveal construction into
	//  ChainPlanter. This will allow us to simplify delegation key
	//  management.
	var seedlingMeta proof.MetaReveal
	switch {
	// If we have an explicit asset meta field, we parse the content.
	case req.Asset.AssetMeta != nil:
		// Ensure that the meta type is valid.
		metaType, err := proof.IsValidMetaType(req.Asset.AssetMeta.Type)
		if err != nil {
			return nil, err
		}

		// If the asset meta field was specified, then the data inside
		// must be valid. Let's check that now.
		seedlingMeta = proof.MetaReveal{
			Data: req.Asset.AssetMeta.Data,
			Type: metaType,
		}

		// Before we set the TLV based decimal display, we first make
		// sure we wouldn't overwrite a custom decimal display in the
		// JSON meta data that has a different value.
		_, jsonDecDisplay, err := seedlingMeta.GetDecDisplay()
		if err == nil && jsonDecDisplay != req.Asset.DecimalDisplay {
			return nil, fmt.Errorf("decimal display in JSON " +
				"asset meta does not match the one in the " +
				"request")
		}

		// We always set the decimal display, even if it is the default
		// value of 0, since we now encode it in the TLV meta data.
		err = seedlingMeta.SetDecDisplay(req.Asset.DecimalDisplay)
		if err != nil {
			return nil, err
		}

	// If no asset meta field was specified, we create a default meta
	// reveal with the decimal display set.
	default:
		seedlingMeta = proof.MetaReveal{
			Type: proof.MetaOpaque,
		}

		// We always set the decimal display, even if it is the default
		// value of 0, since we now encode it in the TLV meta data.
		err = seedlingMeta.SetDecDisplay(req.Asset.DecimalDisplay)
		if err != nil {
			return nil, err
		}
	}

	// Parse the optional script key and group internal key. The group
	// tapscript root was length-checked above.
	var (
		scriptKey          *asset.ScriptKey
		groupInternalKey   keychain.KeyDescriptor
		groupTapscriptRoot []byte
	)
	if req.Asset.ScriptKey != nil {
		scriptKey, err = rpcutils.UnmarshalScriptKey(
			req.Asset.ScriptKey,
		)
		if err != nil {
			return nil, err
		}
	}

	if specificGroupInternalKey {
		groupInternalKey, err = rpcutils.UnmarshalKeyDescriptor(
			req.Asset.GroupInternalKey,
		)
		if err != nil {
			return nil, err
		}
	}

	if groupTapscriptRootSize != 0 {
		groupTapscriptRoot = bytes.Clone(req.Asset.GroupTapscriptRoot)
	}

	if req.Asset.ExternalGroupKey != nil &&
		req.Asset.GroupInternalKey != nil {

		return nil, fmt.Errorf("cannot set both external group key " +
			"and group internal key descriptor")
	}

	assetType, err := rpcutils.UnmarshalAssetType(req.Asset.AssetType)
	if err != nil {
		return nil, err
	}

	seedling := &tapgarden.Seedling{
		AssetVersion:      assetVersion,
		AssetType:         assetType,
		AssetName:         req.Asset.Name,
		Amount:            req.Asset.Amount,
		EnableEmission:    req.Asset.NewGroupedAsset,
		Meta:              &seedlingMeta,
		SupplyCommitments: req.Asset.EnableSupplyCommitments,
	}

	rpcsLog.Infof("[MintAsset]: version=%v, type=%v, name=%v, amt=%v, "+
		"new_grouped_asset=%v", seedling.AssetVersion,
		seedling.AssetType, seedling.AssetName, seedling.Amount,
		seedling.EnableEmission)

	if scriptKey != nil {
		seedling.ScriptKey = *scriptKey
	}

	if specificGroupInternalKey {
		seedling.GroupInternalKey = &groupInternalKey
	}

	if groupTapscriptRootSize != 0 {
		seedling.GroupTapscriptRoot = groupTapscriptRoot
	}

	if req.Asset.ExternalGroupKey != nil {
		externalKey, err := rpcutils.UnmarshalExternalKey(
			req.Asset.ExternalGroupKey,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to parse external key: "+
				"%w", err)
		}

		if err := externalKey.Validate(); err != nil {
			return nil, fmt.Errorf("invalid external key: %w", err)
		}

		internalKey, err := externalKey.PubKey()
		if err != nil {
			return nil, fmt.Errorf("unable to derive internal "+
				"group key from xpub: %w", err)
		}

		seedling.ExternalKey = fn.Some(externalKey)
		seedling.GroupInternalKey = &keychain.KeyDescriptor{
			PubKey: &internalKey,
		}
	}

	switch {
	// If a group key is provided, parse the provided group public key
	// before creating the asset seedling.
	case specificGroupKey:
		groupTweakedKey, err := btcec.ParsePubKey(req.Asset.GroupKey)
		if err != nil {
			return nil, fmt.Errorf("invalid group key: %w", err)
		}

		err = r.checkBalanceOverflow(
			ctx, nil, groupTweakedKey, req.Asset.Amount,
		)
		if err != nil {
			return nil, err
		}

		seedling.GroupInfo = &asset.AssetGroup{
			GroupKey: &asset.GroupKey{
				GroupPubKey: *groupTweakedKey,
			},
		}

	// If a group anchor is provided, propagate the name to the seedling.
	// We cannot do any name validation from outside the minter.
	case specificGroupAnchor:
		seedling.GroupAnchor = &req.Asset.GroupAnchor
	}

	updates, err := r.cfg.AssetMinter.QueueNewSeedling(seedling)
	if err != nil {
		return nil, fmt.Errorf("unable to mint new asset: %w", err)
	}

	// Wait for an initial update, so we can report back if things succeeded
	// or failed.
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("context closed: %w", ctx.Err())

	case update := <-updates:
		if update.Error != nil {
			return nil, fmt.Errorf("unable to mint asset: %w",
				update.Error)
		}

		rpcBatch, err := marshalMintingBatch(
			update.PendingBatch, req.ShortResponse,
		)
		if err != nil {
			return nil, err
		}

		return &mintrpc.MintAssetResponse{
			PendingBatch: rpcBatch,
		}, nil
	}
}

// checkFeeRateSanity ensures that the provided fee rate, in sat/kw, is above
// the same minimum fee used as a floor in the fee estimator.
func checkFeeRateSanity(ctx context.Context, rpcFeeRate chainfee.SatPerKWeight,
	lndWallet lndclient.WalletKitClient) (*chainfee.SatPerKWeight, error) {

	feeFloor := chainfee.FeePerKwFloor
	minRelayFee, err := lndWallet.MinRelayFee(ctx)
	if err != nil {
		return nil, err
	}
	switch {
	// No manual fee rate was set, which is the default.
	case rpcFeeRate == chainfee.SatPerKWeight(0):
		return nil, nil

	// A manual fee was set but is below a reasonable floor or minRelayFee.
	case rpcFeeRate < feeFloor || rpcFeeRate < minRelayFee:
		if rpcFeeRate < feeFloor {
			return nil, fmt.Errorf("manual fee rate below floor: "+
				"(fee_rate=%s, floor=%s)", rpcFeeRate.String(),
				feeFloor.String())
		}
		return nil, fmt.Errorf("feerate does not meet minrelayfee: "+
			"(fee_rate=%s, minrelayfee=%s)", rpcFeeRate.String(),
			minRelayFee.String())

	// Set the fee rate for this transaction.
	default:
		return fn.Ptr(rpcFeeRate), nil
	}
}

// FundBatch attempts to fund the current pending batch.
func (r *RPCServer) FundBatch(ctx context.Context,
	req *mintrpc.FundBatchRequest) (*mintrpc.FundBatchResponse, error) {

	feeRate, err := checkFeeRateSanity(
		ctx, chainfee.SatPerKWeight(req.FeeRate), r.cfg.Lnd.WalletKit,
	)
	if err != nil {
		return nil, err
	}
	feeRateOpt := fn.MaybeSome(feeRate)

	tapTreeOpt, err := rpcutils.UnmarshalTapscriptSibling(
		req.GetFullTree(), req.GetBranch(),
	)
	if err != nil {
		return nil, err
	}

	verboseBatch, err := r.cfg.AssetMinter.FundBatch(tapgarden.FundParams{
		FeeRate:        feeRateOpt,
		SiblingTapTree: tapTreeOpt,
	})
	if err != nil {
		return nil, fmt.Errorf("unable to fund batch: %w", err)
	}

	// If there was no batch to fund, return an empty response.
	if verboseBatch == nil {
		return &mintrpc.FundBatchResponse{}, nil
	}

	rpcBatch, err := marshalVerboseBatch(
		*r.cfg.ChainParams.Params, verboseBatch,
		!req.ShortResponse, req.ShortResponse,
	)
	if err != nil {
		return nil, err
	}

	return &mintrpc.FundBatchResponse{
		Batch: rpcBatch,
	}, nil
}

// UnmarshalGroupWitness parses an asset group witness from the RPC variant.
func UnmarshalGroupWitness(
	wit *taprpc.GroupWitness) (*tapgarden.PendingGroupWitness, error) {

	if len(wit.GenesisId) != sha256.Size {
		return nil, fmt.Errorf("invalid genesis id length: "+
			"%d, %x", len(wit.GenesisId), wit.GenesisId)
	}

	// Assert that a given witness stack does not exceed the limit used by
	// the VM.
	witSize := 0
	for _, witItem := range wit.Witness {
		witSize += len(witItem)
	}

	if witSize > blockchain.MaxBlockWeight {
		return nil, fmt.Errorf("asset group witness too large: %d",
			witSize)
	}

	return &tapgarden.PendingGroupWitness{
		GenID:   asset.ID(wit.GenesisId),
		Witness: wit.Witness,
	}, nil
}

// SealBatch attempts to seal the current pending batch, validating provided
// asset group witnesses and generating asset group witnesses as needed.
func (r *RPCServer) SealBatch(ctx context.Context,
	req *mintrpc.SealBatchRequest) (*mintrpc.SealBatchResponse, error) {

	// Unmarshal group witnesses from the request.
	var groupWitnesses []tapgarden.PendingGroupWitness
	for i := range req.GroupWitnesses {
		wit, err := UnmarshalGroupWitness(req.GroupWitnesses[i])
		if err != nil {
			return nil, err
		}

		groupWitnesses = append(groupWitnesses, *wit)
	}

	// Unmarshal signed group virtual PSBTs from the request.
	var groupPSBTs []psbt.Packet
	for i := range req.SignedGroupVirtualPsbts {
		groupPsbt := req.SignedGroupVirtualPsbts[i]

		// Decode the signed group virtual PSBT.
		r := bytes.NewReader([]byte(groupPsbt))
		psbtPacket, err := psbt.NewFromRawBytes(r, true)
		if err != nil {
			return nil, fmt.Errorf("unable to parse signed "+
				"group virtual PSBT (signed_psbt=%s): %w",
				groupPsbt, err)
		}

		groupPSBTs = append(groupPSBTs, *psbtPacket)
	}

	batch, err := r.cfg.AssetMinter.SealBatch(
		tapgarden.SealParams{
			GroupWitnesses:          groupWitnesses,
			SignedGroupVirtualPsbts: groupPSBTs,
		},
	)
	if err != nil {
		return nil, err
	}

	rpcBatch, err := marshalMintingBatch(batch, req.ShortResponse)
	if err != nil {
		return nil, err
	}

	return &mintrpc.SealBatchResponse{
		Batch: rpcBatch,
	}, nil
}

// FinalizeBatch attempts to finalize the current pending batch.
func (r *RPCServer) FinalizeBatch(ctx context.Context,
	req *mintrpc.FinalizeBatchRequest) (*mintrpc.FinalizeBatchResponse,
	error) {

	feeRate, err := checkFeeRateSanity(
		ctx, chainfee.SatPerKWeight(req.FeeRate), r.cfg.Lnd.WalletKit,
	)
	if err != nil {
		return nil, err
	}
	feeRateOpt := fn.MaybeSome(feeRate)

	tapTreeOpt, err := rpcutils.UnmarshalTapscriptSibling(
		req.GetFullTree(), req.GetBranch(),
	)
	if err != nil {
		return nil, err
	}

	batch, err := r.cfg.AssetMinter.FinalizeBatch(
		tapgarden.FinalizeParams{
			FeeRate:        feeRateOpt,
			SiblingTapTree: tapTreeOpt,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("unable to finalize batch: %w", err)
	}

	// If there was no batch to finalize, return an empty response.
	if batch == nil {
		return &mintrpc.FinalizeBatchResponse{}, nil
	}

	rpcBatch, err := marshalMintingBatch(batch, req.ShortResponse)
	if err != nil {
		return nil, err
	}

	return &mintrpc.FinalizeBatchResponse{
		Batch: rpcBatch,
	}, nil
}

// CancelBatch attempts to cancel the current pending batch.
func (r *RPCServer) CancelBatch(_ context.Context,
	_ *mintrpc.CancelBatchRequest) (*mintrpc.CancelBatchResponse,
	error) {

	batchKey, err := r.cfg.AssetMinter.CancelBatch()
	if err != nil {
		return nil, fmt.Errorf("unable to cancel batch: %w", err)
	}

	// If there was no batch to cancel, return an empty response.
	if batchKey == nil {
		return &mintrpc.CancelBatchResponse{}, nil
	}

	return &mintrpc.CancelBatchResponse{
		BatchKey: batchKey.SerializeCompressed(),
	}, nil
}

// ListBatches lists the set of batches submitted for minting, including pending
// and cancelled batches.
func (r *RPCServer) ListBatches(_ context.Context,
	req *mintrpc.ListBatchRequest) (*mintrpc.ListBatchResponse, error) {

	var (
		batchKey *btcec.PublicKey
		err      error
	)

	switch {
	case len(req.GetBatchKey()) > 0 && len(req.GetBatchKeyStr()) > 0:
		return nil, fmt.Errorf("cannot specify both batch_key and " +
			"batch_key_string")

	case len(req.GetBatchKey()) > 0:
		batchKey, err = btcec.ParsePubKey(req.GetBatchKey())
		if err != nil {
			return nil, fmt.Errorf("invalid batch key: %w", err)
		}

	case len(req.GetBatchKeyStr()) > 0:
		batchKeyBytes, err := hex.DecodeString(req.GetBatchKeyStr())
		if err != nil {
			return nil, fmt.Errorf("invalid batch key string: %w",
				err)
		}

		batchKey, err = btcec.ParsePubKey(batchKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("invalid batch key: %w", err)
		}
	}

	batches, err := r.cfg.AssetMinter.ListBatches(
		tapgarden.ListBatchesParams{
			BatchKey: batchKey,
			Verbose:  req.Verbose,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("unable to list batches: %w", err)
	}

	rpcBatches, err := fn.MapErr(
		batches, func(b *tapgarden.VerboseBatch) (*mintrpc.VerboseBatch,
			error) {

			return marshalVerboseBatch(
				*r.cfg.ChainParams.Params, b, req.Verbose,
				false,
			)
		},
	)
	if err != nil {
		return nil, err
	}

	return &mintrpc.ListBatchResponse{
		Batches: rpcBatches,
	}, nil
}

// checkBalanceOverflow ensures that the new asset amount will not overflow
// the max allowed asset (or asset group) balance.
func (r *RPCServer) checkBalanceOverflow(ctx context.Context,
	assetID *asset.ID, groupPubKey *btcec.PublicKey,
	newAmount uint64) error {

	if assetID != nil && groupPubKey != nil {
		return fmt.Errorf("asset ID and group public key cannot both " +
			"be set")
	}

	if assetID == nil && groupPubKey == nil {
		return fmt.Errorf("asset ID and group public key cannot both " +
			"be nil")
	}

	var balance uint64

	switch {
	case assetID != nil:
		// Retrieve the current asset balance.
		balances, err := r.cfg.AssetStore.QueryBalancesByAsset(
			ctx, assetID, true, fn.None[asset.ScriptKeyType](),
		)
		if err != nil {
			return fmt.Errorf("unable to query asset balance: %w",
				err)
		}

		// There should only be one balance entry per asset.
		for _, balanceEntry := range balances {
			balance = balanceEntry.Balance
			break
		}

	case groupPubKey != nil:
		// Retrieve the current balance of the group.
		balances, err := r.cfg.AssetStore.QueryAssetBalancesByGroup(
			ctx, groupPubKey, true, fn.None[asset.ScriptKeyType](),
		)
		if err != nil {
			return fmt.Errorf("unable to query group balance: %w",
				err)
		}

		// There should only be one balance entry per group.
		for _, balanceEntry := range balances {
			balance = balanceEntry.Balance
			break
		}
	}

	// Check for overflow.
	err := arith.CheckAdd(balance, newAmount)
	if err != nil {
		return fmt.Errorf("new asset amount would overflow "+
			"asset balance: %w", err)
	}

	return nil
}

// ListAssets lists the set of assets owned by the target daemon.
func (r *RPCServer) ListAssets(ctx context.Context,
	req *taprpc.ListAssetRequest) (*taprpc.ListAssetResponse, error) {

	if req.IncludeSpent && req.IncludeLeased {
		return nil, fmt.Errorf("cannot specify both include_spent " +
			"and include_leased")
	}

	// Validate pagination parameters.
	if req.Offset < 0 {
		return nil, fmt.Errorf("offset must be non-negative")
	}
	if req.Limit < 0 {
		return nil, fmt.Errorf("limit must be non-negative")
	}
	if req.Limit > tapdb.MaxAssetQueryLimit {
		return nil, fmt.Errorf("limit must be less than %d",
			tapdb.MaxAssetQueryLimit)
	}

	constraints := tapfreighter.CommitmentConstraints{
		MinAmt: req.MinAmount,
		MaxAmt: req.MaxAmount,
	}

	if len(req.GroupKey) > 0 {
		groupKey, err := btcec.ParsePubKey(req.GroupKey)
		if err != nil {
			return nil, fmt.Errorf("error parsing group key: %w",
				err)
		}

		constraints.AssetSpecifier = asset.NewSpecifierFromGroupKey(
			*groupKey,
		)
	}

	limit := req.Limit
	if limit == 0 {
		limit = tapdb.DefaultAssetQueryLimit
	}

	filters := &tapdb.AssetQueryFilters{
		CommitmentConstraints: constraints,
		Offset:                req.Offset,
		Limit:                 limit,
	}

	// Map the sort direction from the RPC enum to the database
	// layer type.
	switch req.GetDirection() {
	case taprpc.SortDirection_SORT_DIRECTION_ASC:
		filters.SortDirection = fn.Some(tapdb.SortAscending)

	case taprpc.SortDirection_SORT_DIRECTION_DESC:
		filters.SortDirection = fn.Some(tapdb.SortDescending)
	}

	if req.ScriptKey != nil {
		scriptKey, err := rpcutils.UnmarshalScriptKey(req.ScriptKey)
		if err != nil {
			return nil, fmt.Errorf("unable to decode script key: "+
				"%w", err)
		}

		filters.ScriptKey = scriptKey
	}

	if req.AnchorOutpoint != nil {
		op, err := rpcutils.UnmarshalOutPoint(req.AnchorOutpoint)
		if err != nil {
			return nil, fmt.Errorf("unmarshalling outpoint: %w",
				err)
		}

		filters.AnchorPoint = &op
	}

	scriptKeyType, includeSpent, err := rpcutils.ParseScriptKeyTypeQuery(
		req.ScriptKeyType,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to parse script key type "+
			"query: %w", err)
	}
	filters.ScriptKeyType = scriptKeyType

	// Filter unconfirmed mints at the SQL level: when not including
	// unconfirmed mints, require a minimum anchor height of 1 so that
	// assets with block_height=0 are excluded from the query results.
	if !req.IncludeUnconfirmedMints {
		filters.MinAnchorHeight = 1
	}

	rpcAssets, err := r.fetchRpcAssets(
		ctx, req.WithWitness, req.IncludeSpent || includeSpent,
		req.IncludeLeased, filters,
	)
	if err != nil {
		return nil, err
	}

	// Count unconfirmed mints via a dedicated query so the count is
	// accurate regardless of pagination parameters.
	unconfirmedMints, err := r.cfg.AssetStore.CountUnconfirmedAssets(
		ctx, req.IncludeSpent || includeSpent, scriptKeyType,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to count unconfirmed "+
			"assets: %w", err)
	}

	// We will also report the number of unconfirmed transfers. This is
	// useful for clients as unconfirmed asset coins are not included in the
	// asset list.
	outboundParcels, err := r.cfg.AssetStore.QueryParcels(ctx, nil, true)
	if err != nil {
		return nil, fmt.Errorf("unable to query for unconfirmed "+
			"outgoing parcels: %w", err)
	}

	return &taprpc.ListAssetResponse{
		Assets:               rpcAssets,
		UnconfirmedTransfers: uint64(len(outboundParcels)),
		UnconfirmedMints:     unconfirmedMints,
	}, nil
}

// FetchAsset fetches asset(s) by asset ID or group key, with optional filters.
func (r *RPCServer) FetchAsset(ctx context.Context,
	req *taprpc.FetchAssetRequest) (*taprpc.FetchAssetResponse, error) {

	if req.AssetSpecifier == nil {
		return nil, fmt.Errorf("asset_specifier must be set")
	}

	// Parse the asset specifier from the request.
	assetID, groupKey, err := parseAssetSpecifier(
		req.AssetSpecifier.GetAssetId(),
		req.AssetSpecifier.GetAssetIdStr(),
		req.AssetSpecifier.GetGroupKey(),
		req.AssetSpecifier.GetGroupKeyStr(),
	)
	if err != nil {
		return nil, fmt.Errorf("error parsing asset specifier: %w",
			err)
	}

	// Build the asset specifier from the parsed values.
	spec, err := asset.NewSpecifier(assetID, groupKey, nil, true)
	if err != nil {
		return nil, fmt.Errorf("error creating asset specifier: %w",
			err)
	}

	constraints := tapfreighter.CommitmentConstraints{
		AssetSpecifier: spec,
	}

	filters := &tapdb.AssetQueryFilters{
		CommitmentConstraints: constraints,
	}

	// Parse script key type filter.
	scriptKeyType, includeSpent, err := rpcutils.ParseScriptKeyTypeQuery(
		req.ScriptKeyType,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to parse script key type "+
			"query: %w", err)
	}
	filters.ScriptKeyType = scriptKeyType

	// Filter unconfirmed mints at the SQL level.
	if !req.IncludeUnconfirmedMints {
		filters.MinAnchorHeight = 1
	}

	rpcAssets, err := r.fetchRpcAssets(
		ctx, req.WithWitness, req.IncludeSpent || includeSpent,
		req.IncludeLeased, filters,
	)
	if err != nil {
		return nil, err
	}

	return &taprpc.FetchAssetResponse{
		Assets: rpcAssets,
	}, nil
}

func (r *RPCServer) fetchRpcAssets(ctx context.Context, withWitness,
	includeSpent, includeLeased bool,
	queryFilters *tapdb.AssetQueryFilters) ([]*taprpc.Asset, error) {

	assets, err := r.cfg.AssetStore.FetchAllAssets(
		ctx, includeSpent, includeLeased, queryFilters,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to read chain assets: %w", err)
	}

	rpcAssets := make([]*taprpc.Asset, len(assets))
	for i, a := range assets {
		if a == nil {
			return nil, fmt.Errorf("nil asset at index %d", i)
		}

		rpcAssets[i], err = r.MarshalChainAsset(
			ctx, *a, nil, withWitness, r.cfg.AddrBook,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to marshal asset: %w",
				err)
		}
	}

	return rpcAssets, nil
}

// MarshalChainAsset marshals the given chain asset into an RPC asset.
func (r *RPCServer) MarshalChainAsset(ctx context.Context, a asset.ChainAsset,
	meta *proof.MetaReveal, withWitness bool,
	keyRing rpcutils.KeyLookup) (*taprpc.Asset, error) {

	var (
		decDisplay fn.Option[uint32]
		err        error
	)

	// If the asset metadata is provided, we don't need to look it up from
	// the database when decoding a decimal display value.
	switch {
	case meta != nil:
		decDisplay, err = meta.DecDisplayOption()
	default:
		decDisplay, err = r.cfg.AddrBook.DecDisplayForAssetID(
			ctx, a.ID(),
		)
	}
	if err != nil {
		return nil, err
	}

	// Ensure the block timestamp is set if a block height is set.
	if a.AnchorBlockTimestamp == 0 && a.AnchorBlockHeight > 0 {
		timestamp, err := r.cfg.ChainBridge.GetBlockTimestamp(
			ctx, a.AnchorBlockHeight,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to fetch block header "+
				"timestamp: %w", err)
		}

		a.AnchorBlockTimestamp = timestamp
	}

	return rpcutils.MarshalChainAsset(
		ctx, a, decDisplay, withWitness, keyRing,
	)
}

func (r *RPCServer) listBalancesByAsset(ctx context.Context,
	assetID *asset.ID, includeLeased bool,
	skt fn.Option[asset.ScriptKeyType]) (*taprpc.ListBalancesResponse,
	error) {

	balances, err := r.cfg.AssetStore.QueryBalancesByAsset(
		ctx, assetID, includeLeased, skt,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to list balances: %w", err)
	}

	resp := &taprpc.ListBalancesResponse{
		AssetBalances: make(
			map[string]*taprpc.AssetBalance, len(balances),
		),
	}

	for _, balance := range balances {
		assetIDStr := hex.EncodeToString(balance.ID[:])

		resp.AssetBalances[assetIDStr] = &taprpc.AssetBalance{
			AssetGenesis: &taprpc.GenesisInfo{
				GenesisPoint: balance.GenesisPoint.String(),
				AssetType:    taprpc.AssetType(balance.Type),
				Name:         balance.Tag,
				MetaHash:     balance.MetaHash[:],
				AssetId:      balance.ID[:],
			},
			GroupKey: balance.GroupKey,
			Balance:  balance.Balance,
		}
	}

	// We will also report the number of unconfirmed transfers. This is
	// useful for clients as unconfirmed asset coins are not included in the
	// balance list.
	outboundParcels, err := r.cfg.AssetStore.QueryParcels(ctx, nil, true)
	if err != nil {
		return nil, fmt.Errorf("unable to query for unconfirmed "+
			"outgoing parcels: %w", err)
	}
	resp.UnconfirmedTransfers = uint64(len(outboundParcels))

	return resp, nil
}

func (r *RPCServer) listBalancesByGroupKey(ctx context.Context,
	groupKey *btcec.PublicKey, includeLeased bool,
	skt fn.Option[asset.ScriptKeyType]) (*taprpc.ListBalancesResponse,
	error) {

	balances, err := r.cfg.AssetStore.QueryAssetBalancesByGroup(
		ctx, groupKey, includeLeased, skt,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to list balances: %w", err)
	}

	resp := &taprpc.ListBalancesResponse{
		AssetGroupBalances: make(
			map[string]*taprpc.AssetGroupBalance, len(balances),
		),
	}

	for _, balance := range balances {
		balance := balance

		var groupKey []byte
		if balance.GroupKey != nil {
			groupKey = balance.GroupKey.SerializeCompressed()
		}

		groupKeyString := hex.EncodeToString(groupKey)
		groupBalance := &taprpc.AssetGroupBalance{
			GroupKey: groupKey,
			Balance:  balance.Balance,
		}

		// Add the genesis info and decimal display of the group's
		// representative issuance, if one was found.
		gen := balance.Genesis.UnwrapToPtr()
		if gen == nil {
			resp.AssetGroupBalances[groupKeyString] = groupBalance
			continue
		}

		groupBalance.AssetGenesis = rpcutils.MarshalGenesisInfo(
			gen, gen.Type,
		)

		// Fetch the decimal display for this asset ID. We only consult
		// the local store, as listing balances must never block on, or
		// fail because of, a federation sync.
		decDisplay, err := r.cfg.AddrBook.LocalDecDisplayForAssetID(
			ctx, gen.ID(),
		)
		switch {
		case errors.Is(err, address.ErrAssetMetaNotFound):
			// The asset's meta isn't known locally, so we leave
			// DecimalDisplay unset.

		case err != nil:
			return nil, fmt.Errorf("unable to fetch decimal "+
				"display for asset %v: %w", gen.ID(), err)

		default:
			groupBalance.DecimalDisplay = fn.MapOptionZ(
				decDisplay,
				func(d uint32) *taprpc.DecimalDisplay {
					return &taprpc.DecimalDisplay{
						DecimalDisplay: d,
					}
				},
			)
		}

		resp.AssetGroupBalances[groupKeyString] = groupBalance
	}

	// We will also report the number of unconfirmed transfers. This is
	// useful for clients as unconfirmed asset coins are not included in the
	// balance list.
	outboundParcels, err := r.cfg.AssetStore.QueryParcels(ctx, nil, true)
	if err != nil {
		return nil, fmt.Errorf("unable to query for unconfirmed "+
			"outgoing parcels: %w", err)
	}
	resp.UnconfirmedTransfers = uint64(len(outboundParcels))

	return resp, nil
}

// ListUtxos lists the UTXOs managed by the target daemon, and the assets they
// hold.
func (r *RPCServer) ListUtxos(ctx context.Context,
	req *taprpc.ListUtxosRequest) (*taprpc.ListUtxosResponse, error) {

	scriptKeyType, includeSpent, err := rpcutils.ParseScriptKeyTypeQuery(
		req.ScriptKeyType,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to parse script key type "+
			"query: %w", err)
	}

	filters := &tapdb.AssetQueryFilters{
		CommitmentConstraints: tapfreighter.CommitmentConstraints{
			ScriptKeyType: scriptKeyType,
		},
	}

	rpcAssets, err := r.fetchRpcAssets(
		ctx, false, includeSpent, req.IncludeLeased, filters,
	)
	if err != nil {
		return nil, err
	}

	managedUtxos, err := r.cfg.AssetStore.FetchManagedUTXOs(ctx)
	if err != nil {
		return nil, err
	}

	utxos := make(map[string]*taprpc.ManagedUtxo)
	for _, u := range managedUtxos {
		internalKey := u.InternalKey.PubKey.SerializeCompressed()
		utxos[u.OutPoint.String()] = &taprpc.ManagedUtxo{
			OutPoint:         u.OutPoint.String(),
			AmtSat:           int64(u.OutputValue),
			InternalKey:      internalKey,
			TaprootAssetRoot: u.TaprootAssetRoot,
			MerkleRoot:       u.MerkleRoot,
			LeaseOwner:       u.LeaseOwner[:],
			LeaseExpiryUnix:  u.LeaseExpiry.Unix(),
		}
	}

	// Populate the assets managed by each UTXO.
	for _, a := range rpcAssets {
		op := a.ChainAnchor.AnchorOutpoint
		utxo, ok := utxos[op]
		if !ok {
			return nil, fmt.Errorf("unable to find utxo %s for "+
				"asset_id=%x", op, a.AssetGenesis.AssetId)
		}

		utxo.Assets = append(utxo.Assets, a)
		utxos[op] = utxo
	}

	// As a final pass, we'll prune out any UTXOs that don't have any
	// assets, as these may be in the DB just for record keeping.
	for _, utxo := range utxos {
		if len(utxo.Assets) == 0 {
			delete(utxos, utxo.OutPoint)
		}
	}

	return &taprpc.ListUtxosResponse{
		ManagedUtxos: utxos,
	}, nil
}

// ListGroups lists known groups and the assets held in each group.
func (r *RPCServer) ListGroups(ctx context.Context,
	_ *taprpc.ListGroupsRequest) (*taprpc.ListGroupsResponse, error) {

	readableAssets, err := r.cfg.AssetStore.FetchGroupedAssets(ctx)
	if err != nil {
		return nil, err
	}

	groupsWithAssets := make(map[string]*taprpc.GroupedAssets)

	// Populate the map of group keys to assets in that group.
	for _, a := range readableAssets {
		groupKey := hex.EncodeToString(a.GroupKey.SerializeCompressed())

		assetVersion, err := rpcutils.MarshalAssetVersion(
			a.Version,
		)
		if err != nil {
			return nil, err
		}

		rpcAsset := &taprpc.AssetHumanReadable{
			Id:               a.ID[:],
			Version:          assetVersion,
			Amount:           a.Amount,
			LockTime:         int32(a.LockTime),
			RelativeLockTime: int32(a.RelativeLockTime),
			Tag:              a.Tag,
			MetaHash:         a.MetaHash[:],
			Type:             taprpc.AssetType(a.Type),
		}

		_, ok := groupsWithAssets[groupKey]
		if !ok {
			groupsWithAssets[groupKey] = &taprpc.GroupedAssets{
				Assets: []*taprpc.AssetHumanReadable{},
			}
		}

		groupsWithAssets[groupKey].Assets = append(
			groupsWithAssets[groupKey].Assets, rpcAsset,
		)
	}

	return &taprpc.ListGroupsResponse{Groups: groupsWithAssets}, nil
}

// ListBalances lists the asset balances owned by the daemon.
func (r *RPCServer) ListBalances(ctx context.Context,
	req *taprpc.ListBalancesRequest) (*taprpc.ListBalancesResponse, error) {

	scriptKeyType, _, err := rpcutils.ParseScriptKeyTypeQuery(
		req.ScriptKeyType,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to parse script key type "+
			"query: %w", err)
	}

	switch groupBy := req.GroupBy.(type) {
	case *taprpc.ListBalancesRequest_AssetId:
		if !groupBy.AssetId {
			return nil, fmt.Errorf("invalid group_by")
		}

		var assetID *asset.ID
		if len(req.AssetFilter) != 0 {
			assetID = &asset.ID{}
			if len(req.AssetFilter) != len(assetID) {
				return nil, fmt.Errorf("invalid asset filter")
			}

			copy(assetID[:], req.AssetFilter)
		}

		return r.listBalancesByAsset(
			ctx, assetID, req.IncludeLeased, scriptKeyType,
		)

	case *taprpc.ListBalancesRequest_GroupKey:
		if !groupBy.GroupKey {
			return nil, fmt.Errorf("invalid group_by")
		}

		var groupKey *btcec.PublicKey
		if len(req.GroupKeyFilter) != 0 {
			var err error
			groupKey, err = btcec.ParsePubKey(req.GroupKeyFilter)
			if err != nil {
				return nil, fmt.Errorf("invalid group key "+
					"filter: %w", err)
			}
		}

		return r.listBalancesByGroupKey(
			ctx, groupKey, req.IncludeLeased, scriptKeyType,
		)

	default:
		return nil, fmt.Errorf("invalid group_by")
	}
}

// ListTransfers returns a list of all asset transfers managed by this daemon.
// This includes both confirmed and unconfirmed transfers.
func (r *RPCServer) ListTransfers(ctx context.Context,
	req *taprpc.ListTransfersRequest) (*taprpc.ListTransfersResponse,
	error) {

	// Unmarshal the anchor tx hash if one was provided.
	var (
		anchorTxHash *chainhash.Hash
		err          error
	)

	if len(req.AnchorTxid) != 0 {
		anchorTxHash, err = chainhash.NewHashFromStr(req.AnchorTxid)
		if err != nil {
			return nil, fmt.Errorf("invalid anchor tx hash: %w",
				err)
		}
	}

	parcels, err := r.cfg.AssetStore.QueryParcels(ctx, anchorTxHash, false)
	if err != nil {
		return nil, fmt.Errorf("failed to query parcels: %w", err)
	}

	resp := &taprpc.ListTransfersResponse{
		Transfers: make([]*taprpc.AssetTransfer, len(parcels)),
	}

	resolver := newTransferAssetInfoResolver(ctx, r.cfg.TapAddrBook)
	for idx := range parcels {
		resp.Transfers[idx], err = marshalOutboundParcel(
			parcels[idx], resolver,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal parcel: %w",
				err)
		}
	}

	return resp, nil
}

const (
	// defaultAnchoringPageSize is the ListAnchorings page size used
	// when the request leaves the limit unset.
	defaultAnchoringPageSize = 100

	// maxAnchoringPageSize caps the ListAnchorings page size. The
	// anchoring table is never pruned, so the listing is always
	// paged rather than offered unbounded.
	maxAnchoringPageSize = 1000
)

// ListAnchorings lists one page of the re-org watcher's speculative
// anchorings: everything the daemon has staked on chain outcomes, the
// phase the chain has assigned to each stake, and the delivery state
// of the owning subsystem. Filters and page bounds are applied by the
// registry query itself.
func (r *RPCServer) ListAnchorings(ctx context.Context,
	req *taprpc.ListAnchoringsRequest) (*taprpc.ListAnchoringsResponse,
	error) {

	if r.cfg.AnchoringRegistry == nil {
		return nil, fmt.Errorf("anchoring registry not available")
	}

	query := tapdb.AnchoringQuery{
		Site:      req.Site,
		StuckOnly: req.StuckOnly,
		Limit:     defaultAnchoringPageSize,
		Offset:    req.Offset,
	}
	switch {
	case req.Limit < 0 || req.Offset < 0:
		return nil, fmt.Errorf("limit and offset must not be " +
			"negative")

	case req.Limit > maxAnchoringPageSize:
		return nil, fmt.Errorf("limit %d exceeds the maximum "+
			"page size %d", req.Limit, maxAnchoringPageSize)

	case req.Limit > 0:
		query.Limit = req.Limit
	}
	if req.Phase != "" {
		code, err := tapreorg.PhaseCodeFromName(req.Phase)
		if err != nil {
			return nil, err
		}
		query.Phase = fn.Some(code)
	}

	anchorings, err := r.cfg.AnchoringRegistry.QueryAnchorings(
		ctx, query,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to list anchorings: %w", err)
	}

	resp := &taprpc.ListAnchoringsResponse{}
	for _, anchoring := range anchorings {
		resp.Anchorings = append(
			resp.Anchorings, marshalAnchoring(anchoring),
		)
	}

	return resp, nil
}

// marshalAnchoring renders an anchoring summary for the RPC surface.
// The phase fields carry the stable phase names — the same vocabulary
// the request's phase filter takes — with the evidence renderings in
// the detail fields alongside.
func marshalAnchoring(summary tapdb.AnchoringSummary) *taprpc.Anchoring {
	// The error column also holds transient text while delivery
	// retries below the stuck threshold; it surfaces as the stuck
	// reason only once the flag is set.
	var stuckReason string
	if summary.Stuck {
		stuckReason = summary.LastDeliveryError
	}

	return &taprpc.Anchoring{
		Id:                   int64(summary.ID),
		Site:                 string(summary.Site),
		Phase:                summary.Phase.String(),
		PhaseDetail:          summary.PhaseDetail,
		DeliveredPhase:       summary.Delivered.String(),
		DeliveredPhaseDetail: summary.DeliveredDetail,
		Threshold:            summary.Threshold,
		CreatedHeight:        summary.CreatedHeight,
		Stuck:                summary.Stuck,
		StuckReason:          stuckReason,
		DeliveryAttempts:     summary.DeliveryAttempts,
		WitnessTxid:          summary.WitnessTxid,
		NumCandidates:        summary.NumCandidates,
		LastDeliveryError:    summary.LastDeliveryError,
		TerminalAt:           summary.TerminalAt,
		MatchKey:             summary.MatchKey,
	}
}

// QueryAddrs queries the set of Taproot Asset addresses stored in the database.
func (r *RPCServer) QueryAddrs(ctx context.Context,
	req *taprpc.QueryAddrRequest) (*taprpc.QueryAddrResponse, error) {

	query := address.QueryParams{
		Limit:  req.Limit,
		Offset: req.Offset,
	}

	// The unix time of 0 (1970-01-01) is not the same as an empty Time
	// struct (0000-00-00). For our query to succeed, we need to set the
	// time values the way the address book expects them.
	if req.CreatedBefore > 0 {
		query.CreatedBefore = time.Unix(req.CreatedBefore, 0)
	}
	if req.CreatedAfter > 0 {
		query.CreatedAfter = time.Unix(req.CreatedAfter, 0)
	}

	rpcsLog.Debugf("[QueryAddrs]: addr query params: %v",
		spew.Sdump(query))

	dbAddrs, err := r.cfg.AddrBook.ListAddrs(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("unable to query addrs: %w", err)
	}

	addrs := make([]*taprpc.Addr, len(dbAddrs))
	for i, dbAddr := range dbAddrs {
		// TODO(roasbeef): just stop storing the hrp in the addr?
		dbAddr.ChainParams = &r.cfg.ChainParams

		addrs[i], err = marshalAddr(dbAddr.Tap, r.cfg.TapAddrBook)
		if err != nil {
			return nil, fmt.Errorf("unable to marshal addr: %w",
				err)
		}
	}

	rpcsLog.Debugf("[QueryAddrs]: returning %v addrs", len(addrs))

	return &taprpc.QueryAddrResponse{
		Addrs: addrs,
	}, nil
}

// NewAddr makes a new address from the set of request params.
func (r *RPCServer) NewAddr(ctx context.Context,
	req *taprpc.NewAddrRequest) (*taprpc.Addr, error) {

	rpcsLog.TraceS(ctx, "[NewAddr]: Called", "req", spew.Sdump(req))

	// Parse the proof courier address if one was provided, otherwise use
	// the default specified in the config.
	courierAddr := r.cfg.DefaultProofCourierAddr
	if req.ProofCourierAddr != "" {
		var err error
		courierAddr, err = proof.ParseCourierAddress(
			req.ProofCourierAddr,
		)
		if err != nil {
			return nil, fmt.Errorf("invalid proof courier "+
				"address: %w", err)
		}
	}

	// Check that the proof courier address is set. This should never
	// happen, but we check anyway to avoid panics (possibly caused by
	// future erroneous config changes).
	if courierAddr == nil {
		return nil, fmt.Errorf("no proof courier address provided")
	}

	assetID, groupKey, err := parseAssetSpecifier(
		req.AssetId, "", req.GroupKey, "",
	)
	if err != nil {
		return nil, fmt.Errorf("unable to parse asset specifier: %w",
			err)
	}
	specifier, err := asset.NewSpecifier(assetID, groupKey, nil, true)
	if err != nil {
		return nil, fmt.Errorf("unable to create asset specifier: %w",
			err)
	}

	// Sanity check early to ensure that the asset is known.
	_, err = r.cfg.AddrBook.QueryAssetInfo(ctx, specifier)
	if err != nil {
		return nil, fmt.Errorf("unable to find asset or group: %w", err)
	}

	err = r.checkBalanceOverflow(ctx, assetID, groupKey, req.Amt)
	if err != nil {
		return nil, err
	}

	// Was there a tapscript sibling preimage specified? If so, decode it
	// and check that it is not a Taproot Asset Commitment.
	tapscriptSibling, _, err := commitment.MaybeDecodeTapscriptPreimage(
		req.TapscriptSibling,
	)
	if err != nil {
		return nil, fmt.Errorf("invalid tapscript sibling: %w", err)
	}

	assetVersion, err := rpcutils.UnmarshalAssetVersion(req.AssetVersion)
	if err != nil {
		return nil, err
	}

	addrVersion, err := address.UnmarshalVersion(req.AddressVersion)
	if err != nil {
		return nil, err
	}

	// If the user didn't specify a specific address version but is using
	// a group key, we default to version 2.
	if req.AddressVersion == taprpc.AddrVersion_ADDR_VERSION_UNSPECIFIED &&
		specifier.HasGroupPubKey() {

		addrVersion = address.V2
	}

	rpcsLog.Infof("[NewAddr]: Making new addr: specifier=%s, amt=%v, "+
		"courier=%v, addr_version=%v, asset_version=%v", &specifier,
		req.Amt, courierAddr, addrVersion, assetVersion)

	// Addresses with version 2 must use the new auth mailbox proof courier
	// type.
	switch {
	case addrVersion == address.V2 &&
		courierAddr.Scheme == proof.UniverseRpcCourierType:

		// We assume that any proof courier running an RPC universe
		// server will upgrade soon to support the new auth mailbox
		// courier type, so we bump the protocol/scheme to the combined
		// one.
		courierAddr.Scheme = proof.AuthMailboxUniRpcCourierType

	case addrVersion == address.V2 &&
		courierAddr.Scheme == proof.AuthMailboxUniRpcCourierType:

		// Great, nothing to do here, this is the courier type we want.

	case addrVersion == address.V2 &&
		courierAddr.Scheme == proof.HashmailCourierType:

		return nil, fmt.Errorf("%w: address version %d must use the "+
			"'%s' proof courier type",
			address.ErrInvalidProofCourierAddr, addrVersion,
			proof.AuthMailboxUniRpcCourierType)
	}

	// A pinned certificate or a verification exception for the courier
	// host is part of this node's TLS policy only.
	if r.cfg.UniverseTLS.HostScoped(courierAddr.Host) {
		rpcsLog.WarnS(ctx, "Proof courier host has a pinned "+
			"certificate or a TLS verification exception on this "+
			"node; senders without matching TLS configuration "+
			"cannot verify the courier", nil,
			"courier_addr", courierAddr.String())
	}

	// If the courier is an (auth mailbox) universe RPC type we will check
	// that we can connect to it.
	connCheckScheme := courierAddr.Scheme == proof.UniverseRpcCourierType ||
		courierAddr.Scheme == proof.AuthMailboxUniRpcCourierType
	if !req.SkipProofCourierConnCheck && connCheckScheme {
		rpcsLog.DebugS(ctx, "Checking connection to universe server "+
			"RPC", "courier_addr", courierAddr.String())

		err := proof.CheckUniverseRpcCourierConnection(
			ctx, proofCourierCheckTimeout, r.cfg.UniverseTLS,
			courierAddr,
		)
		if err != nil {
			return nil, fmt.Errorf("connection check failed for "+
				"universe server RPC proof courier: %w", err)
		}
	}

	// Subscribe to the custodian to ensure we receive notifications when
	// the address import is complete. We register the subscriber before
	// creating the address to avoid racing the event emission.
	importSub := fn.NewEventReceiver[fn.Event](fn.DefaultQueueSize)
	defer importSub.Stop()

	var subRegistered bool
	defer func() {
		if !subRegistered {
			return
		}

		err := r.cfg.AssetCustodian.RemoveSubscriber(importSub)
		if err != nil {
			rpcsLog.Errorf("Error unsubscribing address import "+
				"subscriber: %v", err)
		}
	}()

	err = r.cfg.AssetCustodian.RegisterSubscriber(
		importSub, false, time.Time{},
	)
	if err != nil {
		return nil, fmt.Errorf("unable to register custodian "+
			"subscriber: %w", err)
	}
	subRegistered = true

	var addr *address.AddrWithKeyInfo
	switch {
	// No key was specified, we'll let the address book derive them.
	case req.ScriptKey == nil && req.InternalKey == nil:
		// Now that we have all the params, we'll try to add a new
		// address to the addr book.
		addr, err = r.cfg.AddrBook.NewAddress(
			ctx, addrVersion, specifier, req.Amt, tapscriptSibling,
			*courierAddr, address.WithAssetVersion(assetVersion),
		)
		if err != nil {
			return nil, fmt.Errorf("unable to make new addr: %w",
				err)
		}

	// Only the script key was specified.
	case req.ScriptKey != nil && req.InternalKey == nil:
		return nil, fmt.Errorf("internal key must also be specified " +
			"if script key is specified")

	// Only the internal key was specified.
	case req.ScriptKey == nil && req.InternalKey != nil:
		return nil, fmt.Errorf("script key must also be specified " +
			"if internal key is specified")

	// Both the script and internal keys were specified.
	default:
		scriptKey, err := rpcutils.UnmarshalScriptKey(req.ScriptKey)
		if err != nil {
			return nil, fmt.Errorf("unable to decode script key: "+
				"%w", err)
		}

		// If a script key was specified, it needs to contain the full
		// key descriptor.
		if scriptKey.TweakedScriptKey == nil {
			return nil, fmt.Errorf("script key must contain the " +
				"full tweaked key descriptor")
		}

		rpcsLog.Debugf("Decoded script key %x (internal %x, tweak %x)",
			scriptKey.PubKey.SerializeCompressed(),
			scriptKey.RawKey.PubKey.SerializeCompressed(),
			scriptKey.Tweak[:])

		internalKey, err := rpcutils.UnmarshalKeyDescriptor(
			req.InternalKey,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to decode internal "+
				"key: %w", err)
		}

		// Now that we have all the params, we'll try to add a new
		// address to the addr book.
		addr, err = r.cfg.AddrBook.NewAddressWithKeys(
			ctx, addrVersion, specifier, req.Amt, *scriptKey,
			internalKey, tapscriptSibling, *courierAddr,
			address.WithAssetVersion(assetVersion),
		)
		if err != nil {
			return nil, fmt.Errorf("unable to make new addr with "+
				"keys: %w", err)
		}
	}

	addrStr, err := addr.EncodeAddress()
	if err != nil {
		return nil, fmt.Errorf("encode addr: %w", err)
	}

	waitCtx, waitCancel := context.WithTimeout(ctx, addrImportTimeout)
	defer waitCancel()
	status, err := tapcustody.WaitForAddrImport(waitCtx, importSub, addrStr)
	if err != nil {
		return nil, fmt.Errorf("waiting for addr import: %w", err)
	}

	switch status {
	// The custodian imported the address successfully; continue.
	case tapcustody.AddrImportStatusSuccess:

	// We timed out or were canceled; the import outcome is unknown.
	case tapcustody.AddrImportStatusUndefined:
		return nil, fmt.Errorf("address import status unknown, " +
			"check logs")

	// An error event was seen; it is already wrapped above.
	case tapcustody.AddrImportStatusError:
		return nil, fmt.Errorf("address import failed")
	}

	// With our addr obtained, we'll marshal it as an RPC message then send
	// off the response.
	rpcAddr, err := marshalAddr(addr.Tap, r.cfg.TapAddrBook)
	if err != nil {
		return nil, fmt.Errorf("unable to marshal addr: %w", err)
	}

	return rpcAddr, nil
}

// DecodeAddr decode a Taproot Asset address into a partial asset message that
// represents the asset it wants to receive.
func (r *RPCServer) DecodeAddr(_ context.Context,
	req *taprpc.DecodeAddrRequest) (*taprpc.Addr, error) {

	if len(req.Addr) == 0 {
		return nil, status.Error(codes.InvalidArgument,
			"must specify an addr")
	}

	addr, err := address.DecodeAddress(req.Addr, &r.cfg.ChainParams)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument,
			"unable to decode addr: %v", err)
	}

	rpcAddr, err := marshalAddr(addr, r.cfg.TapAddrBook)
	if err != nil {
		return nil, fmt.Errorf("unable to marshal addr: %w", err)
	}

	return rpcAddr, nil
}

// VerifyProof attempts to verify a given proof file that claims to be anchored
// at the specified genesis point.
func (r *RPCServer) VerifyProof(ctx context.Context,
	req *taprpc.ProofFile) (*taprpc.VerifyProofResponse, error) {

	if !proof.IsProofFile(req.RawProofFile) {
		return nil, fmt.Errorf("invalid raw proof, expect file, not " +
			"single encoded mint or transition proof")
	}

	if err := proof.CheckMaxFileSize(req.RawProofFile); err != nil {
		return nil, fmt.Errorf("invalid proof file: %w", err)
	}

	proofFile, err := proof.DecodeFile(req.RawProofFile)
	if err != nil {
		return nil, fmt.Errorf("unable to decode proof file: %w", err)
	}

	_, err = proofFile.Verify(ctx, r.ProofVerifierCtx(ctx))
	if err != nil {
		// We don't want to fail the RPC request because of a proof
		// verification error, but we do want to log it for easier
		// debugging. The decoded proof is only returned for valid
		// proof files, so we can respond right away. Decoding the
		// last proof here could itself fail (for example when the
		// asset is entirely unknown to this node) and would turn an
		// already-classified invalid proof into an RPC failure.
		rpcsLog.Errorf("Proof verification failed with err: %v", err)

		return &taprpc.VerifyProofResponse{
			Valid: false,
		}, nil
	}

	p, err := proofFile.LastProof()
	if err != nil {
		return nil, err
	}
	decodedProof, err := r.marshalProof(ctx, p, false, false)
	if err != nil {
		return nil, fmt.Errorf("unable to marshal proof: %w", err)
	}

	decodedProof.ProofAtDepth = 0
	decodedProof.NumberOfProofs = uint32(proofFile.NumProofs())

	return &taprpc.VerifyProofResponse{
		Valid:        true,
		DecodedProof: decodedProof,
	}, nil
}

// DecodeProof attempts to decode a given proof file that claims to be anchored
// at the specified genesis point.
func (r *RPCServer) DecodeProof(ctx context.Context,
	req *taprpc.DecodeProofRequest) (*taprpc.DecodeProofResponse, error) {

	var rpcProof *taprpc.DecodedProof
	switch {
	case proof.IsSingleProof(req.RawProof):
		p, err := proof.Decode(req.RawProof)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument,
				"unable to decode proof: %v", err)
		}

		rpcProof, err = r.marshalProof(
			ctx, p, req.WithPrevWitnesses, req.WithMetaReveal,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to marshal proof: %w",
				err)
		}

		rpcProof.NumberOfProofs = 1

	case proof.IsProofFile(req.RawProof):
		if err := proof.CheckMaxFileSize(req.RawProof); err != nil {
			return nil, status.Errorf(codes.InvalidArgument,
				"invalid proof file: %v", err)
		}

		proofFile, err := proof.DecodeFile(req.RawProof)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument,
				"unable to decode proof file: %v", err)
		}

		latestProofIndex := uint32(proofFile.NumProofs() - 1)
		if req.ProofAtDepth > latestProofIndex {
			return nil, status.Errorf(codes.InvalidArgument,
				"invalid depth %d is greater than latest "+
					"proof index of %d", req.ProofAtDepth,
				latestProofIndex)
		}

		// Default to latest proof.
		index := latestProofIndex - req.ProofAtDepth
		p, err := proofFile.ProofAt(index)
		if err != nil {
			return nil, err
		}

		rpcProof, err = r.marshalProof(
			ctx, p, req.WithPrevWitnesses,
			req.WithMetaReveal,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to marshal proof: %w",
				err)
		}

		rpcProof.ProofAtDepth = req.ProofAtDepth
		rpcProof.NumberOfProofs = uint32(proofFile.NumProofs())

	default:
		return nil, status.Error(codes.InvalidArgument,
			"invalid raw proof, could not identify decoding format")
	}

	return &taprpc.DecodeProofResponse{
		DecodedProof: rpcProof,
	}, nil
}

// UnpackProofFile unpacks a proof file into a list of the individual raw
// proofs in the proof chain.
func (r *RPCServer) UnpackProofFile(_ context.Context,
	req *taprpc.UnpackProofFileRequest) (*taprpc.UnpackProofFileResponse,
	error) {

	blob := proof.Blob(req.RawProofFile)
	file, err := blob.AsFile()
	if err != nil {
		return nil, fmt.Errorf("unable to decode proof file: %w", err)
	}

	proofBlobs := make([][]byte, file.NumProofs())
	for i := 0; i < file.NumProofs(); i++ {
		proofBlobs[i], err = file.RawProofAt(uint32(i))
		if err != nil {
			return nil, fmt.Errorf("unable to extract proof: %w",
				err)
		}
	}

	return &taprpc.UnpackProofFileResponse{
		RawProofs: proofBlobs,
	}, nil
}

// marshalProof turns a transition proof into an RPC DecodedProof.
func (r *RPCServer) marshalProof(ctx context.Context, p *proof.Proof,
	withPrevWitnesses, withMetaReveal bool) (*taprpc.DecodedProof, error) {

	var (
		rpcMeta        *taprpc.AssetMeta
		rpcGenesis     = p.GenesisReveal
		rpcGroupKey    = p.GroupKeyReveal
		txMerkleProof  = p.TxMerkleProof
		inclusionProof = p.InclusionProof
		splitRootProof = p.SplitRootProof
		altLeaves      = p.AltLeaves
	)

	var txMerkleProofBuf bytes.Buffer
	if err := txMerkleProof.Encode(&txMerkleProofBuf); err != nil {
		return nil, fmt.Errorf("unable to encode serialized Bitcoin "+
			"merkle proof: %w", err)
	}

	var inclusionProofBuf bytes.Buffer
	if err := inclusionProof.Encode(&inclusionProofBuf); err != nil {
		return nil, fmt.Errorf("unable to encode inclusion proof: %w",
			err)
	}

	var exclusionProofs [][]byte
	for _, exclusionProof := range p.ExclusionProofs {
		var exclusionProofBuf bytes.Buffer
		err := exclusionProof.Encode(&exclusionProofBuf)
		if err != nil {
			return nil, fmt.Errorf("unable to encode exclusion "+
				"proofs: %w", err)
		}
		exclusionProofs = append(
			exclusionProofs, exclusionProofBuf.Bytes(),
		)
	}

	var splitRootProofBuf bytes.Buffer
	if splitRootProof != nil {
		err := splitRootProof.Encode(&splitRootProofBuf)
		if err != nil {
			return nil, fmt.Errorf("unable to encode split root "+
				"proof: %w", err)
		}
	}

	var altLeavesBuf bytes.Buffer
	if len(altLeaves) > 0 {
		var scratch [8]byte

		err := asset.AltLeavesEncoder(
			&altLeavesBuf, &altLeaves, &scratch,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to encode alt leaves: "+
				"%w", err)
		}
	}

	chainAsset, err := p.ToChainAsset()
	if err != nil {
		return nil, fmt.Errorf("unable to convert proof to chain "+
			"asset: %w", err)
	}

	rpcAsset, err := r.MarshalChainAsset(
		ctx, chainAsset, p.MetaReveal, withPrevWitnesses,
		r.cfg.AddrBook,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to marshal chain asset: %w",
			err)
	}

	if withMetaReveal {
		switch {
		case p.MetaReveal != nil:
			rpcMeta = &taprpc.AssetMeta{
				Data: p.MetaReveal.Data,
				Type: taprpc.AssetMetaType(
					p.MetaReveal.Type,
				),
				MetaHash: fn.ByteSlice(p.MetaReveal.MetaHash()),
			}

		case len(rpcAsset.AssetGenesis.MetaHash) == 0:
			return nil, fmt.Errorf("asset does not contain meta " +
				"data")

		default:
			metaHash := rpcAsset.AssetGenesis.MetaHash
			req := &taprpc.FetchAssetMetaRequest{
				Asset: &taprpc.FetchAssetMetaRequest_MetaHash{
					MetaHash: metaHash,
				},
			}
			resp, err := r.FetchAssetMeta(ctx, req)
			if err != nil {
				return nil, err
			}

			rpcMeta = &taprpc.AssetMeta{
				Data:     resp.Data,
				Type:     resp.Type,
				MetaHash: resp.MetaHash,
			}
		}
	}

	decodedAssetID := p.Asset.ID()
	var genesisReveal *taprpc.GenesisReveal
	if rpcGenesis != nil {
		genesisReveal = &taprpc.GenesisReveal{
			GenesisBaseReveal: &taprpc.GenesisInfo{
				GenesisPoint: rpcGenesis.FirstPrevOut.String(),
				Name:         rpcGenesis.Tag,
				MetaHash:     rpcGenesis.MetaHash[:],
				AssetId:      decodedAssetID[:],
				OutputIndex:  rpcGenesis.OutputIndex,
				AssetType:    taprpc.AssetType(p.Asset.Type),
			},
		}
	}

	var GroupKeyReveal taprpc.GroupKeyReveal
	if rpcGroupKey != nil {
		rawKey := rpcGroupKey.RawKey()
		GroupKeyReveal = taprpc.GroupKeyReveal{
			RawGroupKey:   rawKey[:],
			TapscriptRoot: rpcGroupKey.TapscriptRoot(),
		}
	}

	return &taprpc.DecodedProof{
		Asset:               rpcAsset,
		MetaReveal:          rpcMeta,
		TxMerkleProof:       txMerkleProofBuf.Bytes(),
		InclusionProof:      inclusionProofBuf.Bytes(),
		ExclusionProofs:     exclusionProofs,
		SplitRootProof:      splitRootProofBuf.Bytes(),
		NumAdditionalInputs: uint32(len(p.AdditionalInputs)),
		ChallengeWitness:    p.ChallengeWitness,
		IsBurn:              p.Asset.IsBurn(),
		GenesisReveal:       genesisReveal,
		GroupKeyReveal:      &GroupKeyReveal,
		AltLeaves:           altLeavesBuf.Bytes(),
	}, nil
}

// ExportProof exports the latest raw proof file anchored at the specified
// script_key.
func (r *RPCServer) ExportProof(ctx context.Context,
	req *taprpc.ExportProofRequest) (*taprpc.ProofFile, error) {

	if len(req.ScriptKey) == 0 {
		return nil, status.Error(codes.InvalidArgument,
			"a valid script key must be specified")
	}

	scriptKey, err := rpcutils.ParseUserKey(req.ScriptKey)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument,
			"invalid script key: %v", err)
	}

	if len(req.AssetId) != 32 {
		return nil, status.Error(codes.InvalidArgument,
			"asset ID must be 32 bytes")
	}

	var (
		assetID  asset.ID
		outPoint *wire.OutPoint
	)
	copy(assetID[:], req.AssetId)

	// The outpoint is optional when querying for a proof file. But if
	// multiple proofs exist for the same assetID and script key, then an
	// error will be returned and the outpoint needs to be specified to
	// disambiguate.
	if req.Outpoint != nil {
		op, err := rpcutils.UnmarshalOutPoint(req.Outpoint)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument,
				"unmarshalling outpoint: %v", err)
		}

		outPoint = &op
	}

	proofBlob, err := r.cfg.ProofArchive.FetchProof(ctx, proof.Locator{
		AssetID:   &assetID,
		ScriptKey: *scriptKey,
		OutPoint:  outPoint,
	})
	if err != nil {
		return nil, err
	}

	return &taprpc.ProofFile{
		RawProofFile: proofBlob,
	}, nil
}

// ImportProof attempts to import a proof file into the daemon. If successful, a
// new asset will be inserted on disk, spendable using the specified target
// script key, and internal key.
func (r *RPCServer) ImportProof(ctx context.Context,
	req *tapdevrpc.ImportProofRequest) (*tapdevrpc.ImportProofResponse,
	error) {

	// We'll perform some basic input validation before we move forward.
	if len(req.ProofFile) == 0 {
		return nil, fmt.Errorf("proof file must be specified")
	}

	// We need to parse the proof file and extract the last proof, so we can
	// get the locator that is required for storage.
	proofFile, err := proof.DecodeFile(req.ProofFile)
	if err != nil {
		return nil, fmt.Errorf("unable to decode proof file: %w", err)
	}

	lastProof, err := proofFile.LastProof()
	if err != nil {
		return nil, fmt.Errorf("error extracting last proof: %w", err)
	}

	// Import through the custody boundary so the asset and all young
	// transactions in its provenance are staked atomically.
	err = r.cfg.AssetCustodian.StakeReceive(
		ctx, &proof.AnnotatedProof{
			Locator: proof.Locator{
				AssetID:   fn.Ptr(lastProof.Asset.ID()),
				ScriptKey: *lastProof.Asset.ScriptKey.PubKey,
				OutPoint:  fn.Ptr(lastProof.OutPoint()),
			},
			Blob: req.ProofFile,
		},
	)
	if err != nil {
		return nil, err
	}

	return &tapdevrpc.ImportProofResponse{}, nil
}

// AddrReceives lists all receives for incoming asset transfers for addresses
// that were created previously.
func (r *RPCServer) AddrReceives(ctx context.Context,
	req *taprpc.AddrReceivesRequest) (*taprpc.AddrReceivesResponse,
	error) {

	var sqlQuery address.EventQueryParams

	if req.Offset < 0 {
		return nil, fmt.Errorf("offset must be non-negative")
	}
	if req.Limit < 0 {
		return nil, fmt.Errorf("limit must be non-negative")
	}
	if req.Limit > address.MaxEventQueryLimit {
		return nil, fmt.Errorf("limit must be less than %d",
			address.MaxEventQueryLimit)
	}

	sqlQuery.Offset = req.Offset
	sqlQuery.Limit = req.Limit
	sqlQuery.SortDirection = address.DescSortDirection

	switch req.GetDirection() {
	case taprpc.SortDirection_SORT_DIRECTION_DESC:
		sqlQuery.SortDirection = address.DescSortDirection

	case taprpc.SortDirection_SORT_DIRECTION_ASC:
		sqlQuery.SortDirection = address.AscSortDirection

	default:
		return nil, fmt.Errorf("invalid sort direction: %v",
			req.GetDirection())
	}

	if len(req.FilterAddr) > 0 {
		addr, err := address.DecodeAddress(
			req.FilterAddr, &r.cfg.ChainParams,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to decode addr: %w", err)
		}

		// Now that we've decoded the address, we'll check to make sure
		// that we can fetch the genesis for this address. Otherwise,
		// that means we don't know anything about what it should look
		// like on chain (the genesis is required to derive the taproot
		// output key).
		assetGroup, err := r.cfg.TapAddrBook.QueryAssetGroup(
			ctx, addr.Specifier(),
		)
		if err != nil {
			return nil, fmt.Errorf("unknown asset=%x: %w",
				addr.AssetID[:], err)
		}

		rpcsLog.Tracef("Listing receives for group: %v",
			spew.Sdump(assetGroup))

		addr.AttachGenesis(*assetGroup.Genesis)

		taprootOutputKey, err := addr.TaprootOutputKey()
		if err != nil {
			return nil, fmt.Errorf("error deriving Taproot key: %w",
				err)
		}

		sqlQuery.AddrTaprootOutputKey = schnorr.SerializePubKey(
			taprootOutputKey,
		)
	}

	unknownStatus := taprpc.AddrEventStatus_ADDR_EVENT_STATUS_UNKNOWN
	if req.FilterStatus != unknownStatus {
		status, err := unmarshalAddrEventStatus(req.FilterStatus)
		if err != nil {
			return nil, fmt.Errorf("error parsing status: %w", err)
		}

		sqlQuery.StatusFrom = &status
		sqlQuery.StatusTo = &status
	}

	// Add timestamp filtering if specified
	if req.StartTimestamp > 0 {
		startTime := time.Unix(int64(req.StartTimestamp), 0)
		sqlQuery.CreationTimeFrom = &startTime
	}
	if req.EndTimestamp > 0 {
		endTime := time.Unix(int64(req.EndTimestamp), 0)
		sqlQuery.CreationTimeTo = &endTime
	}

	events, err := r.cfg.AddrBook.QueryEvents(ctx, sqlQuery)
	if err != nil {
		return nil, fmt.Errorf("error querying events: %w", err)
	}

	resp := &taprpc.AddrReceivesResponse{
		Events: make([]*taprpc.AddrEvent, len(events)),
	}

	for idx, event := range events {
		resp.Events[idx], err = marshalAddrEvent(
			event, r.cfg.TapAddrBook,
		)
		if err != nil {
			return nil, fmt.Errorf("error marshaling event: %w",
				err)
		}
	}

	return resp, nil
}

// FundVirtualPsbt selects inputs from the available asset commitments to fund
// a virtual transaction matching the template.
func (r *RPCServer) FundVirtualPsbt(ctx context.Context,
	req *wrpc.FundVirtualPsbtRequest) (*wrpc.FundVirtualPsbtResponse,
	error) {

	scriptKeyType, err := unmarshalCoinSelectType(req.CoinSelectType)
	if err != nil {
		return nil, fmt.Errorf("error parsing coin select type: %w",
			err)
	}

	var fundedVPkt *tapfreighter.FundedVPacket
	switch {
	case req.GetPsbt() != nil:
		vPkt, err := tappsbt.NewFromRawBytes(
			bytes.NewReader(req.GetPsbt()), false,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to decode psbt: %w", err)
		}

		// Extract the recipient information from the packet. This
		// basically assembles the asset ID we want to send to and the
		// sum of all output amounts.
		desc, err := tapsend.DescribeRecipients(
			ctx, vPkt, r.cfg.TapAddrBook,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to describe packet "+
				"recipients: %w", err)
		}

		desc.ScriptKeyType = scriptKeyType
		fundedVPkt, err = r.cfg.AssetWallet.FundPacket(ctx, desc, vPkt)
		if err != nil {
			return nil, fmt.Errorf("error funding packet: %w", err)
		}

	case req.GetRaw() != nil:
		var (
			raw     = req.GetRaw()
			prevIDs []asset.PrevID
		)
		for i, input := range raw.Inputs {
			if input.Outpoint == nil {
				// Return an error message which specifically
				// refers to the index which has a corresponding
				// nil outpoint.
				return nil, fmt.Errorf("input at index %d has "+
					"a nil Outpoint", i)
			}

			outPoint, err := rpcutils.UnmarshalOutPoint(
				input.Outpoint,
			)
			if err != nil {
				return nil, fmt.Errorf("unmarshalling "+
					"outpoint: %w", err)
			}

			scriptKey, err := rpcutils.ParseUserKey(input.ScriptKey)
			if err != nil {
				return nil, fmt.Errorf("input at index %d has "+
					"invalid script key: %w", i, err)
			}

			if len(input.Id) != 32 {
				return nil, fmt.Errorf("input at index %d has "+
					"invalid asset ID of %d bytes, must "+
					"be 32 bytes", i, len(input.Id))
			}

			// Decode the input into an asset.PrevID.
			prevID := asset.PrevID{
				OutPoint: outPoint,
				ID:       asset.ID(input.Id),
				ScriptKey: asset.ToSerialized(
					scriptKey,
				),
			}
			prevIDs = append(prevIDs, prevID)
		}

		var rpcAddrs []*taprpc.AddressWithAmount
		switch {
		case len(raw.Recipients) > 0 &&
			len(raw.AddressesWithAmounts) > 0:

			return nil, fmt.Errorf("cannot specify both " +
				"recipients and addresses_with_amounts")

		case len(raw.Recipients) > 0:
			rpcAddrs = fn.Map(
				maps.Keys(raw.Recipients),
				func(a string) *taprpc.AddressWithAmount {
					return &taprpc.AddressWithAmount{
						TapAddr: a,
					}
				},
			)

		case len(raw.AddressesWithAmounts) > 0:
			rpcAddrs = raw.AddressesWithAmounts

		default:
			return nil, fmt.Errorf("at least one addr is " +
				"required, either in the recipients or " +
				"addresses_with_amounts")
		}

		tapAddrs, err := parseAndValidateAddresses(
			rpcAddrs, &r.cfg.ChainParams,
		)
		if err != nil {
			return nil, fmt.Errorf("error parsing addresses: %w",
				err)
		}

		fundedVPkt, err = r.cfg.AssetWallet.FundAddressSend(
			ctx, scriptKeyType, prevIDs, tapAddrs...,
		)
		if err != nil {
			return nil, fmt.Errorf("error funding address send: "+
				"%w", err)
		}

	default:
		return nil, fmt.Errorf("either PSBT or raw template must be " +
			"specified")
	}

	// Extract the passive assets that are needed for the fully RPC driven
	// flow.
	passivePackets, err := r.cfg.AssetWallet.CreatePassiveAssets(
		ctx, fundedVPkt.VPackets, fundedVPkt.InputCommitments,
	)
	if err != nil {
		return nil, fmt.Errorf("error creating passive assets: %w", err)
	}

	// Serialize the active and passive packets into the response now.
	response := &wrpc.FundVirtualPsbtResponse{
		PassiveAssetPsbts: make([][]byte, len(passivePackets)),
		ChangeOutputIndex: 0,
	}
	for idx := range passivePackets {
		response.PassiveAssetPsbts[idx], err = fn.Serialize(
			passivePackets[idx],
		)
		if err != nil {
			return nil, fmt.Errorf("error serializing passive "+
				"packet: %w", err)
		}
	}

	// TODO(guggero): Remove this once we support multiple packets.
	if len(fundedVPkt.VPackets) > 1 {
		return nil, fmt.Errorf("only one packet supported")
	}

	response.FundedPsbt, err = fn.Serialize(fundedVPkt.VPackets[0])
	if err != nil {
		return nil, fmt.Errorf("error serializing packet: %w", err)
	}

	return response, nil
}

// unmarshalCoinSelectType converts an RPC select type into a script key type
// that can be used to select the appropriate inputs.
func unmarshalCoinSelectType(
	coinSelectType wrpc.CoinSelectType) (fn.Option[asset.ScriptKeyType],
	error) {

	switch coinSelectType {
	case wrpc.CoinSelectType_COIN_SELECT_DEFAULT,
		wrpc.CoinSelectType_COIN_SELECT_SCRIPT_TREES_ALLOWED:

		return fn.None[asset.ScriptKeyType](), nil

	case wrpc.CoinSelectType_COIN_SELECT_BIP86_ONLY:
		return fn.Some(asset.ScriptKeyBip86), nil

	default:
		return fn.None[asset.ScriptKeyType](), fmt.Errorf("unknown "+
			"coin select type: %d", coinSelectType)
	}
}

// SignVirtualPsbt signs the inputs of a virtual transaction and prepares the
// commitments of the inputs and outputs.
func (r *RPCServer) SignVirtualPsbt(ctx context.Context,
	req *wrpc.SignVirtualPsbtRequest) (*wrpc.SignVirtualPsbtResponse,
	error) {

	if req.FundedPsbt == nil {
		return nil, fmt.Errorf("request cannot be nil")
	}

	vPkt, err := tappsbt.Decode(req.FundedPsbt)
	if err != nil {
		return nil, fmt.Errorf("error decoding packet: %w", err)
	}

	// Make sure the input keys are known.
	for _, input := range vPkt.Inputs {
		// If we have all the derivation information, we don't need to
		// do anything.
		if len(input.Bip32Derivation) > 0 &&
			len(input.TaprootBip32Derivation) > 0 {

			continue
		}

		scriptKey := input.Asset().ScriptKey

		// If the full tweaked script key isn't set on the asset, we
		// need to look it up in the local database, to make sure we'll
		// be able to sign for it.
		if scriptKey.TweakedScriptKey == nil {
			wallet := r.cfg.AssetWallet
			tweakedScriptKey, err := wallet.FetchScriptKey(
				ctx, scriptKey.PubKey,
			)
			if err != nil {
				return nil, fmt.Errorf("error fetching "+
					"script key: %w", err)
			}

			scriptKey.TweakedScriptKey = tweakedScriptKey
		}

		derivation, trDerivation := tappsbt.Bip32DerivationFromKeyDesc(
			scriptKey.TweakedScriptKey.RawKey,
			r.cfg.ChainParams.HDCoinType,
		)
		input.Bip32Derivation = []*psbt.Bip32Derivation{derivation}
		input.TaprootBip32Derivation = []*psbt.TaprootBip32Derivation{
			trDerivation,
		}
	}

	signedInputs, err := r.cfg.AssetWallet.SignVirtualPacket(ctx, vPkt)
	if err != nil {
		return nil, fmt.Errorf("error signing packet: %w", err)
	}

	signedPsbtBytes, err := fn.Serialize(vPkt)
	if err != nil {
		return nil, fmt.Errorf("error serializing packet: %w", err)
	}

	return &wrpc.SignVirtualPsbtResponse{
		SignedPsbt:   signedPsbtBytes,
		SignedInputs: signedInputs,
	}, nil
}

// AnchorVirtualPsbts merges and then commits multiple virtual transactions in
// a single BTC level anchor transaction.
func (r *RPCServer) AnchorVirtualPsbts(ctx context.Context,
	req *wrpc.AnchorVirtualPsbtsRequest) (*taprpc.SendAssetResponse,
	error) {

	if len(req.VirtualPsbts) == 0 {
		return nil, fmt.Errorf("no virtual PSBTs specified")
	}

	vPackets := make([]*tappsbt.VPacket, len(req.VirtualPsbts))
	for idx := range req.VirtualPsbts {
		var err error
		vPackets[idx], err = tappsbt.Decode(req.VirtualPsbts[idx])
		if err != nil {
			return nil, fmt.Errorf("error decoding packet %d: %w",
				idx, err)
		}
	}

	// Query the asset store to gather tap commitments for all inputs.
	inputCommitments := make(tappsbt.InputCommitments, len(vPackets))
	for _, vPkt := range vPackets {
		for idx := range vPkt.Inputs {
			input := vPkt.Inputs[idx]

			inputAsset := input.Asset()
			prevID := input.PrevID

			// If we've previously fetched the commitment for a prev
			// ID we can skip it, as we know it's going to be
			// identical.
			if _, ok := inputCommitments[prevID]; ok {
				continue
			}

			store := r.cfg.AssetStore

			inputCommitment, err := store.FetchCommitment(
				ctx, inputAsset.ID(), prevID.OutPoint,
				inputAsset.GroupKey, &inputAsset.ScriptKey,
				true,
			)
			if err != nil {
				return nil, fmt.Errorf("error fetching input "+
					"commitment: %w", err)
			}

			inputCommitments[prevID] = inputCommitment.Commitment
		}
	}

	rpcsLog.Debugf("Selected %d input commitments for send of %d virtual "+
		"transactions", len(inputCommitments), len(vPackets))
	for prevID := range inputCommitments {
		rpcsLog.Tracef("Selected input %v for send",
			prevID.OutPoint.String())
	}

	// Fetch orphan UTXOs that should be swept as additional inputs if
	// the feature is enabled.
	var (
		zeroValueInputs []*tapfreighter.ZeroValueInput
		err             error
	)
	if !r.cfg.DisableSweepOrphanUtxos {
		zeroValueInputs, err = r.cfg.AssetStore.FetchOrphanUTXOs(ctx)
		if err != nil {
			return nil, fmt.Errorf("unable to fetch zero-value "+
				"UTXOs: %w", err)
		}
	}

	resp, err := r.cfg.ChainPorter.RequestShipment(
		tapfreighter.NewPreSignedParcel(
			vPackets, inputCommitments, zeroValueInputs, "",
		),
	)
	if err != nil {
		return nil, fmt.Errorf("error requesting delivery: %w", err)
	}

	resolver := newTransferAssetInfoResolver(ctx, r.cfg.TapAddrBook)
	parcel, err := marshalOutboundParcel(resp, resolver)
	if err != nil {
		return nil, fmt.Errorf("error marshaling outbound parcel: %w",
			err)
	}

	return &taprpc.SendAssetResponse{
		Transfer: parcel,
	}, nil
}

// transitionProofOptions maps the requested transition proof version to
// proof generation options. The enum's zero value is what an unset field
// carries, so it selects the daemon's default version rather than V0.
func transitionProofOptions(
	version wrpc.TransitionProofVersion) ([]proof.GenOption, error) {

	switch version {
	case wrpc.TransitionProofVersion_TRANSITION_PROOF_VERSION_V0:
		return nil, nil

	case wrpc.TransitionProofVersion_TRANSITION_PROOF_VERSION_V1:
		return []proof.GenOption{
			proof.WithVersion(proof.TransitionV1),
		}, nil

	default:
		return nil, status.Errorf(
			codes.InvalidArgument,
			"unsupported transition proof version: %v", version,
		)
	}
}

// CommitVirtualPsbts creates the output commitments and proofs for the given
// virtual transactions by committing them to the BTC level anchor transaction.
// In addition, the BTC level anchor transaction is funded and prepared up to
// the point where it is ready to be signed.
func (r *RPCServer) CommitVirtualPsbts(ctx context.Context,
	req *wrpc.CommitVirtualPsbtsRequest) (*wrpc.CommitVirtualPsbtsResponse,
	error) {

	proofOpts, err := transitionProofOptions(req.TransitionProofVersion)
	if err != nil {
		return nil, err
	}

	if len(req.VirtualPsbts) == 0 {
		return nil, fmt.Errorf("no virtual PSBTs specified")
	}

	pkt, err := psbt.NewFromRawBytes(bytes.NewReader(req.AnchorPsbt), false)
	if err != nil {
		return nil, fmt.Errorf("error decoding packet: %w", err)
	}

	activePackets, err := decodeVirtualPackets(req.VirtualPsbts)
	if err != nil {
		return nil, fmt.Errorf("error decoding active packets: %w", err)
	}

	passivePackets, err := decodeVirtualPackets(req.PassiveAssetPsbts)
	if err != nil {
		return nil, fmt.Errorf("error decoding passive packets: %w",
			err)
	}

	// Make sure the assets given fully satisfy the input commitments.
	allPackets := append([]*tappsbt.VPacket{}, activePackets...)
	allPackets = append(allPackets, passivePackets...)
	err = r.validateInputAssets(ctx, pkt, allPackets)
	if err != nil {
		return nil, fmt.Errorf("error validating input assets: %w", err)
	}

	// We're ready to attempt to fund the transaction now. For that we first
	// need to re-serialize our packet.
	packetBytes, err := fn.Serialize(pkt)
	if err != nil {
		return nil, fmt.Errorf("error serializing packet: %w", err)
	}

	var (
		lockedUTXO      []*walletrpc.UtxoLease
		lockedOutpoints []wire.OutPoint
		fundedPacket          = pkt
		changeIndex     int32 = -1
		success         bool
	)

	if !req.SkipFunding {
		// The change output and fee parameters of this RPC are
		// identical to the walletrpc.FundPsbt, so we just map them 1:1
		// and let lnd do the validation.
		coinSelect := &walletrpc.PsbtCoinSelect{
			Psbt: packetBytes,
		}
		fundRequest := &walletrpc.FundPsbtRequest{
			Template: &walletrpc.FundPsbtRequest_CoinSelect{
				CoinSelect: coinSelect,
			},
			MinConfs:              1,
			ChangeType:            P2TRChangeType,
			CustomLockId:          req.CustomLockId,
			LockExpirationSeconds: req.LockExpirationSeconds,
		}

		// Unfortunately we can't use the same RPC types, so we have to
		// do a 1:1 mapping to the walletrpc types for the anchor change
		// output and fee "oneof" fields.
		switch change := req.AnchorChangeOutput.(type) {
		case *wrpc.CommitVirtualPsbtsRequest_ExistingOutputIndex:
			coinSelect.ChangeOutput = &coinSelectExistingIndex{
				ExistingOutputIndex: change.ExistingOutputIndex,
			}

		case *wrpc.CommitVirtualPsbtsRequest_Add:
			coinSelect.ChangeOutput = &walletrpc.PsbtCoinSelect_Add{
				Add: change.Add,
			}

		default:
			return nil, fmt.Errorf("unknown change output type")
		}

		switch fee := req.Fees.(type) {
		case *wrpc.CommitVirtualPsbtsRequest_TargetConf:
			fundRequest.Fees =
				&walletrpc.FundPsbtRequest_TargetConf{
					TargetConf: fee.TargetConf,
				}

		case *wrpc.CommitVirtualPsbtsRequest_SatPerVbyte:
			fundRequest.Fees =
				&walletrpc.FundPsbtRequest_SatPerVbyte{
					SatPerVbyte: fee.SatPerVbyte,
				}

		default:
			return nil, fmt.Errorf("unknown fee type")
		}

		lndWallet := r.cfg.Lnd.WalletKit
		fundedPacket, changeIndex, lockedUTXO, err = lndWallet.FundPsbt(
			ctx, fundRequest,
		)
		if err != nil {
			return nil, fmt.Errorf("error funding packet: %w", err)
		}

		lockedOutpoints = fn.Map(lockedUTXO,
			func(utxo *walletrpc.UtxoLease) wire.OutPoint {
				var hash chainhash.Hash
				copy(hash[:], utxo.Outpoint.TxidBytes)
				return wire.OutPoint{
					Hash:  hash,
					Index: utxo.Outpoint.OutputIndex,
				}
			},
		)

		// From now on, if we error out, we need to make sure we unlock
		// the UTXOs that lnd just locked for us.
		defer func() {
			if success {
				return
			}

			for idx, utxo := range lockedUTXO {
				var lockID wtxmgr.LockID
				copy(lockID[:], utxo.Id)

				op := lockedOutpoints[idx]
				err := lndWallet.ReleaseOutput(ctx, lockID, op)
				if err != nil {
					rpcsLog.Errorf("Error unlocking lnd "+
						"UTXO %v: %v", op, err)
				}
			}
		}()
	}

	// We can now update the anchor outputs as we have the final
	// commitments, and create the transition proof suffixes.
	err = tapsend.CommitPackets(fundedPacket, allPackets, proofOpts...)
	if err != nil {
		return nil, err
	}

	// We can now prepare the full answer, beginning with the serialized
	// final packet.
	response := &wrpc.CommitVirtualPsbtsResponse{
		ChangeOutputIndex: changeIndex,
	}

	response.AnchorPsbt, err = fn.Serialize(fundedPacket)
	if err != nil {
		return nil, fmt.Errorf("error serializing packet: %w", err)
	}

	// Serialize the final active and passive virtual packets.
	response.VirtualPsbts, err = encodeVirtualPackets(activePackets)
	if err != nil {
		return nil, fmt.Errorf("error encoding active packets: %w", err)
	}
	response.PassiveAssetPsbts, err = encodeVirtualPackets(passivePackets)
	if err != nil {
		return nil, fmt.Errorf("error encoding passive packets: %w",
			err)
	}

	// And finally, we need to also return the locked UTXOs. We just return
	// the outpoint, as any additional information can be fetched from the
	// lnd wallet directly (we don't want to create pass-through RPCs for
	// all those methods).
	response.LndLockedUtxos = make([]*taprpc.OutPoint, len(lockedOutpoints))
	for idx := range lockedOutpoints {
		response.LndLockedUtxos[idx] = &taprpc.OutPoint{
			Txid:        lockedOutpoints[idx].Hash[:],
			OutputIndex: lockedOutpoints[idx].Index,
		}
	}

	// We were successful, let's cancel the UTXO release in the defer.
	success = true

	return response, nil
}

// validateInputAssets makes sure that the input assets are correct and their
// combined commitments match the inputs of the BTC level anchor transaction.
func (r *RPCServer) validateInputAssets(ctx context.Context,
	btcPkt *psbt.Packet, vPackets []*tappsbt.VPacket) error {

	err := tapsend.ValidateVPacketVersions(vPackets)
	if err != nil {
		return err
	}

	// Make sure we decorate all asset inputs with the correct internal key
	// derivation path (if it's indeed a key this daemon owns).
	for idx := range btcPkt.Inputs {
		pIn := &btcPkt.Inputs[idx]

		// We only care about asset inputs which always specify a
		// Taproot merkle root.
		if len(pIn.TaprootMerkleRoot) == 0 {
			continue
		}

		// We can't query the internal key if there is none specified.
		if len(pIn.TaprootInternalKey) != schnorr.PubKeyBytesLen {
			continue
		}

		// If we already have the derivation info, we can skip this
		// input.
		if len(pIn.TaprootBip32Derivation) > 0 {
			continue
		}

		// Let's query our node for the internal key information now.
		internalKey, keyLocator, err := r.querySchnorrInternalKey(
			ctx, pIn.TaprootInternalKey,
		)

		switch {
		case errors.Is(err, address.ErrInternalKeyNotFound):
			// If the internal key is not known, we can't add the
			// derivation info. Most likely this asset input is not
			// owned by this daemon but another party.
			continue

		case err != nil:
			return fmt.Errorf("error querying internal key: "+
				"%w", err)
		}

		keyDesc := keychain.KeyDescriptor{
			PubKey:     internalKey,
			KeyLocator: keyLocator,
		}
		derivation, trDerivation := tappsbt.Bip32DerivationFromKeyDesc(
			keyDesc, r.cfg.ChainParams.HDCoinType,
		)
		pIn.Bip32Derivation = []*psbt.Bip32Derivation{derivation}
		pIn.TaprootBip32Derivation = []*psbt.TaprootBip32Derivation{
			trDerivation,
		}
	}

	// We also want to make sure we actually have the assets that are being
	// spent in our database. We fetch the input commitments of all packets
	// to asset that. And while we're doing that, we also extract all the
	// pruned assets that are not re-created in the outputs, which we need
	// for the final validation. We de-duplicate the pruned assets in a
	// temporary map keyed by input outpoint and the asset commitment key.
	purgedAssetsDeDup := make(map[wire.OutPoint]map[[32]byte]*asset.Asset)
	for _, vPkt := range vPackets {
		for _, vIn := range vPkt.Inputs {
			inputAsset := vIn.Asset()
			outpoint := vIn.PrevID.OutPoint

			input, err := r.cfg.AssetStore.FetchCommitment(
				ctx, inputAsset.ID(), outpoint,
				inputAsset.GroupKey, &inputAsset.ScriptKey,
				true,
			)
			if err != nil {
				// If we can't fetch the input commitment, it
				// means this input asset isn't ours. We cannot
				// find out if there were any purged assets in
				// the commitment, so we just rely on all assets
				// being present. If some purged assets are
				// missing, then the anchor input equality check
				// further down will fail.
				rpcsLog.Warnf("Could not fetch input "+
					"commitment for outpoint %v: %v",
					outpoint, err)

				continue
			}

			assetsToPurge := tapsend.ExtractUnSpendable(
				input.Commitment,
			)
			for _, a := range assetsToPurge {
				key := a.AssetCommitmentKey()
				if purgedAssetsDeDup[outpoint] == nil {
					purgedAssetsDeDup[outpoint] = make(
						map[[32]byte]*asset.Asset,
					)
				}

				purgedAssetsDeDup[outpoint][key] = a
			}
		}
	}

	// With the assets de-duplicated by their asset commitment key, we can
	// now collect them grouped by input outpoint.
	purgedAssets := make(map[wire.OutPoint][]*asset.Asset)
	for outpoint, assets := range purgedAssetsDeDup {
		for key := range assets {
			purgedAssets[outpoint] = append(
				purgedAssets[outpoint], assets[key],
			)
		}
	}

	// The anchor transaction can't confirm before the next block, so its
	// split trees must have the branch versions allowed there.
	tip, err := r.cfg.ChainBridge.CurrentHeight(ctx)
	if err != nil {
		return fmt.Errorf("unable to fetch chain tip: %w", err)
	}

	return tapsend.ValidateAnchoredPackets(
		btcPkt, vPackets, purgedAssets,
		proof.SplitTreeVersionsAt(tip+1),
	)
}

// PublishAndLogTransfer accepts a fully committed and signed anchor transaction
// and publishes it to the Bitcoin network. It also logs the transfer of the
// given active and passive assets in the database and ships any outgoing proofs
// to the counterparties. If requested, it first signs the anchor inputs it
// owns.
func (r *RPCServer) PublishAndLogTransfer(ctx context.Context,
	req *wrpc.PublishAndLogRequest) (*taprpc.SendAssetResponse, error) {

	if len(req.VirtualPsbts) == 0 {
		return nil, fmt.Errorf("no virtual PSBTs specified")
	}

	pkt, err := psbt.NewFromRawBytes(bytes.NewReader(req.AnchorPsbt), false)
	if err != nil {
		return nil, fmt.Errorf("error decoding packet: %w", err)
	}

	anchorTxid, finalTx, err := anchorTxHashFromPsbt(
		pkt, req.SignAnchorInputs,
	)
	if err != nil {
		return nil, err
	}

	// Serialize submissions per anchor txid so an overlapping retry waits
	// for the first submission and replays its recorded transfer rather
	// than starting a second send with its own request options.
	if r.publishMtx != nil {
		r.publishMtx.Lock(anchorTxid)
		defer r.publishMtx.Unlock(anchorTxid)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// If a transfer for this anchor txid is already recorded, replay it
	// before revalidating inputs that may already be spent. EnsureBroadcast
	// guarantees that a live, self-published transfer is broadcast before
	// returning success, and returns an error if the transfer has been
	// abandoned or superseded.
	parcels, err := r.cfg.ChainPorter.QueryParcels(
		ctx, fn.Some(anchorTxid), false,
	)
	if err != nil {
		return nil, fmt.Errorf("error querying transfer: %w", err)
	}
	if len(parcels) > 0 {
		recorded := parcels[0]
		err := r.cfg.ChainPorter.EnsureBroadcast(ctx, recorded)
		if err != nil {
			return nil, fmt.Errorf("error ensuring transfer "+
				"broadcast: %w", err)
		}

		resolver := newTransferAssetInfoResolver(ctx, r.cfg.TapAddrBook)
		parcel, err := marshalOutboundParcel(recorded, resolver)
		if err != nil {
			return nil, fmt.Errorf("error marshaling outbound "+
				"parcel: %w", err)
		}

		return &taprpc.SendAssetResponse{
			Transfer: parcel,
		}, nil
	}

	activePackets, err := decodeVirtualPackets(req.VirtualPsbts)
	if err != nil {
		return nil, fmt.Errorf("error decoding active packets: %w", err)
	}

	passivePackets, err := decodeVirtualPackets(req.PassiveAssetPsbts)
	if err != nil {
		return nil, fmt.Errorf("error decoding passive packets: %w",
			err)
	}

	// Before we commit the transaction to the database, we want to make
	// sure everything is in order. We start by validating the inputs.
	allPackets := append([]*tappsbt.VPacket{}, activePackets...)
	allPackets = append(allPackets, passivePackets...)
	err = r.validateInputAssets(ctx, pkt, allPackets)
	if err != nil {
		return nil, fmt.Errorf("error validating input assets: %w", err)
	}

	// And then the outputs as well.
	err = tapsend.ValidateAnchorOutputs(pkt, allPackets, true)
	if err != nil {
		return nil, fmt.Errorf("error validating anchor outputs: %w",
			err)
	}

	if req.SignAnchorInputs {
		err = r.signAnchorInputs(ctx, pkt, allPackets)
		if err != nil {
			return nil, err
		}
	}

	chainFees, err := pkt.GetTxFee()
	if err != nil {
		return nil, fmt.Errorf("error calculating transaction fees: %w",
			err)
	}

	// The BTC level transaction must be fully complete, and we must be able
	// to extract the final transaction from it.
	if finalTx == nil {
		finalTx, err = psbt.Extract(pkt)
		if err != nil {
			return nil, fmt.Errorf("error extracting final anchor "+
				"transaction: %w", err)
		}
	}

	anchorTx := &tapsend.AnchorTransaction{
		FundedPsbt: &tapsend.FundedPsbt{
			Pkt:               pkt,
			ChangeOutputIndex: req.ChangeOutputIndex,
			ChainFees:         int64(chainFees),
			LockedUTXOs: make(
				[]wire.OutPoint, len(req.LndLockedUtxos),
			),
		},
		ChainFees: int64(chainFees),
		FinalTx:   finalTx,
	}
	for idx, lndOutpoint := range req.LndLockedUtxos {
		op, err := rpcutils.UnmarshalOutPoint(lndOutpoint)
		if err != nil {
			return nil, fmt.Errorf("unmarshalling outpoint: %w",
				err)
		}

		anchorTx.FundedPsbt.LockedUTXOs[idx] = op
	}

	parcelLabel := fmt.Sprintf("pubandlog-%s", anchorTxid.String())
	if req.Label != "" {
		parcelLabel = req.Label
	}

	inputProofs, err := unmarshalInputProofFiles(req.InputProofFiles)
	if err != nil {
		return nil, err
	}

	// We now have everything to ship the pre-anchored parcel using the
	// freighter. This will publish the TX, create the transfer database
	// entries and ship the proofs to the counterparties. It'll also wait
	// for a confirmation and then update the proofs with the block header
	// information.
	resp, err := r.cfg.ChainPorter.RequestShipment(
		tapfreighter.NewPreAnchoredParcel(
			activePackets, passivePackets, anchorTx,
			req.SkipAnchorTxBroadcast, parcelLabel,
			fn.None[uint32](),
			tapfreighter.WithInputProofs(inputProofs),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("error requesting delivery: %w", err)
	}

	resolver := newTransferAssetInfoResolver(ctx, r.cfg.TapAddrBook)
	parcel, err := marshalOutboundParcel(resp, resolver)
	if err != nil {
		return nil, fmt.Errorf("error marshaling outbound parcel: %w",
			err)
	}

	return &taprpc.SendAssetResponse{
		Transfer: parcel,
	}, nil
}

// anchorTxHashFromPsbt derives the anchor transaction ID for a
// PublishAndLogTransfer request before any input validation or signing. When
// signAnchorInputs is false, the PSBT must already be complete and the
// extracted final transaction is returned directly. When signAnchorInputs is
// true, owned Taproot anchor inputs may still lack witness data; because
// Taproot witnesses do not change the txid, copying UnsignedTx and applying
// any already-finalized scriptSigs yields the exact final txid.
func anchorTxHashFromPsbt(pkt *psbt.Packet,
	signAnchorInputs bool) (chainhash.Hash, *wire.MsgTx, error) {

	if !signAnchorInputs {
		finalTx, err := psbt.Extract(pkt)
		if err != nil {
			return chainhash.Hash{}, nil, fmt.Errorf("error "+
				"extracting final anchor transaction: %w", err)
		}

		return finalTx.TxHash(), finalTx, nil
	}

	if pkt.UnsignedTx == nil {
		return chainhash.Hash{}, nil, fmt.Errorf("anchor PSBT has no " +
			"unsigned transaction")
	}

	txCopy := pkt.UnsignedTx.Copy()
	for idx, in := range pkt.Inputs {
		if idx < len(txCopy.TxIn) && len(in.FinalScriptSig) > 0 {
			txCopy.TxIn[idx].SignatureScript = in.FinalScriptSig
		}
	}

	return txCopy.TxHash(), nil, nil
}

// unmarshalInputProofFiles decodes caller-supplied input proof files and keys
// each by the input its last proof describes.
func unmarshalInputProofFiles(
	files [][]byte) (map[asset.PrevID]proof.Blob, error) {

	if len(files) == 0 {
		return nil, nil
	}

	inputProofs := make(map[asset.PrevID]proof.Blob, len(files))
	for idx, blob := range files {
		file, err := proof.DecodeFile(blob)
		if err != nil {
			return nil, fmt.Errorf("error decoding input proof "+
				"file %d: %w", idx, err)
		}
		last, err := file.LastProof()
		if err != nil {
			return nil, fmt.Errorf("error reading input proof "+
				"file %d: %w", idx, err)
		}

		prevID := asset.PrevID{
			OutPoint: last.OutPoint(),
			ID:       last.Asset.ID(),
			ScriptKey: asset.ToSerialized(
				last.Asset.ScriptKey.PubKey,
			),
		}
		if _, ok := inputProofs[prevID]; ok {
			return nil, fmt.Errorf("duplicate input proof file "+
				"for %v", prevID.OutPoint)
		}
		inputProofs[prevID] = blob
	}

	return inputProofs, nil
}

// signAnchorInputs signs and finalizes the inputs of the anchor transaction
// that spend anchor outputs of the given packets owned by this daemon.
func (r *RPCServer) signAnchorInputs(ctx context.Context, pkt *psbt.Packet,
	vPackets []*tappsbt.VPacket) error {

	unsigned, err := tapsend.UnsignedAnchorInputs(pkt, vPackets)
	if err != nil {
		return err
	}

	anchors := make([]tapsend.OwnedAnchorInput, 0, len(unsigned))
	for _, idx := range unsigned {
		op := pkt.UnsignedTx.TxIn[idx].PreviousOutPoint

		utxo, err := r.cfg.AssetStore.FetchManagedUTXO(ctx, op)
		if err != nil {
			return fmt.Errorf("anchor input %d (%v) is not "+
				"managed by this daemon: %w", idx, op, err)
		}
		if !r.cfg.AddrBook.IsLocalKey(ctx, utxo.InternalKey) {
			return fmt.Errorf("anchor input %d (%v) is not owned "+
				"by this daemon", idx, op)
		}

		anchors = append(anchors, tapsend.OwnedAnchorInput{
			Index:       idx,
			InternalKey: utxo.InternalKey,
			MerkleRoot:  utxo.MerkleRoot,
			Value:       utxo.OutputValue,
		})
	}

	return tapsend.SignAnchorInputs(
		ctx, pkt, anchors, r.cfg.ChainParams.HDCoinType,
		r.cfg.Lnd.WalletKit.SignPsbt,
	)
}

// NextInternalKey derives the next internal key for the given key family and
// stores it as an internal key in the database to make sure it is identified
// as a local key later on when importing proofs. While an internal key can
// also be used as the internal key of a script key, it is recommended to use
// the NextScriptKey RPC instead, to make sure the tweaked Taproot output key
// is also recognized as a local key.
func (r *RPCServer) NextInternalKey(ctx context.Context,
	req *wrpc.NextInternalKeyRequest) (*wrpc.NextInternalKeyResponse,
	error) {

	// Due to how we detect local keys, we need to make sure that the key
	// family is not zero.
	if req.KeyFamily == 0 {
		return nil, fmt.Errorf("key family must be set to a non-zero " +
			"value")
	}

	keyDesc, err := r.cfg.AddrBook.NextInternalKey(ctx, keychain.KeyFamily(
		req.KeyFamily,
	))
	if err != nil {
		return nil, fmt.Errorf("error inserting internal key: %w", err)
	}

	return &wrpc.NextInternalKeyResponse{
		InternalKey: rpcutils.MarshalKeyDescriptor(keyDesc),
	}, nil
}

// NextScriptKey derives the next script key (and its corresponding internal
// key) and stores them both in the database to make sure they are identified
// as local keys later on when importing proofs.
func (r *RPCServer) NextScriptKey(ctx context.Context,
	req *wrpc.NextScriptKeyRequest) (*wrpc.NextScriptKeyResponse,
	error) {

	// Due to how we detect local keys, we need to make sure that the key
	// family is not zero.
	if req.KeyFamily == 0 {
		return nil, fmt.Errorf("key family must be set to a non-zero " +
			"value")
	}

	scriptKey, err := r.cfg.AddrBook.NextScriptKey(ctx, keychain.KeyFamily(
		req.KeyFamily,
	))
	if err != nil {
		return nil, fmt.Errorf("error inserting internal key: %w", err)
	}

	return &wrpc.NextScriptKeyResponse{
		ScriptKey: rpcutils.MarshalScriptKey(scriptKey),
	}, nil
}

// QueryInternalKey returns the key descriptor for the given internal key.
func (r *RPCServer) QueryInternalKey(ctx context.Context,
	req *wrpc.QueryInternalKeyRequest) (*wrpc.QueryInternalKeyResponse,
	error) {

	var (
		internalKey *btcec.PublicKey
		keyLocator  keychain.KeyLocator
		err         error
	)

	// We allow the user to specify the key either in the 33-byte compressed
	// format or the 32-byte x-only format.
	switch {
	case len(req.InternalKey) == 33:
		internalKey, err = btcec.ParsePubKey(req.InternalKey)
		if err != nil {
			return nil, fmt.Errorf("error parsing internal key: %w",
				err)
		}

		// If the full 33-byte key was specified, we expect the user to
		// already know the parity byte, so we only try once.
		keyLocator, err = r.cfg.AssetWallet.FetchInternalKeyLocator(
			ctx, internalKey,
		)
		if err != nil {
			return nil, fmt.Errorf("error fetching internal key: "+
				"%w", err)
		}

	case len(req.InternalKey) == 32:
		internalKey, keyLocator, err = r.querySchnorrInternalKey(
			ctx, req.InternalKey,
		)
		if err != nil {
			return nil, err
		}

	default:
		return nil, fmt.Errorf("invalid internal key length")
	}

	return &wrpc.QueryInternalKeyResponse{
		InternalKey: rpcutils.MarshalKeyDescriptor(
			keychain.KeyDescriptor{
				PubKey:     internalKey,
				KeyLocator: keyLocator,
			},
		),
	}, nil
}

// querySchnorrInternalKey returns the key descriptor for the given internal
// key. This is a special method for the case where the key is a Schnorr key,
// and we need to try both parities.
func (r *RPCServer) querySchnorrInternalKey(ctx context.Context,
	schnorrKey []byte) (*btcec.PublicKey, keychain.KeyLocator, error) {

	var keyLocator keychain.KeyLocator

	internalKey, err := schnorr.ParsePubKey(schnorrKey)
	if err != nil {
		return nil, keyLocator, fmt.Errorf("error parsing internal "+
			"key: %w", err)
	}

	keyLocator, err = r.cfg.AssetWallet.FetchInternalKeyLocator(
		ctx, internalKey,
	)

	switch {
	// If the key can't be found with the even parity, we'll try
	// the odd parity.
	case errors.Is(err, address.ErrInternalKeyNotFound):
		internalKey = tapscript.FlipParity(internalKey)

		keyLocator, err = r.cfg.AssetWallet.FetchInternalKeyLocator(
			ctx, internalKey,
		)
		if err != nil {
			return nil, keyLocator, fmt.Errorf("error fetching "+
				"internal key: %w", err)
		}

	// For any other error from above, we'll return it to the user.
	case err != nil:
		return nil, keyLocator, fmt.Errorf("error fetching internal "+
			"key: %w", err)
	}

	return internalKey, keyLocator, nil
}

// QueryScriptKey returns the full script key descriptor for the given tweaked
// script key.
func (r *RPCServer) QueryScriptKey(ctx context.Context,
	req *wrpc.QueryScriptKeyRequest) (*wrpc.QueryScriptKeyResponse, error) {

	var (
		scriptKey  *btcec.PublicKey
		tweakedKey *asset.TweakedScriptKey
		err        error
	)

	// We allow the user to specify the key either in the 33-byte compressed
	// format or the 32-byte x-only format.
	switch {
	case len(req.TweakedScriptKey) == 33:
		scriptKey, err = btcec.ParsePubKey(req.TweakedScriptKey)
		if err != nil {
			return nil, fmt.Errorf("error parsing script key: %w",
				err)
		}

		tweakedKey, err = r.cfg.AssetWallet.FetchScriptKey(
			ctx, scriptKey,
		)
		if err != nil {
			return nil, fmt.Errorf("error fetching script key: %w",
				err)
		}

	case len(req.TweakedScriptKey) == 32:
		scriptKey, err = schnorr.ParsePubKey(req.TweakedScriptKey)
		if err != nil {
			return nil, fmt.Errorf("error parsing script key: %w",
				err)
		}

		tweakedKey, err = r.cfg.AssetWallet.FetchScriptKey(
			ctx, scriptKey,
		)

		// If the key can't be found with the even parity, we'll try
		// the odd parity.
		if errors.Is(err, address.ErrScriptKeyNotFound) {
			scriptKey = tapscript.FlipParity(scriptKey)

			tweakedKey, err = r.cfg.AssetWallet.FetchScriptKey(
				ctx, scriptKey,
			)
		}

		// Return either the original error or the error from the re-try
		// with odd parity.
		if err != nil {
			return nil, fmt.Errorf("error fetching script key: %w",
				err)
		}

	default:
		return nil, fmt.Errorf("invalid script key length")
	}

	return &wrpc.QueryScriptKeyResponse{
		ScriptKey: rpcutils.MarshalScriptKey(asset.ScriptKey{
			PubKey:           scriptKey,
			TweakedScriptKey: tweakedKey,
		}),
	}, nil
}

// marshalAddr turns an address into its RPC counterpart.
func marshalAddr(addr *address.Tap,
	db address.Storage) (*taprpc.Addr, error) {

	addrStr, err := addr.EncodeAddress()
	if err != nil {
		return nil, fmt.Errorf("unable to encode addr: %w", err)
	}

	// We can only derive the taproot output if we already know the genesis
	// for this asset, as that's required to make the template asset that
	// will be committed to in the tapscript tree.
	var (
		taprootOutputKey []byte
		ctx              = context.Background()
	)
	assetGroup, err := db.QueryAssetGroup(ctx, addr.Specifier())
	if err == nil {
		addr.AttachGenesis(*assetGroup.Genesis)

		outputKey, err := addr.TaprootOutputKey()
		if err != nil {
			return nil, fmt.Errorf("error deriving Taproot "+
				"output key: %w", err)
		}

		taprootOutputKey = schnorr.SerializePubKey(outputKey)
	}

	siblingBytes, _, err := commitment.MaybeEncodeTapscriptPreimage(
		addr.TapscriptSibling,
	)
	if err != nil {
		return nil, fmt.Errorf("error encoding tapscript sibling: %w",
			err)
	}

	assetVersion, err := rpcutils.MarshalAssetVersion(addr.AssetVersion)
	if err != nil {
		return nil, err
	}

	addrVersion, err := address.MarshalVersion(addr.Version)
	if err != nil {
		return nil, err
	}

	var id []byte
	if addr.AssetID != asset.ZeroID {
		id = addr.AssetID[:]
	}
	rpcAddr := &taprpc.Addr{
		AssetVersion:     assetVersion,
		AddressVersion:   addrVersion,
		Encoded:          addrStr,
		AssetId:          id[:],
		Amount:           addr.Amount,
		ScriptKey:        addr.ScriptKey.SerializeCompressed(),
		InternalKey:      addr.InternalKey.SerializeCompressed(),
		TapscriptSibling: siblingBytes,
		TaprootOutputKey: taprootOutputKey,
		AssetType:        taprpc.AssetType(addr.AssetType()),
		ProofCourierAddr: addr.ProofCourierAddr.String(),
	}

	if addr.GroupKey != nil {
		rpcAddr.GroupKey = addr.GroupKey.SerializeCompressed()
	}

	return rpcAddr, nil
}

// marshalAddrEvent turns an address event into its RPC counterpart.
func marshalAddrEvent(event *address.Event,
	db address.Storage) (*taprpc.AddrEvent, error) {

	rpcAddr, err := marshalAddr(event.Addr.Tap, db)
	if err != nil {
		return nil, fmt.Errorf("error marshaling addr: %w", err)
	}

	rpcStatus, err := marshalAddrEventStatus(event.Status)
	if err != nil {
		return nil, fmt.Errorf("error marshaling status: %w", err)
	}

	return &taprpc.AddrEvent{
		CreationTimeUnixSeconds: uint64(event.CreationTime.Unix()),
		Addr:                    rpcAddr,
		Status:                  rpcStatus,
		Outpoint:                event.Outpoint.String(),
		UtxoAmtSat:              uint64(event.Amt),
		ConfirmationHeight:      event.ConfirmationHeight,
		HasProof:                event.HasAllProofs,
	}, nil
}

// unmarshalAddrEventStatus parses the RPC address event status into the native
// counterpart.
func unmarshalAddrEventStatus(
	rpcStatus taprpc.AddrEventStatus) (address.Status, error) {

	switch rpcStatus {
	case taprpc.AddrEventStatus_ADDR_EVENT_STATUS_TRANSACTION_DETECTED:
		return address.StatusTransactionDetected, nil

	case taprpc.AddrEventStatus_ADDR_EVENT_STATUS_TRANSACTION_CONFIRMED:
		return address.StatusTransactionConfirmed, nil

	case taprpc.AddrEventStatus_ADDR_EVENT_STATUS_PROOF_RECEIVED:
		return address.StatusProofReceived, nil

	case taprpc.AddrEventStatus_ADDR_EVENT_STATUS_COMPLETED:
		return address.StatusCompleted, nil

	default:
		return 0, fmt.Errorf("unknown address event status <%d>",
			rpcStatus)
	}
}

// marshalAddrEventStatus turns the address event status into the RPC
// counterpart.
func marshalAddrEventStatus(status address.Status) (taprpc.AddrEventStatus,
	error) {

	switch status {
	case address.StatusTransactionDetected:
		return taprpc.AddrEventStatus_ADDR_EVENT_STATUS_TRANSACTION_DETECTED, //nolint:lll
			nil

	case address.StatusTransactionConfirmed:
		return taprpc.AddrEventStatus_ADDR_EVENT_STATUS_TRANSACTION_CONFIRMED, //nolint:lll
			nil

	case address.StatusProofReceived:
		return taprpc.AddrEventStatus_ADDR_EVENT_STATUS_PROOF_RECEIVED,
			nil

	case address.StatusCompleted:
		return taprpc.AddrEventStatus_ADDR_EVENT_STATUS_COMPLETED, nil

	default:
		return 0, fmt.Errorf("unknown address event status <%d>",
			status)
	}
}

// SendAsset uses one or multiple passed Taproot Asset address(es) to attempt to
// complete an asset send. The method returns information w.r.t the on chain
// send, as well as the proof file information the receiver needs to fully
// receive the asset.
func (r *RPCServer) SendAsset(ctx context.Context,
	req *taprpc.SendAssetRequest) (*taprpc.SendAssetResponse, error) {

	var rpcAddrs []*taprpc.AddressWithAmount
	switch {
	case len(req.TapAddrs) > 0 && len(req.AddressesWithAmounts) > 0:
		return nil, fmt.Errorf("cannot specify both tap_addrs and " +
			"addresses_with_amounts")

	case len(req.TapAddrs) > 0:
		rpcAddrs = fn.Map(
			req.TapAddrs, func(a string) *taprpc.AddressWithAmount {
				return &taprpc.AddressWithAmount{
					TapAddr: a,
				}
			},
		)

	case len(req.AddressesWithAmounts) > 0:
		rpcAddrs = req.AddressesWithAmounts

	default:
		return nil, fmt.Errorf("at least one addr is required, " +
			"either in the tap_addrs or addresses_with_amounts")
	}

	tapAddrs, err := parseAndValidateAddresses(rpcAddrs, &r.cfg.ChainParams)
	if err != nil {
		return nil, fmt.Errorf("error parsing addresses: %w", err)
	}

	feeRate, err := checkFeeRateSanity(
		ctx, chainfee.SatPerKWeight(req.FeeRate), r.cfg.Lnd.WalletKit,
	)
	if err != nil {
		return nil, err
	}

	label := req.Label
	if req.Label == "" {
		label = fmt.Sprintf("rpcsendasset-%s", tapAddrs[0].String())
	}

	resp, err := r.cfg.ChainPorter.RequestShipment(
		tapfreighter.NewAddressParcel(
			feeRate, label, req.SkipProofCourierPingCheck,
			tapAddrs...,
		),
	)
	if err != nil {
		return nil, err
	}

	resolver := newTransferAssetInfoResolver(ctx, r.cfg.TapAddrBook)
	parcel, err := marshalOutboundParcel(resp, resolver)
	if err != nil {
		return nil, fmt.Errorf("error marshaling outbound parcel: %w",
			err)
	}

	return &taprpc.SendAssetResponse{
		Transfer: parcel,
	}, nil
}

// parseAndValidateAddresses parses the addresses with amounts from the RPC
// request and validates them against the chain parameters. It also ensures
// that all addresses are of the same asset specifier, as the wallet only
// supports funding for one asset or group at a time.
func parseAndValidateAddresses(rpcAddrs []*taprpc.AddressWithAmount,
	chainParams *address.ChainParams) ([]*address.Tap, error) {

	var (
		tapAddrs = make([]*address.Tap, len(rpcAddrs))
		err      error
	)
	for idx, rpcAddr := range rpcAddrs {
		addrStr := rpcAddr.TapAddr
		if addrStr == "" {
			return nil, fmt.Errorf("addr %d must be specified", idx)
		}

		tapAddrs[idx], err = address.DecodeAddress(addrStr, chainParams)
		if err != nil {
			return nil, err
		}

		// V2 addresses can have the amount defined as zero, which will
		// allow users to send any amount. So we expect the amount to
		// send being set in the request.
		switch {
		// A non-zero amount was provided, but the address doesn't need
		// one as it has an amount defined. In that case we only allow
		// the amount to be set by the user if it is equal to the
		// address amount, as that's what the CLI sets by default.
		case rpcAddr.Amount > 0 && tapAddrs[idx].Amount > 0 &&
			tapAddrs[idx].Amount != rpcAddr.Amount:

			return nil, fmt.Errorf("addr '%s' has a non-zero "+
				"amount defined, cannot override amount in "+
				"addresses_with_amounts", addrStr)

		// The address has a zero amount, but the user provided a
		// non-zero amount in the list, so we override the address'
		// value for coin selection.
		case rpcAddr.Amount > 0 && tapAddrs[idx].Amount == 0:
			tapAddrs[idx].Amount = rpcAddr.Amount

		// The address needs an amount, but the user didn't provide
		// one.
		case rpcAddr.Amount == 0 && tapAddrs[idx].Amount == 0:
			return nil, fmt.Errorf("addr '%s' has no amount "+
				"defined, please set the amount in the "+
				"addresses_with_amounts", addrStr)

		// The last possible case is when the user didn't specify an
		// amount in the addresses_with_amounts, but the address has
		// one, which is the correct and default behavior for V0/V1
		// addresses.
		case rpcAddr.Amount == 0 && tapAddrs[idx].Amount > 0:
			// We don't need to do anything here, as the address
			// already has the amount set.
		}

		// Ensure all addrs are of the same asset specifier, as the
		// wallet only supports funding for one asset or group at a
		// time.
		//
		// TODO(guggero): Support creating multiple virtual packets, one
		// for each asset ID when the user wants to send multiple asset
		// IDs at the same time without going through the PSBT flow.
		firstSpec := asset.NewSpecifierOptionalGroupPubKey(
			tapAddrs[0].AssetID, tapAddrs[0].GroupKey,
		)
		if idx > 0 {
			spec := asset.NewSpecifierOptionalGroupPubKey(
				tapAddrs[idx].AssetID, tapAddrs[idx].GroupKey,
			)
			if spec != firstSpec {
				return nil, fmt.Errorf("all addrs must be of "+
					"the same asset ID or group key %v",
					firstSpec)
			}
		}
	}

	return tapAddrs, nil
}

// BurnAsset burns the given number of units of a given asset by sending them
// to a provably un-spendable script key. Burning means irrevocably destroying
// a certain number of assets, reducing the total supply of the asset. Because
// burning is such a destructive and non-reversible operation, some specific
// values need to be set in the request to avoid accidental burns.
func (r *RPCServer) BurnAsset(ctx context.Context,
	in *taprpc.BurnAssetRequest) (*taprpc.BurnAssetResponse, error) {

	rpcsLog.Debug("Executing asset burn")

	if in.AmountToBurn == 0 {
		return nil, fmt.Errorf("amount to burn must be specified")
	}
	if in.ConfirmationText != AssetBurnConfirmationText {
		return nil, fmt.Errorf("invalid confirmation text, please " +
			"read API doc and confirm safety measure to avoid " +
			"accidental asset burns")
	}

	var (
		assetID  *asset.ID
		groupKey *btcec.PublicKey
		err      error
	)

	// TODO(darioAnongba): Remove this switch once the deprecated asset
	// field is removed. Keep only the AssetSpecifier case.
	switch {
	case in.Asset != nil:
		rpcsLog.Warnf("using deprecated asset field, please use " +
			"asset_specifier instead")

		switch {
		case len(in.GetAssetId()) > 0:
			var assetIdBytes [32]byte
			copy(assetIdBytes[:], in.GetAssetId())
			id := asset.ID(assetIdBytes)
			assetID = &id

		case len(in.GetAssetIdStr()) > 0:
			assetIDBytes, err := hex.DecodeString(
				in.GetAssetIdStr(),
			)
			if err != nil {
				return nil, fmt.Errorf("error decoding "+
					"asset ID: %w", err)
			}

			var id asset.ID
			copy(id[:], assetIDBytes)
			assetID = &id

		default:
			return nil, fmt.Errorf("asset ID must be specified")
		}

	case in.AssetSpecifier != nil:
		assetID, groupKey, err = parseAssetSpecifier(
			in.AssetSpecifier.GetAssetId(),
			in.AssetSpecifier.GetAssetIdStr(),
			in.AssetSpecifier.GetGroupKey(),
			in.AssetSpecifier.GetGroupKeyStr(),
		)
		if err != nil {
			return nil, fmt.Errorf("unable to parse asset "+
				"specifier: %w", err)
		}

	default:
		return nil, fmt.Errorf("asset_specifier field unset")
	}

	// Handle different scenarios based on what was provided:
	// 1. If only assetID is provided, look up the group key.
	// 2. If only groupKey is provided, use it directly.
	// 3. If both are provided, validate consistency.
	switch {
	case assetID != nil && groupKey == nil:
		assetGroup, err := r.cfg.TapAddrBook.QueryAssetGroupByID(
			ctx, *assetID,
		)
		switch {
		case err == nil && assetGroup.GroupKey != nil:
			groupKey = &assetGroup.GroupPubKey

		case errors.Is(err, address.ErrAssetGroupUnknown):
			rpcsLog.Trace("Asset group key not found, asset " +
				"may not be part of a group")

		case err != nil:
			return nil, fmt.Errorf("error querying asset "+
				"group: %w", err)
		}

	case assetID != nil && groupKey != nil:
		assetGroup, err := r.cfg.TapAddrBook.QueryAssetGroupByID(
			ctx, *assetID,
		)
		switch {
		case err == nil && assetGroup.GroupKey != nil:
			if !groupKey.IsEqual(&assetGroup.GroupPubKey) {
				return nil, fmt.Errorf("inconsistent asset " +
					"ID for given group key")
			}

		case errors.Is(err, address.ErrAssetGroupUnknown):
			return nil, fmt.Errorf("asset is not part of a group")

		case err != nil:
			return nil, fmt.Errorf("error querying asset "+
				"group: %w", err)
		}

	case assetID == nil && groupKey != nil:
		// Only group key provided - use it directly.

	default:
		// Both nil is unreachable since parseAssetSpecifier and
		// the deprecated path both enforce at least one is set.
		return nil, fmt.Errorf("asset specifier must contain " +
			"either an asset ID or group key")
	}

	assetSpecifier, err := asset.NewSpecifier(
		assetID, groupKey, nil, true,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to create asset "+
			"specifier: %w", err)
	}

	rpcsLog.Infof("Burning asset (asset_specifier=%v, burn_amount=%d)",
		assetSpecifier, in.AmountToBurn)

	fundResp, err := r.cfg.AssetWallet.FundBurn(
		ctx, &tapsend.FundingDescriptor{
			AssetSpecifier: assetSpecifier,
			Amount:         in.AmountToBurn,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("error funding burn: %w", err)
	}

	// Sign all virtual packets created for this burn (may be more than
	// one when burning by group key).
	for _, vPkt := range fundResp.VPackets {
		_, err = r.cfg.AssetWallet.SignVirtualPacket(ctx, vPkt)
		if err != nil {
			return nil, fmt.Errorf("error signing packet: %w", err)
		}
	}

	resp, err := r.cfg.ChainPorter.RequestShipment(
		tapfreighter.NewPreSignedParcel(
			fundResp.VPackets, fundResp.InputCommitments,
			fundResp.ZeroValueInputs, in.Note,
		),
	)
	if err != nil {
		return nil, err
	}

	resolver := newTransferAssetInfoResolver(ctx, r.cfg.TapAddrBook)
	parcel, err := marshalOutboundParcel(resp, resolver)
	if err != nil {
		return nil, fmt.Errorf("error marshaling outbound parcel: %w",
			err)
	}

	var burnProofs []*taprpc.DecodedProof
	for _, tOut := range resp.Outputs {
		p, err := proof.Decode(tOut.ProofSuffix)
		if err != nil {
			return nil, fmt.Errorf("error decoding burn "+
				"proof: %w", err)
		}

		if !p.Asset.IsBurn() {
			continue
		}

		burnProof, err := r.marshalProof(ctx, p, true, false)
		if err != nil {
			return nil, fmt.Errorf("error decoding burn "+
				"proof: %w", err)
		}
		burnProofs = append(burnProofs, burnProof)
	}

	// Populate both the deprecated singular field and the new repeated
	// field for backward compatibility.
	var firstBurnProof *taprpc.DecodedProof
	if len(burnProofs) > 0 {
		firstBurnProof = burnProofs[0]
	}

	return &taprpc.BurnAssetResponse{
		BurnTransfer: parcel,
		BurnProof:    firstBurnProof, //nolint:staticcheck
		BurnProofs:   burnProofs,
	}, nil
}

// ListBurns returns a list of burnt assets. Some filters may be defined in the
// request to return more specific results.
func (r *RPCServer) ListBurns(ctx context.Context,
	in *taprpc.ListBurnsRequest) (*taprpc.ListBurnsResponse, error) {

	burns, err := r.cfg.AssetStore.QueryBurns(
		ctx, tapdb.QueryBurnsFilters{
			AssetID:    in.AssetId,
			GroupKey:   in.TweakedGroupKey,
			AnchorTxid: in.AnchorTxid,
		},
	)
	if err != nil {
		return nil, err
	}

	rpcBurns := fn.Map(burns, marshalRpcBurn)

	return &taprpc.ListBurnsResponse{
		Burns: rpcBurns,
	}, nil
}

// marshalRpcBurn creates an instance of *taprpc.AssetBurn from the tapdb model.
func marshalRpcBurn(b *tapfreighter.AssetBurn) *taprpc.AssetBurn {
	return &taprpc.AssetBurn{
		Note:            b.Note,
		AssetId:         b.AssetID,
		TweakedGroupKey: b.GroupKey,
		AssetType:       taprpc.AssetType(b.AssetType),
		Amount:          b.Amount,
		AnchorTxid:      b.AnchorTxid[:],
	}
}

type transferAssetInfo struct {
	groupKey  []byte
	assetType asset.Type
}

// transferAssetInfoResolver caches asset_id -> transfer asset metadata lookups
// so a transfer with N inputs/outputs sharing one asset collapses to one DB
// query. A nil groupKey means "asset has no group". The resolver distinguishes
// a genuine cache miss from a cached ungrouped asset via map presence. The
// resolver is safe for concurrent use, so it can also be captured by a
// SubscribeSendEvents marshaler closure that processes events on the porter's
// goroutine.
type transferAssetInfoResolver struct {
	ctx   context.Context
	addrs *tapdb.TapAddressBook

	mu    sync.RWMutex
	cache map[asset.ID]transferAssetInfo
}

// newTransferAssetInfoResolver builds a resolver bound to ctx and the daemon's
// address book. Pass a request-scoped ctx for unary RPCs and a
// stream-scoped ctx for subscription marshalers.
func newTransferAssetInfoResolver(ctx context.Context,
	addrs *tapdb.TapAddressBook) *transferAssetInfoResolver {

	return &transferAssetInfoResolver{
		ctx:   ctx,
		addrs: addrs,
		cache: make(map[asset.ID]transferAssetInfo),
	}
}

func defaultTransferAssetInfo() transferAssetInfo {
	return transferAssetInfo{
		assetType: asset.Normal,
	}
}

// infoFor returns the transfer asset metadata for assetID. The result is
// cached for the lifetime of the resolver.
//
// A daemon that does not know the asset's genesis
// (address.ErrAssetGroupUnknown) is treated as an ungrouped normal asset rather
// than a hard error so that ListTransfers stays resilient against gaps in older
// rows.
func (r *transferAssetInfoResolver) infoFor(id asset.ID) (
	transferAssetInfo, error) {

	r.mu.RLock()
	cached, ok := r.cache[id]
	r.mu.RUnlock()
	if ok {
		return cached, nil
	}

	defaultInfo := defaultTransferAssetInfo()
	if r.addrs == nil {
		r.store(id, defaultInfo)
		return defaultInfo, nil
	}

	group, err := r.addrs.QueryAssetGroupByID(r.ctx, id)
	switch {
	case errors.Is(err, address.ErrAssetGroupUnknown):
		r.store(id, defaultInfo)
		return defaultInfo, nil

	case err != nil:
		return transferAssetInfo{}, fmt.Errorf("unable to look up "+
			"asset information for asset "+
			"%x: %w", id[:], err)
	}

	info := defaultInfo
	if group != nil && group.Genesis != nil {
		info.assetType = group.Genesis.Type
	}

	if group != nil && group.GroupKey != nil {
		info.groupKey = group.GroupKey.GroupPubKey.SerializeCompressed()
	}

	r.store(id, info)
	return info, nil
}

func (r *transferAssetInfoResolver) store(id asset.ID,
	info transferAssetInfo) {

	r.mu.Lock()
	r.cache[id] = info
	r.mu.Unlock()
}

// marshalOutboundParcel turns a pending parcel into its RPC counterpart.
//
// resolver may be nil; callers that pass nil get a transfer without group_key
// populated on inputs/outputs and with asset_type defaulting to NORMAL.
func marshalOutboundParcel(parcel *tapfreighter.OutboundParcel,
	resolver *transferAssetInfoResolver) (*taprpc.AssetTransfer, error) {

	resolveAssetInfo := func(id asset.ID) (transferAssetInfo, error) {
		if resolver == nil {
			return defaultTransferAssetInfo(), nil
		}
		return resolver.infoFor(id)
	}

	rpcInputs := make([]*taprpc.TransferInput, len(parcel.Inputs))
	for idx := range parcel.Inputs {
		in := parcel.Inputs[idx]

		assetInfo, err := resolveAssetInfo(in.ID)
		if err != nil {
			return nil, err
		}

		rpcInputs[idx] = &taprpc.TransferInput{
			AnchorPoint: in.OutPoint.String(),
			AssetId:     in.ID[:],
			ScriptKey:   in.ScriptKey[:],
			Amount:      in.Amount,
			GroupKey:    assetInfo.groupKey,
			AssetType:   taprpc.AssetType(assetInfo.assetType),
		}
	}

	rpcOutputs := make(
		[]*taprpc.TransferOutput, len(parcel.Outputs),
	)
	for idx := range parcel.Outputs {
		out := parcel.Outputs[idx]

		internalPubKey := out.Anchor.InternalKey.PubKey
		internalKeyBytes := internalPubKey.SerializeCompressed()
		rpcAnchor := &taprpc.TransferOutputAnchor{
			Outpoint:         out.Anchor.OutPoint.String(),
			Value:            int64(out.Anchor.Value),
			InternalKey:      internalKeyBytes,
			TaprootAssetRoot: out.Anchor.TaprootAssetRoot[:],
			MerkleRoot:       out.Anchor.MerkleRoot[:],
			TapscriptSibling: out.Anchor.TapscriptSibling,
			NumPassiveAssets: out.Anchor.NumPassiveAssets,
			PkScript:         out.Anchor.PkScript,
		}
		scriptPubKey := out.ScriptKey.PubKey

		var splitCommitRoot []byte
		if out.SplitCommitmentRoot != nil {
			hash := out.SplitCommitmentRoot.NodeHash()
			if hash != mssmt.ZeroNodeHash {
				splitCommitRoot = hash[:]
			}
		}

		rpcOutType, err := marshalOutputType(out.Type)
		if err != nil {
			return nil, err
		}

		assetVersion, err := rpcutils.MarshalAssetVersion(
			out.AssetVersion,
		)
		if err != nil {
			return nil, err
		}

		proofAssetID, err := out.AssetID()
		if err != nil {
			return nil, fmt.Errorf("unable to sparse decode "+
				"proof: %w", err)
		}

		assetInfo, err := resolveAssetInfo(proofAssetID)
		if err != nil {
			return nil, err
		}

		// Marshall the proof delivery status.
		proofDeliveryStatus := marshalOutputProofDeliveryStatus(out)

		rpcOutputs[idx] = &taprpc.TransferOutput{
			Anchor:              rpcAnchor,
			ScriptKey:           scriptPubKey.SerializeCompressed(),
			ScriptKeyIsLocal:    out.ScriptKeyLocal,
			Amount:              out.Amount,
			LockTime:            out.LockTime,
			RelativeLockTime:    out.RelativeLockTime,
			NewProofBlob:        out.ProofSuffix,
			SplitCommitRootHash: splitCommitRoot,
			OutputType:          rpcOutType,
			AssetVersion:        assetVersion,
			ProofDeliveryStatus: proofDeliveryStatus,
			AssetId:             proofAssetID[:],
			ProofCourierAddr:    string(out.ProofCourierAddr),
			TapAddr:             out.TapAddress,
			GroupKey:            assetInfo.groupKey,
			AssetType: taprpc.AssetType(
				assetInfo.assetType,
			),
		}
	}

	anchorTxHash := parcel.AnchorTx.TxHash()

	// Marshal the anchor tx block hash into its RPC counterpart.
	var anchorTxBlockHash *taprpc.ChainHash
	parcel.AnchorTxBlockHash.WhenSome(func(hash chainhash.Hash) {
		anchorTxBlockHash = &taprpc.ChainHash{
			Hash:    hash[:],
			HashStr: hash.String(),
		}
	})

	// Serialize the anchor transaction if it exists.
	var anchorTxBytes []byte
	if parcel.AnchorTx != nil {
		var err error
		anchorTxBytes, err = fn.Serialize(parcel.AnchorTx)
		if err != nil {
			return nil, fmt.Errorf("unable to serialize anchor "+
				"tx: %w", err)
		}
	}

	return &taprpc.AssetTransfer{
		TransferTimestamp:   parcel.TransferTime.Unix(),
		AnchorTxHash:        anchorTxHash[:],
		AnchorTxHeightHint:  parcel.AnchorTxHeightHint,
		AnchorTxChainFees:   parcel.ChainFees,
		AnchorTxBlockHash:   anchorTxBlockHash,
		AnchorTxBlockHeight: parcel.AnchorTxBlockHeight,
		Inputs:              rpcInputs,
		Outputs:             rpcOutputs,
		Label:               parcel.Label,
		AnchorTx:            anchorTxBytes,
	}, nil
}

// marshalOutputProofDeliveryStatus turns the output proof delivery status into
// the RPC counterpart.
func marshalOutputProofDeliveryStatus(
	out tapfreighter.TransferOutput) taprpc.ProofDeliveryStatus {

	proofDeliveryStatus := rpcutils.ProofDeliveryStatusNotApplicable
	out.ProofDeliveryComplete.WhenSome(func(complete bool) {
		if complete {
			proofDeliveryStatus =
				rpcutils.ProofDeliveryStatusComplete
		} else {
			proofDeliveryStatus =
				rpcutils.ProofDeliveryStatusPending
		}
	})

	return proofDeliveryStatus
}

// marshalOutputType turns the transfer output type into the RPC counterpart.
func marshalOutputType(outputType tappsbt.VOutputType) (taprpc.OutputType,
	error) {

	switch outputType {
	case tappsbt.TypeSimple:
		return taprpc.OutputType_OUTPUT_TYPE_SIMPLE, nil

	case tappsbt.TypeSplitRoot:
		return taprpc.OutputType_OUTPUT_TYPE_SPLIT_ROOT, nil

	default:
		return 0, fmt.Errorf("unknown output type: %d", outputType)
	}
}

// IgnoreAssetOutPointRequest is the request type for the IgnoreAssetOutPoint
// RPC method.
type IgnoreAssetOutPointRequest struct {
	// AssetAnchorPoint is the asset anchor point to ignore.
	AssetAnchorPoint asset.AnchorPoint

	// Amount is the amount of the asset at the anchor outpoint.
	Amount uint64
}

// unmarshalIgnoreAssetOutPointRequest converts the RPC request into the
// native request type.
func unmarshalIgnoreAssetOutPointRequest(
	req *unirpc.IgnoreAssetOutPointRequest) (IgnoreAssetOutPointRequest,
	error) {

	var zero IgnoreAssetOutPointRequest

	// Parse asset outpoint from the request.
	assetOutPoint, err := rpcutils.UnmarshalAssetOutPoint(req.AssetOutPoint)
	if err != nil {
		return zero, fmt.Errorf("failed to parse asset outpoint: %w",
			err)
	}

	return IgnoreAssetOutPointRequest{
		AssetAnchorPoint: assetOutPoint,
		Amount:           req.Amount,
	}, nil
}

// IgnoreAssetOutPoint allows an asset issuer to mark a specific asset outpoint
// as ignored. An ignored outpoint will be included in the next universe
// commitment transaction that is published.
func (r *RPCServer) IgnoreAssetOutPoint(ctx context.Context,
	rpcReq *unirpc.IgnoreAssetOutPointRequest) (
	*unirpc.IgnoreAssetOutPointResponse, error) {

	// Unmarshal the request into the native type.
	req, err := unmarshalIgnoreAssetOutPointRequest(rpcReq)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal request: %w", err)
	}

	rpcsLog.Debugf("[IgnoreAssetOutPoint]: request to ignore %s",
		req.AssetAnchorPoint)

	assetID := req.AssetAnchorPoint.ID
	assetSpec := asset.NewSpecifierFromId(assetID)

	signedIgnore, err := r.cfg.SupplyCommitManager.IgnoreAssetOutPoint(
		ctx, assetSpec, req.AssetAnchorPoint, req.Amount,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to handle ignore asset "+
			"request: %w", err)
	}

	leafNode, err := signedIgnore.UniverseLeafNode()
	if err != nil {
		return nil, fmt.Errorf("failed to get universe leaf node: %w",
			err)
	}

	return &unirpc.IgnoreAssetOutPointResponse{
		LeafKey: fn.ByteSlice(signedIgnore.UniverseKey()),
		Leaf:    marshalMssmtNode(leafNode),
	}, nil
}

// UpdateSupplyCommit updates the on-chain supply commitment for a specific
// asset group.
func (r *RPCServer) UpdateSupplyCommit(ctx context.Context,
	req *unirpc.UpdateSupplyCommitRequest) (
	*unirpc.UpdateSupplyCommitResponse, error) {

	groupPubKey, err := unmarshalGroupKey(
		req.GetGroupKeyBytes(), req.GetGroupKeyStr(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to parse group key: %w", err)
	}

	// We will now check to ensure that universe commitments are enabled for
	// the asset group.
	//
	// Look up the asset group by the group key.
	assetGroup, err := r.cfg.TapAddrBook.QueryAssetGroupByGroupKey(
		ctx, groupPubKey,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to find asset group "+
			"given group key: %w", err)
	}

	// Fetch the asset metadata given the group anchor asset ID.
	metaReveal, err := r.cfg.TapAddrBook.FetchAssetMetaForAsset(
		ctx, assetGroup.ID(),
	)
	if err != nil {
		return nil, fmt.Errorf("faild to fetch asset meta: %w", err)
	}

	// Ensure that universe commitment is enabled for the asset group.
	if !metaReveal.UniverseCommitments {
		return nil, fmt.Errorf("universe commitment is not " +
			"enabled for asset group anchor asset")
	}

	// Formulate an asset specifier from the asset group key.
	assetSpec := asset.NewSpecifierFromGroupKey(*groupPubKey)

	// Send a commit tick event to the supply commitment manager.
	err = r.cfg.SupplyCommitManager.StartSupplyPublishFlow(ctx, assetSpec)
	if err != nil {
		return nil, fmt.Errorf("failed to send commit tick event: %w",
			err)
	}

	return &unirpc.UpdateSupplyCommitResponse{}, nil
}

// inclusionProofs fetches the inclusion proofs for the given leaf keys from
// the provided MSSMT tree. The leaf keys are expected to be 32-byte long.
func inclusionProofs(ctx context.Context, tree mssmt.Tree,
	leafKeys [][]byte) ([][]byte, error) {

	proofs := make([][]byte, 0, len(leafKeys))
	for idx := range leafKeys {
		leafKey := leafKeys[idx]

		if len(leafKey) != 32 {
			return nil, fmt.Errorf("leaf key is not 32 bytes long")
		}

		var key [32]byte
		copy(key[:], leafKey)

		inclusionProof, err := tree.MerkleProof(ctx, key)
		if err != nil {
			return nil, fmt.Errorf("failed to get inclusion proof "+
				"for leaf key %x: %w", leafKey, err)
		}

		proofBytes, err := marshalMssmtProof(inclusionProof)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal inclusion "+
				"proof for leaf key %x: %w", leafKey, err)
		}

		proofs = append(proofs, proofBytes)
	}

	return proofs, nil
}

// supplySubtreeRoot formulates an inclusion proof for a supply subtree.
// The inclusion proof can be used to verify that the subtree root is indeed
// part of the supply commitment root.
func supplySubtreeRoot(ctx context.Context, supplyTree mssmt.Tree,
	subtrees supplycommit.SupplyTrees,
	subtreeType supplycommit.SupplySubTree) (
	*unirpc.SupplyCommitSubtreeRoot, error) {

	// Fetch supply subtree root for the given subtree type.
	subtree := subtrees[subtreeType]
	subtreeRoot, err := subtree.Root(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get supply subtree root: "+
			"%w", err)
	}

	// Fetch subtree inclusion proof for the given subtree type. This can
	// be used to verify that the subtree root is indeed part of the
	// supply tree.
	subtreeRootLeafKey := subtreeType.UniverseKey()
	subtreeInclusionProof, err := supplyTree.MerkleProof(
		ctx, subtreeRootLeafKey,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to get supply subtree "+
			"inclusion proof: %w", err)
	}

	inclusionProofBytes, err := marshalMssmtProof(subtreeInclusionProof)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal inclusion "+
			"proof for issuance subtree: %w", err)
	}

	return &unirpc.SupplyCommitSubtreeRoot{
		Type:                     subtreeType.String(),
		RootNode:                 marshalMssmtNode(subtreeRoot),
		SupplyTreeLeafKey:        subtreeRootLeafKey[:],
		SupplyTreeInclusionProof: inclusionProofBytes,
	}, nil
}

// FetchSupplyCommit fetches the on-chain supply commitment for a specific
// asset group.
func (r *RPCServer) FetchSupplyCommit(ctx context.Context,
	req *unirpc.FetchSupplyCommitRequest) (
	*unirpc.FetchSupplyCommitResponse, error) {

	groupPubKey, err := unmarshalGroupKey(
		req.GetGroupKeyBytes(), req.GetGroupKeyStr(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to parse group key: %w", err)
	}

	// Formulate an asset specifier from the asset group key.
	assetSpec := asset.NewSpecifierFromGroupKey(*groupPubKey)

	locator, err := unmarshalCommitLocator(
		req.GetCommitOutpoint(), req.GetSpentCommitOutpoint(),
		req.GetVeryFirst(), req.GetLatest(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to parse commitment "+
			"locator: %w", err)
	}

	// Fetch the supply commitment for the asset specifier.
	commit, err := r.cfg.SupplyVerifyManager.FetchCommitment(
		ctx, assetSpec, locator,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch supply commit: %w",
			err)
	}
	rootCommit := commit.Commitment

	issuanceLeaves, burnLeaves, ignoreLeaves, err := marshalSupplyLeaves(
		commit.Leaves,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to marshal supply leaves: %w",
			err)
	}

	// Fetch subtree commitment root and inclusion proofs for the issuance
	// subtree.
	rpcIssuanceSubtreeRoot, err := supplySubtreeRoot(
		ctx, commit.SupplyTree, commit.Subtrees,
		supplycommit.MintTreeType,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch supply issuance "+
			"subtree root: %w", err)
	}

	// Fetch subtree commitment root and inclusion proofs for the burn
	// subtree.
	rpcBurnSubtreeRoot, err := supplySubtreeRoot(
		ctx, commit.SupplyTree, commit.Subtrees,
		supplycommit.BurnTreeType,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch supply burn subtree "+
			"root: %w", err)
	}

	// Fetch subtree commitment root and inclusion proofs for the ignore
	// subtree.
	rpcIgnoreSubtreeRoot, err := supplySubtreeRoot(
		ctx, commit.SupplyTree, commit.Subtrees,
		supplycommit.IgnoreTreeType,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch supply ignore subtree "+
			"root: %w", err)
	}

	// Create a chain proof from the commitment block data.
	commitBlock, err := rootCommit.CommitmentBlock.UnwrapOrErr(
		fmt.Errorf("commitment block not found"),
	)
	if err != nil {
		return nil, err
	}

	// Sanity check commitment block data.
	if commitBlock.BlockHeader == nil || commitBlock.MerkleProof == nil {
		return nil, fmt.Errorf("commitment block data is incomplete")
	}

	chainProof := supplycommit.ChainProof{
		Header:      *commitBlock.BlockHeader,
		BlockHeight: commitBlock.Height,
		MerkleProof: *commitBlock.MerkleProof,
		TxIndex:     commitBlock.TxIndex,
	}

	// Marshal the chain data using the existing function.
	chainData, err := marshalSupplyCommitChainData(rootCommit, chainProof)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal supply commit "+
			"chain data: %w", err)
	}

	// Marshal the spent commitment outpoint if available.
	var spentCommitmentOutpoint *taprpc.OutPoint
	rootCommit.SpentCommitment.WhenSome(
		func(outpoint wire.OutPoint) {
			spentCommitmentOutpoint = &taprpc.OutPoint{
				Txid:        outpoint.Hash[:],
				OutputIndex: outpoint.Index,
			}
		},
	)

	// Calculate the total outstanding supply based on the supply
	// subtrees.
	totalOutstandingSupply, err := supplycommit.CalcTotalOutstandingSupply(
		ctx, commit.Subtrees,
	).Unpack()
	if err != nil {
		return nil, fmt.Errorf("failed to calculate total "+
			"outstanding supply: %w", err)
	}

	// Extract block headers for all block heights that have supply leaves.
	// And then marshal them into the RPC format.
	heightHeaderMap, err := supplycommit.ExtractSupplyLeavesBlockHeaders(
		ctx, r.cfg.ChainBridge, commit.Leaves,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to extract block headers for "+
			"supply leaves: %w", err)
	}
	rpcHeightHeaderMap := marshalSupplyLeafBlockHeaders(heightHeaderMap)

	return &unirpc.FetchSupplyCommitResponse{
		ChainData:       chainData,
		TxChainFeesSats: commitBlock.ChainFees,

		IssuanceSubtreeRoot: rpcIssuanceSubtreeRoot,
		BurnSubtreeRoot:     rpcBurnSubtreeRoot,
		IgnoreSubtreeRoot:   rpcIgnoreSubtreeRoot,

		IssuanceLeaves: issuanceLeaves,
		BurnLeaves:     burnLeaves,
		IgnoreLeaves:   ignoreLeaves,

		TotalOutstandingSupply:  totalOutstandingSupply,
		SpentCommitmentOutpoint: spentCommitmentOutpoint,

		BlockHeaders: rpcHeightHeaderMap,
	}, nil
}

// mapSupplyLeaves is a generic helper that converts a slice of supply update
// events into a slice of RPC SupplyLeafEntry objects.
func mapSupplyLeaves[E any](entries []E) ([]*unirpc.SupplyLeafEntry, error) {
	return fn.MapErr(entries, func(i E) (*unirpc.SupplyLeafEntry, error) {
		interfaceType, ok := any(&i).(supplycommit.SupplyUpdateEvent)
		if !ok {
			return nil, fmt.Errorf("expected supply update event, "+
				"got %T", i)
		}
		return marshalSupplyUpdateEvent(interfaceType)
	})
}

// marshalSupplyLeaves converts a SupplyLeaves struct into the corresponding
// RPC SupplyLeafEntry slices for issuance, burn, and ignore leaves.
func marshalSupplyLeaves(
	leaves supplycommit.SupplyLeaves) ([]*unirpc.SupplyLeafEntry,
	[]*unirpc.SupplyLeafEntry, []*unirpc.SupplyLeafEntry, error) {

	rpcIssuanceLeaves, err := mapSupplyLeaves(leaves.IssuanceLeafEntries)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("unable to marshal issuance "+
			"leaf: %w", err)
	}

	rpcBurnLeaves, err := mapSupplyLeaves(leaves.BurnLeafEntries)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("unable to marshal burn "+
			"leaf: %w", err)
	}

	rpcIgnoreLeaves, err := mapSupplyLeaves(leaves.IgnoreLeafEntries)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("unable to marshal burn "+
			"leaf: %w", err)
	}

	return rpcIssuanceLeaves, rpcBurnLeaves, rpcIgnoreLeaves, nil
}

// marshalSupplyLeafBlockHeaders converts a map of block heights to block
// headers into a map of block heights to RPC SupplyLeafBlockHeader objects.
//
// nolint: lll
func marshalSupplyLeafBlockHeaders(
	heightHeaderMap map[uint32]wire.BlockHeader) map[uint32]*unirpc.SupplyLeafBlockHeader {

	rpcHeightHeader := make(map[uint32]*unirpc.SupplyLeafBlockHeader)

	for height, header := range heightHeaderMap {
		rpcHeightHeader[height] = &unirpc.SupplyLeafBlockHeader{
			Timestamp: header.Timestamp.Unix(),
			Hash:      fn.ByteSlice(header.BlockHash()),
		}
	}

	return rpcHeightHeader
}

// maxSupplyLeafInclusionProofKeys is the maximum number of leaf keys that a
// FetchSupplyLeaves request may ask inclusion proofs for. Each key, including
// a duplicate, costs a proof traversal and a serialized proof.
const maxSupplyLeafInclusionProofKeys = universe.RequestPageSize

// FetchSupplyLeaves fetches the supply leaves for a specific asset group
// within a specified block height range. The leaves include issuance, burn,
// and ignore leaves, which represent the supply changes for the asset group.
func (r *RPCServer) FetchSupplyLeaves(ctx context.Context,
	req *unirpc.FetchSupplyLeavesRequest) (
	*unirpc.FetchSupplyLeavesResponse, error) {

	// We bound the combined number of inclusion proof keys before doing
	// any work, as bounding each list alone would allow three full lists.
	numProofKeys := len(req.IssuanceLeafKeys) + len(req.BurnLeafKeys) +
		len(req.IgnoreLeafKeys)
	if numProofKeys > maxSupplyLeafInclusionProofKeys {
		return nil, fmt.Errorf("too many inclusion proof leaf keys: "+
			"%d requested, max %d per request", numProofKeys,
			maxSupplyLeafInclusionProofKeys)
	}

	groupPubKey, err := unmarshalGroupKey(
		req.GetGroupKeyBytes(), req.GetGroupKeyStr(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to parse group key: %w", err)
	}

	// Formulate an asset specifier from the asset group key.
	assetSpec := asset.NewSpecifierFromGroupKey(*groupPubKey)

	// Fetch supply leaves for the asset specifier.
	resp, err := r.cfg.SupplyCommitManager.FetchSupplyLeavesByHeight(
		ctx, assetSpec, req.BlockHeightStart, req.BlockHeightEnd,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch supply leaves: %w", err)
	}

	// Check if inclusion proofs are requested.
	needsInclusionProofs := len(req.IssuanceLeafKeys) > 0 ||
		len(req.BurnLeafKeys) > 0 || len(req.IgnoreLeafKeys) > 0

	// If inclusion proofs are requested, fetch the subtrees.
	var subtrees supplycommit.SupplyTrees
	if needsInclusionProofs {
		subtreeResult, err := r.cfg.SupplyCommitManager.FetchSubTrees(
			ctx, assetSpec, fn.None[uint32](),
		)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch subtrees for "+
				"inclusion proofs: %w", err)
		}

		subtrees = subtreeResult
	}

	issuanceLeaves, burnLeaves, ignoreLeaves, err := marshalSupplyLeaves(
		resp,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to marshal supply leaves: %w",
			err)
	}

	// Generate inclusion proofs if requested.
	var (
		issuanceInclusionProofs [][]byte
		burnInclusionProofs     [][]byte
		ignoreInclusionProofs   [][]byte
	)

	if needsInclusionProofs {
		// Get inclusion proofs for any issuance leaf key specified in
		// the request.
		issuanceTree := subtrees[supplycommit.MintTreeType]
		var err error
		issuanceInclusionProofs, err = inclusionProofs(
			ctx, issuanceTree, req.IssuanceLeafKeys,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch issuance tree "+
				"inclusion proofs: %w", err)
		}

		// Get inclusion proofs for any burn leaf key specified in the
		// request.
		burnTree := subtrees[supplycommit.BurnTreeType]
		burnInclusionProofs, err = inclusionProofs(
			ctx, burnTree, req.BurnLeafKeys,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch burn tree "+
				"inclusion proofs: %w", err)
		}

		// Get inclusion proofs for any ignore leaf key specified in the
		// request.
		ignoreTree := subtrees[supplycommit.IgnoreTreeType]
		ignoreInclusionProofs, err = inclusionProofs(
			ctx, ignoreTree, req.IgnoreLeafKeys,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch ignore tree "+
				"inclusion proofs: %w", err)
		}
	}

	// Extract block headers for all block heights that have supply leaves.
	// And then marshal them into the RPC format.
	heightHeaderMap, err := supplycommit.ExtractSupplyLeavesBlockHeaders(
		ctx, r.cfg.ChainBridge, resp,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to extract block headers for "+
			"supply leaves: %w", err)
	}
	rpcHeightHeaderMap := marshalSupplyLeafBlockHeaders(heightHeaderMap)

	return &unirpc.FetchSupplyLeavesResponse{
		IssuanceLeaves:              issuanceLeaves,
		BurnLeaves:                  burnLeaves,
		IgnoreLeaves:                ignoreLeaves,
		IssuanceLeafInclusionProofs: issuanceInclusionProofs,
		BurnLeafInclusionProofs:     burnInclusionProofs,
		IgnoreLeafInclusionProofs:   ignoreInclusionProofs,
		BlockHeaders:                rpcHeightHeaderMap,
	}, nil
}

// unmarshalMintSupplyLeaf converts an RPC SupplyLeafEntry into a NewMintEvent.
func unmarshalMintSupplyLeaf(
	rpcLeaf *unirpc.SupplyLeafEntry) (*supplycommit.NewMintEvent, error) {

	if rpcLeaf == nil {
		return nil, fmt.Errorf("supply leaf entry is nil")
	}

	if rpcLeaf.LeafKey == nil {
		return nil, fmt.Errorf("supply leaf key is nil")
	}

	if rpcLeaf.LeafNode == nil {
		return nil, fmt.Errorf("supply leaf node is nil")
	}

	if len(rpcLeaf.RawLeaf) == 0 {
		return nil, fmt.Errorf("missing RawLeaf data for mint event")
	}

	var mintEvent supplycommit.NewMintEvent
	err := mintEvent.Decode(bytes.NewReader(rpcLeaf.RawLeaf))
	if err != nil {
		return nil, fmt.Errorf("unable to decode mint event: %w", err)
	}

	// Validate that the decoded event matches the provided metadata.
	if mintEvent.BlockHeight() != rpcLeaf.BlockHeight {
		return nil, fmt.Errorf("block height mismatch: "+
			"decoded=%d, provided=%d", mintEvent.BlockHeight(),
			rpcLeaf.BlockHeight)
	}

	return &mintEvent, nil
}

// unmarshalBurnSupplyLeaf converts an RPC SupplyLeafEntry into a NewBurnEvent.
func unmarshalBurnSupplyLeaf(
	rpcLeaf *unirpc.SupplyLeafEntry) (*supplycommit.NewBurnEvent, error) {

	if rpcLeaf == nil {
		return nil, fmt.Errorf("supply leaf entry is nil")
	}

	if rpcLeaf.LeafKey == nil {
		return nil, fmt.Errorf("supply leaf key is nil")
	}

	if rpcLeaf.LeafNode == nil {
		return nil, fmt.Errorf("supply leaf node is nil")
	}

	if len(rpcLeaf.RawLeaf) == 0 {
		return nil, fmt.Errorf("missing RawLeaf data for burn event")
	}

	// Create and decode the burn leaf from raw leaf bytes.
	var burnLeaf universe.BurnLeaf
	err := burnLeaf.Decode(bytes.NewReader(rpcLeaf.RawLeaf))
	if err != nil {
		return nil, fmt.Errorf("unable to decode burn leaf: %w", err)
	}

	burnEvent := &supplycommit.NewBurnEvent{
		BurnLeaf: burnLeaf,
	}

	// Validate that the decoded event matches the provided metadata.
	if burnEvent.BlockHeight() != rpcLeaf.BlockHeight {
		return nil, fmt.Errorf("block height mismatch: "+
			"decoded=%d, provided=%d", burnEvent.BlockHeight(),
			rpcLeaf.BlockHeight)
	}

	return burnEvent, nil
}

// unmarshalIgnoreSupplyLeaf converts an RPC SupplyLeafEntry into a
// NewIgnoreEvent.
func unmarshalIgnoreSupplyLeaf(
	rpcLeaf *unirpc.SupplyLeafEntry) (*supplycommit.NewIgnoreEvent, error) {

	if rpcLeaf == nil {
		return nil, fmt.Errorf("supply leaf entry is nil")
	}

	if rpcLeaf.LeafKey == nil {
		return nil, fmt.Errorf("supply leaf key is nil")
	}

	if rpcLeaf.LeafNode == nil {
		return nil, fmt.Errorf("supply leaf node is nil")
	}

	if len(rpcLeaf.RawLeaf) == 0 {
		return nil, fmt.Errorf("missing RawLeaf data for ignore event")
	}

	var signedIgnoreTuple universe.SignedIgnoreTuple
	err := signedIgnoreTuple.Decode(bytes.NewReader(rpcLeaf.RawLeaf))
	if err != nil {
		return nil, fmt.Errorf("unable to decode signed ignore "+
			"tuple: %w", err)
	}

	ignoreEvent := &supplycommit.NewIgnoreEvent{
		SignedIgnoreTuple: signedIgnoreTuple,
	}

	// Validate that the decoded event matches the provided metadata.
	if ignoreEvent.BlockHeight() != rpcLeaf.BlockHeight {
		return nil, fmt.Errorf("block height mismatch: "+
			"decoded=%d, provided=%d", ignoreEvent.BlockHeight(),
			rpcLeaf.BlockHeight)
	}

	return ignoreEvent, nil
}

// marshalSupplyUpdateEvent converts a SupplyUpdateEvent into an RPC
// SupplyLeafEntry.
func marshalSupplyUpdateEvent(
	leafEntry supplycommit.SupplyUpdateEvent) (*unirpc.SupplyLeafEntry,
	error) {

	leafNode, err := leafEntry.UniverseLeafNode()
	if err != nil {
		return nil, fmt.Errorf("unable to get universe leaf node "+
			"from leaf entry: %w", err)
	}

	leafKey := leafEntry.UniverseLeafKey()

	outPoint := leafKey.LeafOutPoint()
	rpcOutPoint := unirpc.Outpoint{
		HashStr: outPoint.Hash.String(),
		Index:   int32(outPoint.Index),
	}

	// Encode the leaf as a byte slice.
	var leafBuf bytes.Buffer
	err = leafEntry.Encode(&leafBuf)
	if err != nil {
		return nil, fmt.Errorf("unable to encode leaf entry: %w", err)
	}

	return &unirpc.SupplyLeafEntry{
		LeafKey: &unirpc.SupplyLeafKey{
			Outpoint: &rpcOutPoint,
			ScriptKey: schnorr.SerializePubKey(
				leafKey.LeafScriptKey().PubKey,
			),
			AssetId: fn.ByteSlice(leafKey.LeafAssetID()),
		},
		LeafNode:    marshalMssmtNode(leafNode),
		BlockHeight: leafEntry.BlockHeight(),
		RawLeaf:     leafBuf.Bytes(),
	}, nil
}

// unmarshalSupplyCommitChainData converts an RPC SupplyCommitChainData into
// both a supplycommit.RootCommitment and supplycommit.ChainProof.
func unmarshalSupplyCommitChainData(
	rpcData *unirpc.SupplyCommitChainData) (*supplycommit.RootCommitment,
	error) {

	if rpcData == nil {
		return nil, fmt.Errorf("supply commit chain data is nil")
	}

	var txn wire.MsgTx
	err := txn.Deserialize(bytes.NewReader(rpcData.Txn))
	if err != nil {
		return nil, fmt.Errorf("unable to deserialize transaction: %w",
			err)
	}

	internalKey, err := btcec.ParsePubKey(rpcData.InternalKey)
	if err != nil {
		return nil, fmt.Errorf("unable to parse internal key: %w", err)
	}

	outputKey, err := btcec.ParsePubKey(rpcData.OutputKey)
	if err != nil {
		return nil, fmt.Errorf("unable to parse output key: %w", err)
	}

	// Convert supply root hash.
	if len(rpcData.SupplyRootHash) != 32 {
		return nil, fmt.Errorf("invalid supply root hash size: "+
			"expected %d, got %d", 32, len(rpcData.SupplyRootHash))
	}
	var supplyRootHash mssmt.NodeHash
	copy(supplyRootHash[:], rpcData.SupplyRootHash)

	// Create commitment block from the hash.
	var commitmentBlock fn.Option[supplycommit.CommitmentBlock]
	if len(rpcData.BlockHash) > 0 {
		if len(rpcData.BlockHash) != chainhash.HashSize {
			return nil, fmt.Errorf("invalid block hash size: "+
				"expected %d, got %d", chainhash.HashSize,
				len(rpcData.BlockHash))
		}
		var blockHash chainhash.Hash
		copy(blockHash[:], rpcData.BlockHash)

		commitmentBlock = fn.Some(supplycommit.CommitmentBlock{
			Height:  rpcData.BlockHeight,
			Hash:    blockHash,
			TxIndex: rpcData.TxIndex,
		})
	}

	rootCommitment := &supplycommit.RootCommitment{
		Txn:      &txn,
		TxOutIdx: rpcData.TxOutIdx,
		InternalKey: keychain.KeyDescriptor{
			PubKey: internalKey,
		},
		OutputKey: outputKey,
		SupplyRoot: mssmt.NewComputedBranch(
			supplyRootHash, rpcData.SupplyRootSum,
		),
		CommitmentBlock: commitmentBlock,
	}

	var blockHeader wire.BlockHeader
	err = blockHeader.Deserialize(bytes.NewReader(rpcData.BlockHeader))
	if err != nil {
		return nil, fmt.Errorf("unable to deserialize block header: "+
			"%w", err)
	}

	var merkleProof proof.TxMerkleProof
	err = merkleProof.Decode(bytes.NewReader(rpcData.TxBlockMerkleProof))
	if err != nil {
		return nil, fmt.Errorf("unable to decode merkle proof: %w", err)
	}

	rootCommitment.CommitmentBlock = fn.Some(supplycommit.CommitmentBlock{
		Height:      rpcData.BlockHeight,
		Hash:        blockHeader.BlockHash(),
		TxIndex:     rpcData.TxIndex,
		BlockHeader: &blockHeader,
		MerkleProof: &merkleProof,
	})

	return rootCommitment, nil
}

// unmarshalSupplyLeaves converts the RPC supply leaves into a SupplyLeaves
// struct that can be used by the supply commitment verifier.
func unmarshalSupplyLeaves(issuanceLeaves, burnLeaves,
	ignoreLeaves []*unirpc.SupplyLeafEntry) (*supplycommit.SupplyLeaves,
	error) {

	var (
		supplyLeaves supplycommit.SupplyLeaves
		err          error
	)
	supplyLeaves.IssuanceLeafEntries, err = fn.MapErrWithPtr(
		issuanceLeaves, unmarshalMintSupplyLeaf,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to unmarshal mint event: %w",
			err)
	}

	supplyLeaves.BurnLeafEntries, err = fn.MapErrWithPtr(
		burnLeaves, unmarshalBurnSupplyLeaf,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to unmarshal burn event: %w",
			err)
	}

	supplyLeaves.IgnoreLeafEntries, err = fn.MapErrWithPtr(
		ignoreLeaves, unmarshalIgnoreSupplyLeaf,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to unmarshal ignore event: %w",
			err)
	}

	return &supplyLeaves, nil
}

// InsertSupplyCommit stores a verified supply commitment for the given
// asset group in the node's local database.
func (r *RPCServer) InsertSupplyCommit(ctx context.Context,
	req *unirpc.InsertSupplyCommitRequest) (
	*unirpc.InsertSupplyCommitResponse, error) {

	groupPubKey, err := unmarshalGroupKey(
		req.GetGroupKeyBytes(), req.GetGroupKeyStr(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to parse group key: %w", err)
	}

	// Log the operation for debugging purposes.
	rpcsLog.Debugf("InsertSupplyCommitment called for group key: %x",
		groupPubKey.SerializeCompressed())

	// Unmarshal the supply commit chain data.
	rootCommitment, err := unmarshalSupplyCommitChainData(req.ChainData)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal chain data: %w",
			err)
	}

	if req.SpentCommitmentOutpoint != nil {
		op, err := rpcutils.UnmarshalOutPoint(
			req.SpentCommitmentOutpoint,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to parse spent "+
				"commitment outpoint: %w", err)
		}

		rootCommitment.SpentCommitment = fn.Some(op)
	}

	supplyLeaves, err := unmarshalSupplyLeaves(
		req.IssuanceLeaves, req.BurnLeaves, req.IgnoreLeaves,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to unmarshal supply leaves: %w",
			err)
	}

	rpcsLog.Debugf("Successfully unmarshalled commitment, %d issuance, "+
		"%d burn, and %d ignore leaves, and chain proof",
		len(supplyLeaves.IssuanceLeafEntries),
		len(supplyLeaves.BurnLeafEntries),
		len(supplyLeaves.IgnoreLeafEntries))

	assetSpec := asset.NewSpecifierFromGroupKey(*groupPubKey)
	err = r.cfg.SupplyVerifyManager.InsertSupplyCommit(
		ctx, assetSpec, *rootCommitment, *supplyLeaves,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to insert supply commitment: %w",
			err)
	}

	return &unirpc.InsertSupplyCommitResponse{}, nil
}

// SubscribeSendAssetEventNtfns registers a subscription to the event
// notification stream which relates to the asset sending process.
func (r *RPCServer) SubscribeSendAssetEventNtfns(
	_ *tapdevrpc.SubscribeSendAssetEventNtfnsRequest,
	ntfnStream devSendEventStream) error {

	filter := func(event fn.Event) (bool, error) {
		return true, nil
	}

	return handleEvents[bool, *tapdevrpc.SendAssetEvent](
		r.cfg.ChainPorter, ntfnStream, marshallSendAssetEvent, filter,
		r.quit, false,
	)
}

// SubscribeReceiveAssetEventNtfns registers a subscription to the event
// notification stream which relates to the asset receiving process.
func (r *RPCServer) SubscribeReceiveAssetEventNtfns(
	_ *tapdevrpc.SubscribeReceiveAssetEventNtfnsRequest,
	ntfnStream devReceiveEventStream) error {

	marshaler := func(event fn.Event) (*tapdevrpc.ReceiveAssetEvent,
		error) {

		return marshallReceiveAssetEvent(
			event, r.cfg.TapAddrBook,
		)
	}

	filter := func(event fn.Event) (bool, error) {
		switch e := event.(type) {
		case *proof.BackoffWaitEvent:
			return true, nil

		case *tapcustody.AssetReceiveEvent:
			return e.Status == address.StatusCompleted, nil

		default:
			// We're not interested in any other events.
			return false, nil
		}
	}

	return handleEvents[time.Time, *tapdevrpc.ReceiveAssetEvent](
		r.cfg.AssetCustodian, ntfnStream, marshaler, filter, r.quit,
		time.Time{},
	)
}

// SubscribeReceiveEvents registers a subscription to the event notification
// stream which relates to the asset receiving process.
func (r *RPCServer) SubscribeReceiveEvents(
	req *taprpc.SubscribeReceiveEventsRequest,
	ntfnStream receiveEventStream) error {

	tapParams := address.ParamsForChain(r.cfg.ChainParams.Name)

	var deliverFrom time.Time
	if req.StartTimestamp != 0 {
		// The request timestamp is in microseconds, same as the event
		// timestamp we return.
		startTimestampNano := req.StartTimestamp * 1000
		deliverFrom = time.Unix(0, startTimestampNano)
	}

	// We just decode the address to make sure it's valid. But any
	// comparison for filtering happens on the string representation, as
	// that's easily comparable
	var addrString string
	if req.FilterAddr != "" {
		addr, err := address.DecodeAddress(req.FilterAddr, &tapParams)
		if err != nil {
			return fmt.Errorf("error decoding address: %w", err)
		}

		addrString, err = addr.EncodeAddress()
		if err != nil {
			return fmt.Errorf("error encoding address: %w", err)
		}
	}

	marshaler := func(event fn.Event) (*taprpc.ReceiveEvent, error) {
		e, ok := event.(*tapcustody.AssetReceiveEvent)
		if !ok {
			return nil, fmt.Errorf("invalid event type: %T", event)
		}

		rpcAddr, err := marshalAddr(&e.Address, r.cfg.TapAddrBook)
		if err != nil {
			return nil, fmt.Errorf("error marshaling addr: %w", err)
		}

		rpcStatus, err := marshalAddrEventStatus(e.Status)
		if err != nil {
			return nil, fmt.Errorf("error marshaling status: %w",
				err)
		}

		var errString string
		if e.Error != nil {
			errString = e.Error.Error()
		}

		return &taprpc.ReceiveEvent{
			Timestamp:          e.Timestamp().UnixMicro(),
			Address:            rpcAddr,
			Outpoint:           e.OutPoint.String(),
			Status:             rpcStatus,
			ConfirmationHeight: e.ConfirmationHeight,
			Error:              errString,
		}, nil
	}

	filter := func(event fn.Event) (bool, error) {
		var (
			eventAddrString string
			err             error
		)

		switch e := event.(type) {
		case *tapcustody.AssetReceiveEvent:
			eventAddrString, err = e.Address.EncodeAddress()
			if err != nil {
				return false, fmt.Errorf("error encoding "+
					"address: %w", err)
			}

		case *proof.BackoffWaitEvent:
			// We're not interested in any backoff events.
			return false, nil

		default:
			// We're not interested in any other events.
			return false, nil
		}

		// If we're not filtering on a specific address, we return all
		// events subject to the above type check.
		if addrString == "" {
			return true, nil
		}

		return eventAddrString == addrString, nil
	}

	return handleEvents[time.Time, *taprpc.ReceiveEvent](
		r.cfg.AssetCustodian, ntfnStream, marshaler, filter, r.quit,
		deliverFrom,
	)
}

// shouldNotifyAssetSendEvent returns true if the given AssetSendEvent matches
// all specified filter criteria. Unset filter values are ignored. If set, all
// filters must match (logical AND).
func shouldNotifyAssetSendEvent(event tapfreighter.AssetSendEvent,
	targetScriptKey fn.Option[btcec.PublicKey], targetLabel string) bool {

	// By default, if no filter values are provided, match on event.
	match := true

	// Filter by label if specified.
	if targetLabel != "" {
		match = match && (event.TransferLabel == targetLabel)
	}

	// Filter by target script key if specified.
	if targetScriptKey.IsSome() {
		// If script key is specified but there are no virtual packets,
		// early return as a match is impossible.
		if len(event.VirtualPackets) == 0 {
			return false
		}

		scriptKey := targetScriptKey.UnwrapToPtr()
		found := false

		for _, vPacket := range event.VirtualPackets {
			if found {
				break
			}

			for _, vOut := range vPacket.Outputs {
				if vOut.ScriptKey.PubKey == nil {
					continue
				}
				if vOut.ScriptKey.PubKey.IsEqual(scriptKey) {
					found = true
					break
				}
			}
		}

		match = match && found
	}

	return match
}

// SubscribeSendEvents registers a subscription to the event notification
// stream which relates to the asset sending process.
func (r *RPCServer) SubscribeSendEvents(req *taprpc.SubscribeSendEventsRequest,
	ntfnStream sendEventStream) error {

	var targetScriptKey fn.Option[btcec.PublicKey]
	if len(req.FilterScriptKey) > 0 {
		scriptKey, err := btcec.ParsePubKey(req.FilterScriptKey)
		if err != nil {
			return fmt.Errorf("error parsing script key: %w", err)
		}

		targetScriptKey = fn.MaybeSome(scriptKey)
	}

	// One resolver instance covers both historical replay and live event
	// processing for this subscription. Transfer asset information is
	// stable for any given asset_id, so the cache stays correct for the
	// lifetime of the stream.
	resolver := newTransferAssetInfoResolver(
		ntfnStream.Context(), r.cfg.TapAddrBook,
	)
	marshalEvent := func(event fn.Event) (*taprpc.SendEvent, error) {
		return marshalSendEvent(event, resolver)
	}

	// If a start timestamp is provided, first send historical events.
	if req.StartTimestamp > 0 {
		// Convert microseconds to time.Time
		startTime := time.Unix(0, req.StartTimestamp*1000)

		// Validate that the timestamp is not in the future.
		if startTime.After(time.Now()) {
			return fmt.Errorf("start_timestamp cannot be in the " +
				"future")
		}

		// Query completed transfers from the database with filters.
		ctxt, cancel := context.WithTimeout(
			context.Background(), fetchTimeout,
		)
		defer cancel()

		// Convert the targetScriptKey Option to a *btcec.PublicKey.
		var filterScriptKey *btcec.PublicKey
		targetScriptKey.WhenSome(func(key btcec.PublicKey) {
			filterScriptKey = &key
		})

		parcels, err := r.cfg.AssetStore.QueryCompletedParcels(
			ctxt, startTime, req.FilterLabel, filterScriptKey,
		)
		if err != nil {
			return fmt.Errorf("failed to query historical "+
				"parcels: %w", err)
		}

		rpcsLog.Infof("SubscribeSendEvents: found %d completed "+
			"parcels since %v (timestamp: %d)", len(parcels),
			startTime, req.StartTimestamp)

		// Send historical events in chronological order.
		for i, parcel := range parcels {
			rpcsLog.Debugf("SubscribeSendEvents: sending "+
				"historical event %d: transfer_time=%v, "+
				"label=%s", i+1, parcel.TransferTime,
				parcel.Label)

			// Reconstruct the send event from the parcel.
			event := tapfreighter.NewHistoricalAssetSendEvent(
				parcel, parcel.TransferTime,
			)

			// Since we already filtered at the database level, we
			// can directly send all events. Marshal and send the
			// event.
			rpcEvent, err := marshalEvent(event)
			if err != nil {
				rpcsLog.Errorf("Failed to marshal historical "+
					"send event: %v", err)

				return err
			}

			if err := ntfnStream.Send(rpcEvent); err != nil {
				return fmt.Errorf("failed to send historical "+
					"send event: %w", err)
			}
		}
	}

	// Now handle live events.
	shouldNotify := func(event fn.Event) (bool, error) {
		var e *tapfreighter.AssetSendEvent
		switch typedEvent := event.(type) {
		case *tapfreighter.AssetSendEvent:
			// Continue below.
			e = typedEvent

		case *proof.BackoffWaitEvent:
			// We're not interested in any backoff events.
			return false, nil

		default:
			return false, fmt.Errorf("invalid event type: %T",
				event)
		}

		return shouldNotifyAssetSendEvent(
			*e, targetScriptKey, req.FilterLabel,
		), nil
	}

	return handleEvents[bool, *taprpc.SendEvent](
		r.cfg.ChainPorter, ntfnStream, marshalEvent, shouldNotify,
		r.quit, false,
	)
}

// SubscribeMintEvents allows a caller to subscribe to mint events for asset
// creation batches.
func (r *RPCServer) SubscribeMintEvents(req *mintrpc.SubscribeMintEventsRequest,
	ntfnStream mintEventStream) error {

	marshaler := func(event fn.Event) (*mintrpc.MintEvent, error) {
		e, ok := event.(*tapgarden.AssetMintEvent)
		if !ok {
			return nil, fmt.Errorf("invalid event type: %T", event)
		}

		rpcState, err := marshalBatchState(e.Batch.State())
		if err != nil {
			return nil, fmt.Errorf("error marshaling batch state: "+
				"%w", err)
		}

		rpcBatch, err := marshalMintingBatch(e.Batch, req.ShortResponse)
		if err != nil {
			return nil, fmt.Errorf("error marshaling minting "+
				"batch: %w", err)
		}

		var errString string
		if e.Error != nil {
			errString = e.Error.Error()
		}

		return &mintrpc.MintEvent{
			Timestamp:  e.Timestamp().UnixMicro(),
			BatchState: rpcState,
			Error:      errString,
			Batch:      rpcBatch,
		}, nil
	}

	filter := func(event fn.Event) (bool, error) {
		_, ok := event.(*tapgarden.AssetMintEvent)
		if !ok {
			return false, fmt.Errorf("invalid event type: %T",
				event)
		}

		return true, nil
	}

	return handleEvents[bool, *mintrpc.MintEvent](
		r.cfg.AssetMinter, ntfnStream, marshaler, filter, r.quit,
		false,
	)
}

// handleEvents is a helper function that reads events from an event source and
// forwards them to an RPC stream.
func handleEvents[T any, Q any](eventSource fn.EventPublisher[fn.Event, T],
	stream EventStream[Q], marshaler func(fn.Event) (Q, error),
	filter func(fn.Event) (bool, error), quit <-chan struct{},
	deliverFrom T) error {

	// Create a new event subscriber and pass a copy to the event source.
	// We will then read events from the subscriber.
	eventSubscriber := fn.NewEventReceiver[fn.Event](fn.DefaultQueueSize)
	defer eventSubscriber.Stop()

	err := eventSource.RegisterSubscriber(
		eventSubscriber, false, deliverFrom,
	)
	if err != nil {
		return fmt.Errorf("failed to register event source "+
			"notifications subscription: %w", err)
	}

	// Remove the subscriber when we're done. Otherwise, the event source
	// will be blocked on sending new events, since we have a defer to stop
	// the concurrent queue above.
	defer func() {
		err := eventSource.RemoveSubscriber(eventSubscriber)
		if err != nil {
			rpcsLog.Errorf("Error unsubscribing subscriber: %v",
				err)
		}
	}()

	// Loop and read from the event subscription and forward to the RPC
	// stream.
	for {
		select {
		// Handle receiving a new event from the event source. The event
		// will be mapped to the RPC event type and sent over the
		// stream.
		case event := <-eventSubscriber.NewItemCreated.ChanOut():
			// Give the caller a chance to decide if this event
			// should be notified on or not.
			shouldNotify, err := filter(event)
			if err != nil {
				return fmt.Errorf("error filtering event: %w",
					err)
			}
			if !shouldNotify {
				continue
			}

			// We want the event, so let's marshal it to RPC and
			// send it out.
			rpcEvent, err := marshaler(event)
			if err != nil {
				return fmt.Errorf("failed to marshall event "+
					"into RPC event: %w", err)
			}

			err = stream.Send(rpcEvent)
			if err != nil {
				return fmt.Errorf("failed to RPC stream send "+
					"event: %w", err)
			}

		// Handle the case where the RPC stream is closed by the
		// client.
		case <-stream.Context().Done():
			// Don't return an error if a normal context
			// cancellation has occurred.
			isCanceledContext := errors.Is(
				stream.Context().Err(), context.Canceled,
			)
			if isCanceledContext {
				return nil
			}

			return stream.Context().Err()

		// Handle the case where the RPC server is shutting down.
		case <-quit:
			return nil
		}
	}
}

// marshallReceiveAssetEvent maps an asset receive event to its RPC counterpart.
func marshallReceiveAssetEvent(event fn.Event,
	db address.Storage) (*tapdevrpc.ReceiveAssetEvent, error) {

	switch e := event.(type) {
	case *proof.BackoffWaitEvent:
		// Map the transfer type to the RPC counterpart. We only
		// support the "receive" transfer type for asset receive events.
		var transferTypeRpc tapdevrpc.ProofTransferType
		switch e.TransferType {
		case proof.ReceiveTransferType:
			transferTypeRpc = proofTypeReceive
		default:
			return nil, fmt.Errorf("unexpected transfer type: %v",
				e.TransferType)
		}

		evt := &tapdevrpc.ProofTransferBackoffWaitEvent{
			Timestamp:    e.Timestamp().UnixMicro(),
			Backoff:      e.Backoff.Microseconds(),
			TriesCounter: e.TriesCounter,
			TransferType: transferTypeRpc,
		}
		return &tapdevrpc.ReceiveAssetEvent{
			Event: &receiveBackoff{
				ProofTransferBackoffWaitEvent: evt,
			},
		}, nil

	case *tapcustody.AssetReceiveEvent:
		rpcAddr, err := marshalAddr(&e.Address, db)
		if err != nil {
			return nil, fmt.Errorf("error marshaling addr: %w", err)
		}

		evt := &tapdevrpc.AssetReceiveCompleteEvent{
			Timestamp: e.Timestamp().UnixMicro(),
			Address:   rpcAddr,
			Outpoint:  e.OutPoint.String(),
		}
		return &tapdevrpc.ReceiveAssetEvent{
			Event: &receiveComplete{
				AssetReceiveCompleteEvent: evt,
			},
		}, nil

	default:
		return nil, fmt.Errorf("unknown event type: %T", e)
	}
}

// marshallSendAssetEvent maps an asset send event to its RPC counterpart.
func marshallSendAssetEvent(event fn.Event) (*tapdevrpc.SendAssetEvent, error) {
	switch e := event.(type) {
	case *tapfreighter.AssetSendEvent:
		evt := &tapdevrpc.ExecuteSendStateEvent{
			Timestamp: e.Timestamp().UnixMicro(),
			SendState: e.SendState.String(),
		}
		return &tapdevrpc.SendAssetEvent{
			Event: &sendExecute{
				ExecuteSendStateEvent: evt,
			},
		}, nil

	case *proof.BackoffWaitEvent:
		// Map the transfer type to the RPC counterpart. We only
		// support the send transfer type for asset send events.
		var transferTypeRpc tapdevrpc.ProofTransferType
		switch e.TransferType {
		case proof.SendTransferType:
			transferTypeRpc = proofTypeSend
		default:
			return nil, fmt.Errorf("unexpected transfer type: %v",
				e.TransferType)
		}

		evt := &tapdevrpc.ProofTransferBackoffWaitEvent{
			Timestamp:    e.Timestamp().UnixMicro(),
			Backoff:      e.Backoff.Microseconds(),
			TriesCounter: e.TriesCounter,
			TransferType: transferTypeRpc,
		}
		return &tapdevrpc.SendAssetEvent{
			Event: &sendBackoff{
				ProofTransferBackoffWaitEvent: evt,
			},
		}, nil

	default:
		return nil, fmt.Errorf("unknown event type: %T", e)
	}
}

// marshalSendEvent marshals an asset send event into the RPC counterpart.
//
// resolver populates the group_key and asset_type fields on any embedded
// transfer's inputs and outputs. It may be nil for callers that do not need
// enriched transfer metadata.
func marshalSendEvent(event fn.Event,
	resolver *transferAssetInfoResolver) (*taprpc.SendEvent, error) {

	e, ok := event.(*tapfreighter.AssetSendEvent)
	if !ok {
		return nil, fmt.Errorf("invalid event type: %T", event)
	}

	result := &taprpc.SendEvent{
		Timestamp:             e.Timestamp().UnixMicro(),
		SendState:             e.SendState.String(),
		VirtualPackets:        make([][]byte, len(e.VirtualPackets)),
		PassiveVirtualPackets: make([][]byte, len(e.PassivePackets)),
		TransferLabel:         e.TransferLabel,
		NextSendState:         e.NextSendState.String(),
	}

	if e.Error != nil {
		result.Error = e.Error.Error()
	}

	var err error
	for idx, vPkt := range e.VirtualPackets {
		result.VirtualPackets[idx], err = tappsbt.Encode(vPkt)
		if err != nil {
			return nil, fmt.Errorf("error encoding virtual "+
				"packet: %w", err)
		}
	}
	for idx, vPkt := range e.PassivePackets {
		result.PassiveVirtualPackets[idx], err = tappsbt.Encode(vPkt)
		if err != nil {
			return nil, fmt.Errorf("error encoding virtual "+
				"packet: %w", err)
		}
	}

	if e.Parcel != nil {
		switch e.Parcel.(type) {
		case *tapfreighter.AddressParcel:
			result.ParcelType =
				taprpc.ParcelType_PARCEL_TYPE_ADDRESS

		case *tapfreighter.PreSignedParcel:
			result.ParcelType =
				taprpc.ParcelType_PARCEL_TYPE_PRE_SIGNED

		case *tapfreighter.PendingParcel:
			result.ParcelType =
				taprpc.ParcelType_PARCEL_TYPE_PENDING

		case *tapfreighter.PreAnchoredParcel:
			result.ParcelType =
				taprpc.ParcelType_PARCEL_TYPE_PRE_ANCHORED

		case nil:
			// For historical events, we don't have the original
			// parcel. Use a default parcel type.
			result.ParcelType =
				taprpc.ParcelType_PARCEL_TYPE_ADDRESS

		default:
			return nil, fmt.Errorf("unknown parcel type %T",
				e.Parcel)
		}
	}

	if e.AnchorTx != nil {
		var (
			psbtBuf, finalTxBuf bytes.Buffer
			changeOutputIndex   int32
			lockedOutpoints     []*taprpc.OutPoint
		)
		if e.AnchorTx.FundedPsbt != nil {
			fundedPsbt := e.AnchorTx.FundedPsbt
			changeOutputIndex = fundedPsbt.ChangeOutputIndex

			if fundedPsbt.Pkt == nil {
				return nil, fmt.Errorf("funded PSBT is missing")
			}

			err = fundedPsbt.Pkt.Serialize(&psbtBuf)
			if err != nil {
				return nil, fmt.Errorf("error serializing "+
					"funded PSBT: %w", err)
			}

			for idx := range fundedPsbt.LockedUTXOs {
				utxo := fundedPsbt.LockedUTXOs[idx]
				lockedOutpoints = append(
					lockedOutpoints, &taprpc.OutPoint{
						Txid:        utxo.Hash[:],
						OutputIndex: utxo.Index,
					},
				)
			}
		}

		if e.AnchorTx.FinalTx != nil {
			err = e.AnchorTx.FinalTx.Serialize(&finalTxBuf)
			if err != nil {
				return nil, fmt.Errorf("error serializing "+
					"final tx: %w", err)
			}
		}

		result.AnchorTransaction = &taprpc.AnchorTransaction{
			AnchorPsbt:         psbtBuf.Bytes(),
			ChangeOutputIndex:  changeOutputIndex,
			ChainFeesSats:      e.AnchorTx.ChainFees,
			TargetFeeRateSatKw: int32(e.AnchorTx.TargetFeeRate),
			LndLockedUtxos:     lockedOutpoints,
			FinalTx:            finalTxBuf.Bytes(),
		}
	}

	if e.Transfer != nil {
		result.Transfer, err = marshalOutboundParcel(
			e.Transfer, resolver,
		)
		if err != nil {
			return nil, fmt.Errorf("error marshaling transfer: %w",
				err)
		}
	}

	return result, nil
}

// marshalVerboseBatch marshals a minting batch into the RPC counterpart.
func marshalVerboseBatch(params chaincfg.Params, batch *tapgarden.VerboseBatch,
	verbose bool, skipSeedlings bool) (*mintrpc.VerboseBatch, error) {

	rpcMintingBatch, err := marshalMintingBatch(
		batch.MintingBatch, skipSeedlings,
	)
	if err != nil {
		return nil, err
	}

	rpcBatch := &mintrpc.VerboseBatch{
		Batch: rpcMintingBatch,
	}

	// If we don't need to include the seedlings, we can return here.
	if skipSeedlings {
		return rpcBatch, nil
	}

	// No sprouts, so we marshal the seedlings.
	// We only need to convert the seedlings to unsealed seedlings.
	if len(batch.UnsealedSeedlings) > 0 {
		rpcBatch.UnsealedAssets, err = marshalUnsealedSeedlings(
			params, verbose, batch.UnsealedSeedlings,
		)
		if err != nil {
			return nil, err
		}

		rpcBatch.Batch.Assets = nil
	}

	return rpcBatch, nil
}

// marshalMintingBatch marshals a minting batch into the RPC counterpart.
func marshalMintingBatch(batch *tapgarden.MintingBatch,
	skipSeedlings bool) (*mintrpc.MintingBatch, error) {

	rpcBatchState, err := marshalBatchState(batch.State())
	if err != nil {
		return nil, err
	}

	rpcBatch := &mintrpc.MintingBatch{
		BatchKey:   batch.BatchKey.PubKey.SerializeCompressed(),
		State:      rpcBatchState,
		CreatedAt:  batch.CreationTime.UTC().Unix(),
		HeightHint: batch.HeightHint,
	}

	// If we have the genesis packet available (funded+signed), then we'll
	// display the txid as well.
	if batch.GenesisPacket != nil {
		rpcBatch.BatchPsbt, err = fn.Serialize(batch.GenesisPacket.Pkt)
		if err != nil {
			return nil, fmt.Errorf("error serializing batch PSBT: "+
				"%w", err)
		}

		if batch.State() > tapgarden.BatchStateFrozen {
			batchTx, err := psbt.Extract(batch.GenesisPacket.Pkt)
			if err == nil {
				rpcBatch.BatchTxid = batchTx.TxHash().String()
			} else {
				rpcsLog.Errorf("unable to extract batch tx: %v",
					err)
			}
		}
	}

	// If we don't need to include the seedlings, we can return here.
	if skipSeedlings {
		return rpcBatch, nil
	}

	// When we have sprouts, then they represent the same assets as the
	// seedlings but in a more "grown up" state. So in that case we only
	// marshal the sprouts.
	switch {
	// We have sprouts, ignore seedlings.
	case batch.RootAssetCommitment != nil &&
		len(batch.RootAssetCommitment.CommittedAssets()) > 0:

		rpcBatch.Assets = marshalSprouts(
			batch.RootAssetCommitment.CommittedAssets(),
			batch.AssetMetas,
		)

	// No sprouts, so we marshal the seedlings.
	case len(batch.Seedlings) > 0:
		rpcBatch.Assets, err = marshalSeedlings(batch.Seedlings)
		if err != nil {
			return nil, err
		}
	}

	return rpcBatch, nil
}

// marshalSeedling marshals a seedling into the RPC counterpart.
func marshalSeedling(seedling *tapgarden.Seedling) (*mintrpc.PendingAsset,
	error) {

	var (
		scriptKey        *taprpc.ScriptKey
		groupKeyBytes    []byte
		groupInternalKey *taprpc.KeyDescriptor
		groupAnchor      string
		seedlingMeta     *taprpc.AssetMeta
		newGroupedAsset  bool
	)

	if seedling.ScriptKey.PubKey != nil {
		scriptKey = rpcutils.MarshalScriptKey(seedling.ScriptKey)
	}

	if seedling.HasGroupKey() {
		groupKey := seedling.GroupInfo.GroupKey
		groupKeyBytes = groupKey.GroupPubKey.SerializeCompressed()
	}

	if seedling.GroupInternalKey != nil {
		groupInternalKey = rpcutils.MarshalKeyDescriptor(
			*seedling.GroupInternalKey,
		)
	}

	if seedling.GroupAnchor != nil {
		groupAnchor = *seedling.GroupAnchor
	}

	if seedling.EnableEmission {
		newGroupedAsset = true
	}

	if seedling.Meta != nil {
		seedlingMeta = &taprpc.AssetMeta{
			MetaHash: fn.ByteSlice(
				seedling.Meta.MetaHash(),
			),
			Data: seedling.Meta.Data,
			Type: taprpc.AssetMetaType(seedling.Meta.Type),
		}
	}

	assetVersion, err := rpcutils.MarshalAssetVersion(
		seedling.AssetVersion,
	)
	if err != nil {
		return nil, err
	}

	return &mintrpc.PendingAsset{
		AssetType:          taprpc.AssetType(seedling.AssetType),
		AssetVersion:       assetVersion,
		Name:               seedling.AssetName,
		AssetMeta:          seedlingMeta,
		Amount:             seedling.Amount,
		ScriptKey:          scriptKey,
		GroupKey:           groupKeyBytes,
		GroupAnchor:        groupAnchor,
		GroupInternalKey:   groupInternalKey,
		GroupTapscriptRoot: seedling.GroupTapscriptRoot,
		NewGroupedAsset:    newGroupedAsset,
	}, nil
}

// marshalUnsealedSeedling marshals an unsealed seedling into the RPC
// counterpart.
func marshalUnsealedSeedling(params chaincfg.Params, verbose bool,
	seedling *tapgarden.UnsealedSeedling) (*mintrpc.UnsealedAsset, error) {

	var (
		groupVirtualTx   *taprpc.GroupVirtualTx
		groupReq         *taprpc.GroupKeyRequest
		groupVirtualPsbt string
		err              error
	)

	rpcSeedling, err := marshalSeedling(seedling.Seedling)
	if err != nil {
		return nil, err
	}

	if verbose && seedling.PendingAssetGroup != nil {
		groupVirtualTx, err = rpcutils.MarshalGroupVirtualTx(
			&seedling.PendingAssetGroup.VirtualTx,
		)
		if err != nil {
			return nil, err
		}

		groupReq, err = rpcutils.MarshalGroupKeyRequest(
			&seedling.PendingAssetGroup.KeyRequest,
		)
		if err != nil {
			return nil, err
		}

		// Generate PSBT equivalent of the group virtual tx.
		groupVirtualPacket, err := seedling.PendingAssetGroup.PSBT(
			params,
		)
		if err != nil {
			return nil, fmt.Errorf("error getting group virtual "+
				"PSBT for unsealed seedling: %w", err)
		}

		// Serialize PSBT to bytes.
		psbtBytes, err := fn.Serialize(groupVirtualPacket)
		if err != nil {
			return nil, fmt.Errorf("error serializing group "+
				"virtual PSBT for unsealed seedling: %w", err)
		}

		groupVirtualPsbt = base64.StdEncoding.EncodeToString(psbtBytes)
	}

	return &mintrpc.UnsealedAsset{
		Asset:            rpcSeedling,
		GroupVirtualTx:   groupVirtualTx,
		GroupVirtualPsbt: groupVirtualPsbt,
		GroupKeyRequest:  groupReq,
	}, nil
}

// marshalSeedlings marshals the seedlings into the RPC counterpart.
func marshalSeedlings(
	seedlings map[string]*tapgarden.Seedling) ([]*mintrpc.PendingAsset,
	error) {

	return fn.MapErr(maps.Values(seedlings), marshalSeedling)
}

// marshalUnsealedSeedlings marshals the unsealed seedlings into the RPC
// counterpart.
func marshalUnsealedSeedlings(params chaincfg.Params, verbose bool,
	seedlings map[string]*tapgarden.UnsealedSeedling) (
	[]*mintrpc.UnsealedAsset, error) {

	rpcAssets := make([]*mintrpc.UnsealedAsset, 0, len(seedlings))
	for _, seedling := range seedlings {
		nextSeedling, err := marshalUnsealedSeedling(
			params, verbose, seedling,
		)
		if err != nil {
			return nil, err
		}

		rpcAssets = append(rpcAssets, nextSeedling)
	}

	return rpcAssets, nil
}

// marshalSprouts marshals the sprouts into the RPC counterpart.
func marshalSprouts(sprouts []*asset.Asset,
	metas tapgarden.AssetMetas) []*mintrpc.PendingAsset {

	rpcAssets := make([]*mintrpc.PendingAsset, 0, len(sprouts))
	for _, sprout := range sprouts {
		var (
			groupKeyBytes      []byte
			groupTapscriptRoot []byte
			groupInternalKey   *taprpc.KeyDescriptor
			assetMeta          *taprpc.AssetMeta
		)

		if metas != nil {
			serializedScriptKey := asset.ToSerialized(
				sprout.ScriptKey.PubKey,
			)
			if m, ok := metas[serializedScriptKey]; ok && m != nil {
				assetMeta = &taprpc.AssetMeta{
					MetaHash: fn.ByteSlice(m.MetaHash()),
					Data:     m.Data,
					Type:     taprpc.AssetMetaType(m.Type),
				}
			}
		}

		if sprout.GroupKey != nil {
			grp := sprout.GroupKey
			groupKeyBytes = grp.GroupPubKey.SerializeCompressed()
			groupTapscriptRoot = grp.TapscriptRoot
			groupInternalKey = rpcutils.MarshalKeyDescriptor(
				grp.RawKey,
			)
		}

		rpcAssets = append(rpcAssets, &mintrpc.PendingAsset{
			AssetType:          taprpc.AssetType(sprout.Type),
			Name:               sprout.Tag,
			AssetMeta:          assetMeta,
			Amount:             sprout.Amount,
			GroupKey:           groupKeyBytes,
			GroupInternalKey:   groupInternalKey,
			GroupTapscriptRoot: groupTapscriptRoot,
			ScriptKey: rpcutils.MarshalScriptKey(
				sprout.ScriptKey,
			),
		})
	}

	return rpcAssets
}

// marshalBatchState converts the batch state field into its RPC counterpart.
func marshalBatchState(state tapgarden.BatchState) (mintrpc.BatchState, error) {
	switch state {
	case tapgarden.BatchStatePending:
		return mintrpc.BatchState_BATCH_STATE_PENDING, nil

	case tapgarden.BatchStateFrozen:
		return mintrpc.BatchState_BATCH_STATE_FROZEN, nil

	case tapgarden.BatchStateCommitted:
		return mintrpc.BatchState_BATCH_STATE_COMMITTED, nil

	case tapgarden.BatchStateBroadcast:
		return mintrpc.BatchState_BATCH_STATE_BROADCAST, nil

	case tapgarden.BatchStateConfirmed:
		return mintrpc.BatchState_BATCH_STATE_CONFIRMED, nil

	case tapgarden.BatchStateFinalized:
		return mintrpc.BatchState_BATCH_STATE_FINALIZED, nil

	case tapgarden.BatchStateSeedlingCancelled:
		return mintrpc.BatchState_BATCH_STATE_SEEDLING_CANCELLED, nil

	case tapgarden.BatchStateSproutCancelled:
		return mintrpc.BatchState_BATCH_STATE_SPROUT_CANCELLED, nil

	default:
		return 0, fmt.Errorf("unknown batch state: %v", state)
	}
}

func (r *RPCServer) FetchAssetMeta(ctx context.Context,
	req *taprpc.FetchAssetMetaRequest) (*taprpc.FetchAssetMetaResponse,
	error) {

	var (
		assetMeta *proof.MetaReveal
		err       error
	)

	switch {
	case req.GetAssetId() != nil:
		if len(req.GetAssetId()) != sha256.Size {
			return nil, fmt.Errorf("asset ID must be 32 bytes")
		}

		var assetID asset.ID
		copy(assetID[:], req.GetAssetId())

		assetMeta, err = r.cfg.AddrBook.FetchAssetMetaForAsset(
			ctx, assetID,
		)

	case req.GetAssetIdStr() != "":
		if len(req.GetAssetIdStr()) != hex.EncodedLen(sha256.Size) {
			return nil, fmt.Errorf("asset ID must be 32 bytes")
		}

		var assetIDBytes []byte
		assetIDBytes, err = hex.DecodeString(req.GetAssetIdStr())
		if err != nil {
			return nil, fmt.Errorf("error hex decoding asset ID: "+
				"%w", err)
		}

		var assetID asset.ID
		copy(assetID[:], assetIDBytes)

		assetMeta, err = r.cfg.AddrBook.FetchAssetMetaForAsset(
			ctx, assetID,
		)

	case req.GetMetaHash() != nil:
		if len(req.GetMetaHash()) != sha256.Size {
			return nil, fmt.Errorf("meta hash must be 32 bytes")
		}

		var metaHash [asset.MetaHashLen]byte
		copy(metaHash[:], req.GetMetaHash())

		assetMeta, err = r.cfg.AddrBook.FetchAssetMetaByHash(
			ctx, metaHash,
		)

	case req.GetMetaHashStr() != "":
		if len(req.GetMetaHashStr()) != hex.EncodedLen(sha256.Size) {
			return nil, fmt.Errorf("meta hash must be 32 bytes")
		}

		var metaHashBytes []byte
		metaHashBytes, err = hex.DecodeString(req.GetMetaHashStr())
		if err != nil {
			return nil, fmt.Errorf("error hex decoding meta hash: "+
				"%w", err)
		}

		var metaHash [asset.MetaHashLen]byte
		copy(metaHash[:], metaHashBytes)

		assetMeta, err = r.cfg.AddrBook.FetchAssetMetaByHash(
			ctx, metaHash,
		)

	default:
		return nil, fmt.Errorf("either asset ID or meta hash must " +
			"be set")
	}
	if err != nil {
		return nil, fmt.Errorf("unable to fetch asset "+
			"meta: %w", err)
	}

	// Marshal odd types into the RPC format.
	rpcUnknownOddTypes := make(map[uint64][]byte)
	for tlvType, val := range assetMeta.UnknownOddTypes {
		rpcUnknownOddTypes[uint64(tlvType)] = val
	}

	if len(assetMeta.UnknownOddTypes) == 0 {
		rpcUnknownOddTypes = nil
	}

	// Marshal canonical universe URLs into the RPC format.
	canonicalUniUrls := fn.MapOptionZ(
		assetMeta.CanonicalUniverses, func(urls []url.URL) []string {
			return fn.Map(urls, func(urlAddr url.URL) string {
				return urlAddr.String()
			})
		},
	)

	// Marshal the asset delegation key into the RPC format.
	rpcDelegationKey := fn.MapOptionZ(
		assetMeta.DelegationKey, func(key btcec.PublicKey) []byte {
			return key.SerializeCompressed()
		},
	)

	metaHash := assetMeta.MetaHash()
	return &taprpc.FetchAssetMetaResponse{
		Data:                  assetMeta.Data,
		Type:                  taprpc.AssetMetaType(assetMeta.Type),
		MetaHash:              metaHash[:],
		UnknownOddTypes:       rpcUnknownOddTypes,
		DecimalDisplay:        assetMeta.DecimalDisplay.UnwrapOr(0),
		UniverseCommitments:   assetMeta.UniverseCommitments,
		CanonicalUniverseUrls: canonicalUniUrls,
		DelegationKey:         rpcDelegationKey,
	}, nil
}

// MarshalUniProofType marshals the universe proof type into the RPC
// counterpart.
func MarshalUniProofType(
	proofType universe.ProofType) (unirpc.ProofType, error) {

	switch proofType {
	case universe.ProofTypeUnspecified:
		return unirpc.ProofType_PROOF_TYPE_UNSPECIFIED, nil
	case universe.ProofTypeIssuance:
		return unirpc.ProofType_PROOF_TYPE_ISSUANCE, nil
	case universe.ProofTypeTransfer:
		return unirpc.ProofType_PROOF_TYPE_TRANSFER, nil

	default:
		return 0, fmt.Errorf("unknown universe proof type: %v",
			proofType)
	}
}

// MarshalUniID marshals the universe ID into the RPC counterpart.
func MarshalUniID(id universe.Identifier) (*unirpc.ID, error) {
	var uniID unirpc.ID

	if id.GroupKey != nil {
		uniID.Id = &unirpc.ID_GroupKey{
			GroupKey: schnorr.SerializePubKey(id.GroupKey),
		}
	} else {
		uniID.Id = &unirpc.ID_AssetId{
			AssetId: id.AssetID[:],
		}
	}

	proofTypeRpc, err := MarshalUniProofType(id.ProofType)
	if err != nil {
		return nil, fmt.Errorf("unable to marshal proof type: %w", err)
	}
	uniID.ProofType = proofTypeRpc

	return &uniID, nil
}

// marshalMssmtNode marshals a MS-SMT node into the RPC counterpart.
func marshalMssmtNode(node mssmt.Node) *unirpc.MerkleSumNode {
	nodeHash := node.NodeHash()

	return &unirpc.MerkleSumNode{
		RootHash: nodeHash[:],
		RootSum:  int64(node.NodeSum()),
	}
}

// marshalUniverseRoot marshals the universe root into the RPC counterpart.
func marshalUniverseRoot(node universe.Root) (*unirpc.UniverseRoot, error) {
	// There was no old base root, so we'll just return a blank root.
	if node.Node == nil {
		return &unirpc.UniverseRoot{}, nil
	}
	mssmtRoot := marshalMssmtNode(node.Node)

	rpcGroupedAssets := make(map[string]uint64, len(node.GroupedAssets))
	for assetID, amount := range node.GroupedAssets {
		rpcGroupedAssets[assetID.String()] = amount
	}

	uniID, err := MarshalUniID(node.ID)
	if err != nil {
		return nil, err
	}

	return &unirpc.UniverseRoot{
		Id:               uniID,
		MssmtRoot:        mssmtRoot,
		AssetName:        node.AssetName,
		AmountsByAssetId: rpcGroupedAssets,
	}, nil
}

// MultiverseRoot returns the root of the multiverse tree. This is useful to
// determine the equality of two multiverse trees, since the root can directly
// be compared to another multiverse root to find out if a sync is required.
func (r *RPCServer) MultiverseRoot(ctx context.Context,
	req *unirpc.MultiverseRootRequest) (*unirpc.MultiverseRootResponse,
	error) {

	proofType, err := UnmarshalUniProofType(req.ProofType)
	if err != nil {
		return nil, fmt.Errorf("invalid req."+
			"proof_type (%v): %w", req.ProofType, err)
	}

	if proofType == universe.ProofTypeUnspecified {
		return nil, fmt.Errorf("req.proof_type must be specified")
	}

	filterByIDs := make([]universe.Identifier, len(req.SpecificIds))
	for idx, rpcID := range req.SpecificIds {
		filterByIDs[idx], err = UnmarshalUniID(rpcID)
		if err != nil {
			return nil, fmt.Errorf("parse req."+
				"specific_ids[%d]: %w", idx, err)
		}

		// Allow the RPC user to not specify the proof type for each ID
		// individually since the outer one is mandatory.
		if filterByIDs[idx].ProofType == universe.ProofTypeUnspecified {
			filterByIDs[idx].ProofType = proofType
		}

		if filterByIDs[idx].ProofType != proofType {
			return nil, fmt.Errorf("req."+
				"specific_ids[%d].proof_type=%v conflicts "+
				"with req.proof_type=%v", idx,
				filterByIDs[idx].ProofType, proofType)
		}
	}

	rootNode, err := r.cfg.UniverseArchive.MultiverseRoot(
		ctx, proofType, filterByIDs,
	)
	if err != nil {
		return nil, fmt.Errorf("fetch root "+
			"(proof_type=%v, filter_count=%d): %w", proofType,
			len(filterByIDs), err)
	}

	var resp unirpc.MultiverseRootResponse
	rootNode.WhenSome(func(node universe.MultiverseRoot) {
		resp.MultiverseRoot = marshalMssmtNode(node)
	})

	return &resp, nil
}

// unmarshalUniSortDirection maps the RPC SortDirection enum to the
// internal universe type. The RPC enum uses DESC=0, ASC=1, while
// the internal type uses ASC=0, DESC=1.
func unmarshalUniSortDirection(
	d taprpc.SortDirection) universe.SortDirection {

	switch d {
	case taprpc.SortDirection_SORT_DIRECTION_ASC:
		return universe.SortAscending
	case taprpc.SortDirection_SORT_DIRECTION_DESC:
		return universe.SortDescending
	default:
		return universe.SortAscending
	}
}

// unmarshalUniSyncStatsSort parses the RPC asset query sort field into
// the native sync stats sort counterpart.
func unmarshalUniSyncStatsSort(
	rpcSort unirpc.AssetQuerySort) (universe.SyncStatsSort, error) {

	switch rpcSort {
	case unirpc.AssetQuerySort_SORT_BY_NONE:
		return universe.SortByNone, nil

	case unirpc.AssetQuerySort_SORT_BY_ASSET_NAME:
		return universe.SortByAssetName, nil

	case unirpc.AssetQuerySort_SORT_BY_ASSET_ID:
		return universe.SortByAssetID, nil

	case unirpc.AssetQuerySort_SORT_BY_ASSET_TYPE:
		return universe.SortByAssetType, nil

	case unirpc.AssetQuerySort_SORT_BY_TOTAL_SYNCS:
		return universe.SortByTotalSyncs, nil

	case unirpc.AssetQuerySort_SORT_BY_TOTAL_PROOFS:
		return universe.SortByTotalProofs, nil

	case unirpc.AssetQuerySort_SORT_BY_GENESIS_HEIGHT:
		return universe.SortByGenesisHeight, nil

	case unirpc.AssetQuerySort_SORT_BY_TOTAL_SUPPLY:
		return universe.SortByTotalSupply, nil

	default:
		return 0, fmt.Errorf("unknown asset query sort: %v", rpcSort)
	}
}

// validatePage validates the pagination parameters for universe
// queries.
func validatePage(offset, limit int32) error {
	if offset < 0 {
		return fmt.Errorf("invalid request offset: %d", offset)
	}
	if limit < 0 || limit > universe.MaxPageSize {
		return fmt.Errorf("invalid request limit: %d", limit)
	}

	return nil
}

// AssetRoots queries for the known Universe roots associated with each known
// asset. These roots represent the supply/audit state for each known asset.
func (r *RPCServer) AssetRoots(ctx context.Context,
	req *unirpc.AssetRootRequest) (*unirpc.AssetRootResponse, error) {

	if err := validatePage(req.Offset, req.Limit); err != nil {
		return nil, fmt.Errorf("invalid page "+
			"(offset=%d, limit=%d): %w", req.Offset, req.Limit,
			err)
	}

	// Check the rate limiter to see if we need to wait at all. If not
	// then this'll be a noop.
	if err := r.proofQueryRateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("rate limiter: %w",
			err)
	}

	// Default to RequestPageSize if no limit is set, and query one
	// extra row to determine if there are more results.
	limit := req.Limit
	if limit == 0 {
		limit = universe.RequestPageSize
	}

	// First, we'll retrieve the full set of known asset Universe roots.
	sortDir := unmarshalUniSortDirection(req.Direction)
	assetRoots, err := r.cfg.UniverseArchive.RootNodes(
		ctx, universe.RootNodesQuery{
			WithAmountsById: req.WithAmountsById,
			SortDirection:   sortDir,
			Offset:          req.Offset,
			Limit:           limit + 1,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("fetch root nodes "+
			"(offset=%d, limit=%d): %w", req.Offset, limit, err)
	}

	hasMore := int32(len(assetRoots)) > limit
	if hasMore {
		assetRoots = assetRoots[:limit]
	}

	resp := &unirpc.AssetRootResponse{
		UniverseRoots: make(
			map[string]*unirpc.UniverseRoot, len(assetRoots),
		),
		HasMore: hasMore,
	}

	// Retrieve config for use in filtering asset roots based on sync export
	// settings.
	syncConfigs, err := r.cfg.UniverseFederation.QuerySyncConfigs(ctx)
	if err != nil {
		return nil, fmt.Errorf("query sync "+
			"configs: %w", err)
	}

	// For each universe root, marshal it into the RPC form, taking care to
	// specify the proper universe ID.
	for _, assetRoot := range assetRoots {
		idStr := assetRoot.ID.String()

		// Skip this asset if it's not configured for sync export.
		if !syncConfigs.IsSyncExportEnabled(assetRoot.ID) {
			continue
		}

		resp.UniverseRoots[idStr], err = marshalUniverseRoot(assetRoot)
		if err != nil {
			return nil, fmt.Errorf("marshal root "+
				"%v: %w", assetRoot.ID.StringForLog(), err)
		}
	}

	return resp, nil
}

// UnmarshalUniProofType parses the RPC universe proof type into the native
// counterpart.
func UnmarshalUniProofType(rpcType unirpc.ProofType) (universe.ProofType,
	error) {

	switch rpcType {
	case unirpc.ProofType_PROOF_TYPE_UNSPECIFIED:
		return universe.ProofTypeUnspecified, nil

	case unirpc.ProofType_PROOF_TYPE_ISSUANCE:
		return universe.ProofTypeIssuance, nil

	case unirpc.ProofType_PROOF_TYPE_TRANSFER:
		return universe.ProofTypeTransfer, nil

	default:
		return 0, fmt.Errorf("unknown universe proof type: %v", rpcType)
	}
}

// unmarshalAssetSyncConfig parses the RPC asset sync config into the native
// counterpart.
func unmarshalAssetSyncConfig(
	config *unirpc.AssetFederationSyncConfig) (*universe.FedUniSyncConfig,
	error) {

	if config == nil {
		return nil, fmt.Errorf("empty universe sync config")
	}

	// Parse the universe ID from the RPC form.
	uniID, err := UnmarshalUniID(config.Id)
	if err != nil {
		return nil, fmt.Errorf("unable to parse universe id: %w",
			err)
	}

	return &universe.FedUniSyncConfig{
		UniverseID:      uniID,
		AllowSyncInsert: config.AllowSyncInsert,
		AllowSyncExport: config.AllowSyncExport,
	}, nil
}

// UnmarshalUniID parses the RPC universe ID into the native counterpart.
// Callers are responsible for wrapping returned errors with the specific
// request field name they unmarshalled, since this helper has multiple
// call sites (req.id, req.specific_ids[i], universe_key.id, ...).
func UnmarshalUniID(rpcID *unirpc.ID) (universe.Identifier, error) {
	if rpcID == nil {
		return universe.Identifier{}, fmt.Errorf("id must be set")
	}

	// Unmarshal the proof type.
	proofType, err := UnmarshalUniProofType(rpcID.ProofType)
	if err != nil {
		return universe.Identifier{}, fmt.Errorf("unable to "+
			"unmarshal id.proof_type (%v): %w", rpcID.ProofType,
			err)
	}
	switch {
	case rpcID.GetAssetId() != nil:
		var assetID asset.ID
		copy(assetID[:], rpcID.GetAssetId())

		return universe.Identifier{
			AssetID:   assetID,
			ProofType: proofType,
		}, nil

	case rpcID.GetAssetIdStr() != "":
		assetIDBytes, err := hex.DecodeString(rpcID.GetAssetIdStr())
		if err != nil {
			return universe.Identifier{}, fmt.Errorf("hex-"+
				"decode id.asset_id_str (%q): %w",
				rpcID.GetAssetIdStr(), err)
		}

		// TODO(roasbeef): reuse with above

		var assetID asset.ID
		copy(assetID[:], assetIDBytes)

		return universe.Identifier{
			AssetID:   assetID,
			ProofType: proofType,
		}, nil

	case rpcID.GetGroupKey() != nil:
		groupKey, err := rpcutils.ParseUserKey(rpcID.GetGroupKey())
		if err != nil {
			return universe.Identifier{}, fmt.Errorf("parse "+
				"id.group_key (%x): %w", rpcID.GetGroupKey(),
				err)
		}

		return universe.Identifier{
			GroupKey:  groupKey,
			ProofType: proofType,
		}, nil

	case rpcID.GetGroupKeyStr() != "":
		groupKeyBytes, err := hex.DecodeString(rpcID.GetGroupKeyStr())
		if err != nil {
			return universe.Identifier{}, fmt.Errorf("hex-"+
				"decode id.group_key_str (%q): %w",
				rpcID.GetGroupKeyStr(), err)
		}

		// TODO(roasbeef): reuse with above

		groupKey, err := rpcutils.ParseUserKey(groupKeyBytes)
		if err != nil {
			return universe.Identifier{}, fmt.Errorf("parse "+
				"id.group_key_str (%q): %w",
				rpcID.GetGroupKeyStr(), err)
		}

		return universe.Identifier{
			GroupKey:  groupKey,
			ProofType: proofType,
		}, nil

	default:
		return universe.Identifier{}, fmt.Errorf("id must set one " +
			"of {asset_id, asset_id_str, group_key, " +
			"group_key_str}")
	}
}

// QueryAssetRoots attempts to locate the current Universe root for a specific
// asset. This asset can be identified by its asset ID or group key.
func (r *RPCServer) QueryAssetRoots(ctx context.Context,
	req *unirpc.AssetRootQuery) (*unirpc.QueryRootResponse, error) {

	universeID, err := UnmarshalUniID(req.Id)
	if err != nil {
		return nil, fmt.Errorf("unmarshal "+
			"universe id: %w", err)
	}

	// Attempt to retrieve the issuance universe root.
	rpcsLog.Debugf("Querying for asset (group) issuance universe root "+
		"for %v", spew.Sdump(universeID))

	universeID.ProofType = universe.ProofTypeIssuance

	// Ensure proof export is enabled for the given universe.
	syncConfigs, err := r.cfg.UniverseFederation.QuerySyncConfigs(ctx)
	if err != nil {
		return nil, fmt.Errorf("query sync "+
			"configs: %w", err)
	}

	if !syncConfigs.IsSyncExportEnabled(universeID) {
		return nil, fmt.Errorf("proof export "+
			"disabled for universe %v",
			universeID.StringForLog())
	}

	// Check the rate limiter to see if we need to wait at all. If not then
	// this'll be a noop.
	if err = r.proofQueryRateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("rate "+
			"limiter: %w", err)
	}

	// Query for both an issuance and transfer universe root.
	assetRoots, err := r.queryAssetProofRoots(ctx, universeID)
	if err != nil {
		return nil, fmt.Errorf("query roots "+
			"for %v: %w", universeID.StringForLog(), err)
	}

	// If no roots were found and the universe ID had no group key, the
	// asset may be a grouped asset.
	mayBeGrouped := assetRoots.IssuanceRoot.Id == nil &&
		assetRoots.TransferRoot.Id == nil && universeID.GroupKey == nil

	// We already found some universe roots, or the original
	// request was for an asset group. Return the roots we have.
	if !mayBeGrouped {
		return assetRoots, nil
	}

	// Query for a matching asset group, and fetch the matching universe
	// roots if we find a group.
	groupedAssetID := universeID.AssetID
	rpcsLog.Debugf("No roots found for asset %v, checking if this "+
		"asset is part of a group", groupedAssetID.String())

	assetGroup, err := r.cfg.TapAddrBook.QueryAssetGroupByID(
		ctx, groupedAssetID,
	)

	switch {
	// No asset info was found; we will return empty universe roots.
	case errors.Is(err, address.ErrAssetGroupUnknown):
		return assetRoots, nil

	case err != nil:
		return nil, fmt.Errorf("asset group lookup failed: %w", err)

	// We found the correct group for this asset; fetch the universe
	// roots for the group.
	case assetGroup.GroupKey != nil:
		foundGroupKey := &assetGroup.GroupPubKey
		groupUniID := universe.Identifier{
			GroupKey:  foundGroupKey,
			ProofType: universe.ProofTypeIssuance,
		}

		rpcsLog.Debugf("Found group %x for asset %v",
			foundGroupKey.SerializeCompressed(),
			groupedAssetID.String())

		assetRoots, err = r.queryAssetProofRoots(ctx, groupUniID)
		if err != nil {
			return nil, fmt.Errorf("query "+
				"group roots for %v: %w",
				groupUniID.StringForLog(), err)
		}

		return assetRoots, nil

	// The asset has no group; we will return empty universe roots.
	default:
		return assetRoots, nil
	}
}

// queryAssetProofRoots attempts to locate the current Universe root for a
// specific asset, for both proof types. The asset can be identified by its
// asset ID or group key.
func (r *RPCServer) queryAssetProofRoots(ctx context.Context,
	uniID universe.Identifier) (*unirpc.QueryRootResponse, error) {

	var (
		resp unirpc.QueryRootResponse
		err  error
	)

	issuanceRoot, issuanceErr := r.cfg.UniverseArchive.RootNode(ctx, uniID)
	if issuanceErr != nil {
		// Do not return at this point if the error only indicates that
		// the root wasn't found. We'll try to find the transfer root
		// below.
		if !errors.Is(issuanceErr, universe.ErrNoUniverseRoot) {
			return nil, issuanceErr
		}
	}

	resp.IssuanceRoot, err = marshalUniverseRoot(issuanceRoot)
	if err != nil {
		return nil, err
	}

	// Attempt to retrieve the transfer universe root.
	rpcsLog.Debugf("Querying for asset (group) transfer universe root "+
		"for %v", spew.Sdump(uniID))

	uniID.ProofType = universe.ProofTypeTransfer

	transferRoot, transferErr := r.cfg.UniverseArchive.RootNode(ctx, uniID)
	if transferErr != nil {
		// Do not return at this point if the error only indicates that
		// the root wasn't found. We may have found the issuance root
		// above.
		if !errors.Is(transferErr, universe.ErrNoUniverseRoot) {
			return nil, transferErr
		}
	}

	resp.TransferRoot, err = marshalUniverseRoot(transferRoot)
	if err != nil {
		return nil, err
	}

	return &resp, nil
}

// DeleteAssetRoot attempts to locate the current Universe root for a specific
// asset, and deletes the associated Universe tree if found.
func (r *RPCServer) DeleteAssetRoot(ctx context.Context,
	req *unirpc.DeleteRootQuery) (*unirpc.DeleteRootResponse, error) {

	universeID, err := UnmarshalUniID(req.Id)
	if err != nil {
		return nil, fmt.Errorf("unmarshal "+
			"universe id: %w", err)
	}

	rpcsLog.Debugf("Deleting asset root for %v", spew.Sdump(universeID))

	// If the universe proof type is unspecified, we'll delete both the
	// issuance and transfer roots.
	if universeID.ProofType == universe.ProofTypeUnspecified {
		universeID.ProofType = universe.ProofTypeIssuance
		_, err = r.cfg.UniverseArchive.DeleteRoot(ctx, universeID)
		if err != nil {
			return nil, fmt.Errorf("delete "+
				"issuance root for %v: %w",
				universeID.StringForLog(), err)
		}

		universeID.ProofType = universe.ProofTypeTransfer
		_, err = r.cfg.UniverseArchive.DeleteRoot(ctx, universeID)
		if err != nil {
			return nil, fmt.Errorf("delete "+
				"transfer root for %v: %w",
				universeID.StringForLog(), err)
		}

		return &unirpc.DeleteRootResponse{}, nil
	}

	// At this point the universe proof type was specified, so we'll only
	// delete the root for that proof type.
	_, err = r.cfg.UniverseArchive.DeleteRoot(ctx, universeID)
	if err != nil {
		return nil, fmt.Errorf("delete root "+
			"for %v: %w", universeID.StringForLog(), err)
	}

	return &unirpc.DeleteRootResponse{}, nil
}

// DeleteAssetLeaf deletes a single Universe leaf, identified by its
// universe ID and leaf key (outpoint + script key).
func (r *RPCServer) DeleteAssetLeaf(ctx context.Context,
	req *unirpc.DeleteAssetLeafRequest) (
	*unirpc.DeleteAssetLeafResponse, error) {

	universeID, leafKey, err := unmarshalUniverseKey(req.Key)
	if err != nil {
		return nil, fmt.Errorf("unmarshal "+
			"universe key: %w", err)
	}

	universeID, leafKey, err = r.canonicalUniverseKey(
		ctx, universeID, leafKey,
	)
	if err != nil {
		return nil, err
	}

	rpcsLog.Debugf("Deleting asset leaf for %v",
		universeID.StringForLog())

	// If the universe proof type is unspecified, we'll delete
	// the leaf from whichever of the issuance and transfer trees holds it.
	if universeID.ProofType == universe.ProofTypeUnspecified {
		proofTypes := []universe.ProofType{
			universe.ProofTypeIssuance, universe.ProofTypeTransfer,
		}

		var deleted bool
		for _, proofType := range proofTypes {
			universeID.ProofType = proofType
			_, err = r.cfg.UniverseArchive.DeleteLeaf(
				ctx, universeID, leafKey,
			)
			switch {
			case errors.Is(err, universe.ErrNoUniverseProofFound):
				continue

			case err != nil:
				return nil, fmt.Errorf("delete %v leaf "+
					"(uni=%v, leaf_key=%x): %w", proofType,
					universeID.StringForLog(),
					leafKey.UniverseKey(), err)
			}

			deleted = true
		}

		if !deleted {
			return nil, fmt.Errorf("delete leaf (uni=%v, "+
				"leaf_key=%x): %w", universeID.StringForLog(),
				leafKey.UniverseKey(),
				universe.ErrNoUniverseProofFound)
		}

		return &unirpc.DeleteAssetLeafResponse{}, nil
	}

	_, err = r.cfg.UniverseArchive.DeleteLeaf(
		ctx, universeID, leafKey,
	)
	if err != nil {
		return nil, fmt.Errorf("delete leaf "+
			"(uni=%v, leaf_key=%x): %w",
			universeID.StringForLog(), leafKey.UniverseKey(),
			err)
	}

	return &unirpc.DeleteAssetLeafResponse{}, nil
}

func marshalLeafKey(leafKey universe.LeafKey) *unirpc.AssetKey {
	rpcKey := &unirpc.AssetKey{
		Outpoint: &unirpc.AssetKey_OpStr{
			OpStr: leafKey.LeafOutPoint().String(),
		},
		ScriptKey: &unirpc.AssetKey_ScriptKeyBytes{
			ScriptKeyBytes: schnorr.SerializePubKey(
				leafKey.LeafScriptKey().PubKey,
			),
		},
	}

	if key, ok := leafKey.(universe.UniqueLeafKey); ok {
		assetID := key.LeafAssetID()
		rpcKey.Asset = &unirpc.AssetKey_AssetId{
			AssetId: assetID[:],
		}
	}

	return rpcKey
}

// AssetLeafKeys queries for the set of Universe keys associated with a given
// asset_id or group_key. Each key takes the form: (outpoint, script_key),
// where outpoint is an outpoint in the Bitcoin blockchain that anchors a valid
// Taproot Asset commitment, and script_key is the script_key of the asset
// within the Taproot Asset commitment for the given asset_id or group_key.
func (r *RPCServer) AssetLeafKeys(ctx context.Context,
	req *unirpc.AssetLeafKeysRequest) (*unirpc.AssetLeafKeyResponse,
	error) {

	if req == nil {
		return nil, fmt.Errorf("request must be set")
	}

	if err := checkTreeVersion(req.TreeVersion); err != nil {
		return nil, err
	}

	universeID, err := UnmarshalUniID(req.Id)
	if err != nil {
		return nil, fmt.Errorf("unmarshal "+
			"universe id: %w", err)
	}

	// If the proof type wasn't specified, then we'll return an error as we
	// don't know which keys to actually fetch.
	if universeID.ProofType == universe.ProofTypeUnspecified {
		return nil, fmt.Errorf("proof type " +
			"(req.id.proof_type) must be specified")
	}

	if err = validatePage(req.Offset, req.Limit); err != nil {
		return nil, fmt.Errorf("invalid page "+
			"(offset=%d, limit=%d): %w", req.Offset, req.Limit,
			err)
	}

	// Check the rate limiter to see if we need to wait at all. If not then
	// this'll be a noop.
	if err = r.proofQueryRateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("rate "+
			"limiter: %w", err)
	}

	// Default to RequestPageSize if no limit is set, and query one
	// extra row to determine if there are more results.
	limit := req.Limit
	if limit == 0 {
		limit = universe.RequestPageSize
	}

	leafEntries, err := r.cfg.UniverseArchive.UniverseLeafKeys(
		ctx, universe.UniverseLeafKeysQuery{
			Id:            universeID,
			SortDirection: unmarshalUniSortDirection(req.Direction),
			Offset:        req.Offset,
			Limit:         limit + 1,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("fetch leaf keys "+
			"(uni=%v, offset=%d, limit=%d): %w",
			universeID.StringForLog(), req.Offset, limit, err)
	}

	hasMore := int32(len(leafEntries)) > limit
	if hasMore {
		leafEntries = leafEntries[:limit]
	}

	// Populate both the legacy `asset_keys` field and the new
	// `entries` field. Old clients read `asset_keys`; new clients
	// prefer `entries` and use its leaf_node_hash to diff on
	// content.
	resp := &unirpc.AssetLeafKeyResponse{
		AssetKeys: make([]*unirpc.AssetKey, len(leafEntries)),
		Entries:   make([]*unirpc.AssetLeafEntry, len(leafEntries)),
		HasMore:   hasMore,
	}

	for i, entry := range leafEntries {
		assetKey := marshalLeafKey(entry.Key)
		resp.AssetKeys[i] = assetKey

		rpcEntry := &unirpc.AssetLeafEntry{AssetKey: assetKey}
		entry.NodeHash.WhenSome(func(h mssmt.NodeHash) {
			rpcEntry.LeafNodeHash = h[:]
		})
		resp.Entries[i] = rpcEntry
	}

	return resp, nil
}

func marshalAssetLeaf(ctx context.Context, keys rpcutils.KeyLookup,
	assetLeaf *universe.Leaf,
	decDisplay fn.Option[uint32]) (*unirpc.AssetLeaf, error) {

	// Decode the single proof to extract on-chain anchor info.
	p, err := proof.Decode(assetLeaf.RawProof)
	if err != nil {
		return nil, err
	}
	chainAsset, err := p.ToChainAsset()
	if err != nil {
		return nil, err
	}

	// Marshal as a chain asset to include chain_anchor details.
	rpcAsset, err := rpcutils.MarshalChainAsset(
		ctx, chainAsset, decDisplay, true, keys,
	)
	if err != nil {
		return nil, err
	}

	return &unirpc.AssetLeaf{
		Asset: rpcAsset,
		Proof: assetLeaf.RawProof,
	}, nil
}

// marshalAssetLeaf marshals an asset leaf into the RPC form.
func (r *RPCServer) marshalAssetLeaf(ctx context.Context,
	assetLeaf *universe.Leaf,
	decDisplay fn.Option[uint32]) (*unirpc.AssetLeaf, error) {

	return marshalAssetLeaf(ctx, r.cfg.AddrBook, assetLeaf, decDisplay)
}

// AssetLeaves queries for the set of asset leaves (the values in the Universe
// MS-SMT tree) for a given asset_id or group_key. These represents either
// asset issuance events (they have a genesis witness) or asset transfers that
// took place on chain. The leaves contain a normal Taproot asset proof, as well
// as details for the asset.
func (r *RPCServer) AssetLeaves(ctx context.Context,
	req *unirpc.AssetLeavesRequest) (*unirpc.AssetLeafResponse, error) {

	if req == nil {
		return nil, fmt.Errorf("request must be set")
	}

	universeID, err := UnmarshalUniID(req.Id)
	if err != nil {
		return nil, fmt.Errorf("unmarshal "+
			"universe id: %w", err)
	}

	if err = validatePage(req.Offset, req.Limit); err != nil {
		return nil, fmt.Errorf("invalid page "+
			"(offset=%d, limit=%d): %w", req.Offset, req.Limit,
			err)
	}

	// Check the rate limiter to see if we need to wait at all. If not
	// then this'll be a noop.
	if err = r.proofQueryRateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("rate limiter: %w",
			err)
	}

	// Default to RequestPageSize if no limit is set, and query one
	// extra row to determine if there are more results.
	limit := req.Limit
	if limit == 0 {
		limit = universe.RequestPageSize
	}

	sortDir := unmarshalUniSortDirection(req.Direction)
	assetLeaves, err := r.cfg.UniverseArchive.FetchLeaves(
		ctx, universeID, universe.FetchLeavesQuery{
			SortDirection: sortDir,
			Offset:        req.Offset,
			Limit:         limit + 1,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("fetch leaves "+
			"(uni=%v, offset=%d, limit=%d): %w",
			universeID.StringForLog(), req.Offset, limit, err)
	}

	hasMore := int32(len(assetLeaves)) > limit
	if hasMore {
		assetLeaves = assetLeaves[:limit]
	}

	resp := &unirpc.AssetLeafResponse{
		Leaves:  make([]*unirpc.AssetLeaf, len(assetLeaves)),
		HasMore: hasMore,
	}
	for i, assetLeaf := range assetLeaves {
		assetLeaf := assetLeaf

		decDisplay, err := r.cfg.AddrBook.DecDisplayForAssetID(
			ctx, assetLeaf.ID(),
		)
		if err != nil {
			return nil, fmt.Errorf("decimal "+
				"display for asset %x: %w",
				fn.ByteSlice(assetLeaf.ID()), err)
		}

		resp.Leaves[i], err = r.marshalAssetLeaf(
			ctx, &assetLeaf, decDisplay,
		)
		if err != nil {
			return nil, fmt.Errorf("marshal leaf "+
				"%x: %w", fn.ByteSlice(assetLeaf.ID()), err)
		}
	}

	return resp, nil
}

// unmarshalLeafKey un-marshals a leaf key from the RPC form.
func unmarshalLeafKey(key *unirpc.AssetKey) (universe.LeafKey, error) {
	var leafKey universe.BaseLeafKey

	switch {
	case key.GetScriptKeyBytes() != nil:
		scriptKey, err := rpcutils.ParseUserKey(key.GetScriptKeyBytes())
		if err != nil {
			return leafKey, fmt.Errorf("parse leaf_key."+
				"script_key_bytes (%x): %w",
				key.GetScriptKeyBytes(), err)
		}

		leafKey.ScriptKey = &asset.ScriptKey{
			PubKey: scriptKey,
		}

	case key.GetScriptKeyStr() != "":
		scriptKeyBytes, err := hex.DecodeString(key.GetScriptKeyStr())
		if err != nil {
			return leafKey, fmt.Errorf("hex-decode leaf_key."+
				"script_key_str (%q): %w",
				key.GetScriptKeyStr(), err)
		}

		scriptKey, err := rpcutils.ParseUserKey(scriptKeyBytes)
		if err != nil {
			return leafKey, fmt.Errorf("parse leaf_key."+
				"script_key_str (%q): %w",
				key.GetScriptKeyStr(), err)
		}

		leafKey.ScriptKey = &asset.ScriptKey{
			PubKey: scriptKey,
		}
	default:
		// TODO(roasbeef): can actually allow not to be, then would
		// fetch all for the given outpoint
		return leafKey, fmt.Errorf("leaf_key.script_key (one of " +
			"script_key_bytes, script_key_str) must be set")
	}

	switch {
	case key.GetOpStr() != "":
		// Parse a bitcoin outpoint in the form txid:index into a
		// wire.OutPoint struct.
		outpoint, err := wire.NewOutPointFromString(key.GetOpStr())
		if err != nil {
			return leafKey, fmt.Errorf("parse leaf_key.op_str "+
				"(%q): %w", key.GetOpStr(), err)
		}

		leafKey.OutPoint = *outpoint

	case key.GetOp() != nil:
		op := key.GetOp()

		hash, err := chainhash.NewHashFromStr(op.HashStr)
		if err != nil {
			return leafKey, fmt.Errorf("parse leaf_key.op."+
				"hash_str (%q): %w", op.HashStr, err)
		}

		leafKey.OutPoint = wire.OutPoint{
			Hash:  *hash,
			Index: uint32(op.Index),
		}

	default:
		return leafKey, fmt.Errorf("leaf_key.outpoint (one of " +
			"op_str, op) must be set")
	}

	// An asset ID narrows the key down to a single asset's leaf.
	var assetIDBytes []byte
	switch {
	case key.GetAssetId() != nil:
		assetIDBytes = key.GetAssetId()

	case key.GetAssetIdStr() != "":
		var err error
		assetIDBytes, err = hex.DecodeString(key.GetAssetIdStr())
		if err != nil {
			return leafKey, fmt.Errorf("hex-decode leaf_key."+
				"asset_id_str (%q): %w", key.GetAssetIdStr(),
				err)
		}

	default:
		return leafKey, nil
	}

	if len(assetIDBytes) != sha256.Size {
		return leafKey, fmt.Errorf("leaf_key.asset_id must be %d "+
			"bytes", sha256.Size)
	}

	var assetID asset.ID
	copy(assetID[:], assetIDBytes)

	return universe.AssetLeafKey{
		BaseLeafKey: leafKey,
		AssetID:     assetID,
	}, nil
}

// marshalMssmtProof marshals a MS-SMT proof into the RPC form.
func marshalMssmtProof(proof *mssmt.Proof) ([]byte, error) {
	compressedProof := proof.Compress()

	var b bytes.Buffer
	if err := compressedProof.Encode(&b); err != nil {
		return nil, err
	}

	return b.Bytes(), nil
}

// marshalUniverseProofLeaf marshals a universe proof leaf held by the given
// universe into the RPC form.
func (r *RPCServer) marshalUniverseProofLeaf(ctx context.Context,
	req *unirpc.UniverseKey, uniID universe.Identifier,
	proof *universe.Proof) (*unirpc.AssetProofResponse, error) {

	uniProof, err := marshalMssmtProof(proof.UniverseInclusionProof)
	if err != nil {
		return nil, err
	}

	decDisplay, err := r.cfg.AddrBook.DecDisplayForAssetID(
		ctx, proof.Leaf.ID(),
	)
	if err != nil {
		return nil, err
	}

	assetLeaf, err := r.marshalAssetLeaf(ctx, proof.Leaf, decDisplay)
	if err != nil {
		return nil, err
	}

	uniRoot, err := marshalUniverseRoot(universe.Root{
		Node: proof.UniverseRoot,
	})
	if err != nil {
		return nil, err
	}

	uniRoot.AssetName = assetLeaf.Asset.AssetGenesis.Name
	uniRoot.Id, err = MarshalUniID(uniID)
	if err != nil {
		return nil, err
	}

	// Marshal multiverse specific fields.
	multiverseRoot := marshalMssmtNode(proof.MultiverseRoot)

	multiverseProof, err := marshalMssmtProof(
		proof.MultiverseInclusionProof,
	)
	if err != nil {
		return nil, err
	}

	response := &unirpc.AssetProofResponse{
		Req:                      req,
		UniverseRoot:             uniRoot,
		UniverseInclusionProof:   uniProof,
		AssetLeaf:                assetLeaf,
		MultiverseRoot:           multiverseRoot,
		MultiverseInclusionProof: multiverseProof,
	}

	// For an issuance proof, it's useful to directly see some of the
	// genesis and meta reveal data in a decoded manner. Since we don't know
	// the proof type, if it was unspecified, we'll only skip this if the
	// proof type is transfer.
	if req.Id.ProofType != unirpc.ProofType_PROOF_TYPE_TRANSFER {
		p, err := proof.Leaf.RawProof.AsSingleProof()
		if err != nil {
			return nil, err
		}

		// If this isn't a genesis reveal, it means we have a transfer
		// proof after all (perhaps because the proof type was given
		// as ProofType_PROOF_TYPE_UNSPECIFIED).
		if p.GenesisReveal == nil {
			return response, nil
		}

		genInfo := &taprpc.GenesisInfo{
			GenesisPoint: p.GenesisReveal.FirstPrevOut.String(),
			Name:         p.GenesisReveal.Tag,
			MetaHash:     p.GenesisReveal.MetaHash[:],
			AssetId:      fn.ByteSlice(p.Asset.ID()),
			OutputIndex:  p.GenesisReveal.OutputIndex,
			AssetType:    taprpc.AssetType(p.Asset.Type),
		}
		issuanceData := &unirpc.IssuanceData{
			GenesisReveal: &taprpc.GenesisReveal{
				GenesisBaseReveal: genInfo,
			},
		}

		if p.GroupKeyReveal != nil {
			rawKey := p.GroupKeyReveal.RawKey()
			issuanceData.GroupKeyReveal = &taprpc.GroupKeyReveal{
				RawGroupKey:   rawKey[:],
				TapscriptRoot: p.GroupKeyReveal.TapscriptRoot(),
			}
		}

		if p.MetaReveal != nil {
			issuanceData.MetaReveal = &taprpc.AssetMeta{
				Data: p.MetaReveal.Data,
				Type: taprpc.AssetMetaType(
					p.MetaReveal.Type,
				),
				MetaHash: fn.ByteSlice(p.MetaReveal.MetaHash()),
			}
		}

		response.IssuanceData = issuanceData
	}

	return response, nil
}

// QueryProof attempts to query for an issuance or transfer proof for a given
// asset based on its UniverseKey. A UniverseKey is composed of the Universe ID
// (asset_id/group_key) and also a leaf key (outpoint || script_key). If found,
// the target universe proof leaf is returned in addition to inclusion proofs
// for the Universe and Multiverse MS-SMTs. This allows a caller to verify the
// known Universe root, Multiverse root, and transition or issuance proof for
// the target asset.
func (r *RPCServer) QueryProof(ctx context.Context,
	req *unirpc.UniverseKey) (*unirpc.AssetProofResponse, error) {

	universeID, leafKey, err := unmarshalUniverseKey(req)
	if err != nil {
		return nil, fmt.Errorf("unmarshal universe "+
			"key: %w", err)
	}

	// Check the rate limiter to see if we need to wait at all. If not then
	// this'll be a noop. The wait precedes any database lookup.
	if err = r.proofQueryRateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("rate limiter: %w", err)
	}

	universeID, leafKey, err = r.canonicalUniverseKey(
		ctx, universeID, leafKey,
	)
	if err != nil {
		return nil, err
	}

	firstProof, err := r.queryProof(ctx, universeID, leafKey)
	if err != nil {
		// Transient contention on the universe — concurrent inserts
		// holding the read-inconsistency window open — is reported
		// as Unavailable, so sync clients know to simply retry
		// rather than treating the proof as unservable.
		if errors.Is(err, tapdb.ErrMultiverseInconsistent) {
			return nil, status.Errorf(codes.Unavailable,
				"universe %v busy, retry query "+
					"(leaf_key=%x): %v",
				universeID.StringForLog(),
				leafKey.UniverseKey(), err)
		}

		// A leaf the universe doesn't hold is a normal outcome of a
		// well-formed query: receivers poll for transfer proofs
		// before the sender has uploaded them. Report it as
		// NotFound so clients, and the RPC error log, can tell it
		// apart from a server failure.
		if errors.Is(err, universe.ErrNoUniverseProofFound) {
			return nil, status.Errorf(codes.NotFound,
				"query proof (uni=%v, leaf_key=%x): %v",
				universeID.StringForLog(),
				leafKey.UniverseKey(), err)
		}

		// A key without an asset ID that matches the leaves of several
		// assets names no single leaf. NotFound is the code older
		// couriers retry on with the asset's ID universe, which names
		// the asset.
		if errors.Is(err, universe.ErrAmbiguousLeafKey) {
			return nil, status.Errorf(codes.NotFound,
				"query proof (uni=%v, leaf_key=%x): %v",
				universeID.StringForLog(),
				leafKey.UniverseKey(), err)
		}

		return nil, fmt.Errorf("query proof "+
			"(uni=%v, leaf_key=%x): %w",
			universeID.StringForLog(),
			leafKey.UniverseKey(), err)
	}

	return r.marshalUniverseProofLeaf(ctx, req, universeID, firstProof)
}

// canonicalUniverseKey resolves a query on a grouped asset's ID universe to the
// asset's group universe, which holds its leaves. The asset ID then narrows the
// leaf key down to that asset's leaf. Other queries are returned unchanged.
func (r *RPCServer) canonicalUniverseKey(ctx context.Context,
	uniID universe.Identifier, leafKey universe.LeafKey) (
	universe.Identifier, universe.LeafKey, error) {

	if uniID.GroupKey != nil {
		return uniID, leafKey, nil
	}

	// A key that names an asset must name the universe's asset.
	if key, ok := leafKey.(universe.UniqueLeafKey); ok &&
		key.LeafAssetID() != uniID.AssetID {

		return uniID, leafKey, status.Errorf(codes.InvalidArgument,
			"leaf key asset ID %v doesn't match universe asset "+
				"ID %v", key.LeafAssetID(), uniID.AssetID)
	}

	assetGroup, err := r.cfg.TapAddrBook.QueryAssetGroupByID(
		ctx, uniID.AssetID,
	)
	switch {
	case errors.Is(err, address.ErrAssetGroupUnknown):
		return uniID, leafKey, nil

	case err != nil:
		return uniID, leafKey, fmt.Errorf("asset group lookup "+
			"failed: %w", err)

	case assetGroup.GroupKey == nil:
		return uniID, leafKey, nil
	}

	groupID := universe.Identifier{
		GroupKey:  &assetGroup.GroupPubKey,
		ProofType: uniID.ProofType,
	}
	if _, ok := leafKey.(universe.UniqueLeafKey); !ok {
		leafKey = universe.NewAssetLeafKey(leafKey, uniID.AssetID)
	}

	return groupID, leafKey, nil
}

// queryProof attempts to query for an issuance or transfer proof for a given
// asset based on its UniverseKey. A UniverseKey is composed of the Universe ID
// (asset_id/group_key) and also a leaf key (outpoint || script_key).
func (r *RPCServer) queryProof(ctx context.Context, uniID universe.Identifier,
	leafKey universe.LeafKey) (*universe.Proof, error) {

	rpcsLog.Tracef("[QueryProof]: fetching proof at (uniID=%v, "+
		"leafKey=%x)", uniID.StringForLog(), leafKey.UniverseKey())

	// Retrieve proof export config for the given universe.
	syncConfigs, err := r.cfg.UniverseFederation.QuerySyncConfigs(ctx)
	if err != nil {
		return nil, fmt.Errorf("query sync "+
			"configs: %w", err)
	}

	var candidateIDs []universe.Identifier

	if uniID.ProofType == universe.ProofTypeUnspecified {
		// If the proof type is unspecified, then we'll attempt to
		// retrieve both the issuance and transfer proofs. We gather the
		// corresponding universe IDs into a candidate set.
		uniID.ProofType = universe.ProofTypeIssuance
		if syncConfigs.IsSyncExportEnabled(uniID) {
			candidateIDs = append(candidateIDs, uniID)
		}

		uniID.ProofType = universe.ProofTypeTransfer
		if syncConfigs.IsSyncExportEnabled(uniID) {
			candidateIDs = append(candidateIDs, uniID)
		}
	} else {
		// Otherwise, we'll only attempt to retrieve the proof for the
		// specified proof type. But first we'll check that proof export
		// is enabled for the given universe.
		if !syncConfigs.IsSyncExportEnabled(uniID) {
			return nil, fmt.Errorf("proof export "+
				"disabled for universe %v",
				uniID.StringForLog())
		}

		candidateIDs = append(candidateIDs, uniID)
	}

	// If no candidate IDs were applicable then our config must have
	// disabled proof export for the given universe.
	if len(candidateIDs) == 0 {
		return nil, fmt.Errorf("proof export "+
			"disabled for universe %v", uniID.StringForLog())
	}

	// Attempt to retrieve the proof given the candidate set of universe
	// IDs.
	var proofs []*universe.Proof
	for i := range candidateIDs {
		candidateID := candidateIDs[i]

		proofs, err = r.cfg.UniverseArchive.FetchProofLeaf(
			ctx, candidateID, leafKey,
		)
		if err != nil {
			if errors.Is(err, universe.ErrNoUniverseProofFound) {
				continue
			}

			return nil, fmt.Errorf("fetch leaf "+
				"(uni=%v, leaf_key=%x): %w",
				candidateID.StringForLog(),
				leafKey.UniverseKey(), err)
		}

		// At this point we've found a proof, so we'll break out of the
		// loop. We don't need to attempt to retrieve a proof for any
		// other candidate IDs.
		break
	}

	if len(proofs) == 0 {
		return nil, fmt.Errorf("%w (uni=%v, leaf_key=%x)",
			universe.ErrNoUniverseProofFound,
			uniID.StringForLog(), leafKey.UniverseKey())
	}

	// TODO(roasbeef): query may return multiple proofs, if allow key to
	// not be fully specified
	firstProof := proofs[0]

	rpcsLog.Tracef("[QueryProof]: found proof at (uniID=%v, "+
		"leafKey=%x)", uniID.StringForLog(), leafKey.UniverseKey())

	return firstProof, nil
}

// unmarshalUniverseKey unmarshals a universe key from the RPC form.
func unmarshalUniverseKey(key *unirpc.UniverseKey) (universe.Identifier,
	universe.LeafKey, error) {

	var (
		uniID  = universe.Identifier{}
		uniKey = universe.BaseLeafKey{}
		err    error
	)

	if key == nil {
		return uniID, uniKey, fmt.Errorf("universe_key must be set")
	}

	uniID, err = UnmarshalUniID(key.Id)
	if err != nil {
		return uniID, uniKey, fmt.Errorf("universe_key.id: %w",
			err)
	}

	leafKey, err := unmarshalLeafKey(key.LeafKey)
	if err != nil {
		return uniID, uniKey, fmt.Errorf("universe_key."+
			"leaf_key: %w", err)
	}

	return uniID, leafKey, nil
}

// unmarshalGroupKey attempts to parse a group key from either the byte slice
// or hex string form. If the group key is specified in both forms, the byte
// slice form takes precedence (which usually can't be the case because we use
// this for `oneof` gRPC fields that can't specify both).
func unmarshalGroupKey(groupKeyBytes []byte,
	groupKeyStr string) (*btcec.PublicKey, error) {

	switch {
	case len(groupKeyBytes) > 0:
		gk, err := btcec.ParsePubKey(groupKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("error parsing group key: %w",
				err)
		}

		return gk, nil

	case len(groupKeyStr) > 0:
		groupKeyBytes, err := hex.DecodeString(groupKeyStr)
		if err != nil {
			return nil, fmt.Errorf("error decoding group key: %w",
				err)
		}

		gk, err := btcec.ParsePubKey(groupKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("error parsing group key: %w",
				err)
		}

		return gk, nil

	default:
		return nil, fmt.Errorf("group_key must be set (one of " +
			"group_key bytes or group_key_str hex)")
	}
}

// unmarshalCommitLocator attempts to parse a commitment locator from the
// RPC form.
func unmarshalCommitLocator(outpoint, spentOutpoint *taprpc.OutPoint,
	veryFirst bool, latest bool) (supplyverifier.CommitLocator, error) {

	var zero supplyverifier.CommitLocator

	// These values come from a gRPC `oneof` field, so only one can be set
	// at a time.
	switch {
	case outpoint != nil:
		op, err := rpcutils.UnmarshalOutPoint(outpoint)
		if err != nil {
			return zero, fmt.Errorf("error parsing outpoint: %w",
				err)
		}

		return supplyverifier.CommitLocator{
			LocatorType: supplyverifier.LocatorTypeOutpoint,
			Outpoint:    op,
		}, nil

	case spentOutpoint != nil:
		op, err := rpcutils.UnmarshalOutPoint(spentOutpoint)
		if err != nil {
			return zero, fmt.Errorf("error parsing spent "+
				"outpoint: %w", err)
		}

		return supplyverifier.CommitLocator{
			LocatorType: supplyverifier.LocatorTypeSpentOutpoint,
			Outpoint:    op,
		}, nil

	case veryFirst:
		return supplyverifier.CommitLocator{
			LocatorType: supplyverifier.LocatorTypeVeryFirst,
		}, nil

	case latest:
		return supplyverifier.CommitLocator{
			LocatorType: supplyverifier.LocatorTypeLatest,
		}, nil

	default:
		return zero, fmt.Errorf("commitment locator must be set")
	}
}

// unmarshalAssetLeaf unmarshals an asset leaf from the RPC form.
func unmarshalAssetLeaf(leaf *unirpc.AssetLeaf) (*universe.Leaf, error) {
	if leaf == nil {
		return nil, fmt.Errorf("asset_leaf must be set")
	}

	// We'll just pull the asset details from the serialized issuance proof
	// itself.
	var proofAsset asset.Asset
	assetRecord := proof.AssetLeafRecord(&proofAsset)
	err := proof.SparseDecode(bytes.NewReader(leaf.Proof), assetRecord)
	if err != nil {
		return nil, fmt.Errorf("sparse-decode asset_leaf.proof "+
			"(%d bytes): %w", len(leaf.Proof), err)
	}

	// TODO(roasbeef): double check posted file format everywhere
	//  * raw proof, or within file?

	return &universe.Leaf{
		GenesisWithGroup: universe.GenesisWithGroup{
			Genesis:  proofAsset.Genesis,
			GroupKey: proofAsset.GroupKey,
		},
		RawProof: leaf.Proof,
		Asset:    &proofAsset,
		Amt:      proofAsset.Amount,
	}, nil
}

// InsertProof attempts to insert a new issuance or transfer proof into the
// Universe tree specified by the UniverseKey. If valid, then the proof is
// inserted into the database, with a new Universe root returned for the updated
// asset_id/group_key.
func (r *RPCServer) InsertProof(ctx context.Context,
	req *unirpc.AssetProof) (*unirpc.AssetProofResponse, error) {

	universeID, leafKey, err := unmarshalUniverseKey(req.Key)
	if err != nil {
		return nil, fmt.Errorf("unmarshal universe "+
			"key: %w", err)
	}

	assetLeaf, err := unmarshalAssetLeaf(req.AssetLeaf)
	if err != nil {
		return nil, fmt.Errorf("unmarshal asset "+
			"leaf (uni=%v, leaf_key=%x): %w",
			universeID.StringForLog(), leafKey.UniverseKey(),
			err)
	}

	// If universe proof type unspecified, set based on the provided asset
	// proof.
	if universeID.ProofType == universe.ProofTypeUnspecified {
		universeID.ProofType, err = universe.NewProofTypeFromAsset(
			assetLeaf.Asset,
		)
		if err != nil {
			return nil, fmt.Errorf("derive proof "+
				"type from asset (uni=%v, leaf_key=%x): %w",
				universeID.StringForLog(),
				leafKey.UniverseKey(), err)
		}
	}

	// Ensure that the new proof is of the correct type for the target
	// universe.
	err = universe.ValidateProofUniverseType(assetLeaf.Asset, universeID)
	if err != nil {
		return nil, fmt.Errorf("validate proof "+
			"type (uni=%v, leaf_key=%x): %w",
			universeID.StringForLog(), leafKey.UniverseKey(),
			err)
	}

	// A proof inserted under an asset's ID universe, or under a key that
	// names an asset, must be of that asset.
	proofAssetID := assetLeaf.Asset.ID()
	if universeID.GroupKey == nil && universeID.AssetID != proofAssetID {
		return nil, status.Errorf(codes.InvalidArgument, "proof "+
			"asset ID %v doesn't match universe asset ID %v",
			proofAssetID, universeID.AssetID)
	}
	if key, ok := leafKey.(universe.UniqueLeafKey); ok &&
		key.LeafAssetID() != proofAssetID {

		return nil, status.Errorf(codes.InvalidArgument, "proof "+
			"asset ID %v doesn't match leaf key asset ID %v",
			proofAssetID, key.LeafAssetID())
	}

	// A grouped asset's leaves are held by its group universe, which the
	// checks below apply to.
	universeID = universe.CanonicalUniID(universeID, assetLeaf.Asset)

	// Ensure proof insert is enabled for the given universe.
	syncConfigs, err := r.cfg.UniverseFederation.QuerySyncConfigs(ctx)
	if err != nil {
		return nil, fmt.Errorf("query sync "+
			"configs: %w", err)
	}

	if !syncConfigs.IsSyncInsertEnabled(universeID) {
		return nil, fmt.Errorf("proof insert "+
			"disabled for universe %v",
			universeID.StringForLog())
	}

	// Check the rate limiter to see if we need to wait at all. If not then
	// this'll be a noop.
	if err = r.proofQueryRateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("rate limiter: %w",
			err)
	}

	rpcsLog.Debugf("[InsertProof]: inserting proof at "+
		"(universeID=%v, leafKey=%x)", universeID.StringForLog(),
		leafKey.UniverseKey())

	newUniverseState, err := r.cfg.UniverseArchive.UpsertProofLeaf(
		ctx, universeID, leafKey, assetLeaf,
	)
	if err != nil {
		return nil, fmt.Errorf("upsert leaf "+
			"(uni=%v, leaf_key=%x): %w",
			universeID.StringForLog(), leafKey.UniverseKey(),
			err)
	}

	universeRootHash := newUniverseState.UniverseRoot.NodeHash()
	rpcsLog.Debugf("[InsertProof]: proof inserted, new universe root: %x",
		universeRootHash[:])

	return r.marshalUniverseProofLeaf(
		ctx, req.Key, universeID, newUniverseState,
	)
}

// PushProof attempts to query the local universe for a proof specified by a
// UniverseKey. If found, a connection is made to a remote Universe server to
// attempt to upload the asset leaf.
func (r *RPCServer) PushProof(ctx context.Context,
	req *unirpc.PushProofRequest) (*unirpc.PushProofResponse, error) {

	switch {
	case req.Server == nil:
		return nil, fmt.Errorf("req.server must be set")

	case req.Key == nil:
		return nil, fmt.Errorf("req.key must be set")

	case req.Server.Host == "" && req.Server.Id == 0:
		return nil, fmt.Errorf("req.server.host or " +
			"req.server.id must be set")

	case req.Server.Host != "" && req.Server.Id != 0:
		return nil, fmt.Errorf("only one of " +
			"req.server.host and req.server.id may be set")
	}

	remoteUniAddr := unmarshalUniverseServer(req.Server)
	universeID, leafKey, err := unmarshalUniverseKey(req.Key)
	if err != nil {
		return nil, fmt.Errorf("unmarshal universe "+
			"key: %w", err)
	}

	// Check the rate limiter to see if we need to wait at all. If not then
	// this'll be a noop.
	if err = r.proofQueryRateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("rate limiter: %w", err)
	}

	universeID, leafKey, err = r.canonicalUniverseKey(
		ctx, universeID, leafKey,
	)
	if err != nil {
		return nil, err
	}

	// Try to fetch the requested proof from the local universe.
	localProof, err := r.queryProof(ctx, universeID, leafKey)
	if err != nil {
		return nil, fmt.Errorf("fetch local proof "+
			"(uni=%v, leaf_key=%x): %w",
			universeID.StringForLog(), leafKey.UniverseKey(),
			err)
	}
	if localProof.Leaf == nil {
		return nil, fmt.Errorf("proof not found in "+
			"local universe (uni=%v, leaf_key=%x)",
			universeID.StringForLog(),
			leafKey.UniverseKey())
	}

	// Make sure that we aren't trying to push the proof to ourself, and
	// then attempt to push the proof.
	err = CheckFederationServer(
		r.cfg.UniverseTLS, r.cfg.RuntimeID, universe.DefaultTimeout,
		remoteUniAddr,
	)
	if err != nil {
		return nil, fmt.Errorf("check federation "+
			"server %v: %w", remoteUniAddr.HostStr(), err)
	}

	remoteUni, err := NewRpcUniverseRegistrar(
		r.cfg.UniverseTLS, remoteUniAddr,
	)
	if err != nil {
		return nil, fmt.Errorf("dial remote "+
			"universe %v: %w", remoteUniAddr.HostStr(), err)
	}

	rpcsLog.Debugf("[PushProof]: pushing proof to universe "+
		"(universeID=%v, server=%v", universeID.StringForLog(),
		remoteUniAddr)

	_, err = remoteUni.UpsertProofLeaf(
		ctx, universeID, leafKey, localProof.Leaf,
	)
	if err != nil {
		return nil, fmt.Errorf("push to %v "+
			"(uni=%v, leaf_key=%x): %w",
			remoteUniAddr.HostStr(),
			universeID.StringForLog(),
			leafKey.UniverseKey(), err)
	}

	rpcsLog.Debugf("[PushProof]: proof pushed to universe "+
		"(universeID=%v, server=%v", universeID.StringForLog(),
		remoteUniAddr)

	return &unirpc.PushProofResponse{
		Key: req.Key,
	}, nil
}

// Info returns a set of information about the current state of the Universe
// and allows a caller to check that a universe server is reachable and
// configured correctly to allow proof courier access without macaroons.
func (r *RPCServer) Info(ctx context.Context,
	_ *unirpc.InfoRequest) (*unirpc.InfoResponse, error) {

	return &unirpc.InfoResponse{
		RuntimeId:   r.cfg.RuntimeID,
		TreeVersion: universe.TreeVersion,
	}, nil
}

// checkTreeVersion returns an error for a request that compares universe
// trees without naming the tree version this server serves.
func checkTreeVersion(version uint32) error {
	if version == universe.TreeVersion {
		return nil
	}

	return status.Errorf(codes.FailedPrecondition, "universe tree version "+
		"%d required, got %d: upgrade the client", universe.TreeVersion,
		version)
}

// unmarshalUniverseSyncType maps an RPC universe sync type into a concrete
// type.
func unmarshalUniverseSyncType(
	req unirpc.UniverseSyncMode) (universe.SyncType, error) {

	switch req {
	case unirpc.UniverseSyncMode_SYNC_FULL:
		return universe.SyncFull, nil

	case unirpc.UniverseSyncMode_SYNC_ISSUANCE_ONLY:
		return universe.SyncIssuance, nil

	default:
		return 0, fmt.Errorf("unknown sync type: %v", req)
	}
}

// unmarshalSyncTargets maps an RPC sync target into a concrete type.
func unmarshalSyncTargets(
	targets []*unirpc.SyncTarget) ([]universe.Identifier, error) {

	uniIDs := make([]universe.Identifier, 0, len(targets))
	for _, target := range targets {
		uniID, err := UnmarshalUniID(target.Id)
		if err != nil {
			return nil, err
		}
		uniIDs = append(uniIDs, uniID)
	}

	return uniIDs, nil
}

// marshalUniverseDiff marshals a universe diff into the RPC form.
func (r *RPCServer) marshalUniverseDiff(ctx context.Context,
	uniDiff []universe.AssetSyncDiff) (*unirpc.SyncResponse, error) {

	resp := &unirpc.SyncResponse{
		SyncedUniverses: make(
			[]*unirpc.SyncedUniverse, 0, len(uniDiff),
		),
	}

	err := fn.ForEachErr(uniDiff, func(diff universe.AssetSyncDiff) error {
		oldUniRoot, err := marshalUniverseRoot(diff.OldUniverseRoot)
		if err != nil {
			return fmt.Errorf("unable to marshal old uni "+
				"root: %w", err)
		}
		newUniRoot, err := marshalUniverseRoot(diff.NewUniverseRoot)
		if err != nil {
			return fmt.Errorf("unable to marshal new unit "+
				"root: %w", err)
		}

		leaves := make([]*unirpc.AssetLeaf, len(diff.NewLeafProofs))
		for i, leaf := range diff.NewLeafProofs {
			decDisplay, err := r.cfg.AddrBook.DecDisplayForAssetID(
				ctx, leaf.ID(),
			)
			if err != nil {
				return err
			}

			leaves[i], err = r.marshalAssetLeaf(
				ctx, leaf, decDisplay,
			)
			if err != nil {
				return err
			}
		}

		resp.SyncedUniverses = append(
			resp.SyncedUniverses, &unirpc.SyncedUniverse{
				OldAssetRoot:   oldUniRoot,
				NewAssetRoot:   newUniRoot,
				NewAssetLeaves: leaves,
			},
		)
		return nil
	})
	if err != nil {
		return nil, err
	}

	return resp, nil
}

// SyncUniverse takes host information for a remote Universe server, then
// attempts to synchronize either only the set of specified asset_ids, or all
// assets if none are specified. The sync process will attempt to query for the
// latest known root for each asset, performing tree based reconciliation to
// arrive at a new shared root.
func (r *RPCServer) SyncUniverse(ctx context.Context,
	req *unirpc.SyncRequest) (*unirpc.SyncResponse, error) {

	// TODO(roasbeef): have another layer, only allow single outstanding
	// sync request per host?

	syncMode, err := unmarshalUniverseSyncType(req.SyncMode)
	if err != nil {
		return nil, fmt.Errorf("parse sync type "+
			"(req.sync_mode=%v): %w", req.SyncMode, err)
	}
	syncTargets, err := unmarshalSyncTargets(req.SyncTargets)
	if err != nil {
		return nil, fmt.Errorf("parse sync "+
			"targets (req.sync_targets=%d entries): %w",
			len(req.SyncTargets), err)
	}

	uniAddr := universe.NewServerAddrFromStr(req.UniverseHost)

	// Obtain the general and universe specific federation sync configs.
	queryFedSyncConfigs := r.cfg.FederationDB.QueryFederationSyncConfigs
	globalConfigs, uniSyncConfigs, err := queryFedSyncConfigs(ctx)
	if err != nil {
		return nil, fmt.Errorf("query federation "+
			"sync configs: %w", err)
	}

	syncConfigs := universe.SyncConfigs{
		GlobalSyncConfigs: globalConfigs,
		UniSyncConfigs:    uniSyncConfigs,
	}

	// TODO(roasbeef): add layer of indirection in front of?
	//  * just interface interaction
	// TODO(ffranr): Sync via the FederationEnvoy rather than syncer.
	universeDiff, err := r.cfg.UniverseSyncer.SyncUniverse(
		ctx, uniAddr, syncMode, syncConfigs, syncTargets...,
	)
	if err != nil {
		return nil, fmt.Errorf("sync from %v "+
			"(mode=%v, targets=%d): %w", uniAddr.HostStr(),
			syncMode, len(syncTargets), err)
	}

	return r.marshalUniverseDiff(ctx, universeDiff)
}

// syncDeltaByteBudget caps the marshalled payload size of a single
// SyncDelta response page, keeping it comfortably under the default
// 4 MiB gRPC message size limit. A variable rather than a constant so
// tests can exercise the page-splitting path with small payloads.
var syncDeltaByteBudget = 3 * 1024 * 1024

// SyncDelta returns the universe leaves inserted on this server after the
// given sequence number, in insertion order, together with the current
// roots of the universes the delta touches. Leaves of universes with
// proof export disabled are omitted from the response but still advance
// latest_seq: the sequence is a position in this server's insertion log,
// not a count of exported items.
func (r *RPCServer) SyncDelta(ctx context.Context,
	req *unirpc.SyncDeltaRequest) (*unirpc.SyncDeltaResponse, error) {

	if err := checkTreeVersion(req.TreeVersion); err != nil {
		return nil, err
	}

	pageSize := req.PageSize
	switch {
	case pageSize == 0:
		pageSize = universe.RequestPageSize

	case pageSize < 0:
		return nil, fmt.Errorf("invalid page size %d", pageSize)

	case pageSize > universe.MaxPageSize:
		return nil, fmt.Errorf("page size %d exceeds maximum %d",
			pageSize, universe.MaxPageSize)
	}

	// Obtain the export gating config once for the whole page.
	globalConfigs, uniSyncConfigs, err :=
		r.cfg.FederationDB.QueryFederationSyncConfigs(ctx)
	if err != nil {
		return nil, fmt.Errorf("query federation sync configs: %w",
			err)
	}
	syncConfigs := universe.SyncConfigs{
		GlobalSyncConfigs: globalConfigs,
		UniSyncConfigs:    uniSyncConfigs,
	}

	// A delta page is a single request that can carry many proofs, so we
	// wait on the proof query rate limiter once per request rather than
	// once per item.
	if err := r.proofQueryRateLimiter.Wait(ctx); err != nil {
		return nil, fmt.Errorf("rate limiter: %w", err)
	}

	// The whole page — leaves, inclusion proofs, and universe roots —
	// is assembled in a single storage snapshot, so a write landing
	// mid-request can never yield proofs that fail to verify against
	// the roots reported alongside them.
	page, err := r.cfg.UniverseArchive.SyncDelta(
		ctx, req.SinceSeq, pageSize,
	)
	if err != nil {
		return nil, fmt.Errorf("fetch delta page since seq=%d: %w",
			req.SinceSeq, err)
	}

	resp := &unirpc.SyncDeltaResponse{
		LatestSeq: req.SinceSeq,
	}

	// An empty page reports the committed journal tail: equal to
	// since_seq for a caught-up caller, and strictly below it when the
	// caller's cursor lies beyond this journal — the signal it uses to
	// detect that the journal has been rewound or replaced.
	if len(page.Items) == 0 {
		resp.LatestSeq = page.LatestSeq
	}

	var (
		bytesUsed int
		rootsSeen = make(map[universe.IdentifierKey]struct{})
	)

	for i := range page.Items {
		item := page.Items[i]

		// Universes with export disabled are omitted, but their
		// leaves still advance the cursor.
		if !syncConfigs.IsSyncExportEnabled(item.ID) {
			resp.LatestSeq = item.Seq
			continue
		}

		inclusionProof, err := marshalMssmtProof(item.InclusionProof)
		if err != nil {
			return nil, err
		}

		decDisplay, err := r.cfg.AddrBook.DecDisplayForAssetID(
			ctx, item.Leaf.ID(),
		)
		if err != nil {
			return nil, err
		}

		assetLeaf, err := r.marshalAssetLeaf(
			ctx, item.Leaf, decDisplay,
		)
		if err != nil {
			return nil, err
		}

		uniID, err := MarshalUniID(item.ID)
		if err != nil {
			return nil, err
		}

		rpcItem := &unirpc.SyncDeltaItem{
			UniverseId:             uniID,
			Key:                    marshalLeafKey(item.Key),
			Leaf:                   assetLeaf,
			UniverseInclusionProof: inclusionProof,
			Seq:                    item.Seq,
		}

		// Stop before this item if it would push the page past the
		// response byte budget; latest_seq then points at the last
		// included item and the caller simply pages again. The size
		// is the exact marshalled size, measured after assembly, so
		// only the single item that crosses the budget is assembled
		// in vain.
		itemSize := proto.Size(rpcItem)
		if len(resp.Items) > 0 &&
			bytesUsed+itemSize > syncDeltaByteBudget {

			break
		}

		resp.Items = append(resp.Items, rpcItem)
		bytesUsed += itemSize
		resp.LatestSeq = item.Seq

		// Include this universe's root once per page, counting it
		// against the budget alongside the items.
		idKey := item.ID.Key()
		if _, ok := rootsSeen[idKey]; !ok {
			rootsSeen[idKey] = struct{}{}

			uniRoot, err := marshalUniverseRoot(page.Roots[idKey])
			if err != nil {
				return nil, err
			}

			resp.UniverseRoots = append(
				resp.UniverseRoots, uniRoot,
			)
			bytesUsed += proto.Size(uniRoot)
		}
	}

	return resp, nil
}

func marshalUniverseServer(
	server universe.ServerAddr) *unirpc.UniverseFederationServer {

	return &unirpc.UniverseFederationServer{
		Host: server.HostStr(),
		Id:   int32(server.ID),
	}
}

// ListFederationServers lists the set of servers that make up the federation
// of the local Universe server. These servers are used to push out new proofs,
// and also periodically call sync new proofs from the remote server.
func (r *RPCServer) ListFederationServers(ctx context.Context,
	_ *unirpc.ListFederationServersRequest) (
	*unirpc.ListFederationServersResponse, error) {

	uniServers, err := r.cfg.FederationDB.UniverseServers(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch "+
			"servers: %w", err)
	}

	return &unirpc.ListFederationServersResponse{
		Servers: fn.Map(uniServers, marshalUniverseServer),
	}, nil
}

func unmarshalUniverseServer(
	server *unirpc.UniverseFederationServer) universe.ServerAddr {

	return universe.NewServerAddr(int64(server.Id), server.Host)
}

// AddFederationServer adds a new server to the federation of the local
// Universe server. Once a server is added, this call can also optionally be
// used to trigger a sync of the remote server.
func (r *RPCServer) AddFederationServer(ctx context.Context,
	req *unirpc.AddFederationServerRequest,
) (*unirpc.AddFederationServerResponse, error) {

	serversToAdd := fn.Map(req.Servers, unmarshalUniverseServer)

	for idx := range serversToAdd {
		server := serversToAdd[idx]

		// Before we add the server as a federation member, we check
		// that we can actually connect to it and that it isn't
		// ourselves.
		err := CheckFederationServer(
			r.cfg.UniverseTLS, r.cfg.RuntimeID,
			universe.DefaultTimeout, server,
		)
		if err != nil {
			return nil, fmt.Errorf(""+
				"check server %v: %w", server.HostStr(), err)
		}
	}

	err := r.cfg.UniverseFederation.AddServer(serversToAdd...)
	if err != nil {
		return nil, fmt.Errorf("add %d "+
			"server(s): %w", len(serversToAdd), err)
	}

	return &unirpc.AddFederationServerResponse{}, nil
}

// DeleteFederationServer removes a server from the federation of the local
// Universe server.
func (r *RPCServer) DeleteFederationServer(ctx context.Context,
	req *unirpc.DeleteFederationServerRequest,
) (*unirpc.DeleteFederationServerResponse, error) {

	serversToDel := fn.Map(req.Servers, unmarshalUniverseServer)

	// Remove the servers from the proofs sync log. This is necessary before
	// we can remove the servers from the database because of a foreign
	// key constraint.
	err := r.cfg.FederationDB.DeleteProofsSyncLogEntries(
		ctx, serversToDel...,
	)
	if err != nil {
		return nil, fmt.Errorf("delete "+
			"proof sync log entries (%d server(s)): %w",
			len(serversToDel), err)
	}

	err = r.cfg.FederationDB.RemoveServers(ctx, serversToDel...)
	if err != nil {
		return nil, fmt.Errorf(""+
			"remove %d server(s): %w", len(serversToDel), err)
	}

	// Evict any pooled outbound connections to the removed servers
	// so they don't linger until shutdown.
	if r.cfg.UniverseConnPool != nil {
		for _, addr := range serversToDel {
			r.cfg.UniverseConnPool.Evict(addr)
		}
	}

	return &unirpc.DeleteFederationServerResponse{}, nil
}

// SetFederationSyncConfig sets the configuration of the universe federation
// sync.
func (r *RPCServer) SetFederationSyncConfig(ctx context.Context,
	req *unirpc.SetFederationSyncConfigRequest) (
	*unirpc.SetFederationSyncConfigResponse, error) {

	// Unmarshal global sync configs.
	globalSyncConfig := make(
		[]*universe.FedGlobalSyncConfig, len(req.GlobalSyncConfigs),
	)
	for i := range req.GlobalSyncConfigs {
		config := req.GlobalSyncConfigs[i]

		proofType, err := UnmarshalUniProofType(config.ProofType)
		if err != nil {
			return nil, fmt.Errorf("unable to unmarshal "+
				"proof type: %w", err)
		}

		globalSyncConfig[i] = &universe.FedGlobalSyncConfig{
			ProofType:       proofType,
			AllowSyncInsert: config.AllowSyncInsert,
			AllowSyncExport: config.AllowSyncExport,
		}
	}

	// Unmarshal asset (asset/asset group) specific sync configs.
	assetSyncConfigs := make(
		[]*universe.FedUniSyncConfig, len(req.AssetSyncConfigs),
	)
	for i := range req.AssetSyncConfigs {
		assetSyncConfig := req.AssetSyncConfigs[i]
		config, err := unmarshalAssetSyncConfig(assetSyncConfig)
		if err != nil {
			return nil, fmt.Errorf("unable to parse asset sync "+
				"config: %w", err)
		}

		assetSyncConfigs[i] = config
	}

	// Update asset (asset/asset group) specific sync configs.
	err := r.cfg.FederationDB.UpsertFederationSyncConfig(
		ctx, globalSyncConfig, assetSyncConfigs,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to set federation sync "+
			"config: %w", err)
	}

	return &unirpc.SetFederationSyncConfigResponse{}, nil
}

// QueryFederationSyncConfig queries the universe federation sync configuration
// settings.
func (r *RPCServer) QueryFederationSyncConfig(ctx context.Context,
	_ *unirpc.QueryFederationSyncConfigRequest,
) (*unirpc.QueryFederationSyncConfigResponse, error) {

	// Obtain the general and universe specific federation sync configs.
	queryFedSyncConfigs := r.cfg.FederationDB.QueryFederationSyncConfigs
	globalConfigs, uniSyncConfigs, err := queryFedSyncConfigs(ctx)
	if err != nil {
		return nil, fmt.Errorf("unable to query federation sync "+
			"config(s): %w", err)
	}

	// Marshal the general sync config into the RPC form.
	globalConfigRPC := make(
		[]*unirpc.GlobalFederationSyncConfig, len(globalConfigs),
	)
	for i := range globalConfigs {
		globalConfig := globalConfigs[i]

		proofTypeRpc, err := MarshalUniProofType(globalConfig.ProofType)
		if err != nil {
			return nil, fmt.Errorf("unable to unmarshal "+
				"proof type: %w", err)
		}

		globalConfigRPC[i] = &unirpc.GlobalFederationSyncConfig{
			ProofType:       proofTypeRpc,
			AllowSyncInsert: globalConfig.AllowSyncInsert,
			AllowSyncExport: globalConfig.AllowSyncExport,
		}
	}

	// Marshal universe specific sync configs into the RPC form.
	uniConfigRPCs := make(
		[]*unirpc.AssetFederationSyncConfig, len(uniSyncConfigs),
	)
	for i := range uniSyncConfigs {
		uniSyncConfig := uniSyncConfigs[i]
		uniConfigRPC, err := MarshalAssetFedSyncCfg(*uniSyncConfig)
		if err != nil {
			return nil, fmt.Errorf("unable to marshal universe "+
				"specific federation sync config: %w", err)
		}
		uniConfigRPCs[i] = uniConfigRPC
	}

	return &unirpc.QueryFederationSyncConfigResponse{
		GlobalSyncConfigs: globalConfigRPC,
		AssetSyncConfigs:  uniConfigRPCs,
	}, nil
}

// ProveAssetOwnership creates an ownership proof embedded in an asset
// transition proof. That ownership proof is a signed virtual transaction
// spending the asset with a valid witness to prove the prover owns the keys
// that can spend the asset.
func (r *RPCServer) ProveAssetOwnership(ctx context.Context,
	req *wrpc.ProveAssetOwnershipRequest) (
	*wrpc.ProveAssetOwnershipResponse,
	error) {

	if len(req.ScriptKey) == 0 {
		return nil, fmt.Errorf("a valid script key must be specified")
	}

	scriptKey, err := rpcutils.ParseUserKey(req.ScriptKey)
	if err != nil {
		return nil, fmt.Errorf("invalid script key: %w", err)
	}

	if len(req.AssetId) != 32 {
		return nil, fmt.Errorf("asset ID must be 32 bytes")
	}

	if len(req.Challenge) != 0 && len(req.Challenge) != 32 {
		return nil, fmt.Errorf("challenge must be 32 bytes")
	}

	var (
		assetID  = fn.ToArray[asset.ID](req.AssetId)
		outPoint *wire.OutPoint
	)

	// The outpoint is optional when querying for a proof file. But if
	// multiple proofs exist for the same assetID and script key, then an
	// error will be returned and the outpoint needs to be specified to
	// disambiguate.
	if req.Outpoint != nil {
		op, err := rpcutils.UnmarshalOutPoint(req.Outpoint)
		if err != nil {
			return nil, fmt.Errorf("unmarshalling outpoint: %w",
				err)
		}

		outPoint = &op
	}

	proofBlob, err := r.cfg.ProofArchive.FetchProof(ctx, proof.Locator{
		AssetID:   &assetID,
		ScriptKey: *scriptKey,
		OutPoint:  outPoint,
	})
	if err != nil {
		return nil, fmt.Errorf("cannot fetch proof: %w", err)
	}

	proofFile, err := proof.DecodeFile(proofBlob)
	if err != nil {
		return nil, fmt.Errorf("cannot decode proof: %w", err)
	}

	lastSnapshot, err := proofFile.Verify(ctx, r.ProofVerifierCtx(ctx))
	if err != nil {
		return nil, fmt.Errorf("cannot verify proof: %w", err)
	}

	inputAsset := lastSnapshot.Asset
	inputCommitment, err := r.cfg.AssetStore.FetchCommitment(
		ctx, inputAsset.ID(), lastSnapshot.OutPoint,
		inputAsset.GroupKey, &inputAsset.ScriptKey, false,
	)
	if err != nil {
		return nil, fmt.Errorf("error fetching commitment: %w", err)
	}

	var challengeOpt fn.Option[[32]byte]

	if len(req.Challenge) == 32 {
		var bCopy [32]byte
		copy(bCopy[:], req.Challenge[:32])
		challengeOpt = fn.Some[[32]byte](bCopy)
	}

	challengeWitness, err := r.cfg.AssetWallet.SignOwnershipProof(
		inputCommitment.Asset.Copy(), challengeOpt,
	)
	if err != nil {
		return nil, fmt.Errorf("error signing ownership proof: %w", err)
	}

	lastProof, err := proofFile.LastProof()
	if err != nil {
		return nil, fmt.Errorf("error fetching last proof: %w", err)
	}

	lastProof.ChallengeWitness = challengeWitness

	lastProofBytes, err := lastProof.Bytes()
	if err != nil {
		return nil, fmt.Errorf("error encoding proof file: %w", err)
	}

	return &wrpc.ProveAssetOwnershipResponse{
		ProofWithWitness: lastProofBytes,
	}, nil
}

// VerifyAssetOwnership verifies the asset ownership proof embedded in the
// given transition proof of an asset and returns true if the proof is valid.
func (r *RPCServer) VerifyAssetOwnership(ctx context.Context,
	req *wrpc.VerifyAssetOwnershipRequest) (
	*wrpc.VerifyAssetOwnershipResponse,
	error) {

	if len(req.ProofWithWitness) == 0 {
		return nil, fmt.Errorf("a valid proof must be specified")
	}

	if len(req.Challenge) != 0 && len(req.Challenge) != 32 {
		return nil, fmt.Errorf("challenge must be 32 bytes")
	}

	p, err := proof.Decode(req.ProofWithWitness)
	if err != nil {
		return nil, fmt.Errorf("cannot decode proof file: %w", err)
	}

	lookup, err := r.cfg.ChainBridge.GenProofChainLookup(p)
	if err != nil {
		return nil, fmt.Errorf("error generating proof chain lookup: "+
			"%w", err)
	}

	var (
		challengeBytes [32]byte
		opts           []proof.ProofVerificationOption
	)
	if len(req.Challenge) == 32 {
		copy(challengeBytes[:], req.Challenge[:32])
		opts = append(opts, proof.WithChallengeBytes(challengeBytes))
	}

	snapShot, err := p.Verify(
		ctx, nil, lookup, r.ProofVerifierCtx(ctx), opts...,
	)
	if err != nil {
		return nil, fmt.Errorf("error verifying proof: %w", err)
	}

	return &wrpc.VerifyAssetOwnershipResponse{
		ValidProof: true,
		Outpoint: &taprpc.OutPoint{
			Txid:        snapShot.OutPoint.Hash[:],
			OutputIndex: snapShot.OutPoint.Index,
		},
		OutpointStr:  snapShot.OutPoint.String(),
		BlockHash:    snapShot.AnchorBlockHash[:],
		BlockHashStr: snapShot.AnchorBlockHash.String(),
		BlockHeight:  snapShot.AnchorBlockHeight,
	}, nil
}

// UniverseStats returns a set of aggregate statistics for the current state
// of the Universe.
func (r *RPCServer) UniverseStats(ctx context.Context,
	_ *unirpc.StatsRequest) (*unirpc.StatsResponse, error) {

	universeStats, err := r.cfg.UniverseStats.AggregateSyncStats(ctx)
	if err != nil {
		return nil, fmt.Errorf("aggregate sync "+
			"stats: %w", err)
	}

	return &unirpc.StatsResponse{
		NumTotalAssets: int64(universeStats.NumTotalAssets),
		NumTotalGroups: int64(universeStats.NumTotalGroups),
		NumTotalSyncs:  int64(universeStats.NumTotalSyncs),
		NumTotalProofs: int64(universeStats.NumTotalProofs),
	}, nil
}

// marshalAssetSyncSnapshot maps a universe asset sync stat snapshot to the RPC
// counterpart.
func (r *RPCServer) marshalAssetSyncSnapshot(ctx context.Context,
	a universe.AssetSyncSnapshot) (*unirpc.AssetStatsSnapshot, error) {

	resp := &unirpc.AssetStatsSnapshot{
		TotalSyncs:  int64(a.TotalSyncs),
		TotalProofs: int64(a.TotalProofs),
		GroupSupply: int64(a.GroupSupply),
	}

	blockTimestamp, err := r.cfg.ChainBridge.GetBlockTimestamp(
		ctx, a.GenesisHeight,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query block header "+
			"timestamp for genesis height: %w", err)
	}

	rpcAsset := &unirpc.AssetStatsAsset{
		AssetId:          a.AssetID[:],
		GenesisPoint:     a.GenesisPoint.String(),
		AssetName:        a.AssetName,
		AssetType:        taprpc.AssetType(a.AssetType),
		TotalSupply:      int64(a.TotalSupply),
		GenesisHeight:    int32(a.GenesisHeight),
		GenesisTimestamp: blockTimestamp,
		AnchorPoint:      a.AnchorPoint.String(),
	}

	decDisplay, err := r.cfg.AddrBook.DecDisplayForAssetID(ctx, a.AssetID)
	if err == nil {
		decDisplay.WhenSome(func(u uint32) {
			rpcAsset.DecimalDisplay = u
		})
	}

	if a.GroupKey != nil {
		resp.GroupKey = a.GroupKey.SerializeCompressed()
		resp.GroupAnchor = rpcAsset
	} else {
		resp.Asset = rpcAsset
	}

	return resp, nil
}

// QueryAssetStats returns a set of statistics for a given set of assets.
// Stats can be queried for all assets, or based on the: asset ID, name, or
// asset type. Pagination is supported via the offset and limit params.
// Results can also be sorted based on any of the main query params.
func (r *RPCServer) QueryAssetStats(ctx context.Context,
	req *unirpc.AssetStatsQuery) (*unirpc.UniverseAssetStats, error) {

	if err := validatePage(req.Offset, req.Limit); err != nil {
		return nil, fmt.Errorf("invalid page "+
			"(offset=%d, limit=%d): %w", req.Offset, req.Limit,
			err)
	}

	// Default to RequestPageSize if no limit is set, and query one
	// extra row to determine if there are more results.
	limit := req.Limit
	if limit == 0 {
		limit = universe.RequestPageSize
	}

	sortBy, err := unmarshalUniSyncStatsSort(req.SortBy)
	if err != nil {
		return nil, err
	}

	assetStats, err := r.cfg.UniverseStats.QuerySyncStats(
		ctx, universe.SyncStatsQuery{
			AssetNameFilter: req.AssetNameFilter,
			AssetTypeFilter: func() *asset.Type {
				switch req.AssetTypeFilter {
				case unirpc.AssetTypeFilter_FILTER_ASSET_NORMAL:
					return fn.Ptr(asset.Normal)

				case unirpc.AssetTypeFilter_FILTER_ASSET_COLLECTIBLE: //nolint:lll
					return fn.Ptr(asset.Collectible)

				default:
					return nil
				}
			}(),
			AssetIDFilter: fn.ToArray[asset.ID](
				req.AssetIdFilter,
			),
			SortBy:        sortBy,
			SortDirection: unmarshalUniSortDirection(req.Direction),
			Offset:        int(req.Offset),
			Limit:         int(limit + 1),
		},
	)
	if err != nil {
		return nil, fmt.Errorf("query sync "+
			"stats (offset=%d, limit=%d): %w", req.Offset, limit,
			err)
	}

	hasMore := int32(len(assetStats.SyncStats)) > limit
	if hasMore {
		assetStats.SyncStats =
			assetStats.SyncStats[:limit]
	}

	resp := &unirpc.UniverseAssetStats{
		AssetStats: make(
			[]*unirpc.AssetStatsSnapshot,
			len(assetStats.SyncStats),
		),
		HasMore: hasMore,
	}
	for idx, snapshot := range assetStats.SyncStats {
		rpcSnapshot, err := r.marshalAssetSyncSnapshot(ctx, snapshot)
		if err != nil {
			return nil, fmt.Errorf("marshal "+
				"snapshot (idx=%d): %w", idx, err)
		}

		resp.AssetStats[idx] = rpcSnapshot
	}

	return resp, nil
}

// QueryEvents returns the number of sync and proof events for a given time
// period, grouped by day.
func (r *RPCServer) QueryEvents(ctx context.Context,
	req *unirpc.QueryEventsRequest) (*unirpc.QueryEventsResponse, error) {

	// If no start or end time is specified, default to the last 30 days.
	var (
		startTime = time.Now().AddDate(0, 0, -30)
		endTime   = time.Now()
	)
	if req.StartTimestamp > 0 {
		startTime = time.Unix(req.StartTimestamp, 0)
	}
	if req.EndTimestamp > 0 {
		endTime = time.Unix(req.EndTimestamp, 0)
	}

	if endTime.Before(startTime) {
		return nil, fmt.Errorf("req.end_timestamp "+
			"(%v) must not be before req.start_timestamp (%v)",
			endTime, startTime)
	}

	stats, err := r.cfg.UniverseStats.QueryAssetStatsPerDay(
		ctx, universe.GroupedStatsQuery{
			StartTime: startTime,
			EndTime:   endTime,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("query asset stats "+
			"per day (start=%v, end=%v): %w", startTime,
			endTime, err)
	}

	rpcStats := &unirpc.QueryEventsResponse{
		Events: make([]*unirpc.GroupedUniverseEvents, len(stats)),
	}
	for day, s := range stats {
		rpcStats.Events[day] = &unirpc.GroupedUniverseEvents{
			Date:           s.Date,
			SyncEvents:     s.NumTotalSyncs,
			NewProofEvents: s.NumTotalProofs,
		}
	}

	return rpcStats, nil
}

// RemoveUTXOLease removes the lease/lock/reservation of the given managed
// UTXO.
func (r *RPCServer) RemoveUTXOLease(ctx context.Context,
	req *wrpc.RemoveUTXOLeaseRequest) (*wrpc.RemoveUTXOLeaseResponse,
	error) {

	outPoint, err := rpcutils.UnmarshalOutPoint(req.Outpoint)
	if err != nil {
		return nil, fmt.Errorf("unmarshaling outpoint: %w", err)
	}

	err = r.cfg.CoinSelect.ReleaseCoins(ctx, outPoint)
	if err != nil {
		return nil, err
	}

	return &wrpc.RemoveUTXOLeaseResponse{}, nil
}

// MarshalAssetFedSyncCfg returns an RPC ready asset specific federation sync
// config.
func MarshalAssetFedSyncCfg(
	config universe.FedUniSyncConfig) (*unirpc.AssetFederationSyncConfig,
	error) {

	// Marshal universe ID into the RPC form.
	uniID := config.UniverseID
	assetIDBytes := uniID.AssetID[:]

	var groupKeyBytes []byte
	if uniID.GroupKey != nil {
		groupKeyBytes = uniID.GroupKey.SerializeCompressed()
	}
	uniIdRPC := rpcutils.MarshalUniverseID(assetIDBytes, groupKeyBytes)

	// Marshal proof type.
	proofTypeRpc, err := MarshalUniProofType(uniID.ProofType)
	if err != nil {
		return nil, fmt.Errorf("unable to marshal proof type: %w", err)
	}
	uniIdRPC.ProofType = proofTypeRpc

	return &unirpc.AssetFederationSyncConfig{
		Id:              uniIdRPC,
		AllowSyncInsert: config.AllowSyncInsert,
		AllowSyncExport: config.AllowSyncExport,
	}, nil
}

// marshalAssetSpecifier marshals an asset specifier to the RPC form.
func marshalAssetSpecifier(specifier asset.Specifier) rfqrpc.AssetSpecifier {
	switch {
	case specifier.HasId():
		assetID := specifier.UnwrapIdToPtr()
		return rfqrpc.AssetSpecifier{
			Id: &rfqrpc.AssetSpecifier_AssetId{
				AssetId: assetID[:],
			},
		}

	case specifier.HasGroupPubKey():
		groupKey := specifier.UnwrapGroupKeyToPtr()
		groupKeyBytes := groupKey.SerializeCompressed()
		return rfqrpc.AssetSpecifier{
			Id: &rfqrpc.AssetSpecifier_GroupKey{
				GroupKey: groupKeyBytes,
			},
		}

	default:
		return rfqrpc.AssetSpecifier{}
	}
}

// unmarshalAssetSpecifier unmarshals an asset specifier from the RPC form.
func unmarshalAssetSpecifier(s *rfqrpc.AssetSpecifier) (*asset.ID,
	*btcec.PublicKey, error) {

	if s == nil {
		return nil, nil, fmt.Errorf("asset specifier must be specified")
	}

	return parseAssetSpecifier(
		s.GetAssetId(), s.GetAssetIdStr(), s.GetGroupKey(),
		s.GetGroupKeyStr(),
	)
}

// parseAssetSpecifier parses an asset specifier from the RPC form.
func parseAssetSpecifier(reqAssetID []byte, reqAssetIDStr string,
	reqGroupKey []byte, reqGroupKeyStr string) (*asset.ID, *btcec.PublicKey,
	error) {

	// Attempt to decode the asset specifier from the RPC request. In cases
	// where both the asset ID and asset group key are provided, we will
	// give precedence to the asset ID due to its higher level of
	// specificity.
	var (
		assetID  *asset.ID
		groupKey *btcec.PublicKey
		err      error
	)

	switch {
	// Parse the asset ID if it's set.
	case len(reqAssetID) > 0:
		if len(reqAssetID) != sha256.Size {
			return nil, nil, fmt.Errorf("asset ID must be 32 bytes")
		}

		var assetIdBytes [32]byte
		copy(assetIdBytes[:], reqAssetID)
		id := asset.ID(assetIdBytes)
		assetID = &id

	case len(reqAssetIDStr) > 0:
		assetIDBytes, err := hex.DecodeString(reqAssetIDStr)
		if err != nil {
			return nil, nil, fmt.Errorf("error decoding asset "+
				"ID: %w", err)
		}

		if len(assetIDBytes) != sha256.Size {
			return nil, nil, fmt.Errorf("asset ID must be 32 bytes")
		}

		var id asset.ID
		copy(id[:], assetIDBytes)
		assetID = &id

	// Parse the group key if it's set.
	case len(reqGroupKey) > 0:
		groupKey, err = btcec.ParsePubKey(reqGroupKey)
		if err != nil {
			return nil, nil, fmt.Errorf("error parsing group "+
				"key: %w", err)
		}

	case len(reqGroupKeyStr) > 0:
		groupKeyBytes, err := hex.DecodeString(reqGroupKeyStr)
		if err != nil {
			return nil, nil, fmt.Errorf("error decoding group "+
				"key: %w", err)
		}

		groupKey, err = btcec.ParsePubKey(groupKeyBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("error parsing group "+
				"key: %w", err)
		}

	default:
		// At this point, we know that neither the asset ID nor the
		// group key are specified. Return an error.
		return nil, nil, fmt.Errorf("either asset ID or asset group " +
			"key must be specified")
	}

	return assetID, groupKey, nil
}

// unmarshalOptionalFixedPoint converts an optional RPC FixedPoint into
// an fn.Option[rfqmath.BigIntFixedPoint]. A nil input returns fn.None.
func unmarshalOptionalFixedPoint(
	fp *rfqrpc.FixedPoint) (fn.Option[rfqmath.BigIntFixedPoint], error) {

	if fp == nil {
		return fn.None[rfqmath.BigIntFixedPoint](), nil
	}

	if fp.Scale > 255 {
		return fn.None[rfqmath.BigIntFixedPoint](),
			fmt.Errorf("scale value overflow: %v", fp.Scale)
	}

	cBigInt := new(big.Int)
	if _, ok := cBigInt.SetString(fp.Coefficient, 10); !ok {
		return fn.None[rfqmath.BigIntFixedPoint](),
			fmt.Errorf("invalid coefficient: %s",
				fp.Coefficient)
	}

	result := rfqmath.BigIntFixedPoint{
		Coefficient: rfqmath.NewBigInt(cBigInt),
		Scale:       uint8(fp.Scale),
	}

	return fn.Some(result), nil
}

// unmarshalExecutionPolicy converts the RPC execution policy enum to
// the internal optional type. IOC (0/default) maps to fn.None. FOK
// maps to fn.Some(ExecutionPolicyFOK). Unknown values are rejected.
func unmarshalExecutionPolicy(
	p rfqrpc.ExecutionPolicy,
) (fn.Option[rfqmsg.ExecutionPolicy], error) {

	switch p {
	case rfqrpc.ExecutionPolicy_EXECUTION_POLICY_IOC:
		return fn.None[rfqmsg.ExecutionPolicy](), nil

	case rfqrpc.ExecutionPolicy_EXECUTION_POLICY_FOK:
		return fn.Some(rfqmsg.ExecutionPolicyFOK), nil

	default:
		return fn.None[rfqmsg.ExecutionPolicy](),
			fmt.Errorf("unknown execution policy: %v", p)
	}
}

func unmarshalAssetBuyOrder(
	req *rfqrpc.AddAssetBuyOrderRequest) (*rfq.BuyOrder, error) {

	assetId, assetGroupKey, err := unmarshalAssetSpecifier(
		req.AssetSpecifier,
	)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling asset specifier: "+
			"%w", err)
	}

	// Unmarshal the peer if specified.
	var peer *route.Vertex
	if len(req.PeerPubKey) > 0 {
		pv, err := route.NewVertexFromBytes(req.PeerPubKey)
		if err != nil {
			return nil, fmt.Errorf("error unmarshalling peer "+
				"route vertex: %w", err)
		}

		peer = &pv
	}

	// Construct an asset specifier from the asset ID and/or group key.
	assetSpecifier, err := asset.NewSpecifier(
		assetId, assetGroupKey, nil, true,
	)
	if err != nil {
		return nil, fmt.Errorf("error creating asset specifier: %w",
			err)
	}

	// Convert expiry unix timestamp in seconds to time.Time.
	if req.Expiry > math.MaxInt64 {
		return nil, fmt.Errorf("expiry must be less than or equal to "+
			"math.MaxInt64 (expiry=%d)", req.Expiry)
	}
	expiry := time.Unix(int64(req.Expiry), 0).UTC()

	if len(req.PriceOracleMetadata) > rfqmsg.MaxOracleMetadataLength {
		return nil, fmt.Errorf("metadata exceeds maximum length of %d "+
			"bytes: %d bytes", rfqmsg.MaxOracleMetadataLength,
			len(req.PriceOracleMetadata))
	}

	// Unmarshal optional min amount. When the caller omits the
	// field we default to the full max amount so that a naive
	// request gets full-fill semantics. An explicit zero means
	// "accept any partial fill".
	var assetMinAmt fn.Option[uint64]
	switch {
	case req.AssetMinAmt == nil:
		assetMinAmt = fn.Some(req.AssetMaxAmt)
	case *req.AssetMinAmt == 0:
		// Explicit zero means "accept any partial fill".
	default:
		assetMinAmt = fn.Some(*req.AssetMinAmt)
	}

	// Unmarshal optional rate limit.
	assetRateLimit, err := unmarshalOptionalFixedPoint(
		req.AssetRateLimit,
	)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling asset rate "+
			"limit: %w", err)
	}

	// Unmarshal optional execution policy.
	execPolicy, err := unmarshalExecutionPolicy(
		req.ExecutionPolicy,
	)
	if err != nil {
		return nil, err
	}

	return &rfq.BuyOrder{
		AssetSpecifier:      assetSpecifier,
		AssetMaxAmt:         req.AssetMaxAmt,
		AssetMinAmt:         assetMinAmt,
		AssetRateLimit:      assetRateLimit,
		ExecutionPolicy:     execPolicy,
		Expiry:              expiry,
		Peer:                fn.MaybeSome(peer),
		PriceOracleMetadata: req.PriceOracleMetadata,
	}, nil
}

// AddAssetBuyOrder upserts a new buy order for the given asset into the RFQ
// manager. If the order already exists for the given asset, it will be updated.
func (r *RPCServer) AddAssetBuyOrder(ctx context.Context,
	req *rfqrpc.AddAssetBuyOrderRequest) (*rfqrpc.AddAssetBuyOrderResponse,
	error) {

	if req.TimeoutSeconds == 0 {
		return nil, fmt.Errorf("timeout must be greater than 0")
	}

	// Unmarshal the buy order from the RPC form.
	buyOrder, err := unmarshalAssetBuyOrder(req)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling buy order: %w", err)
	}

	// Currently, we require the peer to be specified.
	peer, err := buyOrder.Peer.UnwrapOrErr(
		fmt.Errorf("buy order peer must be specified"),
	)
	if err != nil {
		return nil, err
	}

	// Check if we have a channel with the peer.
	err = r.checkPeerChannel(
		ctx, peer, buyOrder.AssetSpecifier, req.SkipAssetChannelCheck,
	)
	if err != nil {
		return nil, fmt.Errorf("error checking peer channel: %w", err)
	}

	rpcsLog.Debugf("[AddAssetBuyOrder]: upserting buy order "+
		"(dest_peer=%s)", peer.String())

	// Register an event listener before actually inserting the order, so we
	// definitely don't miss any responses.
	eventSubscriber := fn.NewEventReceiver[fn.Event](fn.DefaultQueueSize)
	defer eventSubscriber.Stop()

	err = r.cfg.RfqManager.RegisterSubscriber(eventSubscriber, false, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to register event listener: %w",
			err)
	}

	defer func() {
		_ = r.cfg.RfqManager.RemoveSubscriber(eventSubscriber)
	}()

	// Upsert the buy order into the RFQ manager.
	id, err := r.cfg.RfqManager.UpsertAssetBuyOrder(ctx, *buyOrder)
	if err != nil {
		return nil, fmt.Errorf("error upserting buy order into RFQ "+
			"manager: %w", err)
	}

	timeout := time.After(time.Second * time.Duration(req.TimeoutSeconds))

	type (
		targetEventType = *rfq.PeerAcceptedBuyQuoteEvent
		rejectEventType = *rfq.InvalidQuoteRespEvent
		peerRejectType  = *rfq.IncomingRejectQuoteEvent
	)

	for {
		select {
		case event := <-eventSubscriber.NewItemCreated.ChanOut():
			switch e := event.(type) {
			case rejectEventType:
				if e.QuoteResponse.MsgID() == id {
					return nil, fmt.Errorf("peer %s "+
						"rejected quote %v",
						peer.String(),
						e.QuoteResponse.String())
				}

			case peerRejectType:
				if e.MsgID() == id {
					return nil, fmt.Errorf(
						"peer %s rejected "+
							"quote %v",
						peer.String(),
						e.String(),
					)
				}

			case targetEventType:
				if !e.MatchesOrder(*buyOrder) {
					rpcsLog.Debugf("Received event of "+
						"type %T but order doesn't "+
						"match, skipping", event)

					continue
				}

				resp, err := rfq.NewAddAssetBuyOrderResponse(
					event,
				)
				if err != nil {
					return nil, fmt.Errorf("error "+
						"marshalling buy order "+
						"response: %w", err)
				}

				return resp, nil

			default:
				rpcsLog.Debugf("Received event of type %T "+
					"but expected accepted sell quote, "+
					"skipping", event)

				continue
			}

		case <-r.quit:
			return nil, fmt.Errorf("server shutting down")

		case <-timeout:
			return nil, fmt.Errorf("timeout waiting for response "+
				"(peer=%s)", peer.String())
		}
	}
}

// checkPeerChannel checks if there is a channel with the given peer. If the
// asset channel check is enabled, it will also check if there is a channel with
// the given asset with the peer.
func (r *RPCServer) checkPeerChannel(ctx context.Context, peer route.Vertex,
	specifier asset.Specifier, skipAssetChannelCheck bool) error {

	// We want to make sure there is at least a channel between us and the
	// peer, otherwise RFQ negotiation doesn't make sense.
	switch {
	// For integration tests, we can't create asset channels, so we allow
	// the asset channel check to be skipped. In this case we simply check
	// that we have any channel with the peer.
	case skipAssetChannelCheck:
		activeChannels, err := r.cfg.Lnd.Client.ListChannels(
			ctx, true, false,
		)
		if err != nil {
			return fmt.Errorf("unable to fetch channels: %w", err)
		}
		peerChannels := fn.Filter(
			activeChannels, func(c lndclient.ChannelInfo) bool {
				return c.PubKeyBytes == peer
			},
		)
		if len(peerChannels) == 0 {
			return fmt.Errorf("no active channel found with peer "+
				"%x", peer[:])
		}

	// For any other case, we'll want to make sure there is a channel with
	// a non-zero balance of the given asset to carry the order.
	default:
		// If we don't get an error here, it means we do have an asset
		// channel with the peer. The intention doesn't matter as we're
		// just checking whether a channel exists.
		_, err := r.cfg.RfqManager.FetchChannel(
			ctx, specifier, &peer, rfq.NoIntention,
		)
		if err != nil {
			return fmt.Errorf("error checking asset channel: %w",
				err)
		}
	}

	return nil
}

// unmarshalAssetSellOrder unmarshals an asset sell order from the RPC form.
func unmarshalAssetSellOrder(
	req *rfqrpc.AddAssetSellOrderRequest) (*rfq.SellOrder, error) {

	assetId, assetGroupKey, err := unmarshalAssetSpecifier(
		req.AssetSpecifier,
	)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling asset specifier: "+
			"%w", err)
	}

	// Unmarshal the peer if specified.
	var peer fn.Option[route.Vertex]
	if len(req.PeerPubKey) > 0 {
		pv, err := route.NewVertexFromBytes(req.PeerPubKey)
		if err != nil {
			return nil, fmt.Errorf("error unmarshalling peer "+
				"route vertex: %w", err)
		}

		peer = fn.Some(pv)
	}

	// Construct an asset specifier from the asset ID and/or group key.
	assetSpecifier, err := asset.NewSpecifier(
		assetId, assetGroupKey, nil, true,
	)
	if err != nil {
		return nil, fmt.Errorf("error creating asset specifier: %w",
			err)
	}

	// Convert expiry unix timestamp in seconds to time.Time.
	if req.Expiry > math.MaxInt64 {
		return nil, fmt.Errorf("expiry must be less than or equal to "+
			"math.MaxInt64 (expiry=%d)", req.Expiry)
	}
	expiry := time.Unix(int64(req.Expiry), 0).UTC()

	if len(req.PriceOracleMetadata) > rfqmsg.MaxOracleMetadataLength {
		return nil, fmt.Errorf("metadata exceeds maximum length of %d "+
			"bytes: %d bytes", rfqmsg.MaxOracleMetadataLength,
			len(req.PriceOracleMetadata))
	}

	// Unmarshal optional min payment amount. When the caller
	// omits the field we default to the full max amount so that
	// a naive request gets full-fill semantics. An explicit zero
	// means "accept any partial fill".
	var paymentMinAmt fn.Option[lnwire.MilliSatoshi]
	switch {
	case req.PaymentMinAmt == nil:
		paymentMinAmt = fn.Some(
			lnwire.MilliSatoshi(req.PaymentMaxAmt),
		)
	case *req.PaymentMinAmt == 0:
		// Explicit zero means "accept any partial fill".
	default:
		paymentMinAmt = fn.Some(
			lnwire.MilliSatoshi(*req.PaymentMinAmt),
		)
	}

	// Unmarshal optional rate limit.
	assetRateLimit, err := unmarshalOptionalFixedPoint(
		req.AssetRateLimit,
	)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling asset rate "+
			"limit: %w", err)
	}

	// Unmarshal optional execution policy.
	execPolicy, err := unmarshalExecutionPolicy(
		req.ExecutionPolicy,
	)
	if err != nil {
		return nil, err
	}

	// Unmarshal the optional swap amount. A value of zero means unset.
	var paymentSwapAmt fn.Option[lnwire.MilliSatoshi]
	if req.PaymentSwapAmt > 0 {
		if req.PaymentSwapAmt > req.PaymentMaxAmt {
			return nil, fmt.Errorf("payment swap amount (%d) "+
				"exceeds payment max amount (%d)",
				req.PaymentSwapAmt, req.PaymentMaxAmt)
		}

		paymentSwapAmt = fn.Some(
			lnwire.MilliSatoshi(req.PaymentSwapAmt),
		)
	}

	return &rfq.SellOrder{
		AssetSpecifier:      assetSpecifier,
		PaymentMaxAmt:       lnwire.MilliSatoshi(req.PaymentMaxAmt),
		PaymentMinAmt:       paymentMinAmt,
		PaymentSwapAmt:      paymentSwapAmt,
		AssetRateLimit:      assetRateLimit,
		ExecutionPolicy:     execPolicy,
		Expiry:              expiry,
		Peer:                peer,
		PriceOracleMetadata: req.PriceOracleMetadata,
	}, nil
}

// AddAssetSellOrder upserts a new sell order for the given asset into the RFQ
// manager. If the order already exists for the given asset, it will be updated.
func (r *RPCServer) AddAssetSellOrder(ctx context.Context,
	req *rfqrpc.AddAssetSellOrderRequest) (
	*rfqrpc.AddAssetSellOrderResponse,
	error) {

	if req.TimeoutSeconds == 0 {
		return nil, fmt.Errorf("timeout must be greater than 0")
	}

	// Unmarshal the order from the RPC form.
	sellOrder, err := unmarshalAssetSellOrder(req)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling sell order: %w",
			err)
	}

	// Currently, we require the peer to be specified.
	peer, err := sellOrder.Peer.UnwrapOrErr(
		fmt.Errorf("sell order peer must be specified"),
	)
	if err != nil {
		return nil, err
	}

	// Check if we have a channel with the peer.
	err = r.checkPeerChannel(
		ctx, peer, sellOrder.AssetSpecifier, req.SkipAssetChannelCheck,
	)
	if err != nil {
		return nil, fmt.Errorf("error checking peer channel: %w", err)
	}

	rpcsLog.Debugf("[AddAssetSellOrder]: upserting sell order "+
		"(dest_peer=%s)", peer.String())

	// Register an event listener before actually inserting the order, so we
	// definitely don't miss any responses.
	eventSubscriber := fn.NewEventReceiver[fn.Event](fn.DefaultQueueSize)
	defer eventSubscriber.Stop()

	err = r.cfg.RfqManager.RegisterSubscriber(eventSubscriber, false, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to register event listener: %w",
			err)
	}

	defer func() {
		_ = r.cfg.RfqManager.RemoveSubscriber(eventSubscriber)
	}()

	// Upsert the order into the RFQ manager.
	id, err := r.cfg.RfqManager.UpsertAssetSellOrder(ctx, *sellOrder)
	if err != nil {
		return nil, fmt.Errorf("error upserting sell order into RFQ "+
			"manager: %w", err)
	}

	timeout := time.After(time.Second * time.Duration(req.TimeoutSeconds))

	type (
		targetEventType = *rfq.PeerAcceptedSellQuoteEvent
		rejectEventType = *rfq.InvalidQuoteRespEvent
		peerRejectType  = *rfq.IncomingRejectQuoteEvent
	)

	for {
		select {
		case event := <-eventSubscriber.NewItemCreated.ChanOut():
			switch e := event.(type) {
			case rejectEventType:
				if e.QuoteResponse.MsgID() == id {
					return nil, fmt.Errorf("peer %s "+
						"rejected quote %v",
						peer.String(),
						e.QuoteResponse.String())
				}

			case peerRejectType:
				if e.MsgID() == id {
					return nil, fmt.Errorf(
						"peer %s rejected "+
							"quote %v",
						peer.String(),
						e.String(),
					)
				}

			case targetEventType:
				if !e.MatchesOrder(*sellOrder) {
					rpcsLog.Debugf("Received event of "+
						"type %T but order doesn't "+
						"match, skipping", event)

					continue
				}

				resp, err := rfq.NewAddAssetSellOrderResponse(
					event,
				)
				if err != nil {
					return nil, fmt.Errorf("error "+
						"marshalling sell order "+
						"response: %w", err)
				}

				return resp, nil

			default:
				rpcsLog.Debugf("Received event of type %T "+
					"but expected accepted sell quote, "+
					"skipping", event)

				continue
			}

		case <-r.quit:
			return nil, fmt.Errorf("server shutting down")

		case <-timeout:
			return nil, fmt.Errorf("timeout waiting for response "+
				"from peer %s", peer.String())
		}
	}
}

// AddAssetSellOffer upserts a new sell offer for the given asset into the
// RFQ manager. If the offer already exists for the given asset, it will be
// updated.
func (r *RPCServer) AddAssetSellOffer(_ context.Context,
	req *rfqrpc.AddAssetSellOfferRequest) (
	*rfqrpc.AddAssetSellOfferResponse,
	error) {

	// Unmarshal the sell offer from the RPC form.
	assetID, assetGroupKey, err := unmarshalAssetSpecifier(
		req.AssetSpecifier,
	)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling asset specifier: "+
			"%w", err)
	}

	sellOffer := &rfq.SellOffer{
		AssetID:       assetID,
		AssetGroupKey: assetGroupKey,
		MaxUnits:      req.MaxUnits,
	}

	rpcsLog.Debugf("[AddAssetSellOffer]: upserting sell offer "+
		"(sell_offer=%v)", sellOffer)

	// Upsert the sell offer into the RFQ manager.
	err = r.cfg.RfqManager.UpsertAssetSellOffer(*sellOffer)
	if err != nil {
		return nil, fmt.Errorf("error upserting sell offer into RFQ "+
			"manager: %w", err)
	}

	return &rfqrpc.AddAssetSellOfferResponse{}, nil
}

// AddAssetBuyOffer upserts a new buy offer for the given asset into the RFQ
// manager. If the offer already exists for the given asset, it will be updated.
//
// A buy offer is used by the node to selectively accept or reject incoming
// asset sell quote requests before price is considered.
func (r *RPCServer) AddAssetBuyOffer(_ context.Context,
	req *rfqrpc.AddAssetBuyOfferRequest) (*rfqrpc.AddAssetBuyOfferResponse,
	error) {

	// Unmarshal the asset specifier from the RPC form.
	assetID, assetGroupKey, err := unmarshalAssetSpecifier(
		req.AssetSpecifier,
	)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling asset specifier: "+
			"%w", err)
	}

	// Upsert the offer into the RFQ manager.
	buyOffer := rfq.BuyOffer{
		AssetID:       assetID,
		AssetGroupKey: assetGroupKey,
		MaxUnits:      req.MaxUnits,
	}
	rpcsLog.Debugf("[AddAssetBuyOffer]: upserting buy offer (buy_offer=%v)",
		buyOffer)
	err = r.cfg.RfqManager.UpsertAssetBuyOffer(buyOffer)
	if err != nil {
		return nil, fmt.Errorf("error upserting buy offer into RFQ "+
			"manager: %w", err)
	}

	return &rfqrpc.AddAssetBuyOfferResponse{}, nil
}

// QueryPeerAcceptedQuotes is used to query for quotes that were requested by
// our node and have been accepted our peers.
func (r *RPCServer) QueryPeerAcceptedQuotes(_ context.Context,
	_ *rfqrpc.QueryPeerAcceptedQuotesRequest) (
	*rfqrpc.QueryPeerAcceptedQuotesResponse, error) {

	// Query the RFQ manager for quotes that were requested by our node and
	// have been accepted by our peers.
	peerAcceptedBuyQuotes := r.cfg.RfqManager.PeerAcceptedBuyQuotes()
	peerAcceptedSellQuotes := r.cfg.RfqManager.PeerAcceptedSellQuotes()

	rpcBuyQuotes := fn.Map(
		maps.Values(peerAcceptedBuyQuotes), rfq.MarshalAcceptedBuyQuote,
	)

	sellQuotes := maps.Values(peerAcceptedSellQuotes)
	rpcSellQuotes := make(
		[]*rfqrpc.PeerAcceptedSellQuote, 0, len(sellQuotes),
	)
	for _, q := range sellQuotes {
		rpcQuote, err := rfq.MarshalAcceptedSellQuote(q)
		if err != nil {
			return nil, fmt.Errorf("unable to marshal accepted "+
				"sell quote: %w", err)
		}
		rpcSellQuotes = append(rpcSellQuotes, rpcQuote)
	}

	return &rfqrpc.QueryPeerAcceptedQuotesResponse{
		BuyQuotes:  rpcBuyQuotes,
		SellQuotes: rpcSellQuotes,
	}, nil
}

// marshallRfqEvent marshals an RFQ event into the RPC form.
func marshallRfqEvent(eventInterface fn.Event) (*rfqrpc.RfqEvent, error) {
	timestamp := eventInterface.Timestamp().UTC().UnixMicro()

	switch event := eventInterface.(type) {
	case *rfq.PeerAcceptedBuyQuoteEvent:
		acceptedQuote := rfq.MarshalAcceptedBuyQuote(event.BuyAccept)

		eventRpc := &rfqrpc.RfqEvent_PeerAcceptedBuyQuote{
			PeerAcceptedBuyQuote: &rfqrpc.PeerAcceptedBuyQuoteEvent{
				Timestamp:            uint64(timestamp),
				PeerAcceptedBuyQuote: acceptedQuote,
			},
		}
		return &rfqrpc.RfqEvent{
			Event: eventRpc,
		}, nil

	case *rfq.PeerAcceptedSellQuoteEvent:
		rpcAcceptedQuote, err := rfq.MarshalAcceptedSellQuoteEvent(
			event,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to marshal accepted "+
				"sell quote event: %w", err)
		}

		sellQuoteEvent := &rfqrpc.PeerAcceptedSellQuoteEvent{
			Timestamp:             uint64(timestamp),
			PeerAcceptedSellQuote: rpcAcceptedQuote,
		}
		eventRpc := &rfqrpc.RfqEvent_PeerAcceptedSellQuote{
			PeerAcceptedSellQuote: sellQuoteEvent,
		}
		return &rfqrpc.RfqEvent{
			Event: eventRpc,
		}, nil

	case *rfq.AcceptHtlcEvent:
		eventRpc := &rfqrpc.RfqEvent_AcceptHtlc{
			AcceptHtlc: &rfqrpc.AcceptHtlcEvent{
				Timestamp: uint64(timestamp),
				Scid:      event.Policy.Scid(),
			},
		}
		return &rfqrpc.RfqEvent{
			Event: eventRpc,
		}, nil

	default:
		return nil, fmt.Errorf("unknown RFQ event type: %T",
			eventInterface)
	}
}

// SubscribeRfqEventNtfns subscribes to RFQ event notifications.
func (r *RPCServer) SubscribeRfqEventNtfns(
	_ *rfqrpc.SubscribeRfqEventNtfnsRequest,
	ntfnStream rfqrpc.Rfq_SubscribeRfqEventNtfnsServer) error {

	filter := func(event fn.Event) (bool, error) {
		return true, nil
	}

	return handleEvents[uint64, *rfqrpc.RfqEvent](
		r.cfg.RfqManager, ntfnStream, marshallRfqEvent, filter, r.quit,
		0,
	)
}

// ForwardingHistory queries the historical records of asset forwarding events.
func (r *RPCServer) ForwardingHistory(ctx context.Context,
	req *rfqrpc.ForwardingHistoryRequest) (
	*rfqrpc.ForwardingHistoryResponse, error) {

	// Build the query parameters.
	params := rfq.QueryForwardsParams{
		Limit:  req.Limit,
		Offset: req.Offset,
	}

	// Parse timestamp filters if provided.
	if req.MinTimestamp > 0 {
		params.MinTimestamp = fn.Some(time.Unix(
			int64(req.MinTimestamp), 0))
	}
	if req.MaxTimestamp > 0 {
		params.MaxTimestamp = fn.Some(time.Unix(
			int64(req.MaxTimestamp), 0))
	}

	// Parse peer filter if provided.
	if len(req.Peer) > 0 {
		peer, err := route.NewVertexFromBytes(req.Peer)
		if err != nil {
			return nil, fmt.Errorf("invalid peer public key: %w",
				err)
		}
		params.Peer = &peer
	}

	// Parse asset specifier if provided.
	if req.AssetSpecifier != nil {
		assetID, groupKey, err := unmarshalAssetSpecifier(
			req.AssetSpecifier,
		)
		if err != nil {
			return nil, fmt.Errorf("error parsing asset "+
				"specifier: %w", err)
		}

		specifier, err := asset.NewSpecifier(
			assetID, groupKey, nil, true,
		)
		if err != nil {
			return nil, fmt.Errorf("error building asset "+
				"specifier: %w", err)
		}
		params.AssetSpecifier = &specifier
	}

	// Set default limit if not provided.
	if params.Limit == 0 {
		params.Limit = 100
	}

	// Query the forwarding events and total count.
	forwards, totalCount, err := r.cfg.RfqManager.QueryForwardsWithCount(
		ctx, params,
	)
	if err != nil {
		return nil, fmt.Errorf("error querying forwarding events: "+
			"%w", err)
	}

	// Convert the forwarding events to RPC format.
	rpcForwards := make([]*rfqrpc.ForwardingEvent, len(forwards))
	for i, fwd := range forwards {
		rpcForwards[i] = marshalForwardingEvent(fwd)
	}

	return &rfqrpc.ForwardingHistoryResponse{
		Forwards:   rpcForwards,
		TotalCount: totalCount,
	}, nil
}

// marshalForwardingEvent converts a database forwarding event record to its RPC
// representation.
func marshalForwardingEvent(fwd rfq.ForwardingEvent) *rfqrpc.ForwardingEvent {
	rpcForward := &rfqrpc.ForwardingEvent{
		OpenedAt:   uint64(fwd.OpenedAt.Unix()),
		RfqId:      fwd.RfqID[:],
		ChanIdIn:   fwd.ChanIDIn,
		ChanIdOut:  fwd.ChanIDOut,
		HtlcId:     fwd.HtlcID,
		AssetAmt:   fwd.AssetAmt,
		AmtInMsat:  fwd.AmtInMsat,
		AmtOutMsat: fwd.AmtOutMsat,
		Peer:       fwd.Peer.String(),
		Rate: &rfqrpc.FixedPoint{
			Coefficient: fwd.Rate.Coefficient.String(),
			Scale:       uint32(fwd.Rate.Scale),
		},
	}

	// Set timestamps if available.
	if fwd.SettledAt != nil {
		rpcForward.SettledAt = uint64(fwd.SettledAt.Unix())
	}
	if fwd.FailedAt != nil {
		rpcForward.FailedAt = uint64(fwd.FailedAt.Unix())
	}

	// Convert policy type.
	if fwd.PolicyType == rfq.RfqPolicyTypeAssetSale {
		rpcForward.PolicyType =
			rfqrpc.RfqPolicyType_RFQ_POLICY_TYPE_SALE
	} else {
		rpcForward.PolicyType =
			rfqrpc.RfqPolicyType_RFQ_POLICY_TYPE_PURCHASE
	}

	// Add asset specifier if available.
	if fwd.AssetSpecifier.IsSome() {
		rpcForward.AssetSpec = &rfqrpc.AssetSpec{}
		assetID := fwd.AssetSpecifier.UnwrapIdToPtr()
		if assetID != nil {
			rpcForward.AssetSpec.Id = assetID[:]
		}
		groupKey := fwd.AssetSpecifier.UnwrapGroupKeyToPtr()
		if groupKey != nil {
			rpcForward.AssetSpec.GroupPubKey =
				schnorr.SerializePubKey(groupKey)
		}
	}

	return rpcForward
}

// FundChannel initiates the channel funding negotiation with a peer for the
// creation of a channel that contains a specified amount of a given asset.
func (r *RPCServer) FundChannel(ctx context.Context,
	req *tchrpc.FundChannelRequest) (*tchrpc.FundChannelResponse,
	error) {

	// If we're not running inside litd, we cannot offer this functionality.
	if !r.cfg.EnableChannelFeatures {
		return nil, fmt.Errorf("the Taproot Asset channel " +
			"functionality is only available when running inside " +
			"Lightning Terminal daemon (litd), with lnd and tapd " +
			"both running in 'integrated' mode")
	}

	peerPub, err := btcec.ParsePubKey(req.PeerPubkey)
	if err != nil {
		return nil, fmt.Errorf("error parsing peer pubkey: %w", err)
	}

	assetID, groupKey, err := parseAssetSpecifier(
		req.GetAssetId(), "", req.GetGroupKey(), "",
	)
	if err != nil {
		return nil, fmt.Errorf("error parsing asset specifier: %w", err)
	}

	// For channel funding, we need to make sure that the group key is set
	// if the asset is grouped.
	assetSpecifier, err := r.specifierWithGroupKeyLookup(
		ctx, assetID, groupKey,
	)
	if err != nil {
		return nil, fmt.Errorf("error creating asset specifier: %w",
			err)
	}

	if req.AssetAmount == 0 {
		return nil, fmt.Errorf("asset amount must be specified")
	}
	if req.FeeRateSatPerVbyte == 0 {
		return nil, fmt.Errorf("fee rate must be specified")
	}

	fundReq := tapchannel.FundReq{
		PeerPub:        *peerPub,
		AssetSpecifier: assetSpecifier,
		AssetAmount:    req.AssetAmount,
		FeeRate:        chainfee.SatPerVByte(req.FeeRateSatPerVbyte),
		PushAmount:     btcutil.Amount(req.PushSat),
	}

	chanPoint, err := r.cfg.AuxFundingController.FundChannel(ctx, fundReq)
	if err != nil {
		return nil, fmt.Errorf("error funding channel: %w", err)
	}

	return &tchrpc.FundChannelResponse{
		Txid:        chanPoint.Hash.String(),
		OutputIndex: int32(chanPoint.Index),
	}, nil
}

// specifierWithGroupKeyLookup returns an asset specifier that has the group key
// set if it's a grouped asset.
func (r *RPCServer) specifierWithGroupKeyLookup(ctx context.Context,
	assetID *asset.ID, groupKey *btcec.PublicKey) (asset.Specifier, error) {

	var result asset.Specifier

	if assetID != nil && groupKey == nil {
		dbGroupKey, err := r.cfg.TapAddrBook.QueryAssetGroupByID(
			ctx, *assetID,
		)
		switch {
		case err == nil && dbGroupKey.GroupKey != nil:
			groupKey = &dbGroupKey.GroupPubKey

		case err != nil:
			return result, fmt.Errorf("unable to query asset "+
				"group: %w", err)
		}
	}

	return asset.NewSpecifier(assetID, groupKey, nil, true)
}

// EncodeCustomRecords allows RPC users to encode Taproot Asset channel related
// data into the TLV format that is used in the custom records of the lnd
// payment or other channel related RPCs. This RPC is completely stateless and
// does not perform any checks on the data provided, other than pure format
// validation.
func (r *RPCServer) EncodeCustomRecords(_ context.Context,
	in *tchrpc.EncodeCustomRecordsRequest) (
	*tchrpc.EncodeCustomRecordsResponse, error) {

	switch i := in.Input.(type) {
	case *tchrpc.EncodeCustomRecordsRequest_RouterSendPayment:
		req := i.RouterSendPayment

		assetAmounts := make(
			[]*rfqmsg.AssetBalance, 0, len(req.AssetAmounts),
		)
		for idStr, amount := range req.AssetAmounts {
			idBytes, err := hex.DecodeString(idStr)
			if err != nil {
				return nil, fmt.Errorf("error decoding asset "+
					"ID: %w", err)
			}

			if len(idBytes) != sha256.Size {
				return nil, fmt.Errorf("asset ID must be 32 " +
					"bytes")
			}

			if amount == 0 {
				return nil, fmt.Errorf("asset amount must be " +
					"specified")
			}

			var assetID asset.ID
			copy(assetID[:], idBytes)

			assetAmounts = append(
				assetAmounts, rfqmsg.NewAssetBalance(
					assetID, amount,
				),
			)
		}

		rfqID := fn.None[rfqmsg.ID]()
		if len(req.RfqId) > 0 {
			if len(req.RfqId) != sha256.Size {
				return nil, fmt.Errorf("RFQ ID must be empty " +
					"or exactly 32 bytes")
			}

			var id rfqmsg.ID
			copy(id[:], req.RfqId)

			rfqID = fn.Some[rfqmsg.ID](id)
		}

		htlc := rfqmsg.NewHtlc(
			assetAmounts, rfqID, fn.None[[]rfqmsg.ID](),
		)

		// We'll now map the HTLC struct into a set of TLV records,
		// which we can then encode into the map format expected.
		htlcMapRecords, err := tlv.RecordsToMap(htlc.Records())
		if err != nil {
			return nil, fmt.Errorf("unable to encode records as "+
				"map: %w", err)
		}

		return &tchrpc.EncodeCustomRecordsResponse{
			CustomRecords: htlcMapRecords,
		}, nil

	default:
		return nil, fmt.Errorf("unknown input type: %T", i)
	}
}

// SendPayment is a wrapper around lnd's routerrpc.SendPaymentV2 RPC method
// with asset specific parameters. It allows RPC users to send asset keysend
// payments (direct payments) or payments to an invoice with a specified asset
// amount.
func (r *RPCServer) SendPayment(req *tchrpc.SendPaymentRequest,
	stream tchrpc.TaprootAssetChannels_SendPaymentServer) error {

	if len(req.AssetId) > 0 && len(req.GroupKey) > 0 {
		return fmt.Errorf("cannot set both asset id and group key")
	}

	if req.PaymentRequest == nil {
		return fmt.Errorf("payment request must be specified")
	}
	pReq := req.PaymentRequest
	ctx := stream.Context()

	if err := validateSendPaymentRateLimit(req); err != nil {
		return err
	}

	assetID, groupKey, err := parseAssetSpecifier(
		req.AssetId, "", req.GroupKey, "",
	)
	if err != nil {
		return err
	}

	specifier, err := asset.NewExclusiveSpecifier(assetID, groupKey)
	if err != nil {
		return err
	}

	// Now that we know we have at least _some_ asset balance, we'll figure
	// out what kind of payment this is, so we can determine _how many_
	// asset units we need.
	destRecords := pReq.DestCustomRecords
	_, isKeysend := destRecords[record.KeySendType]
	firstHopRecords := pReq.FirstHopCustomRecords

	switch {
	// Both payment request and keysend is set, which isn't a supported
	// combination.
	case pReq.PaymentRequest != "" && isKeysend:
		return fmt.Errorf("payment request and keysend custom " +
			"records cannot be set at the same time")

	// RFQ ID and keysend is set, which isn't a supported combination.
	case req.RfqId != nil && isKeysend:
		return fmt.Errorf("RFQ ID and keysend custom records " +
			"cannot be set at the same time")

	// A payment must either be a keysend payment or pay an invoice.
	case !isKeysend && pReq.PaymentRequest == "":
		return fmt.Errorf("payment request or keysend custom records " +
			"must be set")

	// There are custom records for the first hop set, which means RFQ
	// negotiation has already happened (or this is a keysend payment and
	// the correct asset amount is already encoded). So we don't need to do
	// anything special and can just forward the payment to lnd.
	case len(firstHopRecords) > 0:
		// Continue below.

	// The user specified a custom RFQ ID for a quote that should be used
	// for the payment.
	case req.RfqId != nil:
		// Check if the provided RFQ ID matches the expected length.
		if len(req.RfqId) != 32 {
			return fmt.Errorf("RFQ ID must be 32 bytes in length")
		}

		// Now let's try to perform an internal lookup to see if there's
		// an actual quote on this ID.
		var rfqID rfqmsg.ID
		copy(rfqID[:], req.RfqId)

		var quote *rfqmsg.SellAccept
		for _, q := range r.cfg.RfqManager.PeerAcceptedSellQuotes() {
			if q.ID == rfqID {
				qCopy := q
				quote = &qCopy
				break
			}
		}

		// This quote ID did not match anything.
		if quote == nil {
			return fmt.Errorf("quote ID did not match an " +
				"accepted quote")
		}

		// Calculate the equivalent asset units for the given invoice
		// amount based on the asset-to-BTC conversion rate.
		sellOrder, err := rfq.MarshalAcceptedSellQuote(*quote)
		if err != nil {
			return fmt.Errorf("unable to marshal accepted sell "+
				"quote: %w", err)
		}

		// The parsed request holds the maximum amount the
		// counterparty is expected to pay. This is the amount that the
		// invoice is asking for plus the fee limit in milli-satoshis.
		parsedReq, err := r.parseRequest(pReq)
		if err != nil {
			return err
		}

		// Check if the payment requires overpayment based on the quote.
		err = checkOverpayment(
			sellOrder, parsedReq.paymentMaxAmt, req.AllowOverpay,
		)
		if err != nil {
			return err
		}

		// Send out the information about the quote on the stream.
		err = stream.Send(&tchrpc.SendPaymentResponse{
			Result: &tchrpc.SendPaymentResponse_AcceptedSellOrder{
				AcceptedSellOrder: sellOrder,
			},
		})
		if err != nil {
			return fmt.Errorf("payment failed to send accepted "+
				"sell order over stream: %v", err)
		}

		rpcsLog.Infof("Using quote for %v asset units at %v asset/BTC "+
			"from peer %x with SCID %d", sellOrder.AssetAmount,
			quote.AssetRate.String(), quote.Peer, quote.ID.Scid())

		htlc := rfqmsg.NewHtlc(
			nil, fn.None[rfqmsg.ID](),
			fn.Some([]rfqmsg.ID{quote.ID}),
		)

		// We'll now map the HTLC struct into a set of TLV records,
		// which we can then encode into the expected map format.
		htlcMapRecords, err := tlv.RecordsToMap(htlc.Records())
		if err != nil {
			return fmt.Errorf("unable to encode records as map: %w",
				err)
		}

		pReq.FirstHopCustomRecords = htlcMapRecords

	// The request wants to pay a specific invoice.
	case pReq.PaymentRequest != "":
		// The peer public key is optional if there is only a single
		// asset channel.
		var peerPubKey *route.Vertex
		if len(req.PeerPubkey) > 0 {
			parsedKey, err := route.NewVertexFromBytes(
				req.PeerPubkey,
			)
			if err != nil {
				return fmt.Errorf("error parsing peer pubkey: "+
					"%w", err)
			}

			peerPubKey = &parsedKey
		}

		rpcSpecifier := marshalAssetSpecifier(specifier)

		// We can now query the asset channels we have.
		chanMap, err := r.cfg.RfqManager.FetchChannel(
			ctx, specifier, peerPubKey, rfq.SendIntention,
		)
		if err != nil {
			return fmt.Errorf("error finding asset channel to "+
				"use: %w", err)
		}

		// The parsed request holds the amount the invoice is asking
		// for, and the maximum amount that the counterparty is expected
		// to pay, which is the invoice amount plus the fee limit in
		// milli-satoshis.
		parsedReq, err := r.parseRequest(pReq)
		if err != nil {
			return err
		}

		rpcCtx, _, client := r.cfg.Lnd.Client.RawClientWithMacAuth(ctx)
		payReqInfo, err := client.DecodePayReq(
			rpcCtx, &lnrpc.PayReqString{
				PayReq: req.PaymentRequest.PaymentRequest,
			},
		)
		if err != nil {
			return err
		}

		payHash := payReqInfo.PaymentHash

		// Since we don't have any pre-negotiated rfq IDs available, we
		// need to initiate the negotiation procedure for this payment.
		// We'll store here all the quotes we acquired successfully.
		acquiredQuotes := r.acquirePaymentQuotes(
			ctx, &rpcSpecifier, parsedReq, chanMap,
			req.AllowOverpay, payHash, req.PriceOracleMetadata,
			req.AssetRateLimit,
		)

		// Send out the information about the acquired quotes on the
		// stream.
		err = notifyUserForPaymentQuotes(
			stream, acquiredQuotes, payHash, peerPubKey,
		)
		if err != nil {
			return err
		}

		if len(acquiredQuotes) == 0 {
			return fmt.Errorf("payment %v (amt=%v) failed to "+
				"acquire any quotes", payHash,
				btcutil.Amount(req.PaymentRequest.Amt))
		}

		quoteIDs := fn.Map(
			acquiredQuotes,
			func(quote *rfqrpc.PeerAcceptedSellQuote) rfqmsg.ID {
				return rfqmsg.ID(quote.Id)
			},
		)

		// We now create the HTLC with all the available rfq IDs. This
		// will be used by LND later to query the bandwidth of various
		// channels based on the established quotes.
		htlc := rfqmsg.NewHtlc(
			nil, fn.None[rfqmsg.ID](), fn.Some(quoteIDs),
		)

		// We'll now map the HTLC struct into a set of TLV records,
		// which we can then encode into the expected map format.
		htlcMapRecords, err := tlv.RecordsToMap(htlc.Records())
		if err != nil {
			return fmt.Errorf("unable to encode records as map: %w",
				err)
		}

		pReq.FirstHopCustomRecords = htlcMapRecords

	// The payment request is a keysend payment.
	case isKeysend:
		if req.AssetAmount == 0 {
			return fmt.Errorf("asset amount must be specified " +
				"for keysend payment")
		}

		if len(req.PaymentRequest.Dest) == 0 {
			return fmt.Errorf("destination node must be " +
				"specified for keysend payment")
		}

		dest, err := route.NewVertexFromBytes(req.PaymentRequest.Dest)
		if err != nil {
			return fmt.Errorf("error parsing destination node "+
				"pubkey: %w", err)
		}

		// We must enforce a minimum satoshi amount to make sure the
		// carrier HTLC is above dust. This is handled by the traffic
		// shaper for invoice-based payments, but for keysend payments
		// we need to do it here.
		if pReq.Amt < int64(rfqmath.DefaultOnChainHtlcSat) {
			return fmt.Errorf("keysend payment satoshi amount "+
				"must be greater than or equal to %d satoshis",
				rfqmath.DefaultOnChainHtlcSat)
		}

		// We check that we have the asset amount available in the
		// channel.
		_, err = r.cfg.RfqManager.FetchChannel(
			ctx, specifier, &dest, rfq.SendIntention,
		)
		if err != nil {
			return fmt.Errorf("error finding asset channel to "+
				"use: %w", err)
		}

		var balances []*rfqmsg.AssetBalance
		switch {
		case specifier.HasId():
			balances = []*rfqmsg.AssetBalance{
				rfqmsg.NewAssetBalance(
					*specifier.UnwrapIdToPtr(),
					req.AssetAmount,
				),
			}

		case specifier.HasGroupPubKey():
			groupKey := specifier.UnwrapGroupKeyToPtr()
			groupKeyX := schnorr.SerializePubKey(groupKey)

			// We can't distribute the amount over distinct asset ID
			// balances, so we provide the total amount under the
			// dummy asset ID that is produced by hashing the group
			// key.
			balances = []*rfqmsg.AssetBalance{
				rfqmsg.NewAssetBalance(
					asset.ID(groupKeyX), req.AssetAmount,
				),
			}
		}

		htlc := rfqmsg.NewHtlc(
			balances, fn.None[rfqmsg.ID](), fn.None[[]rfqmsg.ID](),
		)

		// We'll now map the HTLC struct into a set of TLV records,
		// which we can then encode into the map format expected.
		htlcMapRecords, err := tlv.RecordsToMap(htlc.Records())
		if err != nil {
			return fmt.Errorf("unable to encode records as map: %w",
				err)
		}

		pReq.FirstHopCustomRecords = htlcMapRecords
	}

	rpcCtx, _, routerClient := r.cfg.Lnd.Router.RawClientWithMacAuth(ctx)
	updateStream, err := routerClient.SendPaymentV2(rpcCtx, pReq)
	if err != nil {
		return err
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()

		case <-r.quit:
			return fmt.Errorf("server shutting down")

		default:
		}

		update, err := updateStream.Recv()
		if err != nil {
			// Stream is closed; no more updates.
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("failed to receive payment "+
				"update: %w", err)
		}

		err = stream.Send(&tchrpc.SendPaymentResponse{
			Result: &tchrpc.SendPaymentResponse_PaymentResult{
				PaymentResult: update,
			},
		})
		if err != nil {
			return err
		}

		// If the payment failed, return an error and stop listening
		// for updates immediately.
		if update.Status == lnrpc.Payment_FAILED {
			return fmt.Errorf("payment failed: %s",
				update.FailureReason.String())
		}
	}
}

// parsedPaymentRequest holds the amounts and expiry derived from a payment
// request.
type parsedPaymentRequest struct {
	// paymentAmt is the amount the invoice asks for (or the user supplied
	// amount for a zero amount invoice), excluding any routing fees.
	paymentAmt lnwire.MilliSatoshi

	// paymentMaxAmt is the maximum amount that the counterparty is
	// expected to pay: paymentAmt plus the fee limit of the payment.
	paymentMaxAmt lnwire.MilliSatoshi

	// expiry is the time at which the invoice expires.
	expiry time.Time
}

// parseRequest parses the payment request and returns the payment amount, the
// payment maximum amount and the expiry time.
func (r *RPCServer) parseRequest(
	req *routerrpc.SendPaymentRequest) (parsedPaymentRequest, error) {

	var zero parsedPaymentRequest

	invoice, err := zpay32.Decode(req.PaymentRequest, r.cfg.Lnd.ChainParams)
	if err != nil {
		return zero, fmt.Errorf("error decoding payment request: %w",
			err)
	}

	var paymentAmt lnwire.MilliSatoshi
	if invoice.MilliSat == nil {
		amt, err := lnrpc.UnmarshallAmt(req.Amt, req.AmtMsat)
		if err != nil {
			return zero, fmt.Errorf("error unmarshalling "+
				"amount: %w", err)
		}
		if amt == 0 {
			return zero, errors.New("amount must be specified " +
				"when paying a zero amount invoice")
		}

		paymentAmt = amt
	} else {
		paymentAmt = *invoice.MilliSat
	}

	// Calculate the fee limit that should be used for this payment.
	feeLimit, err := lnrpc.UnmarshallAmt(
		req.FeeLimitSat, req.FeeLimitMsat,
	)
	if err != nil {
		return zero, fmt.Errorf("error unmarshalling fee limit: %w",
			err)
	}

	return parsedPaymentRequest{
		paymentAmt:    paymentAmt,
		paymentMaxAmt: paymentAmt + feeLimit,
		expiry:        invoice.Timestamp.Add(invoice.Expiry()),
	}, nil
}

// checkOverpayment checks if paying a certain invoice amount requires
// overpayment when using assets to pay, given the rate from the accepted quote
// and the minimum non-dust HTLC amount dictated by the protocol.
func checkOverpayment(quote *rfqrpc.PeerAcceptedSellQuote,
	paymentAmount lnwire.MilliSatoshi, allowOverpay bool) error {

	rateFP, err := rpcutils.UnmarshalRfqFixedPoint(quote.BidAssetRate)
	if err != nil {
		return fmt.Errorf("cannot unmarshal asset rate: %w", err)
	}

	// If the calculated asset amount is zero, we can't pay this amount
	// using assets, so we'll reject the payment even if the user has set
	// the override flag.
	if quote.AssetAmount == 0 {
		oneUnit := rfqmath.NewBigIntFixedPoint(1, 0)
		oneUnitAsMSat, err := rfqmath.UnitsToMilliSatoshi(
			oneUnit, *rateFP,
		)
		if err != nil {
			return fmt.Errorf("unable to convert one asset unit "+
				"to mSat: %w", err)
		}
		return fmt.Errorf("rejecting payment of %v (invoice amount + "+
			"user-defined routing fee limit), smallest payable "+
			"amount with assets is equivalent to %v",
			paymentAmount, oneUnitAsMSat)
	}

	srvrLog.Debugf("Checking if payment is economical (min transportable "+
		"mSat: %d, paymentAmount: %d, allowOverpay=%v)",
		quote.MinTransportableMsat, paymentAmount, allowOverpay)

	// If the override flag is set, we ignore this check and return early.
	if allowOverpay {
		return nil
	}

	// If the payment amount is less than the minimal transportable amount
	// dictated by the quote, we'll return an error to inform the user. They
	// can still override this check if they want to proceed anyway.
	if lnwire.MilliSatoshi(quote.MinTransportableMsat) > paymentAmount {
		return fmt.Errorf("rejecting payment of %v (invoice "+
			"amount + user-defined routing fee limit), minimum "+
			"amount for an asset payment is %v mSAT with the "+
			"current rate of %v units/BTC; override this check "+
			"by specifying the allow_overpay flag",
			paymentAmount, quote.MinTransportableMsat,
			rateFP.String())
	}

	// The amount checks out, we can proceed with the payment.
	return nil
}

// AddInvoice is a wrapper around lnd's lnrpc.AddInvoice method with asset
// specific parameters. It allows RPC users to create invoices that correspond
// to the specified asset amount.
func (r *RPCServer) AddInvoice(ctx context.Context,
	req *tchrpc.AddInvoiceRequest) (*tchrpc.AddInvoiceResponse, error) {

	if len(req.AssetId) > 0 && len(req.GroupKey) > 0 {
		return nil, fmt.Errorf("cannot set both asset id and group key")
	}

	if req.InvoiceRequest == nil {
		return nil, fmt.Errorf("invoice request must be specified")
	}
	iReq := req.InvoiceRequest

	if err := validateInvoiceExpiry(iReq.Expiry); err != nil {
		return nil, err
	}

	existingQuotes := iReq.RouteHints != nil

	if existingQuotes && !tapchannel.IsAssetInvoice(
		iReq, r.cfg.AuxInvoiceManager,
	) {

		return nil, fmt.Errorf("existing route hints should only " +
			"contain valid accepted quotes")
	}

	// Constraint fields only apply during buy-order negotiation.
	// Reject the request if the caller provides both pre-existing
	// route hints and constraint fields, since the constraints
	// would be silently ignored.
	nonDefaultPolicy := req.ExecutionPolicy !=
		rfqrpc.ExecutionPolicy_EXECUTION_POLICY_IOC
	hasConstraints := req.AssetMinAmt != nil ||
		req.AssetRateLimit != nil || nonDefaultPolicy
	if existingQuotes && hasConstraints {
		return nil, fmt.Errorf("constraint fields " +
			"(asset_min_amt, asset_rate_limit, " +
			"execution_policy) cannot be used with " +
			"pre-existing route hints")
	}

	assetID, groupKey, err := parseAssetSpecifier(
		req.AssetId, "", req.GroupKey, "",
	)
	if err != nil {
		return nil, err
	}

	specifier, err := asset.NewExclusiveSpecifier(assetID, groupKey)
	if err != nil {
		return nil, err
	}

	// The peer public key is optional if there is only a single asset
	// channel.
	var peerPubKey *route.Vertex
	if len(req.PeerPubkey) > 0 {
		parsedKey, err := route.NewVertexFromBytes(req.PeerPubkey)
		if err != nil {
			return nil, fmt.Errorf("error parsing peer pubkey: %w",
				err)
		}

		peerPubKey = &parsedKey
	}

	var chanMap rfq.PeerChanMap
	if !existingQuotes {
		chanMap, err = r.cfg.RfqManager.FetchChannel(
			ctx, specifier, peerPubKey,
			rfq.ReceiveIntention,
		)
		if err != nil {
			return nil, fmt.Errorf("error finding asset "+
				"channel to use: %w", err)
		}
	}

	expirySeconds := iReq.Expiry
	if expirySeconds == 0 {
		expirySeconds = int64(rfq.DefaultInvoiceExpiry.Seconds())
	}
	// Truncate to second precision since RFQ quote expiry timestamps
	// are expressed as Unix seconds. Without truncation, the sub-second
	// component of the invoice expiry would cause valid quotes (whose
	// expiry lands on the same second) to be rejected.
	expiryTimestamp := time.Now().Add(
		time.Duration(expirySeconds) * time.Second,
	).Truncate(time.Second)

	// We now want to calculate the upper bound of the RFQ order, which
	// either is the asset amount specified by the user, or the converted
	// satoshi amount of the invoice, expressed in asset units, using the
	// portfolio pilot's conversion rate. The pilot learns the peer as it
	// does for all its calls, and the built-in pilot only forwards it to
	// the price oracle if configured to.
	maxUnits, err := calculateAssetMaxAmount(
		ctx, r.cfg.RfqManager, specifier, req.AssetAmount, iReq,
		r.cfg.RfqManager.GetPriceDeviationPpm(),
		fn.MaybeSome(peerPubKey), req.PriceOracleMetadata,
	)
	if err != nil {
		return nil, fmt.Errorf("error calculating asset max "+
			"amount: %w", err)
	}

	rpcSpecifier := marshalAssetSpecifier(specifier)

	type quoteWithInfo struct {
		quote   *rfqrpc.PeerAcceptedBuyQuote
		rate    *rfqmath.BigIntFixedPoint
		channel rfq.TapChannel
	}

	var acquiredQuotes []quoteWithInfo
	var lastBuyOrderErr error

	for peer, channels := range chanMap {
		if existingQuotes {
			break
		}

		quote, err := r.acquireBuyOrder(
			ctx, &rpcSpecifier, maxUnits, expiryTimestamp,
			&peer, req.PriceOracleMetadata,
			req.AssetMinAmt, req.AssetRateLimit,
			req.ExecutionPolicy,
		)
		if err != nil {
			rpcsLog.Errorf("error while trying to acquire a buy "+
				"order for invoice: %v", err)
			lastBuyOrderErr = err
			continue
		}

		rate, err := rpcutils.UnmarshalFixedPoint(
			&priceoraclerpc.FixedPoint{
				Coefficient: quote.AskAssetRate.Coefficient,
				Scale:       quote.AskAssetRate.Scale,
			},
		)
		if err != nil {
			return nil, err
		}

		acquiredQuotes = append(acquiredQuotes, quoteWithInfo{
			quote: quote,
			rate:  rate,
			// Since the channels are sorted, we know the value with
			// the greatest remote balance is at index 0.
			channel: channels[0],
		})
	}

	// Sort the quotes by their ask rates in ascending order, such that the
	// most expensive (i.e. minimum) rate is the first element in the
	// slice.
	sort.Slice(acquiredQuotes, func(i, j int) bool {
		return acquiredQuotes[i].rate.Cmp(*acquiredQuotes[j].rate) < 0
	})

	// Filter quotes to only those that expire after the requested invoice
	// expiry. This ensures the invoice cannot outlive its backing quotes,
	// which would cause payments to settle in BTC instead of assets.
	preFilterCount := len(acquiredQuotes)

	var validQuotes []quoteWithInfo
	for _, q := range acquiredQuotes {
		quoteExpiry := time.Unix(int64(q.quote.Expiry), 0)
		if !quoteExpiry.Before(expiryTimestamp) {
			validQuotes = append(validQuotes, q)
		}
	}
	acquiredQuotes = validQuotes

	// If we failed to get any quotes, we need to return an error. If the
	// user has already defined quotes in the request we don't return an
	// error.
	if len(acquiredQuotes) == 0 && !existingQuotes {
		// If quotes were acquired but all removed by the
		// expiry filter, report the expiry mismatch.
		if preFilterCount > 0 {
			return nil, fmt.Errorf("no quotes with "+
				"sufficient expiry for the requested "+
				"invoice expiry of %v",
				expiryTimestamp)
		}

		// No quotes acquired at all — surface the reason.
		if lastBuyOrderErr != nil {
			return nil, fmt.Errorf("error acquiring buy "+
				"order for invoice: %w",
				lastBuyOrderErr)
		}

		return nil, fmt.Errorf("no asset channels " +
			"available for quote negotiation")
	}

	// We need to trim any extra quotes that cannot make it into the bolt11
	// invoice due to size limitations.
	if len(acquiredQuotes) > maxRfqHopHints {
		acquiredQuotes = acquiredQuotes[:maxRfqHopHints]
	}

	// TODO(george): We want to cancel back quotes that didn't make it into
	// the set. Need to add CancelOrder endpoints to RFQ manager.

	// We grab the most expensive rate to use as reference for the total
	// invoice amount. Since peers have varying prices for the assets, we
	// pick the most expensive rate in order to allow for any combination of
	// MPP shards through our set of chosen peers.
	var expensiveQuote *rfqrpc.PeerAcceptedBuyQuote
	if !existingQuotes {
		expensiveQuote = acquiredQuotes[0].quote
	} else {
		// For existing route hints, get all matching quotes and filter
		// to only those that expire after the requested invoice expiry.
		mgr := r.cfg.AuxInvoiceManager
		allQuotes, err := mgr.GetAllBuyQuotesFromRouteHints(
			iReq, specifier,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to find matching buy "+
				"quotes in route hints: %w", err)
		}

		// Filter quotes by expiry and build set of valid SCIDs.
		var validQuotes []rfqmsg.BuyAccept
		validScids := make(map[uint64]struct{})
		for _, q := range allQuotes {
			if !q.AssetRate.Expiry.Before(expiryTimestamp) {
				validQuotes = append(validQuotes, q)
				validScids[uint64(q.ID.Scid())] = struct{}{}
			}
		}
		if len(validQuotes) == 0 {
			return nil, fmt.Errorf("no quotes in route hints "+
				"with sufficient expiry for the requested "+
				"invoice expiry of %v", expiryTimestamp)
		}

		// Filter route hints to only include valid SCIDs.
		var filteredHints []*lnrpc.RouteHint
		for _, hint := range iReq.RouteHints {
			var filteredHops []*lnrpc.HopHint
			for _, hop := range hint.HopHints {
				if _, ok := validScids[hop.ChanId]; ok {
					filteredHops = append(filteredHops, hop)
				}
			}
			if len(filteredHops) > 0 {
				filteredHints = append(
					filteredHints, &lnrpc.RouteHint{
						HopHints: filteredHops,
					},
				)
			}
		}
		if len(filteredHints) == 0 {
			return nil, fmt.Errorf("no route hints remain after " +
				"filtering for sufficient quote expiry")
		}
		iReq.RouteHints = filteredHints

		// Scan through the valid quotes to find the one with the
		// most expensive (i.e. minimum) rate.
		var expensive *rfqmsg.BuyAccept
		for i := range validQuotes {
			q := &validQuotes[i]
			if expensive == nil {
				expensive = q
				continue
			}

			if q.AssetRate.Rate.Cmp(expensive.AssetRate.Rate) < 0 {
				expensive = q
			}
		}

		expensiveQuote = rfq.MarshalAcceptedBuyQuote(*expensive)
	}

	// Now that we have the accepted quote, we know the amount in (milli)
	// Satoshi that we need to pay. We can now update the invoice with this
	// amount.
	//
	// Cap asset amount to negotiated fill quantity so partial fills don't
	// produce an invoice that exceeds the policy cap.
	effectiveAssetAmt := req.AssetAmount
	if expensiveQuote.AcceptedMaxAmount > 0 &&
		expensiveQuote.AcceptedMaxAmount < effectiveAssetAmt {

		effectiveAssetAmt = expensiveQuote.AcceptedMaxAmount
	}

	invoiceAmtMsat, err := validateInvoiceAmount(
		expensiveQuote, effectiveAssetAmt, iReq,
	)
	if err != nil {
		return nil, fmt.Errorf("error validating invoice amount: %w",
			err)
	}

	// We'll forward the invoice request to lnd, where we can only set one
	// of the two values. Since we've calculated the amount in mSat (but the
	// user might've set the satoshi value initially), we need to reset the
	// value field.
	iReq.ValueMsat = int64(invoiceAmtMsat)
	iReq.Value = 0

	// If this is a hodl invoice, then we'll copy over the relevant fields,
	// then route this through the invoicerpc instead.
	if req.HodlInvoice != nil {
		payHash, err := lntypes.MakeHash(req.HodlInvoice.PaymentHash)
		if err != nil {
			return nil, fmt.Errorf("error creating payment "+
				"hash: %w", err)
		}

		routeHints := make([][]zpay32.HopHint, 0)
		for _, v := range acquiredQuotes {
			hopHint, err := r.cfg.RfqManager.RfqToHopHint(
				ctx, r.getInboundPolicy,
				v.channel.ChannelInfo.ChannelID,
				v.channel.ChannelInfo.PubKeyBytes, v.quote,
				true,
			)
			if err != nil {
				return nil, err
			}

			routeHints = append(
				routeHints, []zpay32.HopHint{*hopHint},
			)
		}

		// With pre-existing route hints, the invoice carries the hints
		// that passed the quote expiry filter.
		if existingQuotes {
			routeHints, err = invoicesrpc.CreateZpay32HopHints(
				iReq.RouteHints,
			)
			if err != nil {
				return nil, fmt.Errorf("error parsing route "+
					"hints: %w", err)
			}
		}

		payReq, err := r.cfg.Lnd.Invoices.AddHoldInvoice(
			ctx, &invoicesrpc.AddInvoiceData{
				Memo: iReq.Memo,
				Value: lnwire.MilliSatoshi(
					iReq.ValueMsat,
				),
				Hash:            &payHash,
				DescriptionHash: iReq.DescriptionHash,
				Expiry:          iReq.Expiry,
				CltvExpiry:      iReq.CltvExpiry,
				// We set private to false as we don't want to
				// add any hop hints other than this one.
				Private:     false,
				HodlInvoice: true,
				RouteHints:  routeHints,
			},
		)
		if err != nil {
			return nil, fmt.Errorf("error creating hodl invoice: "+
				"%w", err)
		}

		return &tchrpc.AddInvoiceResponse{
			// TODO(george): For now we just return the expensive
			// quote
			AcceptedBuyQuote: expensiveQuote,
			InvoiceResult: &lnrpc.AddInvoiceResponse{
				PaymentRequest: payReq,
			},
		}, nil
	}

	routeHints := make([]*lnrpc.RouteHint, 0)
	for _, v := range acquiredQuotes {
		hopHint, err := r.cfg.RfqManager.RfqToHopHint(
			ctx, r.getInboundPolicy,
			v.channel.ChannelInfo.ChannelID,
			v.channel.ChannelInfo.PubKeyBytes, v.quote, false,
		)
		if err != nil {
			return nil, err
		}

		lnrpcHopHint := rfq.Zpay32HopHintToLnrpc(hopHint)

		routeHints = append(routeHints, &lnrpc.RouteHint{
			HopHints: []*lnrpc.HopHint{
				lnrpcHopHint,
			},
		})
	}

	// Only replace the route hints of the invoice request if the user has
	// not already set them.
	if !existingQuotes {
		iReq.RouteHints = routeHints
	}

	rpcCtx, _, rawClient := r.cfg.Lnd.Client.RawClientWithMacAuth(ctx)
	invoiceResp, err := rawClient.AddInvoice(rpcCtx, iReq)
	if err != nil {
		return nil, fmt.Errorf("error creating invoice: %w", err)
	}

	return &tchrpc.AddInvoiceResponse{
		AcceptedBuyQuote: expensiveQuote,
		InvoiceResult:    invoiceResp,
	}, nil
}

// ListInvoices is a wrapper around lnd's lnrpc.ListInvoices method that only
// returns invoices that involve at least one Taproot Asset. The full lnd
// invoice is returned along with the decoded asset amounts that the invoice's
// HTLCs carry.
func (r *RPCServer) ListInvoices(ctx context.Context,
	req *tchrpc.ListInvoicesRequest) (*tchrpc.ListInvoicesResponse, error) {

	lndReq := req.GetRequest()
	if lndReq == nil {
		lndReq = &lnrpc.ListInvoiceRequest{}
	}

	rpcCtx, _, rawClient := r.cfg.Lnd.Client.RawClientWithMacAuth(ctx)
	resp, err := rawClient.ListInvoices(rpcCtx, lndReq)
	if err != nil {
		return nil, fmt.Errorf("error listing invoices: %w", err)
	}

	lookup := newAssetGroupLookup(ctx, r.cfg.AddrBook)

	assetInvoices := make([]*tchrpc.AssetInvoice, 0, len(resp.Invoices))
	for _, invoice := range resp.Invoices {
		assetInvoice, isAsset, err := marshalAssetInvoice(
			invoice, lookup, r.cfg.AuxInvoiceManager,
		)
		if err != nil {
			return nil, fmt.Errorf("error decoding asset "+
				"amounts from invoice %x: %w",
				invoice.GetRHash(), err)
		}

		// Asset-only: skip invoices that don't carry any asset HTLCs.
		if !isAsset {
			continue
		}

		assetInvoices = append(assetInvoices, assetInvoice)
	}

	return &tchrpc.ListInvoicesResponse{
		Invoices:         assetInvoices,
		FirstIndexOffset: resp.FirstIndexOffset,
		LastIndexOffset:  resp.LastIndexOffset,
	}, nil
}

// ListPayments is a wrapper around lnd's lnrpc.ListPayments method that only
// returns payments that involve at least one Taproot Asset. The full lnd
// payment is returned along with the decoded asset amounts that the payment's
// HTLCs carry.
func (r *RPCServer) ListPayments(ctx context.Context,
	req *tchrpc.ListPaymentsRequest) (*tchrpc.ListPaymentsResponse, error) {

	lndReq := req.GetRequest()
	if lndReq == nil {
		lndReq = &lnrpc.ListPaymentsRequest{}
	}

	rpcCtx, _, rawClient := r.cfg.Lnd.Client.RawClientWithMacAuth(ctx)
	resp, err := rawClient.ListPayments(rpcCtx, lndReq)
	if err != nil {
		return nil, fmt.Errorf("error listing payments: %w", err)
	}

	lookup := newAssetGroupLookup(ctx, r.cfg.AddrBook)

	assetPayments := make([]*tchrpc.AssetPayment, 0, len(resp.Payments))
	for _, payment := range resp.Payments {
		assetPayment, isAsset, err := marshalAssetPayment(
			payment, lookup,
		)
		if err != nil {
			return nil, fmt.Errorf("error decoding asset "+
				"amounts from payment %s: %w",
				payment.GetPaymentHash(), err)
		}

		// Asset-only: skip payments that don't carry any asset HTLCs.
		if !isAsset {
			continue
		}

		assetPayments = append(assetPayments, assetPayment)
	}

	return &tchrpc.ListPaymentsResponse{
		Payments:         assetPayments,
		FirstIndexOffset: resp.FirstIndexOffset,
		LastIndexOffset:  resp.LastIndexOffset,
	}, nil
}

// SubscribeInvoices is a wrapper around lnd's lnrpc.SubscribeInvoices method
// that only streams invoices that involve at least one Taproot Asset. The full
// lnd invoice is returned along with the decoded asset amounts that the
// invoice's HTLCs carry.
func (r *RPCServer) SubscribeInvoices(req *tchrpc.SubscribeInvoicesRequest,
	stream tchrpc.TaprootAssetChannels_SubscribeInvoicesServer) error {

	lndReq := req.GetRequest()
	if lndReq == nil {
		lndReq = &lnrpc.InvoiceSubscription{}
	}

	ctx := stream.Context()
	rpcCtx, _, rawClient := r.cfg.Lnd.Client.RawClientWithMacAuth(ctx)
	lndStream, err := rawClient.SubscribeInvoices(rpcCtx, lndReq)
	if err != nil {
		return fmt.Errorf("error subscribing to invoices: %w", err)
	}

	lookup := newAssetGroupLookup(ctx, r.cfg.AddrBook)

	for {
		invoice, err := lndStream.Recv()
		if err != nil {
			return streamRecvError(ctx, err)
		}

		assetInvoice, isAsset, err := marshalAssetInvoice(
			invoice, lookup, r.cfg.AuxInvoiceManager,
		)
		if err != nil {
			return fmt.Errorf("error decoding asset amounts from "+
				"invoice %x: %w", invoice.GetRHash(), err)
		}
		if !isAsset {
			continue
		}

		if err := stream.Send(assetInvoice); err != nil {
			return err
		}
	}
}

// SubscribePayments is a wrapper around lnd's routerrpc.TrackPayments method
// that only streams payments that involve at least one Taproot Asset. The full
// lnd payment is returned along with the decoded asset amounts that the
// payment's HTLCs carry.
func (r *RPCServer) SubscribePayments(req *tchrpc.SubscribePaymentsRequest,
	stream tchrpc.TaprootAssetChannels_SubscribePaymentsServer) error {

	lndReq := req.GetRequest()
	if lndReq == nil {
		lndReq = &routerrpc.TrackPaymentsRequest{}
	}

	ctx := stream.Context()
	rpcCtx, _, routerClient := r.cfg.Lnd.Router.RawClientWithMacAuth(ctx)
	lndStream, err := routerClient.TrackPayments(rpcCtx, lndReq)
	if err != nil {
		return fmt.Errorf("error subscribing to payments: %w", err)
	}

	return r.forwardAssetPaymentUpdates(ctx, lndStream.Recv, stream.Send)
}

// TrackPayment is a wrapper around lnd's routerrpc.TrackPaymentV2 method that
// only streams updates that involve at least one Taproot Asset. The full lnd
// payment is returned along with the decoded asset amounts that the payment's
// HTLCs carry.
func (r *RPCServer) TrackPayment(req *tchrpc.TrackPaymentRequest,
	stream tchrpc.TaprootAssetChannels_TrackPaymentServer) error {

	lndReq := req.GetRequest()
	if lndReq == nil {
		lndReq = &routerrpc.TrackPaymentRequest{}
	}

	ctx := stream.Context()
	rpcCtx, _, routerClient := r.cfg.Lnd.Router.RawClientWithMacAuth(ctx)
	lndStream, err := routerClient.TrackPaymentV2(rpcCtx, lndReq)
	if err != nil {
		return fmt.Errorf("error tracking payment: %w", err)
	}

	return r.forwardAssetPaymentUpdates(ctx, lndStream.Recv, stream.Send)
}

// forwardAssetPaymentUpdates receives lnd payment updates, filters out
// non-asset payments, and forwards asset payments to the caller.
func (r *RPCServer) forwardAssetPaymentUpdates(ctx context.Context,
	recv func() (*lnrpc.Payment, error),
	send func(*tchrpc.AssetPayment) error) error {

	lookup := newAssetGroupLookup(ctx, r.cfg.AddrBook)

	for {
		payment, err := recv()
		if err != nil {
			return streamRecvError(ctx, err)
		}

		assetPayment, isAsset, err := marshalAssetPayment(
			payment, lookup,
		)
		if err != nil {
			return fmt.Errorf("error decoding asset amounts from "+
				"payment %s: %w", payment.GetPaymentHash(), err)
		}
		if !isAsset {
			continue
		}

		if err := send(assetPayment); err != nil {
			return err
		}
	}
}

// streamRecvError normalizes expected stream shutdown errors.
func streamRecvError(ctx context.Context, err error) error {
	if errors.Is(err, io.EOF) {
		return nil
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		if errors.Is(ctxErr, context.Canceled) {
			return nil
		}

		return ctxErr
	}

	return err
}

// marshalAssetInvoice converts an lnd invoice into an asset invoice. The second
// return value tells whether the invoice involves any asset at all.
func marshalAssetInvoice(invoice *lnrpc.Invoice, lookup *assetGroupLookup,
	rfqLookup tapchannel.RfqLookup) (*tchrpc.AssetInvoice, bool, error) {

	amounts, isAsset, err := assetAmountsFromInvoice(invoice)
	if err != nil {
		return nil, false, err
	}

	// Freshly added asset invoices have RFQ route hints, but no HTLCs yet.
	// Keep lnd's invoice add semantics by classifying those as asset
	// invoices even though their settled asset amount is still empty.
	if !isAsset && tapchannel.IsAssetInvoice(invoice, rfqLookup) {
		isAsset = true
	}
	if !isAsset {
		return nil, false, nil
	}

	return &tchrpc.AssetInvoice{
		Invoice:      invoice,
		AssetAmounts: marshalAssetAmounts(amounts, lookup),
	}, true, nil
}

// marshalAssetPayment converts an lnd payment into an asset payment. The second
// return value tells whether the payment involves any asset at all.
func marshalAssetPayment(payment *lnrpc.Payment,
	lookup *assetGroupLookup) (*tchrpc.AssetPayment, bool, error) {

	amounts, isAsset, err := assetAmountsFromPayment(payment)
	if err != nil {
		return nil, false, err
	}
	if !isAsset {
		return nil, false, nil
	}

	return &tchrpc.AssetPayment{
		Payment:      payment,
		AssetAmounts: marshalAssetAmounts(amounts, lookup),
	}, true, nil
}

// assetAmountsFromInvoice extracts the per-asset amounts carried by an
// invoice's settled HTLCs, aggregated across all settled HTLCs. The second
// return value tells whether the invoice involves any asset at all (i.e. has at
// least one HTLC carrying asset custom records).
func assetAmountsFromInvoice(invoice *lnrpc.Invoice) (map[asset.ID]uint64, bool,
	error) {

	if invoice == nil {
		return nil, false, fmt.Errorf("nil invoice in lnd response")
	}

	amounts := make(map[asset.ID]uint64)
	isAsset := false

	for idx, htlc := range invoice.Htlcs {
		if htlc == nil {
			return nil, false, fmt.Errorf("nil HTLC at index "+
				"%d in invoice %x", idx, invoice.RHash)
		}

		// We read the raw wire custom records of the HTLC (unlike
		// the custom_channel_data field, these are never rewritten
		// into JSON by lnd's aux data parser).
		//
		// These records include the ones the payer picked for the
		// onion payload, so a payer can use one of our record types
		// with a value that isn't a valid asset HTLC record. Such an
		// HTLC carries no assets and must not fail the whole listing.
		balances, err := assetBalancesFromCustomRecords(
			htlc.CustomRecords,
		)
		if err != nil {
			rpcsLog.Debugf("Ignoring custom records of HTLC %d in "+
				"invoice %x: %v", idx, invoice.RHash, err)

			continue
		}

		if balances == nil {
			continue
		}

		isAsset = true

		// Only settled HTLCs delivered assets to the invoice.
		// Accepted HTLCs are still pending, and canceled HTLCs moved
		// nothing.
		if htlc.State == lnrpc.InvoiceHTLCState_SETTLED {
			mergeAssetBalances(amounts, balances)
		}
	}

	return amounts, isAsset, nil
}

// assetAmountsFromPayment extracts the per-asset amounts carried by a payment,
// aggregated across all non-failed HTLC attempts. The second return value
// indicates whether the payment involves any asset at all.
func assetAmountsFromPayment(payment *lnrpc.Payment) (map[asset.ID]uint64, bool,
	error) {

	if payment == nil {
		return nil, false, fmt.Errorf("nil payment in lnd response")
	}

	amounts := make(map[asset.ID]uint64)
	isAsset := false

	// The payment-level first hop custom records mark a payment as an asset
	// payment even when no HTLC succeeded (e.g. fully failed payments), or
	// for invoice payments where the per-shard amount is only available on
	// the individual route.
	firstHop := lnwire.CustomRecords(payment.FirstHopCustomRecords)
	if rfqmsg.HasAssetHTLCCustomRecords(firstHop) {
		isAsset = true
	}

	for idx, htlc := range payment.Htlcs {
		if htlc == nil {
			return nil, false, fmt.Errorf("nil HTLC attempt at "+
				"index %d in payment %s", idx,
				payment.PaymentHash)
		}

		if htlc.Route == nil {
			continue
		}

		balances, err := assetBalancesFromRouteData(
			htlc.Route.CustomChannelData,
		)
		if err != nil {
			return nil, false, err
		}

		// On nodes with the aux components active, every payment's
		// route can carry custom channel data, with non-asset
		// payments decoding to an empty balance list. Only attempts
		// that actually carry asset balances mark the payment as an
		// asset payment.
		if len(balances) == 0 {
			continue
		}

		isAsset = true

		// Only attempts that are in-flight or have succeeded (still)
		// carry assets; failed attempts moved nothing.
		if htlc.Status != lnrpc.HTLCAttempt_FAILED {
			mergeAssetBalances(amounts, balances)
		}
	}

	return amounts, isAsset, nil
}

// assetBalancesFromCustomRecords extracts the asset balances carried in the
// given wire custom records. It returns nil (without error) if the records
// don't carry asset HTLC data.
func assetBalancesFromCustomRecords(records map[uint64][]byte) (
	map[asset.ID]uint64, error) {

	customRecords := lnwire.CustomRecords(records)
	if !rfqmsg.HasAssetHTLCCustomRecords(customRecords) {
		return nil, nil
	}

	htlc, err := rfqmsg.HtlcFromCustomRecords(customRecords)
	if err != nil {
		return nil, fmt.Errorf("unable to decode asset HTLC from "+
			"custom records: %w", err)
	}

	return balancesToMap(htlc.Balances()), nil
}

// assetBalancesFromRouteData extracts asset balances from the custom channel
// data of a payment route. Depending on whether lnd had an aux data parser
// configured when marshalling the payment, this blob is either the raw TLV
// encoding of the HTLC's custom records or its JSON representation. Both forms
// are handled here. It returns nil (without error) if the blob is empty.
func assetBalancesFromRouteData(customChannelData []byte) (map[asset.ID]uint64,
	error) {

	if len(customChannelData) == 0 {
		return nil, nil
	}

	// If lnd's aux data parser already converted the blob to JSON, it
	// starts with a '{'. Otherwise we expect the raw TLV encoding, whose
	// first byte is a BigSize-encoded record type well above the JSON brace
	// byte value.
	trimmed := bytes.TrimSpace(customChannelData)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var jsonHtlc rfqmsg.JsonHtlc
		if err := json.Unmarshal(trimmed, &jsonHtlc); err != nil {
			return nil, fmt.Errorf("unable to decode asset HTLC "+
				"JSON: %w", err)
		}

		return balancesFromJSON(jsonHtlc)
	}

	htlc, err := rfqmsg.DecodeHtlc(customChannelData)
	if err != nil {
		return nil, fmt.Errorf("unable to decode asset HTLC from "+
			"route data: %w", err)
	}

	return balancesToMap(htlc.Balances()), nil
}

// balancesToMap aggregates a list of asset balances into a map keyed by asset
// ID, summing the amounts of duplicate asset IDs.
func balancesToMap(balances []*rfqmsg.AssetBalance) map[asset.ID]uint64 {
	out := make(map[asset.ID]uint64, len(balances))
	for _, balance := range balances {
		out[balance.AssetID.Val] += balance.Amount.Val
	}

	return out
}

// balancesFromJSON aggregates the balances of a JSON-encoded HTLC into a map
// keyed by asset ID.
func balancesFromJSON(jsonHtlc rfqmsg.JsonHtlc) (map[asset.ID]uint64, error) {
	out := make(map[asset.ID]uint64, len(jsonHtlc.Balances))
	for _, tranche := range jsonHtlc.Balances {
		if tranche == nil {
			return nil, fmt.Errorf("nil balance tranche in HTLC " +
				"JSON")
		}

		idBytes, err := hex.DecodeString(tranche.AssetID)
		if err != nil {
			return nil, fmt.Errorf("invalid asset ID in HTLC "+
				"JSON: %w", err)
		}

		// Reject anything that isn't a full asset ID so a short or
		// truncated hex string can't collide with a real ID after
		// zero-padding through copy().
		if len(idBytes) != sha256.Size {
			return nil, fmt.Errorf("asset ID in HTLC JSON has "+
				"wrong length: expected %d bytes, got %d",
				sha256.Size, len(idBytes))
		}

		var id asset.ID
		copy(id[:], idBytes)
		out[id] += tranche.Amount
	}

	return out, nil
}

// mergeAssetBalances adds the amounts of src into dst, keyed by asset ID.
func mergeAssetBalances(dst, src map[asset.ID]uint64) {
	for id, amount := range src {
		dst[id] += amount
	}
}

// marshalAssetAmounts converts a map of aggregated asset amounts into the RPC
// representation, ordered deterministically by asset ID. The group key for
// each tranche is filled in opportunistically via the lookup; assets unknown
// to this tapd are still returned, just without a group key. Returns nil for
// an empty map.
func marshalAssetAmounts(amounts map[asset.ID]uint64,
	lookup *assetGroupLookup) []*tchrpc.AssetAmount {

	if len(amounts) == 0 {
		return nil
	}

	ids := make([]asset.ID, 0, len(amounts))
	for id := range amounts {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		return bytes.Compare(ids[i][:], ids[j][:]) < 0
	})

	out := make([]*tchrpc.AssetAmount, len(ids))
	for idx := range ids {
		id := ids[idx]
		out[idx] = &tchrpc.AssetAmount{
			AssetId:  id[:],
			Amount:   amounts[id],
			GroupKey: lookup.groupKey(id),
		}
	}

	return out
}

// assetGroupLookup resolves tranche asset IDs to the tweaked group key of the
// group they belong to. It caches results per call so an MPP payment with N
// HTLCs over the same asset only triggers a single DB round trip. A nil
// AddrBook is tolerated (group key always resolves to nil) so the helper can
// be exercised in unit tests without a wired-up server.
type assetGroupLookup struct {
	ctx      context.Context
	addrBook *address.Book
	cache    map[asset.ID][]byte
}

// newAssetGroupLookup constructs an empty assetGroupLookup bound to the given
// context and address book. A nil address book is tolerated; in that mode
// every group key resolves to nil (useful for unit tests that don't wire up
// a real server).
func newAssetGroupLookup(ctx context.Context,
	addrBook *address.Book) *assetGroupLookup {

	return &assetGroupLookup{
		ctx:      ctx,
		addrBook: addrBook,
		cache:    make(map[asset.ID][]byte),
	}
}

// groupKey returns the compressed tweaked group key that the given asset ID
// belongs to, or nil if the asset has no group, the asset isn't known to this
// tapd, or no address book is configured. The ID is either a tranche ID or
// the group key x-coordinate placeholder that group-key HTLCs carry. Only the
// local store is consulted: an unknown asset must never cause a list RPC to
// block on a federation sync. Errors are logged and swallowed: a list RPC
// should never fail because of opportunistic metadata enrichment.
func (l *assetGroupLookup) groupKey(id asset.ID) []byte {
	if gk, ok := l.cache[id]; ok {
		return gk
	}

	if l.addrBook == nil {
		l.cache[id] = nil
		return nil
	}

	group, err := l.addrBook.QueryLocalAssetGroup(l.ctx, id)
	if err != nil {
		rpcsLog.Debugf("list rpc: unable to resolve asset group for "+
			"asset_id %x: %v", id[:], err)
		l.cache[id] = nil

		return nil
	}

	var gk []byte
	if group.GroupKey != nil {
		gk = group.GroupKey.GroupPubKey.SerializeCompressed()
	}
	l.cache[id] = gk

	return gk
}

// calculateAssetMaxAmount calculates the max units to be placed in the invoice
// RFQ quote order. When adding invoices based on asset units, that value is
// directly returned. If using the value/value_msat fields of the invoice then
// a portfolio pilot query will take place to calculate the max units of the
// quote.
func calculateAssetMaxAmount(ctx context.Context, rfqManager *rfq.Manager,
	specifier asset.Specifier, requestAssetAmount uint64,
	inv *lnrpc.Invoice, deviationPPM uint64,
	counterparty fn.Option[route.Vertex], metadata string) (uint64, error) {

	// Let's unmarshall the satoshi related fields to see if an amount was
	// set based on those.
	amtMsat, err := lnrpc.UnmarshallAmt(inv.Value, inv.ValueMsat)
	if err != nil {
		return 0, err
	}

	// Let's make sure that only one type of amount is set, in order to
	// avoid ambiguous behavior. This field dictates the actual value of the
	// invoice so let's be strict and only allow one possible value to be
	// set.
	if requestAssetAmount > 0 && amtMsat != 0 {
		return 0, fmt.Errorf("cannot set both asset amount and sats " +
			"amount")
	}

	// If the invoice is being added based on asset units, there's nothing
	// to do so return the amount directly.
	if amtMsat == 0 {
		return requestAssetAmount, nil
	}

	// If the invoice defines the desired amount in satoshis, we need to
	// query the portfolio pilot first to get an estimation on the asset
	// rate. This will help us establish a quote with the correct amount of
	// asset units.
	maxUnits, err := rfqManager.EstimateAssetUnits(
		ctx, specifier, amtMsat, counterparty, metadata,
		rfq.IntentRecvPaymentHint,
	)
	if err != nil {
		return 0, err
	}

	maxMathUnits := rfqmath.NewBigIntFromUint64(maxUnits)

	// Since we used a different price query above calculate the max
	// amount of units, we want to add some breathing room to account for
	// price fluctuations caused by the small-time delay, plus the fact that
	// the agreed upon quote may be different. If we don't add this safety
	// window the peer may allow a routable amount that evaluates to less
	// than what we ask for.
	// Apply the tolerance margin twice. Once due to the ask/bid price
	// deviation that may occur during rfq negotiation, and once for the
	// price movement that may occur between querying the pilot and
	// acquiring the quote. We don't really care about this margin being too
	// big, this only affects the max units our peer agrees to route.
	tolerance := rfqmath.NewBigIntFromUint64(deviationPPM)

	maxMathUnits = rfqmath.AddTolerance(maxMathUnits, tolerance)
	maxMathUnits = rfqmath.AddTolerance(maxMathUnits, tolerance)

	return maxMathUnits.ToUint64(), nil
}

// notifyUserForPaymentQuotes sends the accepted quotes to the RPC user of
// SendPayment via the response stream. It also logs info on each accepted
// quote.
func notifyUserForPaymentQuotes(
	stream tchrpc.TaprootAssetChannels_SendPaymentServer,
	quotes []*rfqrpc.PeerAcceptedSellQuote, payHash string,
	peerPubKey *route.Vertex) error {

	var (
		err        error
		firstQuote *rfqrpc.PeerAcceptedSellQuote
	)

	for _, quote := range quotes {
		if firstQuote == nil {
			firstQuote = quote
		}

		// Unmarshall the accepted quote's asset rate.
		assetRate, err := rpcutils.UnmarshalRfqFixedPoint(
			quote.BidAssetRate,
		)
		if err != nil {
			rpcsLog.Errorf("error unmarshalling asset rate for "+
				"payment %v, peer %v, scid %v: %v", payHash,
				quote.Peer, quote.Scid, err)

			continue
		}

		// Log the negotiated quote for debugging purposes.
		rpcsLog.Infof("Payment %v got quote for %v asset units at %v "+
			" asset/BTC from peer %x with SCID %d", payHash,
			quote.AssetAmount, assetRate, peerPubKey, quote.Scid)
	}

	// Let's send the first quote as a single quote stream response. This is
	// done to maintain compatibility with old behavior, where a single
	// quote was returned in the response stream.
	if firstQuote != nil {
		err = stream.Send(&tchrpc.SendPaymentResponse{
			Result: &tchrpc.SendPaymentResponse_AcceptedSellOrder{
				AcceptedSellOrder: firstQuote,
			},
		})
		if err != nil {
			return err
		}
	}

	// We now stream the full array of negotiated quotes to the response
	// stream.
	return stream.Send(&tchrpc.SendPaymentResponse{
		Result: &tchrpc.SendPaymentResponse_AcceptedSellOrders{
			AcceptedSellOrders: &tchrpc.AcceptedSellQuotes{
				AcceptedSellOrders: quotes,
			},
		},
	})
}

// validateInvoiceExpiry checks that the requested invoice expiry is not
// negative. A zero expiry is allowed and later replaced with the default, but a
// negative value is meaningless and, if passed through, is treated by lnd as
// "unset" and silently replaced with lnd's own default expiry.
func validateInvoiceExpiry(expiry int64) error {
	if expiry < 0 {
		return fmt.Errorf("invoice expiry must not be negative")
	}

	return nil
}

// validateSendPaymentRateLimit returns an error if a SendPayment request
// sets asset_rate_limit together with an RFQ ID, a keysend record or
// first-hop custom records, or with a scale above rfqmsg.MaxRateScale. The
// request's payment request must be set.
func validateSendPaymentRateLimit(req *tchrpc.SendPaymentRequest) error {
	if req.AssetRateLimit == nil {
		return nil
	}

	pReq := req.PaymentRequest
	_, isKeysend := pReq.DestCustomRecords[record.KeySendType]

	switch {
	case req.RfqId != nil:
		return fmt.Errorf("asset_rate_limit cannot be used with " +
			"rfq_id")

	case isKeysend:
		return fmt.Errorf("asset_rate_limit cannot be used with " +
			"keysend payments")

	case len(pReq.FirstHopCustomRecords) > 0:
		return fmt.Errorf("asset_rate_limit cannot be used with " +
			"first-hop custom records")

	// Such a limit fails the quote request to every peer, and those
	// failures are only logged, so it is refused here.
	case req.AssetRateLimit.Scale > rfqmsg.MaxRateScale:
		return fmt.Errorf("asset_rate_limit scale %d exceeds "+
			"maximum of %d", req.AssetRateLimit.Scale,
			rfqmsg.MaxRateScale)
	}

	return nil
}

// validateInvoiceAmount validates the quote against the invoice we're trying to
// add. It returns the value in msat that should be included in the invoice.
func validateInvoiceAmount(acceptedQuote *rfqrpc.PeerAcceptedBuyQuote,
	requestAssetAmount uint64, inv *lnrpc.Invoice) (lnwire.MilliSatoshi,
	error) {

	invoiceAmtMsat, err := lnrpc.UnmarshallAmt(inv.Value, inv.ValueMsat)
	if err != nil {
		return 0, err
	}

	// Now that we have the accepted quote, we know the amount in Satoshi
	// that we need to pay. We can now update the invoice with this amount.
	//
	// First, un-marshall the ask asset rate from the accepted quote.
	askAssetRate, err := rpcutils.UnmarshalRfqFixedPoint(
		acceptedQuote.AskAssetRate,
	)
	if err != nil {
		return 0, fmt.Errorf("error unmarshalling ask asset rate: %w",
			err)
	}

	// We either have a requested amount in milli satoshi that we want to
	// validate against the quote's max amount (in which case we overwrite
	// the invoiceUnits), or we have a requested amount in asset units that
	// we want to convert into milli satoshis (and overwrite
	// newInvoiceAmtMsat).
	var (
		newInvoiceAmtMsat = invoiceAmtMsat
		invoiceUnits      = requestAssetAmount
	)
	switch {
	case invoiceAmtMsat != 0:
		// If the invoice was created with a satoshi amount, we need to
		// calculate the units.
		invoiceUnits = rfqmath.MilliSatoshiToUnits(
			invoiceAmtMsat, *askAssetRate,
		).ScaleTo(0).ToUint64()

		// Now let's see if the negotiated quote can actually
		// route the amount we need in msat. Use the
		// negotiated fill quantity when available so that
		// partial fills are correctly bounded.
		maxAmt := acceptedQuote.AssetMaxAmount
		if acceptedQuote.AcceptedMaxAmount > 0 &&
			acceptedQuote.AcceptedMaxAmount < maxAmt {

			maxAmt = acceptedQuote.AcceptedMaxAmount
		}
		maxFixedUnits := rfqmath.NewBigIntFixedPoint(
			maxAmt, 0,
		)
		maxRoutableMsat, err := rfqmath.UnitsToMilliSatoshi(
			maxFixedUnits, *askAssetRate,
		)
		if err != nil {
			return 0, fmt.Errorf("unable to convert max routable "+
				"asset amount to mSat: %w", err)
		}

		if maxRoutableMsat <= invoiceAmtMsat {
			return 0, fmt.Errorf("cannot create invoice for %v "+
				"msat, max routable amount is %v msat",
				invoiceAmtMsat, maxRoutableMsat)
		}

	default:
		// Convert the asset amount into a fixed-point.
		assetAmount := rfqmath.NewBigIntFixedPoint(invoiceUnits, 0)

		// Calculate the invoice amount in msat.
		newInvoiceAmtMsat, err = rfqmath.UnitsToMilliSatoshi(
			assetAmount, *askAssetRate,
		)
		if err != nil {
			return 0, fmt.Errorf("unable to convert invoice "+
				"asset amount to mSat: %w", err)
		}
	}

	// If the invoice is for an asset unit amount smaller than the minimal
	// transportable amount, we'll return an error, as it wouldn't be
	// payable by the network.
	if acceptedQuote.MinTransportableUnits > invoiceUnits {
		return 0, fmt.Errorf("cannot create invoice for %d asset "+
			"units, as the minimal transportable amount is %d "+
			"units with the current rate of %v units/BTC",
			invoiceUnits, acceptedQuote.MinTransportableUnits,
			acceptedQuote.AskAssetRate)
	}

	return newInvoiceAmtMsat, nil
}

// acquireBuyOrder performs an RFQ negotiation with the target peer and quote
// parameters and returns the quote if the negotiation was successful.
func (r *RPCServer) acquireBuyOrder(ctx context.Context,
	rpcSpecifier *rfqrpc.AssetSpecifier, assetMaxAmt uint64,
	expiryTimestamp time.Time, peerPubKey *route.Vertex,
	metadata string, assetMinAmt *uint64,
	assetRateLimit *rfqrpc.FixedPoint,
	executionPolicy rfqrpc.ExecutionPolicy,
) (*rfqrpc.PeerAcceptedBuyQuote, error) {

	var quote *rfqrpc.PeerAcceptedBuyQuote

	resp, err := r.AddAssetBuyOrder(ctx, &rfqrpc.AddAssetBuyOrderRequest{
		AssetSpecifier: rpcSpecifier,
		AssetMaxAmt:    assetMaxAmt,
		Expiry:         uint64(expiryTimestamp.Unix()),
		PeerPubKey:     peerPubKey[:],
		TimeoutSeconds: uint32(
			rfq.DefaultTimeout.Seconds(),
		),
		PriceOracleMetadata: metadata,
		AssetMinAmt:         assetMinAmt,
		AssetRateLimit:      assetRateLimit,
		ExecutionPolicy:     executionPolicy,
	})
	if err != nil {
		return quote, fmt.Errorf("error adding buy order: %w", err)
	}

	switch r := resp.Response.(type) {
	case *rfqrpc.AddAssetBuyOrderResponse_AcceptedQuote:
		quote = r.AcceptedQuote

	case *rfqrpc.AddAssetBuyOrderResponse_InvalidQuote:
		return nil, fmt.Errorf("peer %v sent back an invalid quote, "+
			"status: %v", r.InvalidQuote.Peer,
			r.InvalidQuote.Status.String())

	case *rfqrpc.AddAssetBuyOrderResponse_RejectedQuote:
		return nil, fmt.Errorf("peer %v rejected the quote, code: %v, "+
			"error message: %v", r.RejectedQuote.Peer,
			r.RejectedQuote.ErrorCode, r.RejectedQuote.ErrorMessage)

	default:
		return nil, fmt.Errorf("unexpected response type: %T", r)
	}

	if quote.MinTransportableUnits > assetMaxAmt {
		return nil, fmt.Errorf("cannot create invoice over %d asset "+
			"units, as the minimal transportable amount is %d "+
			"units with the current rate of %v units/BTC",
			assetMaxAmt, quote.MinTransportableUnits,
			quote.AskAssetRate)
	}

	return quote, nil
}

// acquirePaymentQuotes attempts to asynchronously negotiate quotes for this
// payment with all available peers. The list of successfully negotiated quotes
// is returned.
func (r *RPCServer) acquirePaymentQuotes(ctx context.Context,
	rpcSpecifier *rfqrpc.AssetSpecifier, parsedReq parsedPaymentRequest,
	chanMap rfq.PeerChanMap, overpay bool, payHash string, metadata string,
	assetRateLimit *rfqrpc.FixedPoint) []*rfqrpc.PeerAcceptedSellQuote {

	var acquiredQuotes []*rfqrpc.PeerAcceptedSellQuote

	collectorCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	quoteCollector := make(chan *rfqrpc.PeerAcceptedSellQuote)
	errorCollector := make(chan error)

	// For each candidate peer in our list let's try to establish a
	// sufficient quote for this payment. Any result that we collect will be
	// reported back to the collector via the quote/err channels.
	for peer := range chanMap {
		// We make sure to always write the result to a channel before
		// returning. This way the collector can expect a certain number
		// of items via the channels.
		go func(peer route.Vertex) {
			rpcCtx, cancel := context.WithTimeout(
				collectorCtx, multiRfqNegotiationTimeout,
			)
			defer cancel()

			quote, err := r.acquireSellQuote(
				rpcCtx, rpcSpecifier, parsedReq, &peer,
				metadata, assetRateLimit,
			)
			if err != nil {
				fn.SendOrDone(collectorCtx, errorCollector, err)
				return
			}

			err = checkOverpayment(
				quote, parsedReq.paymentMaxAmt, overpay,
			)
			if err != nil {
				fn.SendOrDone(collectorCtx, errorCollector, err)
				return
			}

			fn.SendOrDone(collectorCtx, quoteCollector, quote)
		}(peer)
	}

	resCounter := 0
	for {
		select {
		case quote := <-quoteCollector:
			acquiredQuotes = append(acquiredQuotes, quote)
			resCounter++

		case err := <-errorCollector:
			rpcsLog.Errorf("Payment %v got error while trying to "+
				"acquire quote: %v", payHash, err)
			resCounter++

		case <-ctx.Done():
			return nil
		}

		// If all routines produced a result, or the maximum allowed
		// number of quotes was acquired, return the list of quotes.
		// This will also cancel the collector context in the defer
		// function, causing any dangling routines to immediately exit.
		if resCounter >= len(chanMap) ||
			len(acquiredQuotes) >= rfqmsg.MaxSendPaymentQuotes {

			return acquiredQuotes
		}
	}
}

// newPaymentSellOrderRequest creates a sell order used to acquire one of the
// quotes that can jointly fund an asset payment.
func newPaymentSellOrderRequest(rpcSpecifier *rfqrpc.AssetSpecifier,
	parsedReq parsedPaymentRequest, peerPubKey *route.Vertex,
	metadata string) *rfqrpc.AddAssetSellOrderRequest {

	return &rfqrpc.AddAssetSellOrderRequest{
		AssetSpecifier: rpcSpecifier,
		PaymentMaxAmt:  uint64(parsedReq.paymentMaxAmt),
		// A payment can combine quotes backed by different asset
		// channels, so each peer must be allowed to offer a partial
		// fill. Explicit zero avoids the RPC default of requiring
		// the full maximum amount from every peer.
		PaymentMinAmt: fn.Ptr[uint64](0),
		// The max amount includes the routing fee budget, while the
		// swap amount is the invoice amount itself. Both are passed on
		// so the price oracle can tell the two apart.
		PaymentSwapAmt:      uint64(parsedReq.paymentAmt),
		Expiry:              uint64(parsedReq.expiry.Unix()),
		PeerPubKey:          peerPubKey[:],
		TimeoutSeconds:      uint32(rfq.DefaultTimeout.Seconds()),
		PriceOracleMetadata: metadata,
	}
}

// acquireSellQuote performs an RFQ negotiation with the target peer and quote
// parameters and returns the quote if the negotiation was successful.
func (r *RPCServer) acquireSellQuote(ctx context.Context,
	rpcSpecifier *rfqrpc.AssetSpecifier, parsedReq parsedPaymentRequest,
	peerPubKey *route.Vertex, metadata string,
	assetRateLimit *rfqrpc.FixedPoint) (*rfqrpc.PeerAcceptedSellQuote,
	error) {

	request := newPaymentSellOrderRequest(
		rpcSpecifier, parsedReq, peerPubKey, metadata,
	)
	request.AssetRateLimit = assetRateLimit

	resp, err := r.AddAssetSellOrder(ctx, request)
	if err != nil {
		return nil, fmt.Errorf("error adding sell order: %w", err)
	}

	switch r := resp.Response.(type) {
	case *rfqrpc.AddAssetSellOrderResponse_AcceptedQuote:
		return r.AcceptedQuote, nil

	case *rfqrpc.AddAssetSellOrderResponse_InvalidQuote:
		return nil, fmt.Errorf("peer %v sent back an invalid "+
			"quote, status: %v", r.InvalidQuote.Peer,
			r.InvalidQuote.Status.String())

	case *rfqrpc.AddAssetSellOrderResponse_RejectedQuote:
		return nil, fmt.Errorf("peer %v rejected the quote, code: "+
			"%v, error message: %v", r.RejectedQuote.Peer,
			r.RejectedQuote.ErrorCode,
			r.RejectedQuote.ErrorMessage)

	default:
		return nil, fmt.Errorf("unexpected response type: %T", r)
	}
}

// DeclareScriptKey declares a new script key to the wallet. This is useful
// when the script key contains scripts, which would mean it wouldn't be
// recognized by the wallet automatically. Declaring a script key will make any
// assets sent to the script key be recognized as being local assets.
func (r *RPCServer) DeclareScriptKey(ctx context.Context,
	in *wrpc.DeclareScriptKeyRequest) (*wrpc.DeclareScriptKeyResponse,
	error) {

	scriptKey, err := rpcutils.UnmarshalScriptKey(in.ScriptKey)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling script key: %w",
			err)
	}

	// Because we've been given the key over the RPC interface, we can't be
	// 100% sure of the type, if it wasn't declared. But we can make a
	// best-effort guess based on the fields the user has set. This is a
	// no-op if the type is already set.
	scriptKey.Type = scriptKey.DetermineType(nil)

	// The user is declaring the key, so they should know what type it is.
	// So if they didn't set it, and it wasn't an obvious one, we'll require
	// them to set it.
	if scriptKey.Type == asset.ScriptKeyUnknown {
		return nil, fmt.Errorf("script key type must be set")
	}

	err = r.cfg.TapAddrBook.InsertScriptKey(ctx, *scriptKey, scriptKey.Type)
	if err != nil {
		return nil, fmt.Errorf("error inserting script key: %w", err)
	}

	return &wrpc.DeclareScriptKeyResponse{
		ScriptKey: rpcutils.MarshalScriptKey(*scriptKey),
	}, nil
}

// decodeVirtualPackets decodes a slice of raw virtual packet bytes into a slice
// of virtual packets.
func decodeVirtualPackets(rawPackets [][]byte) ([]*tappsbt.VPacket, error) {
	packets := make([]*tappsbt.VPacket, len(rawPackets))
	for idx := range rawPackets {
		var err error
		packets[idx], err = tappsbt.Decode(rawPackets[idx])
		if err != nil {
			return nil, fmt.Errorf("error decoding virtual packet "+
				"at index %d: %w", idx, err)
		}
	}

	return packets, nil
}

// encodeVirtualPackets encodes a slice of virtual packets into a slice of raw
// virtual packet bytes.
func encodeVirtualPackets(packets []*tappsbt.VPacket) ([][]byte, error) {
	rawPackets := make([][]byte, len(packets))
	for idx := range packets {
		var err error
		rawPackets[idx], err = tappsbt.Encode(packets[idx])
		if err != nil {
			return nil, fmt.Errorf("error serializing packet: %w",
				err)
		}
	}

	return rawPackets, nil
}

// getInboundPolicy returns the policy of the given channel that points towards
// our node, so it's the policy set by the remote peer.
func (r *RPCServer) getInboundPolicy(ctx context.Context, chanID uint64,
	remotePubStr string) (*lnrpc.RoutingPolicy, error) {

	rpcCtx, _, rawClient := r.cfg.Lnd.Client.RawClientWithMacAuth(ctx)
	edge, err := rawClient.GetChanInfo(rpcCtx, &lnrpc.ChanInfoRequest{
		ChanId: chanID,
	})
	if err != nil {
		return nil, fmt.Errorf("unable to fetch channel: %w", err)
	}

	// We want the policy that corresponds to the node that is the remote
	// peer in the channel.
	policy := edge.Node2Policy
	if edge.Node1Pub == remotePubStr {
		policy = edge.Node1Policy
	}

	return policy, nil
}

// assetInvoiceAmt calculates the amount of asset units to pay for an invoice
// which is expressed in sats, at the rate of the portfolio pilot.
func (r *RPCServer) assetInvoiceAmt(ctx context.Context,
	targetAsset asset.Specifier, metadata string,
	invoiceAmt lnwire.MilliSatoshi) (uint64, error) {

	// The built-in pilot maps a sell query onto the oracle's sell price,
	// with the invoice amount as both the maximum and the swap amount, and
	// no asset amount, rate hint or peer.
	assetRate, err := r.cfg.RfqManager.QueryAssetRates(
		ctx, rfq.AssetRateQuery{
			AssetSpecifier:    targetAsset,
			Direction:         rfq.AssetTransferSell,
			Intent:            rfq.IntentPayInvoice,
			PaymentAmount:     fn.Some(invoiceAmt),
			PaymentSwapAmount: fn.Some(invoiceAmt),
			OracleMetadata:    fn.Some(metadata),
		},
	)
	if err != nil {
		return 0, fmt.Errorf("error querying ask price: %w", err)
	}

	// A zero rate would price any invoice at zero asset units.
	if assetRate.Rate.Coefficient.IsZero() {
		return 0, fmt.Errorf("portfolio pilot returned empty asset " +
			"rate")
	}

	numAssetUnits, ok := rfqmath.MilliSatoshiToUnits(
		invoiceAmt, assetRate.Rate,
	).ScaleTo(0).ToUint64Checked()
	if !ok {
		return 0, fmt.Errorf("asset units for %v at the portfolio "+
			"pilot's rate don't fit in a uint64", invoiceAmt)
	}

	return numAssetUnits, nil
}

// DecodeAssetPayReq decodes an incoming invoice, then uses the RFQ system to
// map the BTC amount to the amount of asset units for the specified asset ID.
func (r *RPCServer) DecodeAssetPayReq(ctx context.Context,
	payReq *tchrpc.AssetPayReq) (*tchrpc.AssetPayReqResponse, error) {

	tapdLog.Debugf("Decoding asset pay req, asset_id=%x, group_key=%x,"+
		"pay_req=%v", payReq.AssetId, payReq.GroupKey,
		payReq.PayReqString)

	// First, we'll perform some basic input validation.
	var (
		assetID    asset.ID
		assetGroup asset.AssetGroup
		err        error
	)
	switch {
	case len(payReq.AssetId) == 0 && len(payReq.GroupKey) == 0:
		return nil, fmt.Errorf("either asset ID or group key must be " +
			"specified")

	case len(payReq.AssetId) != 0 && len(payReq.GroupKey) != 0:
		return nil, fmt.Errorf("cannot set both asset ID and group key")

	case len(payReq.AssetId) != 0 && len(payReq.AssetId) != 32:
		return nil, fmt.Errorf("asset ID must be 32 bytes, "+
			"was %d", len(payReq.AssetId))

	case len(payReq.GroupKey) != 0 && len(payReq.GroupKey) != 33 &&
		len(payReq.GroupKey) != 32:

		return nil, fmt.Errorf("group key must be 32 or 33 bytes, "+
			"was %d", len(payReq.GroupKey))

	case len(payReq.PayReqString) == 0:
		return nil, fmt.Errorf("payment request must be specified")
	}

	// We made sure that only one is set, so let's now use the asset ID
	// or group key.
	switch {
	// The asset ID is easy, we can just copy the bytes.
	case len(payReq.AssetId) != 0:
		copy(assetID[:], payReq.AssetId)
		assetGroup, err = r.cfg.AddrBook.QueryAssetInfo(
			ctx, asset.NewSpecifierFromId(assetID),
		)
		if err != nil {
			return nil, fmt.Errorf(
				"unable to fetch asset info for "+
					"asset_id=%x: %w",
				assetID[:],
				err,
			)
		}

	// For group key queries, fetch asset info by group key directly so the
	// returned genesis always maps to the group's anchor tranche.
	case len(payReq.GroupKey) != 0:
		var groupKey *btcec.PublicKey
		if len(payReq.GroupKey) == 32 {
			groupKey, err = schnorr.ParsePubKey(payReq.GroupKey)
		} else {
			groupKey, err = btcec.ParsePubKey(payReq.GroupKey)
		}
		if err != nil {
			return nil, fmt.Errorf("error parsing group "+
				"key: %w", err)
		}

		assetGroup, err = r.cfg.AddrBook.QueryAssetInfo(
			ctx, asset.NewSpecifierFromGroupKey(*groupKey),
		)
		if err != nil {
			return nil, fmt.Errorf(
				"unable to fetch asset info for "+
					"group_key=%x: %w",
				groupKey.SerializeCompressed(),
				err,
			)
		}

		if assetGroup.Genesis == nil {
			return nil, fmt.Errorf(
				"no genesis found for group key %x",
				groupKey.SerializeCompressed(),
			)
		}

		assetID = assetGroup.Genesis.ID()
		tapdLog.Debugf("Resolved anchor asset ID %v for group key %x",
			assetID.String(), groupKey.SerializeCompressed())
	}

	// With the inputs validated, we'll first call out to lnd to decode the
	// payment request.
	rpcCtx, _, rawClient := r.cfg.Lnd.Client.RawClientWithMacAuth(ctx)
	payReqInfo, err := rawClient.DecodePayReq(rpcCtx, &lnrpc.PayReqString{
		PayReq: payReq.PayReqString,
	})
	if err != nil {
		return nil, fmt.Errorf("unable to fetch channel: %w", err)
	}

	resp := tchrpc.AssetPayReqResponse{
		PayReq: payReqInfo,
	}

	if assetGroup.Genesis == nil {
		return nil, fmt.Errorf("no genesis found for decoded asset " +
			"request")
	}
	genesisID := assetGroup.Genesis.ID()

	resp.GenesisInfo = &taprpc.GenesisInfo{
		GenesisPoint: assetGroup.FirstPrevOut.String(),
		AssetType:    taprpc.AssetType(assetGroup.Type),
		Name:         assetGroup.Tag,
		MetaHash:     assetGroup.MetaHash[:],
		AssetId:      genesisID[:],
	}

	// If this asset ID belongs to an asset group, then we'll display that
	// information as well.
	if assetGroup.GroupKey != nil {
		groupInfo := assetGroup.GroupKey
		rawGK := groupInfo.RawKey.PubKey.SerializeCompressed()
		twkGK := groupInfo.GroupPubKey.SerializeCompressed()
		resp.AssetGroup = &taprpc.AssetGroup{
			RawGroupKey:     rawGK,
			TweakedGroupKey: twkGK,
			TapscriptRoot:   groupInfo.TapscriptRoot,
		}

		if len(groupInfo.Witness) != 0 {
			resp.AssetGroup.AssetWitness, err =
				asset.SerializeGroupWitness(groupInfo.Witness)
			if err != nil {
				return nil, err
			}
		}
	}

	// Now that we have the basic invoice information, we'll query the RFQ
	// system to obtain a quote to send this amount of BTC. Note that this
	// doesn't factor in the fee limit, so this attempts just to map the
	// sats amount to an asset unit.
	numMsat := lnwire.NewMSatFromSatoshis(
		btcutil.Amount(payReqInfo.NumSatoshis),
	)

	var targetAsset asset.Specifier
	if len(payReq.GroupKey) != 0 && assetGroup.GroupKey != nil {
		targetAsset = asset.NewSpecifierFromGroupKey(
			assetGroup.GroupKey.GroupPubKey,
		)
	} else {
		targetAsset = asset.NewSpecifierFromId(assetID)
	}
	invoiceAmt, err := r.assetInvoiceAmt(
		ctx, targetAsset, payReq.PriceOracleMetadata, numMsat,
	)
	if err != nil {
		return nil, fmt.Errorf("error deriving asset amount: %w", err)
	}

	resp.AssetAmount = invoiceAmt

	// The final piece of information we need is the decimal display
	// information for this asset ID.
	decDisplay, err := r.cfg.AddrBook.DecDisplayForAssetID(ctx, assetID)
	if err != nil {
		return nil, err
	}

	resp.DecimalDisplay = fn.MapOptionZ(
		decDisplay, func(d uint32) *taprpc.DecimalDisplay {
			return &taprpc.DecimalDisplay{
				DecimalDisplay: d,
			}
		},
	)

	return &resp, nil
}

// RegisterTransfer informs the daemon about a new inbound transfer that has
// happened. This is used for interactive transfers where no TAP address is
// involved and the recipient is aware of the transfer through an out-of-band
// protocol but the daemon hasn't been informed about the completion of the
// transfer. For this to work, the proof must already be in the recipient's
// local universe (e.g. through the use of the universerpc.InsertProof RPC or
// the universe proof courier and universe sync mechanisms) and this call
// simply instructs the daemon to detect the transfer as an asset it owns.
//
// Recovery invariant. The RPC is caller-driven; a crash between the archive
// import and the anchoring registration is recovered by the caller retrying.
// Both ImportProofs (idempotent via archive locator dedupe) and
// RegisterReceiveAnchoring (idempotent via the anchoring registry's
// (site, match_key) unique index) tolerate the repeat cleanly.
func (r *RPCServer) RegisterTransfer(ctx context.Context,
	req *taprpc.RegisterTransferRequest) (*taprpc.RegisterTransferResponse,
	error) {

	// First, we'll perform some basic input validation.
	switch {
	case len(req.AssetId) == 0:
		return nil, fmt.Errorf("asset ID must be specified")

	case len(req.AssetId) != 32:
		return nil, fmt.Errorf("asset ID must be 32 bytes, was %d",
			len(req.AssetId))

	case len(req.GroupKey) > 0 && len(req.GroupKey) != 33:
		return nil, fmt.Errorf("group key must be 33 bytes, was %d",
			len(req.GroupKey))

	case len(req.ScriptKey) == 0:
		return nil, fmt.Errorf("script key must be specified")

	case len(req.ScriptKey) != 33:
		return nil, fmt.Errorf("script key must be 33 bytes, was %d",
			len(req.ScriptKey))

	case req.Outpoint == nil:
		return nil, fmt.Errorf("outpoint must be specified")
	}

	// We'll query our local universe for the full proof. Since we're
	// talking about a transfer here, we'll only look at transfer proofs.
	var (
		locator = proof.Locator{
			AssetID: &asset.ID{},
		}
		err error
	)
	copy(locator.AssetID[:], req.AssetId)

	if len(req.GroupKey) > 0 {
		locator.GroupKey, err = btcec.ParsePubKey(req.GroupKey)
		if err != nil {
			return nil, fmt.Errorf("error parsing group key: %w",
				err)
		}
	}

	scriptPubKey, err := btcec.ParsePubKey(req.ScriptKey)
	if err != nil {
		return nil, fmt.Errorf("error parsing script key: %w", err)
	}
	locator.ScriptKey = *scriptPubKey

	op, err := rpcutils.UnmarshalOutPoint(req.Outpoint)
	if err != nil {
		return nil, fmt.Errorf("unmarshalling outpoint: %w", err)
	}

	locator.OutPoint = &op

	// Before we query for the proof, we want to make sure the script key is
	// already known to us. In an interactive transfer, we'd expect a script
	// key to be derived on the recipient node, so it should already be
	// registered. This is mainly to prevent the user from importing a proof
	// for an asset that they won't be able to spend, because it doesn't
	// belong to this node (which is the main issue with the old
	// tapdevrpc.ImportProof RPC).
	_, err = r.cfg.DatabaseConfig.TapAddrBook.FetchScriptKey(
		ctx, scriptPubKey,
	)
	if err != nil {
		return nil, fmt.Errorf("error fetching script key, consider "+
			"declaring it with DeclareScriptKey if it does "+
			"belong to this node: %w", err)
	}

	// We now fetch the full proof file from the local multiverse store,
	// making sure we have the full proof chain for this transfer.
	fullProvenance, err := r.cfg.Multiverse.FetchProof(ctx, locator)
	if err != nil {
		return nil, fmt.Errorf("error fetching full proof: %w", err)
	}

	// Let's make sure we can parse it as a file.
	proofFile, err := fullProvenance.AsFile()
	if err != nil {
		return nil, fmt.Errorf("error converting proof to file: %w",
			err)
	}

	// The import and the registration commit together: the receiver
	// never holds an asset the watcher does not, a receive the
	// watcher has abandoned is refused (the universe's copy outlived
	// the compensation), and a file that cannot be staked is refused
	// rather than held. A proof already imported — a run of this RPC
	// that failed after its stake committed — is staked again without
	// being imported twice, so retries are safe.
	err = r.cfg.AssetCustodian.StakeReceive(ctx, &proof.AnnotatedProof{
		Locator: locator,
		Blob:    fullProvenance,
	})
	if err != nil {
		return nil, fmt.Errorf("error staking received proof: %w",
			err)
	}

	lastProof, err := proofFile.LastProof()
	if err != nil {
		return nil, fmt.Errorf("error getting last proof: %w", err)
	}

	chainAsset, err := lastProof.ToChainAsset()
	if err != nil {
		return nil, fmt.Errorf("unable to convert proof to chain "+
			"asset: %w", err)
	}

	rpcAsset, err := r.MarshalChainAsset(
		ctx, chainAsset, lastProof.MetaReveal, false, r.cfg.AddrBook,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to marshal chain asset: %w",
			err)
	}

	return &taprpc.RegisterTransferResponse{
		RegisteredAsset: rpcAsset,
	}, nil
}

// ProofVerifierCtx returns a proof.VerifierCtx that can be used to verify
// proofs in the RPC server.
func (r *RPCServer) ProofVerifierCtx(ctx context.Context) proof.VerifierCtx {
	headerVerifier := tapnode.GenHeaderVerifier(ctx, r.cfg.ChainBridge)
	groupVerifier := tapnode.GenGroupVerifier(ctx, r.cfg.MintingStore)

	var ignoreChecker proof.IgnoreChecker = r.cfg.IgnoreChecker
	return proof.VerifierCtx{
		HeaderVerifier: headerVerifier,
		MerkleVerifier: proof.DefaultMerkleVerifier,
		GroupVerifier:  groupVerifier,
		ChainLookupGen: r.cfg.ChainBridge,
		IgnoreChecker:  lfn.Some(ignoreChecker),
	}
}

// ExportAssetWalletBackup exports a backup of all active assets in the wallet.
// The backup includes all data necessary to restore the assets in case of
// database or system failure.
func (r *RPCServer) ExportAssetWalletBackup(ctx context.Context,
	req *wrpc.ExportAssetWalletBackupRequest) (
	*wrpc.ExportAssetWalletBackupResponse, error) {

	// Fetch all unspent, unleased assets.
	assets, err := r.cfg.AssetStore.FetchAllAssets(
		ctx, false, false, nil,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to fetch assets for "+
			"backup: %w", err)
	}

	// Filter out unconfirmed assets (those with block height 0).
	confirmedAssets := make([]*asset.ChainAsset, 0, len(assets))
	for _, a := range assets {
		if a.AnchorBlockHeight > 0 {
			confirmedAssets = append(confirmedAssets, a)
		}
	}

	rpcsLog.Infof("Found %d active assets for backup (filtered from "+
		"%d total unspent)", len(confirmedAssets), len(assets))

	// Map RPC mode to backup mode.
	var mode backup.ExportMode
	switch req.Mode {
	case wrpc.BackupMode_RAW:
		mode = backup.ExportModeRaw
	case wrpc.BackupMode_COMPACT:
		mode = backup.ExportModeCompact
	case wrpc.BackupMode_OPTIMISTIC:
		mode = backup.ExportModeOptimistic
	default:
		return nil, fmt.Errorf("unknown backup mode: %v",
			req.Mode)
	}

	// For optimistic mode, fetch federation URLs.
	var fedURLs []string
	if req.Mode == wrpc.BackupMode_OPTIMISTIC {
		servers, err := r.cfg.FederationDB.UniverseServers(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch "+
				"federation servers: %w", err)
		}
		for _, s := range servers {
			fedURLs = append(fedURLs, s.HostStr())
		}
	}

	// Delegate to the backup package.
	blob, err := backup.ExportBackup(
		ctx, mode, confirmedAssets, r.cfg.ProofArchive,
		r.cfg.TapAddrBook, r.cfg.TapAddrBook, fedURLs,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to export backup: %w", err)
	}

	return &wrpc.ExportAssetWalletBackupResponse{
		Backup: blob,
	}, nil
}

// ImportAssetsFromBackup imports assets from a backup blob that was previously
// created using ExportAssetWalletBackup.
func (r *RPCServer) ImportAssetsFromBackup(ctx context.Context,
	req *wrpc.ImportAssetsFromBackupRequest) (
	*wrpc.ImportAssetsFromBackupResponse, error) {

	cfg := &backup.ImportConfig{
		SpendChecker:   r.cfg.Lnd.ChainNotifier,
		ChainQuerier:   r.cfg.ChainBridge,
		ProofArchive:   r.cfg.ProofArchive,
		ProofStaker:    r.cfg.AssetCustodian,
		KeyRegistrar:   r.cfg.TapAddrBook,
		ProofVerifier:  r.ProofVerifierCtx(ctx),
		KeyDeriver:     r.cfg.Lnd.WalletKit,
		WalletProofs:   r.cfg.AssetStore,
		GroupRegistrar: r.cfg.TapAddrBook,
		UniverseTLS:    r.cfg.UniverseTLS,
	}

	numImported, numSkipped, err := backup.ImportBackup(
		ctx, req.Backup, cfg,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to import backup: %w",
			err)
	}

	return &wrpc.ImportAssetsFromBackupResponse{
		NumImported: numImported,
		NumSkipped:  numSkipped,
	}, nil
}
