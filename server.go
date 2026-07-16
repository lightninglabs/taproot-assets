package taprootassets

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	proxy "github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/lightninglabs/lndclient"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/authmailbox"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/healthcheck"
	"github.com/lightninglabs/taproot-assets/internal/lncfg"
	"github.com/lightninglabs/taproot-assets/monitoring"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	"github.com/lightninglabs/taproot-assets/rpcperms"
	"github.com/lightninglabs/taproot-assets/rpcserver"
	"github.com/lightninglabs/taproot-assets/tapchannel"
	cmsg "github.com/lightninglabs/taproot-assets/tapchannelmsg"
	"github.com/lightninglabs/taproot-assets/tapconfig"
	"github.com/lightninglabs/taproot-assets/tapfeatures"
	"github.com/lightninglabs/taproot-assets/taprpc"
	"github.com/lightningnetwork/lnd/build"
	"github.com/lightningnetwork/lnd/channeldb"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/funding"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/lightningnetwork/lnd/lnutils"
	lnwl "github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwallet/chancloser"
	"github.com/lightningnetwork/lnd/lnwallet/types"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/macaroons"
	"github.com/lightningnetwork/lnd/msgmux"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/lightningnetwork/lnd/tlv"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/proto"
	"gopkg.in/macaroon-bakery.v2/bakery"
)

// Server is the main daemon construct for the Taproot Asset server. It handles
// spinning up the RPC sever, the database, and any other components that the
// Taproot Asset server needs to function.
type Server struct {
	started  int32
	shutdown int32

	// ready is a channel that is closed once the server is ready to do its
	// work.
	ready chan bool

	chainParams *address.ChainParams

	cfg *tapconfig.Config

	// htlcStash records the HTLC sets of channel commitments as lnd
	// fetches their aux leaves. It is created with the server shell, as
	// lnd may fetch the leaves of a confirmed commitment before the
	// server is fully configured. The aux sweeper is given the same
	// instance when the configuration is applied.
	htlcStash *tapchannel.CommitHtlcStash

	rpcServer       *rpcserver.RPCServer
	mboxServer      *authmailbox.Server
	macaroonService *lndclient.MacaroonService

	livenessMonitor *healthcheck.Monitor

	quit chan struct{}
	wg   sync.WaitGroup
}

// NewServer creates a new server.
func NewServer(chainParams *address.ChainParams) *Server {
	return &Server{
		rpcServer:   rpcserver.NewRPCServer(),
		mboxServer:  authmailbox.NewServer(),
		chainParams: chainParams,
		htlcStash: tapchannel.NewCommitHtlcStash(
			tapchannel.DefaultHtlcStashSize,
		),
		ready: make(chan bool),
		quit:  make(chan struct{}, 1),
	}
}

// UpdateConfig updates the server's configuration. This MUST be called before
// the server is started.
func (s *Server) UpdateConfig(cfg *tapconfig.Config) {
	s.cfg = cfg

	// Hand the aux sweeper the stash that has been populated since the
	// server shell was created, so no commitment fetched by lnd before
	// this point is lost.
	if cfg.AuxSweeper != nil {
		cfg.AuxSweeper.SetHtlcStash(s.htlcStash)
	}
}

// initialize creates and initializes an instance of the macaroon service and
// rpc server based on the server configuration. This method ensures that
// everything is cleaned up in case there is an error while initializing any of
// the components.
//
// NOTE: the rpc server is not registered with any grpc server in this function.
func (s *Server) initialize(ctx context.Context,
	interceptorChain *rpcperms.InterceptorChain) error {

	var ready bool

	// If by the time this function exits we haven't yet given the ready
	// signal, we detect it here and signal that the daemon should quit.
	defer func() {
		if !ready {
			close(s.quit)
		}
	}()

	if s.cfg == nil {
		return fmt.Errorf("main server config not set before calling " +
			"initialize")
	}

	// Show version at startup.
	srvrLog.Infof("Version: %s, build=%s, logging=%s, "+
		"debuglevel=%s, active_network=%v", Version(), build.Deployment,
		build.LoggingType, s.cfg.DebugLevel, s.cfg.ChainParams.Name)

	// Depending on how far we got in initializing the server, we might need
	// to clean up certain services that were already started. Keep track of
	// them with this map of service name to shutdown function.
	shutdownFuncs := make(map[string]func() error)
	defer func() {
		for serviceName, shutdownFn := range shutdownFuncs {
			if err := shutdownFn(); err != nil {
				srvrLog.Errorf("Error shutting down %s "+
					"service: %v", serviceName, err)
			}
		}
	}()

	// If we're using macaroons, then go ahead and instantiate the main
	// macaroon service.
	if !s.cfg.RPCConfig.NoMacaroons {
		var err error
		//nolint:lll
		s.macaroonService, err = lndclient.NewMacaroonService(
			&lndclient.MacaroonServiceConfig{
				RootKeyStore:     s.cfg.DatabaseConfig.RootKeyStore,
				MacaroonLocation: tapconfig.TapdMacaroonLocation,
				MacaroonPath:     s.cfg.MacaroonPath,
				Checkers: []macaroons.Checker{
					macaroons.IPLockChecker,
				},
				RequiredPerms: taprpc.RequiredPermissions,
			},
		)
		if err != nil {
			return fmt.Errorf("unable to create macaroon "+
				"service: %w", err)
		}
		rpcsLog.Infof("Validating RPC requests based on macaroon "+
			"at: %v", s.cfg.MacaroonPath)

		if err := s.macaroonService.Start(); err != nil {
			return err
		}

		s.cfg.MacaroonBaker = rpcperms.NewMacaroonBaker(
			s.macaroonService, taprpc.RequiredPermissions,
		)

		shutdownFuncs["macaroonService"] = s.macaroonService.Stop

		if interceptorChain != nil {
			// Register the macaroon service with the main
			// interceptor chain.
			interceptorChain.AddMacaroonService(
				s.macaroonService.Service,
			)

			// Register all our known permission with the macaroon
			// service.
			for method, ops := range taprpc.RequiredPermissions {
				err := interceptorChain.AddPermission(
					method, ops,
				)
				if err != nil {
					return err
				}
			}
		}
	}

	// Start the watcher before subsystem adoption. Site handlers and effect
	// handlers were wired during construction, while synchronous adoption
	// needs the watcher's sensing loop available for registration handoff.
	if err := s.cfg.AnchoringWatcher.Start(); err != nil {
		return fmt.Errorf("unable to start anchoring watcher: %w",
			err)
	}

	if err := s.cfg.AssetMinter.Start(); err != nil {
		return fmt.Errorf("unable to start asset minter: %w", err)
	}

	if err := s.cfg.AssetCustodian.Start(); err != nil {
		return fmt.Errorf("unable to start asset custodian: %w", err)
	}

	if err := s.cfg.ChainPorter.Start(); err != nil {
		return fmt.Errorf("unable to start chain porter: %w", err)
	}

	// Native mint and porter adoption runs first. The remaining legacy
	// proof transitions are generic wallet custody and can now be assigned
	// to the receive site without stealing another subsystem's recovery.
	err := s.cfg.AssetCustodian.AdoptProofs(ctx)
	if err != nil {
		return fmt.Errorf("unable to adopt legacy proofs: %w", err)
	}

	if err := s.cfg.UniverseFederation.Start(); err != nil {
		return fmt.Errorf("unable to start universe "+
			"federation: %w", err)
	}

	// Start the request for quote (RFQ) manager.
	if err := s.cfg.RfqManager.Start(); err != nil {
		return fmt.Errorf("unable to start RFQ manager: %w", err)
	}

	// Start FSM daemon adapters.
	if err := s.cfg.FsmDaemonAdapters.Start(); err != nil {
		return fmt.Errorf("unable to start FSM daemon adapters: %w",
			err)
	}

	// Start universe supply commitment manager.
	if err := s.cfg.SupplyCommitManager.Start(); err != nil {
		return fmt.Errorf("unable to start supply commit manager: %w",
			err)
	}

	// Start universe supply verify manager.
	if err := s.cfg.SupplyVerifyManager.Start(); err != nil {
		return fmt.Errorf("unable to start supply verify manager: %w",
			err)
	}

	// Start the auxiliary components.
	if err := s.cfg.AuxLeafSigner.Start(); err != nil {
		return fmt.Errorf("unable to start aux leaf signer: %w", err)
	}
	if err := s.cfg.AuxFundingController.Start(); err != nil {
		return fmt.Errorf("unable to start aux funding controller: %w",
			err)
	}
	if err := s.cfg.AuxTrafficShaper.Start(); err != nil {
		return fmt.Errorf("unable to start aux traffic shaper %w", err)
	}
	if err := s.cfg.AuxInvoiceManager.Start(); err != nil {
		return fmt.Errorf("unable to start aux invoice mgr: %w", err)
	}
	if err := s.cfg.AuxChanCloser.Start(); err != nil {
		return fmt.Errorf("unable to start aux chan closer: %w",
			err)
	}
	if err := s.cfg.AuxSweeper.Start(); err != nil {
		return fmt.Errorf("unable to start aux sweeper mgr: %w", err)
	}

	// Start the backup file updater last, so its initial reconcile sees
	// the state all other subsystems settled into on startup.
	if s.cfg.BackupUpdater != nil {
		if err := s.cfg.BackupUpdater.Start(); err != nil {
			return fmt.Errorf("unable to start backup file "+
				"updater: %w", err)
		}
	}

	// If the server is configured to sync all assets by default, we'll set
	// the universe federation to allow public access.
	if s.cfg.UniFedSyncAllAssets {
		err := s.cfg.UniverseFederation.SetConfigSyncAllAssets()
		if err != nil {
			return fmt.Errorf("unable to set public access "+
				"for universe federation: %w", err)
		}
	}

	// Now we have created all dependencies necessary to populate and
	// start the RPC server.
	if err := s.rpcServer.Start(s.cfg); err != nil {
		return fmt.Errorf("unable to start RPC server: %w", err)
	}

	shutdownFuncs["rpcServer"] = s.rpcServer.Stop

	if err := s.mboxServer.Start(&s.cfg.MboxServerConfig); err != nil {
		return fmt.Errorf("unable to start auth mailbox server: %w",
			err)
	}

	// This does have no effect if starting the rpc server is the last step
	// in this function, but its better to have it here in case we add more
	// steps in the future.
	//
	// NOTE: if this is not the last step in the function, feel free to
	// delete this comment.
	shutdownFuncs["mboxServer"] = s.mboxServer.Stop

	shutdownFuncs = nil

	close(s.ready)
	ready = true

	return nil
}

// RunUntilShutdown runs the main Taproot Asset server loop until a signal is
// received to shut down the process.
func (s *Server) RunUntilShutdown(mainErrChan <-chan error) error {
	if atomic.AddInt32(&s.started, 1) != 1 {
		return nil
	}

	defer func() {
		srvrLog.Info("Shutdown complete\n")
		err := s.cfg.LogWriter.Close()
		if err != nil {
			srvrLog.Errorf("Could not close log rotator: %v", err)
		}
	}()

	mkErr := func(format string, args ...interface{}) error {
		logFormat := strings.ReplaceAll(format, "%w", "%v")
		srvrLog.Errorf("Shutting down because error in main "+
			"method: "+logFormat, args...)
		return fmt.Errorf(format, args...)
	}

	// If we have chosen to start with a dedicated listener for the rpc
	// server, we set it directly.
	grpcListeners := append(
		[]*tapconfig.ListenerWithSignal{}, s.cfg.LisCfg.RPCListeners...,
	)
	if len(grpcListeners) == 0 {
		// Otherwise we create listeners from the RPCListeners defined
		// in the config.
		for _, grpcEndpoint := range s.cfg.RPCListeners {
			// Start a gRPC server listening for HTTP/2
			// connections.
			lis, err := lncfg.ListenOnAddress(grpcEndpoint)
			if err != nil {
				return mkErr("unable to listen on %s: %v",
					grpcEndpoint, err)
			}
			defer func() {
				_ = lis.Close()
			}()

			grpcListeners = append(
				grpcListeners, &tapconfig.ListenerWithSignal{
					Listener: lis,
					Ready:    make(chan struct{}),
				},
			)
		}
	}

	serverOpts := s.cfg.GrpcServerOpts

	// Get RPC endpoints which don't require macaroons.
	macaroonWhitelist := taprpc.MacaroonWhitelist(
		s.cfg.UniversePublicAccess.IsReadAccessGranted(),
		s.cfg.UniversePublicAccess.IsWriteAccessGranted(),
		s.cfg.RPCConfig.AllowPublicUniProofCourier,
		s.cfg.RPCConfig.AllowPublicStats,
	)

	// Create a new RPC interceptor that we'll add to the GRPC server. This
	// will be used to log the API calls invoked on the GRPC server.
	interceptorChain := rpcperms.NewInterceptorChain(
		rpcsLog, s.cfg.RPCConfig.NoMacaroons, nil, macaroonWhitelist,
	)
	if err := interceptorChain.Start(); err != nil {
		return mkErr("error starting interceptor chain: %v", err)
	}
	defer func() {
		err := interceptorChain.Stop()
		if err != nil {
			rpcsLog.Warnf("error stopping RPC interceptor "+
				"chain: %v", err)
		}
	}()

	// Derive a context that ends when the interceptor signals shutdown,
	// so long-running startup work, legacy proof adoption in particular,
	// can be interrupted before the RPC server is up.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-s.cfg.SignalInterceptor.ShutdownChannel():
			cancel()

		case <-ctx.Done():
		}
	}()

	err := s.initialize(ctx, interceptorChain)
	if err != nil {
		return mkErr("unable to initialize RPC server: %v", err)
	}

	rpcServerOpts := interceptorChain.CreateServerOpts(
		&rpcperms.InterceptorsOpts{
			Prometheus: &s.cfg.Prometheus,
		},
	)
	serverOpts = append(serverOpts, rpcServerOpts...)
	serverOpts = append(serverOpts, rpcserver.ServerMaxMsgReceiveSize)

	// Configure server-side keepalive parameters. These settings allow the
	// server to actively probe the connection health and ensure connections
	// stay alive during idle periods.
	serverKeepalive := keepalive.ServerParameters{
		// Ping client after 1 minute of inactivity.
		Time: time.Minute,
		// Wait 20 seconds for ping response.
		Timeout: 20 * time.Second,
		// Allow connections to remain idle for extended periods. This
		// is particularly important for RFQ operations where price
		// oracle connections may be idle for long periods.
		MaxConnectionIdle: time.Hour * 24,
	}

	// Configure client enforcement policy. This allows clients to send
	// keepalive pings even when there are no active streams, which is
	// crucial for long-lived connections with infrequent activity.
	clientKeepalive := keepalive.EnforcementPolicy{
		// Minimum time between client pings.
		MinTime: 5 * time.Second,
		// Allow pings without active RPCs.
		PermitWithoutStream: true,
	}

	serverOpts = append(
		serverOpts, grpc.KeepaliveParams(serverKeepalive),
		grpc.KeepaliveEnforcementPolicy(clientKeepalive),
	)

	grpcServer := grpc.NewServer(serverOpts...)
	defer grpcServer.Stop()

	err = s.rpcServer.RegisterWithGrpcServer(grpcServer)
	if err != nil {
		return mkErr("error registering gRPC server: %v", err)
	}

	err = s.mboxServer.RegisterWithGrpcServer(rpcserver.NewGatedRegistrar(
		grpcServer, s.mboxServer.CheckReady,
	))
	if err != nil {
		return mkErr("error registering auth mailbox server: %v", err)
	}

	// All the necessary components have been registered, so we can
	// actually start listening for requests.
	err = startGrpcListen(s.cfg, grpcServer, grpcListeners)
	if err != nil {
		return mkErr("error starting gRPC listener: %v", err)
	}

	// Now start the REST proxy for our gRPC server above. We'll ensure we
	// direct tapd to connect to its loopback address rather than a
	// wildcard to prevent certificate issues when accessing the proxy
	// externally.
	stopProxy, err := startRestProxy(s.cfg, s.rpcServer, s.mboxServer)
	if err != nil {
		return mkErr("error starting REST proxy: %v", err)
	}
	defer stopProxy()

	// TODO(roasbeef): make macaroons service, needs the lnd APIs present
	// an abstracted

	defer func() {
		_ = s.rpcServer.Stop()
	}()

	// We transition the RPC state to Active, as the RPC server is up.
	interceptorChain.SetRPCActive()

	// We transition the server state to Active, as the server is up.
	interceptorChain.SetServerActive()

	// If Prometheus monitoring is enabled, start the Prometheus exporter.
	if s.cfg.Prometheus.Active {
		// Set the gRPC server instance in the Prometheus exporter
		// configuration.
		s.cfg.Prometheus.RPCServer = grpcServer

		// Provide Prometheus collectors with access to Universe stats.
		s.cfg.Prometheus.UniverseStats = s.cfg.UniverseStats

		// Provide Prometheus collectors with access to the asset store.
		s.cfg.Prometheus.AssetStore = s.cfg.AssetStore

		// Provide Prometheus collectors with access to the asset
		// minter.
		s.cfg.Prometheus.AssetMinter = s.cfg.AssetMinter

		// Provide Prometheus collectors with access to the re-org
		// watcher's anchoring registry.
		s.cfg.Prometheus.AnchoringRegistry = s.cfg.AnchoringRegistry

		s.cfg.Prometheus.CacheStats = func(hits map[string]int64,
			misses map[string]int64) {

			s.cfg.DatabaseConfig.Multiverse.CollectCacheStats(
				hits, misses,
			)
			s.cfg.IgnoreChecker.CollectCacheStats(hits, misses)
		}

		promExporter, err := monitoring.NewPrometheusExporter(
			&s.cfg.Prometheus,
		)
		if err != nil {
			return mkErr("Unable to get prometheus exporter: %v",
				err)
		}

		if err := promExporter.Start(); err != nil {
			return mkErr("Unable to start prometheus exporter: %v",
				err)
		}

		srvrLog.Infof("Prometheus exporter server listening on %v",
			s.cfg.Prometheus.ListenAddr)
	}

	// Set up and start the health check monitor if configured.
	if err := s.startHealthChecks(); err != nil {
		return mkErr("unable to start health checks: %v", err)
	}
	defer func() {
		if s.livenessMonitor != nil {
			if err := s.livenessMonitor.Stop(); err != nil {
				srvrLog.Warnf("error stopping liveness "+
					"monitor: %v", err)
			}
		}
	}()

	srvrLog.Infof("Taproot Asset Daemon fully active!")

	// Wait for shutdown signal from either a graceful server stop or from
	// the interrupt handler.
	select {
	case <-s.cfg.SignalInterceptor.ShutdownChannel():
		srvrLog.Infof("Received SIGINT (Ctrl+C). Shutting down...")

	case err := <-mainErrChan:
		if err == nil {
			srvrLog.Debug("Main err chan closed")
			return nil
		}

		// We'll report the error to the main daemon, but only if this
		// isn't a context cancel.
		if fn.IsCanceled(err) {
			srvrLog.Debugf("Got context canceled error: %v", err)
			return nil
		}

		return mkErr("received critical error from subsystem: %w", err)

	case <-s.quit:
	}
	return nil
}

// startHealthChecks sets up and starts the liveness monitor with any
// configured health checks.
func (s *Server) startHealthChecks() error {
	// If no TLS health check is configured (or attempts is 0), skip.
	if s.cfg.TLSHealthCheck == nil || s.cfg.TLSHealthCheck.Attempts == 0 {
		srvrLog.Infof("TLS health check disabled")
		return nil
	}

	// Validate that the cert path is set and the file exists before
	// enabling the check.
	certPath := s.cfg.TLSHealthCheck.CertPath
	if certPath == "" {
		srvrLog.Warnf("TLS health check enabled but cert path is " +
			"empty, skipping")
		return nil
	}
	if _, err := os.Stat(certPath); os.IsNotExist(err) {
		srvrLog.Warnf("TLS health check enabled but cert file does "+
			"not exist at %v, skipping", certPath)
		return nil
	}

	// Create a shutdown function that will request shutdown via the signal
	// interceptor.
	shutdown := func(format string, params ...interface{}) {
		srvrLog.Errorf("Health check failed: "+format, params...)
		srvrLog.Errorf("Shutting down due to failed health check")
		s.cfg.SignalInterceptor.RequestShutdown()
	}

	// Create the health checks.
	var checks []*healthcheck.Observation

	// Add the TLS health check.
	tlsCheck := healthcheck.NewTLSCheck(s.cfg.TLSHealthCheck)
	checks = append(checks, tlsCheck)

	srvrLog.Infof("TLS health check enabled: interval=%v, timeout=%v, "+
		"attempts=%v", s.cfg.TLSHealthCheck.Interval,
		s.cfg.TLSHealthCheck.Timeout, s.cfg.TLSHealthCheck.Attempts)

	// Create and start the monitor.
	s.livenessMonitor = healthcheck.NewMonitor(&healthcheck.Config{
		Checks:   checks,
		Shutdown: shutdown,
	})

	if err := s.livenessMonitor.Start(); err != nil {
		return fmt.Errorf("unable to start liveness monitor: %w", err)
	}

	return nil
}

// StartAsSubserver is an alternative to Start where the RPC server does not
// create its own gRPC server but registers to an existing one. The same goes
// for REST (if enabled), instead of creating an own mux and HTTP server, we
// register to an existing one.
func (s *Server) StartAsSubserver(lndGrpc *lndclient.GrpcLndServices) error {
	// The integrated host stops the server through Stop and hands no
	// shutdown context to this entry point, so startup work runs to
	// completion here.
	if err := s.initialize(context.Background(), nil); err != nil {
		return fmt.Errorf("unable to initialize RPC server: %w", err)
	}

	return nil
}

// ValidateMacaroon extracts the macaroon from the context's gRPC metadata,
// checks its signature, makes sure all specified permissions for the called
// method are contained within and finally ensures all caveat conditions are
// met. A non-nil error is returned if any of the checks fail. This method is
// needed to enable tapd running as an external subserver in the same process
// as lnd but still validate its own macaroons.
func (s *Server) ValidateMacaroon(ctx context.Context,
	requiredPermissions []bakery.Op, fullMethod string) error {

	if s.macaroonService == nil {
		return fmt.Errorf("macaroon service has not been initialised")
	}

	// Delegate the call to tapd's own macaroon validator service.
	return s.macaroonService.ValidateMacaroon(
		ctx, requiredPermissions, fullMethod,
	)
}

// startGrpcListen starts the GRPC server on the passed listeners.
func startGrpcListen(cfg *tapconfig.Config, grpcServer *grpc.Server,
	listeners []*tapconfig.ListenerWithSignal) error {

	// Use a WaitGroup so we can be sure the instructions on how to input the
	// password is the last thing to be printed to the console.
	var wg sync.WaitGroup

	for _, lis := range listeners {
		wg.Add(1)
		go func(lis *tapconfig.ListenerWithSignal) {
			rpcsLog.Infof("RPC server listening on %s", lis.Addr())

			// Close the ready chan to indicate we are listening.
			close(lis.Ready)

			wg.Done()
			_ = grpcServer.Serve(lis)
		}(lis)
	}

	// Wait for gRPC servers to be up running.
	wg.Wait()

	return nil
}

// startRestProxy starts the given REST proxy on the listeners found in the
// config.
func startRestProxy(cfg *tapconfig.Config, rpcServer *rpcserver.RPCServer,
	mboxServer *authmailbox.Server) (func(), error) {

	// We use the first RPC listener as the destination for our REST proxy.
	// If the listener is set to listen on all interfaces, we replace it
	// with localhost, as we cannot dial it directly.
	restProxyDest := cfg.RPCListeners[0].String()
	switch {
	case strings.Contains(restProxyDest, "0.0.0.0"):
		restProxyDest = strings.Replace(
			restProxyDest, "0.0.0.0", "127.0.0.1", 1,
		)

	case strings.Contains(restProxyDest, "[::]"):
		restProxyDest = strings.Replace(
			restProxyDest, "[::]", "[::1]", 1,
		)
	}

	var shutdownFuncs []func()
	shutdown := func() {
		for _, shutdownFn := range shutdownFuncs {
			shutdownFn()
		}
	}

	// Start a REST proxy for our gRPC server.
	ctx := context.Background()
	ctx, cancel := context.WithCancel(ctx)
	shutdownFuncs = append(shutdownFuncs, cancel)

	// We'll set up a proxy that will forward REST calls to the GRPC
	// server.
	//
	// The default JSON marshaler of the REST proxy only sets OrigName to
	// true, which instructs it to use the same field names as specified in
	// the proto file and not switch to camel case. What we also want is
	// that the marshaler prints all values, even if they are falsey.
	customMarshalerOption := proxy.WithMarshalerOption(
		proxy.MIMEWildcard, &proxy.JSONPb{
			MarshalOptions:   *taprpc.RESTJsonMarshalOpts,
			UnmarshalOptions: *taprpc.RESTJsonUnmarshalOpts,
		},
	)
	mux := proxy.NewServeMux(
		customMarshalerOption,

		// Don't allow falling back to other HTTP methods, we want exact
		// matches only. The actual method to be used can be overwritten
		// by setting X-HTTP-Method-Override so there should be no
		// reason for not specifying the correct method in the first
		// place.
		proxy.WithDisablePathLengthFallback(),
	)

	// Register our services with the REST proxy.
	err := lnrpc.RegisterStateHandlerFromEndpoint(
		ctx, mux, restProxyDest, cfg.RestDialOpts,
	)
	if err != nil {
		return nil, err
	}

	err = rpcServer.RegisterWithRestProxy(
		ctx, mux, cfg.RestDialOpts, restProxyDest,
	)
	if err != nil {
		return nil, err
	}

	err = mboxServer.RegisterWithRestProxy(
		ctx, mux, cfg.RestDialOpts, restProxyDest,
	)
	if err != nil {
		return nil, err
	}

	// Wrap the default grpc-gateway handler with the WebSocket handler.
	restHandler := newRESTHandler(
		mux, cfg.WSPingInterval, cfg.WSPongWait,
	)

	// Use a WaitGroup so we can be sure the instructions on how to input the
	// password is the last thing to be printed to the console.
	var wg sync.WaitGroup

	// Now spin up a network listener for each requested port and start a
	// goroutine that serves REST with the created mux there.
	for _, restEndpoint := range cfg.RESTListeners {
		lis, err := cfg.RestListenFunc(restEndpoint)
		if err != nil {
			rpcsLog.Errorf("gRPC proxy unable to listen on %s",
				restEndpoint)
			return nil, err
		}

		shutdownFuncs = append(shutdownFuncs, func() {
			err := lis.Close()
			if err != nil {
				rpcsLog.Errorf("Error closing listener: %v",
					err)
			}
		})

		wg.Add(1)
		go func() {
			rpcsLog.Infof("gRPC proxy started at %s", lis.Addr())

			// Create our proxy chain now. A request will pass
			// through the following chain:
			// req ---> CORS handler --> WS proxy --->
			//   REST proxy --> gRPC endpoint
			corsHandler := rpcserver.AllowCORS(
				restHandler, cfg.RestCORS,
			)

			wg.Done()
			err := http.Serve(lis, corsHandler) //nolint:gosec
			if err != nil && !lnrpc.IsClosedConnError(err) {
				rpcsLog.Error(err)
			}
		}()
	}

	// Wait for REST servers to be up running.
	wg.Wait()

	return shutdown, nil
}

// RegisterGrpcService must register the sub-server's GRPC server with the given
// registrar.
//
// NOTE: this is part of the SubServer interface.
func (s *Server) RegisterGrpcService(registrar grpc.ServiceRegistrar) {
	_ = s.rpcServer.RegisterWithGrpcServer(registrar)

	// The mailbox server's handlers need the config Start sets, which in
	// litd's integrated mode runs after this registration, so we gate its
	// service until then.
	_ = s.mboxServer.RegisterWithGrpcServer(rpcserver.NewGatedRegistrar(
		registrar, s.mboxServer.CheckReady,
	))
}

// RegisterRestService registers the sub-server's REST handlers with the given
// endpoint.
//
// NOTE: this is part of the SubServer interface.
func (s *Server) RegisterRestService(ctx context.Context, mux *proxy.ServeMux,
	endpoint string, dialOpts []grpc.DialOption) error {

	err := s.rpcServer.RegisterWithRestProxy(ctx, mux, dialOpts, endpoint)
	if err != nil {
		return err
	}

	err = s.mboxServer.RegisterWithRestProxy(ctx, mux, dialOpts, endpoint)
	if err != nil {
		return err
	}

	return nil
}

// Stop signals that the main tapd server should attempt a graceful shutdown.
func (s *Server) Stop() error {
	if atomic.AddInt32(&s.shutdown, 1) != 1 {
		return nil
	}

	srvrLog.Infof("Stopping Main Server")

	if err := s.rpcServer.Stop(); err != nil {
		return err
	}
	if err := s.cfg.AssetMinter.Stop(); err != nil {
		return err
	}
	if err := s.cfg.AssetCustodian.Stop(); err != nil {
		return err
	}

	// The federation envoy stops before the anchoring watcher: the
	// watcher's mint-publish effect waits on the envoy's serial loop,
	// which ignores the attempt context and returns only once the
	// envoy quits, so a federation member that never answers would
	// otherwise park the watcher's shutdown behind it.
	if err := s.cfg.UniverseFederation.Stop(); err != nil {
		return err
	}

	if err := s.cfg.AnchoringWatcher.Stop(); err != nil {
		return err
	}

	if err := s.cfg.ChainPorter.Stop(); err != nil {
		return err
	}

	// Close pooled outbound universe connections only after the
	// federation envoy (and the syncer it owns) have stopped issuing
	// RPCs.
	if s.cfg.UniverseConnPool != nil {
		s.cfg.UniverseConnPool.Close()
	}

	if err := s.cfg.RfqManager.Stop(); err != nil {
		return err
	}

	// Stop FSM daemon adapters.
	if err := s.cfg.FsmDaemonAdapters.Stop(); err != nil {
		return fmt.Errorf("unable to stop FSM daemon adapters: %w",
			err)
	}

	// Stop universe supply commitment manager.
	if err := s.cfg.SupplyCommitManager.Stop(); err != nil {
		return fmt.Errorf("unable to stop supply commit manager: %w",
			err)
	}

	// Stop universe supply verify manager.
	if err := s.cfg.SupplyVerifyManager.Stop(); err != nil {
		return fmt.Errorf("unable to stop supply verify manager: %w",
			err)
	}

	if err := s.cfg.AuxChanCloser.Stop(); err != nil {
		return fmt.Errorf("unable to stop aux chan closer: %w",
			err)
	}
	if err := s.cfg.AuxLeafSigner.Stop(); err != nil {
		return err
	}
	if err := s.cfg.AuxFundingController.Stop(); err != nil {
		return err
	}
	if err := s.cfg.AuxTrafficShaper.Stop(); err != nil {
		return err
	}
	if err := s.cfg.AuxInvoiceManager.Stop(); err != nil {
		return err
	}
	if err := s.cfg.AuxSweeper.Stop(); err != nil {
		return err
	}

	// Every subsystem that changes wallet state has stopped, so the
	// updater's final sync captures the complete state.
	if s.cfg.BackupUpdater != nil {
		if err := s.cfg.BackupUpdater.Stop(); err != nil {
			return fmt.Errorf("unable to stop backup file "+
				"updater: %w", err)
		}
	}

	if s.macaroonService != nil {
		err := s.macaroonService.Stop()
		if err != nil {
			return err
		}
	}

	// Every subsystem that writes universe proofs has stopped, so wind
	// down the multiverse store's background flusher. Any multiverse
	// update it abandons is repaired by startup reconciliation on the
	// next run.
	s.cfg.DatabaseConfig.Multiverse.Stop()

	close(s.quit)

	s.wg.Wait()

	return nil
}

// A compile-time check to ensure that Server fully implements the
// lnwallet.AuxLeafStore, lnwallet.AuxSigner,
// msgmux.Endpoint, funding.AuxFundingController and chancloser.AuxChanCloser
// interfaces.
var _ lnwl.AuxLeafStore = (*Server)(nil)
var _ lnwl.AuxSigner = (*Server)(nil)
var _ msgmux.Endpoint = (*Server)(nil)
var _ funding.AuxFundingController = (*Server)(nil)
var _ chancloser.AuxChanCloser = (*Server)(nil)
var _ lnwl.AuxContractResolver = (*Server)(nil)
var _ sweep.AuxSweeper = (*Server)(nil)

// waitForReady blocks until the server is ready to serve requests. If the
// server is shutting down before we ever become ready, an error is returned.
func (s *Server) waitForReady() error {
	// We just need to wait for the server to be ready (but not block
	// shutdown in case of a startup error). If we shut down after passing
	// this part of the code, the called component will handle the quit
	// signal.

	// In order to give priority to the quit signal, we wrap the blocking
	// select so that we give a chance to the quit signal to be read first.
	// This is needed as there is currently no wait to un-set the ready
	// signal, so we would have a race between the 2 channels.
	select {
	case <-s.quit:
		return fmt.Errorf("tapd is shutting down")

	default:
		// We now wait for either signal to be provided.
		select {
		case <-s.ready:
			return nil
		case <-s.quit:
			return fmt.Errorf("tapd is shutting down")
		}
	}
}

// FetchLeavesFromView attempts to fetch the auxiliary leaves that correspond to
// the passed aux blob, and pending fully evaluated HTLC view.
//
// NOTE: This method is part of the lnwallet.AuxLeafStore interface.
func (s *Server) FetchLeavesFromView(
	in lnwl.CommitDiffAuxInput) lfn.Result[lnwl.CommitDiffAuxResult] {

	srvrLog.Debugf("FetchLeavesFromView called, whoseCommit=%v, "+
		"ourBalance=%v, theirBalance=%v, numOurUpdates=%d, "+
		"numTheirUpdates=%d", in.WhoseCommit, in.OurBalance,
		in.TheirBalance, len(in.UnfilteredView.Updates.Local),
		len(in.UnfilteredView.Updates.Remote))

	// The aux leaf creator is fully stateless, and we don't need to wait
	// for the server to be started before being able to use it.
	return tapchannel.FetchLeavesFromView(
		s.chainParams, in, s.cfg.AuxChanNegotiator,
	)
}

// FetchLeavesFromCommit attempts to fetch the auxiliary leaves that
// correspond to the passed aux blob, and an existing channel
// commitment.
//
// NOTE: This method is part of the lnwallet.AuxLeafStore interface.
// nolint:lll
func (s *Server) FetchLeavesFromCommit(chanState lnwl.AuxChanState,
	com channeldb.ChannelCommitment, keys lnwl.CommitmentKeyRing,
	whoseCommit lntypes.ChannelParty) lfn.Result[lnwl.CommitDiffAuxResult] {

	srvrLog.Debugf("FetchLeavesFromCommit called, ourBalance=%v, "+
		"theirBalance=%v, numHtlcs=%d", com.LocalBalance,
		com.RemoteBalance, len(com.Htlcs))

	// Record the HTLC set of this commitment, so the aux sweeper can
	// derive exclusion proofs for plain BTC-only HTLC outputs if this
	// commitment is ever broadcast. lnd reports the full HTLC set from
	// its channel state, including HTLCs that carry no assets. Note that
	// lnd may call this method before the server is fully configured, so
	// the stash lives on the server shell itself.
	tapchannel.StashCommitHtlcs(s.htlcStash, com, whoseCommit)

	// The aux leaf creator is fully stateless, and we don't need to wait
	// for the server to be started before being able to use it.
	return tapchannel.FetchLeavesFromCommit(
		s.chainParams, chanState, com, keys, whoseCommit,
	)
}

// FetchLeavesFromRevocation attempts to fetch the auxiliary leaves
// from a channel revocation that stores balance + blob information.
//
// NOTE: This method is part of the lnwallet.AuxLeafStore interface.
func (s *Server) FetchLeavesFromRevocation(
	req lnwl.RevocationLeavesReq) lfn.Result[lnwl.CommitDiffAuxResult] {

	srvrLog.Debugf("FetchLeavesFromRevocation called, ourBalance=%v, "+
		"teirBalance=%v, numHtlcs=%d", req.Revocation.OurBalance,
		req.Revocation.TheirBalance, len(req.Revocation.HTLCEntries))

	// Record the HTLC set of this revoked commitment, so the aux
	// sweeper can derive exclusion proofs for plain BTC-only HTLC
	// outputs when importing the revoked commitment transaction.
	tapchannel.StashRevokedHtlcs(s.htlcStash, req.Revocation)

	// The aux leaf creator is fully stateless, and we don't need to wait
	// for the server to be started before being able to use it.
	return tapchannel.FetchLeavesFromRevocation(
		req.Revocation, req.ChanState, req.Keys, req.CommitTx,
		s.chainParams,
	)
}

// ApplyHtlcView serves as the state transition function for the custom
// channel's blob. Given the old blob, and an HTLC view, then a new
// blob should be returned that reflects the pending updates.
//
// NOTE: This method is part of the lnwallet.AuxLeafStore interface.
func (s *Server) ApplyHtlcView(
	in lnwl.CommitDiffAuxInput) lfn.Result[lfn.Option[tlv.Blob]] {

	srvrLog.Debugf("ApplyHtlcView called, whoseCommit=%v, "+
		"ourBalance=%v, theirBalance=%v, numOurUpdates=%d, "+
		"numTheirUpdates=%d", in.WhoseCommit, in.OurBalance,
		in.TheirBalance, len(in.UnfilteredView.Updates.Local),
		len(in.UnfilteredView.Updates.Remote))

	// The aux leaf creator is fully stateless, and we don't need to wait
	// for the server to be started before being able to use it.
	return tapchannel.ApplyHtlcView(
		s.chainParams, in, s.cfg.AuxChanNegotiator,
	)
}

// InlineParseCustomData replaces any custom data binary blob in the given RPC
// message with its corresponding JSON formatted data. This transforms the
// binary (likely TLV encoded) data to a human-readable JSON representation
// (still as byte slice).
//
// NOTE: This method is part of the lnd.AuxDataParser interface.
func (s *Server) InlineParseCustomData(msg proto.Message) error {
	srvrLog.Tracef("InlineParseCustomData called with %T", msg)

	// We don't need to wait for the server to be ready here, as the
	// following function is fully stateless.
	return cmsg.ParseCustomChannelData(msg)
}

// Name returns the name of this endpoint. This MUST be unique across all
// registered endpoints.
//
// NOTE: This method is part of the msgmux.MsgEndpoint interface.
func (s *Server) Name() msgmux.EndpointName {
	return tapchannel.MsgEndpointName
}

// CanHandle returns true if the target message can be routed to this endpoint.
//
// NOTE: This method is part of the msgmux.MsgEndpoint interface.
func (s *Server) CanHandle(msg msgmux.PeerMsg) bool {
	// We can't wait for ready here, as this method is potentially called
	// during startup. The `CanHandle` method is stateless, so we can call
	// it if the funding controller has been created (but potentially has
	// not yet been started).
	if s == nil || s.cfg == nil || s.cfg.AuxFundingController == nil {
		// This shouldn't happen, the server and funding controller
		// should always be initialized before the msgmux is started.
		return false
	}

	return s.cfg.AuxFundingController.CanHandle(msg)
}

// SendMessage handles the target message, and returns true if the message was
// able to be processed.
//
// NOTE: This method is part of the msgmux.MsgEndpoint interface.
func (s *Server) SendMessage(ctx context.Context, msg msgmux.PeerMsg) bool {
	// We can't wait for ready here, as this method is potentially called
	// during startup. The `SendMessage` method will buffer messages that
	// come in between the funding controller being created and it being
	// started (which only happens after waitForReady fires). So it's safe
	// to call it here, as long as the funding controller has been created.
	if s == nil || s.cfg == nil || s.cfg.AuxFundingController == nil {
		// This shouldn't happen, the CanHandle method is always called
		// first, and that should've already returned false in this
		// case.
		return false
	}

	return s.cfg.AuxFundingController.SendMessage(ctx, msg)
}

// SubmitSecondLevelSigBatch takes a batch of aux sign jobs and processes them
// asynchronously.
//
// NOTE: This method is part of the lnwallet.AuxSigner interface.
func (s *Server) SubmitSecondLevelSigBatch(chanState lnwl.AuxChanState,
	commitTx *wire.MsgTx, sigJob []lnwl.AuxSigJob) error {

	srvrLog.Debugf("SubmitSecondLevelSigBatch called, numSigs=%d",
		len(sigJob))

	if err := s.waitForReady(); err != nil {
		return err
	}

	return s.cfg.AuxLeafSigner.SubmitSecondLevelSigBatch(
		chanState, commitTx, sigJob,
	)
}

// PackSigs takes a series of aux signatures and packs them into a single blob
// that can be sent alongside the CommitSig messages.
//
// NOTE: This method is part of the lnwallet.AuxSigner interface.
func (s *Server) PackSigs(
	blob []lfn.Option[tlv.Blob]) lfn.Result[lfn.Option[tlv.Blob]] {

	srvrLog.Debugf("PackSigs called")

	// We don't need to wait for the server to be ready here, as the
	// PackSigs method is fully stateless.
	return tapchannel.PackSigs(blob)
}

// UnpackSigs takes a packed blob of signatures and returns the original
// signatures for each HTLC, keyed by HTLC index.
//
// NOTE: This method is part of the lnwallet.AuxSigner interface.
func (s *Server) UnpackSigs(
	blob lfn.Option[tlv.Blob]) lfn.Result[[]lfn.Option[tlv.Blob]] {

	srvrLog.Debugf("UnpackSigs called")

	// We don't need to wait for the server to be ready here, as the
	// UnpackSigs method is fully stateless.
	return tapchannel.UnpackSigs(blob)
}

// VerifySecondLevelSigs attempts to synchronously verify a batch of aux sig
// jobs.
//
// NOTE: This method is part of the lnwallet.AuxSigner interface.
func (s *Server) VerifySecondLevelSigs(chanState lnwl.AuxChanState,
	commitTx *wire.MsgTx, verifyJob []lnwl.AuxVerifyJob) error {

	srvrLog.Debugf("VerifySecondLevelSigs called")

	// We don't need to wait for the server to be ready here, as the
	// VerifySecondLevelSigs method is fully stateless.
	return tapchannel.VerifySecondLevelSigs(
		s.chainParams, chanState, commitTx, verifyJob,
	)
}

// HtlcSigHashType returns the sighash type to use for HTLC second-level
// transactions for the given channel. The request carries either a ChanID
// (for live feature-negotiation lookups on new commitments) or a CommitBlob
// (for existing commitments), or both.
//
// When a ChanID is present and the server is configured, the live negotiated
// features are checked first. The CommitBlob is used as a fallback (or as
// the sole source when no ChanID is provided).
//
// NOTE: This method is part of the lnwallet.AuxSigner interface.
func (s *Server) HtlcSigHashType(
	req lnwl.HtlcSigHashReq) lfn.Option[txscript.SigHashType] {

	// If a ChanID was provided and the server is fully configured,
	// check live feature negotiation state first.
	if req.ChanID.IsSome() && s != nil && s.cfg != nil &&
		s.cfg.AuxChanNegotiator != nil {

		chanID := req.ChanID.UnwrapOr(lnwire.ChannelID{})

		features := s.cfg.AuxChanNegotiator.GetChannelFeatures(
			chanID,
		)

		hasSigHashDefault := features.HasFeature(
			tapfeatures.DeterministicHTLCsOptional,
		)

		srvrLog.Debugf("HtlcSigHashType called for "+
			"chan_id=%x, "+
			"deterministic_htlcs_negotiated=%v",
			chanID[:], hasSigHashDefault)

		if hasSigHashDefault {
			return lfn.Some(txscript.SigHashDefault)
		}
	}

	// Fall back to the commitment blob cache.
	return s.htlcSigHashFromBlob(req.CommitBlob)
}

// htlcSigHashFromBlob decodes the commitment blob and checks the cached
// SigHashDefault flag. This is used for existing commitments (breach,
// resolution) where the blob is the source of truth, and as a fallback
// during startup when the peer hasn't reconnected yet.
func (s *Server) htlcSigHashFromBlob(
	commitBlob lfn.Option[tlv.Blob]) lfn.Option[txscript.SigHashType] {

	blob, err := commitBlob.UnwrapOrErr(
		fmt.Errorf("no commit blob"),
	)
	if err != nil {
		return lfn.None[txscript.SigHashType]()
	}

	var c cmsg.Commitment
	if decErr := c.Decode(bytes.NewReader(blob)); decErr != nil {
		srvrLog.Errorf("HtlcSigHashType: unable to decode "+
			"commit blob (%d bytes): %v", len(blob), decErr)

		return lfn.None[txscript.SigHashType]()
	}

	if c.SigHashDefault.Val {
		srvrLog.Debugf("HtlcSigHashType: using cached " +
			"SigHashDefault from commit blob")

		return lfn.Some(txscript.SigHashDefault)
	}

	return lfn.None[txscript.SigHashType]()
}

// DescFromPendingChanID takes a pending channel ID, that may already be
// known due to prior custom channel messages, and maybe returns an aux
// funding desc which can be used to modify how a channel is funded.
//
// NOTE: This method is part of the funding.AuxFundingController interface.
func (s *Server) DescFromPendingChanID(pid funding.PendingChanID,
	chanState lnwl.AuxChanState,
	keyRing lntypes.Dual[lnwl.CommitmentKeyRing],
	initiator bool) funding.AuxFundingDescResult {

	srvrLog.Debugf("DescFromPendingChanID called")

	if err := s.waitForReady(); err != nil {
		return lfn.Err[lfn.Option[lnwl.AuxFundingDesc]](err)
	}

	return s.cfg.AuxFundingController.DescFromPendingChanID(
		pid, chanState, keyRing, initiator,
	)
}

// DeriveTapscriptRoot takes a pending channel ID and maybe returns a
// tapscript root that should be used when creating any MuSig2 sessions
// for a channel.
//
// NOTE: This method is part of the funding.AuxFundingController interface.
func (s *Server) DeriveTapscriptRoot(
	pid funding.PendingChanID) funding.AuxTapscriptResult {

	srvrLog.Debugf("DeriveTapscriptRoot called")

	if err := s.waitForReady(); err != nil {
		return lfn.Err[lfn.Option[chainhash.Hash]](err)
	}

	return s.cfg.AuxFundingController.DeriveTapscriptRoot(pid)
}

// ChannelReady is called when a channel has been fully opened and is ready to
// be used. This can be used to perform any final setup or cleanup.
//
// NOTE: This method is part of the funding.AuxFundingController interface.
func (s *Server) ChannelReady(openChan lnwl.AuxChanState) error {
	srvrLog.Debugf("ChannelReady called")

	if err := s.waitForReady(); err != nil {
		return err
	}

	return s.cfg.AuxFundingController.ChannelReady(openChan)
}

// ChannelFinalized is called once we receive the commit sig from a remote
// party and find it to be valid.
//
// NOTE: This method is part of the funding.AuxFundingController interface.
func (s *Server) ChannelFinalized(pid funding.PendingChanID) error {
	srvrLog.Debugf("ChannelFinalized called")

	if err := s.waitForReady(); err != nil {
		return err
	}

	return s.cfg.AuxFundingController.ChannelFinalized(pid)
}

// ShouldHandleTraffic is called in order to check if the channel identified by
// the provided channel ID is handled by the traffic shaper implementation. If
// it is handled by the traffic shaper, then the normal bandwidth calculation
// can be skipped and the bandwidth returned by PaymentBandwidth should be used
// instead.
//
// NOTE: This method is part of the routing.TlvTrafficShaper interface.
func (s *Server) ShouldHandleTraffic(cid lnwire.ShortChannelID,
	fundingBlob, htlcBlob lfn.Option[tlv.Blob]) (bool, error) {

	srvrLog.Debugf("HandleTraffic called, cid=%v, fundingBlob=%v, "+
		"htlcBlob=%v", cid, lnutils.SpewLogClosure(fundingBlob),
		lnutils.SpewLogClosure(htlcBlob))

	if err := s.waitForReady(); err != nil {
		return false, err
	}

	return s.cfg.AuxTrafficShaper.ShouldHandleTraffic(
		cid, fundingBlob, htlcBlob,
	)
}

// PaymentBandwidth returns the available bandwidth for a custom channel decided
// by the given channel aux blob and HTLC blob. A return value of 0 means there
// is no bandwidth available. To find out if a channel is a custom channel that
// should be handled by the traffic shaper, the HandleTraffic method should be
// called first.
//
// NOTE: This method is part of the routing.TlvTrafficShaper interface.
func (s *Server) PaymentBandwidth(fundingBlob, htlcBlob,
	commitmentBlob lfn.Option[tlv.Blob], linkBandwidth,
	htlcAmt lnwire.MilliSatoshi, htlcView lnwl.AuxHtlcView,
	peer route.Vertex) (lnwire.MilliSatoshi, error) {

	srvrLog.Debugf("PaymentBandwidth called, fundingBlob=%v, htlcBlob=%v, "+
		"commitmentBlob=%v, peer=%x",
		lnutils.SpewLogClosure(fundingBlob),
		lnutils.SpewLogClosure(htlcBlob),
		lnutils.SpewLogClosure(commitmentBlob), peer[:])

	if err := s.waitForReady(); err != nil {
		return 0, err
	}

	return s.cfg.AuxTrafficShaper.PaymentBandwidth(
		fundingBlob, htlcBlob, commitmentBlob, linkBandwidth, htlcAmt,
		htlcView, peer,
	)
}

// ProduceHtlcExtraData is a function that, based on the previous custom record
// blob of an HTLC, may produce a different blob or modify the amount of bitcoin
// this HTLC should carry.
//
// NOTE: This method is part of the routing.TlvTrafficShaper interface.
func (s *Server) ProduceHtlcExtraData(totalAmount lnwire.MilliSatoshi,
	htlcCustomRecords lnwire.CustomRecords,
	peer route.Vertex) (lnwire.MilliSatoshi, lnwire.CustomRecords, error) {

	srvrLog.Debugf("ProduceHtlcExtraData called, totalAmount=%d, "+
		"htlcBlob=%v, peer=%x", totalAmount,
		lnutils.SpewLogClosure(htlcCustomRecords), peer[:])

	if err := s.waitForReady(); err != nil {
		return 0, nil, err
	}

	return s.cfg.AuxTrafficShaper.ProduceHtlcExtraData(
		totalAmount, htlcCustomRecords, peer,
	)
}

// IsCustomHTLC returns true if the HTLC carries the set of relevant custom
// records to put it under the purview of the traffic shaper, meaning that it's
// from a custom channel.
//
// NOTE: This method is part of the routing.TlvTrafficShaper interface.
func (s *Server) IsCustomHTLC(htlcRecords lnwire.CustomRecords) bool {
	// We don't need to wait for server ready here since this operation can
	// be done completely stateless.
	return rfqmsg.HasAssetHTLCCustomRecords(htlcRecords)
}

// AuxCloseShape returns the fee-independent shape of the auxiliary close
// outputs required to close a channel.
//
// NOTE: This method is part of the types.AuxChanCloser interface.
func (s *Server) AuxCloseShape(
	desc types.AuxCloseShapeDesc) (lfn.Option[chancloser.AuxCloseShape],
	error) {

	srvrLog.Tracef("AuxCloseShape called, desc=%v",
		lnutils.SpewLogClosure(desc))

	if err := s.waitForReady(); err != nil {
		return lfn.None[chancloser.AuxCloseShape](), err
	}

	return s.cfg.AuxChanCloser.AuxCloseShape(desc)
}

// AuxCloseOutputs returns the set of close outputs to use for this co-op close
// attempt. We'll add some extra outputs to the co-op close transaction, and
// also give the caller a custom sorting routine.
//
// NOTE: This method is part of the types.AuxChanCloser interface.
func (s *Server) AuxCloseOutputs(
	desc types.AuxCloseDesc) (lfn.Option[chancloser.AuxCloseOutputs],
	error) {

	srvrLog.Tracef("AuxCloseOutputs called, desc=%v",
		lnutils.SpewLogClosure(desc))

	if err := s.waitForReady(); err != nil {
		return lfn.None[chancloser.AuxCloseOutputs](), err
	}

	return s.cfg.AuxChanCloser.AuxCloseOutputs(desc)
}

// AuxCloseTemplate returns the set of close outputs every close transaction
// of an RBF co-op close negotiation carries, along with the sort of those
// transactions.
//
// NOTE: This method is part of the types.AuxChanCloser interface.
func (s *Server) AuxCloseTemplate(
	desc types.AuxCloseTemplateDesc) (
	lfn.Option[chancloser.AuxCloseOutputs], error) {

	srvrLog.Tracef("AuxCloseTemplate called, desc=%v",
		lnutils.SpewLogClosure(desc))

	if err := s.waitForReady(); err != nil {
		return lfn.None[chancloser.AuxCloseOutputs](), err
	}

	return s.cfg.AuxChanCloser.AuxCloseTemplate(desc)
}

// ShutdownBlob returns the set of custom records that should be included in
// the shutdown message.
//
// NOTE: This method is part of the types.AuxChanCloser interface.
func (s *Server) ShutdownBlob(
	req types.AuxShutdownReq) (lfn.Option[lnwire.CustomRecords],
	error) {

	srvrLog.Tracef("ShutdownBlob called, req=%v",
		lnutils.SpewLogClosure(req))

	if err := s.waitForReady(); err != nil {
		return lfn.None[lnwire.CustomRecords](), err
	}

	return s.cfg.AuxChanCloser.ShutdownBlob(req)
}

// FinalizeClose is called once the co-op close transaction has been agreed
// upon. We'll finalize the exclusion proofs, then send things off to the
// custodian or porter to finish sending/receiving the proofs.
//
// NOTE: This method is part of the types.AuxChanCloser interface.
func (s *Server) FinalizeClose(desc types.AuxCloseDesc,
	closeTx *wire.MsgTx) error {

	srvrLog.Tracef("FinalizeClose called, desc=%v, closeTx=%v",
		lnutils.SpewLogClosure(desc), lnutils.SpewLogClosure(closeTx))

	if err := s.waitForReady(); err != nil {
		return err
	}

	return s.cfg.AuxChanCloser.FinalizeClose(desc, closeTx)
}

// SupportsRbfClose returns true if the channel can be closed with lnd's RBF
// co-op close flow with the given peer.
//
// NOTE: This method is part of the chancloser.AuxChanCloser interface.
func (s *Server) SupportsRbfClose(chanID lnwire.ChannelID,
	peer route.Vertex) bool {

	srvrLog.Tracef("SupportsRbfClose called, chanID=%v, peer=%x", chanID,
		peer[:])

	if err := s.waitForReady(); err != nil {
		return false
	}

	return s.cfg.AuxChanCloser.SupportsRbfClose(chanID, peer)
}

// ResolveContract attempts to obtain a resolution blob for the specified
// contract.
//
// NOTE: This method is part of the lnwallet.AuxContractResolver interface.
func (s *Server) ResolveContract(req lnwl.ResolutionReq) lfn.Result[tlv.Blob] {
	srvrLog.Tracef("ResolveContract called, req=%v",
		lnutils.SpewLogClosure(req))

	// The aux sweeper reads the stashed HTLC set of the commitment when
	// it imports the commitment, which may only happen once we're ready
	// and proofs were fetched. So we keep it in the stash until then.
	if req.CommitTx != nil && req.CommitBlob.IsSome() {
		s.htlcStash.Pin(req.CommitTx.TxHash())
	}

	if err := s.waitForReady(); err != nil {
		return lfn.Err[tlv.Blob](err)
	}

	return s.cfg.AuxSweeper.ResolveContract(req)
}

// DeriveSweepAddr takes a set of inputs, and the change address we'd use to
// sweep them, and maybe results in an extra sweep output that we should add to
// the sweeping transaction.
//
// NOTE: This method is part of the sweep.AuxSweeper interface.
func (s *Server) DeriveSweepAddr(inputs []input.Input,
	change lnwl.AddrWithKey) lfn.Result[sweep.SweepOutput] {

	srvrLog.Tracef("DeriveSweepAddr called, inputs=%v, change=%v",
		lnutils.SpewLogClosure(inputs), lnutils.SpewLogClosure(change))

	if err := s.waitForReady(); err != nil {
		return lfn.Err[sweep.SweepOutput](err)
	}

	return s.cfg.AuxSweeper.DeriveSweepAddr(inputs, change)
}

// ExtraBudgetForInputs takes a set of inputs and maybe returns an extra budget
// that should be added to the sweep transaction.
//
// NOTE: This method is part of the sweep.AuxSweeper interface.
func (s *Server) ExtraBudgetForInputs(
	inputs []input.Input) lfn.Result[btcutil.Amount] {

	srvrLog.Tracef("ExtraBudgetForInputs called, inputs=%v",
		lnutils.SpewLogClosure(inputs))

	return tapchannel.ExtraBudgetForInputs(inputs)
}

// NotifyBroadcast is used to notify external callers of the broadcast of a
// sweep transaction, generated by the passed BumpRequest.
//
// NOTE: This method is part of the sweep.AuxSweeper interface.
func (s *Server) NotifyBroadcast(req *sweep.BumpRequest,
	tx *wire.MsgTx, fee btcutil.Amount,
	outpointToTxIndex map[wire.OutPoint]int) error {

	srvrLog.Tracef("NotifyBroadcast called, req=%v, tx=%v, fee=%v, "+
		"out_index=%v", lnutils.SpewLogClosure(req),
		lnutils.SpewLogClosure(tx), fee,
		lnutils.SpewLogClosure(outpointToTxIndex))

	if err := s.waitForReady(); err != nil {
		return err
	}

	return s.cfg.AuxSweeper.NotifyBroadcast(req, tx, fee, outpointToTxIndex)
}

// GetInitRecords is called when sending an init message to a peer. It returns
// custom records to include in the init message TLVs. The implementation can
// decide which records to include based on the peer identity.
func (s *Server) GetInitRecords(
	peer route.Vertex) (lnwire.CustomRecords, error) {

	srvrLog.Tracef("GetInitRecords called, peer=%s", peer)

	if err := s.waitForReady(); err != nil {
		return nil, err
	}

	return s.cfg.AuxChanNegotiator.GetInitRecords(peer)
}

// ProcessInitRecords handles received init records from a peer. The
// implementation can store state internally to affect future channel operations
// with this peer.
func (s *Server) ProcessInitRecords(peer route.Vertex,
	customRecords lnwire.CustomRecords) error {

	srvrLog.Tracef("ProcessInitRecords called, peer=%s", peer)

	if err := s.waitForReady(); err != nil {
		return err
	}

	return s.cfg.AuxChanNegotiator.ProcessInitRecords(peer, customRecords)
}

// ProcessReestablishFeatures handles received channel_reestablish feature TLVs.
// This is a blocking call - the channel link will wait for this method to
// complete before continuing channel operations. The implementation can modify
// aux channel behavior based on the negotiated features.
func (s *Server) ProcessReestablish(cid lnwire.ChannelID, peer route.Vertex) {
	srvrLog.Tracef("ProcessReestablishFeatures called, cid=%s",
		cid.String())

	if err := s.waitForReady(); err != nil {
		srvrLog.Errorf("Failed to handle ProcessReestablish, server " +
			"not ready")
	}

	s.cfg.AuxChanNegotiator.ProcessReestablish(
		cid, peer,
	)
}

// ProcessChannelReady handles the event of marking a channel identified by its
// channel ID as ready to use. We also provide the peer the channel was
// established with.
func (s *Server) ProcessChannelReady(cid lnwire.ChannelID, peer route.Vertex) {
	srvrLog.Tracef("ProcessChannelReady called, cid=%s, peer=%s", cid, peer)

	if err := s.waitForReady(); err != nil {
		srvrLog.Errorf("ProcessChannelReady got error while waiting " +
			"for server ready")

		return
	}

	s.cfg.AuxChanNegotiator.ProcessChannelReady(cid, peer)
}
