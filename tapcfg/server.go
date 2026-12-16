package tapcfg

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btclog/v2"
	"github.com/davecgh/go-spew/spew"
	"github.com/lightninglabs/lndclient"
	tap "github.com/lightninglabs/taproot-assets"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/authmailbox"
	"github.com/lightninglabs/taproot-assets/backup"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/healthcheck"
	"github.com/lightninglabs/taproot-assets/lndservices"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/rfq"
	"github.com/lightninglabs/taproot-assets/rpcserver"
	"github.com/lightninglabs/taproot-assets/tapchannel"
	"github.com/lightninglabs/taproot-assets/tapconfig"
	"github.com/lightninglabs/taproot-assets/tapcustody"
	"github.com/lightninglabs/taproot-assets/tapdb"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/lightninglabs/taproot-assets/tapfeatures"
	"github.com/lightninglabs/taproot-assets/tapfreighter"
	"github.com/lightninglabs/taproot-assets/tapgarden"
	"github.com/lightninglabs/taproot-assets/tapnode"
	"github.com/lightninglabs/taproot-assets/tapreorg"
	"github.com/lightninglabs/taproot-assets/tapscript"
	"github.com/lightninglabs/taproot-assets/universe"
	"github.com/lightninglabs/taproot-assets/universe/mintpublish"
	"github.com/lightninglabs/taproot-assets/universe/supplycommit"
	"github.com/lightninglabs/taproot-assets/universe/supplyverifier"
	"github.com/lightningnetwork/lnd/clock"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/lightningnetwork/lnd/signal"
)

// genServerConfig generates a server config from the given tapd config.
//
// NOTE: The RPCConfig and SignalInterceptor fields must be set by the caller
// after generating the server config.
func genServerConfig(ctx context.Context, cfg *Config,
	cfgLogger btclog.Logger, lndServices *lndclient.LndServices,
	enableChannelFeatures bool,
	mainErrChan chan<- error) (*tapconfig.Config, error) {

	var (
		err    error
		db     tapdb.DatabaseBackend
		dbType sqlc.BackendType
	)

	// Every proof verifier of this daemon applies the activation height
	// of its network.
	activationHeight := proofActivationHeight(cfg)
	proof.SetDefaultActivationHeight(activationHeight)
	activationHeight.WhenSome(func(h uint32) {
		cfgLogger.Infof("Transition proof activation height: %d", h)
	})

	// Likewise, every proof verifier of this daemon applies the split tree
	// activation height of its network.
	splitTreeHeight := splitTreeActivationHeight(cfg)
	proof.SetDefaultSplitTreeActivationHeight(splitTreeHeight)
	splitTreeHeight.WhenSome(func(h uint32) {
		cfgLogger.Infof("Split tree activation height: %d", h)
	})

	// If we're using sqlite, we need to ensure that the temp directory is
	// writable otherwise we might encounter an error at an unexpected
	// time.
	if !cfg.Sqlite.SkipTmpDirCheck &&
		cfg.DatabaseBackend == DatabaseBackendSqlite {

		err = checkSQLiteTempDir()
		if err != nil {
			return nil, fmt.Errorf("unable to ensure sqlite tmp "+
				"dir is writable: %w", err)
		}
	}

	// Now that we know where the database will live, we'll go ahead and
	// open up the default implementation of it.
	switch cfg.DatabaseBackend {
	case DatabaseBackendSqlite:
		dbType = sqlc.BackendTypeSqlite

		cfgLogger.Infof("Opening sqlite3 database at: %v",
			cfg.Sqlite.DatabaseFileName)
		db, err = tapdb.NewSqliteStore(cfg.Sqlite)

	case DatabaseBackendPostgres:
		dbType = sqlc.BackendTypePostgres

		cfgLogger.Infof("Opening postgres database at: %v",
			cfg.Postgres.DSN(true))
		db, err = tapdb.NewPostgresStore(cfg.Postgres)

	default:
		return nil, fmt.Errorf("unknown database backend: %s",
			cfg.DatabaseBackend)
	}
	if err != nil {
		return nil, fmt.Errorf("unable to open database: %w", err)
	}

	defaultClock := clock.NewDefaultClock()
	rksDB := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.KeyStore {
			return db.WithTx(tx)
		},
	)
	mintingStore := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.PendingAssetStore {
			return db.WithTx(tx)
		},
	)
	assetMintingStore := tapdb.NewAssetMintingStore(mintingStore)

	assetDB := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.ActiveAssetsStore {
			return db.WithTx(tx)
		},
	)

	metaDB := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.MetaStore {
			return db.WithTx(tx)
		},
	)

	addrBookDB := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.AddrBook {
			return db.WithTx(tx)
		},
	)
	tapChainParams := address.ParamsForChain(cfg.ActiveNetParams.Name)
	tapdbAddrBook := tapdb.NewTapAddressBook(
		addrBookDB, &tapChainParams, defaultClock,
	)
	proofFileStore, err := proof.NewFileArchiver(cfg.networkDir)
	if err != nil {
		return nil, fmt.Errorf("unable to open disk archive: %w", err)
	}
	assetStore := tapdb.NewAssetStore(
		assetDB, metaDB, defaultClock, dbType,
		tapdb.WithProofFiles(proofFileStore),
	)

	keyRing := lndservices.NewLndRpcKeyRing(lndServices)
	walletAnchor := lndservices.NewLndRpcWalletAnchor(
		lndServices,
		lndservices.WithPsbtMaxFeeRatio(cfg.Wallet.PsbtMaxFeeRatio),
	)

	rfqPolicyDB := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.RfqPolicyStore {
			return db.WithTx(tx)
		},
	)
	policyStore := tapdb.NewPersistedPolicyStore(rfqPolicyDB)

	rfqForwardDB := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.ForwardStore {
			return db.WithTx(tx)
		},
	)
	forwardStore := tapdb.NewPersistedForwardStore(rfqForwardDB)

	// Create a block header cache with default configuration.
	headerCache, err := lndservices.NewBlockHeaderCache(
		lndservices.DefaultBlockHeaderCacheConfig(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create block header cache: "+
			"%w", err)
	}

	chainBridge := lndservices.NewLndRpcChainBridge(
		lndServices, assetStore, headerCache,
	)

	msgTransportClient := lndservices.NewLndMsgTransportClient(lndServices)
	lndRouterClient := lndservices.NewLndRouterClient(lndServices)
	lndInvoicesClient := lndservices.NewLndInvoicesClient(lndServices)
	lndFeatureBitsVerifier := lndservices.NewLndFeatureBitVerifier(
		lndServices,
	)

	lndFsmDaemonAdapters := lndservices.NewLndFsmDaemonAdapters(
		lndServices, headerCache,
	)

	uniDB := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.BaseUniverseStore {
			return db.WithTx(tx)
		},
	)
	multiverseDB := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.BaseMultiverseStore {
			return db.WithTx(tx)
		},
	)

	cfgLogger.Debugf("multiverse_cache=%v",
		spew.Sdump(cfg.Universe.MultiverseCaches))

	multiverse, err := tapdb.NewMultiverseStore(
		multiverseDB, &tapdb.MultiverseStoreConfig{
			Caches: *cfg.Universe.MultiverseCaches,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("create multiverse store: %w", err)
	}

	// The multiverse trees are derived from the universe roots; repair any
	// entries that diverged, for example because the daemon stopped
	// between a proof insert committing and its multiverse update being
	// written. The context is shutdown-derived, so an operator can
	// interrupt a long-running reconcile.
	err = multiverse.ReconcileMultiverse(ctx)
	if err != nil {
		return nil, fmt.Errorf("reconcile multiverse: %w", err)
	}

	uniStatsDB := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.UniverseStatsStore {
			return db.WithTx(tx)
		},
	)

	authMailboxStore := tapdb.NewMailboxStore(tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.AuthMailboxStore {
			return db.WithTx(tx)
		},
	))

	var statsOpts []tapdb.UniverseStatsOption
	if cfg.Universe.StatsCacheDuration != 0 {
		cacheOpt := tapdb.WithStatsCacheDuration(
			cfg.Universe.StatsCacheDuration,
		)
		statsOpts = append(statsOpts, cacheOpt)
	}

	universeStats := tapdb.NewUniverseStats(
		uniStatsDB, defaultClock, statsOpts...,
	)

	headerVerifier := tapnode.GenHeaderVerifier(
		context.Background(), chainBridge,
	)
	groupVerifier := tapnode.GenGroupVerifier(
		context.Background(), assetMintingStore,
	)

	// Construct the supply tree database backend so we can create the
	// ignore checker that's used by a number of early initialized
	// components in here.
	supplyTreeStore := tapdb.NewSupplyTreeStore(uniDB)
	ignoreChecker := tapdb.NewCachingIgnoreChecker(tapdb.IgnoreCheckerCfg{
		GroupQuery:              tapdbAddrBook,
		Store:                   supplyTreeStore,
		NegativeLookupCacheSize: cfg.Universe.SupplyIgnoreCacheSize,
	})

	ignoreCheckerOpt := lfn.Some[proof.IgnoreChecker](ignoreChecker)
	uniArchiveCfg := universe.ArchiveConfig{
		// nolint: lll
		NewBaseTree: func(id universe.Identifier) universe.StorageBackend {
			return tapdb.NewBaseUniverseTree(
				uniDB, id,
			)
		},
		HeaderVerifier:       headerVerifier,
		MerkleVerifier:       proof.DefaultMerkleVerifier,
		GroupVerifier:        groupVerifier,
		ChainLookupGenerator: chainBridge,
		Multiverse:           multiverse,
		UniverseStats:        universeStats,
		IgnoreChecker:        ignoreCheckerOpt,
	}

	federationStore := tapdb.NewTransactionExecutor(db,
		func(tx *sql.Tx) tapdb.UniverseServerStore {
			return db.WithTx(tx)
		},
	)
	federationDB := tapdb.NewUniverseFederationDB(
		federationStore, defaultClock,
	)

	proofArchive := proof.NewMultiArchiver(
		tapdb.DefaultStoreTimeout, assetStore, proofFileStore,
	)

	federationMembers := cfg.Universe.FederationServers
	switch cfg.ChainConf.Network {
	case "mainnet":
		// Add our default mainnet federation server to the list of
		// federation servers if not disabled by the user for privacy
		// reasons.
		if !cfg.Universe.NoDefaultFederation {
			cfgLogger.Infof("Configuring %v as initial Universe "+
				"federation server",
				defaultMainnetFederationServer)

			federationMembers = append(
				federationMembers,
				defaultMainnetFederationServer,
			)
		}

		// For mainnet, we need to overwrite the default universe proof
		// courier address to use the mainnet server (the default is
		// the testnet3 server).
		if cfg.DefaultProofCourierAddr == defaultProofCourierAddr {
			cfg.DefaultProofCourierAddr = fmt.Sprintf(
				"%s://%s", proof.UniverseRpcCourierType,
				defaultMainnetFederationServer,
			)
		}

	case "testnet":
		// Add our default testnet federation server to the list of
		// federation servers if not disabled by the user for privacy
		// reasons.
		if !cfg.Universe.NoDefaultFederation {
			cfgLogger.Infof("Configuring %v as initial Universe "+
				"federation server",
				defaultTestnetFederationServer)

			federationMembers = append(
				federationMembers,
				defaultTestnetFederationServer,
			)
		}

	case "testnet4":
		// Add our default testnet4 federation server to the list of
		// federation servers if not disabled by the user for privacy
		// reasons.
		if !cfg.Universe.NoDefaultFederation {
			cfgLogger.Infof("Configuring %v as initial Universe "+
				"federation server",
				defaultTestnet4FederationServer)

			federationMembers = append(
				federationMembers,
				defaultTestnet4FederationServer,
			)
		}

		// For testnet4, we need to overwrite the default universe proof
		// courier address to use the testnet4 server (the default is
		// the testnet3 server).
		if cfg.DefaultProofCourierAddr == defaultProofCourierAddr {
			cfg.DefaultProofCourierAddr = fmt.Sprintf(
				"%s://%s", proof.UniverseRpcCourierType,
				defaultTestnet4FederationServer,
			)
		}

	case "signet":
		// Add our default signet federation server to the list of
		// federation servers if not disabled by the user for privacy
		// reasons.
		if !cfg.Universe.NoDefaultFederation {
			cfgLogger.Infof("Configuring %v as initial Universe "+
				"federation server",
				defaultSignetFederationServer)

			federationMembers = append(
				federationMembers,
				defaultSignetFederationServer,
			)
		}

		// For signet, we need to overwrite the default universe proof
		// courier address to use the signet server (the default is
		// the testnet3 server).
		if cfg.DefaultProofCourierAddr == defaultProofCourierAddr {
			cfg.DefaultProofCourierAddr = fmt.Sprintf(
				"%s://%s", proof.UniverseRpcCourierType,
				defaultSignetFederationServer,
			)
		}

	default:
		// For any other network, such as regtest, we can't use a
		// universe proof courier by default, as we don't know what
		// server to pick. So if there is no explicit value set, we
		// fall back to using the hashmail courier, which works in all
		// cases.
		if cfg.DefaultProofCourierAddr == defaultProofCourierAddr {
			cfg.DefaultProofCourierAddr = fmt.Sprintf(
				"%s://%s", proof.HashmailCourierType,
				fallbackHashMailAddr,
			)
		}
	}

	// If no default proof courier address is set, use the fallback hashmail
	// address.
	fallbackHashmailCourierAddr := fmt.Sprintf(
		"%s://%s", proof.HashmailCourierType, fallbackHashMailAddr,
	)
	proofCourierAddr, err := proof.ParseCourierAddress(
		fallbackHashmailCourierAddr,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to parse fallback proof "+
			"courier address: %w", err)
	}

	// If default proof courier address is set, use it as the default.
	if cfg.DefaultProofCourierAddr != "" {
		proofCourierAddr, err = proof.ParseCourierAddress(
			cfg.DefaultProofCourierAddr,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to parse default proof "+
				"courier address: %w", err)
		}
	}

	// The watcher's registry advances run site handlers in the same
	// transaction, so its executor is instantiated at the full
	// generated query set.
	reorgRegistryDB := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) *sqlc.Queries {
			return db.WithTx(tx)
		},
	)
	anchoringRegistry := tapdb.NewReorgRegistryStore(
		reorgRegistryDB, defaultClock,
	)
	var defaultThreshold uint32
	if cfg.ReOrgSafeDepth > 0 {
		defaultThreshold = uint32(cfg.ReOrgSafeDepth)
	}
	watcherCfg := &tapreorg.WatcherConfig{
		Notifier:         chainBridge,
		Registry:         anchoringRegistry,
		Clock:            defaultClock,
		DefaultThreshold: defaultThreshold,
		ErrChan:          mainErrChan,
	}

	// Regtest and simnet blocks arrive on demand and consumers wait
	// on short windows, so retry and scan quickly there; the
	// defaults are tuned to public-network block cadence.
	switch cfg.ChainConf.Network {
	case "regtest", "simnet":
		watcherCfg.InitialDeliveryBackoff = time.Second
		watcherCfg.MaxDeliveryBackoff = 10 * time.Second
		watcherCfg.ScanInterval = time.Second
	}
	anchoringWatcher := tapreorg.NewWatcher(watcherCfg)

	uniArchive := universe.NewArchive(uniArchiveCfg)

	// The TLS policy for connections to universe servers, proof couriers
	// and auth mailboxes.
	uniTLSPolicy, err := getUniverseTLSPolicy(cfg.Universe.TLS, cfgLogger)
	if err != nil {
		return nil, err
	}

	// Pool of outbound gRPC connections used by the federation push
	// path. The previous per-call dial pattern in
	// FederationEnvoy.pushProofToServer paid a TLS handshake for every
	// leaf push; the pool reuses one ClientConn per server and lets
	// HTTP/2 multiplex calls onto it.
	//
	// We deliberately do NOT route the syncer's NewRemoteDiffEngine
	// through this pool. SyncUniverse is reachable from the public
	// RPC with a client-supplied host, so pooling those connections
	// would let a caller grow the pool's host map without bound. The
	// syncer's existing per-call dial-and-close is fine — it already
	// reuses one conn for the full sync round against a given host.
	uniConnPool := rpcserver.NewUniverseConnPool(uniTLSPolicy)

	pooledRegistrar := func(
		addr universe.ServerAddr) (universe.Registrar, error) {

		conn, err := uniConnPool.Get(addr)
		if err != nil {
			return nil, err
		}
		return rpcserver.NewPooledRpcUniverseRegistrar(conn), nil
	}

	universeSyncer := universe.NewSimpleSyncer(universe.SimpleSyncCfg{
		LocalDiffEngine: uniArchive,
		NewRemoteDiffEngine: func(addr universe.ServerAddr) (
			universe.DiffEngine, error) {

			return rpcserver.NewRpcUniverseDiff(uniTLSPolicy, addr)
		},
		LocalRegistrar:      uniArchive,
		SyncBatchSize:       defaultUniverseSyncBatchSize,
		SyncRootConcurrency: defaultUniverseSyncRootConcurrency,
	})

	var runtimeIDBytes [8]byte
	_, err = rand.Read(runtimeIDBytes[:])
	if err != nil {
		return nil, fmt.Errorf("unable to generate runtime ID: %w", err)
	}

	runtimeID := int64(binary.BigEndian.Uint64(runtimeIDBytes[:]))
	//nolint:lll
	universeFederation := universe.NewFederationEnvoy(
		universe.FederationConfig{
			FederationDB:            federationDB,
			UniverseSyncer:          universeSyncer,
			LocalRegistrar:          uniArchive,
			SyncInterval:            cfg.Universe.SyncInterval,
			DisableDeltaSync:        cfg.Universe.NoDeltaSync,
			SyncAuditInterval:       cfg.Universe.SyncAuditInterval,
			NewRemoteRegistrar:      pooledRegistrar,
			StaticFederationMembers: federationMembers,
			ServerChecker: func(addr universe.ServerAddr) error {
				return rpcserver.CheckFederationServer(
					uniTLSPolicy, runtimeID,
					universe.DefaultTimeout, addr,
				)
			},
			ErrChan: mainErrChan,
		},
	)

	addrBookConfig := address.BookConfig{
		Store:        tapdbAddrBook,
		Syncer:       universeFederation,
		StoreTimeout: tapdb.DefaultStoreTimeout,
		KeyRing:      keyRing,
		Chain:        tapChainParams,
	}
	if cfg.AddrBook.DisableSyncer {
		addrBookConfig.Syncer = nil
	}
	addrBook := address.NewBook(addrBookConfig)

	virtualTxSigner := lndservices.NewLndRpcVirtualTxSigner(lndServices)
	coinSelect := tapfreighter.NewCoinSelect(assetStore)
	assetWallet := tapfreighter.NewAssetWallet(&tapfreighter.WalletConfig{
		CoinSelector:            coinSelect,
		AssetProofs:             proofArchive,
		AddrBook:                tapdbAddrBook,
		KeyRing:                 keyRing,
		Signer:                  virtualTxSigner,
		TxValidator:             &tap.ValidatorV0{},
		WitnessValidator:        &tap.WitnessValidatorV0{},
		ChainBridge:             chainBridge,
		GroupVerifier:           groupVerifier,
		IgnoreChecker:           ignoreCheckerOpt,
		Wallet:                  walletAnchor,
		ChainParams:             &tapChainParams,
		DisableSweepOrphanUtxos: cfg.Wallet.DisableSweepOrphanUtxos,
	})

	// Addresses can have different proof couriers configured, but both
	// types of couriers that currently exist will receive this config upon
	// initialization.
	proofCourierDispatcher := proof.NewCourierDispatch(&proof.CourierCfg{
		HashMailCfg:    cfg.HashMailCourier,
		UniverseRpcCfg: cfg.UniverseRpcCourier,
		TLS:            uniTLSPolicy,
		TransferLog:    assetStore,
		LocalArchive:   proofArchive,
	})

	multiNotifier := proof.NewMultiArchiveNotifier(assetStore, multiverse)

	// Determine whether we should use the mock price oracle service or a
	// real price oracle service.
	var priceOracle rfq.PriceOracle
	var portfolioPilot rfq.PortfolioPilot

	rfqCfg := cfg.Experimental.Rfq

	// Build the TLS policy shared by all RFQ gRPC client
	// connections (price oracle, portfolio pilot).
	rfqTLSPolicy, err := getRfqTLSPolicy(rfqCfg)
	if err != nil {
		return nil, fmt.Errorf("couldn't construct RFQ TLS "+
			"policy: %w", err)
	}

	switch rfqCfg.PriceOracleAddress {
	case rfq.MockPriceOracleServiceAddress:
		switch {
		case rfqCfg.MockOracleAssetsPerBTC > 0:
			priceOracle = rfq.NewMockPriceOracle(
				3600, rfqCfg.MockOracleAssetsPerBTC,
			)

		case rfqCfg.MockOracleSatsPerAsset > 0:
			priceOracle = rfq.NewMockPriceOracleSatPerAsset(
				3600, rfqCfg.MockOracleSatsPerAsset,
			)
		}

	case "":
		// Leave the price oracle as nil, which will cause the RFQ
		// manager to reject all incoming RFQ requests. It will also
		// skip setting suggested prices for outgoing quote requests.

	default:
		// An external portfolio pilot prices all trades itself, so
		// the oracle is unused.
		if rfqCfg.PortfolioPilotAddress != "" {
			cfgLogger.Warnf("The price oracle settings " +
				"(experimental.rfq.priceoracle*) are " +
				"deprecated, and unused with an external " +
				"portfolio pilot")
		} else {
			cfgLogger.Warnf("The price oracle settings " +
				"(experimental.rfq.priceoracle*) are " +
				"deprecated. In a future release, tapd will " +
				"price RFQ trades only through a portfolio " +
				"pilot; consider running one, see " +
				"docs/portfolio_pilot.md")
		}

		macaroonOpt, err := getPriceOracleMacaroonOpt(rfqCfg)
		if err != nil {
			return nil, fmt.Errorf("unable to load price "+
				"oracle macaroon: %w", err)
		}

		var nodeID fn.Option[route.Vertex]
		if !rfqCfg.PriceOracleDisableNodeId {
			nodeID = fn.Some(lndServices.NodePubkey)
		}

		priceOracle, err = rfq.NewRpcPriceOracle(
			rfqCfg.PriceOracleAddress, rfqTLSPolicy,
			macaroonOpt, nodeID,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to create price "+
				"oracle: %w", err)
		}
	}

	// Determine whether we should use an external portfolio pilot.
	switch rfqCfg.PortfolioPilotAddress {
	case "":
		// Leave the portfolio pilot as nil so the internal pilot is
		// used.

	default:
		macaroonOpt, err := getPortfolioPilotMacaroonOpt(rfqCfg)
		if err != nil {
			return nil, fmt.Errorf("unable to load portfolio "+
				"pilot macaroon: %w", err)
		}

		portfolioPilot, err = rfq.NewRpcPortfolioPilot(
			rfqCfg.PortfolioPilotAddress, rfqTLSPolicy,
			macaroonOpt,
		)
		if err != nil {
			return nil, fmt.Errorf("unable to create "+
				"portfolio pilot: %w", err)
		}
	}

	// Construct the AuxChannelNegotiator.
	auxChanNegotiator := tapfeatures.NewAuxChannelNegotiator()

	// Construct the RFQ manager.
	rfqManager, err := rfq.NewManager(rfq.ManagerCfg{
		PeerMessenger:           msgTransportClient,
		HtlcInterceptor:         lndRouterClient,
		HtlcSubscriber:          lndRouterClient,
		PriceOracle:             priceOracle,
		PortfolioPilot:          portfolioPilot,
		ChannelLister:           lndServices.Client,
		GroupLookup:             tapdbAddrBook,
		AuxChanNegotiator:       auxChanNegotiator,
		AliasManager:            lndRouterClient,
		AcceptPriceDeviationPpm: rfqCfg.AcceptPriceDeviationPpm,
		SkipQuoteAcceptVerify:   rfqCfg.SkipQuoteAcceptVerify,
		SendPriceHint:           rfqCfg.SendPriceHint,
		SendPeerId:              rfqCfg.PriceOracleSendPeerId,
		NoOpHTLCs:               cfg.Channel.NoopHTLCs,
		PolicyStore:             policyStore,
		ForwardStore:            forwardStore,
		ErrChan:                 mainErrChan,
	})
	if err != nil {
		return nil, err
	}

	auxLeafSigner := tapchannel.NewAuxLeafSigner(
		&tapchannel.LeafSignerConfig{
			ChainParams: &tapChainParams,
			Signer:      assetWallet,
		},
	)
	channelFunder := lndservices.NewLndPbstChannelFunder(lndServices)

	// Parse the universe public access status.
	universePublicAccess, err := tapconfig.ParseUniversePublicAccessStatus(
		cfg.Universe.PublicAccess,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to parse universe public "+
			"access status: %w", err)
	}

	// Construct the supply commit manager, which is used to
	// formulate universe supply commitment transactions.
	//
	// Construct database backends for the supply commitment state machines.
	supplyCommitDb := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.SupplyCommitStore {
			return db.WithTx(tx)
		},
	)
	supplyCommitStore := tapdb.NewSupplyCommitMachine(supplyCommitDb)

	// Setup supply syncer.
	supplySyncerStore := tapdb.NewSupplySyncerStore(uniDB)
	supplySyncer := supplyverifier.NewSupplySyncer(
		supplyverifier.SupplySyncerConfig{
			ClientFactory: func(addr universe.ServerAddr) (
				supplyverifier.UniverseClient, error) {

				return rpcserver.NewRpcSupplySync(
					uniTLSPolicy, addr,
				)
			},
			Store:                  supplySyncerStore,
			UniverseFederationView: federationDB,
			LocalProofs:            proofArchive,
		},
	)

	// Create the supply commitment state machine manager, which is used to
	// manage the supply commitment state machines for each asset group.
	supplyCommitManager := supplycommit.NewManager(
		supplycommit.ManagerCfg{
			AnchoringWatcher:   anchoringWatcher,
			AnchoringThreshold: uint32(cfg.ReOrgSafeDepth),
			TreeView:           supplyTreeStore,
			Commitments:        supplyCommitStore,
			Wallet:             walletAnchor,
			AssetLookup:        tapdbAddrBook,
			Signer:             lndServices.Signer,
			KeyRing:            keyRing,
			Chain:              chainBridge,
			SupplySyncer:       &supplySyncer,
			DaemonAdapters:     lndFsmDaemonAdapters,
			StateLog:           supplyCommitStore,
			ChainParams:        *tapChainParams.Params,
			IgnoreCheckerCache: ignoreChecker,
		},
	)

	// Set up the supply verifier, which validates supply commitment leaves
	// published by asset issuers.
	//
	// nolint: lll
	supplyVerifyManager, err := supplyverifier.NewManager(
		supplyverifier.ManagerCfg{
			Chain:                 chainBridge,
			AssetLookup:           tapdbAddrBook,
			Lnd:                   lndServices,
			SupplyCommitView:      supplyCommitStore,
			SupplyTreeView:        supplyTreeStore,
			SupplySyncer:          supplySyncer,
			GroupFetcher:          assetMintingStore,
			UniverseProofs:        multiverse,
			IssuanceSubscriptions: universeSyncer,
			DaemonAdapters:        lndFsmDaemonAdapters,
			DisableChainWatch:     cfg.Universe.DisableSupplyVerifierChainWatch,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("unable to create supply verifier: %w",
			err)
	}

	// For the porter, we'll make a multi-notifier comprised of all the
	// possible proof file sources to ensure it can always fetch input
	// proofs.
	porterProofReader := proof.NewMultiArchiveNotifier(
		assetStore, multiverse, proofFileStore,
	)
	chainPorter := tapfreighter.NewChainPorter(
		&tapfreighter.ChainPorterConfig{
			ChainParams:            tapChainParams,
			Signer:                 virtualTxSigner,
			TxValidator:            &tap.ValidatorV0{},
			ExportLog:              assetStore,
			AnchoringWatcher:       anchoringWatcher,
			AnchoringLog:           assetStore,
			AnchoringThreshold:     uint32(cfg.ReOrgSafeDepth),
			ChainBridge:            chainBridge,
			GroupVerifier:          groupVerifier,
			Wallet:                 walletAnchor,
			KeyRing:                keyRing,
			AssetWallet:            assetWallet,
			ProofReader:            porterProofReader,
			ProofWriter:            proofFileStore,
			WalletProofs:           assetStore,
			ProofCourierDispatcher: proofCourierDispatcher,
			IgnoreChecker:          ignoreCheckerOpt,
			ErrChan:                mainErrChan,
			BurnCommitter:          supplyCommitManager,
			DelegationKeyChecker:   addrBook,
		},
	)

	genesisAugmenter, err := supplycommit.NewGenesisAugmenter(
		supplycommit.GenesisAugmenterCfg{
			PreCommitStore: tapdb.NewSupplyPreCommitStore(
				mintingStore,
			),
			KeyRing:              keyRing,
			DelegationKeyChecker: addrBook,
			MintEvents:           supplyCommitManager,
			ChainParams:          tapChainParams,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("unable to create genesis augmenter: %w",
			err)
	}

	assetMinter := tapgarden.NewChainPlanter(tapgarden.PlanterConfig{
		// nolint: lll
		GardenKit: tapgarden.GardenKit{
			Wallet:       walletAnchor,
			ChainBridge:  chainBridge,
			BatchStore:   assetMintingStore,
			MintingRefs:  assetMintingStore,
			TreeStore:    assetMintingStore,
			KeyRing:      keyRing,
			GenSigner:    virtualTxSigner,
			GenTxBuilder: &tapscript.GroupTxBuilder{},
			TxValidator:  &tap.ValidatorV0{},
			ProofFiles:   proofFileStore,
			ProofArchive: proofArchive,
			MintProofPublisher: mintpublish.NewPublisher(
				universeFederation,
				defaultUniverseSyncBatchSize,
			),
			IgnoreChecker:      ignoreCheckerOpt,
			GenesisTxAugmenter: genesisAugmenter,
			AnchoringWatcher:   anchoringWatcher,
			MintAnchoringLog:   assetStore,
			AnchoringThreshold: uint32(cfg.ReOrgSafeDepth),
		},
		ChainParams:  tapChainParams,
		ProofUpdates: proofArchive,
		ErrChan:      mainErrChan,
	})

	assetCustodian := tapcustody.NewCustodian(&tapcustody.Config{
		ChainParams:            &tapChainParams,
		WalletAnchor:           walletAnchor,
		ChainBridge:            chainBridge,
		GroupVerifier:          groupVerifier,
		AddrBook:               addrBook,
		Signer:                 lndServices.Signer,
		ProofArchive:           proofArchive,
		ProofNotifier:          multiNotifier,
		ErrChan:                mainErrChan,
		ProofCourierDispatcher: proofCourierDispatcher,
		MboxBackoffCfg:         cfg.UniverseRpcCourier.BackoffCfg,
		MboxTLS:                uniTLSPolicy,
		ProofRetrievalDelay:    cfg.CustodianProofRetrievalDelay,
		IgnoreChecker:          ignoreCheckerOpt,
		AnchoringWatcher:       anchoringWatcher,
		AnchoringLog:           assetStore,
		ProofAdoptionLog:       assetStore,
		AnchoringThreshold:     uint32(cfg.ReOrgSafeDepth),
		ProofFiles:             proofFileStore,
	})

	// The sites run on the anchoring watcher: their handlers,
	// delivery nudges and act-gated effect dispatch are all
	// registered before the watcher starts.
	err = anchoringWatcher.RegisterSite(
		chainPorter.AnchoringSite(),
	)
	if err != nil {
		return nil, fmt.Errorf("unable to register porter "+
			"site: %w", err)
	}
	err = anchoringWatcher.RegisterDeliveryListener(
		chainPorter.OnAnchoringDelivered,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to register porter "+
			"delivery listener: %w", err)
	}
	// The burn handler is local — it rebuilds the burn records
	// from stored state and hands them to the supply-commit
	// event system — and scales with its payload, so it runs
	// unbounded; the commit push reaches remote universe
	// servers and keeps the default deadline.
	err = anchoringWatcher.RegisterEffectHandler(
		tapfreighter.BurnSupplyEventsEffectKind,
		chainPorter.DispatchBurnSupplyEvents,
		tapreorg.WithDispatchTimeout(0),
	)
	if err != nil {
		return nil, fmt.Errorf("unable to register burn "+
			"effect handler: %w", err)
	}
	err = anchoringWatcher.RegisterSite(
		assetCustodian.AnchoringSite(),
	)
	if err != nil {
		return nil, fmt.Errorf("unable to register receive "+
			"site: %w", err)
	}
	err = anchoringWatcher.RegisterSite(
		assetMinter.AnchoringSite(),
	)
	if err != nil {
		return nil, fmt.Errorf("unable to register mint "+
			"site: %w", err)
	}
	err = anchoringWatcher.RegisterDeliveryListener(
		assetMinter.OnAnchoringDelivered,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to register mint "+
			"delivery listener: %w", err)
	}
	// The mint-publish handler's own work is local — one
	// universe leaf per minted asset — and scales with its
	// payload: a large batch cannot finish inside the default
	// deadline and would fail forever at the capped backoff, so
	// it runs unbounded. Its wait is bounded by the federation
	// envoy instead: the envoy answers each upsert from its
	// serial loop, which puts a deadline on every push it makes
	// to a remote member and drops a member that misses one for
	// the rest of the batch, so a member that accepts a stream
	// and never answers costs this effect one deadline per
	// chunk rather than the outbox until restart.
	err = anchoringWatcher.RegisterEffectHandler(
		tapgarden.MintPublishEffectKind,
		assetMinter.DispatchMintPublish,
		tapreorg.WithDispatchTimeout(0),
	)
	if err != nil {
		return nil, fmt.Errorf("unable to register mint "+
			"publish handler: %w", err)
	}
	err = anchoringWatcher.RegisterSite(&supplycommit.SupplySite{
		Log: supplyCommitStore,
	})
	if err != nil {
		return nil, fmt.Errorf("unable to register supply "+
			"site: %w", err)
	}
	commitPushCfg := supplycommit.CommitPushCfg{
		Log:         supplyCommitStore,
		Syncer:      &supplySyncer,
		AssetLookup: tapdbAddrBook,
		IgnoreCache: ignoreChecker,
	}
	err = anchoringWatcher.RegisterEffectHandler(
		supplycommit.CommitPushEffectKind,
		func(ctx context.Context,
			id fn.Option[tapreorg.AnchoringID],
			payload tapreorg.VersionedBlob) error {

			return supplycommit.DispatchCommitPush(
				ctx, commitPushCfg, id, payload,
			)
		},
	)
	if err != nil {
		return nil, fmt.Errorf("unable to register commit "+
			"push handler: %w", err)
	}
	err = anchoringWatcher.RegisterEffectHandler(
		supplycommit.CommitNudgeEffectKind,
		supplyCommitManager.DispatchCommitNudge,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to register commit "+
			"nudge handler: %w", err)
	}

	// The sites rewrite and delete database proofs inside
	// their delivery transactions; the flat-file mirror is
	// brought back into lockstep afterwards, through the
	// outbox.
	mirrorSyncCfg := proof.MirrorSyncCfg{
		Source: assetStore,
		Mirror: proofFileStore,
	}
	err = anchoringWatcher.RegisterEffectHandler(
		proof.MirrorSyncEffectKind,
		func(ctx context.Context,
			_ fn.Option[tapreorg.AnchoringID],
			payload tapreorg.VersionedBlob) error {

			return proof.DispatchMirrorSync(
				ctx, mirrorSyncCfg, payload.Version,
				payload.Data,
			)
		},
	)
	if err != nil {
		return nil, fmt.Errorf("unable to register mirror "+
			"sync handler: %w", err)
	}

	auxFundingController := tapchannel.NewFundingController(
		tapchannel.FundingControllerCfg{
			HeaderVerifier:     headerVerifier,
			GroupVerifier:      groupVerifier,
			ErrReporter:        msgTransportClient,
			AssetWallet:        assetWallet,
			CoinSelector:       coinSelect,
			AddrBook:           tapdbAddrBook,
			ChainParams:        tapChainParams,
			ChainBridge:        chainBridge,
			GroupKeyIndex:      tapdbAddrBook,
			PeerMessenger:      msgTransportClient,
			ChannelFunder:      channelFunder,
			TxPublisher:        chainBridge,
			ChainWallet:        walletAnchor,
			RfqManager:         rfqManager,
			TxSender:           chainPorter,
			DefaultCourierAddr: proofCourierAddr,
			UniverseTLS:        uniTLSPolicy,
			ProofFetcher:       proofCourierDispatcher,
			AssetSyncer:        addrBook,
			FeatureBits:        lndFeatureBitsVerifier,
			IgnoreChecker:      ignoreCheckerOpt,
			AuxChanNegotiator:  auxChanNegotiator,
			ErrChan:            mainErrChan,
		},
	)
	auxTrafficShaper := tapchannel.NewAuxTrafficShaper(
		&tapchannel.TrafficShaperConfig{
			ChainParams:       &tapChainParams,
			RfqManager:        rfqManager,
			NoopHTLCs:         cfg.Channel.NoopHTLCs,
			AuxChanNegotiator: auxChanNegotiator,
			ChainBridge:       chainBridge,
		},
	)
	auxInvoiceManager := tapchannel.NewAuxInvoiceManager(
		&tapchannel.InvoiceManagerConfig{
			ChainParams:         &tapChainParams,
			InvoiceHtlcModifier: lndInvoicesClient,
			RfqManager:          rfqManager,
			LightningClient:     lndServices.Client,
		},
	)
	auxCloseDB := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.AuxCloseInfoStore {
			return db.WithTx(tx)
		},
	)
	auxCloseBlobs := tapdb.NewPersistedAuxCloseStore(auxCloseDB)
	auxCloseStore := tapchannel.NewSQLAuxCloseStore(
		auxCloseBlobs, tapdb.ErrNoAuxCloseInfo,
	)

	auxChanCloser := tapchannel.NewAuxChanCloser(
		tapchannel.AuxChanCloserCfg{
			ChainParams:        &tapChainParams,
			AddrBook:           addrBook,
			TxSender:           chainPorter,
			DefaultCourierAddr: proofCourierAddr,
			ProofArchive:       proofArchive,
			AnchoringRegistrar: assetCustodian,
			ProofFetcher:       proofCourierDispatcher,
			HeaderVerifier:     headerVerifier,
			GroupVerifier:      groupVerifier,
			ChainBridge:        chainBridge,
			IgnoreChecker:      ignoreCheckerOpt,
			AuxChanNegotiator:  auxChanNegotiator,
			CloseStore:         auxCloseStore,
		},
	)
	auxSweeper := tapchannel.NewAuxSweeper(
		&tapchannel.AuxSweeperCfg{
			AddrBook:           addrBook,
			ChainParams:        tapChainParams,
			Signer:             assetWallet,
			TxSender:           chainPorter,
			DefaultCourierAddr: proofCourierAddr,
			ProofArchive:       proofArchive,
			ProofFetcher:       proofCourierDispatcher,
			HeaderVerifier:     headerVerifier,
			GroupVerifier:      groupVerifier,
			ChainBridge:        chainBridge,
			IgnoreChecker:      ignoreCheckerOpt,
			AnchoringRegistrar: assetCustodian,
		},
	)
	// The backup updater keeps an encrypted copy of the wallet's asset
	// state on disk, in the same spirit as lnd's channel.backup file.
	var backupUpdater *backup.Updater
	if !cfg.Backup.Disable {
		backupUpdater, err = backup.NewUpdater(&backup.UpdaterConfig{
			FetchAssets: func(ctx context.Context) (
				[]*asset.ChainAsset, error) {

				// Leased leaves are still ours until their
				// spend confirms, so they stay in the backup.
				assets, err := assetStore.FetchAllAssets(
					ctx, false, true, nil,
				)
				if err != nil {
					return nil, err
				}

				// Leaves that fund asset channels belong to
				// lnd's channel state and channel.backup, a
				// fresh tapd cannot use them on their own.
				return fn.Filter(assets, backupEligible), nil
			},
			LookupSpent: func(ctx context.Context,
				scriptKey *btcec.PublicKey,
				anchorPoint wire.OutPoint) (bool, error) {

				leaves, err := assetStore.FetchAllAssets(
					ctx, true, true,
					&tapdb.AssetQueryFilters{
						ScriptKey: &asset.ScriptKey{
							PubKey: scriptKey,
						},
						AnchorPoint: &anchorPoint,
					},
				)
				if err != nil {
					return false, err
				}

				return fn.Any(leaves, func(
					a *asset.ChainAsset) bool {

					return a.IsSpent
				}), nil
			},
			ProofArchive:  proofArchive,
			KeyLookup:     tapdbAddrBook,
			GroupLookup:   tapdbAddrBook,
			ProofNotifier: assetStore,
			EventNotifiers: []backup.EventNotifier{
				assetMinter, chainPorter,
			},
			KeyDeriver: lndServices.WalletKit,
			Swapper:    backup.NewFile(cfg.Backup.FilePath),
		})
		if err != nil {
			return nil, fmt.Errorf("unable to create backup "+
				"updater: %w", err)
		}
	}

	// nolint: lll
	return &tapconfig.Config{
		DebugLevel:               cfg.DebugLevel,
		Version:                  tap.Version(),
		RuntimeID:                runtimeID,
		EnableChannelFeatures:    enableChannelFeatures,
		Lnd:                      lndServices,
		ChainParams:              tapChainParams,
		AnchoringWatcher:         anchoringWatcher,
		AnchoringRegistry:        anchoringRegistry,
		AssetMinter:              assetMinter,
		AssetCustodian:           assetCustodian,
		ChainBridge:              chainBridge,
		AddrBook:                 addrBook,
		AddrBookDisableSyncer:    cfg.AddrBook.DisableSyncer,
		DefaultProofCourierAddr:  proofCourierAddr,
		UniverseTLS:              uniTLSPolicy,
		ProofArchive:             proofArchive,
		AssetWallet:              assetWallet,
		CoinSelect:               coinSelect,
		ChainPorter:              chainPorter,
		DisableSweepOrphanUtxos:  cfg.Wallet.DisableSweepOrphanUtxos,
		FsmDaemonAdapters:        lndFsmDaemonAdapters,
		SupplyCommitManager:      supplyCommitManager,
		IgnoreChecker:            ignoreChecker,
		SupplyVerifyManager:      supplyVerifyManager,
		UniverseArchive:          uniArchive,
		UniverseSyncer:           universeSyncer,
		UniverseFederation:       universeFederation,
		UniverseConnPool:         uniConnPool,
		UniFedSyncAllAssets:      cfg.Universe.SyncAllAssets,
		UniverseStats:            universeStats,
		UniversePublicAccess:     universePublicAccess,
		UniverseQueriesPerSecond: cfg.Universe.UniverseQueriesPerSecond,
		UniverseQueriesBurst:     cfg.Universe.UniverseQueriesBurst,
		RfqManager:               rfqManager,
		AuxLeafSigner:            auxLeafSigner,
		AuxFundingController:     auxFundingController,
		AuxChanCloser:            auxChanCloser,
		AuxTrafficShaper:         auxTrafficShaper,
		AuxChanNegotiator:        auxChanNegotiator,
		AuxInvoiceManager:        auxInvoiceManager,
		AuxSweeper:               auxSweeper,
		LogWriter:                cfg.LogWriter,
		LogMgr:                   cfg.LogMgr,
		MboxServerConfig: mboxServerConfig(
			cfg, lndServices, headerVerifier,
			authMailboxStore,
		),
		DatabaseConfig: &tapconfig.DatabaseConfig{
			RootKeyStore: tapdb.NewRootKeyStore(rksDB),
			MintingStore: assetMintingStore,
			AssetStore:   assetStore,
			TapAddrBook:  tapdbAddrBook,
			Multiverse:   multiverse,
			FederationDB: federationDB,
		},
		BackupUpdater: backupUpdater,
		Prometheus:    cfg.Prometheus,
	}, nil
}

// backupEligible reports whether a wallet leaf belongs in the asset wallet
// backup file. Channel related leaves are excluded, they are covered by lnd's
// channel state and cannot be used by a tapd restored on their own.
func backupEligible(a *asset.ChainAsset) bool {
	if a == nil || a.Asset == nil || a.ScriptKey.TweakedScriptKey == nil {
		return true
	}

	return a.ScriptKey.TweakedScriptKey.Type !=
		asset.ScriptKeyScriptPathChannel
}

// CreateServerFromConfig creates a new Taproot Asset server from the given CLI
// config.
func CreateServerFromConfig(cfg *Config, cfgLogger btclog.Logger,
	shutdownInterceptor signal.Interceptor, enableChannelFeatures bool,
	mainErrChan chan<- error) (*tap.Server, error) {

	// Given the config above, grab the TLS config which includes the set
	// of dial options, and also the listeners we'll use to listen on the
	// RPC system.
	serverOpts, restDialOpts, restListen, err := getTLSConfig(
		cfg, cfgLogger,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to load TLS credentials: %w",
			err)
	}

	cfgLogger.Infof("Attempting to establish connection to lnd...")

	lndConn, err := getLnd(
		cfg.ChainConf.Network, cfg.Lnd, shutdownInterceptor,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to connect to lnd node: %w", err)
	}

	cfgLogger.Infof("lnd connection initialized")

	// Derive a context that ends when the interceptor signals
	// shutdown, so long-running startup work — the multiverse
	// reconcile in particular — can be interrupted.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-shutdownInterceptor.ShutdownChannel():
			cancel()

		case <-ctx.Done():
		}
	}()

	serverCfg, err := genServerConfig(
		ctx, cfg, cfgLogger, &lndConn.LndServices,
		enableChannelFeatures, mainErrChan,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to generate server config: %w",
			err)
	}

	serverCfg.SignalInterceptor = shutdownInterceptor

	serverCfg.RPCConfig = &tapconfig.RPCConfig{
		LisCfg:                     &tapconfig.ListenerCfg{},
		RPCListeners:               cfg.rpcListeners,
		RESTListeners:              cfg.restListeners,
		GrpcServerOpts:             serverOpts,
		RestDialOpts:               restDialOpts,
		RestListenFunc:             restListen,
		WSPingInterval:             cfg.RpcConf.WSPingInterval,
		WSPongWait:                 cfg.RpcConf.WSPongWait,
		RestCORS:                   cfg.RpcConf.RestCORS,
		NoMacaroons:                cfg.RpcConf.NoMacaroons,
		MacaroonPath:               cfg.RpcConf.MacaroonPath,
		AllowPublicUniProofCourier: cfg.RpcConf.AllowPublicUniProofCourier,
		AllowPublicStats:           cfg.RpcConf.AllowPublicStats,
		LetsEncryptDir:             cfg.RpcConf.LetsEncryptDir,
		LetsEncryptListen:          cfg.RpcConf.LetsEncryptListen,
		LetsEncryptEmail:           cfg.RpcConf.LetsEncryptEmail,
		LetsEncryptDomain:          cfg.RpcConf.LetsEncryptDomain,
	}

	// Set up the TLS health check config if enabled.
	if cfg.HealthChecks.TLSCheck.Attempts > 0 {
		serverCfg.TLSHealthCheck = &healthcheck.TLSCheckConfig{
			CertPath: cfg.RpcConf.TLSCertPath,
			Interval: cfg.HealthChecks.TLSCheck.Interval,
			Timeout:  cfg.HealthChecks.TLSCheck.Timeout,
			Backoff:  cfg.HealthChecks.TLSCheck.Backoff,
			Attempts: cfg.HealthChecks.TLSCheck.Attempts,
		}
	}

	srv := tap.NewServer(&serverCfg.ChainParams)
	srv.UpdateConfig(serverCfg)

	return srv, nil
}

// mboxServerConfig constructs the authmailbox.ServerConfig, conditionally
// enabling the cleanup loop based on the configured interval.
func mboxServerConfig(cfg *Config, lndServices *lndclient.LndServices,
	headerVerifier proof.HeaderVerifier,
	store authmailbox.MsgStore) authmailbox.ServerConfig {

	mboxCfg := authmailbox.ServerConfig{
		AuthTimeout:    cfg.Universe.MboxAuthTimeout,
		Signer:         lndServices.Signer,
		HeaderVerifier: headerVerifier,
		MerkleVerifier: proof.DefaultMerkleVerifier,
		MsgStore:       store,
	}

	// Only enable periodic cleanup if the interval is not explicitly set
	// to 0. A zero value means the user wants to disable cleanup.
	if cfg.Universe.MboxCleanupInterval != 0 {
		mboxCfg.OutpointChecker = mboxOutpointChecker(lndServices)
		mboxCfg.CleanupInterval = cfg.Universe.MboxCleanupInterval
		mboxCfg.CleanupCheckTimeout = cfg.Universe.
			MboxCleanupCheckTimeout
	}

	return mboxCfg
}

// mboxOutpointChecker returns an OutpointChecker that uses lnd's chain
// notifier to determine whether an outpoint has been spent on chain.
func mboxOutpointChecker(
	lndServices *lndclient.LndServices) authmailbox.OutpointChecker {

	return func(ctx context.Context, op wire.OutPoint,
		pkScript []byte, heightHint uint32) (bool, error) {

		spendChan, errChan, err :=
			lndServices.ChainNotifier.RegisterSpendNtfn(
				ctx, &op, pkScript, int32(heightHint),
			)
		if err != nil {
			return false, err
		}

		// If already spent, the channel fires immediately.
		// Otherwise, the context timeout will cancel us.
		select {
		case _, ok := <-spendChan:
			return ok, nil

		case err := <-errChan:
			return false, err

		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
}

// ConfigureSubServer updates a Taproot Asset server with the given CLI config.
// The context bounds the startup work done here, the multiverse
// reconcile in particular, and should be derived from the daemon's
// shutdown signal.
func ConfigureSubServer(ctx context.Context, srv *tap.Server, cfg *Config,
	cfgLogger btclog.Logger, lndServices *lndclient.LndServices,
	litdIntegrated bool, mainErrChan chan<- error) error {

	serverCfg, err := genServerConfig(
		ctx, cfg, cfgLogger, lndServices, litdIntegrated, mainErrChan,
	)
	if err != nil {
		return fmt.Errorf("unable to generate server config: %w", err)
	}

	serverCfg.RPCConfig = &tapconfig.RPCConfig{
		NoMacaroons:  cfg.RpcConf.NoMacaroons,
		MacaroonPath: cfg.RpcConf.MacaroonPath,
	}

	srv.UpdateConfig(serverCfg)

	return nil
}

// proofActivationHeight returns the block height from which transition proofs
// must satisfy the activation rules on the configured network: the configured
// override, or else the height of the network, if it has one. A custom signet
// is not the default signet, so the height of the default signet doesn't
// apply to it.
func proofActivationHeight(cfg *Config) lfn.Option[uint32] {
	if cfg.ProofActivationHeight != 0 {
		return lfn.Some(cfg.ProofActivationHeight)
	}

	if isCustomSigNet(cfg) {
		return lfn.None[uint32]()
	}

	return proof.NetworkActivationHeight(cfg.ActiveNetParams.Name)
}

// isCustomSigNet returns true if the configured network is a signet with a
// challenge other than that of the default signet.
func isCustomSigNet(cfg *Config) bool {
	if cfg.ChainConf.Network != "signet" ||
		cfg.ChainConf.SigNetChallenge == "" {

		return false
	}

	challenge, err := hex.DecodeString(cfg.ChainConf.SigNetChallenge)
	defaultChallenge := chaincfg.DefaultSignetChallenge

	return err != nil || !bytes.Equal(challenge, defaultChallenge)
}

// splitTreeActivationHeight returns the split tree activation height that the
// daemon applies: the configured override, or else the height of its network.
// A custom signet has none.
func splitTreeActivationHeight(cfg *Config) lfn.Option[uint32] {
	if cfg.SplitTreeActivationHeight != 0 {
		return lfn.Some(cfg.SplitTreeActivationHeight)
	}

	if isCustomSigNet(cfg) {
		return lfn.None[uint32]()
	}

	return proof.NetworkSplitTreeActivationHeight(
		cfg.ActiveNetParams.Name,
	)
}
