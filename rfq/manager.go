package rfq

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/lightninglabs/lndclient"
	"github.com/lightninglabs/neutrino/cache/lru"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/rfqmath"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	"github.com/lightninglabs/taproot-assets/tapfeatures"
	"github.com/lightninglabs/taproot-assets/taprpc/rfqrpc"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnutils"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/lightningnetwork/lnd/zpay32"
)

const (
	// DefaultTimeout is the default timeout used for context operations.
	DefaultTimeout = 30 * time.Second

	// DefaultInvoiceExpiry is the default expiry time for asset invoices.
	// The current value corresponds to 5 minutes.
	DefaultInvoiceExpiry = time.Second * 300

	// CacheCleanupInterval is the interval at which local runtime caches
	// are cleaned up.
	CacheCleanupInterval = 30 * time.Second

	// scidCacheSize is the number of SCID-to-peer mappings kept in the
	// in-memory LRU cache used by LookUpScid.
	scidCacheSize = 5120
)

// ChannelLister is an interface that provides a list of channels that are
// available for routing.
type ChannelLister interface {
	// ListChannels returns a list of channels that are available for
	// routing.
	ListChannels(ctx context.Context, activeOnly, publicOnly bool,
		_ ...lndclient.ListChannelsOption) ([]lndclient.ChannelInfo,
		error)
}

// ScidAliasManager is an interface that can add short channel ID (SCID) aliases
// to the local SCID alias store.
type ScidAliasManager interface {
	// AddLocalAlias adds a database mapping from the passed alias to the
	// passed base SCID.
	AddLocalAlias(ctx context.Context, alias,
		baseScid lnwire.ShortChannelID) error

	// DeleteLocalAlias removes a mapping from the database and the
	// Manager's maps.
	DeleteLocalAlias(ctx context.Context, alias,
		baseScid lnwire.ShortChannelID) error

	// FetchBaseAlias finds the base channel ID for a given alias. This scid
	// will correspond to the real channel scid that is used to identify the
	// channel.
	FetchBaseAlias(ctx context.Context,
		alias lnwire.ShortChannelID) (lnwire.ShortChannelID, error)

	// LocalAliases returns every SCID in the local alias store: the
	// aliases of all channels and the base SCIDs they map to.
	LocalAliases(ctx context.Context) ([]lnwire.ShortChannelID, error)
}

type (
	// BuyAcceptMap is a map of buy accepts, keyed by the serialised SCID.
	BuyAcceptMap map[SerialisedScid]rfqmsg.BuyAccept

	// SellAcceptMap is a map of sell accepts, keyed by the serialised SCID.
	SellAcceptMap map[SerialisedScid]rfqmsg.SellAccept
)

// GroupLookup is an interface that helps us look up a group of an asset based
// on the asset ID.
type GroupLookup interface {
	// QueryAssetGroupByID fetches the group information of an asset, if it
	// belongs in a group.
	QueryAssetGroupByID(context.Context, asset.ID) (*asset.AssetGroup,
		error)
}

// ManagerCfg is a struct that holds the configuration parameters for the RFQ
// manager.
type ManagerCfg struct {
	// PeerMessenger is the peer messenger. This component provides the RFQ
	// manager with the ability to send and receive raw peer messages.
	PeerMessenger PeerMessenger

	// HtlcInterceptor is the HTLC interceptor. This component is used to
	// intercept and accept/reject HTLCs.
	HtlcInterceptor HtlcInterceptor

	// HtlcSubscriber is a subscriber that is used to retrieve live HTLC
	// event updates.
	HtlcSubscriber HtlcSubscriber

	// PriceOracle is the price oracle that the RFQ manager will use to
	// determine whether a quote is accepted or rejected.
	PriceOracle PriceOracle

	// PortfolioPilot is the portfolio pilot that will make financial
	// decisions based on RFQ requests. If nil, the built-in pilot is
	// used, which prices with PriceOracle.
	PortfolioPilot PortfolioPilot

	// ChannelLister is the channel lister that the RFQ manager will use to
	// determine the available channels for routing.
	ChannelLister ChannelLister

	// GroupLookup is an interface that helps us querry asset groups by
	// asset IDs.
	GroupLookup GroupLookup

	// AliasManager is the SCID alias manager. This component is injected
	// into the manager once lnd and tapd are hooked together.
	AliasManager ScidAliasManager

	// AuxChannelNegotiator is responsible for producing the extra tlv blob
	// that is encapsulated in the init and reestablish peer messages. This
	// helps us communicate custom feature bits with our peer.
	AuxChanNegotiator *tapfeatures.AuxChannelNegotiator

	// PolicyStore provides persistence for agreed RFQ policies.
	PolicyStore PolicyStore

	// ForwardStore provides persistence for forwarding events. This is
	// used for edge node accounting. If nil, forwarding event logging is
	// disabled.
	ForwardStore ForwardStore

	// AcceptPriceDeviationPpm is the price deviation in
	// parts per million that is accepted by the RFQ negotiator.
	//
	// Example: 50,000 ppm => price deviation is set to 5% .
	AcceptPriceDeviationPpm uint64

	// SkipQuoteAcceptVerify is a flag that, when set, will cause the
	// RFQ negotiator to skip verification on incoming quote accept
	// messages (this means that the price oracle will not be queried).
	SkipQuoteAcceptVerify bool

	// NoOpHTLCs is a boolean indicating whether the daemon configuration
	// wants us to produce NoOp HTLCs.
	NoOpHTLCs bool

	// SendPriceHint is a flag that, if set, will send a price hint to the
	// peer when requesting a quote.
	SendPriceHint bool

	// SendPeerId is a flag that, if set, will send the peer ID (public
	// key of the peer) to the price oracle when requesting a price rate.
	SendPeerId bool

	// ErrChan is the main error channel which will be used to report back
	// critical errors to the main server.
	ErrChan chan<- error
}

// cachedPeer is a thin wrapper around route.Vertex that implements the
// lru.CacheEntry interface for use in the SCID-to-peer LRU cache.
type cachedPeer struct {
	peer route.Vertex
}

// Size returns 1 because we limit the cache by the number of entries.
func (c *cachedPeer) Size() (uint64, error) {
	return 1, nil
}

// Manager is a struct that manages the request for quote (RFQ) system.
type Manager struct {
	startOnce sync.Once
	stopOnce  sync.Once

	// cfg holds the configuration parameters for the RFQ manager.
	cfg ManagerCfg

	// orderHandler is the RFQ order handler. This subsystem monitors HTLCs
	// (Hash Time Locked Contracts), determining acceptance or rejection
	// based on compliance with the terms of any associated quote.
	orderHandler *OrderHandler

	// streamHandler is the RFQ stream handler. This subsystem handles
	// incoming and outgoing peer RFQ stream messages.
	streamHandler *StreamHandler

	// negotiator is the RFQ quote negotiator. This subsystem determines
	// whether a quote is accepted or rejected.
	negotiator *Negotiator

	// incomingMessages is a channel which is populated with incoming
	// messages.
	incomingMessages chan rfqmsg.IncomingMsg

	// outgoingMessages is a channel which is populated with outgoing
	// messages. These are messages which are destined to be sent to peers.
	outgoingMessages chan rfqmsg.OutgoingMsg

	// acceptHtlcEvents is a channel which is populated with accept HTLCs
	// events.
	acceptHtlcEvents chan *AcceptHtlcEvent

	// scidCache is an LRU cache of SCID-to-peer mappings, used by
	// LookUpScid to avoid repeated DB queries for recently looked-up
	// SCIDs.
	scidCache *lru.Cache[rfqmsg.SerialisedScid, *cachedPeer]

	// groupKeyLookupCache is a map that helps us quickly perform an
	// in-memory look up of the group an asset belongs to. Since this
	// information is static and generated during minting, it is not
	// possible for an asset to change groups.
	groupKeyLookupCache lnutils.SyncMap[asset.ID, *btcec.PublicKey]

	// subscribers is a map of components that want to be notified on new
	// events, keyed by their subscription ID.
	subscribers lnutils.SyncMap[uint64, *fn.EventReceiver[fn.Event]]

	// subsystemErrChan is the error channel populated by subsystems.
	subsystemErrChan chan error

	// ContextGuard provides a wait group and main quit channel that can be
	// used to create guarded contexts.
	*fn.ContextGuard
}

// NewManager creates a new RFQ manager.
func NewManager(cfg ManagerCfg) (*Manager, error) {
	// Fall back to the built-in portfolio pilot if no external one is
	// configured, so that the manager always has a pilot to query.
	if cfg.PortfolioPilot == nil {
		portfolioPilot, err := newDefaultPortfolioPilot(
			cfg.PriceOracle, cfg.SendPeerId,
			cfg.AcceptPriceDeviationPpm,
		)
		if err != nil {
			return nil, err
		}

		cfg.PortfolioPilot = portfolioPilot
	}

	return &Manager{
		cfg: cfg,

		incomingMessages: make(chan rfqmsg.IncomingMsg),
		outgoingMessages: make(chan rfqmsg.OutgoingMsg),

		acceptHtlcEvents: make(chan *AcceptHtlcEvent),

		scidCache: lru.NewCache[
			rfqmsg.SerialisedScid, *cachedPeer,
		](scidCacheSize),

		subscribers: lnutils.SyncMap[
			uint64, *fn.EventReceiver[fn.Event]]{},

		subsystemErrChan: make(chan error, 10),

		ContextGuard: &fn.ContextGuard{
			DefaultTimeout: DefaultTimeout,
			Quit:           make(chan struct{}),
		},
	}, nil
}

// startSubsystems starts the RFQ subsystems.
func (m *Manager) startSubsystems(ctx context.Context) error {
	var err error

	// Initialise and start the order handler.
	m.orderHandler, err = NewOrderHandler(OrderHandlerCfg{
		CleanupInterval:   CacheCleanupInterval,
		HtlcInterceptor:   m.cfg.HtlcInterceptor,
		ChannelLister:     m.cfg.ChannelLister,
		HtlcSubscriber:    m.cfg.HtlcSubscriber,
		AliasManager:      m.cfg.AliasManager,
		AcceptHtlcEvents:  m.acceptHtlcEvents,
		SpecifierChecker:  m.AssetMatchesSpecifier,
		NoOpHTLCs:         m.cfg.NoOpHTLCs,
		AuxChanNegotiator: m.cfg.AuxChanNegotiator,
		ErrChan:           m.subsystemErrChan,
		PolicyStore:       m.cfg.PolicyStore,
		ForwardStore:      m.cfg.ForwardStore,
	})
	if err != nil {
		return fmt.Errorf("error initializing RFQ order handler: %w",
			err)
	}

	if err := m.orderHandler.Start(ctx); err != nil {
		return fmt.Errorf("unable to start RFQ order handler: %w", err)
	}

	// Initialise and start the peer message stream handler.
	m.streamHandler, err = NewStreamHandler(
		ctx, StreamHandlerCfg{
			PeerMessenger:    m.cfg.PeerMessenger,
			IncomingMessages: m.incomingMessages,
		},
	)
	if err != nil {
		return fmt.Errorf("error initializing RFQ subsystem service: "+
			"peer message stream handler: %w", err)
	}

	if err := m.streamHandler.Start(); err != nil {
		return fmt.Errorf("unable to start RFQ subsystem service: "+
			"peer message stream handler: %w", err)
	}

	// Initialise and start the quote negotiator.
	m.negotiator, err = NewNegotiator(NegotiatorCfg{
		PriceOracle:             m.cfg.PriceOracle,
		PortfolioPilot:          m.cfg.PortfolioPilot,
		fetchChannel:            m.FetchChannel,
		OutgoingMessages:        m.outgoingMessages,
		AcceptPriceDeviationPpm: m.cfg.AcceptPriceDeviationPpm,
		SkipQuoteAcceptVerify:   m.cfg.SkipQuoteAcceptVerify,
		SendPriceHint:           m.cfg.SendPriceHint,
		SendPeerId:              m.cfg.SendPeerId,
		ErrChan:                 m.subsystemErrChan,
	})
	if err != nil {
		return fmt.Errorf("error initializing RFQ negotiator: %w",
			err)
	}

	if err := m.negotiator.Start(); err != nil {
		return fmt.Errorf("unable to start RFQ negotiator: %w", err)
	}

	return err
}

// handleError logs an error and sends it to the main server error channel if
// it is a critical error.
func (m *Manager) handleError(err error) {
	log.Errorf("Error in RFQ manager: %v", err)

	// If the error is a critical error, send it to the main server error
	// channel, which will cause the daemon to shut down.
	if fn.ErrorAs[*fn.CriticalError](err) {
		m.cfg.ErrChan <- err
	}
}

// Start attempts to start a new RFQ manager.
func (m *Manager) Start() error {
	var startErr error
	m.startOnce.Do(func() {
		ctx, cancel := m.WithCtxQuitNoTimeout()

		log.Info("Initializing RFQ subsystems")
		err := m.startSubsystems(ctx)
		if err != nil {
			startErr = err
			return
		}

		// Start the manager's main event loop in a separate goroutine.
		m.Wg.Add(1)
		go func() {
			defer func() {
				m.Wg.Done()

				// Attempt to stop all subsystems if the main
				// event loop exits.
				err = m.stopSubsystems()
				if err != nil {
					log.Errorf("Error stopping RFQ "+
						"subsystems: %v", err)
				}

				// The context can now be cancelled as all
				// dependant components have been stopped.
				cancel()
			}()

			log.Info("Starting RFQ manager main event loop")
			m.mainEventLoop(ctx)
		}()
	})
	return startErr
}

// Stop attempts to stop the RFQ manager.
func (m *Manager) Stop() error {
	var stopErr error

	m.stopOnce.Do(func() {
		log.Info("Stopping RFQ system")
		stopErr = m.stopSubsystems()

		// Stop the main event loop.
		close(m.Quit)
	})

	return stopErr
}

// stopSubsystems stops the RFQ subsystems.
func (m *Manager) stopSubsystems() error {
	// Stop the RFQ order handler.
	err := m.orderHandler.Stop()
	if err != nil {
		return fmt.Errorf("error stopping RFQ order handler: %w", err)
	}

	// Stop the RFQ stream handler.
	err = m.streamHandler.Stop()
	if err != nil {
		return fmt.Errorf("error stopping RFQ stream handler: %w", err)
	}

	// Stop the RFQ quote negotiator.
	err = m.negotiator.Stop()
	if err != nil {
		return fmt.Errorf("error stopping RFQ quote negotiator: %w",
			err)
	}

	if m.cfg.PortfolioPilot != nil {
		if err := m.cfg.PortfolioPilot.Close(); err != nil {
			return fmt.Errorf("error closing portfolio pilot: %w",
				err)
		}
	}

	return nil
}

// handleIncomingMessage handles an incoming message. These are messages that
// have been received from a peer.
func (m *Manager) handleIncomingMessage(ctx context.Context,
	incomingMsg rfqmsg.IncomingMsg) error {

	// Perform type specific handling of the incoming message.
	switch msg := incomingMsg.(type) {
	case *rfqmsg.BuyRequest:
		err := m.negotiator.HandleIncomingQuoteRequest(ctx, msg)
		if err != nil {
			return fmt.Errorf("error handling incoming buy "+
				"request: %w", err)
		}

	case *rfqmsg.BuyAccept:
		finaliseCallback := func(msg rfqmsg.BuyAccept,
			invalidQuoteEvent fn.Option[InvalidQuoteRespEvent]) {

			// If the quote is invalid, notify subscribers of the
			// invalid quote event and return.
			invalidQuoteEvent.WhenSome(
				func(event InvalidQuoteRespEvent) {
					m.publishSubscriberEvent(&event)
				},
			)

			if invalidQuoteEvent.IsSome() {
				return
			}

			// Since we're going to buy assets from our peer, we
			// need to make sure we can identify the incoming asset
			// payment by the SCID alias through which it comes in
			// and compare it to the one in the invoice. If the
			// alias cannot be registered, the quote is unusable,
			// so we fail it before persisting anything.
			err := m.addScidAlias(
				ctx, uint64(msg.ShortChannelId()),
				msg.Request.AssetSpecifier, msg.Peer,
			)
			if err != nil {
				// Notify subscribers (such as a waiting
				// AddAssetBuyOrder RPC call) that the quote is
				// unusable, so that the caller fails fast
				// instead of timing out.
				event := NewInvalidQuoteRespEvent(
					&msg, ScidAliasErrQuoteRespStatus,
				)
				m.publishSubscriberEvent(event)

				m.handleError(
					fmt.Errorf("error adding local alias: "+
						"%w", err),
				)
				return
			}

			// The quote request has been accepted. Persist to
			// DB first so that on restart the quote is not
			// silently lost.
			scid := msg.ShortChannelId()
			pStore := m.cfg.PolicyStore
			storeErr := pStore.StorePeerAcceptedBuyQuote(
				ctx, msg,
			)
			if storeErr != nil {
				m.handleError(fmt.Errorf("failed to "+
					"persist peer buy quote for "+
					"SCID %d: %w", scid, storeErr))

				return
			}

			// DB write succeeded; populate the in-memory
			// cache.
			m.orderHandler.peerBuyQuotes.Store(scid, msg)

			// Notify subscribers of the incoming peer accepted
			// asset buy quote.
			event := NewPeerAcceptedBuyQuoteEvent(&msg)
			m.publishSubscriberEvent(event)
		}

		m.negotiator.HandleIncomingBuyAccept(
			ctx, *msg, finaliseCallback,
		)

	case *rfqmsg.SellRequest:
		err := m.negotiator.HandleIncomingQuoteRequest(ctx, msg)
		if err != nil {
			return fmt.Errorf("error handling incoming sell "+
				"request: %w", err)
		}

	case *rfqmsg.SellAccept:
		finaliseCallback := func(msg rfqmsg.SellAccept,
			invalidQuoteEvent fn.Option[InvalidQuoteRespEvent]) {

			// If the quote is invalid, notify subscribers of the
			// invalid quote event and return.
			invalidQuoteEvent.WhenSome(
				func(event InvalidQuoteRespEvent) {
					m.publishSubscriberEvent(&event)
				},
			)

			if invalidQuoteEvent.IsSome() {
				return
			}

			// The quote request has been accepted. Persist to
			// DB first so that on restart the quote is not
			// silently lost.
			scid := msg.ShortChannelId()
			pStore := m.cfg.PolicyStore
			storeErr := pStore.StorePeerAcceptedSellQuote(
				ctx, msg,
			)
			if storeErr != nil {
				m.handleError(fmt.Errorf("failed to "+
					"persist peer sell quote "+
					"for SCID %d: %w", scid,
					storeErr))

				return
			}

			// DB write succeeded; populate the in-memory
			// cache.
			m.orderHandler.peerSellQuotes.Store(scid, msg)

			// Notify subscribers of the incoming peer accepted
			// asset sell quote.
			event := NewPeerAcceptedSellQuoteEvent(&msg)
			m.publishSubscriberEvent(event)
		}

		m.negotiator.HandleIncomingSellAccept(
			ctx, *msg, finaliseCallback,
		)

	case *rfqmsg.Reject:
		// The quote request has been rejected. Notify subscribers of
		// the rejection.
		event := NewIncomingRejectQuoteEvent(msg)
		m.publishSubscriberEvent(event)

	default:
		return fmt.Errorf("unhandled incoming message type: %T", msg)
	}

	return nil
}

// handleOutgoingMessage handles an outgoing message. Outgoing messages are
// messages that will be sent to a peer.
func (m *Manager) handleOutgoingMessage(ctx context.Context,
	outgoingMsg rfqmsg.OutgoingMsg) error {

	// Perform type specific handling of the outgoing message.
	switch msg := outgoingMsg.(type) {
	case *rfqmsg.BuyAccept:
		// A peer sent us an asset buy quote request in an attempt to
		// buy an asset from us. Having accepted the request, but before
		// we inform our peer of our decision, we inform the order
		// handler that we are willing to sell the asset subject to a
		// sale policy.
		err := m.orderHandler.RegisterAssetSalePolicy(ctx, *msg)
		if err != nil {
			m.rejectQuote(
				ctx, msg.Peer, msg.ID,
				"failed to register asset sale policy",
			)

			return fmt.Errorf("registering asset sale "+
				"policy: %w", err)
		}

		// Since our peer is going to buy assets from us, we need to
		// make sure we can identify the forwarded asset payment by the
		// outgoing SCID alias within the onion packet. The alias is
		// registered after the sale policy on purpose: expired
		// policies are swept together with their alias, whereas an
		// alias registered without a policy would never be cleaned up.
		err = m.addScidAlias(
			ctx, uint64(msg.ShortChannelId()),
			msg.Request.AssetSpecifier, msg.Peer,
		)
		if err != nil {
			m.rejectQuote(
				ctx, msg.Peer, msg.ID,
				"failed to register SCID alias",
			)

			return fmt.Errorf("error adding local alias: %w", err)
		}

	case *rfqmsg.SellAccept:
		// A peer sent us an asset sell quote request in an attempt to
		// sell an asset to us. Having accepted the request, but before
		// we inform our peer of our decision, we inform the order
		// handler that we are willing to buy the asset subject to a
		// purchase policy.
		//
		// Note that unlike the buy accept case, no SCID alias is
		// registered here: purchase policies match HTLCs on the RFQ ID
		// in their custom records, not on an SCID alias.
		err := m.orderHandler.RegisterAssetPurchasePolicy(ctx, *msg)
		if err != nil {
			m.rejectQuote(
				ctx, msg.Peer, msg.ID,
				"failed to register asset purchase policy",
			)

			return fmt.Errorf("registering asset purchase "+
				"policy: %w", err)
		}
	}

	// Send the outgoing message to the peer.
	err := m.streamHandler.HandleOutgoingMessage(ctx, outgoingMsg)
	if err != nil {
		return fmt.Errorf("error sending outgoing message to stream "+
			"handler: %w", err)
	}

	return nil
}

// rejectQuote informs a peer that a quote we had already accepted cannot be
// honoured after all, so that the peer treats the session as terminated
// instead of waiting out its own timeout for a response that never arrives.
//
// The reject is handed to the stream handler directly rather than being
// enqueued on the outgoing message channel: that channel is unbuffered and
// drained by the very goroutine that calls this method, so enqueueing here
// would deadlock.
func (m *Manager) rejectQuote(ctx context.Context, peer route.Vertex,
	id rfqmsg.ID, reason string) {

	reject := rfqmsg.NewReject(peer, id, rfqmsg.NewRejectErr(reason))

	err := m.streamHandler.HandleOutgoingMessage(ctx, reject)
	if err != nil {
		log.Errorf("Error sending quote reject message: %v", err)
	}
}

// isNoMatchingChannelErr reports whether err indicates that FetchChannel
// found no channels matching an asset specifier, as opposed to a failure to
// list or evaluate channels.
func isNoMatchingChannelErr(err error) bool {
	return strings.Contains(
		err.Error(), "no asset channel balance found for",
	) || strings.Contains(err.Error(), "no asset channels found for")
}

// addScidAlias adds a SCID alias to the alias manager.
func (m *Manager) addScidAlias(ctx context.Context, scidAlias uint64,
	assetSpecifier asset.Specifier, peer route.Vertex) error {

	peerChans, err := m.FetchChannel(
		ctx, assetSpecifier, &peer, NoIntention,
	)
	if err != nil && !isNoMatchingChannelErr(err) {
		return err
	}

	// Only channels for which lnd already holds at least one alias
	// mapping can serve as the base of a new alias: this is precisely
	// what lnd's XAddLocalChanAliases validates against, and covers both
	// option_scid_alias and zero-conf channels. A channel without a real
	// channel ID cannot serve as a base either.
	aliasCapable := func(c TapChannel) bool {
		return c.ChannelInfo.ChannelID != 0 &&
			len(c.ChannelInfo.AliasScids) > 0
	}
	baseChans := fn.Filter(peerChans[peer], aliasCapable)

	// As a fallback, if we didn't find any channels matching the
	// specifier with the peer, let's pick any alias-capable channel that
	// is available with this peer. This is okay, because non-strict
	// forwarding will ask each channel if the bandwidth matches the
	// provided specifier. Note that if matching asset channels exist but
	// none of them is alias-capable, we deliberately do not widen the
	// search: the alias would silently map onto a channel that cannot
	// carry the asset.
	if len(peerChans[peer]) == 0 {
		peerChans, err = m.FetchChannel(
			ctx, asset.Specifier{}, &peer, NoIntention,
		)
		if err != nil {
			return fmt.Errorf("fallback channel lookup for %s: %w",
				&assetSpecifier, err)
		}

		baseChans = fn.Filter(peerChans[peer], aliasCapable)
	}

	if len(baseChans) == 0 {
		return fmt.Errorf("cannot add scid alias with peer=%v, no "+
			"scid-alias-capable channels found for %s", peer,
			&assetSpecifier)
	}

	baseSCID := baseChans[0].ChannelInfo.ChannelID

	// At this point, if the base SCID is still not found, we return an
	// error. We can't map the SCID alias to a base SCID.
	if baseSCID == 0 {
		return fmt.Errorf("add alias: base SCID not found for %s",
			&assetSpecifier)
	}

	log.Debugf("Adding SCID alias %d for base SCID %d", scidAlias, baseSCID)

	err = m.cfg.AliasManager.AddLocalAlias(
		ctx, lnwire.NewShortChanIDFromInt(scidAlias),
		lnwire.NewShortChanIDFromInt(baseSCID),
	)
	if err != nil {
		return fmt.Errorf("add alias: error adding SCID alias to "+
			"lnd alias manager: %w", err)
	}

	return nil
}

// mainEventLoop is the main event loop of the RFQ manager.
func (m *Manager) mainEventLoop(ctx context.Context) {
	for {
		select {
		// Handle incoming message.
		case incomingMsg := <-m.incomingMessages:
			log.Debugf("Manager handling incoming message: %s",
				incomingMsg)

			err := m.handleIncomingMessage(ctx, incomingMsg)
			if err != nil {
				m.handleError(
					fmt.Errorf("failed to handle "+
						"incoming message: %w", err),
				)
			}

		// Handle outgoing message.
		case outgoingMsg := <-m.outgoingMessages:
			log.Debugf("Manager handling outgoing message: %s",
				outgoingMsg)

			err := m.handleOutgoingMessage(ctx, outgoingMsg)
			if err != nil {
				m.handleError(
					fmt.Errorf("failed to handle outgoing "+
						"message: %w", err),
				)
			}

		case acceptHtlcEvent := <-m.acceptHtlcEvents:
			// Handle a HTLC accept event. Notify any subscribers.
			m.publishSubscriberEvent(acceptHtlcEvent)

		// Handle subsystem errors.
		case err := <-m.subsystemErrChan:
			// Report the subsystem error to the main server, in
			// case the root cause is a critical error.
			m.handleError(
				fmt.Errorf("encountered RFQ subsystem error "+
					"in main event loop: %w", err),
			)

		case <-m.Quit:
			log.Debug("Manager main event loop has received the " +
				"shutdown signal")
			return
		}
	}
}

// UpsertAssetSellOffer upserts an asset sell offer for management by the RFQ
// system. If the offer already exists for the given asset, it will be updated.
func (m *Manager) UpsertAssetSellOffer(offer SellOffer) error {
	// Store the asset sell offer in the negotiator.
	err := m.negotiator.UpsertAssetSellOffer(offer)
	if err != nil {
		return fmt.Errorf("error registering asset sell offer: %w", err)
	}

	return nil
}

// RemoveAssetSellOffer removes an asset sell offer from the RFQ manager.
func (m *Manager) RemoveAssetSellOffer(assetID *asset.ID,
	assetGroupKey *btcec.PublicKey) error {

	// Remove the asset sell offer from the negotiator.
	err := m.negotiator.RemoveAssetSellOffer(assetID, assetGroupKey)
	if err != nil {
		return fmt.Errorf("error removing asset sell offer: %w", err)
	}

	return nil
}

// UpsertAssetBuyOffer upserts an asset buy offer for management by the RFQ
// system. If the offer already exists for the given asset, it will be updated.
func (m *Manager) UpsertAssetBuyOffer(offer BuyOffer) error {
	// Store the asset buy offer in the negotiator.
	err := m.negotiator.UpsertAssetBuyOffer(offer)
	if err != nil {
		return fmt.Errorf("error registering asset buy offer: %w", err)
	}

	return nil
}

// UpsertAssetBuyOrder upserts an asset buy order for management.
func (m *Manager) UpsertAssetBuyOrder(ctx context.Context,
	order BuyOrder) (rfqmsg.ID, error) {

	// For now, a peer must be specified.
	//
	// TODO(ffranr): Add support for peerless buy orders. The negotiator
	//  should be able to determine the optimal peer.
	if order.Peer.IsNone() {
		return rfqmsg.ID{}, fmt.Errorf("buy order peer must be " +
			"specified")
	}

	// Request a quote from a peer via the negotiator.
	id, err := m.negotiator.HandleOutgoingBuyOrder(ctx, order)
	if err != nil {
		return rfqmsg.ID{}, fmt.Errorf("error registering asset buy "+
			"order: %w", err)
	}

	return id, nil
}

// UpsertAssetSellOrder upserts an asset sell order for management.
func (m *Manager) UpsertAssetSellOrder(ctx context.Context,
	order SellOrder) (rfqmsg.ID, error) {

	// For now, a peer must be specified.
	//
	// TODO(ffranr): Add support for peerless sell orders. The negotiator
	//  should be able to determine the optimal peer.
	if order.Peer.IsNone() {
		return rfqmsg.ID{}, fmt.Errorf("sell order peer must be " +
			"specified")
	}

	// Pass the asset sell order to the negotiator which will generate sell
	// request messages to send to peers.
	return m.negotiator.HandleOutgoingSellOrder(ctx, order)
}

// PeerAcceptedBuyQuotes returns buy quotes that were requested by our node and
// have been accepted by our peers. These quotes are exclusively available to
// our node for the acquisition of assets.
func (m *Manager) PeerAcceptedBuyQuotes() BuyAcceptMap {
	// Returning the map directly is not thread safe. We will therefore
	// create a copy.
	buyQuotesCopy := make(map[SerialisedScid]rfqmsg.BuyAccept)
	m.orderHandler.peerBuyQuotes.ForEach(
		func(scid SerialisedScid, accept rfqmsg.BuyAccept) error {
			if time.Now().After(accept.AssetRate.Expiry) {
				m.orderHandler.peerBuyQuotes.Delete(scid)
				return nil
			}

			buyQuotesCopy[scid] = accept
			return nil
		},
	)

	return buyQuotesCopy
}

// LookUpScid resolves the peer associated with a given SCID for peer-accepted
// buy quotes (i.e. quotes where our node requested to buy assets and the peer
// accepted). It checks (in order): the active in-memory peerBuyQuotes map, the
// LRU cache, and finally the database (filtered to peer-accepted buy policies
// only). Results from the DB are cached in the LRU for future lookups.
//
// This method is safe for concurrent use. Each tier is individually
// thread-safe, and the composition is correct because SCID-to-peer mappings
// are immutable once created — a given SCID always resolves to the same peer.
// Concurrent misses that fall through to the DB will produce identical results,
// making the subsequent cache Put idempotent.
func (m *Manager) LookUpScid(scid uint64) (route.Vertex, error) {
	serialised := rfqmsg.SerialisedScid(scid)

	// 1. Check active in-memory peer buy quotes.
	quote, ok := m.orderHandler.peerBuyQuotes.Load(serialised)
	if ok {
		log.Debugf("LookUpScid(%d): resolved from active map, "+
			"peer=%x", scid, quote.Peer[:])
		return quote.Peer, nil
	}

	// 2. Check the LRU cache.
	cached, err := m.scidCache.Get(serialised)
	if err == nil {
		log.Debugf("LookUpScid(%d): resolved from LRU cache, "+
			"peer=%x", scid, cached.peer[:])
		return cached.peer, nil
	}

	// 3. Fall back to a DB query.
	ctx, cancel := m.WithCtxQuit()
	defer cancel()

	peer, err := m.cfg.PolicyStore.LookUpScid(ctx, scid)
	if err != nil {
		log.Debugf("LookUpScid(%d): not found in any tier", scid)
		return route.Vertex{}, fmt.Errorf("no peer found for RFQ "+
			"SCID %d: %w", scid, err)
	}

	// Cache the result for future lookups.
	_, _ = m.scidCache.Put(serialised, &cachedPeer{peer: peer})

	log.Debugf("LookUpScid(%d): resolved from DB (now cached), "+
		"peer=%x", scid, peer[:])

	return peer, nil
}

// PeerAcceptedSellQuotes returns sell quotes that were requested by our node
// and have been accepted by our peers. These quotes are exclusively available
// to our node for the sale of assets.
func (m *Manager) PeerAcceptedSellQuotes() SellAcceptMap {
	// Returning the map directly is not thread safe. We will therefore
	// create a copy.
	sellQuotesCopy := make(map[SerialisedScid]rfqmsg.SellAccept)
	m.orderHandler.peerSellQuotes.ForEach(
		func(scid SerialisedScid, accept rfqmsg.SellAccept) error {
			if time.Now().After(accept.AssetRate.Expiry) {
				m.orderHandler.peerSellQuotes.Delete(scid)
				return nil
			}

			sellQuotesCopy[scid] = accept
			return nil
		},
	)

	return sellQuotesCopy
}

// LocalAcceptedBuyQuotes returns buy quotes that were accepted by our node and
// have been requested by our peers. These quotes are exclusively available to
// our node for the acquisition of assets.
func (m *Manager) LocalAcceptedBuyQuotes() BuyAcceptMap {
	// Returning the map directly is not thread safe. We will therefore
	// create a copy.
	buyQuotesCopy := make(map[SerialisedScid]rfqmsg.BuyAccept)
	m.orderHandler.localBuyQuotes.ForEach(
		func(scid SerialisedScid, accept rfqmsg.BuyAccept) error {
			if time.Now().After(accept.AssetRate.Expiry) {
				m.orderHandler.localBuyQuotes.Delete(scid)
				return nil
			}

			buyQuotesCopy[scid] = accept
			return nil
		},
	)

	return buyQuotesCopy
}

// LocalAcceptedSellQuotes returns sell quotes that were accepted by our node
// and have been requested by our peers. These quotes are exclusively available
// to our node for the sale of assets.
func (m *Manager) LocalAcceptedSellQuotes() SellAcceptMap {
	// Returning the map directly is not thread safe. We will therefore
	// create a copy.
	sellQuotesCopy := make(map[SerialisedScid]rfqmsg.SellAccept)
	m.orderHandler.localSellQuotes.ForEach(
		func(scid SerialisedScid, accept rfqmsg.SellAccept) error {
			if time.Now().After(accept.AssetRate.Expiry) {
				m.orderHandler.localSellQuotes.Delete(scid)
				return nil
			}

			sellQuotesCopy[scid] = accept
			return nil
		},
	)

	return sellQuotesCopy
}

// RegisterSubscriber adds a new subscriber to the set of subscribers that will
// be notified of any new events that are broadcast.
//
// TODO(ffranr): Add support for delivering existing events to new subscribers.
func (m *Manager) RegisterSubscriber(
	receiver *fn.EventReceiver[fn.Event],
	deliverExisting bool, deliverFrom uint64) error {

	m.subscribers.Store(receiver.ID(), receiver)
	return nil
}

// RemoveSubscriber removes a subscriber from the set of subscribers that will
// be notified of any new events that are broadcast.
func (m *Manager) RemoveSubscriber(
	subscriber *fn.EventReceiver[fn.Event]) error {

	_, ok := m.subscribers.Load(subscriber.ID())
	if !ok {
		return fmt.Errorf("subscriber with ID %d not found",
			subscriber.ID())
	}

	subscriber.Stop()
	m.subscribers.Delete(subscriber.ID())

	return nil
}

// getAssetGroupKey retrieves the group key of an asset based on its ID.
func (m *Manager) getAssetGroupKey(ctx context.Context,
	id asset.ID) (fn.Option[btcec.PublicKey], error) {

	// First, see if we have already queried our DB for this ID.
	v, ok := m.groupKeyLookupCache.Load(id)
	if ok {
		return fn.Some(*v), nil
	}

	// Perform the DB query.
	group, err := m.cfg.GroupLookup.QueryAssetGroupByID(ctx, id)
	if err != nil {
		if errors.Is(err, address.ErrAssetGroupUnknown) {
			return fn.None[btcec.PublicKey](), nil
		}

		return fn.None[btcec.PublicKey](), err
	}

	// If the asset does not belong to a group, return early with no error
	// or response.
	if group == nil || group.GroupKey == nil {
		return fn.None[btcec.PublicKey](), nil
	}

	// Store the result for future calls.
	m.groupKeyLookupCache.Store(id, &group.GroupPubKey)

	return fn.Some(group.GroupPubKey), nil
}

// AssetMatchesSpecifier checks if the provided asset satisfies the provided
// specifier. If the specifier includes a group key, we will check if the asset
// belongs to that group.
func (m *Manager) AssetMatchesSpecifier(ctx context.Context,
	specifier asset.Specifier, id asset.ID) (bool, error) {

	switch {
	case specifier.HasGroupPubKey():
		specifierGK := specifier.UnwrapGroupKeyToPtr()

		// Let's directly check if the ID is equal to the X coordinate
		// of the group key. This is used by the sender to indicate that
		// any asset that belongs to this group may be used.
		groupKeyX := schnorr.SerializePubKey(specifierGK)
		if asset.ID(groupKeyX) == id {
			return true, nil
		}

		// Now let's make an actual query to find this assetID's group,
		// if it exists.
		group, err := m.getAssetGroupKey(ctx, id)
		if err != nil {
			return false, err
		}

		if group.IsNone() {
			return false, nil
		}

		return group.UnwrapToPtr().IsEqual(specifierGK), nil

	case specifier.HasId():
		specifierID := specifier.UnwrapIdToPtr()

		return *specifierID == id, nil

	default:
		return false, fmt.Errorf("specifier is empty")
	}
}

// GetPriceDeviationPpm returns the configured price deviation in ppm that is
// used in rfq negotiations.
func (m *Manager) GetPriceDeviationPpm() uint64 {
	return m.cfg.AcceptPriceDeviationPpm
}

// QueryAssetRates queries the active portfolio pilot, either the built-in or
// an external one, for an asset rate.
func (m *Manager) QueryAssetRates(ctx context.Context,
	query AssetRateQuery) (rfqmsg.AssetRate, error) {

	return m.cfg.PortfolioPilot.QueryAssetRates(ctx, query)
}

// ChannelMatchesFully checks a channel's assets against an asset specifier. If
// the specifier is an asset ID, then all asset UTXOs must be of that specific
// ID, if the specifier is a group key, then all assets in the channel must
// belong to that group.
func (m *Manager) ChannelMatchesFully(ctx context.Context,
	jsonChannel rfqmsg.JsonAssetChannel, specifier asset.Specifier) (bool,
	error) {

	fundingAssets := jsonChannel.FundingAssets
	for _, chanAsset := range fundingAssets {
		gen := chanAsset.AssetGenesis
		assetIDBytes, err := hex.DecodeString(gen.AssetID)
		if err != nil {
			return false, fmt.Errorf("error decoding asset ID: %w",
				err)
		}

		var assetID asset.ID
		copy(assetID[:], assetIDBytes)

		match, err := m.AssetMatchesSpecifier(ctx, specifier, assetID)
		if err != nil {
			return false, err
		}

		if !match {
			return false, err
		}
	}

	return true, nil
}

// TapChannel is a helper struct that combines the information of an asset
// specifier that is satisfied by a channel with the channels' general
// information.
type TapChannel struct {
	// Specifier is the asset Specifier that is satisfied by this channels'
	// assets.
	Specifier asset.Specifier

	// ChannelInfo is the information about the channel the asset is
	// committed to.
	ChannelInfo lndclient.ChannelInfo

	// AssetInfo contains the asset related info of the channel.
	AssetInfo rfqmsg.JsonAssetChannel
}

// PeerChanMap is a structure that maps peers to channels. This is used for
// filtering asset channels against an asset specifier.
type PeerChanMap map[route.Vertex][]TapChannel

// ComputeChannelAssetBalance computes the total local and remote balance for
// each asset channel that matches the provided asset specifier.
func (m *Manager) ComputeChannelAssetBalance(ctx context.Context,
	activeChannels []lndclient.ChannelInfo,
	specifier asset.Specifier) (PeerChanMap, bool, error) {

	var (
		peerChanMap              = make(PeerChanMap)
		haveGroupedAssetChannels bool
	)
	for chanIdx := range activeChannels {
		var (
			pass      bool
			assetData rfqmsg.JsonAssetChannel
		)

		openChan := activeChannels[chanIdx]

		// If there specifier is empty, we skip all asset balance
		// related checks.
		if specifier.IsSome() {
			if len(openChan.CustomChannelData) == 0 {
				continue
			}

			err := json.Unmarshal(
				openChan.CustomChannelData, &assetData,
			)
			if err != nil {
				return nil, false, fmt.Errorf("unable to "+
					"unmarshal asset data: %w", err)
			}

			if len(assetData.GroupKey) > 0 {
				haveGroupedAssetChannels = true
			}

			// Check if the assets of this channel match the
			// provided specifier.
			pass, err = m.ChannelMatchesFully(
				ctx, assetData, specifier,
			)
			if err != nil {
				return nil, false, err
			}
		}

		// We also append the channel in the case where the specifier is
		// empty. This means that the caller doesn't really care about
		// the type of balance.
		if pass || !specifier.IsSome() {
			peerChanMap[openChan.PubKeyBytes] = append(
				peerChanMap[openChan.PubKeyBytes],
				TapChannel{
					Specifier:   specifier,
					ChannelInfo: openChan,
					AssetInfo:   assetData,
				},
			)
		}
	}

	return peerChanMap, haveGroupedAssetChannels, nil
}

// ChanIntention defines the intention of calling rfqChannel. This helps with
// returning the channel that is most suitable for what we want to do.
type ChanIntention uint8

const (
	// NoIntention defines the absence of any intention, signalling that we
	// don't really care which channel is returned.
	NoIntention ChanIntention = iota

	// SendIntention defines the intention to send over an asset channel.
	SendIntention

	// ReceiveIntention defines the intention to receive over an asset
	// channel.
	ReceiveIntention
)

// FetchChannel returns the channel to use for RFQ operations. It returns a map
// of peers and their eligible channels. If a peerPubKey is specified then the
// map will only contain one entry for that peer.
func (m *Manager) FetchChannel(ctx context.Context, specifier asset.Specifier,
	peerPubKey *route.Vertex,
	intention ChanIntention) (PeerChanMap, error) {

	activeChannels, err := m.cfg.ChannelLister.ListChannels(
		ctx, true, false,
	)
	if err != nil {
		return nil, err
	}

	balancesMap, haveGroupChans, err := m.ComputeChannelAssetBalance(
		ctx, activeChannels, specifier,
	)
	if err != nil {
		return nil, fmt.Errorf("error computing available asset "+
			"channel balance: %w", err)
	}

	// If the user uses the asset ID to specify what asset to use, that will
	// not work for asset channels that have multiple UTXOs of grouped
	// assets. The result wouldn't be deterministic anyway (meaning, it's
	// not guaranteed that a specific asset ID is moved within a channel
	// when an HTLC is sent, the allocation logic decides which actual UTXO
	// is used). So we tell the user to use the group key instead, at least
	// for channels that have multiple UTXOs of grouped assets.
	if specifier.HasId() && len(balancesMap) == 0 && haveGroupChans {
		return nil, fmt.Errorf("no compatible asset channel found for "+
			"%s, make sure to use group key for grouped asset "+
			"channels", &specifier)
	}

	if len(balancesMap) == 0 {
		return nil, fmt.Errorf("no asset channel balance found for %s",
			&specifier)
	}

	switch intention {
	case SendIntention:
		// When sending we care about the volume of our local balances,
		// so we sort by local balances in descending order.
		for k, v := range balancesMap {
			sort.Slice(v, func(i, j int) bool {
				return v[i].AssetInfo.LocalBalance >
					v[j].AssetInfo.LocalBalance
			})

			balancesMap[k] = v
		}
	case ReceiveIntention:
		// When sending we care about the volume of the remote balances,
		// so we sort by remote balances in descending order.
		for k, v := range balancesMap {
			sort.Slice(v, func(i, j int) bool {
				return v[i].AssetInfo.RemoteBalance >
					v[j].AssetInfo.RemoteBalance
			})

			balancesMap[k] = v
		}
	case NoIntention:
		// We don't care about sending or receiving, this means that
		// the method was called as a dry check. Do nothing.
	}

	// If a peer public key was specified, we always want to use that to
	// filter the asset channels.
	if peerPubKey != nil {
		_, ok := balancesMap[*peerPubKey]
		if !ok {
			return nil, fmt.Errorf("no asset channels found for "+
				"%s and peer=%s", &specifier, peerPubKey)
		}

		filteredRes := make(PeerChanMap)
		filteredRes[*peerPubKey] = balancesMap[*peerPubKey]

		balancesMap = filteredRes
	}

	return balancesMap, nil
}

// InboundPolicyFetcher is a helper that fetches the inbound policy of a channel
// based on its chanID.
type InboundPolicyFetcher func(ctx context.Context, chanID uint64,
	remotePubStr string) (*lnrpc.RoutingPolicy, error)

// RfqToHopHint creates the hop hint representation which encapsulates certain
// quote information along with some other data required by the payment to
// succeed.
// Depending on whether the hold flag is set, we either return the lnrpc version
// of a hop hint or the zpay32 version. This is because we use the lndclient
// wrapper for hold invoices while we use the raw lnrpc endpoint for simple
// invoices.
func (m *Manager) RfqToHopHint(ctx context.Context,
	policyFetcher InboundPolicyFetcher, channelID uint64,
	peerPubKey route.Vertex, quote *rfqrpc.PeerAcceptedBuyQuote,
	hold bool) (*zpay32.HopHint, error) {

	inboundPolicy, err := policyFetcher(ctx, channelID, peerPubKey.String())
	if err != nil {
		return nil, fmt.Errorf("unable to get inbound channel "+
			"policy for channel with ID %d: %w", channelID, err)
	}

	// The peer's policy is only known once its channel update has reached
	// us, which can trail the opening of the channel.
	if inboundPolicy == nil {
		return nil, fmt.Errorf("inbound channel policy for channel "+
			"with ID %d not known yet", channelID)
	}

	peerPub, err := btcec.ParsePubKey(peerPubKey[:])
	if err != nil {
		return nil, fmt.Errorf("error parsing peer "+
			"pubkey: %w", err)
	}
	hopHint := &zpay32.HopHint{
		NodeID:      peerPub,
		ChannelID:   quote.Scid,
		FeeBaseMSat: uint32(inboundPolicy.FeeBaseMsat),
		FeeProportionalMillionths: uint32(
			inboundPolicy.FeeRateMilliMsat,
		),
		CLTVExpiryDelta: uint16(
			inboundPolicy.TimeLockDelta,
		),
	}

	return hopHint, nil
}

// Zpay32HopHintToLnrpc converts a zpay32 hop hint to the lnrpc representation.
func Zpay32HopHintToLnrpc(h *zpay32.HopHint) *lnrpc.HopHint {
	return &lnrpc.HopHint{
		NodeId: fmt.Sprintf(
			"%x", h.NodeID.SerializeCompressed(),
		),
		ChanId:                    h.ChannelID,
		FeeBaseMsat:               h.FeeBaseMSat,
		FeeProportionalMillionths: h.FeeProportionalMillionths,
		CltvExpiryDelta:           uint32(h.CLTVExpiryDelta),
	}
}

// publishSubscriberEvent publishes an event to all subscribers.
func (m *Manager) publishSubscriberEvent(event fn.Event) {
	// Iterate over the subscribers and deliver the event to each one.
	m.subscribers.Range(
		func(id uint64, sub *fn.EventReceiver[fn.Event]) bool {
			sub.NewItemCreated.ChanIn() <- event
			return true
		},
	)
}

// QueryForwardsWithCount retrieves historical forwarding event records
// matching the given filters, along with the total count.
func (m *Manager) QueryForwardsWithCount(ctx context.Context,
	params QueryForwardsParams) ([]ForwardingEvent, int64, error) {

	if m.cfg.ForwardStore == nil {
		return nil, 0, fmt.Errorf("forward store not configured")
	}

	return m.cfg.ForwardStore.QueryForwardsWithCount(ctx, params)
}

// EstimateAssetUnits queries the active portfolio pilot to find out how many
// units of an asset are needed to evaluate to the provided amount in milli
// satoshi. The built-in pilot returns an error if no price oracle is set.
func (m *Manager) EstimateAssetUnits(ctx context.Context,
	specifier asset.Specifier, amtMsat lnwire.MilliSatoshi,
	counterparty fn.Option[route.Vertex], metadata string,
	intent PriceQueryIntent) (uint64, error) {

	// The built-in pilot maps a buy query onto the oracle's buy price,
	// with the payment amount as the maximum and no asset amount, swap
	// amount or rate hint.
	assetRate, err := m.QueryAssetRates(ctx, AssetRateQuery{
		AssetSpecifier: specifier,
		Direction:      AssetTransferBuy,
		Intent:         intent,
		PaymentAmount:  fn.Some(amtMsat),
		PeerID:         counterparty,
		OracleMetadata: fn.Some(metadata),
	})
	if err != nil {
		return 0, fmt.Errorf("query asset rates: %w", err)
	}

	// Ensure the pilot returned a usable rate. The coefficient is
	// used as a divisor in downstream conversion arithmetic and
	// must be non-zero.
	rate := assetRate.Rate
	if rate.Coefficient.IsZero() {
		return 0, fmt.Errorf("portfolio pilot returned empty asset " +
			"rate")
	}

	assetUnits, ok := rfqmath.MilliSatoshiToUnits(
		amtMsat, rate,
	).ScaleTo(0).ToUint64Checked()
	if !ok {
		return 0, fmt.Errorf("asset units for %v at the portfolio "+
			"pilot's rate don't fit in a uint64", amtMsat)
	}

	return assetUnits, nil
}

// PeerAcceptedBuyQuoteEvent is an event that is broadcast when the RFQ manager
// receives an accept quote message from a peer. This is a quote which was
// requested by our node and has been accepted by a peer.
type PeerAcceptedBuyQuoteEvent struct {
	// timestamp is the event creation UTC timestamp.
	timestamp time.Time

	// BuyAccept is the accepted asset buy quote.
	rfqmsg.BuyAccept
}

// NewPeerAcceptedBuyQuoteEvent creates a new PeerAcceptedBuyQuoteEvent.
func NewPeerAcceptedBuyQuoteEvent(
	buyAccept *rfqmsg.BuyAccept) *PeerAcceptedBuyQuoteEvent {

	return &PeerAcceptedBuyQuoteEvent{
		timestamp: time.Now().UTC(),
		BuyAccept: *buyAccept,
	}
}

// Timestamp returns the event creation UTC timestamp.
func (q *PeerAcceptedBuyQuoteEvent) Timestamp() time.Time {
	return q.timestamp.UTC()
}

// MatchesOrder checks if the sell quote matches the provided order.
func (q *PeerAcceptedBuyQuoteEvent) MatchesOrder(order BuyOrder) bool {
	if q.Request.AssetSpecifier != order.AssetSpecifier {
		return false
	}

	// If the order has no peer, we accept equality just based on the
	// specifier.
	if order.Peer.IsNone() {
		return true
	}

	// If a peer is specified, ensure it matches the event's peer.
	return fn.MapOptionZ(order.Peer, func(vertex route.Vertex) bool {
		return q.Peer == vertex
	})
}

// Ensure that the PeerAcceptedBuyQuoteEvent struct implements the Event
// interface.
var _ fn.Event = (*PeerAcceptedBuyQuoteEvent)(nil)

// QuoteRespStatus is an enumeration of possible quote response statuses.
type QuoteRespStatus uint8

const (
	// InvalidAssetRatesQuoteRespStatus indicates that the asset rates in
	// the quote response is invalid.
	InvalidAssetRatesQuoteRespStatus QuoteRespStatus = 0

	// InvalidExpiryQuoteRespStatus indicates that the expiry in the quote
	// response is invalid.
	InvalidExpiryQuoteRespStatus QuoteRespStatus = 1

	// PriceOracleQueryErrQuoteRespStatus indicates that an error occurred
	// when querying the price oracle whilst evaluating the quote response.
	PriceOracleQueryErrQuoteRespStatus QuoteRespStatus = 2

	// PortfolioPilotErrQuoteRespStatus indicates that an unexpected error
	// occurred in the portfolio pilot while evaluating the quote response.
	PortfolioPilotErrQuoteRespStatus QuoteRespStatus = 3

	// ValidAcceptQuoteRespStatus indicates that the accepted quote passed
	// all validation checks successfully.
	ValidAcceptQuoteRespStatus QuoteRespStatus = 4

	// MinFillNotMetQuoteRespStatus indicates that the minimum fill
	// constraint was not satisfiable at the accepted rate.
	MinFillNotMetQuoteRespStatus QuoteRespStatus = 5

	// RateBoundMissQuoteRespStatus indicates that the accepted rate
	// violated the requester's rate limit constraint.
	RateBoundMissQuoteRespStatus QuoteRespStatus = 6

	// FOKNotViableQuoteRespStatus indicates that the FOK execution
	// policy could not be satisfied at the accepted rate.
	FOKNotViableQuoteRespStatus QuoteRespStatus = 7

	// FillExceedsMaxQuoteRespStatus indicates that the negotiated
	// fill amount exceeds the requester's maximum.
	FillExceedsMaxQuoteRespStatus QuoteRespStatus = 8

	// ScidAliasErrQuoteRespStatus indicates that a SCID alias could not
	// be registered for the accepted quote, making the quote unusable.
	ScidAliasErrQuoteRespStatus QuoteRespStatus = 9
)

// InvalidQuoteRespEvent is an event that is broadcast when the RFQ manager
// receives an unacceptable quote response message from a peer.
type InvalidQuoteRespEvent struct {
	// timestamp is the event creation UTC timestamp.
	timestamp time.Time

	// QuoteResponse is the quote response received from the peer which was
	// deemed invalid.
	QuoteResponse rfqmsg.QuoteResponse

	// Status is the status of the quote response.
	Status QuoteRespStatus
}

// NewInvalidQuoteRespEvent creates a new InvalidBuyRespEvent.
func NewInvalidQuoteRespEvent(quoteResponse rfqmsg.QuoteResponse,
	status QuoteRespStatus) *InvalidQuoteRespEvent {

	return &InvalidQuoteRespEvent{
		timestamp:     time.Now().UTC(),
		QuoteResponse: quoteResponse,
		Status:        status,
	}
}

// Timestamp returns the event creation UTC timestamp.
func (q *InvalidQuoteRespEvent) Timestamp() time.Time {
	return q.timestamp.UTC()
}

// Ensure that the InvalidQuoteRespEvent struct implements the Event
// interface.
var _ fn.Event = (*InvalidQuoteRespEvent)(nil)

// PeerAcceptedSellQuoteEvent is an event that is broadcast when the RFQ manager
// receives an asset sell request accept quote message from a peer. This is a
// quote which was requested by our node and has been accepted by a peer.
type PeerAcceptedSellQuoteEvent struct {
	// timestamp is the event creation UTC timestamp.
	timestamp time.Time

	// SellAccept is the accepted asset sell quote.
	rfqmsg.SellAccept
}

// NewPeerAcceptedSellQuoteEvent creates a new PeerAcceptedSellQuoteEvent.
func NewPeerAcceptedSellQuoteEvent(
	sellAccept *rfqmsg.SellAccept) *PeerAcceptedSellQuoteEvent {

	return &PeerAcceptedSellQuoteEvent{
		timestamp:  time.Now().UTC(),
		SellAccept: *sellAccept,
	}
}

// Timestamp returns the event creation UTC timestamp.
func (q *PeerAcceptedSellQuoteEvent) Timestamp() time.Time {
	return q.timestamp.UTC()
}

// MatchesOrder checks if the sell quote matches the provided order.
func (q *PeerAcceptedSellQuoteEvent) MatchesOrder(order SellOrder) bool {
	if q.Request.AssetSpecifier != order.AssetSpecifier {
		return false
	}

	// If the order has no peer, we accept equality just based on the
	// specifier.
	if order.Peer.IsNone() {
		return true
	}

	// If a peer is specified, ensure it matches the event's peer.
	return fn.MapOptionZ(order.Peer, func(vertex route.Vertex) bool {
		return q.Peer == vertex
	})
}

// Ensure that the PeerAcceptedSellQuoteEvent struct implements the Event
// interface.
var _ fn.Event = (*PeerAcceptedSellQuoteEvent)(nil)

// IncomingRejectQuoteEvent is an event that is broadcast when the RFQ manager
// receives a reject quote message from a peer.
type IncomingRejectQuoteEvent struct {
	// timestamp is the event creation UTC timestamp.
	timestamp time.Time

	// Reject is the rejected quote.
	rfqmsg.Reject
}

// NewIncomingRejectQuoteEvent creates a new IncomingRejectQuoteEvent.
func NewIncomingRejectQuoteEvent(
	reject *rfqmsg.Reject) *IncomingRejectQuoteEvent {

	return &IncomingRejectQuoteEvent{
		timestamp: time.Now().UTC(),
		Reject:    *reject,
	}
}

// Timestamp returns the event creation UTC timestamp.
func (q *IncomingRejectQuoteEvent) Timestamp() time.Time {
	return q.timestamp.UTC()
}

// Ensure that the IncomingRejectQuoteEvent struct implements the Event
// interface.
var _ fn.Event = (*IncomingRejectQuoteEvent)(nil)

// AcceptHtlcEvent is an event that is sent to the accept HTLCs channel when
// an HTLC is accepted.
type AcceptHtlcEvent struct {
	// Timestamp is the unix timestamp at which the HTLC was accepted.
	timestamp uint64

	// Htlc is the intercepted HTLC.
	Htlc lndclient.InterceptedHtlc

	// Policy is the policy with which the HTLC is compliant.
	Policy Policy
}

// NewAcceptHtlcEvent creates a new AcceptedHtlcEvent.
func NewAcceptHtlcEvent(htlc lndclient.InterceptedHtlc,
	policy Policy) *AcceptHtlcEvent {

	return &AcceptHtlcEvent{
		timestamp: uint64(time.Now().UTC().Unix()),
		Htlc:      htlc,
		Policy:    policy,
	}
}

// Timestamp returns the event creation UTC timestamp.
func (q *AcceptHtlcEvent) Timestamp() time.Time {
	return time.Unix(int64(q.timestamp), 0).UTC()
}

// Ensure that the AcceptedHtlcEvent struct implements the Event interface.
var _ fn.Event = (*AcceptHtlcEvent)(nil)
