package tapcustody

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/waddrmgr"
	"github.com/lightninglabs/lndclient"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	mbox "github.com/lightninglabs/taproot-assets/authmailbox"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapnode"
	"github.com/lightninglabs/taproot-assets/tapreorg"
	"github.com/lightninglabs/taproot-assets/tapsend"
	"github.com/lightninglabs/taproot-assets/taptls"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/lightningnetwork/lnd/lnrpc"
)

const (
	// defaultMboxInitialBackoff is the initial backoff time used for
	// connecting to the auth mailbox service.
	defaultMboxInitialBackoff = 100 * time.Millisecond

	// defaultMboxMaxBackoff is the maximum backoff time used for connecting
	// to the auth mailbox service.
	defaultMboxMaxBackoff = 10 * time.Second

	// txResubscriptionDelay is the delay we wait before attempting to
	// resubscribe to the transaction stream after it has ended.
	txResubscriptionDelay = 10 * time.Second

	// DefaultTimeout is the default timeout we use for RPC and database
	// operations.
	DefaultTimeout = 30 * time.Second
)

// AssetReceiveEvent is an event that is sent to a subscriber once the
// asset receive process has finished for a given address and outpoint.
type AssetReceiveEvent struct {
	// timestamp is the time the event was created.
	timestamp time.Time

	// Address is the address associated with the asset that was received.
	Address address.Tap

	// OutPoint is the outpoint of the transaction that was used to receive
	// the asset.
	OutPoint wire.OutPoint

	// Status is the status of the asset receive event. If Error below is
	// set, this is the status that lead to the error.
	Status address.Status

	// ConfirmationHeight is the height of the block the asset receive
	// transaction was mined in. This is only set if the status is
	// StatusConfirmed or later.
	ConfirmationHeight uint32

	// Error is an optional error, indicating that something went wrong
	// during the execution of the Status above.
	Error error
}

// Timestamp returns the timestamp of the event.
func (e *AssetReceiveEvent) Timestamp() time.Time {
	return e.timestamp
}

// Ensure that AssetReceiveEvent implements the Event interface.
var _ fn.Event = (*AssetReceiveEvent)(nil)

// NewAssetReceiveEvent creates a new AssetReceiveEvent.
func NewAssetReceiveEvent(addr address.Tap, outpoint wire.OutPoint,
	confHeight uint32, status address.Status) *AssetReceiveEvent {

	return &AssetReceiveEvent{
		timestamp:          time.Now().UTC(),
		Address:            addr,
		OutPoint:           outpoint,
		Status:             status,
		ConfirmationHeight: confHeight,
	}
}

// NewAssetReceiveErrorEvent creates a new AssetReceiveEvent with an error.
func NewAssetReceiveErrorEvent(err error, addr address.Tap,
	outpoint wire.OutPoint, confHeight uint32,
	status address.Status) *AssetReceiveEvent {

	return &AssetReceiveEvent{
		timestamp:          time.Now().UTC(),
		Address:            addr,
		OutPoint:           outpoint,
		Status:             status,
		ConfirmationHeight: confHeight,
		Error:              err,
	}
}

// AddrImportErrEvent is an event sent to subscriber(s) if the custodian fails
// to import an address.
type AddrImportErrEvent struct {
	// timestamp is the time the event was created.
	timestamp time.Time

	// Address is the address associated with the import attempt.
	Address address.AddrWithKeyInfo

	// Err is the error that occurred during the import attempt.
	Err error
}

// NewAddrImportErrEvent creates a new AddrImportErrEvent.
func NewAddrImportErrEvent(
	addr address.AddrWithKeyInfo, err error) *AddrImportErrEvent {

	return &AddrImportErrEvent{
		timestamp: time.Now().UTC(),
		Address:   addr,
		Err:       err,
	}
}

// Timestamp returns the timestamp of the event.
func (e *AddrImportErrEvent) Timestamp() time.Time {
	return e.timestamp
}

// Ensure that AddrImportErrEvent implements the Event interface.
var _ fn.Event = (*AddrImportErrEvent)(nil)

// AddrImportCompleteEvent is an event sent to subscriber(s) once the custodian
// has successfully imported an address.
type AddrImportCompleteEvent struct {
	// timestamp is the time the event was created.
	timestamp time.Time

	// Address is the address associated with the import attempt.
	Address address.AddrWithKeyInfo
}

// NewAddrImportCompleteEvent creates a new AddrImportCompleteEvent.
func NewAddrImportCompleteEvent(
	addr address.AddrWithKeyInfo) *AddrImportCompleteEvent {

	return &AddrImportCompleteEvent{
		timestamp: time.Now().UTC(),
		Address:   addr,
	}
}

// Timestamp returns the timestamp of the event.
func (e *AddrImportCompleteEvent) Timestamp() time.Time {
	return e.timestamp
}

// Ensure that AddrImportCompleteEvent implements the Event interface.
var _ fn.Event = (*AddrImportCompleteEvent)(nil)

// Config houses all the items that the Custodian needs to carry out its
// duties.
type Config struct {
	// ChainParams are the Taproot Asset specific chain parameters.
	ChainParams *address.ChainParams

	// WalletAnchor is the main interface for interacting with the on-chain
	// wallet.
	WalletAnchor tapnode.WalletAnchor

	// ChainBridge is the main interface for interacting with the chain
	// backend.
	ChainBridge tapnode.ChainBridge

	// GroupVerifier is used to verify the validity of the group key for an
	// asset.
	GroupVerifier proof.GroupVerifier

	// AddrBook is the storage backend for addresses.
	AddrBook *address.Book

	// Signer is the lndclient.SignerClient that is used to sign challenges
	// from the auth mailbox server when subscribing for messages.
	Signer lndclient.SignerClient

	// ProofArchive is the storage backend for proofs to which we store new
	// incoming proofs.
	ProofArchive proof.Archiver

	// ProofNotifier is the storage backend for proofs from which we are
	// notified about new proofs. This can be the same as the ProofArchive
	// above but can also be different (for example if we should _store_ the
	// proofs to a multi archiver but only be notified about new proofs
	// being available in the relational database).
	ProofNotifier proof.NotifyArchiver

	// ProofCourierDispatcher is the dispatcher that is used to create new
	// proof courier handles for receiving proofs based on the protocol of
	// a proof courier address.
	ProofCourierDispatcher proof.CourierDispatch

	// MboxBackoffCfg is the backoff configuration used for the auth
	// mailbox service.
	MboxBackoffCfg *proof.BackoffCfg

	// MboxTLS is the TLS policy for connections to the auth mailbox
	// service.
	MboxTLS taptls.Policy

	// ProofRetrievalDelay is the time duration the custodian waits having
	// identified an asset transfer on-chain and before retrieving the
	// corresponding proof via the proof courier service.
	ProofRetrievalDelay time.Duration

	// AnchoringWatcher is the re-org watcher the custodian registers
	// received transfers with as speculative anchorings; received
	// state converges through the watcher's registry.
	AnchoringWatcher tapreorg.Registrar

	// AnchoringLog is the transaction-scoped persistence surface the
	// receive site drives from its watcher handlers.
	AnchoringLog ReceiveAnchoringLog

	// ProofAdoptionLog enumerates proofs written before atomic staking
	// existed and classifies local subsystem ownership of their anchors.
	ProofAdoptionLog ProofAdoptionLog

	// AnchoringThreshold is the confirmation depth at which the
	// receive side considers a transfer act-confirmed (buried).
	AnchoringThreshold uint32

	// ProofFiles is the proof-file mirror, written for the proofs a
	// stake imported once its transaction commits; the mirror-sync
	// effect the receive site enqueues repairs a write that is lost.
	ProofFiles VerifiedProofWriter

	// ProofVerifier verifies received proof files before they are
	// staked. Nil selects the base verifier.
	ProofVerifier proof.Verifier

	// IgnoreChecker is an optional function that can be used to check if
	// a proof should be ignored.
	IgnoreChecker lfn.Option[proof.IgnoreChecker]

	// ErrChan is the main error channel the custodian will report back
	// critical errors to the main server.
	ErrChan chan<- error
}

// Custodian is responsible for taking custody of an asset that is transferred
// to us on-chain. It watches the chain for incoming transfers defined by
// Taproot Asset addresses and then takes full custody of the transferred assets
// by collecting and validating their provenance proofs.
type Custodian struct {
	startOnce sync.Once
	stopOnce  sync.Once

	cfg *Config

	// addrSubscription is the subscription queue through which we receive
	// events about new addresses being created (and we also receive all
	// previously existing addresses on startup).
	addrSubscription *fn.EventReceiver[*address.AddrWithKeyInfo]

	// proofSubscription is the subscription queue through which we receive
	// events about new proofs being imported.
	proofSubscription *fn.EventReceiver[proof.Blob]

	// statusEventsSubs is a map of subscribers that want to be notified on
	// new status events, keyed by their subscription ID.
	statusEventsSubs map[uint64]*fn.EventReceiver[fn.Event]

	// statusEventsSubsMtx guards the general status events subscribers map.
	statusEventsSubsMtx sync.Mutex

	// events is a map of all transaction outpoints and their ongoing
	// address events of inbound assets.
	events map[wire.OutPoint]*address.Event

	// mboxSubscriptions is a helper that allows us to subscribe to multiple
	// mailbox servers at once, using multiple different URLs and receiver
	// keys.
	mboxSubscriptions *mbox.MultiSubscription

	// mboxRequestStartHeight is the block height at which we start
	// requesting messages from the auth mailbox. This is increased with
	// each new message we receive.
	mboxRequestStartHeight atomic.Uint32

	// ContextGuard provides a wait group and main quit channel that can be
	// used to create guarded contexts.
	*fn.ContextGuard
}

// NewCustodian creates a new Taproot Asset custodian based on the passed
// config.
func NewCustodian(cfg *Config) *Custodian {
	addrSub := fn.NewEventReceiver[*address.AddrWithKeyInfo](
		fn.DefaultQueueSize,
	)
	proofSub := fn.NewEventReceiver[proof.Blob](fn.DefaultQueueSize)
	statusEventsSubs := make(map[uint64]*fn.EventReceiver[fn.Event])

	mboxBackoffCfg := cfg.MboxBackoffCfg
	if mboxBackoffCfg == nil {
		mboxBackoffCfg = &proof.BackoffCfg{
			InitialBackoff: defaultMboxInitialBackoff,
			MaxBackoff:     defaultMboxMaxBackoff,
			NumTries:       mbox.DefaultMboxMaxConnectNumTries,
		}
	}

	if mboxBackoffCfg.NumTries == 0 {
		mboxBackoffCfg.NumTries = mbox.DefaultMboxMaxConnectNumTries
	}

	return &Custodian{
		cfg:               cfg,
		addrSubscription:  addrSub,
		proofSubscription: proofSub,
		statusEventsSubs:  statusEventsSubs,
		events:            make(map[wire.OutPoint]*address.Event),
		mboxSubscriptions: mbox.NewMultiSubscription(
			// nolint:lll
			mbox.ClientConfig{
				TLS:                cfg.MboxTLS,
				Signer:             cfg.Signer,
				MinBackoff:         mboxBackoffCfg.InitialBackoff,
				MaxBackoff:         mboxBackoffCfg.MaxBackoff,
				MaxConnectAttempts: mboxBackoffCfg.NumTries,
			},
		),
		ContextGuard: &fn.ContextGuard{
			DefaultTimeout: DefaultTimeout,
			Quit:           make(chan struct{}),
		},
	}
}

// Start attempts to start a new custodian.
func (c *Custodian) Start() error {
	var startErr error
	c.startOnce.Do(func() {
		log.Info("Starting asset custodian")

		// Start the main event handler loop that will process new
		// addresses being added and new incoming on-chain transactions.
		c.Goroutine(func() error {
			err := c.mainEventLoop()
			if err != nil {
				// We don't currently have a means to recover
				// from this error, so we'll treat it as
				// critical.
				err = fn.NewCriticalError(err)

				return fmt.Errorf("main event loop: %w", err)
			}

			return nil
		}, func(err error) {
			log.Errorf("Aborting main custodian event loop: %v",
				err)

			c.handleError(err)
		})

		// We instruct the address book to also deliver all existing
		// addresses that haven't been added to the internal wallet for
		// tracking on chain yet.
		err := c.cfg.AddrBook.RegisterSubscriber(
			c.addrSubscription, true, address.QueryParams{
				UnmanagedOnly: true,
			},
		)
		if err != nil {
			startErr = err
			return
		}

		// We want all new proofs to be delivered to us for inspection.
		err = c.cfg.ProofNotifier.RegisterSubscriber(
			c.proofSubscription, false, nil,
		)
		if err != nil {
			startErr = err
			return
		}
	})
	return startErr
}

// Stop signals for a custodian to gracefully exit.
func (c *Custodian) Stop() error {
	var stopErr error
	c.stopOnce.Do(func() {
		log.Info("Stopping asset custodian")

		close(c.Quit)
		c.Wg.Wait()

		err := c.cfg.AddrBook.RemoveSubscriber(c.addrSubscription)
		if err != nil {
			stopErr = err
		}

		err = c.cfg.ProofNotifier.RemoveSubscriber(c.proofSubscription)
		if err != nil {
			stopErr = err
		}

		err = c.mboxSubscriptions.Stop()
		if err != nil {
			stopErr = fmt.Errorf("unable to stop mailbox "+
				"subscriptions: %w", err)
		}

		// Remove all status event subscribers.
		c.statusEventsSubsMtx.Lock()
		defer c.statusEventsSubsMtx.Unlock()

		for _, subscriber := range c.statusEventsSubs {
			subscriber.Stop()
			delete(c.statusEventsSubs, subscriber.ID())
		}
	})

	return stopErr
}

// handleError logs an error and sends it to the main server error channel if
// it is a critical error.
func (c *Custodian) handleError(err error) {
	if err == nil {
		return
	}

	log.Errorf("Error in custodian: %v", err)

	// If the error is a critical error, send it to the main server error
	// channel, which will cause the daemon to shut down.
	if fn.ErrorAs[*fn.CriticalError](err) {
		select {
		case c.cfg.ErrChan <- err:
		case <-c.Quit:
		}
	}
}

// mainEventLoop is the main event loop of the custodian.
//
// It processes new Taproot Asset addresses being created and new transactions
// being received and attempts to match the two things into inbound asset
// events.
func (c *Custodian) mainEventLoop() error {
	// We first start the transaction subscription, so we don't miss any new
	// transactions that come in while we still process the existing ones.
	log.Debugf("Subscribing to new on-chain transactions")

	ctxStream, cancel := c.WithCtxQuitNoTimeout()
	defer cancel()

	var (
		err error

		newTxChan <-chan lndclient.Transaction
		txErrChan <-chan error
	)
	newTxChan, txErrChan, err = c.cfg.WalletAnchor.SubscribeTransactions(
		ctxStream,
	)
	if err != nil {
		return err
	}

	// scheduleTxResubscribe disables tx channels and arms a retry timer.
	// This avoids a tight loop on closed channels and gives lnd time to
	// recover before we reconnect.
	var resubscribeTimer <-chan time.Time

	scheduleTxResubscribe := func(reason string) {
		if resubscribeTimer != nil {
			return
		}

		log.Warnf("Transaction subscription ended (%s), "+
			"resubscribing in %s", reason,
			txResubscriptionDelay.String())

		newTxChan = nil
		txErrChan = nil
		resubscribeTimer = time.After(txResubscriptionDelay)
	}

	// Fetch all pending events that we wish to process.
	log.Infof("Loading pending inbound asset events")
	ctxt, cancel := c.WithCtxQuit()
	events, err := c.cfg.AddrBook.GetPendingEvents(ctxt)
	cancel()
	if err != nil {
		return err
	}

	// Fetching start height for querying new auth mailbox messages. We
	// always start at the last block height of the last event we processed,
	// which will give us the events for that block again (the block height
	// query is inclusive). But we can handle duplicate events, so this is
	// not an issue. Only V2 addresses are using the auth mailbox, so we
	// can query just for V2 address events.
	log.Infof("Fetching last v2 address event height")
	ctxt, cancel = c.WithCtxQuit()
	lastHeight, err := c.cfg.AddrBook.LastEventHeightByVersion(
		ctxt, address.V2,
	)
	cancel()
	if err != nil {
		return err
	}

	c.mboxRequestStartHeight.Store(lastHeight)

	// From the events we already know, we can now find out the last height
	// we detected an event at.
	log.Infof("Resuming %d pending inbound asset events", len(events))
	var lastDetectHeight uint32
	for idx := range events {
		event := events[idx]
		if event.ConfirmationHeight > lastDetectHeight {
			lastDetectHeight = event.ConfirmationHeight
		}

		c.events[event.Outpoint] = event

		// Maybe a proof was delivered while we were shutting down or
		// starting up, let's check now.
		available, err := c.checkProofAvailable(event)
		if err != nil {
			c.publishSubscriberStatusEvent(
				NewAssetReceiveErrorEvent(
					err, *event.Addr.Tap, event.Outpoint,
					event.ConfirmationHeight, event.Status,
				),
			)

			log.Errorf("Unable to check proof availability for "+
				"event (outpoint=%v): %v", event.Outpoint, err)

			continue
		}

		// If we did find a proof, we did import it now and are done.
		if available {
			continue
		}

		// If this event is not yet confirmed, we don't yet expect a
		// proof to be delivered. We'll wait for the confirmation to
		// come in, and then we'll launch a goroutine to use the
		// ProofCourier to import the proof into our local DB.
		if event.ConfirmationHeight == 0 {
			continue
		}

		// If we didn't find a proof, we'll launch a goroutine to use
		// the ProofCourier to import the proof into our local DB.
		//
		// Note that the confirmation event was already published
		// synchronously by checkProofAvailable above.
		c.Goroutine(func() error {
			return c.receiveProofs(
				event.Addr, event.Outpoint, event.Outputs,
				event.ConfirmationHeight,
			)
		}, func(err error) {
			c.publishSubscriberStatusEvent(
				NewAssetReceiveErrorEvent(
					err, *event.Addr.Tap, event.Outpoint,
					event.ConfirmationHeight, event.Status,
				),
			)

			log.Errorf("Unable to receive proof for pending "+
				"event (outpoint=%v): %v", event.Outpoint, err)
		})
	}

	// Read all on-chain transactions and make sure they are mapped to an
	// address event in the database.
	log.Infof("Loading wallet transactions starting at block height %d",
		lastDetectHeight)
	ctxt, cancel = c.WithCtxQuit()
	walletTxns, err := c.cfg.WalletAnchor.ListTransactions(
		ctxt, int32(lastDetectHeight), -1,
		waddrmgr.ImportedAddrAccountName,
	)
	cancel()
	if err != nil {
		return err
	}

	// Keep a cache of all events that are currently ongoing.
	log.Infof("Checking %d wallet transactions for inbound assets, this "+
		"might take a while", len(walletTxns))
	for idx := range walletTxns {
		err := c.inspectWalletTx(&walletTxns[idx])
		if err != nil {
			log.Errorf("Unable to inspect wallet transaction %v: "+
				"%v", walletTxns[idx].Tx.TxHash(), err)
		}
	}

	log.Infof("Starting main custodian event loop")
	for {
		var err error
		select {
		case newAddr := <-c.addrSubscription.NewItemCreated.ChanOut():
			importErr := c.importAddrToWallet(ctxStream, newAddr)
			switch {
			// If we failed to import the address, log the error and
			// notify subscribers but do not terminate the main
			// event loop.
			case importErr != nil:
				log.Errorf("Unable to import new address "+
					"%s: %v", newAddr.String(), importErr)

				event := NewAddrImportErrEvent(
					*newAddr, importErr,
				)
				c.publishSubscriberStatusEvent(event)

			// Notify subscribers that the address was imported.
			default:
				c.publishSubscriberStatusEvent(
					NewAddrImportCompleteEvent(*newAddr),
				)
			}

		// Tx stream ended; schedule a delayed resubscribe.
		case tx, ok := <-newTxChan:
			if !ok {
				scheduleTxResubscribe("tx channel closed")
				continue
			}

			err = c.inspectWalletTx(&tx)

		case newProof := <-c.proofSubscription.NewItemCreated.ChanOut():
			log.Tracef("New proof received from notifier")
			err = c.mapProofToEvent(newProof)

		case newMsg := <-c.mboxSubscriptions.MessageChan():
			log.Debugf("Received %d new mailbox message received "+
				"for %x", len(newMsg.Messages),
				newMsg.Receiver.PubKey.SerializeCompressed())

			err = c.handleMailboxMessages(newMsg)

		// Error stream ended or returned an error; schedule retry.
		case txErr, ok := <-txErrChan:
			if !ok {
				scheduleTxResubscribe("tx error channel closed")
				continue
			}
			if fn.IsCanceled(txErr) {
				return nil
			}

			if txErr != nil {
				scheduleTxResubscribe(fmt.Sprintf(
					"tx subscription error: %v", txErr,
				))
				continue
			}

			scheduleTxResubscribe("tx subscription ended")
			continue

		// Timer fired; attempt to resubscribe to the tx stream.
		case <-resubscribeTimer:
			resubscribeTimer = nil

			newTxChan, txErrChan, err =
				c.cfg.WalletAnchor.SubscribeTransactions(
					ctxStream,
				)
			if err != nil {
				if fn.IsCanceled(err) {
					return nil
				}

				scheduleTxResubscribe(fmt.Sprintf(
					"resubscribe error: %v", err,
				))
				continue
			}

			log.Infof("Resubscribed to new on-chain transactions")

		case <-c.Quit:
			return nil
		}

		if err != nil {
			// We'll report the error to the main daemon, but only
			// if this isn't a context cancel.
			if !fn.IsCanceled(err) {
				log.Errorf("Custodian event loop error: %v",
					err)
			}
		}
	}
}

// inspectWalletTx looks at the outputs of a transaction belonging to the wallet
// and decides whether a new event should be created for it.
func (c *Custodian) inspectWalletTx(walletTx *lndclient.Transaction) error {
	// Skip transactions that don't send to a Taproot address that
	// is recognized by our wallet.
	if !hasWalletTaprootOutput(walletTx) {
		return nil
	}

	// There is at least one Taproot output going to our wallet in that TX,
	// let's now find out which one.
	txHash := walletTx.Tx.TxHash()
	log.Debugf("Inspecting tx %s for Taproot Asset address outputs",
		txHash.String())
	for idx, out := range walletTx.OutputDetails {
		if !isWalletTaprootOutput(out) {
			continue
		}

		// Do we already have an event for this output?
		op := wire.OutPoint{Hash: txHash, Index: uint32(idx)}
		event, ok := c.events[op]
		if ok {
			// This code path is only for V0 and V1
			// addresses, which only have a single output.
			if event.Addr.UsesSendManifests() {
				return fmt.Errorf("unexpected wallet "+
					"transaction detected for unsupported "+
					"address: %v", event.Addr.String())
			}

			scriptKey := asset.ScriptKey{
				PubKey:           &event.Addr.ScriptKey,
				TweakedScriptKey: &event.Addr.ScriptKeyTweak,
			}
			sendOutputs := map[asset.ID]address.AssetOutput{
				event.Addr.AssetID: {
					Amount:    event.Addr.Amount,
					ScriptKey: scriptKey,
				},
			}

			// Was this event previously unconfirmed, and we have
			// received a conf now? Let's bump the state then.
			if event.ConfirmationHeight == 0 &&
				walletTx.Confirmations > 0 {

				// Save these before GetOrCreateEvent, which may
				// return nil on error.
				tapAddr := event.Addr.Tap
				prevStatus := event.Status

				xfer, err := address.NewTransferFromWalletTx(
					event.Addr, addrWalletTx(walletTx),
					uint32(idx), sendOutputs,
				)
				if err != nil {
					errEvent := NewAssetReceiveErrorEvent(
						err, *tapAddr, op,
						0, prevStatus,
					)
					c.publishSubscriberStatusEvent(errEvent)

					return fmt.Errorf("error creating "+
						"event source: %w", err)
				}

				ctxt, cancel := c.CtxBlocking()
				event, err = c.cfg.AddrBook.GetOrCreateEvent(
					ctxt,
					address.StatusTransactionConfirmed,
					xfer,
				)
				cancel()
				if err != nil {
					errEvent := NewAssetReceiveErrorEvent(
						err, *tapAddr, op,
						0, prevStatus,
					)
					c.publishSubscriberStatusEvent(errEvent)

					return fmt.Errorf("error updating "+
						"event: %w", err)
				}

				c.events[op] = event

				// Now that we've seen this output confirm on
				// chain, we'll launch a goroutine to use the
				// ProofCourier to import the proof into our
				// local DB.
				confirmed := address.StatusTransactionConfirmed
				c.publishSubscriberStatusEvent(
					NewAssetReceiveEvent(
						*event.Addr.Tap, op,
						event.ConfirmationHeight,
						confirmed,
					),
				)
				c.Goroutine(func() error {
					return c.receiveProofs(
						event.Addr, op,
						event.Outputs,
						event.ConfirmationHeight,
					)
				}, func(err error) {
					c.publishSubscriberStatusEvent(
						//nolint:lll
						NewAssetReceiveErrorEvent(
							err,
							*tapAddr,
							op,
							event.ConfirmationHeight,
							event.Status,
						),
					)

					log.Errorf("Unable to receive "+
						"proof: %v", err)
				})
			}

			continue
		}

		// This is a new output, let's find out if it's for an address
		// of ours. This step also creates a new event for the address
		// if it doesn't exist yet.
		addr, err := c.mapToTapAddr(walletTx, uint32(idx), op)
		if err != nil {
			return err
		}

		// We are not interested in the outpoint if we don't know of a
		// pre-stored address associated with it.
		if addr == nil {
			continue
		}

		// We now need to wait for a confirmation, since proofs will
		// be delivered once the anchor transaction is confirmed. If
		// we skip it now, we'll receive another notification once the
		// transaction is confirmed.
		if walletTx.Confirmations == 0 {
			continue
		}

		// The event should now be available.
		event = c.events[op]

		// Now that we've seen this output confirm on chain, we'll
		// launch a goroutine to use the ProofCourier to import the
		// proof into our local DB.
		c.Goroutine(func() error {
			return c.receiveProofs(
				event.Addr, op, event.Outputs,
				event.ConfirmationHeight,
			)
		}, func(err error) {
			c.publishSubscriberStatusEvent(
				NewAssetReceiveErrorEvent(
					err, *addr, op,
					event.ConfirmationHeight, event.Status,
				),
			)

			log.Errorf("Unable to receive proof: %v", err)
		})
	}

	return nil
}

// receiveProofs attempts to receive proofs for all outputs of the given
// address and outpoint via the proof courier service. It fetches the proof of
// each output before it imports any of them. For a V2 address, the outputs
// become those of the event only once their proofs were checked against them.
func (c *Custodian) receiveProofs(addr *address.AddrWithKeyInfo,
	op wire.OutPoint, outputs map[asset.ID]address.AssetOutput,
	confHeight uint32) error {

	// A courier may still be delivering its receipt to the sender after it
	// returned a proof, so the context outlives the imports.
	ctx, cancel := c.WithCtxQuitNoTimeout()
	defer cancel()

	proofs := make([]*proof.AnnotatedProof, 0, len(outputs))
	for assetID, output := range outputs {
		addrProof, err := c.fetchProof(
			ctx, addr.Tap, op, assetID, output.ScriptKey,
		)
		if err != nil {
			return fmt.Errorf("unable to receive proof for output "+
				"%s (script key %x) in %s: %w", assetID,
				output.ScriptKey.PubKey.SerializeCompressed(),
				op.String(), err)
		}

		// We're shutting down.
		if addrProof == nil {
			return nil
		}

		proofs = append(proofs, addrProof)
	}

	// The output key of a V0 or V1 address already pins the content of the
	// output it detects. A V2 output is only announced by the sender, in a
	// send fragment that anyone can post. So the outputs of a V2 event are
	// only set from a fragment whose outputs match their proofs.
	if addr.Version >= address.V2 {
		err := checkProofOutputs(addr, outputs, proofs)
		if err != nil {
			return err
		}

		err = verifyReceiveOutput(addr.Tap, op, proofs)
		if err != nil {
			return err
		}
	}

	// Every proof of the output must verify before any of them is
	// imported. Each import commits on its own, so a proof that only fails
	// verification on its own import would leave the assets imported
	// before it in an output that also commits to an asset we hold no
	// valid proof for, which we could never spend.
	if err := c.verifyReceiveProofs(proofs); err != nil {
		return err
	}

	// Only now that the proofs are known to be valid do the outputs of
	// the fragment become those of the V2 event.
	if addr.Version >= address.V2 {
		ctxt, cancel := c.CtxBlocking()
		_, err := c.cfg.AddrBook.SetEventOutputs(
			ctxt, addr, op, outputs,
		)
		cancel()
		if err != nil {
			return fmt.Errorf("unable to set event outputs: %w",
				err)
		}
	}

	for _, addrProof := range proofs {
		if err := c.importProof(addrProof); err != nil {
			return err
		}
	}

	return nil
}

// fetchProof fetches the proof for the given address and outpoint from the
// proof courier service. It returns no proof if the context is done.
func (c *Custodian) fetchProof(ctx context.Context, addr *address.Tap,
	op wire.OutPoint, assetID asset.ID,
	scriptKey asset.ScriptKey) (*proof.AnnotatedProof, error) {

	scriptKeyBytes := scriptKey.PubKey.SerializeCompressed()
	log.Debugf("Waiting to receive proof for script key %x", scriptKeyBytes)

	// Initiate proof courier service handle from the proof courier address
	// found in the Tap address.
	courier, err := c.cfg.ProofCourierDispatcher.NewCourier(
		ctx, &addr.ProofCourierAddr, true,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to initiate proof courier "+
			"service handle: %w", err)
	}

	// The courier publishes its events, such as backoff waits, to our
	// status event subscribers, through our publisher, which guards them.
	courier.SetEventPublisher(c.publishSubscriberStatusEvent)

	// Sleep to give the sender an opportunity to transfer the proof to the
	// proof courier service. Without this delay our first attempt at
	// retrieving the proof will very likely fail. We should expect
	// retrieval success before this delay.
	select {
	case <-time.After(c.cfg.ProofRetrievalDelay):
		log.Trace("Done with initial delay, now attempting to " +
			"retrieve proof")

	case <-ctx.Done():
		return nil, nil
	}

	// Attempt to receive proof via proof courier service.
	recipient := proof.Recipient{
		ScriptKey: scriptKey.PubKey,
		AssetID:   assetID,
		Amount:    addr.Amount,
	}
	loc := proof.Locator{
		AssetID:   &assetID,
		GroupKey:  addr.GroupKey,
		ScriptKey: *scriptKey.PubKey,
		OutPoint:  &op,
	}

	log.Tracef("Attempting to receive proof for script key %x",
		scriptKey.PubKey.SerializeCompressed())

	addrProof, err := courier.ReceiveProof(ctx, recipient, loc)
	if err != nil {
		return nil, fmt.Errorf("unable to receive proof using "+
			"courier: %w", err)
	}

	log.Debugf("Proof received (script_key=%x, asset_id=%x)",
		scriptKeyBytes, assetID[:])

	return addrProof, nil
}

// verifyReceiveProofs fully verifies every received proof of a receive. Each
// proof gets the same timeout as its import.
func (c *Custodian) verifyReceiveProofs(
	proofs []*proof.AnnotatedProof) error {

	verifier := c.cfg.ProofVerifier
	if verifier == nil {
		verifier = &proof.BaseVerifier{}
	}

	for _, addrProof := range proofs {
		ctx, cancel := c.CtxBlocking()
		_, err := verifier.Verify(
			ctx, bytes.NewReader(addrProof.Blob),
			c.verifierCtx(ctx, nil),
		)
		cancel()
		if err != nil {
			return fmt.Errorf("unable to verify received proof: "+
				"%w", err)
		}
	}

	return nil
}

// importProof verifies a received proof and takes the asset it proves into
// custody.
func (c *Custodian) importProof(addrProof *proof.AnnotatedProof) error {
	ctx, cancel := c.CtxBlocking()
	defer cancel()

	err := c.StakeReceive(ctx, addrProof)
	if err != nil {
		var assetID []byte
		if addrProof.AssetID != nil {
			assetID = addrProof.AssetID[:]
		}

		return fmt.Errorf("unable to import proofs script_key=%x, "+
			"asset_id=%x: %w",
			addrProof.ScriptKey.SerializeCompressed(), assetID, err)
	}

	// The proof is now verified and in custody. We will now finalize
	// handling the proof like we would with any other newly received
	// proof.
	c.proofSubscription.NewItemCreated.ChanIn() <- addrProof.Blob

	return nil
}

// checkProofOutputs returns an error unless the proofs match the given outputs
// one to one: the asset of each proof must match the address and be one of the
// outputs, with that output's script key and amount, and no two proofs may be
// of the same output.
func checkProofOutputs(addr *address.AddrWithKeyInfo,
	outputs map[asset.ID]address.AssetOutput,
	proofs []*proof.AnnotatedProof) error {

	if len(proofs) != len(outputs) {
		return fmt.Errorf("received %d proofs for %d outputs",
			len(proofs), len(outputs))
	}

	seen := make(map[asset.ID]struct{}, len(proofs))
	for _, addrProof := range proofs {
		tip, err := addrProof.Blob.AsSingleProof()
		if err != nil {
			return fmt.Errorf("unable to decode proof: %w", err)
		}

		assetID := tip.Asset.ID()
		if !AddrMatchesAsset(addr, &tip.Asset) {
			return fmt.Errorf("received asset %s doesn't match "+
				"address", assetID)
		}

		output, ok := outputs[assetID]
		if !ok {
			return fmt.Errorf("received asset %s has no output",
				assetID)
		}

		// A courier could return the proof of one output at the
		// locator of another, which would leave that other output
		// unchecked.
		if _, ok := seen[assetID]; ok {
			return fmt.Errorf("received more than one proof of "+
				"asset %s", assetID)
		}
		seen[assetID] = struct{}{}

		scriptKey := tip.Asset.ScriptKey.PubKey
		if scriptKey == nil || output.ScriptKey.PubKey == nil ||
			!scriptKey.IsEqual(output.ScriptKey.PubKey) {

			return fmt.Errorf("received asset %s doesn't have "+
				"the script key of its output", assetID)
		}

		if tip.Asset.Amount != output.Amount {
			return fmt.Errorf("received amount %d of asset %s "+
				"doesn't match output amount %d",
				tip.Asset.Amount, assetID, output.Amount)
		}
	}

	return nil
}

// ErrUndisclosedAssets is returned for a receive whose anchor output commits
// to assets that its proofs don't disclose.
var ErrUndisclosedAssets = errors.New("anchor output commits to assets the " +
	"proofs do not disclose")

// verifyReceiveOutput checks that the anchor output of a receive commits to
// exactly the assets of its proofs and the alt leaves they disclose. A wallet
// must re-anchor every asset of an output it spends, so it can't spend an
// output that holds an asset it has no proof for. The proofs are verified on
// import; a proof whose anchor transaction differs from the chain fails there.
func verifyReceiveOutput(addr *address.Tap, op wire.OutPoint,
	proofs []*proof.AnnotatedProof) error {

	if len(proofs) == 0 {
		return fmt.Errorf("no proofs for the receive in %v", op)
	}

	var (
		assets    []*asset.Asset
		altLeaves []asset.AltLeaf[asset.Asset]
		version   commitment.TapCommitmentVersion
		pkScript  []byte
	)
	for idx, addrProof := range proofs {
		tip, err := addrProof.Blob.AsSingleProof()
		if err != nil {
			return fmt.Errorf("unable to decode proof: %w", err)
		}

		if err := tip.Asset.Validate(); err != nil {
			return fmt.Errorf("proof for %v has invalid asset: %w",
				op, err)
		}

		if tip.OutPoint() != op {
			return fmt.Errorf("proof for %v anchors %v", op,
				tip.OutPoint())
		}

		commitmentProof := tip.InclusionProof.CommitmentProof
		if commitmentProof == nil {
			return fmt.Errorf("proof for %v has no commitment "+
				"proof", op)
		}

		if err := asset.ValidAltLeaves(tip.AltLeaves); err != nil {
			return fmt.Errorf("proof for %v has invalid alt "+
				"leaves: %w", op, err)
		}

		assets = append(assets, tip.Asset.Copy())

		proofVersion := commitmentProof.TaprootAssetProof.Version
		if idx == 0 {
			outIdx := tip.InclusionProof.OutputIndex
			if int(outIdx) >= len(tip.AnchorTx.TxOut) {
				return fmt.Errorf("proof for %v names output "+
					"%d of %d", op, outIdx,
					len(tip.AnchorTx.TxOut))
			}

			pkScript = tip.AnchorTx.TxOut[outIdx].PkScript
			altLeaves = asset.CopyAltLeaves(tip.AltLeaves)
			version = proofVersion

			continue
		}

		if proofVersion != version {
			return fmt.Errorf("proof for %v disagrees on "+
				"commitment version (%d != %d)", op,
				proofVersion, version)
		}

		sameAltLeaves, err := equalAltLeaves(altLeaves, tip.AltLeaves)
		if err != nil {
			return fmt.Errorf("unable to compare alt leaves "+
				"for %v: %w", op, err)
		}
		if !sameAltLeaves {
			return fmt.Errorf("%w: proofs disagree on alt leaves "+
				"for %v", ErrUndisclosedAssets, op)
		}
	}

	tapCommitment, err := commitment.FromAssets(&version, assets...)
	if err != nil {
		return fmt.Errorf("unable to build anchor commitment: %w", err)
	}

	err = tapCommitment.MergeAltLeaves(altLeaves)
	if err != nil {
		return fmt.Errorf("unable to merge alt leaves: %w", err)
	}

	script, _, _, err := tapsend.AnchorOutputScript(
		&addr.InternalKey, addr.TapscriptSibling, tapCommitment,
	)
	if err != nil {
		return fmt.Errorf("unable to build anchor script: %w", err)
	}

	if !bytes.Equal(script, pkScript) {
		return fmt.Errorf("%w: %v", ErrUndisclosedAssets, op)
	}

	return nil
}

// equalAltLeaves reports whether two valid alt leaf slices commit to the same
// set of leaves, regardless of slice order.
func equalAltLeaves(a, b []asset.AltLeaf[asset.Asset]) (bool, error) {
	if len(a) != len(b) {
		return false, nil
	}
	if len(a) == 0 {
		return true, nil
	}

	byKey := make(map[[32]byte][]byte, len(a))
	for _, leaf := range asset.FromAltLeaves(a) {
		node, err := leaf.Leaf()
		if err != nil {
			return false, err
		}

		byKey[leaf.AssetCommitmentKey()] = node.Value
	}

	for _, leaf := range asset.FromAltLeaves(b) {
		node, err := leaf.Leaf()
		if err != nil {
			return false, err
		}

		expected, ok := byKey[leaf.AssetCommitmentKey()]
		if !ok || !bytes.Equal(expected, node.Value) {
			return false, nil
		}
	}

	return true, nil
}

// mapToTapAddr attempts to match a transaction output to a Taproot Asset
// address. If a matching address is found, an event is created for it. If an
// event already exists, it is updated with the current transaction information.
func (c *Custodian) mapToTapAddr(walletTx *lndclient.Transaction,
	outputIdx uint32, op wire.OutPoint) (*address.Tap, error) {

	taprootKey, err := proof.ExtractTaprootKey(walletTx.Tx, outputIdx)
	if err != nil {
		return nil, fmt.Errorf("error extracting taproot key: %w", err)
	}

	ctxt, cancel := c.WithCtxQuit()
	addr, err := c.cfg.AddrBook.AddrByTaprootOutput(ctxt, taprootKey)
	cancel()
	switch {
	// There is no Taproot Asset address that expects an asset for the given
	// on-chain output. This probably wasn't a Taproot Asset transaction at
	// all then.
	case errors.Is(err, address.ErrNoAddr):
		return nil, nil

	case err != nil:
		return nil, fmt.Errorf("error querying addresses by Taproot "+
			"Asset key: %w", err)
	}

	addrStr, err := addr.EncodeAddress()
	if err != nil {
		return nil, fmt.Errorf("unable to encode address: %w", err)
	}

	// Skip already completed events.
	ctxt, cancel = c.CtxBlocking()
	existingEvent, err := c.cfg.AddrBook.QueryEvent(ctxt, addr, op)
	cancel()
	switch {
	// Skip events that are already completed.
	case err == nil && existingEvent.Status >= address.StatusCompleted:
		log.Debugf("Skiping already completed inbound asset transfer "+
			"(asset_id=%x) for Taproot Asset address %s in %s",
			addr.AssetID[:], addrStr, op.String())

		return nil, nil

	// If we don't have an event yet, we'll create a new one further below.
	case errors.Is(err, address.ErrNoEvent):
		// Continue below.

	// Something went wrong while querying for events.
	case err != nil:
		return nil, fmt.Errorf("error querying event: %w", err)
	}

	// Make sure we have an event registered for the transaction, since it
	// is now clear that it is an incoming asset that is being received with
	// a Taproot Asset address.
	log.Infof("Found inbound asset transfer (asset_id=%x) for Taproot "+
		"Asset address %s in %s", addr.AssetID[:], addrStr, op.String())

	status := address.StatusTransactionDetected
	if walletTx.Confirmations > 0 {
		status = address.StatusTransactionConfirmed
	}

	// This code path is only for V0 and V1 addresses, which only have a
	// single output.
	if addr.UsesSendManifests() {
		return nil, fmt.Errorf("unexpected wallet transaction "+
			"detected for unsupported address: %v", addr.String())
	}

	sendOutputs := map[asset.ID]address.AssetOutput{
		addr.AssetID: {
			Amount: addr.Amount,
			ScriptKey: asset.ScriptKey{
				PubKey:           &addr.ScriptKey,
				TweakedScriptKey: &addr.ScriptKeyTweak,
			},
		},
	}

	xfer, err := address.NewTransferFromWalletTx(
		addr, addrWalletTx(walletTx), outputIdx, sendOutputs,
	)
	if err != nil {
		return nil, fmt.Errorf("error creating event source: %w", err)
	}

	// Block here, a shutdown can wait on this operation.
	ctxt, cancel = c.CtxBlocking()
	event, err := c.cfg.AddrBook.GetOrCreateEvent(ctxt, status, xfer)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("error creating event: %w", err)
	}

	c.publishSubscriberStatusEvent(NewAssetReceiveEvent(
		*event.Addr.Tap, event.Outpoint, event.ConfirmationHeight,
		status,
	))

	// Let's update our cache of ongoing events.
	c.events[op] = event

	return addr.Tap, nil
}

// importAddrToWallet imports the given Taproot Asset address into the
// lnd-internal btcwallet instance by tracking the on-chain Taproot output key
// the assets must be sent to in order to be received.
func (c *Custodian) importAddrToWallet(ctx context.Context,
	addr *address.AddrWithKeyInfo) error {

	addrStr, err := addr.EncodeAddress()
	if err != nil {
		return fmt.Errorf("unable to encode address: %w", err)
	}

	// V2 addresses aren't added to the internal wallet as an on-chain
	// address, they can't be detected by watching the chain at all. We'll
	// not mark them as managed (meaning we have processed and imported it)
	// in the address book, that way we'll always receive the full list of
	// V2 addresses at startup as well (we query for non-managed addresses
	// in Start, which will always include all v2 addresses as we never set
	// them as managed).
	if addr.Version >= address.V2 {
		startBlock := c.mboxRequestStartHeight.Load()

		// A start block of 0 would mean to the server that we don't
		// want to receive any previous messages
		// (MessageFilter.DeliverExisting() would return false). So we
		// set the block to 1.
		if startBlock == 0 {
			startBlock = 1
		}

		rawScriptKey := addr.ScriptKeyTweak.RawKey
		log.Infof("Subscribing to mailbox updates for Taproot Asset "+
			"address receiver=%x (index=%d), startBlock=%d, "+
			"addr=%s", rawScriptKey.PubKey.SerializeCompressed(),
			rawScriptKey.Index, startBlock, addrStr)

		return c.mboxSubscriptions.Subscribe(
			ctx, addr.ProofCourierAddr, rawScriptKey,
			mbox.MessageFilter{
				StartBlock: startBlock,
			},
		)
	}

	// Let's not be interrupted by a shutdown.
	ctxt, cancel := c.CtxBlocking()
	defer cancel()

	p2trAddr, err := c.cfg.WalletAnchor.ImportTaprootOutput(
		ctxt, &addr.TaprootOutputKey,
	)
	switch {
	case err == nil:
		log.Warnf("Taproot addr %v was already added to "+
			"wallet before, skipping", p2trAddr.String())

	// On restart, we'll get an error that the output has already
	// been added to the wallet, so we'll catch this now and move
	// along if so.
	case strings.Contains(err.Error(), "already exists"):

	default:
		return err
	}

	log.Infof("Imported Taproot Asset address %v into wallet", addrStr)
	if p2trAddr != nil {
		log.Infof("Watching p2tr address %v on chain", p2trAddr)
	}

	return c.cfg.AddrBook.SetAddrManaged(ctxt, addr, time.Now())
}

// handleMailboxMessages processes the received mailbox messages and attempts
// to decrypt them. If successful, it will then attempt to receive proofs for
// the contained SendFragment messages using the proof courier service. A
// message that can't be decrypted or processed is skipped.
func (c *Custodian) handleMailboxMessages(msgs *mbox.ReceivedMessages) error {
	ctx, cancel := c.WithCtxQuitNoTimeout()
	defer cancel()

	receiver := msgs.Receiver
	tapAddr, err := c.cfg.AddrBook.AddrByScriptKeyAndVersion(
		ctx, receiver.PubKey, address.V2,
	)
	if err != nil {
		if errors.Is(err, address.ErrNoAddr) {
			return fmt.Errorf("no Taproot Asset address found for "+
				"receiver %x: %w",
				receiver.PubKey.SerializeCompressed(), err)
		}
		return fmt.Errorf("error querying address by script key: %w",
			err)
	}

	var maxMsgBlockHeight uint32
msgLoop:
	for _, mboxMsg := range msgs.Messages {
		// Decrypt the mailbox message using the receiver's key.
		log.Debugf("Decrypting mailbox message with ID %d for %x",
			mboxMsg.MessageId,
			receiver.PubKey.SerializeCompressed())

		fragment, err := c.decryptMailboxMsg(
			ctx, receiver, mboxMsg.EncryptedPayload,
		)
		if err != nil {
			// If we can't decrypt the message, we'll log the
			// error but continue processing the next message. This
			// way nobody can corrupt our state by sending us a
			// malformed message.
			log.Errorf("Unable to decrypt mailbox message: %v", err)

			continue
		}

		log.Debugf("Received fragment with %d outputs",
			len(fragment.Outputs))

		op := fragment.OutPoint
		err = checkFragmentOutputs(tapAddr.Tap, fragment)
		if err != nil {
			c.publishSubscriberStatusEvent(
				NewAssetReceiveErrorEvent(
					err, *tapAddr.Tap, op, 0,
					address.StatusTransactionDetected,
				),
			)

			log.Errorf("Send fragment doesn't match address: %v",
				err)

			continue
		}

		outputs := make(map[asset.ID]address.AssetOutput)
		for assetID, output := range fragment.Outputs {
			scriptKey, err := asset.DeriveUniqueScriptKey(
				*receiver.PubKey, assetID,
				output.DerivationMethod,
			)
			if err != nil {
				errEvent := NewAssetReceiveErrorEvent(
					err, *tapAddr.Tap, op, 0,
					address.StatusTransactionDetected,
				)
				c.publishSubscriberStatusEvent(errEvent)

				log.Errorf("Unable to derive script key for "+
					"asset: %v", err)

				continue msgLoop
			}

			err = c.cfg.AddrBook.InsertScriptKey(
				ctx, scriptKey, scriptKey.Type,
			)
			if err != nil {
				errEvent := NewAssetReceiveErrorEvent(
					err, *tapAddr.Tap, op, 0,
					address.StatusTransactionDetected,
				)
				c.publishSubscriberStatusEvent(errEvent)

				log.Errorf("Unable to insert script key into "+
					"address book: %v", err)

				continue msgLoop
			}

			log.Tracef("Expecting to fetch proof for outpoint %s "+
				"and script key %x", op.String(),
				scriptKey.PubKey.SerializeCompressed())

			outputs[assetID] = address.AssetOutput{
				Amount:    output.Amount,
				ScriptKey: scriptKey,
			}
		}

		// If we've already fully processed this event, we can skip it.
		event, err := c.cfg.AddrBook.QueryEvent(
			ctx, tapAddr, fragment.OutPoint,
		)
		if err == nil && event.Status == address.StatusCompleted &&
			event.HasAllProofs {

			log.Infof("Received mailbox message for outpoint %v "+
				"but was already fully processed previously, "+
				"skipping", event.Outpoint)

			// The message has served its purpose, so we remove
			// it from the server, as we do after receiving its
			// proofs. This is best-effort as well.
			msgID := mboxMsg.MessageId
			serverURL := tapAddr.ProofCourierAddr
			c.Goroutine(func() error {
				_, err := c.removeMailboxMessages(
					serverURL, receiver, []uint64{msgID},
				)

				return err
			}, func(err error) {
				log.Warnf("Error removing mailbox message: %v",
					err)
			})

			continue
		}

		// The block mentioned in the fragment must be on chain at the
		// fragment's block height.
		err = c.cfg.ChainBridge.VerifyBlock(
			ctx, fragment.BlockHeader, fragment.BlockHeight,
		)
		if err != nil {
			c.publishSubscriberStatusEvent(
				NewAssetReceiveErrorEvent(
					err, *tapAddr.Tap, op,
					0, address.StatusTransactionDetected,
				),
			)

			log.Errorf("Unable to verify block %s at height %d: "+
				"%v", fragment.BlockHeader.BlockHash(),
				fragment.BlockHeight, err)

			continue
		}

		// Let's now make sure we can fetch the block mentioned in the
		// fragment, so we can extract the transaction from it.
		block, err := c.cfg.ChainBridge.GetBlock(
			ctx, fragment.BlockHeader.BlockHash(),
		)
		if err != nil {
			c.publishSubscriberStatusEvent(
				NewAssetReceiveErrorEvent(
					err, *tapAddr.Tap, op,
					0, address.StatusTransactionDetected,
				),
			)

			log.Errorf("Unable to fetch block %s: %v",
				fragment.BlockHeader.BlockHash(), err)

			continue
		}

		eventSrc, err := address.NewTransferFromFragment(
			tapAddr, block, fragment, outputs,
		)
		if err != nil {
			c.publishSubscriberStatusEvent(
				NewAssetReceiveErrorEvent(
					err, *tapAddr.Tap, op,
					0, address.StatusTransactionDetected,
				),
			)

			log.Errorf("Unable to create event source from "+
				"fragment: %v", err)

			continue
		}

		// We have all the information we need to create a new address
		// event for this fragment.
		// Block here, a shutdown can wait on this operation.
		ctxt, cancel := c.CtxBlocking()
		event, err = c.cfg.AddrBook.GetOrCreateEvent(
			ctxt, address.StatusTransactionConfirmed, eventSrc,
		)
		cancel()
		if err != nil {
			c.publishSubscriberStatusEvent(
				NewAssetReceiveErrorEvent(
					err, *tapAddr.Tap, op,
					0, address.StatusTransactionDetected,
				),
			)

			log.Errorf("Unable to create event: %v", err)

			continue
		}

		// Let's update our cache of ongoing events.
		c.events[op] = event

		// We'll want to ratchet forward the start block height for new
		// mailbox queries, so we don't always receive the same events
		// over and over again. We'll use the maximum block height
		// from this set of messages.
		if fragment.BlockHeight > maxMsgBlockHeight {
			maxMsgBlockHeight = fragment.BlockHeight
		}

		// Now that we've seen this output confirm on chain, we'll
		// launch a goroutine to use the ProofCourier to import the
		// proof into our local DB. Once the proof is imported, we'll
		// remove the mailbox message from the server.
		msgID := mboxMsg.MessageId
		serverURL := tapAddr.ProofCourierAddr
		c.publishSubscriberStatusEvent(NewAssetReceiveEvent(
			*tapAddr.Tap, fragment.OutPoint,
			fragment.BlockHeight,
			address.StatusTransactionConfirmed,
		))
		c.Goroutine(func() error {
			err := c.receiveProofs(
				tapAddr, fragment.OutPoint, outputs,
				fragment.BlockHeight,
			)
			if err != nil {
				return err
			}

			// Proofs received successfully, remove the mailbox
			// message from the server. This is best-effort:
			// the proofs are already imported, so we only
			// log the error.
			_, err = c.removeMailboxMessages(
				serverURL, receiver, []uint64{msgID},
			)
			if err != nil {
				log.Warnf("Error removing mailbox "+
					"message: %v", err)
			}

			return nil
		}, func(err error) {
			c.publishSubscriberStatusEvent(
				NewAssetReceiveErrorEvent(
					err, *tapAddr.Tap, op,
					fragment.BlockHeight, event.Status,
				),
			)

			log.Errorf("Unable to receive proof: %v", err)
		})
	}

	if c.mboxRequestStartHeight.Load() < maxMsgBlockHeight {
		log.Debugf("Updating mailbox request start height to %d",
			maxMsgBlockHeight)

		// Update the start block height for new mailbox queries, so
		// we don't always receive the same events over and over again.
		c.mboxRequestStartHeight.Store(maxMsgBlockHeight)
	}

	return nil
}

// removeMailboxMessages attempts to remove the specified messages from the
// mailbox server.
func (c *Custodian) removeMailboxMessages(serverURL url.URL,
	receiver keychain.KeyDescriptor,
	messageIDs []uint64) (uint64, error) {

	ctx, cancel := c.WithCtxQuit()
	defer cancel()

	numRemoved, err := c.mboxSubscriptions.RemoveMessages(
		ctx, serverURL, receiver, messageIDs,
	)
	if err != nil {
		return 0, fmt.Errorf("unable to remove mailbox messages "+
			"%v from %s: %w", messageIDs, serverURL.Host, err)
	}

	log.Debugf("Removed %d/%d mailbox messages from %s", numRemoved,
		len(messageIDs), serverURL.Host)

	return numRemoved, nil
}

// decryptMailboxMsg decrypts a mailbox message using the receiver's key and
// returns the decoded SendFragment message.
func (c *Custodian) decryptMailboxMsg(ctx context.Context,
	receiverKey keychain.KeyDescriptor, msg []byte) (*proof.SendFragment,
	error) {

	deriveSharedKey := func(ctx context.Context,
		senderKey *btcec.PublicKey) ([sha256.Size]byte, error) {

		return c.cfg.Signer.DeriveSharedKey(
			ctx, senderKey, &receiverKey.KeyLocator,
		)
	}

	return proof.DecryptSendFragment(ctx, msg, deriveSharedKey)
}

// checkFragmentOutputs returns an error if, for an address without a group key,
// an output of the send fragment is for an asset other than the address's, or
// if, for an address with a non-zero amount, the output amounts don't add up
// to the address's amount.
func checkFragmentOutputs(addr *address.Tap,
	fragment *proof.SendFragment) error {

	var total uint64
	for assetID, output := range fragment.Outputs {
		if addr.GroupKey == nil && assetID != addr.AssetID {
			return fmt.Errorf("output asset ID %v doesn't match "+
				"address asset ID %v", assetID, addr.AssetID)
		}

		sum := total + output.Amount
		if sum < total {
			return fmt.Errorf("output amounts overflow")
		}
		total = sum
	}

	if addr.Amount != 0 && total != addr.Amount {
		return fmt.Errorf("output amounts add up to %d, address "+
			"amount is %d", total, addr.Amount)
	}

	return nil
}

// checkProofAvailable checks the proof storage if a proof for the given event
// is already available. If it is, and it checks out, the event is updated.
func (c *Custodian) checkProofAvailable(event *address.Event) (bool, error) {
	ctxt, cancel := c.WithCtxQuit()
	defer cancel()

	c.publishSubscriberStatusEvent(NewAssetReceiveEvent(
		*event.Addr.Tap, event.Outpoint, event.ConfirmationHeight,
		address.StatusTransactionConfirmed,
	))

	// The proofs of a V2 receive are only imported by receiveProofs,
	// which first checks that they disclose the full content of the
	// anchor output.
	if event.Addr.UsesSendManifests() {
		return false, nil
	}

	// We check if the local proof is already available. We check the same
	// source that would notify us and not the proof archive (which might
	// be a multi archiver that includes file based storage) to make sure
	// the proof is available in the relational database. If the proof is
	// not in the DB, we can't update the event.
	locator := proof.Locator{
		AssetID:   fn.Ptr(event.Addr.AssetID),
		GroupKey:  event.Addr.GroupKey,
		ScriptKey: event.Addr.ScriptKey,
		OutPoint:  &event.Outpoint,
	}
	blob, err := c.cfg.ProofNotifier.FetchProof(ctxt, locator)
	switch {
	case errors.Is(err, proof.ErrProofNotFound):
		return false, nil

	case err != nil:
		return false, fmt.Errorf("error fetching proof for event: %w",
			err)
	}

	// At this point, we expect the proof to be a full file, containing the
	// whole provenance chain (as required by implementers of the
	// proof.NotifyArchiver.FetchProof() method). So if we don't we can't
	// continue.
	if !blob.IsFile() {
		return false, fmt.Errorf("expected proof to be a full file, " +
			"but got something else")
	}

	// In case we missed a notification from the local universe and didn't
	// previously import the proof (for example because we were shutting
	// down), we could be in a situation where the local database doesn't
	// have the proof yet. So we make sure to import it now.
	err = c.assertProofInLocalArchive(&proof.AnnotatedProof{
		Locator: locator,
		Blob:    blob,
	})
	if err != nil {
		return false, fmt.Errorf("error asserting proof in local "+
			"archive: %w", err)
	}

	file, err := blob.AsFile()
	if err != nil {
		return false, fmt.Errorf("error extracting proof file: %w", err)
	}

	// Exit early on empty proof (shouldn't happen outside of test cases).
	if file.IsEmpty() {
		return false, fmt.Errorf("archive contained empty proof file")
	}

	lastProof, err := file.LastProof()
	if err != nil {
		return false, fmt.Errorf("error fetching last proof: %w", err)
	}

	// The proof might be an old state, let's make sure it matches our event
	// before marking the inbound asset transfer as complete.
	if AddrMatchesAsset(event.Addr, &lastProof.Asset) {
		return true, c.setReceiveCompleted(event, blob)
	}

	return false, nil
}

// mapProofToEvent inspects a new proof and attempts to match it to an existing
// and pending address event. If a proof successfully matches the desired state
// of the address, that completes the inbound transfer of an asset.
func (c *Custodian) mapProofToEvent(p proof.Blob) error {
	// We arrive here if we are notified about a new proof. The notification
	// interface allows that proof to be a single transition proof. So if
	// we don't have a full file yet, we need to fetch it now. The
	// proof.NotifyArchiver.FetchProof() method will return the full file as
	// per its Godoc.
	var (
		proofBlob = p
		lastProof *proof.Proof
		err       error
	)
	if !p.IsFile() {
		log.Debugf("Received single proof, inspecting if matches event")
		lastProof, err = p.AsSingleProof()
		if err != nil {
			// No error event published here since we haven't
			// matched this proof to any address event yet.
			return fmt.Errorf("error decoding proof: %w", err)
		}

		// Before we go ahead and fetch the full file, let's make sure
		// we are actually interested in this proof. We need to do this
		// because we receive all transfer proofs inserted into the
		// local universe here. So they could just be from a proof sync
		// run and not actually be for an address we are interested in.
		// We capture the matching event so we can use it in error
		// paths to publish error events to subscribers.
		matchingEvent, ok := c.events[lastProof.OutPoint()]
		eventMatches := ok &&
			EventMatchesProof(matchingEvent, lastProof)
		if !eventMatches {
			log.Debugf("Proof doesn't match any events, skipping.")
			return nil
		}

		// The proofs of a V2 receive are only imported by
		// receiveProofs, which first checks that they disclose the
		// full content of the anchor output. A proof that reaches us
		// through the local universe is left to that path.
		if matchingEvent.Addr.UsesSendManifests() {
			log.Debugf("Leaving proof for V2 receive %v to the "+
				"proof courier", matchingEvent.Outpoint)

			return nil
		}

		ctxt, cancel := c.WithCtxQuit()
		defer cancel()

		loc := proof.Locator{
			AssetID:   fn.Ptr(lastProof.Asset.ID()),
			ScriptKey: *lastProof.Asset.ScriptKey.PubKey,
			OutPoint:  fn.Ptr(lastProof.OutPoint()),
		}
		if lastProof.Asset.GroupKey != nil {
			loc.GroupKey = &lastProof.Asset.GroupKey.GroupPubKey
		}

		log.Debugf("Received single proof, fetching full file")
		proofBlob, err = c.cfg.ProofNotifier.FetchProof(ctxt, loc)
		if err != nil {
			c.publishSubscriberStatusEvent(
				NewAssetReceiveErrorEvent(
					err, *matchingEvent.Addr.Tap,
					matchingEvent.Outpoint,
					matchingEvent.ConfirmationHeight,
					matchingEvent.Status,
				),
			)

			return fmt.Errorf("error fetching full proof file for "+
				"event: %w", err)
		}

		// Do we already have this proof in our main archive? This
		// should only be false if we got the notification from our
		// local universe instead of the local proof archive (which the
		// couriers use). This is mainly an optimization to make sure we
		// don't unnecessarily overwrite the proofs in our main archive.
		err := c.assertProofInLocalArchive(&proof.AnnotatedProof{
			Locator: loc,
			Blob:    proofBlob,
		})
		if err != nil {
			c.publishSubscriberStatusEvent(
				NewAssetReceiveErrorEvent(
					err, *matchingEvent.Addr.Tap,
					matchingEvent.Outpoint,
					matchingEvent.ConfirmationHeight,
					matchingEvent.Status,
				),
			)

			return fmt.Errorf("error asserting proof in local "+
				"archive: %w", err)
		}
	}

	// Now we can be sure we have a file.
	file, err := proofBlob.AsFile()
	if err != nil {
		return fmt.Errorf("error extracting proof file: %w", err)
	}

	// Exit early on empty proof (shouldn't happen outside of test cases).
	if file.IsEmpty() {
		log.Warnf("Received empty proof file!")
		return nil
	}

	// We got the proof from the multi archiver, which verifies it before
	// giving it to us. So we don't have to verify them again and can
	// directly look at the last state. We can skip extracting the last
	// proof if we started out with a single proof in the first place, which
	// we already parsed above.
	if lastProof == nil {
		lastProof, err = file.LastProof()
		if err != nil {
			return fmt.Errorf("error fetching last proof: %w", err)
		}
	}
	log.Infof("Received new proof file for asset_id=%s, script_key=%x,"+
		"version=%d, num_proofs=%d", lastProof.Asset.ID().String(),
		lastProof.Asset.ScriptKey.PubKey.SerializeCompressed(),
		file.Version, file.NumProofs())

	// Check if any of our in-flight events match the last proof's state.
	for _, event := range c.events {
		// The outputs of a V2 event are set once the proofs of a send
		// fragment were checked against them, which the cached event
		// may predate. So we match the proof against the event as the
		// database holds it.
		if event.Addr.UsesSendManifests() &&
			event.Outpoint == lastProof.OutPoint() {

			ctxt, cancel := c.WithCtxQuit()
			dbEvent, err := c.cfg.AddrBook.QueryEvent(
				ctxt, event.Addr, event.Outpoint,
			)
			cancel()
			if err != nil {
				c.publishSubscriberStatusEvent(
					NewAssetReceiveErrorEvent(
						err, *event.Addr.Tap,
						event.Outpoint,
						event.ConfirmationHeight,
						event.Status,
					),
				)

				return fmt.Errorf("error querying event: %w",
					err)
			}

			event = dbEvent
			c.events[event.Outpoint] = event
		}

		matches := EventMatchesProof(event, lastProof)
		if !matches {
			log.Debugf("Proof with op %s doesn't match event with "+
				"op %s, skipping", lastProof.OutPoint(),
				event.Outpoint)

			continue
		}

		c.publishSubscriberStatusEvent(NewAssetReceiveEvent(
			*event.Addr.Tap, event.Outpoint,
			event.ConfirmationHeight, address.StatusProofReceived,
		))

		log.Debugf("Proof received for event %s", event.Outpoint)

		// Importing a proof already creates the asset in the
		// database. Therefore, all we need to do is update the
		// state of the address event to mark it as completed
		// successfully.
		err = c.setReceiveCompleted(event, proofBlob)
		if err != nil {
			c.publishSubscriberStatusEvent(
				NewAssetReceiveErrorEvent(
					err, *event.Addr.Tap, event.Outpoint,
					event.ConfirmationHeight, event.Status,
				),
			)

			return fmt.Errorf("error updating event: %w", err)
		}
	}

	return nil
}

// assertProofInLocalArchive checks if the proof is already in the local proof
// archive. If it isn't, it is imported now.
func (c *Custodian) assertProofInLocalArchive(p *proof.AnnotatedProof) error {
	ctxt, cancel := c.WithCtxQuit()
	defer cancel()

	haveProof, err := c.cfg.ProofArchive.HasProof(ctxt, p.Locator)
	if err != nil {
		return fmt.Errorf("error checking if proof is available: %w",
			err)
	}

	// We don't have the proof yet, or not in all backends, so we
	// need to import it now — unless the anchoring watcher has
	// abandoned the receive it attests, in which case the copy we
	// hold outlived the compensation and must not re-materialize
	// what it withdrew.
	if !haveProof {
		if err := c.StakeReceive(ctxt, p); err != nil {
			return fmt.Errorf("error importing proof file into "+
				"main archive: %w", err)
		}
	}

	return nil
}

// setReceiveCompleted updates the address event in the database to mark it as
// completed successfully and to link it to the proof we received.
//
// Recovery invariant. The proof import and the registration commit
// together (StakeReceive), so the receiver never holds an asset the
// watcher does not: the only window left is between that transaction
// and CompleteEvent, and the custodian's startup path recovers it —
// the address event stays at its pre-Completed status, inspectWalletTx
// re-drives the pipeline for its wallet transaction, and the flow
// lands back here. StakeReceive tolerates the repeat (a held proof is
// not imported twice, a registered anchoring attaches) and
// CompleteEvent is the final act that closes the resume window.
func (c *Custodian) setReceiveCompleted(event *address.Event,
	proofBlob proof.Blob) error {

	// Let's not be interrupted by a shutdown.
	ctxt, cancel := c.CtxBlocking()
	defer cancel()

	// The proof is created after a single confirmation. To make sure we
	// notice if the anchor transaction is re-organized out of the chain,
	// the receive stakes its state on the re-org watcher as a
	// speculative anchoring; its handlers converge received state to
	// whatever the chain answers. A file that cannot be staked — its
	// tip lacks block context and it has no trigger to watch — is
	// refused rather than held: the receiver never keeps an asset
	// nothing watches.
	err := c.StakeReceive(ctxt, &proof.AnnotatedProof{Blob: proofBlob})
	if err != nil {
		return fmt.Errorf("error staking received proof: %w", err)
	}

	// Do we have all proofs for all outputs of the event? If not, then we
	// can't complete the event yet. We'll be called again here with more
	// proofs once the sender sends them to us. The database is the
	// authority on what the receive holds — the proof-file mirror
	// trails it through the outbox, and a mirror still catching up
	// must not hold the event back.
	var receivedProofs []*proof.AnnotatedProof
	for assetID, output := range event.Outputs {
		loc := proof.Locator{
			AssetID:   &assetID,
			GroupKey:  event.Addr.GroupKey,
			ScriptKey: *output.ScriptKey.PubKey,
			OutPoint:  &event.Outpoint,
		}
		haveProof, err := c.cfg.AnchoringLog.HasReceivedProof(
			ctxt, loc,
		)
		if err != nil {
			return fmt.Errorf("error checking if proof is "+
				"available for asset %s: %w", assetID, err)
		}

		if !haveProof {
			log.Debugf("Proof for output with script key %x not "+
				"yet available, can't complete event yet",
				output.ScriptKey.PubKey.SerializeCompressed())

			return nil
		}

		// For an address that uses send manifests, the received asset
		// must match the address and the amount of the event output.
		if !event.Addr.UsesSendManifests() {
			continue
		}

		blob, received, err := c.receivedProof(ctxt, loc)
		if err != nil {
			return fmt.Errorf("error fetching received asset %s: "+
				"%w", assetID, err)
		}

		if !AddrMatchesAsset(event.Addr, received) {
			return fmt.Errorf("received asset %s doesn't match "+
				"address", assetID)
		}

		if received.Amount != output.Amount {
			return fmt.Errorf("received amount %d of asset %s "+
				"doesn't match event output amount %d",
				received.Amount, assetID, output.Amount)
		}

		receivedProofs = append(receivedProofs, &proof.AnnotatedProof{
			Locator: loc,
			Blob:    blob,
		})
	}

	// A proof can reach the archive by a path that doesn't check the
	// anchor output of a receive that uses send manifests, such as an
	// import over RPC. So the event is only completed once its proofs
	// disclose the full content of the output.
	if event.Addr.UsesSendManifests() {
		err = verifyReceiveOutput(
			event.Addr.Tap, event.Outpoint, receivedProofs,
		)
		if err != nil {
			return err
		}
	}

	log.Debugf("All proofs received for event %s, completing it",
		event.Outpoint)

	err = c.cfg.AddrBook.CompleteEvent(
		ctxt, event, address.StatusCompleted, event.Outpoint,
	)
	if err != nil {
		return fmt.Errorf("error completing event: %w", err)
	}

	// The event has been fully processed, no need to keep it in the cache
	// anymore.
	delete(c.events, event.Outpoint)

	// At this point the "receive" process is complete. We will now notify
	// all status event subscribers.
	// At this point the "receive" process is complete. We will now notify
	// all status event subscribers.
	c.publishSubscriberStatusEvent(NewAssetReceiveEvent(
		*event.Addr.Tap, event.Outpoint, event.ConfirmationHeight,
		address.StatusCompleted,
	))

	return nil
}

// receivedProof returns the proof that the proof archive holds for the given
// locator, and the asset of its last state.
func (c *Custodian) receivedProof(ctx context.Context,
	loc proof.Locator) (proof.Blob, *asset.Asset, error) {

	blob, err := c.cfg.ProofArchive.FetchProof(ctx, loc)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to fetch proof: %w", err)
	}

	file, err := blob.AsFile()
	if err != nil {
		return nil, nil, fmt.Errorf("unable to decode proof file: %w",
			err)
	}

	lastProof, err := file.LastProof()
	if err != nil {
		return nil, nil, fmt.Errorf("unable to decode last proof: %w",
			err)
	}

	return blob, &lastProof.Asset, nil
}

// RegisterSubscriber adds a new subscriber to the set of subscribers that will
// be notified of any new status update events.
func (c *Custodian) RegisterSubscriber(receiver *fn.EventReceiver[fn.Event],
	deliverExisting bool, deliverFrom time.Time) error {

	c.statusEventsSubsMtx.Lock()
	defer c.statusEventsSubsMtx.Unlock()

	c.statusEventsSubs[receiver.ID()] = receiver

	if deliverExisting {
		ctx := context.Background()
		events, err := c.cfg.AddrBook.QueryEvents(
			ctx, address.EventQueryParams{
				CreationTimeFrom: &deliverFrom,
			},
		)
		if err != nil {
			return fmt.Errorf("error querying events: %w", err)
		}

		for _, event := range events {
			newItemChan := receiver.NewItemCreated.ChanIn()
			newItemChan <- NewAssetReceiveEvent(
				*event.Addr.Tap, event.Outpoint,
				event.ConfirmationHeight, event.Status,
			)
		}
	}

	return nil
}

// publishSubscriberStatusEvent publishes an event to all status events
// subscribers.
func (c *Custodian) publishSubscriberStatusEvent(event fn.Event) {
	// Lock the subscriber mutex to ensure that we don't modify the
	// subscriber map while we're iterating over it.
	c.statusEventsSubsMtx.Lock()
	defer c.statusEventsSubsMtx.Unlock()

	for _, sub := range c.statusEventsSubs {
		if !fn.SendOrQuit(sub.NewItemCreated.ChanIn(), event, c.Quit) {
			log.Errorf("Unable publish status event, custodian " +
				"shutting down")
		}
	}
}

// RemoveSubscriber removes a subscriber from the set of status event
// subscribers.
func (c *Custodian) RemoveSubscriber(
	subscriber *fn.EventReceiver[fn.Event]) error {

	c.statusEventsSubsMtx.Lock()
	defer c.statusEventsSubsMtx.Unlock()

	_, ok := c.statusEventsSubs[subscriber.ID()]
	if !ok {
		return fmt.Errorf("status event subscriber with ID %d not "+
			"found", subscriber.ID())
	}

	subscriber.Stop()
	delete(c.statusEventsSubs, subscriber.ID())

	return nil
}

// addrWalletTx extracts the fields of a wallet transaction that an incoming
// address transfer is created from.
func addrWalletTx(tx *lndclient.Transaction) *address.WalletTx {
	return &address.WalletTx{
		Tx:            tx.Tx,
		Confirmations: tx.Confirmations,
		BlockHash:     tx.BlockHash,
		BlockHeight:   tx.BlockHeight,
	}
}

// hasWalletTaprootOutput returns true if one of the outputs of the given
// transaction is recognized by the wallet as belonging to us and is a Taproot
// output.
func hasWalletTaprootOutput(tx *lndclient.Transaction) bool {
	if tx == nil || len(tx.OutputDetails) == 0 {
		return false
	}

	for _, out := range tx.OutputDetails {
		if isWalletTaprootOutput(out) {
			return true
		}
	}

	return false
}

// isWalletTaprootOutput returns true if the given output is recognized by the
// wallet as belonging to us and is a Taproot output.
func isWalletTaprootOutput(out *lnrpc.OutputDetail) bool {
	const p2trType = lnrpc.OutputScriptType_SCRIPT_TYPE_WITNESS_V1_TAPROOT
	return out.IsOurAddress && out.OutputType == p2trType
}

// AddrMatchesAsset returns true if the given asset state (ID, group key,
// script key) matches the state represented in the address.
func AddrMatchesAsset(addr *address.AddrWithKeyInfo, a *asset.Asset) bool {
	// An asset without a script key can't match the address' script key.
	if a.ScriptKey.PubKey == nil {
		return false
	}

	groupKeyBothNil := (addr.GroupKey == nil) && (a.GroupKey == nil)
	groupKeyNoneNil := (addr.GroupKey != nil) && (a.GroupKey != nil)

	// If one of the group keys is not nil while the other one is, then we
	// can already exit here as we know things won't match up further.
	if !groupKeyBothNil && !groupKeyNoneNil {
		return false
	}

	groupKeyEqual := groupKeyNoneNil &&
		addr.GroupKey.IsEqual(&a.GroupKey.GroupPubKey)

	assetIDEqual := addr.AssetID == a.ID()

	scriptKeyEqual := addr.ScriptKey.IsEqual(a.ScriptKey.PubKey)

	pedersenScriptKey, err := addr.ScriptKeyForAssetID(a.ID())
	if err != nil {
		// If we can't derive the Pedersen version, we'll just return
		// false. This should never happen anyway, since the only
		// possible error paths are that we supply too much data (not
		// the case as we only pass the asset ID) or that we can't
		// derive a NUMS key for some reason, which is also super
		// unlikely.
		return false
	}
	pedersenScriptKeyEqual := pedersenScriptKey.IsEqual(a.ScriptKey.PubKey)

	log.Tracef("AddrMatchesAsset: id_equal=%v, group_key_equal=%v, "+
		"script_key_equal=%v, pedersen_script_key_equal=%v",
		assetIDEqual, groupKeyEqual, scriptKeyEqual,
		pedersenScriptKeyEqual)

	return (assetIDEqual || groupKeyEqual) &&
		(scriptKeyEqual || pedersenScriptKeyEqual)
}

// EventMatchesProof returns true if the given event matches the given proof.
// For an address that uses send manifests, the proof matches if its asset ID
// and script key are those of one of the event's outputs.
func EventMatchesProof(event *address.Event, p *proof.Proof) bool {
	log.Tracef("EventMatchesProof: event_op=%s, proof_op=%s",
		event.Outpoint, p.OutPoint())

	if event.Outpoint != p.OutPoint() {
		return false
	}

	if !event.Addr.UsesSendManifests() {
		return AddrMatchesAsset(event.Addr, &p.Asset)
	}

	output, ok := event.Outputs[p.Asset.ID()]

	return ok && output.ScriptKey.PubKey.IsEqual(p.Asset.ScriptKey.PubKey)
}

// verifierCtx returns a verifier context that can be used to verify proofs.
func (c *Custodian) verifierCtx(ctx context.Context,
	groupVerifier proof.GroupVerifier) proof.VerifierCtx {

	headerVerifier := tapnode.GenHeaderVerifier(ctx, c.cfg.ChainBridge)
	merkleVerifier := proof.DefaultMerkleVerifier
	if groupVerifier == nil {
		groupVerifier = c.cfg.GroupVerifier
	}

	return proof.VerifierCtx{
		HeaderVerifier: headerVerifier,
		MerkleVerifier: merkleVerifier,
		GroupVerifier:  groupVerifier,
		ChainLookupGen: c.cfg.ChainBridge,
		IgnoreChecker:  c.cfg.IgnoreChecker,
	}
}

// AddrImportStatus represents the outcome of waiting for an address import.
type AddrImportStatus uint8

const (
	// AddrImportStatusUndefined indicates that the import status is unknown
	// (for example because the wait context was canceled).
	AddrImportStatusUndefined = 0

	// AddrImportStatusSuccess indicates that the address import succeeded.
	AddrImportStatusSuccess = 1

	// AddrImportStatusError indicates that the address import failed.
	AddrImportStatusError = 2
)

// WaitForAddrImport waits on the given subscriber for a matching address import
// result (success or failure). It expects the subscriber to already be
// registered with the custodian. Returns status success, undefined (e.g. ctx
// canceled/timeout), or error (with the wrapped error).
func WaitForAddrImport(ctx context.Context, sub *fn.EventReceiver[fn.Event],
	addrStr string) (AddrImportStatus, error) {

	handleEvent := func(event fn.Event) (AddrImportStatus, error) {
		switch e := event.(type) {
		case *AddrImportCompleteEvent:
			eventAddr, err := e.Address.EncodeAddress()
			if err != nil {
				return AddrImportStatusError, fmt.Errorf(
					"encoding address: %w", err)
			}

			if eventAddr == addrStr {
				return AddrImportStatusSuccess, nil
			}

		case *AddrImportErrEvent:
			eventAddr, err := e.Address.EncodeAddress()
			if err != nil {
				return AddrImportStatusError, fmt.Errorf(
					"encoding address: %w", err)
			}

			if eventAddr == addrStr {
				return AddrImportStatusError, fmt.Errorf(
					"import address event: %w", e.Err)
			}
		}

		return AddrImportStatusUndefined, nil
	}

	for {
		select {
		case event := <-sub.NewItemCreated.ChanOut():
			status, err := handleEvent(event)
			if err != nil {
				return status, err
			}

			if status == AddrImportStatusSuccess {
				return status, nil
			}

		case <-ctx.Done():
			return AddrImportStatusUndefined, nil
		}
	}
}
