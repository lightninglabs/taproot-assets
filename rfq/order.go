package rfq

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/davecgh/go-spew/spew"
	"github.com/lightninglabs/lndclient"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/rfqmath"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	"github.com/lightninglabs/taproot-assets/tapfeatures"
	"github.com/lightningnetwork/lnd/graph/db/models"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnrpc/routerrpc"
	"github.com/lightningnetwork/lnd/lnutils"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/lightningnetwork/lnd/tlv"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// minInterceptorRetryBackoff is the initial delay we wait before we
	// re-establish a torn down HTLC interception stream.
	minInterceptorRetryBackoff = 500 * time.Millisecond

	// maxInterceptorRetryBackoff is the maximum delay we wait before we
	// re-establish a torn down HTLC interception stream.
	maxInterceptorRetryBackoff = 30 * time.Second

	// interceptorHealthyUptime is the duration an interception stream needs
	// to be up for before we consider it healthy and reset the retry
	// backoff.
	interceptorHealthyUptime = time.Minute

	// resolvedHtlcRetention is the duration after which we forget that we
	// resolved an HTLC, in case we never learn about its final state. This
	// is a fallback only, entries are normally removed as soon as lnd
	// reports the HTLC as settled or failed.
	resolvedHtlcRetention = 24 * time.Hour
)

// recoverableInterceptorErrs is the list of error strings that indicate that
// the HTLC interception stream was torn down for a reason that we can recover
// from by re-establishing the stream. See lnd's ErrCannotResume, ErrCannotFail
// and ErrFwdNotExists.
var recoverableInterceptorErrs = []string{
	"in the on-chain flow",
	"forward does not exist",
}

// ErrPeerInput is a sentinel error that marks errors that are caused solely by
// the peer-controlled content of an intercepted HTLC, such as malformed
// custom records, or an RFQ ID / channel SCID combination that doesn't match
// the stored policies. Such errors must be answered with a fail resolution
// for the offending HTLC, as returning them as a Go error would tear down the
// whole HTLC interception stream and with it the daemon.
var ErrPeerInput = errors.New("invalid peer input")

// parseHtlcCustomRecords parses a HTLC custom record to extract any data which
// is relevant to the RFQ service. If the custom records map is nil or a
// relevant record was not found, false is returned.
func parseHtlcCustomRecords(customRecords map[uint64][]byte) (*rfqmsg.Htlc,
	error) {

	if len(customRecords) == 0 {
		return nil, fmt.Errorf("missing custom records")
	}

	// Re-encode the custom records map as a TLV stream.
	records := tlv.MapToRecords(customRecords)
	stream, err := tlv.NewStream(records...)
	if err != nil {
		return nil, fmt.Errorf("error creating stream: %w", err)
	}

	var buf bytes.Buffer
	if err := stream.Encode(&buf); err != nil {
		return nil, fmt.Errorf("error encoding stream: %w", err)
	}

	htlc, err := rfqmsg.DecodeHtlc(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("error decoding HTLC: %w", err)
	}

	return htlc, nil
}

// SerialisedScid is a serialised short channel id (SCID).
type SerialisedScid = rfqmsg.SerialisedScid

// computeHtlcAssetAmount derives the asset amount carried by the HTLC from the
// custom records or computes it from the msat amount and rate.
func computeHtlcAssetAmount(ctx context.Context, policy Policy,
	htlc lndclient.InterceptedHtlc,
	specifierChecker rfqmsg.SpecifierChecker) (uint64, error) {

	switch p := policy.(type) {
	case *AssetSalePolicy:
		// For asset sales (BTC in, assets out), compute the asset
		// amount from the outgoing msat amount using the agreed rate.
		assetAmt := rfqmath.MilliSatoshiToUnits(
			htlc.AmountOutMsat, p.AskAssetRate,
		)

		return assetAmt.ToUint64(), nil

	case *AssetPurchasePolicy:
		// For asset purchases (assets in, BTC out), extract the asset
		// amount from the incoming HTLC's custom records.
		htlcRecord, err := parseHtlcCustomRecords(
			htlc.InWireCustomRecords,
		)
		if err != nil {
			return 0, fmt.Errorf("parsing HTLC custom records "+
				"failed: %w", err)
		}

		assetAmt, err := htlcRecord.SumAssetBalance(
			ctx, p.AssetSpecifier, specifierChecker,
		)
		if err != nil {
			return 0, fmt.Errorf("summing asset balance failed: "+
				"%w", err)
		}

		return assetAmt.ToUint64(), nil

	case *AssetForwardPolicy:
		// Asset-to-asset forwards use the incoming purchase policy to
		// determine the asset amount.
		return computeHtlcAssetAmount(
			ctx, p.incomingPolicy, htlc, specifierChecker,
		)

	default:
		return 0, fmt.Errorf("unsupported policy type %T for HTLC "+
			"asset extraction", policy)
	}
}

// Policy is an interface that abstracts the terms which determine whether an
// asset sale/purchase channel HTLC is accepted or rejected.
type Policy interface {
	// CheckHtlcCompliance returns an error if the given HTLC intercept
	// descriptor does not satisfy the subject policy. If the HTLC complies
	// with the policy, it is tracked atomically as part of the check, such
	// that concurrently checked HTLCs cannot collectively exceed the
	// policy's agreed maximum amount.
	CheckHtlcCompliance(ctx context.Context, htlc lndclient.InterceptedHtlc,
		specifierChecker rfqmsg.SpecifierChecker) error

	// Expiry returns the policy's expiry time as a unix timestamp.
	Expiry() uint64

	// HasExpired returns true if the policy has expired.
	HasExpired() bool

	// Scid returns the serialised short channel ID (SCID) of the channel to
	// which the policy applies.
	Scid() uint64

	// RfqID returns the RFQ session identifier for this policy.
	RfqID() rfqmsg.ID

	// TrackAcceptedHtlc makes the policy aware of this new accepted HTLC.
	// This is important in cases where the set of existing HTLCs may affect
	// whether the next compliance check passes.
	TrackAcceptedHtlc(circuitKey models.CircuitKey, amt lnwire.MilliSatoshi)

	// UntrackHtlc stops tracking the uniquely identified HTLC. The HTLC's
	// reservation is released, restoring the corresponding quote capacity.
	// This must only be used for HTLCs that did not settle.
	UntrackHtlc(circuitKey models.CircuitKey)

	// SettleHtlc marks the uniquely identified HTLC as settled. The HTLC's
	// amount is moved from the in-flight reservation into the policy's
	// lifetime settled fill, permanently consuming quote capacity.
	SettleHtlc(circuitKey models.CircuitKey)

	// AddSettledFill adds the given amount to the policy's lifetime
	// settled fill. It is used at startup to restore fill accounting from
	// persisted forwarding events.
	AddSettledFill(amt lnwire.MilliSatoshi)

	// GenerateInterceptorResponse generates an interceptor response for the
	// HTLC interceptor from the policy.
	GenerateInterceptorResponse(
		lndclient.InterceptedHtlc) (*lndclient.InterceptedHtlcResponse,
		error)
}

// AssetSalePolicy is a struct that holds the terms which determine whether an
// asset sale channel HTLC is accepted or rejected.
type AssetSalePolicy struct {
	// AssetSpecifier is the identifier for the specific asset or asset
	// group to which this policy applies.
	AssetSpecifier asset.Specifier

	// AcceptedQuoteId is the unique identifier of the RFQ session quote
	// accept message that the policy is associated with.
	AcceptedQuoteId rfqmsg.ID

	// MaxOutboundAssetAmount represents the maximum asset amount permitted
	// by policy for outbound transactions. It sets an upper limit on the
	// amount of assets this node is willing to divest within the remit of
	// the policy.
	MaxOutboundAssetAmount uint64

	// CurrentAssetAmountMsat is the total amount that is held currently in
	// accepted HTLCs.
	CurrentAmountMsat lnwire.MilliSatoshi

	// settledAmountMsat is the lifetime total amount of settled HTLCs.
	// Settled fill permanently consumes quote capacity and is never
	// released.
	settledAmountMsat lnwire.MilliSatoshi

	// stateMutex is a mutex that locks access to this policy's internal
	// state. This is needed as state is updated asynchronously by each
	// routine that handles an intercepted HTLC.
	stateMutex sync.RWMutex

	// AskAssetRate is the quote's asking asset unit to BTC conversion rate.
	AskAssetRate rfqmath.BigIntFixedPoint

	// htlcToAmt maps the unique HTLC identifiers to the effective amount
	// that they carry.
	htlcToAmt map[models.CircuitKey]lnwire.MilliSatoshi

	// NoOpHTLCs is a boolean indicating whether the daemon configuration
	// wants us to produce NoOp HTLCs.
	NoOpHTLCs bool

	// auxChannelNegotiator is used to query the supported feature bits that
	// are supported by a peer, or a channel.
	auxChanNegotiator *tapfeatures.AuxChannelNegotiator

	// peer is the peer pub key of the peer we established this policy with.
	peer route.Vertex

	// ExecutionPolicy is the execution policy from the original
	// request (annotation only; not enforced at the HTLC level).
	ExecutionPolicy fn.Option[rfqmsg.ExecutionPolicy]

	// expiry is the policy's expiry unix timestamp after which the policy
	// is no longer valid.
	expiry uint64
}

// NewAssetSalePolicy creates a new asset sale policy.
func NewAssetSalePolicy(quote rfqmsg.BuyAccept, noop bool,
	chanNegotiator *tapfeatures.AuxChannelNegotiator) *AssetSalePolicy {

	htlcToAmtMap := make(map[models.CircuitKey]lnwire.MilliSatoshi)

	maxAmt := quote.Request.AssetMaxAmt
	quote.AcceptedMaxAmount.WhenSome(func(fill uint64) {
		if fill < maxAmt {
			maxAmt = fill
		}
	})

	return &AssetSalePolicy{
		AssetSpecifier:         quote.Request.AssetSpecifier,
		AcceptedQuoteId:        quote.ID,
		MaxOutboundAssetAmount: maxAmt,
		AskAssetRate:           quote.AssetRate.Rate,
		expiry:                 uint64(quote.AssetRate.Expiry.Unix()),
		htlcToAmt:              htlcToAmtMap,
		NoOpHTLCs:              noop,
		auxChanNegotiator:      chanNegotiator,
		peer:                   quote.Peer,
		ExecutionPolicy:        quote.Request.ExecutionPolicy,
	}
}

// CheckHtlcCompliance returns an error if the given HTLC intercept descriptor
// does not satisfy the subject policy. If the HTLC complies with the policy,
// it is tracked atomically as part of the check, such that concurrently
// checked HTLCs cannot collectively exceed the policy's agreed maximum
// amount.
//
// The HTLC examined by this function was likely created by a peer unaware of
// the RFQ agreement (i.e., they are simply paying an invoice), with the SCID
// included as a hop hint within the invoice. The SCID is the only piece of
// information used to determine the policy applicable to the HTLC. As a result,
// HTLC custom records are not expected to be present.
func (c *AssetSalePolicy) CheckHtlcCompliance(_ context.Context,
	htlc lndclient.InterceptedHtlc, _ rfqmsg.SpecifierChecker) error {

	return c.checkHtlcCompliance(htlc, true)
}

// checkHtlcCompliance checks a sale HTLC. A standalone sale must require the
// incoming BTC wire amount to cover the outgoing asset value. An asset forward
// has already established that coverage from its incoming asset records.
func (c *AssetSalePolicy) checkHtlcCompliance(
	htlc lndclient.InterceptedHtlc, requireIncomingBtc bool) error {
	// We acquire a write lock such that the compliance check and the
	// tracking of the HTLC are executed atomically. Otherwise concurrent
	// HTLCs could all pass the check below before any of them is tracked,
	// exceeding the policy's agreed maximum amount.
	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	// Check that the channel SCID is as expected.
	htlcScid := SerialisedScid(htlc.OutgoingChannelID.ToUint64())
	if htlcScid != c.AcceptedQuoteId.Scid() {
		return fmt.Errorf("HTLC outgoing channel ID does not match "+
			"policy's SCID (htlc_scid=%d, policy_scid=%d)",
			htlcScid, c.AcceptedQuoteId.Scid())
	}

	if requireIncomingBtc {
		// The outgoing amount still represents the BTC value of
		// the assets at this point. The interceptor response
		// replaces it with the on-chain dust amount, after which
		// lnd can no longer verify that the incoming HTLC paid the
		// requested asset value.
		if htlc.AmountInMsat < htlc.AmountOutMsat {
			return fmt.Errorf("HTLC incoming amount is less than "+
				"outgoing asset value (htlc_in_msat=%d, "+
				"htlc_out_msat=%d)", htlc.AmountInMsat,
				htlc.AmountOutMsat)
		}

		// A standalone sale must be paid in BTC, so the incoming HTLC
		// is not expected to carry custom records. A no-op flagged HTLC
		// returns its BTC value to the sender at settle time, and an
		// HTLC carrying asset records pays in assets rather than BTC.
		// Neither covers the outgoing asset value in BTC, so both must
		// be rejected. Only a forward policy with a validated purchase
		// leg may accept asset-carrying input.
		noopTLV := uint64(lnwallet.NoOpHtlcTLVEntry.TypeVal())
		if _, ok := htlc.InWireCustomRecords[noopTLV]; ok {
			return fmt.Errorf(
				"standalone sale HTLC carries no-op flag",
			)
		}

		if len(htlc.InWireCustomRecords) > 0 {
			htlcRecord, err := parseHtlcCustomRecords(
				htlc.InWireCustomRecords,
			)
			if err != nil {
				return fmt.Errorf("error parsing HTLC custom "+
					"records: %w", err)
			}

			if len(htlcRecord.Balances()) > 0 {
				return fmt.Errorf("standalone sale HTLC " +
					"carries asset records")
			}
		}
	}

	// The RFQ quote sets an upper limit on the amount of assets this node
	// is willing to sell. We need to ensure that the HTLC outbound amount
	// does not correspond to an asset amount exceeding this agreed maximum.
	//
	// In other words, this check ensures our peer isn't trying to obtain
	// more assets than we are willing to sell.
	//
	// Verify that the HTLC outbound amount (msat) does not exceed the
	// maximum asset amount (converted to msat) as specified in the quote.
	// Convert the maximum asset amount to msat using the asset-to-BTC rate
	// from the quote, and ensure it is less than the HTLC outbound amount
	// (msat).
	maxAssetAmount := rfqmath.NewBigIntFixedPoint(
		c.MaxOutboundAssetAmount, 0,
	)
	policyMaxOutMsat, err := rfqmath.UnitsToMilliSatoshi(
		maxAssetAmount, c.AskAssetRate,
	)
	if err != nil {
		return fmt.Errorf("unable to convert max asset amount to "+
			"mSat: %w", err)
	}

	// lnd may offer the same HTLC to us more than once, and asks
	// interceptor clients to handle those replays idempotently. If we
	// already track this HTLC, its amount is part of CurrentAmountMsat
	// already and must not be counted a second time.
	currentAmtMsat := c.currentAmountExcluding(htlc.IncomingCircuitKey)

	// The capacity check accounts for both the amount currently reserved
	// by in-flight HTLCs and the lifetime settled fill. Settled fill is
	// never released, so the quote's maximum bounds the total amount
	// traded over its lifetime, not just the amount in flight.
	totalFillMsat := currentAmtMsat + c.settledAmountMsat
	if (totalFillMsat + htlc.AmountOutMsat) > policyMaxOutMsat {
		return fmt.Errorf("HTLC out amount is greater than the policy "+
			"maximum (htlc_out_msat=%d, in_flight_msat=%d, "+
			"settled_msat=%d, policy_max_out_msat=%d)",
			htlc.AmountOutMsat, currentAmtMsat, c.settledAmountMsat,
			policyMaxOutMsat)
	}

	// Lastly, check to ensure that the policy has not expired.
	if time.Now().Unix() > int64(c.expiry) {
		return fmt.Errorf("policy has expired (expiry_unix_ts=%d)",
			c.expiry)
	}

	// The HTLC complies with the policy. Track it whilst still holding the
	// write lock, such that the check above and the tracking are atomic.
	c.trackAcceptedHtlc(htlc.IncomingCircuitKey, htlc.AmountOutMsat)

	return nil
}

// TrackAcceptedHtlc accounts for the newly accepted HTLC. This may affect the
// acceptance of future HTLCs.
func (c *AssetSalePolicy) TrackAcceptedHtlc(circuitKey models.CircuitKey,
	amt lnwire.MilliSatoshi) {

	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	c.trackAcceptedHtlc(circuitKey, amt)
}

// trackAcceptedHtlc accounts for the newly accepted HTLC. The caller must
// hold the policy's state mutex.
func (c *AssetSalePolicy) trackAcceptedHtlc(circuitKey models.CircuitKey,
	amt lnwire.MilliSatoshi) {

	// If we already tracked this HTLC, we only account for the difference,
	// as UntrackHtlc will only ever subtract the amount once.
	if prevAmt, ok := c.htlcToAmt[circuitKey]; ok {
		c.CurrentAmountMsat -= prevAmt
	}

	c.CurrentAmountMsat += amt

	c.htlcToAmt[circuitKey] = amt
}

// currentAmountExcluding returns the total amount currently tracked by this
// policy, without the amount of the given HTLC, if that HTLC is already being
// tracked.
//
// NOTE: The caller must hold at least the read lock of the state mutex.
func (c *AssetSalePolicy) currentAmountExcluding(
	circuitKey models.CircuitKey) lnwire.MilliSatoshi {

	prevAmt, ok := c.htlcToAmt[circuitKey]
	if !ok {
		return c.CurrentAmountMsat
	}

	return c.CurrentAmountMsat - prevAmt
}

// UntrackHtlc stops tracking the uniquely identified HTLC. The HTLC's
// reservation is released, restoring the corresponding quote capacity. This
// must only be called for HTLCs that did not settle.
func (c *AssetSalePolicy) UntrackHtlc(circuitKey models.CircuitKey) {
	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	amt, found := c.htlcToAmt[circuitKey]
	if !found {
		return
	}

	delete(c.htlcToAmt, circuitKey)

	c.CurrentAmountMsat -= amt
}

// SettleHtlc marks the uniquely identified HTLC as settled. The HTLC's amount
// is moved from the in-flight reservation into the policy's lifetime settled
// fill, permanently consuming quote capacity.
func (c *AssetSalePolicy) SettleHtlc(circuitKey models.CircuitKey) {
	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	amt, found := c.htlcToAmt[circuitKey]
	if !found {
		return
	}

	delete(c.htlcToAmt, circuitKey)

	c.CurrentAmountMsat -= amt
	c.settledAmountMsat += amt
}

// AddSettledFill adds the given amount to the policy's lifetime settled fill.
// It is used at startup to restore fill accounting from persisted forwarding
// events.
func (c *AssetSalePolicy) AddSettledFill(amt lnwire.MilliSatoshi) {
	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	c.settledAmountMsat += amt
}

// Expiry returns the policy's expiry time as a unix timestamp.
func (c *AssetSalePolicy) Expiry() uint64 {
	return c.expiry
}

// HasExpired returns true if the policy has expired.
func (c *AssetSalePolicy) HasExpired() bool {
	expireTime := time.Unix(int64(c.expiry), 0).UTC()

	return time.Now().UTC().After(expireTime)
}

// Scid returns the serialised short channel ID (SCID) of the channel to which
// the policy applies.
func (c *AssetSalePolicy) Scid() uint64 {
	return uint64(c.AcceptedQuoteId.Scid())
}

// RfqID returns the RFQ session identifier for this policy.
func (c *AssetSalePolicy) RfqID() rfqmsg.ID {
	return c.AcceptedQuoteId
}

// GenerateInterceptorResponse generates an interceptor response for the policy.
func (c *AssetSalePolicy) GenerateInterceptorResponse(
	htlc lndclient.InterceptedHtlc) (*lndclient.InterceptedHtlcResponse,
	error) {

	// The on-chain BTC amount the outgoing HTLC carries: the
	// deterministic-HTLC carrier value when the peer negotiated
	// DeterministicHTLCs, the legacy just-above-dust value otherwise.
	outgoingAmt := rfqmath.LegacyOnChainHtlcMSat
	if c.auxChanNegotiator != nil {
		features := c.auxChanNegotiator.GetPeerFeatures(c.peer)
		if features.HasFeature(tapfeatures.DeterministicHTLCsOptional) {
			outgoingAmt = rfqmath.DefaultOnChainHtlcMSat
		}
	}

	var assetID asset.ID

	// We have performed checks for the asset IDs inside the HTLC against
	// the specifier's group key in a previous step. Here we just need to
	// provide a dummy value as the asset ID. The real asset IDs will be
	// carefully picked in a later step in the process. What really matters
	// now is the total amount.
	switch {
	case c.AssetSpecifier.HasGroupPubKey():
		groupKey := c.AssetSpecifier.UnwrapGroupKeyToPtr()
		groupKeyX := schnorr.SerializePubKey(groupKey)

		assetID = asset.ID(groupKeyX)

	case c.AssetSpecifier.HasId():
		specifierID := *c.AssetSpecifier.UnwrapIdToPtr()
		copy(assetID[:], specifierID[:])
	}

	// Compute the outgoing asset amount given the msat outgoing amount and
	// the asset to BTC rate.
	outgoingAssetAmount := rfqmath.MilliSatoshiToUnits(
		htlc.AmountOutMsat, c.AskAssetRate,
	)
	amt := outgoingAssetAmount.ScaleTo(0).ToUint64()

	// Include the asset balance in the HTLC record.
	htlcBalance := rfqmsg.NewAssetBalance(assetID, amt)
	htlcRecord := rfqmsg.NewHtlc(
		[]*rfqmsg.AssetBalance{htlcBalance},
		fn.Some(c.AcceptedQuoteId),
		fn.None[[]rfqmsg.ID](),
	)

	peerFeatures := c.auxChanNegotiator.GetPeerFeatures(c.peer)
	supportNoOp := peerFeatures.HasFeature(tapfeatures.NoOpHTLCsOptional)

	// We are about to create an outgoing HTLC that carries assets. Let's
	// set the noop flag in order to eventually only settle the assets but
	// never settle the sats anchor amount that will carry them.
	if c.NoOpHTLCs && supportNoOp {
		htlcRecord.SetNoopAdd(rfqmsg.UseNoOpHTLCs)
	}

	customRecords, err := lnwire.ParseCustomRecords(htlcRecord.Bytes())
	if err != nil {
		return nil, fmt.Errorf("error parsing custom records: %w", err)
	}

	return &lndclient.InterceptedHtlcResponse{
		Action:         lndclient.InterceptorActionResumeModified,
		OutgoingAmount: outgoingAmt,
		CustomRecords:  customRecords,
	}, nil
}

// Ensure that AssetSalePolicy implements the Policy interface.
var _ Policy = (*AssetSalePolicy)(nil)

// AssetPurchasePolicy is a struct that holds the terms which determine whether
// an asset purchase channel HTLC is accepted or rejected.
type AssetPurchasePolicy struct {
	// scid is the serialised short channel ID (SCID) of the channel to
	// which the policy applies.
	//
	// TODO(ffranr): Remove this field. It can be derived from
	//  AcceptedQuoteId.
	scid SerialisedScid

	// AssetSpecifier is the identifier for the specific asset or asset
	// group to which this policy applies.
	AssetSpecifier asset.Specifier

	// AcceptedQuoteId is the ID of the accepted quote.
	AcceptedQuoteId rfqmsg.ID

	// CurrentAssetAmountMsat is the total amount that is held currently in
	// accepted HTLCs.
	CurrentAmountMsat lnwire.MilliSatoshi

	// settledAmountMsat is the lifetime total amount of settled HTLCs.
	// Settled fill permanently consumes quote capacity and is never
	// released.
	settledAmountMsat lnwire.MilliSatoshi

	// stateMutex is a mutex that locks access to this policy's internal
	// state. This is needed as state is updated asynchronously by each
	// routine that handles an intercepted HTLC.
	stateMutex sync.RWMutex

	// BidAssetRate is the quote's asset to BTC conversion rate.
	BidAssetRate rfqmath.BigIntFixedPoint

	// PaymentMaxAmt is the maximum agreed BTC payment.
	PaymentMaxAmt lnwire.MilliSatoshi

	// htlcToAmt maps the unique HTLC identifiers to the effective amount
	// that they carry.
	htlcToAmt map[models.CircuitKey]lnwire.MilliSatoshi

	// ExecutionPolicy is the execution policy from the original
	// request (annotation only; not enforced at the HTLC level).
	ExecutionPolicy fn.Option[rfqmsg.ExecutionPolicy]

	// expiry is the policy's expiry unix timestamp in seconds after which
	// the policy is no longer valid.
	expiry uint64
}

// NewAssetPurchasePolicy creates a new asset purchase policy.
func NewAssetPurchasePolicy(quote rfqmsg.SellAccept) *AssetPurchasePolicy {
	htlcToAmtMap := make(map[models.CircuitKey]lnwire.MilliSatoshi)

	payMax := quote.Request.PaymentMaxAmt
	quote.AcceptedMaxAmount.WhenSome(func(fill uint64) {
		fillMsat := lnwire.MilliSatoshi(fill)
		if fillMsat < payMax {
			payMax = fillMsat
		}
	})

	return &AssetPurchasePolicy{
		scid:            quote.ShortChannelId(),
		AssetSpecifier:  quote.Request.AssetSpecifier,
		AcceptedQuoteId: quote.ID,
		BidAssetRate:    quote.AssetRate.Rate,
		PaymentMaxAmt:   payMax,
		expiry:          uint64(quote.AssetRate.Expiry.Unix()),
		htlcToAmt:       htlcToAmtMap,
		ExecutionPolicy: quote.Request.ExecutionPolicy,
	}
}

// CheckHtlcCompliance returns an error if the given HTLC intercept descriptor
// does not satisfy the subject policy. If the HTLC complies with the policy,
// it is tracked atomically as part of the check, such that concurrently
// checked HTLCs cannot collectively exceed the policy's maximum agreed BTC
// payment.
func (c *AssetPurchasePolicy) CheckHtlcCompliance(ctx context.Context,
	htlc lndclient.InterceptedHtlc,
	specifierChecker rfqmsg.SpecifierChecker) error {

	// We acquire a write lock such that the compliance check and the
	// tracking of the HTLC are executed atomically. Otherwise concurrent
	// HTLCs could all pass the check below before any of them is tracked,
	// exceeding the policy's maximum agreed BTC payment.
	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	// Check that the HTLC contains the accepted quote ID.
	htlcRecord, err := parseHtlcCustomRecords(htlc.InWireCustomRecords)
	if err != nil {
		return fmt.Errorf("parsing HTLC custom records failed: %w", err)
	}

	if htlcRecord.RfqID.ValOpt().IsNone() {
		return fmt.Errorf("incoming HTLC does not contain an RFQ ID")
	}

	rfqID := htlcRecord.RfqID.ValOpt().UnsafeFromSome()

	if rfqID != c.AcceptedQuoteId {
		return fmt.Errorf("HTLC contains a custom record, but it does "+
			"not contain the accepted quote ID (HTLC=%v, "+
			"accepted_quote_id=%v)", htlc, c.AcceptedQuoteId)
	}

	// Sum the asset balance in the HTLC record.
	assetAmt, err := htlcRecord.SumAssetBalance(
		ctx, c.AssetSpecifier, specifierChecker,
	)
	if err != nil {
		return fmt.Errorf("error summing asset balance: %w", err)
	}

	// Due to rounding errors, we may slightly underreport the incoming
	// value of the asset. So we increase it by exactly one asset unit to
	// ensure that we do not reject the HTLC in the "inbound amount cannot
	// be less than outbound amount" check below.
	roundingCorrection := rfqmath.NewBigIntFromUint64(1)
	assetAmt = assetAmt.Add(roundingCorrection)

	// Convert the inbound asset amount to millisatoshis and ensure that the
	// outgoing HTLC amount is not more than the inbound asset amount.
	assetAmtFp := new(rfqmath.BigIntFixedPoint).SetIntValue(assetAmt)
	inboundAmountMSat, err := rfqmath.UnitsToMilliSatoshi(
		assetAmtFp, c.BidAssetRate,
	)
	if err != nil {
		return fmt.Errorf("unable to convert inbound asset amount to "+
			"mSat: %w", err)
	}

	if inboundAmountMSat < htlc.AmountOutMsat {
		return fmt.Errorf("HTLC out amount is more than inbound "+
			"asset amount in millisatoshis (htlc_out_msat=%d, "+
			"inbound_asset_amount=%s, "+
			"inbound_asset_amount_msat=%v)", htlc.AmountOutMsat,
			assetAmt.String(), inboundAmountMSat)
	}

	// Ensure that the outbound HTLC amount is less than the maximum agreed
	// BTC payment.
	// See the comment on the sale policy's compliance check: a replayed
	// HTLC must not be counted twice.
	currentAmtMsat := c.currentAmountExcluding(htlc.IncomingCircuitKey)

	// The capacity check accounts for both the amount currently reserved
	// by in-flight HTLCs and the lifetime settled fill. Settled fill is
	// never released, so the quote's maximum bounds the total amount
	// traded over its lifetime, not just the amount in flight.
	totalFillMsat := currentAmtMsat + c.settledAmountMsat
	if (totalFillMsat + htlc.AmountOutMsat) > c.PaymentMaxAmt {
		return fmt.Errorf("HTLC out amount is more than the maximum "+
			"agreed BTC payment (htlc_out_msat=%d, "+
			"in_flight_msat=%d, settled_msat=%d, "+
			"payment_max_amt=%d)", htlc.AmountOutMsat,
			currentAmtMsat, c.settledAmountMsat, c.PaymentMaxAmt)
	}

	// Lastly, check to ensure that the policy has not expired.
	if time.Now().Unix() > int64(c.expiry) {
		return fmt.Errorf("policy has expired (expiry_unix_ts=%d)",
			c.expiry)
	}

	// The HTLC complies with the policy. Track it whilst still holding the
	// write lock, such that the check above and the tracking are atomic.
	c.trackAcceptedHtlc(htlc.IncomingCircuitKey, htlc.AmountOutMsat)

	return nil
}

// TrackAcceptedHtlc accounts for the newly accepted HTLC. This may affect the
// acceptance of future HTLCs.
func (c *AssetPurchasePolicy) TrackAcceptedHtlc(circuitKey models.CircuitKey,
	amt lnwire.MilliSatoshi) {

	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	c.trackAcceptedHtlc(circuitKey, amt)
}

// trackAcceptedHtlc accounts for the newly accepted HTLC. The caller must
// hold the policy's state mutex.
func (c *AssetPurchasePolicy) trackAcceptedHtlc(circuitKey models.CircuitKey,
	amt lnwire.MilliSatoshi) {

	// If we already tracked this HTLC, we only account for the difference,
	// as UntrackHtlc will only ever subtract the amount once.
	if prevAmt, ok := c.htlcToAmt[circuitKey]; ok {
		c.CurrentAmountMsat -= prevAmt
	}

	c.CurrentAmountMsat += amt

	c.htlcToAmt[circuitKey] = amt
}

// currentAmountExcluding returns the total amount currently tracked by this
// policy, without the amount of the given HTLC, if that HTLC is already being
// tracked.
//
// NOTE: The caller must hold at least the read lock of the state mutex.
func (c *AssetPurchasePolicy) currentAmountExcluding(
	circuitKey models.CircuitKey) lnwire.MilliSatoshi {

	prevAmt, ok := c.htlcToAmt[circuitKey]
	if !ok {
		return c.CurrentAmountMsat
	}

	return c.CurrentAmountMsat - prevAmt
}

// UntrackHtlc stops tracking the uniquely identified HTLC. The HTLC's
// reservation is released, restoring the corresponding quote capacity. This
// must only be called for HTLCs that did not settle.
func (c *AssetPurchasePolicy) UntrackHtlc(circuitKey models.CircuitKey) {
	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	amt, found := c.htlcToAmt[circuitKey]
	if !found {
		return
	}

	delete(c.htlcToAmt, circuitKey)

	c.CurrentAmountMsat -= amt
}

// SettleHtlc marks the uniquely identified HTLC as settled. The HTLC's amount
// is moved from the in-flight reservation into the policy's lifetime settled
// fill, permanently consuming quote capacity.
func (c *AssetPurchasePolicy) SettleHtlc(circuitKey models.CircuitKey) {
	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	amt, found := c.htlcToAmt[circuitKey]
	if !found {
		return
	}

	delete(c.htlcToAmt, circuitKey)

	c.CurrentAmountMsat -= amt
	c.settledAmountMsat += amt
}

// AddSettledFill adds the given amount to the policy's lifetime settled fill.
// It is used at startup to restore fill accounting from persisted forwarding
// events.
func (c *AssetPurchasePolicy) AddSettledFill(amt lnwire.MilliSatoshi) {
	c.stateMutex.Lock()
	defer c.stateMutex.Unlock()

	c.settledAmountMsat += amt
}

// Expiry returns the policy's expiry time as a unix timestamp in seconds.
func (c *AssetPurchasePolicy) Expiry() uint64 {
	return c.expiry
}

// HasExpired returns true if the policy has expired.
func (c *AssetPurchasePolicy) HasExpired() bool {
	expireTime := time.Unix(int64(c.expiry), 0).UTC()

	return time.Now().UTC().After(expireTime)
}

// Scid returns the serialised short channel ID (SCID) of the channel to which
// the policy applies.
func (c *AssetPurchasePolicy) Scid() uint64 {
	return uint64(c.scid)
}

// RfqID returns the RFQ session identifier for this policy.
func (c *AssetPurchasePolicy) RfqID() rfqmsg.ID {
	return c.AcceptedQuoteId
}

// GenerateInterceptorResponse generates an interceptor response for the policy.
func (c *AssetPurchasePolicy) GenerateInterceptorResponse(
	htlc lndclient.InterceptedHtlc) (*lndclient.InterceptedHtlcResponse,
	error) {

	htlcRecord, err := parseHtlcCustomRecords(htlc.InWireCustomRecords)
	if err != nil {
		return nil, fmt.Errorf("%w: parsing HTLC custom records "+
			"failed: %w", ErrPeerInput, err)
	}

	// The incoming amount is just to signal to the fee logic in lnd that
	// we have received enough to pay for the routing fees and the asset
	// amount. Due to rounding errors, we may slightly underreport the
	// incoming value of the asset. So we increase it by exactly one asset
	// unit to ensure that the fee logic in lnd does not reject the HTLC.
	//
	// The sum of the asset balances may exceed the uint64 range, so we
	// accumulate them using big integer arithmetic.
	htlcAssetAmount := rfqmath.NewBigIntFromUint64(0)
	for idx := range htlcRecord.Amounts.Val.Balances {
		balanceAmt := rfqmath.NewBigIntFromUint64(
			htlcRecord.Amounts.Val.Balances[idx].Amount.Val,
		)
		htlcAssetAmount = htlcAssetAmount.Add(balanceAmt)
	}

	roundingCorrection := rfqmath.NewBigIntFromUint64(1)
	htlcAssetAmount = htlcAssetAmount.Add(roundingCorrection)

	assetAmt := new(rfqmath.BigIntFixedPoint).SetIntValue(htlcAssetAmount)
	// The conversion can overflow when the HTLC carries a large balance
	// of a foreign asset: the sum above includes every balance, while
	// compliance only sums the matching one. Both the HTLC's content and
	// the quoted rate drive this error, so it is marked as peer input and
	// resolved with a fail for the HTLC instead of tearing down the
	// interception stream.
	incomingHtlcMsats, err := rfqmath.UnitsToMilliSatoshi(
		assetAmt, c.BidAssetRate,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: unable to convert incoming HTLC "+
			"asset amount to mSat: %w", ErrPeerInput, err)
	}

	return &lndclient.InterceptedHtlcResponse{
		Action:         lndclient.InterceptorActionResumeModified,
		IncomingAmount: incomingHtlcMsats,
	}, nil
}

// Ensure that AssetPurchasePolicy implements the Policy interface.
var _ Policy = (*AssetPurchasePolicy)(nil)

// AssetForwardPolicy is a struct that holds the terms which determine whether a
// channel HTLC for an asset-to-asset forward is accepted or rejected.
type AssetForwardPolicy struct {
	incomingPolicy *AssetPurchasePolicy
	outgoingPolicy *AssetSalePolicy
}

// NewAssetForwardPolicy creates a new asset forward policy.
func NewAssetForwardPolicy(incoming, outgoing Policy) (*AssetForwardPolicy,
	error) {

	incomingPolicy, ok := incoming.(*AssetPurchasePolicy)
	if !ok {
		return nil, fmt.Errorf("incoming policy is not an asset "+
			"purchase policy, but %T", incoming)
	}

	outgoingPolicy, ok := outgoing.(*AssetSalePolicy)
	if !ok {
		return nil, fmt.Errorf("outgoing policy is not an asset "+
			"sale policy, but %T", outgoing)
	}

	return &AssetForwardPolicy{
		incomingPolicy: incomingPolicy,
		outgoingPolicy: outgoingPolicy,
	}, nil
}

// CheckHtlcCompliance returns an error if the given HTLC intercept descriptor
// does not satisfy the subject policy. If the HTLC complies with the policy,
// it is tracked atomically as part of the check.
func (a *AssetForwardPolicy) CheckHtlcCompliance(ctx context.Context,
	htlc lndclient.InterceptedHtlc, sChk rfqmsg.SpecifierChecker) error {

	if err := a.incomingPolicy.CheckHtlcCompliance(
		ctx, htlc, sChk,
	); err != nil {
		return fmt.Errorf("error checking forward policy, inbound "+
			"HTLC does not comply with policy: %w", err)
	}

	// The incoming policy has already established value coverage from the
	// incoming asset records, so the sale half must not compare the asset
	// channel's dust wire amount against the outgoing asset value.
	err := a.outgoingPolicy.checkHtlcCompliance(htlc, false)
	if err != nil {
		// The incoming policy has already tracked the HTLC. Roll back
		// that tracking, as the HTLC will be rejected.
		a.incomingPolicy.UntrackHtlc(htlc.IncomingCircuitKey)

		return fmt.Errorf("error checking forward policy, outbound "+
			"HTLC does not comply with policy: %w", err)
	}

	return nil
}

// TrackAcceptedHtlc accounts for the newly accepted HTLC. This may affect the
// acceptance of future HTLCs.
func (a *AssetForwardPolicy) TrackAcceptedHtlc(circuitKey models.CircuitKey,
	amt lnwire.MilliSatoshi) {

	// Track accepted HTLC in the incoming policy.
	a.incomingPolicy.TrackAcceptedHtlc(circuitKey, amt)

	// Track accepted HTLC in the outgoing policy.
	a.outgoingPolicy.TrackAcceptedHtlc(circuitKey, amt)
}

// UntrackHtlc stops tracking the uniquely identified HTLC.
func (a *AssetForwardPolicy) UntrackHtlc(circuitKey models.CircuitKey) {
	// Untrack HTLC in the incoming policy.
	a.incomingPolicy.UntrackHtlc(circuitKey)

	// Untrack HTLC in the outgoing policy.
	a.outgoingPolicy.UntrackHtlc(circuitKey)
}

// SettleHtlc marks the uniquely identified HTLC as settled on both legs of
// the forward.
func (a *AssetForwardPolicy) SettleHtlc(circuitKey models.CircuitKey) {
	// Settle HTLC in the incoming policy.
	a.incomingPolicy.SettleHtlc(circuitKey)

	// Settle HTLC in the outgoing policy.
	a.outgoingPolicy.SettleHtlc(circuitKey)
}

// AddSettledFill adds the given amount to the lifetime settled fill of both
// legs of the forward.
func (a *AssetForwardPolicy) AddSettledFill(amt lnwire.MilliSatoshi) {
	// Add settled fill in the incoming policy.
	a.incomingPolicy.AddSettledFill(amt)

	// Add settled fill in the outgoing policy.
	a.outgoingPolicy.AddSettledFill(amt)
}

// Expiry returns the policy's expiry time as a unix timestamp in seconds. The
// returned expiry time is the earliest expiry time of the incoming and outgoing
// policies.
func (a *AssetForwardPolicy) Expiry() uint64 {
	if a.incomingPolicy.Expiry() < a.outgoingPolicy.Expiry() {
		return a.incomingPolicy.Expiry()
	}

	return a.outgoingPolicy.Expiry()
}

// HasExpired returns true if the policy has expired.
func (a *AssetForwardPolicy) HasExpired() bool {
	expireTime := time.Unix(int64(a.Expiry()), 0).UTC()

	return time.Now().UTC().After(expireTime)
}

// Scid returns the serialised short channel ID (SCID) of the channel to which
// the policy applies. This is the SCID of the incoming policy.
func (a *AssetForwardPolicy) Scid() uint64 {
	return a.incomingPolicy.Scid()
}

// RfqID returns the RFQ session identifier for this policy. For forward
// policies, we use the incoming policy's RFQ ID.
func (a *AssetForwardPolicy) RfqID() rfqmsg.ID {
	return a.incomingPolicy.RfqID()
}

// GenerateInterceptorResponse generates an interceptor response for the policy.
func (a *AssetForwardPolicy) GenerateInterceptorResponse(
	htlc lndclient.InterceptedHtlc) (*lndclient.InterceptedHtlcResponse,
	error) {

	incomingResponse, err := a.incomingPolicy.GenerateInterceptorResponse(
		htlc,
	)
	if err != nil {
		return nil, fmt.Errorf("error generating incoming interceptor "+
			"response: %w", err)
	}

	outgoingResponse, err := a.outgoingPolicy.GenerateInterceptorResponse(
		htlc,
	)
	if err != nil {
		return nil, fmt.Errorf("error generating outgoing interceptor "+
			"response: %w", err)
	}

	return &lndclient.InterceptedHtlcResponse{
		// Both incoming and outgoing policies will resume with
		// modifications.
		Action: lndclient.InterceptorActionResumeModified,

		// The incoming policy will modify the incoming amount in order
		// to satisfy the fee check in `lnd`.
		IncomingAmount: incomingResponse.IncomingAmount,

		// The outgoing policy will modify the outgoing amount and add
		// custom records in order to satisfy the terms of the receiving
		// node.
		OutgoingAmount: outgoingResponse.OutgoingAmount,
		CustomRecords:  outgoingResponse.CustomRecords,
	}, nil
}

// Ensure that AssetForwardPolicy implements the Policy interface.
var _ Policy = (*AssetForwardPolicy)(nil)

// OrderHandlerCfg is a struct that holds the configuration parameters for the
// order handler service.
type OrderHandlerCfg struct {
	// CleanupInterval is the interval at which the order handler cleans up
	// expired accepted quotes from its local cache.
	CleanupInterval time.Duration

	// HtlcInterceptor is the HTLC interceptor. This component is used to
	// intercept and accept/reject HTLCs.
	HtlcInterceptor HtlcInterceptor

	// ChannelLister lists the node's active channels. It is used to verify
	// that incoming asset HTLCs arrived over a channel funded by the assets
	// they claim to carry.
	ChannelLister ChannelLister

	// AliasManager is the SCID alias manager. This component is used to add
	// and remove SCID aliases.
	AliasManager ScidAliasManager

	// AcceptHtlcEvents is a channel that receives accepted HTLCs.
	AcceptHtlcEvents chan<- *AcceptHtlcEvent

	// HtlcSubscriber is a subscriber that is used to retrieve live HTLC
	// event updates.
	HtlcSubscriber HtlcSubscriber

	// SpecifierChecker is an interface that contains methods for
	// checking certain properties related to asset specifiers.
	SpecifierChecker rfqmsg.SpecifierChecker

	// NoOpHTLCs is a boolean indicating whether the daemon configuration
	// wants us to produce NoOp HTLCs.
	NoOpHTLCs bool

	// AuxChannelNegotiator is responsible for producing the extra tlv blob
	// that is encapsulated in the init and reestablish peer messages. This
	// helps us communicate custom feature bits with our peer.
	AuxChanNegotiator *tapfeatures.AuxChannelNegotiator

	// ErrChan is the main error channel that is used to propagate critical
	// errors back to the parent manager/server.
	ErrChan chan<- error

	// PolicyStore persists agreed RFQ policies.
	PolicyStore PolicyStore

	// ForwardStore persists forwarding events for accounting.
	// If nil, forwarding event logging is disabled.
	ForwardStore ForwardStore
}

// OrderHandler orchestrates management of accepted quote bundles. It monitors
// HTLCs (Hash Time Locked Contracts), and determines acceptance/rejection based
// on the terms of the associated accepted quote.
type OrderHandler struct {
	startOnce sync.Once
	stopOnce  sync.Once

	// cfg holds the configuration parameters for the RFQ order handler.
	cfg OrderHandlerCfg

	// policyStore provides persistence for agreed policies.
	policyStore PolicyStore

	// policies is a map of serialised short channel IDs (SCIDs) to
	// associated asset transaction policies.
	policies lnutils.SyncMap[SerialisedScid, Policy]

	// peerBuyQuotes holds buy quotes for assets that our node has
	// requested and that have been accepted by peer nodes. These quotes are
	// exclusively used by our node for the acquisition of assets, as they
	// represent agreed-upon terms for purchase transactions with our peers.
	peerBuyQuotes lnutils.SyncMap[SerialisedScid, rfqmsg.BuyAccept]

	// peerSellQuotes holds sell quotes for assets that our node has
	// requested and that have been accepted by peer nodes. These quotes are
	// exclusively used by our node for the sale of assets, as they
	// represent agreed-upon terms for sale transactions with our peers.
	peerSellQuotes lnutils.SyncMap[
		SerialisedScid, rfqmsg.SellAccept,
	]

	// localBuyQuotes holds buy quotes for assets that our node has
	// accepted and that have been requested by peer nodes. These quotes are
	// exclusively used by our node for the acquisition of assets, as they
	// represent agreed-upon terms for purchase transactions with our peers.
	localBuyQuotes lnutils.SyncMap[SerialisedScid, rfqmsg.BuyAccept]

	// localSellQuotes holds sell quotes for assets that our node
	// has accepted and that have been requested by peer nodes. These quotes
	// are exclusively used by our node for the sale of assets, as they
	// represent agreed-upon terms for sale transactions with our peers.
	localSellQuotes lnutils.SyncMap[
		SerialisedScid, rfqmsg.SellAccept,
	]

	// htlcToPolicy maps an HTLC circuit key to the policy that applies to
	// it. We need this map because for failed HTLCs we don't have the RFQ
	// data available, so we need to cache this info.
	htlcToPolicy lnutils.SyncMap[models.CircuitKey, Policy]

	// htlcToForward maps an HTLC circuit key to the forward input data
	// needed for logging. This is populated when an HTLC is accepted.
	htlcToForward lnutils.SyncMap[models.CircuitKey, *ForwardInput]

	// resolvedHtlcs maps the circuit key of every HTLC we already sent a
	// resolution for to the time we sent it. lnd only accepts a single
	// resolution per intercepted HTLC and terminates the whole interception
	// stream if we send another one. Entries are removed again once lnd
	// tells us the HTLC reached its final state, and are swept by age as a
	// fallback.
	resolvedHtlcs lnutils.SyncMap[models.CircuitKey, time.Time]

	// forwardStore persists forwarding events for accounting.
	forwardStore ForwardStore

	// ContextGuard provides a wait group and main quit channel that can be
	// used to create guarded contexts.
	*fn.ContextGuard
}

// NewOrderHandler creates a new struct instance.
func NewOrderHandler(cfg OrderHandlerCfg) (*OrderHandler, error) {
	return &OrderHandler{
		cfg:          cfg,
		policyStore:  cfg.PolicyStore,
		forwardStore: cfg.ForwardStore,
		policies:     lnutils.SyncMap[SerialisedScid, Policy]{},
		ContextGuard: &fn.ContextGuard{
			DefaultTimeout: DefaultTimeout,
			Quit:           make(chan struct{}),
		},
	}, nil
}

// handleIncomingHtlc handles an incoming HTLC. It makes sure we never send more
// than a single resolution per HTLC, then hands the HTLC over to
// resolveIncomingHtlc for the actual policy evaluation.
//
// NOTE: This function must be thread safe. It is used by an external
// interceptor service.
func (h *OrderHandler) handleIncomingHtlc(ctx context.Context,
	htlc lndclient.InterceptedHtlc) (*lndclient.InterceptedHtlcResponse,
	error) {

	// We claim the HTLC before resolving it, so we can be sure we only ever
	// send a single resolution for it. lnd offers an HTLC to the
	// interceptor a second time if it ends up being resolved on chain (see
	// lnd's incoming contest resolver, which notifies the interceptor
	// through the preimage beacon). Any resolution we send for such an HTLC
	// is rejected by lnd, which terminates the whole interception stream
	// and would take the RFQ subsystem (and with it the daemon) down with
	// it. There is nothing we can do about an HTLC that is already being
	// resolved on chain, so we simply don't answer. lnd doesn't require an
	// answer either, it removes those HTLCs from its held set again with
	// the next block.
	//
	// NOTE: A replay on its own is not proof that an HTLC is being resolved
	// on chain, lnd asks interceptor clients to handle replayed circuit
	// keys idempotently. What makes this safe is that with lnd's default
	// configuration a disconnecting interceptor releases the off-chain held
	// HTLCs (see releaseAllOffChainHeld in lnd's interceptable switch), so
	// the ones that are still replayed to us afterwards are the on-chain
	// ones. With lnd's requireinterceptor option the off-chain held HTLCs
	// are retained instead, and we would also stay silent for those, which
	// leaves them held until lnd's own expiry safety net fails them back.
	_, alreadyResolved := h.resolvedHtlcs.LoadOrStore(
		htlc.IncomingCircuitKey, time.Now(),
	)
	if alreadyResolved {
		log.Warnf("HTLC %v was already resolved by us, not responding "+
			"again (it is most likely being resolved on chain)",
			htlc.IncomingCircuitKey)

		// We can neither return a response nor an error here, as both
		// would tear down the interception stream. So we just wait
		// until the stream itself goes away.
		select {
		case <-ctx.Done():
		case <-h.Quit:
		}

		// We only ever get here because the stream or the whole daemon
		// is shutting down. Any error we return now is the one the
		// interceptor exits with, so it must be one that isn't treated
		// as critical, otherwise we'd report a critical error on every
		// shutdown that happens while we hold an HTLC.
		return nil, context.Canceled
	}

	resp, err := h.resolveIncomingHtlc(ctx, htlc)
	if err != nil {
		// We're not going to send a resolution after all, so we forget
		// about this HTLC again.
		h.resolvedHtlcs.Delete(htlc.IncomingCircuitKey)

		return nil, err
	}

	return resp, nil
}

// validateIncomingAssetChannel proves that any HTLC whose policy substitutes an
// asset-derived incoming value arrived over a channel funded by every claimed
// asset. Policies that do not value the incoming side in assets need no check.
func (h *OrderHandler) validateIncomingAssetChannel(ctx context.Context,
	htlc lndclient.InterceptedHtlc, policy Policy) error {

	var specifier asset.Specifier
	switch p := policy.(type) {
	case *AssetPurchasePolicy:
		specifier = p.AssetSpecifier

	case *AssetForwardPolicy:
		specifier = p.incomingPolicy.AssetSpecifier

	default:
		return nil
	}

	htlcRecord, err := parseHtlcCustomRecords(htlc.InWireCustomRecords)
	if err != nil {
		return fmt.Errorf("parse HTLC custom records: %w", err)
	}

	balances := htlcRecord.Balances()
	if len(balances) == 0 {
		return fmt.Errorf("asset HTLC has no asset balances")
	}

	if h.cfg.SpecifierChecker == nil {
		return fmt.Errorf("asset specifier checker is not configured")
	}

	htlcAssetIDs := fn.NewSet[asset.ID]()
	for _, balance := range balances {
		if balance == nil {
			return fmt.Errorf("asset HTLC contains a nil balance")
		}

		matches, err := h.cfg.SpecifierChecker(
			ctx, specifier, balance.AssetID.Val,
		)
		if err != nil {
			return fmt.Errorf(
				"check HTLC asset %s against policy: %w",
				balance.AssetID.Val.String(), err,
			)
		}
		if !matches {
			return fmt.Errorf(
				"HTLC asset %s does not match policy %s",
				balance.AssetID.Val.String(),
				specifier.String(),
			)
		}

		htlcAssetIDs.Add(balance.AssetID.Val)
	}

	chanID := htlc.IncomingCircuitKey.ChanID.ToUint64()
	assetData, err := h.incomingChannelAssetData(ctx, chanID)
	if err != nil {
		return err
	}

	if !assetData.HasAllAssetIDs(htlcAssetIDs) {
		return fmt.Errorf(
			"incoming channel %d is not funded by all "+
				"HTLC assets",
			chanID,
		)
	}

	return nil
}

// incomingChannelAssetData returns the current funding data for the channel
// whose primary SCID identifies the intercepted HTLC's incoming link.
func (h *OrderHandler) incomingChannelAssetData(ctx context.Context,
	chanID uint64) (*rfqmsg.JsonAssetChannel, error) {

	if h.cfg.ChannelLister == nil {
		return nil, fmt.Errorf("channel lister is not configured")
	}

	channels, err := h.cfg.ChannelLister.ListChannels(ctx, true, false)
	if err != nil {
		return nil, fmt.Errorf("list active channels: %w", err)
	}

	for idx := range channels {
		channel := &channels[idx]
		if channel.ChannelID != chanID {
			continue
		}

		if len(channel.CustomChannelData) == 0 {
			return nil, fmt.Errorf(
				"incoming channel %d has no asset funding data",
				chanID,
			)
		}

		var data rfqmsg.JsonAssetChannel
		err := json.Unmarshal(channel.CustomChannelData, &data)
		if err != nil {
			return nil, fmt.Errorf(
				"decode incoming channel %d asset funding "+
					"data: %w",
				chanID, err,
			)
		}
		if len(data.FundingAssets) == 0 {
			return nil, fmt.Errorf(
				"incoming channel %d has no funded assets",
				chanID,
			)
		}
		return &data, nil
	}

	return nil, fmt.Errorf("incoming channel %d not found", chanID)
}

// resolveIncomingHtlc decides how an incoming HTLC should be resolved, based on
// the RFQ policy that applies to it.
//
// NOTE: This function must be thread safe. It is used by an external
// interceptor service.
func (h *OrderHandler) resolveIncomingHtlc(ctx context.Context,
	htlc lndclient.InterceptedHtlc) (*lndclient.InterceptedHtlcResponse,
	error) {

	log.Debugf("Handling incoming HTLC, incoming channel ID: %v, "+
		"outgoing channel ID: %v (incoming amount: %v, outgoing "+
		"amount: %v)", htlc.IncomingCircuitKey.ChanID.ToUint64(),
		htlc.OutgoingChannelID.ToUint64(), htlc.AmountInMsat,
		htlc.AmountOutMsat)

	// Look up a policy for the HTLC. If a policy does not exist, we resume
	// the HTLC. This is because the HTLC may be relevant to another
	// interceptor service. We only reject HTLCs that are relevant to the
	// RFQ service and do not comply with a known policy.
	policy, ok, err := h.fetchPolicy(htlc)
	if err != nil {
		// A failure that is caused by the HTLC's own peer-controlled
		// content is answered with a fail resolution for that HTLC,
		// mirroring how policy violations are handled. Returning the
		// error instead would tear down the whole HTLC interception
		// stream and take the daemon down with it.
		if errors.Is(err, ErrPeerInput) {
			log.Warnf("Failing HTLC with invalid peer input: %v "+
				"(HTLC=%v)", err, htlc)

			return &lndclient.InterceptedHtlcResponse{
				Action: lndclient.InterceptorActionFail,
			}, nil
		}

		return nil, fmt.Errorf("error fetching policy: %w", err)
	}

	if !ok {
		noopTLV := uint64(lnwallet.NoOpHtlcTLVEntry.TypeVal())
		_, noopActive := htlc.InWireCustomRecords[noopTLV]

		// If we don't have a matching policy for this HTLC but the
		// sender set the noop flag, that means we were about to push
		// some outgoing sats amount that we would eventually never
		// receive. The HTLC must be failed.
		if noopActive {
			return &lndclient.InterceptedHtlcResponse{
				Action: lndclient.InterceptorActionFail,
			}, nil
		}

		log.Debug("Failed to find a policy for the HTLC. Resuming.")

		return &lndclient.InterceptedHtlcResponse{
			Action: lndclient.InterceptorActionResume,
		}, nil
	}

	log.Debugf("Fetched policy with SCID %v of type %T", policy.Scid(),
		policy)

	// A purchase policy replaces the incoming wire amount with the quoted
	// value of the assets carried by the HTLC. Before allowing that value
	// substitution, prove that the actual incoming channel is funded by
	// all of those assets. The RFQ ID is attacker-controlled and cannot
	// establish channel provenance by itself.
	err = h.validateIncomingAssetChannel(ctx, htlc, policy)
	if err != nil {
		log.Warnf(
			"HTLC did not arrive over a matching asset "+
				"channel: %v (HTLC=%v, policy=%v)",
			err, htlc, policy,
		)

		return &lndclient.InterceptedHtlcResponse{
			Action: lndclient.InterceptorActionFail,
		}, nil
	}

	// At this point, we know that a policy exists and has not expired
	// whilst sitting in the local cache. We can now check that the HTLC
	// complies with the policy. The compliance check atomically tracks the
	// HTLC if it complies, such that concurrently handled HTLCs cannot
	// collectively exceed the policy's agreed maximum amount.
	err = policy.CheckHtlcCompliance(ctx, htlc, h.cfg.SpecifierChecker)
	if err != nil {
		log.Warnf("HTLC does not comply with policy: %v "+
			"(HTLC=%v, policy=%v)", err, htlc, policy)

		return &lndclient.InterceptedHtlcResponse{
			Action: lndclient.InterceptorActionFail,
		}, nil
	}

	h.htlcToPolicy.Store(htlc.IncomingCircuitKey, policy)

	// Log the forwarding event when the HTLC is accepted. We store the
	// circuit key so we can later update the record when the HTLC settles
	// or fails.
	if h.forwardStore != nil {
		assetAmt, err := computeHtlcAssetAmount(
			ctx, policy, htlc, h.cfg.SpecifierChecker,
		)
		if err != nil {
			log.Warnf("Skipping forwarding event logging, "+
				"failed to extract asset amount from HTLC: %v",
				err)
		} else {
			h.logForwardingEvent(ctx, policy, htlc, assetAmt)
		}
	}

	log.Debug("HTLC complies with policy. Broadcasting accept event.")
	h.cfg.AcceptHtlcEvents <- NewAcceptHtlcEvent(htlc, policy)

	response, err := policy.GenerateInterceptorResponse(htlc)
	if err != nil {
		if errors.Is(err, ErrPeerInput) {
			log.Warnf("Failing HTLC with invalid peer input: %v "+
				"(HTLC=%v)", err, htlc)

			return &lndclient.InterceptedHtlcResponse{
				Action: lndclient.InterceptorActionFail,
			}, nil
		}

		return nil, err
	}

	return response, nil
}

// logForwardingEvent persists a forwarding event for the accepted HTLC. The
// forwards table is unique on (chan_id_in, htlc_id), so there is exactly one
// row per HTLC, keyed by the policy's own RFQ ID. A forward consumes the
// lifetime budget of both the incoming purchase and the outgoing sale quote;
// the outgoing sale leg's fill is restored by summing settled rows on the
// outgoing channel after a restart (see restoreSettledFill).
func (h *OrderHandler) logForwardingEvent(ctx context.Context,
	policy Policy, htlc lndclient.InterceptedHtlc, assetAmt uint64) {

	fwdInput := ForwardInput{
		OpenedAt:   time.Now().UTC(),
		RfqID:      policy.RfqID(),
		ChanIDIn:   htlc.IncomingCircuitKey.ChanID.ToUint64(),
		ChanIDOut:  htlc.OutgoingChannelID.ToUint64(),
		HtlcID:     htlc.IncomingCircuitKey.HtlcID,
		AssetAmt:   assetAmt,
		AmtInMsat:  uint64(htlc.AmountInMsat),
		AmtOutMsat: uint64(htlc.AmountOutMsat),
	}

	// Store the circuit key so we can update the record later.
	h.htlcToForward.Store(htlc.IncomingCircuitKey, &fwdInput)

	// Log the forwarding event immediately when it opens.
	err := h.forwardStore.UpsertForward(ctx, fwdInput)
	rfqIDHex := hex.EncodeToString(fwdInput.RfqID[:])
	if err != nil {
		log.Errorf("Failed to log forward for RFQ %x: %v",
			rfqIDHex, err)

		return
	}

	log.DebugS(ctx, "Logged forwarding event",
		"rfq_id", rfqIDHex,
		"asset_amt", fwdInput.AssetAmt,
		"amt_in_msat", fwdInput.AmtInMsat,
		"amt_out_msat", fwdInput.AmtOutMsat,
	)
}

// setupHtlcIntercept sets up HTLC interception and keeps the interception
// stream alive for as long as the given context is alive.
//
// lnd tears down the whole interception stream if we send a resolution it can't
// apply, which can happen for HTLCs that are (already) being resolved on chain.
// Those errors are recoverable: we simply re-establish the stream. Any other
// error is returned to the caller, which treats it as critical.
func (h *OrderHandler) setupHtlcIntercept(ctx context.Context) error {
	backoff := minInterceptorRetryBackoff

	for {
		// Intercept incoming HTLCs. This call passes the
		// handleIncomingHtlc function to the interceptor. The
		// interceptor will call this function in a separate goroutine.
		// The call blocks until the stream is torn down.
		startTime := time.Now()
		err := h.cfg.HtlcInterceptor.InterceptHtlcs(
			ctx, h.handleIncomingHtlc,
		)

		switch {
		case err == nil, fn.IsCanceled(err):
			return nil

		case !isRecoverableInterceptorErr(err):
			return fmt.Errorf("unable to setup incoming HTLC "+
				"interceptor: %w", err)
		}

		// The stream was torn down because lnd rejected one of our
		// resolutions. That is not fatal, we just need to re-establish
		// it. If the last stream was up for a while, we start over with
		// the minimum backoff.
		if time.Since(startTime) >= interceptorHealthyUptime {
			backoff = minInterceptorRetryBackoff
		}

		log.Warnf("HTLC interception stream terminated, re-"+
			"establishing in %v: %v", backoff, err)

		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return nil

		case <-h.Quit:
			return nil
		}

		backoff = min(backoff*2, maxInterceptorRetryBackoff)
	}
}

// isRecoverableInterceptorErr returns true if the given error, which terminated
// the HTLC interception stream, is one we can recover from by simply
// re-establishing the stream.
//
// The errors we look for are lnd's ErrCannotResume/ErrCannotFail (returned for
// HTLCs that are being resolved on chain) and ErrFwdNotExists (returned if an
// HTLC is no longer held by lnd's interceptable switch). We have to match on
// the error string, as these errors reach us as opaque gRPC status errors.
func isRecoverableInterceptorErr(err error) bool {
	if err == nil {
		return false
	}

	errStr := err.Error()
	for _, recoverable := range recoverableInterceptorErrs {
		if strings.Contains(errStr, recoverable) {
			return true
		}
	}

	return false
}

// mainEventLoop executes the main event handling loop.
func (h *OrderHandler) mainEventLoop() {
	log.Debug("Starting main event loop for order handler")

	cleanupTicker := time.NewTicker(h.cfg.CleanupInterval)
	defer cleanupTicker.Stop()

	for {
		select {
		// Periodically clean up expired policies from our local cache.
		case <-cleanupTicker.C:
			log.Debug("Cleaning up any stale policy from the " +
				"order handler")
			h.cleanupStalePolicies()
			h.cleanupResolvedHtlcs()
		case <-h.Quit:
			log.Debug("Received quit signal. Stopping negotiator " +
				"event loop")
			return
		}
	}
}

// subscribeHtlcs subscribes the OrderHandler to HTLC events provided by the lnd
// RPC interface. We use this subscription to track HTLC forwarding failures
// and settlements, which we use to perform live updates of our policies and
// to log forward events for accounting.
func (h *OrderHandler) subscribeHtlcs(ctx context.Context) error {
	events, chErr, err := h.cfg.HtlcSubscriber.SubscribeHtlcEvents(ctx)
	if err != nil {
		return err
	}

	for {
		select {
		case event := <-events:
			// Retrieve the event instances that may be relevant.
			failEvent := event.GetForwardFailEvent()
			linkFail := event.GetLinkFailEvent()
			settleEvent := event.GetSettleEvent()
			finalHtlcEvent := event.GetFinalHtlcEvent()

			// Craft the circuit key that identifies this HTLC.
			circuitKey := models.CircuitKey{
				ChanID: lnwire.NewShortChanIDFromInt(
					event.IncomingChannelId,
				),
				HtlcID: event.IncomingHtlcId,
			}

			// Once an HTLC reached a final state, we can
			// forget that we sent a resolution for it.
			if failEvent != nil || linkFail != nil ||
				settleEvent != nil || finalHtlcEvent != nil {

				h.resolvedHtlcs.Delete(circuitKey)
			}

			// A final HTLC event is the only signal we get for an
			// HTLC that was resolved on chain: the incoming link is
			// gone by then, so there is neither a settle nor a
			// forward fail event. lnd doesn't set an event type on
			// those events, so we must handle them before we filter
			// on forwards below, or the accounting for every
			// on-chain resolution is silently skipped.
			if finalHtlcEvent != nil {
				if finalHtlcEvent.Settled {
					h.handleHtlcSettle(ctx, circuitKey)
				} else {
					h.handleHtlcFail(ctx, circuitKey)
				}

				continue
			}

			// Everything below only applies to forwards.
			if event.GetEventType() != routerrpc.HtlcEvent_FORWARD {
				continue
			}

			switch {
			case settleEvent != nil:
				// HTLC settled successfully - update the
				// forwarding event record.
				h.handleHtlcSettle(ctx, circuitKey)

			case failEvent != nil:
				fallthrough
			case linkFail != nil:
				// HTLC failed - update the forwarding event
				// record with the failure timestamp.
				h.handleHtlcFail(ctx, circuitKey)
			}

		case err := <-chErr:
			return err

		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// handleHtlcSettle handles an HTLC settle event by updating the forwarding
// event record
// in the database with the settlement timestamp.
func (h *OrderHandler) handleHtlcSettle(ctx context.Context,
	circuitKey models.CircuitKey) {

	// Update the policy tracking first. A settled HTLC permanently consumes
	// quote capacity, so it is moved into the policy's lifetime settled
	// fill instead of releasing its reservation.
	policy, found := h.htlcToPolicy.LoadAndDelete(circuitKey)
	if found {
		policy.SettleHtlc(circuitKey)
	}

	// If forwarding event logging is disabled, nothing more to do.
	if h.forwardStore == nil {
		return
	}

	// Get the forward input we stored when we accepted the HTLC.
	fwdInput, found := h.htlcToForward.LoadAndDelete(circuitKey)
	if !found {
		// This HTLC wasn't one we tracked (not an RFQ HTLC).
		return
	}

	// Update the forwarding event record with the settlement timestamp.
	settledAt := time.Now().UTC()
	updatedInput := *fwdInput
	updatedInput.SettledAt = fn.Some(settledAt)

	err := h.forwardStore.UpsertForward(ctx, updatedInput)
	rfqIDHex := hex.EncodeToString(fwdInput.RfqID[:])
	if err != nil {
		log.Errorf("Failed to settle forwarding event (rfq_id=%x): %v",
			rfqIDHex, err)

		return
	}

	log.DebugS(ctx, "Settled forwarding event",
		"rfq_id", rfqIDHex,
		"asset_amt", fwdInput.AssetAmt,
	)
}

// handleHtlcFail handles an HTLC failure event by updating the forwarding
// event record
// in the database with the failure timestamp.
func (h *OrderHandler) handleHtlcFail(ctx context.Context,
	circuitKey models.CircuitKey) {

	// Clean up the policy tracking first.
	policy, found := h.htlcToPolicy.LoadAndDelete(circuitKey)
	if found {
		policy.UntrackHtlc(circuitKey)
	}

	// If forwarding event logging is disabled, nothing more to do.
	if h.forwardStore == nil {
		return
	}

	// Get the forward input we stored when we accepted the HTLC.
	fwdInput, found := h.htlcToForward.LoadAndDelete(circuitKey)
	if !found {
		// This HTLC wasn't one we tracked (not an RFQ HTLC).
		return
	}

	// Update the forwarding event record with the failure timestamp.
	failedAt := time.Now().UTC()
	updatedInput := *fwdInput
	updatedInput.FailedAt = fn.Some(failedAt)

	err := h.forwardStore.UpsertForward(ctx, updatedInput)
	rfqIDHex := hex.EncodeToString(fwdInput.RfqID[:])
	if err != nil {
		log.Errorf("Failed to mark forwarding event as failed "+
			"(rfq_id=%x): %v", rfqIDHex, err)

		return
	}

	log.DebugS(ctx, "Failed forwarding event", "rfq_id", rfqIDHex,
		"asset_amt", fwdInput.AssetAmt,
	)
}

// restorePendingForwards reconciles pending forwarding events and repopulates
// the
// in-memory forward caches.
func (h *OrderHandler) restorePendingForwards(ctx context.Context) error {
	pendingForwards, err := h.forwardStore.PendingForwards(ctx)
	if err != nil {
		return fmt.Errorf("error fetching pending forwarding events: "+
			"%w", err)
	}

	if len(pendingForwards) == 0 {
		return nil
	}

	log.Debugf("Reconciling %d pending forwarding events",
		len(pendingForwards))

	for _, forward := range pendingForwards {
		circuitKey := models.CircuitKey{
			ChanID: lnwire.NewShortChanIDFromInt(
				forward.ChanIDIn,
			),
			HtlcID: forward.HtlcID,
		}

		res, err := h.cfg.HtlcSubscriber.LookupHtlcResolution(
			ctx, forward.ChanIDIn, forward.HtlcID,
		)
		if err != nil {
			switch status.Code(err) {
			case codes.NotFound:
				h.restorePendingForward(circuitKey, forward)
			default:
				log.Warnf("Unable to lookup HTLC resolution "+
					"chan_id=%d htlc_id=%d: %v",
					forward.ChanIDIn, forward.HtlcID, err)
				h.restorePendingForward(circuitKey, forward)
			}

			continue
		}

		updated := forward
		resolvedAt := time.Now().UTC()
		if res.Settled {
			updated.SettledAt = fn.Some(resolvedAt)
		} else {
			updated.FailedAt = fn.Some(resolvedAt)
		}

		err = h.forwardStore.UpsertForward(ctx, updated)
		rfqIDHex := hex.EncodeToString(forward.RfqID[:])
		if err != nil {
			log.Errorf("Failed to reconcile forwarding event "+
				"(rfq_id=%x): %v", rfqIDHex, err)
			continue
		}

		log.DebugS(ctx, "Reconciled forwarding event",
			"rfq_id", rfqIDHex,
			"settled", res.Settled,
		)
	}

	return nil
}

// restorePendingForward repopulates caches for a pending forward.
func (h *OrderHandler) restorePendingForward(
	circuitKey models.CircuitKey, forward ForwardInput) {

	forwardCopy := forward
	h.htlcToForward.Store(circuitKey, &forwardCopy)

	policy, ok := h.policyForForward(forward)
	if !ok {
		return
	}

	policy.TrackAcceptedHtlc(
		circuitKey, lnwire.MilliSatoshi(forward.AmtOutMsat),
	)
	h.htlcToPolicy.Store(circuitKey, policy)
}

// policyForForward attempts to reconstruct the policy for a pending forward.
func (h *OrderHandler) policyForForward(
	forward ForwardInput) (Policy, bool) {

	// A forward is persisted under its purchase quote's RFQ ID, not the
	// physical incoming channel. Resolve that quote before combining legs.
	inScid := forward.RfqID.Scid()
	outScid := SerialisedScid(forward.ChanIDOut)

	inPolicy, haveIn := h.policies.Load(inScid)
	outPolicy, haveOut := h.policies.Load(outScid)

	if haveIn && haveOut {
		forwardPolicy, err := NewAssetForwardPolicy(
			inPolicy, outPolicy,
		)
		if err == nil {
			return forwardPolicy, true
		}

		log.Warnf("Unable to restore forward policy "+
			"(scid_in=%d, scid_out=%d): %v",
			forward.ChanIDIn, forward.ChanIDOut, err)
	}

	if haveIn {
		return inPolicy, true
	}

	if haveOut {
		return outPolicy, true
	}

	var matched Policy
	h.policies.Range(func(_ SerialisedScid, policy Policy) bool {
		if policy.RfqID() == forward.RfqID {
			matched = policy
			return false
		}

		return true
	})

	return matched, matched != nil
}

// Start starts the service.
func (h *OrderHandler) Start(ctx context.Context) error {
	var startErr error

	h.startOnce.Do(func() {
		startErr = h.restorePersistedPolicies(ctx)
		if startErr != nil {
			log.Errorf("error restoring persisted RFQ "+
				"policies: %w", startErr)
			return
		}

		if err := h.restorePendingForwards(ctx); err != nil {
			log.Errorf("restoring pending forwarding events: "+
				"%v", err)
		}

		// Restore the lifetime settled fill of each policy from the
		// persisted forwarding events. This must happen after pending
		// forwards have been reconciled, so that HTLCs which settled
		// while the daemon was down are accounted for.
		if err := h.restoreSettledFill(ctx); err != nil {
			log.Errorf("restoring settled fill accounting: %v", err)
		}

		// Start the HTLC interceptor in a separate go routine.
		h.Wg.Add(1)
		go func() {
			defer h.Wg.Done()

			ctx, cancel := h.WithCtxQuitNoTimeout()
			defer cancel()

			startErr = h.setupHtlcIntercept(ctx)
			if startErr != nil {
				startErr = fmt.Errorf("setting up HTLC "+
					"interception: %w", startErr)

				// Failing to start HTLC interception is a
				// critical error for the order handler, so we
				// propagate it upward.
				h.ReportMainChanError(
					fn.NewCriticalError(startErr),
				)

				return
			}
		}()

		// Start the main event loop in a separate go routine.
		h.Wg.Add(1)
		go func() {
			defer h.Wg.Done()

			h.mainEventLoop()
		}()

		// Start the HTLC event subscription loop.
		h.Wg.Add(1)
		go func() {
			defer h.Wg.Done()

			ctx, cancel := h.WithCtxQuitNoTimeout()
			defer cancel()

			err := h.subscribeHtlcs(ctx)
			if err != nil {
				log.Errorf("HTLC subscriber error: %v", err)
			}
		}()
	})

	return startErr
}

// ReportMainChanError sends an error to the main error channel.
func (h *OrderHandler) ReportMainChanError(err error) {
	select {
	// Send the error to the main error channel.
	case h.cfg.ErrChan <- err:

	// The service is shutting down, so we'll just return.
	case <-h.Quit:

	// Otherwise, if the error channel is full, we drop the error to avoid
	// blocking.
	default:
	}
}

// RegisterAssetSalePolicy generates and registers an asset sale policy with the
// order handler. This function takes an outgoing buy accept message as an
// argument.
func (h *OrderHandler) RegisterAssetSalePolicy(ctx context.Context,
	buyAccept rfqmsg.BuyAccept) error {

	log.Debugf("Order handler is registering an asset sale policy given a "+
		"buy accept message: %s", buyAccept.String())

	policy := NewAssetSalePolicy(
		buyAccept, h.cfg.NoOpHTLCs, h.cfg.AuxChanNegotiator,
	)

	err := h.checkScidUnused(ctx, policy.AcceptedQuoteId.Scid())
	if err != nil {
		return err
	}

	err = h.policyStore.StoreSalePolicy(ctx, buyAccept)
	if err != nil {
		return fmt.Errorf("unable to persist asset sale policy "+
			"(id=%x): %w",
			buyAccept.ID[:], err)
	}

	h.policies.Store(policy.AcceptedQuoteId.Scid(), policy)

	// We want to store that we accepted the buy quote, in case we
	// need to look it up for a direct peer payment.
	h.localBuyQuotes.Store(buyAccept.ShortChannelId(), buyAccept)

	return nil
}

// RegisterAssetPurchasePolicy generates and registers an asset buy policy with
// the order handler. This function takes an incoming sell accept message as an
// argument.
func (h *OrderHandler) RegisterAssetPurchasePolicy(ctx context.Context,
	sellAccept rfqmsg.SellAccept) error {

	log.Debugf("Order handler is registering an asset buy policy given a "+
		"sell accept message: %s", sellAccept.String())

	policy := NewAssetPurchasePolicy(sellAccept)

	err := h.checkScidUnused(ctx, policy.scid)
	if err != nil {
		return err
	}

	err = h.policyStore.StorePurchasePolicy(ctx, sellAccept)
	if err != nil {
		return fmt.Errorf("unable to persist asset purchase policy "+
			"(id=%x): %w", sellAccept.ID[:], err)
	}

	h.policies.Store(policy.scid, policy)

	// We want to store that we accepted the sell quote, in case we
	// need to look it up for a direct peer payment.
	h.localSellQuotes.Store(sellAccept.ShortChannelId(), sellAccept)

	return nil
}

// checkScidUnused returns an error if a policy is already registered for the
// given SCID, or if it is in lnd's alias store. The requester of a quote picks
// the SCID, and a policy registered for an SCID that is in use would replace
// the policy that HTLCs sent to it are expected to meet, or apply to the
// forwards of the channel with that alias.
func (h *OrderHandler) checkScidUnused(ctx context.Context,
	scid SerialisedScid) error {

	if _, ok := h.policies.Load(scid); ok {
		return fmt.Errorf("a policy is already registered for SCID "+
			"%d", scid)
	}

	aliases, err := h.cfg.AliasManager.LocalAliases(ctx)
	if err != nil {
		return fmt.Errorf("unable to list local SCID aliases: %w", err)
	}

	for _, alias := range aliases {
		if alias.ToUint64() == uint64(scid) {
			return fmt.Errorf("SCID %d is already a local alias",
				scid)
		}
	}

	return nil
}

// restorePersistedPolicies restores persisted policies from the policy store.
func (h *OrderHandler) restorePersistedPolicies(ctx context.Context) error {
	buyAccepts, sellAccepts, peerBuyAccepts, peerSellAccepts,
		err := h.cfg.PolicyStore.FetchAcceptedQuotes(ctx)
	if err != nil {
		return fmt.Errorf("error fetching persisted policies: %w", err)
	}

	for _, accept := range buyAccepts {
		policy := NewAssetSalePolicy(
			accept, h.cfg.NoOpHTLCs, h.cfg.AuxChanNegotiator,
		)
		h.policies.Store(policy.AcceptedQuoteId.Scid(), policy)
	}

	for _, accept := range sellAccepts {
		policy := NewAssetPurchasePolicy(accept)
		h.policies.Store(policy.scid, policy)
	}

	for _, accept := range buyAccepts {
		h.localBuyQuotes.Store(accept.ShortChannelId(), accept)
	}

	for _, accept := range sellAccepts {
		h.localSellQuotes.Store(accept.ShortChannelId(), accept)
	}

	for _, accept := range peerBuyAccepts {
		h.peerBuyQuotes.Store(accept.ShortChannelId(), accept)
	}

	for _, accept := range peerSellAccepts {
		h.peerSellQuotes.Store(accept.ShortChannelId(), accept)
	}

	return nil
}

// restoreSettledFill restores the lifetime settled fill of each restored
// policy from the persisted forwarding events. Settled fill permanently
// consumes quote capacity, so it must survive daemon restarts.
func (h *OrderHandler) restoreSettledFill(ctx context.Context) error {
	// If forwarding event logging is disabled, there is no persisted fill
	// accounting to restore.
	if h.forwardStore == nil {
		return nil
	}

	settledFill, err := h.forwardStore.SettledFillByRfqID(ctx)
	if err != nil {
		return fmt.Errorf("error fetching settled fill by RFQ ID: %w",
			err)
	}

	// The store includes both legs of asset forwards in the per-quote fill.
	h.policies.Range(func(_ SerialisedScid, policy Policy) bool {
		if amtMsat, ok := settledFill[policy.RfqID()]; ok {
			policy.AddSettledFill(lnwire.MilliSatoshi(amtMsat))
		}

		return true
	})

	return nil
}

// fetchPolicy fetches a policy which is relevant to a given HTLC. If a policy
// is not found, false is returned. Expired policies are not returned and are
// removed from the cache.
//
// Errors that are caused solely by the HTLC's own peer-controlled content
// (malformed custom records, an RFQ ID / SCID combination that doesn't match
// the stored policies) are marked with ErrPeerInput, so the caller can answer
// them with a fail resolution for the HTLC. Genuinely internal errors are
// returned unmarked.
func (h *OrderHandler) fetchPolicy(htlc lndclient.InterceptedHtlc) (Policy,
	bool, error) {

	outScid := SerialisedScid(htlc.OutgoingChannelID.ToUint64())
	outPolicy, haveOutPolicy := h.policies.Load(outScid)

	inScid := SerialisedScid(htlc.IncomingCircuitKey.ChanID.ToUint64())
	inPolicy, haveInPolicy := h.policies.Load(inScid)

	log.Tracef("Have inbound policy: %v: %v", haveInPolicy,
		lnutils.LogClosure(func() string {
			if inPolicy == nil {
				return "<nil>"
			}

			return fmt.Sprintf("%d", inPolicy.Scid())
		}))
	log.Tracef("Have outbound policy: %v: scid %v", haveOutPolicy,
		lnutils.LogClosure(func() string {
			if outPolicy == nil {
				return "<nil>"
			}

			return fmt.Sprintf("%d", outPolicy.Scid())
		}))

	var (
		foundPolicy *Policy
		foundScid   *SerialisedScid
	)

	// If the HTLC has a custom record, we check if it is relevant to the
	// RFQ service.
	if len(htlc.InWireCustomRecords) > 0 {
		log.Debug("HTLC has custom records, parsing them")
		htlcRecords, err := parseHtlcCustomRecords(
			htlc.InWireCustomRecords,
		)
		if err != nil {
			return nil, false, fmt.Errorf("%w: parsing HTLC "+
				"custom records failed: %w", ErrPeerInput, err)
		}

		log.Debugf("Parsed HTLC custom records: %v",
			spew.Sdump(htlcRecords))

		htlcRecords.RfqID.ValOpt().WhenSome(func(quoteId rfqmsg.ID) {
			scid := quoteId.Scid()
			log.Debugf("Looking up policy by SCID: %d", scid)

			policy, ok := h.policies.Load(scid)
			if ok {
				foundPolicy = &policy
				foundScid = &scid
			}
		})
	}

	// Here we handle a special case where we both have an incoming and
	// outgoing policy. In this case, we need to create a forward policy.
	if foundPolicy != nil && haveOutPolicy {
		incomingPolicy := *foundPolicy
		outgoingPolicy := outPolicy

		if incomingPolicy.HasExpired() {
			h.policies.Delete(inScid)
		}
		if outgoingPolicy.HasExpired() {
			h.policies.Delete(SerialisedScid(outgoingPolicy.Scid()))
		}

		// If either the incoming or outgoing policy has expired, we
		// return false, as if we didn't find a policy.
		if incomingPolicy.HasExpired() || outgoingPolicy.HasExpired() {
			return nil, false, nil
		}

		forwardPolicy, err := NewAssetForwardPolicy(
			incomingPolicy, outgoingPolicy,
		)
		if err != nil {
			// The incoming policy is looked up by the SCID that the
			// peer picked as the HTLC's RFQ ID, so a peer can force
			// this failure by crafting that combination.
			return nil, false, fmt.Errorf("%w: error creating "+
				"forward policy: %w", ErrPeerInput, err)
		}

		return forwardPolicy, true, nil

	}

	// If no policy has been found so far, we attempt to look up a policy by
	// the outgoing channel SCID.
	if foundPolicy == nil && haveOutPolicy {
		foundPolicy = &outPolicy
		foundScid = &outScid
	}

	// If no policy has been found so far, we attempt to look up a policy by
	// the incoming channel SCID.
	if foundPolicy == nil && haveInPolicy {
		foundPolicy = &inPolicy
		foundScid = &inScid
	}

	// If no policy has been found, we return false.
	if foundPolicy == nil {
		return nil, false, nil
	}

	policy := *foundPolicy
	scid := *foundScid

	if policy.HasExpired() {
		h.policies.Delete(scid)
		return nil, false, nil
	}

	return policy, true, nil
}

// cleanupStalePolicies removes expired policies from the local cache.
func (h *OrderHandler) cleanupStalePolicies() {
	// Iterate over policies and remove any that have expired.
	staleCounter := 0

	h.policies.ForEach(
		func(scid SerialisedScid, policy Policy) error {
			if !policy.HasExpired() {
				return nil
			}

			staleCounter++

			// Delete the local entry of this policy.
			h.policies.Delete(scid)

			ctx, cancel := h.WithCtxQuitCustomTimeout(
				h.DefaultTimeout,
			)
			defer cancel()

			aliasScid := lnwire.NewShortChanIDFromInt(
				uint64(scid),
			)

			// Find the base SCID for the alias.
			baseScid, err := h.cfg.AliasManager.FetchBaseAlias(
				ctx, aliasScid,
			)
			if err != nil {
				log.Warnf("Error finding base SCID for alias "+
					"%d: %v", scid, err)
				return nil
			}

			// Delete the alias scid mapping on LND.
			err = h.cfg.AliasManager.DeleteLocalAlias(
				ctx, aliasScid, baseScid,
			)
			if err != nil {
				log.Warnf("Error deleting SCID alias %d: %v",
					scid, err)
			}

			return nil
		},
	)

	if staleCounter > 0 {
		log.Tracef("Removed stale policies from the order handler: "+
			"(count=%d)", staleCounter)
	}
}

// cleanupResolvedHtlcs removes entries from the resolved HTLC set that we never
// saw a final state for. Entries are normally removed as soon as lnd reports
// the HTLC as settled or failed, this is only a fallback to make sure the set
// can't grow indefinitely.
func (h *OrderHandler) cleanupResolvedHtlcs() {
	staleCounter := 0

	h.resolvedHtlcs.ForEach(
		func(key models.CircuitKey, resolvedAt time.Time) error {
			if time.Since(resolvedAt) < resolvedHtlcRetention {
				return nil
			}

			staleCounter++
			h.resolvedHtlcs.Delete(key)

			return nil
		},
	)

	if staleCounter > 0 {
		log.Tracef("Removed stale resolved HTLCs from the order "+
			"handler: (count=%d)", staleCounter)
	}
}

// Stop stops the handler.
func (h *OrderHandler) Stop() error {
	h.stopOnce.Do(func() {
		log.Info("Stopping subsystem: order handler")

		// Stop the main event loop.
		close(h.Quit)
	})
	return nil
}

// HtlcInterceptor is an interface that abstracts the hash time locked contract
// (HTLC) intercept functionality.
type HtlcInterceptor interface {
	// InterceptHtlcs intercepts HTLCs, using the handling function provided
	// to respond to HTLCs.
	InterceptHtlcs(context.Context, lndclient.HtlcInterceptHandler) error
}

// HtlcSubscriber is an interface that contains the function necessary for
// retrieving live HTLC event updates.
type HtlcSubscriber interface {
	// SubscribeHtlcEvents subscribes to a stream of events related to
	// HTLC updates.
	SubscribeHtlcEvents(ctx context.Context) (<-chan *routerrpc.HtlcEvent,
		<-chan error, error)

	// LookupHtlcResolution retrieves the final resolution for an HTLC.
	LookupHtlcResolution(ctx context.Context, chanID uint64,
		htlcID uint64) (*lnrpc.LookupHtlcResolutionResponse, error)
}

// Order is an interface that abstracts common functionality between buy and
// sell orders.
type Order interface {
	// GetAssetSpecifier returns the asset specifier for this order.
	GetAssetSpecifier() asset.Specifier

	// GetPeer returns the optional peer for this order.
	GetPeer() fn.Option[route.Vertex]

	// GetPriceOracleMetadata returns the price oracle metadata for this
	// order.
	GetPriceOracleMetadata() string

	// GetExpiry returns the expiry time for this order.
	GetExpiry() time.Time
}

// BuyOrder instructs the RFQ (Request For Quote) system to request a quote from
// one or more peers for the acquisition of an asset.
//
// The normal use of a buy order is as follows:
//  1. Alice, operating a wallet node, wants to receive a Tap asset as payment
//     by issuing a Lightning invoice.
//  2. Alice has an asset channel established with Bob's edge node.
//  3. Before issuing the invoice, Alice needs to agree on an exchange rate with
//     Bob, who will facilitate the asset transfer.
//  4. To obtain the best exchange rate, Alice creates a buy order specifying
//     the desired asset.
//  5. Alice's RFQ subsystem processes the buy order and sends buy requests to
//     relevant peers to find the best rate. In this example, Bob is the only
//     available peer.
//  6. Once Bob provides a satisfactory quote, Alice accepts it.
//  7. Alice issues the Lightning invoice, which Charlie will pay.
//  8. Instead of paying Alice directly, Charlie pays Bob.
//  9. Bob then forwards the agreed amount of the Tap asset to Alice over their
//     asset channel.
type BuyOrder struct {
	// AssetSpecifier is the asset that the buyer is interested in.
	AssetSpecifier asset.Specifier

	// AssetMaxAmt is the maximum amount of the asset that the provider must
	// be willing to offer.
	AssetMaxAmt uint64

	// AssetMinAmt is an optional minimum asset amount for the order.
	AssetMinAmt fn.Option[uint64]

	// AssetRateLimit is an optional minimum acceptable rate (asset
	// units per BTC) for the order.
	AssetRateLimit fn.Option[rfqmath.BigIntFixedPoint]

	// ExecutionPolicy is an optional execution policy (IOC or
	// FOK) for the order.
	ExecutionPolicy fn.Option[rfqmsg.ExecutionPolicy]

	// Expiry is the time at which the order expires.
	Expiry time.Time

	// Peer is the peer that the buy order is intended for. This field is
	// optional.
	//
	// TODO(ffranr): Currently, this field must be specified. In the future,
	//  the negotiator should be able to determine the optimal peer.
	Peer fn.Option[route.Vertex]

	// PriceOracleMetadata is an optional text field that can be used to
	// provide additional metadata about the buy order to the price
	// oracle. This can include information about the wallet end user that
	// initiated the transaction, or any authentication information that the
	// price oracle can use to give out a more accurate (or discount) asset
	// rate. The maximum length of this field is 32'768 bytes.
	PriceOracleMetadata string
}

// GetAssetSpecifier returns the asset specifier for this buy order.
func (b *BuyOrder) GetAssetSpecifier() asset.Specifier {
	return b.AssetSpecifier
}

// GetPeer returns the optional peer for this buy order.
func (b *BuyOrder) GetPeer() fn.Option[route.Vertex] {
	return b.Peer
}

// GetPriceOracleMetadata returns the price oracle metadata for this buy order.
func (b *BuyOrder) GetPriceOracleMetadata() string {
	return b.PriceOracleMetadata
}

// GetExpiry returns the expiry time for this buy order.
func (b *BuyOrder) GetExpiry() time.Time {
	return b.Expiry
}

// Ensure that BuyOrder implements the Order interface.
var _ Order = (*BuyOrder)(nil)

// SellOrder instructs the RFQ (Request For Quote) system to request a quote
// from one or more peers for the disposition of an asset.
//
// Normal usage of a sell order:
//  1. Alice creates a Lightning invoice for Bob to pay.
//  2. Bob wants to pay the invoice using a Tap asset. To do so, Bob pays an
//     edge node with a Tap asset, and the edge node forwards the payment to the
//     network to settle Alice's invoice. Bob submits a SellOrder to his local
//     RFQ service.
//  3. The RFQ service converts the SellOrder into one or more SellRequests.
//     These requests are sent to Charlie (the edge node), who shares a relevant
//     Tap asset channel with Bob and can forward payments to settle Alice's
//     invoice.
//  4. Charlie responds with a quote that satisfies Bob.
//  5. Bob transfers the appropriate Tap asset amount to Charlie via their
//     shared Tap asset channel, and Charlie forwards the corresponding amount
//     to Alice to settle the Lightning invoice.
type SellOrder struct {
	// AssetSpecifier is the asset that the seller is interested in.
	AssetSpecifier asset.Specifier

	// PaymentMaxAmt is the maximum msat amount that the responding peer
	// must agree to pay.
	PaymentMaxAmt lnwire.MilliSatoshi

	// PaymentMinAmt is an optional minimum msat amount for the order.
	PaymentMinAmt fn.Option[lnwire.MilliSatoshi]

	// PaymentSwapAmt is an optional msat amount that is actually intended
	// to be swapped, excluding any routing fee budget. For an invoice
	// payment this is the invoice amount, while PaymentMaxAmt is the
	// invoice amount plus the fee limit. It is forwarded to the price
	// oracle and the peer for context and must not exceed PaymentMaxAmt.
	PaymentSwapAmt fn.Option[lnwire.MilliSatoshi]

	// AssetRateLimit is an optional maximum acceptable rate (asset
	// units per BTC) for the order.
	AssetRateLimit fn.Option[rfqmath.BigIntFixedPoint]

	// ExecutionPolicy is an optional execution policy (IOC or
	// FOK) for the order.
	ExecutionPolicy fn.Option[rfqmsg.ExecutionPolicy]

	// Expiry is the time at which the order expires.
	Expiry time.Time

	// Peer is the peer that the buy order is intended for. This field is
	// optional.
	Peer fn.Option[route.Vertex]

	// PriceOracleMetadata is an optional text field that can be used to
	// provide additional metadata about the sell order to the price
	// oracle. This can include information about the wallet end user that
	// initiated the transaction, or any authentication information that the
	// price oracle can use to give out a more accurate (or discount) asset
	// rate. The maximum length of this field is 32'768 bytes.
	PriceOracleMetadata string
}

// GetAssetSpecifier returns the asset specifier for this sell order.
func (s *SellOrder) GetAssetSpecifier() asset.Specifier {
	return s.AssetSpecifier
}

// GetPeer returns the optional peer for this sell order.
func (s *SellOrder) GetPeer() fn.Option[route.Vertex] {
	return s.Peer
}

// GetPriceOracleMetadata returns the price oracle metadata for this sell order.
func (s *SellOrder) GetPriceOracleMetadata() string {
	return s.PriceOracleMetadata
}

// GetExpiry returns the expiry time for this sell order.
func (s *SellOrder) GetExpiry() time.Time {
	return s.Expiry
}

// Ensure that SellOrder implements the Order interface.
var _ Order = (*SellOrder)(nil)
