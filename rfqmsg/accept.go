package rfqmsg

import (
	"bytes"
	"fmt"
	"io"
	"time"

	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/lightningnetwork/lnd/tlv"
)

type (
	// acceptMaxInAsset is a type alias for a record that represents
	// an optional maximum in-asset amount (fill quantity) in the
	// accept message.
	acceptMaxInAsset = tlv.OptionalRecordT[
		tlv.TlvType11, uint64,
	]
)

const (
	// latestAcceptWireMsgDataVersion is the latest supported quote accept
	// wire message data field version.
	latestAcceptWireMsgDataVersion = V1
)

// acceptWireMsgData is a struct that represents the message data field for
// a quote accept wire message.
type acceptWireMsgData struct {
	// Version is the version of the message data.
	Version tlv.RecordT[tlv.TlvType0, WireMsgDataVersion]

	// ID is the unique identifier of the quote request.
	ID tlv.RecordT[tlv.TlvType2, ID]

	// Expiry is the Unix timestamp (in seconds) when the quote expires.
	// The quote becomes invalid after this time.
	Expiry tlv.RecordT[tlv.TlvType4, uint64]

	// Sig is a signature over the serialized contents of the message.
	Sig tlv.RecordT[tlv.TlvType6, [64]byte]

	// InAssetRate is the in-asset to BTC rate.
	InAssetRate tlv.RecordT[tlv.TlvType8, TlvFixedPoint]

	// OutAssetRate is the out-asset to BTC rate.
	OutAssetRate tlv.RecordT[tlv.TlvType10, TlvFixedPoint]

	// MaxInAsset is an optional maximum in-asset amount (fill
	// quantity) that the responder is willing to accept.
	MaxInAsset acceptMaxInAsset
}

// newAcceptWireMsgDataFromBuy creates a new acceptWireMsgData from a buy
// accept message.
func newAcceptWireMsgDataFromBuy(q BuyAccept) (acceptWireMsgData, error) {
	version := tlv.NewPrimitiveRecord[tlv.TlvType0](q.Version)
	id := tlv.NewRecordT[tlv.TlvType2](q.ID)

	expiryUnix := q.AssetRate.Expiry.Unix()
	expiry := tlv.NewPrimitiveRecord[tlv.TlvType4](uint64(expiryUnix))

	sig := tlv.NewPrimitiveRecord[tlv.TlvType6](q.sig)

	// The rate provided in the buy acceptance message represents the
	// exchange rate from the incoming asset to BTC.
	rate := NewTlvFixedPointFromBigInt(q.AssetRate.Rate)
	inAssetRate := tlv.NewRecordT[tlv.TlvType8](rate)

	// Currently, only BTC is supported as the outgoing asset in buy
	// request and accept messages.
	outAssetRate := tlv.NewRecordT[tlv.TlvType10](
		NewTlvFixedPointFromBigInt(MilliSatPerBtc),
	)

	// Set optional max in-asset fill quantity.
	var maxInAsset acceptMaxInAsset
	q.AcceptedMaxAmount.WhenSome(func(amt uint64) {
		maxInAsset = tlv.SomeRecordT[tlv.TlvType11](
			tlv.NewPrimitiveRecord[tlv.TlvType11](amt),
		)
	})

	// Encode message data component as TLV bytes.
	return acceptWireMsgData{
		Version:      version,
		ID:           id,
		Expiry:       expiry,
		Sig:          sig,
		InAssetRate:  inAssetRate,
		OutAssetRate: outAssetRate,
		MaxInAsset:   maxInAsset,
	}, nil
}

// newAcceptWireMsgDataFromSell creates a new acceptWireMsgData from a sell
// accept message.
func newAcceptWireMsgDataFromSell(q SellAccept) (acceptWireMsgData, error) {
	version := tlv.NewPrimitiveRecord[tlv.TlvType0](q.Version)
	id := tlv.NewRecordT[tlv.TlvType2](q.ID)

	expiryUnix := q.AssetRate.Expiry.Unix()
	expiry := tlv.NewPrimitiveRecord[tlv.TlvType4](uint64(expiryUnix))

	sig := tlv.NewPrimitiveRecord[tlv.TlvType6](q.sig)

	// Currently, only BTC is supported as the incoming asset in sell
	// request and accept messages.
	inAssetRate := tlv.NewRecordT[tlv.TlvType8](
		NewTlvFixedPointFromBigInt(MilliSatPerBtc),
	)

	// The rate provided in the sell acceptance message represents the
	// exchange rate from the outgoing asset to BTC.
	rate := NewTlvFixedPointFromBigInt(q.AssetRate.Rate)
	outAssetRate := tlv.NewRecordT[tlv.TlvType10](rate)

	// Set optional max in-asset fill quantity.
	var maxInAsset acceptMaxInAsset
	q.AcceptedMaxAmount.WhenSome(func(amt uint64) {
		maxInAsset = tlv.SomeRecordT[tlv.TlvType11](
			tlv.NewPrimitiveRecord[tlv.TlvType11](amt),
		)
	})

	// Encode message data component as TLV bytes.
	return acceptWireMsgData{
		Version:      version,
		ID:           id,
		Expiry:       expiry,
		Sig:          sig,
		InAssetRate:  inAssetRate,
		OutAssetRate: outAssetRate,
		MaxInAsset:   maxInAsset,
	}, nil
}

// Validate ensures that the quote accept message is valid.
func (m *acceptWireMsgData) Validate() error {
	// Ensure the version specified in the version field is supported.
	if m.Version.Val != latestAcceptWireMsgDataVersion {
		return fmt.Errorf("unsupported quote accept message data "+
			"version: %d", m.Version.Val)
	}

	// Ensure that the expiry is set to a future time.
	if m.Expiry.Val <= uint64(time.Now().Unix()) {
		return fmt.Errorf("expiry must be set to a future time")
	}

	// Both rate coefficients are used as divisors during conversion
	// between asset units and milli-satoshis, so they must be
	// non-zero.
	inRate := m.InAssetRate.Val.IntoBigIntFixedPoint()
	if inRate.Coefficient.IsZero() {
		return fmt.Errorf("in-asset rate coefficient must be " +
			"non-zero")
	}

	outRate := m.OutAssetRate.Val.IntoBigIntFixedPoint()
	if outRate.Coefficient.IsZero() {
		return fmt.Errorf("out-asset rate coefficient must be " +
			"non-zero")
	}

	return nil
}

// validateRateScales ensures that neither asset rate in the message has a
// scale above MaxRateScale.
func (m *acceptWireMsgData) validateRateScales() error {
	if err := validateRateScale(m.InAssetRate.Val); err != nil {
		return fmt.Errorf("in-asset rate: %w", err)
	}

	if err := validateRateScale(m.OutAssetRate.Val); err != nil {
		return fmt.Errorf("out-asset rate: %w", err)
	}

	return nil
}

// Encode serializes the acceptWireMsgData to the given io.Writer.
func (m *acceptWireMsgData) Encode(w io.Writer) error {
	// Validate the message before encoding.
	err := m.Validate()
	if err != nil {
		return err
	}

	records := []tlv.Record{
		m.Version.Record(),
		m.ID.Record(),
		m.Expiry.Record(),
		m.Sig.Record(),
		m.InAssetRate.Record(),
		m.OutAssetRate.Record(),
	}

	m.MaxInAsset.WhenSome(
		func(r tlv.RecordT[tlv.TlvType11, uint64]) {
			records = append(records, r.Record())
		},
	)

	tlv.SortRecords(records)

	// Create the tlv stream.
	tlvStream, err := tlv.NewStream(records...)
	if err != nil {
		return err
	}

	return tlvStream.Encode(w)
}

// Decode deserializes the acceptWireMsgData from the given io.Reader.
func (m *acceptWireMsgData) Decode(r io.Reader) error {
	maxInAsset := m.MaxInAsset.Zero()

	// Create a tlv stream with all the fields.
	tlvStream, err := tlv.NewStream(
		m.Version.Record(),
		m.ID.Record(),
		m.Expiry.Record(),
		m.Sig.Record(),
		m.InAssetRate.Record(),
		m.OutAssetRate.Record(),
		maxInAsset.Record(),
	)
	if err != nil {
		return err
	}

	// Decode the reader's contents into the tlv stream.
	tlvMap, err := tlvStream.DecodeWithParsedTypes(r)
	if err != nil {
		return err
	}

	if _, ok := tlvMap[maxInAsset.TlvType()]; ok {
		// Normalize 0 to None: a zero fill is semantically
		// "unset" (full request max) and must not cap the
		// policy at zero.
		if maxInAsset.Val > 0 {
			m.MaxInAsset = tlv.SomeRecordT(maxInAsset)
		}
	}

	return nil
}

// Bytes encodes the structure into a TLV stream and returns the bytes.
func (m *acceptWireMsgData) Bytes() ([]byte, error) {
	var b bytes.Buffer
	err := m.Encode(&b)
	if err != nil {
		return nil, err
	}

	return b.Bytes(), nil
}

// NewIncomingAcceptFromWire creates a new quote accept message from an incoming
// wire message.
//
// This is an incoming accept message. An incoming buy accept message indicates
// that our peer accepts our buy request, meaning they are willing to sell the
// asset to us. Conversely, an incoming sell accept message indicates that our
// peer accepts our sell request, meaning they are willing to buy the asset from
// us.
func NewIncomingAcceptFromWire(wireMsg WireMessage,
	sessionLookup SessionLookup) (IncomingMsg, error) {

	// Ensure that the message type is a quote accept message.
	if wireMsg.MsgType != MsgTypeAccept {
		return nil, ErrUnknownMessageType
	}

	var msgData acceptWireMsgData
	err := msgData.Decode(bytes.NewBuffer(wireMsg.Data))
	if err != nil {
		return nil, fmt.Errorf("unable to decode incoming quote "+
			"accept message data: %w", err)
	}

	if err := msgData.Validate(); err != nil {
		return nil, fmt.Errorf("unable to validate incoming "+
			"quote accept message: %w", err)
	}

	// Bound the scale of the peer's rates. This is checked here rather
	// than in Validate so that it applies to incoming messages only.
	if err := msgData.validateRateScales(); err != nil {
		return nil, fmt.Errorf("unable to validate incoming "+
			"quote accept message: %w", err)
	}

	// Before we can determine whether this is a buy or sell accept, we need
	// to look up the corresponding outgoing request message. This step is
	// necessary because the accept message data does not contain sufficient
	// data to distinguish between buy and sell accept messages.
	if sessionLookup == nil {
		return nil, fmt.Errorf("RFQ session lookup function is " +
			"required")
	}

	request, found := sessionLookup(msgData.ID.Val)
	if !found {
		return nil, fmt.Errorf("no outgoing request found for "+
			"incoming accept message: %s", msgData.ID.Val.String())
	}

	// Use the corresponding request to determine the type of accept
	// message. The wire-level sender must match the peer the original
	// Request was sent to, so that an Accept is only ever associated
	// with the session it belongs to.
	switch typedRequest := request.(type) {
	case *BuyRequest:
		if typedRequest.MsgPeer() != wireMsg.Peer {
			return nil, peerMismatchErr(
				wireMsg.Peer, typedRequest.MsgPeer(),
				msgData.ID.Val,
			)
		}
		return newBuyAcceptFromWireMsg(wireMsg, msgData, *typedRequest)
	case *SellRequest:
		if typedRequest.MsgPeer() != wireMsg.Peer {
			return nil, peerMismatchErr(
				wireMsg.Peer, typedRequest.MsgPeer(),
				msgData.ID.Val,
			)
		}
		return newSellAcceptFromWireMsg(wireMsg, msgData, *typedRequest)
	default:
		return nil, fmt.Errorf("unknown request type for incoming "+
			"accept message: %T", request)
	}
}

// peerMismatchErr returns an error indicating that the wire-level
// sender of an incoming response does not match the peer the original
// Request was sent to.
func peerMismatchErr(wirePeer, reqPeer route.Vertex, id ID) error {
	return fmt.Errorf("incoming response peer %x does not match "+
		"original request peer %x for ID %s",
		wirePeer[:], reqPeer[:], id.String())
}

// Accept represents an RFQ quote accept message.
type Accept interface {
	IncomingMsg
	OutgoingMsg

	// AcceptedRate returns the asset rate that was accepted in this quote.
	AcceptedRate() AssetRate

	// OriginalRequest returns the original quote request that this accept
	// message responds to.
	OriginalRequest() Request

	// AcceptedFillAmount returns the optional negotiated fill
	// quantity. When None the full request max is implied.
	AcceptedFillAmount() fn.Option[uint64]

	// acceptMarker is an unexported marker method that ensures only rfqmsg
	// package types may satisfy this interface.
	acceptMarker()
}

// NewQuoteAcceptFromRequest creates a new instance of a quote accept message
// given a quote request message.
func NewQuoteAcceptFromRequest(request Request, assetRate AssetRate,
	fillAmount fn.Option[uint64]) (Accept, error) {

	switch req := request.(type) {
	case *BuyRequest:
		return NewBuyAcceptFromRequest(
			*req, assetRate, fillAmount,
		), nil
	case *SellRequest:
		return NewSellAcceptFromRequest(
			*req, assetRate, fillAmount,
		), nil
	default:
		return nil, fmt.Errorf("unknown request type: %T", request)
	}
}
