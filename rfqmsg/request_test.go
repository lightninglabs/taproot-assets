package rfqmsg

import (
	"bytes"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/rfqmath"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/stretchr/testify/require"
)

// testCaseEncodeDecode is a test case for encoding and decoding a
// requestWireMsgData.
type testCaseEncodeDecode struct {
	testName string

	version WireMsgDataVersion
	id      ID
	expiry  uint64

	inAssetId       *asset.ID
	inAssetGroupKey *btcec.PublicKey

	outAssetId       *asset.ID
	outAssetGroupKey *btcec.PublicKey

	maxInAsset       uint64
	inAssetRateHint  *uint64
	outAssetRateHint *uint64

	minInAsset  *uint64
	minOutAsset *uint64

	assetRateLimit *uint64

	oracleMetadata string

	inAssetSwapAmt *uint64
}

// Request generates a requestWireMsgData instance from the test case.
func (tc testCaseEncodeDecode) Request() requestWireMsgData {
	version := tlv.NewPrimitiveRecord[tlv.TlvType0](tc.version)
	id := tlv.NewPrimitiveRecord[tlv.TlvType2](tc.id)
	expiry := tlv.NewPrimitiveRecord[tlv.TlvType6](tc.expiry)

	var inAssetID requestInAssetID
	if tc.inAssetId != nil {
		inAssetID = tlv.SomeRecordT[tlv.TlvType9](
			tlv.NewPrimitiveRecord[tlv.TlvType9](*tc.inAssetId),
		)
	}

	var inAssetGroupKey requestInAssetGroupKey
	if tc.inAssetGroupKey != nil {
		inAssetGroupKey = tlv.SomeRecordT[tlv.TlvType11](
			tlv.NewPrimitiveRecord[tlv.TlvType11](
				tc.inAssetGroupKey,
			),
		)
	}

	var outAssetID requestOutAssetID
	if tc.outAssetId != nil {
		outAssetID = tlv.SomeRecordT[tlv.TlvType13](
			tlv.NewPrimitiveRecord[tlv.TlvType13](*tc.outAssetId),
		)
	}

	var outAssetGroupKey requestOutAssetGroupKey
	if tc.outAssetGroupKey != nil {
		outAssetGroupKey = tlv.SomeRecordT[tlv.TlvType15](
			tlv.NewPrimitiveRecord[tlv.TlvType15](
				tc.outAssetGroupKey,
			),
		)
	}

	maxInAsset := tlv.NewPrimitiveRecord[tlv.TlvType16](tc.maxInAsset)

	var inAssetRateHint requestInAssetRateHint
	if tc.inAssetRateHint != nil {
		// We use a fixed-point scale of 2 here just for testing.
		rate := NewTlvFixedPointFromUint64(*tc.inAssetRateHint, 2)
		inAssetRateHint = tlv.SomeRecordT[tlv.TlvType19](
			tlv.NewRecordT[tlv.TlvType19](rate),
		)
	}

	var outAssetRateHint requestOutAssetRateHint
	if tc.outAssetRateHint != nil {
		// We use a fixed-point scale of 2 here just for testing.
		rate := NewTlvFixedPointFromUint64(*tc.outAssetRateHint, 2)
		outAssetRateHint = tlv.SomeRecordT[tlv.TlvType21](
			tlv.NewRecordT[tlv.TlvType21](rate),
		)
	}

	var minInAsset tlv.OptionalRecordT[tlv.TlvType23, uint64]
	if tc.minInAsset != nil {
		minInAsset = tlv.SomeRecordT[tlv.TlvType23](
			tlv.NewPrimitiveRecord[tlv.TlvType23](*tc.minInAsset),
		)
	}

	var minOutAsset tlv.OptionalRecordT[tlv.TlvType25, uint64]
	if tc.minOutAsset != nil {
		minOutAsset = tlv.SomeRecordT[tlv.TlvType25](
			tlv.NewPrimitiveRecord[tlv.TlvType25](*tc.minOutAsset),
		)
	}

	var assetRateLimit requestAssetRateLimit
	if tc.assetRateLimit != nil {
		rate := NewTlvFixedPointFromUint64(
			*tc.assetRateLimit, 3,
		)
		assetRateLimit = tlv.SomeRecordT[tlv.TlvType29](
			tlv.NewRecordT[tlv.TlvType29](rate),
		)
	}

	var oracleMetadata requestOracleMetadata
	if tc.oracleMetadata != "" {
		oracleMetadata = tlv.SomeRecordT[tlv.TlvType27](
			tlv.NewPrimitiveRecord[tlv.TlvType27]([]byte(
				tc.oracleMetadata,
			)),
		)
	}

	var inAssetSwapAmt requestInAssetSwapAmt
	if tc.inAssetSwapAmt != nil {
		inAssetSwapAmt = tlv.SomeRecordT[tlv.TlvType33](
			tlv.NewPrimitiveRecord[tlv.TlvType33](
				*tc.inAssetSwapAmt,
			),
		)
	}

	return requestWireMsgData{
		Version:             version,
		ID:                  id,
		Expiry:              expiry,
		InAssetID:           inAssetID,
		InAssetGroupKey:     inAssetGroupKey,
		OutAssetID:          outAssetID,
		OutAssetGroupKey:    outAssetGroupKey,
		MaxInAsset:          maxInAsset,
		InAssetRateHint:     inAssetRateHint,
		OutAssetRateHint:    outAssetRateHint,
		MinInAsset:          minInAsset,
		MinOutAsset:         minOutAsset,
		AssetRateLimit:      assetRateLimit,
		PriceOracleMetadata: oracleMetadata,
		InAssetSwapAmt:      inAssetSwapAmt,
	}
}

// TestRequestMsgDataEncodeDecode tests requestWireMsgData encoding/decoding.
func TestRequestMsgDataEncodeDecode(t *testing.T) {
	t.Parallel()

	// Create a random ID.
	randomIdBytes := test.RandBytes(32)
	id := ID(randomIdBytes)

	// Compute a future expiry timestamp.
	expiry := uint64(time.Now().Add(time.Hour).Unix())

	// Create a random asset ID.
	randomAssetIdBytes := test.RandBytes(32)
	assetId := asset.ID(randomAssetIdBytes)

	// Create a random asset group key.
	assetGroupKey := test.RandPrivKey().PubKey()

	// Create a zero asset ID. An asset ID of all zeros indicates BTC in the
	// context of the request message.
	var zeroAssetId asset.ID

	inAssetRateHint := uint64(1000)
	outAssetRateHint := uint64(2000)

	minInAsset := uint64(1)
	minOutAsset := uint64(10)
	assetRateLimit := uint64(50000)
	inAssetSwapAmt := uint64(900)

	testCases := []testCaseEncodeDecode{
		{
			testName: "in asset ID, out asset ID zero, " +
				"no asset group keys, in-asset rate hint " +
				"set, out-asset rate hint set",
			version:          V1,
			id:               id,
			expiry:           expiry,
			inAssetId:        &assetId,
			inAssetGroupKey:  nil,
			outAssetId:       &zeroAssetId,
			outAssetGroupKey: nil,
			maxInAsset:       1000,
			inAssetRateHint:  &inAssetRateHint,
			outAssetRateHint: &outAssetRateHint,
			minInAsset:       &minInAsset,
			minOutAsset:      &minOutAsset,
			assetRateLimit:   &assetRateLimit,
			oracleMetadata:   "this could be a JSON string",
			inAssetSwapAmt:   &inAssetSwapAmt,
		},
		{
			testName: "in asset ID, out asset ID zero, no asset " +
				"group keys",
			version:          V1,
			id:               id,
			expiry:           expiry,
			inAssetId:        &assetId,
			inAssetGroupKey:  nil,
			outAssetId:       &zeroAssetId,
			outAssetGroupKey: nil,
			maxInAsset:       1000,
			inAssetRateHint:  nil,
			outAssetRateHint: nil,
		},
		{
			testName: "in asset group key, out asset " +
				"ID zero",
			version:          V1,
			id:               id,
			expiry:           expiry,
			inAssetGroupKey:  assetGroupKey,
			outAssetId:       &zeroAssetId,
			outAssetGroupKey: nil,
			maxInAsset:       1000,
			inAssetRateHint:  nil,
			outAssetRateHint: nil,
		},
		{
			testName: "in asset ID zero, out asset " +
				"group key",
			version:          V1,
			id:               id,
			expiry:           expiry,
			inAssetId:        &zeroAssetId,
			inAssetGroupKey:  nil,
			outAssetGroupKey: assetGroupKey,
			maxInAsset:       1000,
			inAssetRateHint:  nil,
			outAssetRateHint: nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.testName, func(tt *testing.T) {
			req := tc.Request()

			// Encode the request message.
			reqBytes, err := req.Bytes()
			require.NoError(tt, err, "unable to encode request")

			// Decode the request message.
			decodedReq := requestWireMsgData{}
			err = decodedReq.Decode(bytes.NewReader(reqBytes))
			require.NoError(tt, err, "unable to decode request")

			// Assert that the decoded request message is equal to
			// the original request message.
			require.Equal(tt, req, decodedReq)
		})
	}
}

// TestIncomingRequestRateScale verifies that NewIncomingRequestFromWire
// rejects a request carrying an asset rate with a scale above MaxRateScale,
// while the outgoing encoding of such a request is unaffected.
func TestIncomingRequestRateScale(t *testing.T) {
	t.Parallel()

	peer := route.Vertex{0x01}
	spec := asset.NewSpecifierFromId(asset.ID{0xAA})
	expiry := time.Now().Add(time.Hour)

	// rateAt returns 100k units per BTC expressed at the given scale.
	rateAt := func(scale uint8) rfqmath.BigIntFixedPoint {
		return rfqmath.NewBigIntFixedPoint(100_000, 0).ScaleTo(scale)
	}

	hintAt := func(scale uint8) fn.Option[AssetRate] {
		return fn.Some(NewAssetRate(rateAt(scale), expiry))
	}

	limitAt := func(scale uint8) fn.Option[rfqmath.BigIntFixedPoint] {
		return fn.Some(rateAt(scale))
	}

	noLimit := fn.None[rfqmath.BigIntFixedPoint]()
	noHint := fn.None[AssetRate]()

	// The request helpers set the limit after construction, since the
	// constructors reject a limit with a scale above MaxRateScale.
	buyReq := func(limit fn.Option[rfqmath.BigIntFixedPoint],
		hint fn.Option[AssetRate]) OutgoingMsg {

		req, err := NewBuyRequest(
			peer, spec, 100, fn.None[uint64](), noLimit, hint, "",
			fn.None[ExecutionPolicy](),
		)
		require.NoError(t, err)
		req.AssetRateLimit = limit

		return req
	}

	sellReq := func(limit fn.Option[rfqmath.BigIntFixedPoint],
		hint fn.Option[AssetRate]) OutgoingMsg {

		req, err := NewSellRequest(
			peer, spec, 100_000, fn.None[lnwire.MilliSatoshi](),
			noLimit, hint, "", fn.None[ExecutionPolicy](),
			fn.None[lnwire.MilliSatoshi](),
		)
		require.NoError(t, err)
		req.AssetRateLimit = limit

		return req
	}

	testCases := []struct {
		name   string
		req    OutgoingMsg
		errStr string
	}{
		{
			name: "buy hint at max scale",
			req:  buyReq(noLimit, hintAt(MaxRateScale)),
		},
		{
			name:   "buy hint above max scale",
			req:    buyReq(noLimit, hintAt(MaxRateScale+1)),
			errStr: "in-asset rate hint: scale 19 exceeds maximum",
		},
		{
			name: "sell hint at max scale",
			req:  sellReq(noLimit, hintAt(MaxRateScale)),
		},
		{
			name:   "sell hint above max scale",
			req:    sellReq(noLimit, hintAt(MaxRateScale+1)),
			errStr: "out-asset rate hint: scale 19 exceeds maximum",
		},
		{
			name: "rate limit at max scale",
			req:  buyReq(limitAt(MaxRateScale), noHint),
		},
		{
			name:   "rate limit above max scale",
			req:    sellReq(limitAt(MaxRateScale+1), noHint),
			errStr: "asset rate limit: scale 19 exceeds maximum",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(tt *testing.T) {
			// Encoding our own request is not subject to the
			// bound.
			wireMsg, err := tc.req.ToWire()
			require.NoError(tt, err)

			_, err = NewIncomingRequestFromWire(wireMsg)
			if tc.errStr == "" {
				require.NoError(tt, err)
				return
			}

			require.ErrorContains(tt, err, tc.errStr)
		})
	}
}

// TestNewRequestRateLimitScale verifies that NewBuyRequest and NewSellRequest
// reject an asset rate limit with a scale above MaxRateScale.
func TestNewRequestRateLimitScale(t *testing.T) {
	t.Parallel()

	peer := route.Vertex{0x01}
	spec := asset.NewSpecifierFromId(asset.ID{0xAA})

	// limitAt returns a limit of 100k units per BTC expressed at the
	// given scale.
	limitAt := func(scale uint8) fn.Option[rfqmath.BigIntFixedPoint] {
		return fn.Some(
			rfqmath.NewBigIntFixedPoint(100_000, 0).ScaleTo(scale),
		)
	}

	newBuyReq := func(scale uint8) error {
		_, err := NewBuyRequest(
			peer, spec, 100, fn.None[uint64](), limitAt(scale),
			fn.None[AssetRate](), "", fn.None[ExecutionPolicy](),
		)

		return err
	}

	newSellReq := func(scale uint8) error {
		_, err := NewSellRequest(
			peer, spec, 100_000, fn.None[lnwire.MilliSatoshi](),
			limitAt(scale), fn.None[AssetRate](), "",
			fn.None[ExecutionPolicy](),
			fn.None[lnwire.MilliSatoshi](),
		)

		return err
	}

	testCases := []struct {
		name   string
		err    error
		errStr string
	}{
		{
			name: "buy limit at max scale",
			err:  newBuyReq(MaxRateScale),
		},
		{
			name:   "buy limit above max scale",
			err:    newBuyReq(MaxRateScale + 1),
			errStr: "asset rate limit: scale 19 exceeds maximum",
		},
		{
			name: "sell limit at max scale",
			err:  newSellReq(MaxRateScale),
		},
		{
			name:   "sell limit above max scale",
			err:    newSellReq(MaxRateScale + 1),
			errStr: "asset rate limit: scale 19 exceeds maximum",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(tt *testing.T) {
			if tc.errStr == "" {
				require.NoError(tt, tc.err)
				return
			}

			require.ErrorContains(tt, tc.err, tc.errStr)
		})
	}
}
