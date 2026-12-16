package rpcserver

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/rfq"
	"github.com/lightninglabs/taproot-assets/rfqmath"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	"github.com/lightninglabs/taproot-assets/tapconfig"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// oneBtcMsat is one BTC in milli-satoshi.
const oneBtcMsat = lnwire.MilliSatoshi(100_000_000_000)

// recordingPilot is a portfolio pilot that records the asset rate queries it
// receives and answers them with a fixed rate.
type recordingPilot struct {
	// rate is the asset rate returned for every query.
	rate rfqmath.BigIntFixedPoint

	// queries holds the asset rate queries received.
	queries []rfq.AssetRateQuery
}

// ResolveRequest is not used by these tests.
func (p *recordingPilot) ResolveRequest(context.Context,
	rfqmsg.Request) (rfq.ResolveResp, error) {

	return rfq.ResolveResp{}, nil
}

// VerifyAcceptQuote is not used by these tests.
func (p *recordingPilot) VerifyAcceptQuote(context.Context,
	rfqmsg.Accept) (rfq.QuoteRespStatus, error) {

	return rfq.ValidAcceptQuoteRespStatus, nil
}

// QueryAssetRates records the query and returns the configured rate.
func (p *recordingPilot) QueryAssetRates(_ context.Context,
	query rfq.AssetRateQuery) (rfqmsg.AssetRate, error) {

	p.queries = append(p.queries, query)

	return rfqmsg.NewAssetRate(p.rate, time.Now().Add(time.Hour)), nil
}

// Close is a no-op.
func (p *recordingPilot) Close() error {
	return nil
}

// newPricingServer returns an RPC server whose RFQ manager uses the given
// portfolio pilot and price oracle, and sends the peer ID to the oracle if
// sendPeerID is set.
func newPricingServer(t *testing.T, pilot rfq.PortfolioPilot,
	oracle rfq.PriceOracle, sendPeerID bool) *RPCServer {

	manager, err := rfq.NewManager(rfq.ManagerCfg{
		PortfolioPilot: pilot,
		PriceOracle:    oracle,
		SendPeerId:     sendPeerID,
	})
	require.NoError(t, err)

	return &RPCServer{
		cfg: &tapconfig.Config{
			RfqManager: manager,
		},
	}
}

// oracleResp returns a price oracle response with the given rate.
func oracleResp(coefficient uint64) *rfq.OracleResponse {
	return &rfq.OracleResponse{
		AssetRate: rfqmsg.NewAssetRate(
			rfqmath.NewBigIntFixedPoint(coefficient, 0),
			time.Now().Add(time.Hour),
		),
	}
}

// TestCalculateAssetMaxAmountPricing checks that AddInvoice prices an
// invoice amount given in satoshis through the portfolio pilot.
func TestCalculateAssetMaxAmountPricing(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	spec := asset.NewSpecifierFromId(asset.ID{0x01})
	peer := route.Vertex{0x02}
	inv := &lnrpc.Invoice{ValueMsat: int64(oneBtcMsat)}

	// An external pilot receives a buy query for the invoice amount, with
	// the peer whether or not the oracle gets it, and its rate sets the
	// max units, here with no price deviation.
	t.Run("portfolio pilot", func(t *testing.T) {
		pilot := &recordingPilot{
			rate: rfqmath.NewBigIntFixedPoint(1000, 0),
		}
		r := newPricingServer(t, pilot, nil, false)

		units, err := calculateAssetMaxAmount(
			ctx, r.cfg.RfqManager, spec, 0, inv, 0,
			fn.Some(peer), "meta",
		)
		require.NoError(t, err)
		require.EqualValues(t, 1000, units)

		require.Equal(t, []rfq.AssetRateQuery{{
			AssetSpecifier: spec,
			Direction:      rfq.AssetTransferBuy,
			Intent:         rfq.IntentRecvPaymentHint,
			PaymentAmount:  fn.Some(oneBtcMsat),
			PeerID:         fn.Some(peer),
			OracleMetadata: fn.Some("meta"),
		}}, pilot.queries)
	})

	// The built-in pilot queries the oracle's buy price with the invoice
	// amount as the maximum, the peer and the metadata.
	t.Run("built-in pilot", func(t *testing.T) {
		oracle := &rfq.MockPriceOracle{}
		oracle.On(
			"QueryBuyPrice", mock.Anything, spec,
			fn.None[uint64](), fn.Some(oneBtcMsat),
			fn.None[lnwire.MilliSatoshi](),
			fn.None[rfqmsg.AssetRate](), fn.Some(peer), "meta",
			rfq.IntentRecvPaymentHint,
		).Return(oracleResp(2000), nil).Once()

		r := newPricingServer(t, nil, oracle, true)

		units, err := calculateAssetMaxAmount(
			ctx, r.cfg.RfqManager, spec, 0, inv, 0,
			fn.Some(peer), "meta",
		)
		require.NoError(t, err)
		require.EqualValues(t, 2000, units)

		oracle.AssertExpectations(t)
	})

	// The built-in pilot withholds the peer from the oracle unless
	// configured to send it.
	t.Run("built-in pilot without peer ID", func(t *testing.T) {
		oracle := &rfq.MockPriceOracle{}
		oracle.On(
			"QueryBuyPrice", mock.Anything, spec,
			fn.None[uint64](), fn.Some(oneBtcMsat),
			fn.None[lnwire.MilliSatoshi](),
			fn.None[rfqmsg.AssetRate](), fn.None[route.Vertex](),
			"meta", rfq.IntentRecvPaymentHint,
		).Return(oracleResp(2000), nil).Once()

		r := newPricingServer(t, nil, oracle, false)

		units, err := calculateAssetMaxAmount(
			ctx, r.cfg.RfqManager, spec, 0, inv, 0,
			fn.Some(peer), "meta",
		)
		require.NoError(t, err)
		require.EqualValues(t, 2000, units)

		oracle.AssertExpectations(t)
	})

	t.Run("no pricing source", func(t *testing.T) {
		r := newPricingServer(t, nil, nil, true)

		require.NotPanics(t, func() {
			_, err := calculateAssetMaxAmount(
				ctx, r.cfg.RfqManager, spec, 0, inv, 0,
				fn.None[route.Vertex](), "",
			)
			require.ErrorContains(t, err, "no price oracle found")
		})
	})
}

// TestAssetInvoiceAmtPricing checks that DecodeAssetPayReq prices an invoice
// through the portfolio pilot.
func TestAssetInvoiceAmtPricing(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	spec := asset.NewSpecifierFromId(asset.ID{0x01})

	// An external pilot receives a sell query for the invoice amount, and
	// its rate sets the asset amount.
	t.Run("portfolio pilot", func(t *testing.T) {
		pilot := &recordingPilot{
			rate: rfqmath.NewBigIntFixedPoint(1000, 0),
		}
		r := newPricingServer(t, pilot, nil, true)

		units, err := r.assetInvoiceAmt(ctx, spec, "meta", oneBtcMsat)
		require.NoError(t, err)
		require.EqualValues(t, 1000, units)

		require.Equal(t, []rfq.AssetRateQuery{{
			AssetSpecifier:    spec,
			Direction:         rfq.AssetTransferSell,
			Intent:            rfq.IntentPayInvoice,
			PaymentAmount:     fn.Some(oneBtcMsat),
			PaymentSwapAmount: fn.Some(oneBtcMsat),
			OracleMetadata:    fn.Some("meta"),
		}}, pilot.queries)
	})

	// The built-in pilot queries the oracle's sell price with the invoice
	// amount as the maximum and the swap amount, the metadata and no
	// peer.
	t.Run("built-in pilot", func(t *testing.T) {
		oracle := &rfq.MockPriceOracle{}
		oracle.On(
			"QuerySellPrice", mock.Anything, spec,
			fn.None[uint64](), fn.Some(oneBtcMsat),
			fn.Some(oneBtcMsat), fn.None[rfqmsg.AssetRate](),
			fn.None[route.Vertex](), "meta",
			rfq.IntentPayInvoice,
		).Return(oracleResp(2000), nil).Once()

		r := newPricingServer(t, nil, oracle, true)

		units, err := r.assetInvoiceAmt(ctx, spec, "meta", oneBtcMsat)
		require.NoError(t, err)
		require.EqualValues(t, 2000, units)

		oracle.AssertExpectations(t)
	})

	// Without a pilot or an oracle, the query fails instead of
	// dereferencing a nil oracle.
	t.Run("no pricing source", func(t *testing.T) {
		r := newPricingServer(t, nil, nil, true)

		require.NotPanics(t, func() {
			_, err := r.assetInvoiceAmt(
				ctx, spec, "", oneBtcMsat,
			)
			require.ErrorContains(t, err, "no price oracle found")
		})
	})
}

// TestUnusablePilotRates checks that invoice amounts priced at a zero rate,
// or at a rate whose asset amount doesn't fit in a uint64, fail.
func TestUnusablePilotRates(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	spec := asset.NewSpecifierFromId(asset.ID{0x01})
	inv := &lnrpc.Invoice{ValueMsat: int64(oneBtcMsat)}

	// At this rate one BTC buys 2^64 asset units.
	hugeRate := rfqmath.BigIntFixedPoint{
		Coefficient: rfqmath.NewBigInt(
			new(big.Int).Lsh(big.NewInt(1), 64),
		),
	}

	testCases := []struct {
		name   string
		rate   rfqmath.BigIntFixedPoint
		errStr string
	}{{
		name:   "zero rate",
		rate:   rfqmath.NewBigIntFixedPoint(0, 0),
		errStr: "empty asset rate",
	}, {
		name:   "rate too high",
		rate:   hugeRate,
		errStr: "don't fit in a uint64",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pilot := &recordingPilot{rate: tc.rate}
			r := newPricingServer(t, pilot, nil, false)

			_, err := calculateAssetMaxAmount(
				ctx, r.cfg.RfqManager, spec, 0, inv, 0,
				fn.None[route.Vertex](), "",
			)
			require.ErrorContains(t, err, tc.errStr)

			_, err = r.assetInvoiceAmt(ctx, spec, "", oneBtcMsat)
			require.ErrorContains(t, err, tc.errStr)
		})
	}
}
