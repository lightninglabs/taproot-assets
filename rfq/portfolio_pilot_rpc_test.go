package rfq

import (
	"context"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test/grpcmock"
	"github.com/lightninglabs/taproot-assets/rfqmath"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	"github.com/lightninglabs/taproot-assets/rpcutils"
	pilotrpc "github.com/lightninglabs/taproot-assets/taprpc/portfoliopilotrpc"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"pgregory.net/rapid"
)

// TestRpcMarshalBuyRequest verifies that rpcMarshalBuyRequest
// correctly marshals all constraint fields into the RPC form.
func TestRpcMarshalBuyRequest(t *testing.T) {
	t.Parallel()

	const (
		policyIOC = pilotrpc.ExecutionPolicy_EXECUTION_POLICY_IOC
		policyFOK = pilotrpc.ExecutionPolicy_EXECUTION_POLICY_FOK
	)

	spec := asset.NewSpecifierFromId(asset.ID{0xAA})
	peer := route.Vertex{0x01, 0x02, 0x03}
	rateLimit := rfqmath.NewBigIntFixedPoint(500, 2)

	tests := []struct {
		name       string
		req        *rfqmsg.BuyRequest
		wantPolicy pilotrpc.ExecutionPolicy
		wantMin    uint64
		wantLimit  bool
	}{
		{
			name: "FOK with constraints",
			req: &rfqmsg.BuyRequest{
				Peer:           peer,
				ID:             rfqmsg.ID{0x0B},
				AssetSpecifier: spec,
				AssetMaxAmt:    1000,
				AssetMinAmt:    fn.Some[uint64](100),
				AssetRateLimit: fn.Some(rateLimit),
				ExecutionPolicy: fn.Some(
					rfqmsg.ExecutionPolicyFOK,
				),
			},
			wantPolicy: policyFOK,
			wantMin:    100,
			wantLimit:  true,
		},
		{
			name: "no constraints",
			req: &rfqmsg.BuyRequest{
				Peer:           peer,
				AssetSpecifier: spec,
				AssetMaxAmt:    500,
			},
			wantPolicy: policyIOC,
			wantMin:    0,
			wantLimit:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rpc, err := rpcMarshalBuyRequest(tc.req)
			require.NoError(t, err)

			require.Equal(t, tc.req.ID[:], rpc.RfqId)

			require.Equal(
				t, tc.req.AssetMaxAmt,
				rpc.AssetMaxAmount,
			)
			require.Equal(
				t, tc.wantPolicy,
				rpc.ExecutionPolicy,
			)
			require.Equal(
				t, tc.wantMin,
				rpc.AssetMinAmount,
			)

			if tc.wantLimit {
				require.NotNil(t, rpc.AssetRateLimit)
				require.Equal(
					t, "500",
					rpc.AssetRateLimit.Coefficient,
				)
				require.Equal(
					t, uint32(2),
					rpc.AssetRateLimit.Scale,
				)
			} else {
				require.Nil(t, rpc.AssetRateLimit)
			}
		})
	}
}

// TestRpcMarshalSellRequest verifies that rpcMarshalSellRequest
// correctly marshals all constraint fields into the RPC form.
func TestRpcMarshalSellRequest(t *testing.T) {
	t.Parallel()

	const (
		policyIOC = pilotrpc.ExecutionPolicy_EXECUTION_POLICY_IOC
		policyFOK = pilotrpc.ExecutionPolicy_EXECUTION_POLICY_FOK
	)

	spec := asset.NewSpecifierFromId(asset.ID{0xBB})
	peer := route.Vertex{0x04, 0x05, 0x06}
	rateLimit := rfqmath.NewBigIntFixedPoint(750, 3)

	tests := []struct {
		name       string
		req        *rfqmsg.SellRequest
		wantPolicy pilotrpc.ExecutionPolicy
		wantMin    uint64
		wantSwap   uint64
		wantLimit  bool
	}{
		{
			name: "FOK with constraints",
			req: &rfqmsg.SellRequest{
				Peer:           peer,
				ID:             rfqmsg.ID{0x0C},
				AssetSpecifier: spec,
				PaymentMaxAmt:  lnwire.MilliSatoshi(2000),
				PaymentMinAmt: fn.Some(
					lnwire.MilliSatoshi(500),
				),
				PaymentSwapAmt: fn.Some(
					lnwire.MilliSatoshi(1800),
				),
				AssetRateLimit: fn.Some(rateLimit),
				ExecutionPolicy: fn.Some(
					rfqmsg.ExecutionPolicyFOK,
				),
			},
			wantPolicy: policyFOK,
			wantMin:    500,
			wantSwap:   1800,
			wantLimit:  true,
		},
		{
			name: "no constraints",
			req: &rfqmsg.SellRequest{
				Peer:           peer,
				AssetSpecifier: spec,
				PaymentMaxAmt:  lnwire.MilliSatoshi(3000),
			},
			wantPolicy: policyIOC,
			wantMin:    0,
			wantLimit:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rpc, err := rpcMarshalSellRequest(tc.req)
			require.NoError(t, err)

			require.Equal(t, tc.req.ID[:], rpc.RfqId)

			require.Equal(
				t, uint64(tc.req.PaymentMaxAmt),
				rpc.PaymentMaxAmount,
			)
			require.Equal(
				t, tc.wantPolicy,
				rpc.ExecutionPolicy,
			)
			require.Equal(
				t, tc.wantMin,
				rpc.PaymentMinAmount,
			)
			require.Equal(
				t, tc.wantSwap,
				rpc.PaymentSwapAmount,
			)

			if tc.wantLimit {
				require.NotNil(t, rpc.AssetRateLimit)
				require.Equal(
					t, "750",
					rpc.AssetRateLimit.Coefficient,
				)
				require.Equal(
					t, uint32(3),
					rpc.AssetRateLimit.Scale,
				)
			} else {
				require.Nil(t, rpc.AssetRateLimit)
			}
		})
	}
}

// TestRpcMarshalQueryAssetRatesRequest verifies that the optional amounts of
// an asset rate query are marshaled into the RPC form, with unset amounts
// becoming zero.
func TestRpcMarshalQueryAssetRatesRequest(t *testing.T) {
	t.Parallel()

	spec := asset.NewSpecifierFromId(asset.ID{0xCC})

	query := AssetRateQuery{
		AssetSpecifier:    spec,
		Direction:         AssetTransferSell,
		Intent:            IntentPayInvoiceHint,
		PaymentAmount:     fn.Some(lnwire.MilliSatoshi(2500)),
		PaymentSwapAmount: fn.Some(lnwire.MilliSatoshi(2000)),
	}

	rpc, err := rpcMarshalQueryAssetRatesRequest(query)
	require.NoError(t, err)
	require.EqualValues(t, 2500, rpc.PaymentAmount)
	require.EqualValues(t, 2000, rpc.PaymentSwapAmount)
	require.Zero(t, rpc.AssetAmount)

	query.PaymentSwapAmount = fn.None[lnwire.MilliSatoshi]()
	rpc, err = rpcMarshalQueryAssetRatesRequest(query)
	require.NoError(t, err)
	require.EqualValues(t, 2500, rpc.PaymentAmount)
	require.Zero(t, rpc.PaymentSwapAmount)
}

// TestPortfolioConstraintsMatchRequest checks that the constraints
// derived from the RPC form of a request equal the constraints of the
// request, with an IOC execution policy read as unset, and that
// CheckConstraints returns the same status for both.
func TestPortfolioConstraintsMatchRequest(t *testing.T) {
	t.Parallel()

	buyConstraints := rpcutils.UnmarshalPortfolioBuyConstraints
	sellConstraints := rpcutils.UnmarshalPortfolioSellConstraints

	optUint64 := func(t *rapid.T, label string,
		lo, hi uint64) fn.Option[uint64] {

		if !rapid.Bool().Draw(t, label+"_set") {
			return fn.None[uint64]()
		}

		return fn.Some(rapid.Uint64Range(lo, hi).Draw(t, label))
	}

	fixedPoint := func(t *rapid.T,
		label string) rfqmath.BigIntFixedPoint {

		coeff := rapid.Uint64Range(1, 1e15).Draw(t, label+"_coeff")
		scale := rapid.Uint8Range(0, 11).Draw(t, label+"_scale")

		return rfqmath.NewBigIntFixedPoint(coeff, scale)
	}

	rapid.Check(t, func(t *rapid.T) {
		maxAmt := rapid.Uint64Range(1, 1e12).Draw(t, "max")
		minAmt := optUint64(t, "min", 1, maxAmt)

		rateLimit := fn.None[rfqmath.BigIntFixedPoint]()
		if rapid.Bool().Draw(t, "limit_set") {
			rateLimit = fn.Some(fixedPoint(t, "limit"))
		}

		policy := rapid.SampledFrom(
			[]fn.Option[rfqmsg.ExecutionPolicy]{
				fn.None[rfqmsg.ExecutionPolicy](),
				fn.Some(rfqmsg.ExecutionPolicyIOC),
				fn.Some(rfqmsg.ExecutionPolicyFOK),
			},
		).Draw(t, "policy")

		rate := fixedPoint(t, "rate")
		fill := optUint64(t, "fill", 0, 2*maxAmt)

		var (
			req    rfqmsg.Request
			rpcCon rfqmsg.RequestConstraints
		)
		if rapid.Bool().Draw(t, "buy") {
			buyReq := &rfqmsg.BuyRequest{
				AssetMaxAmt:     maxAmt,
				AssetMinAmt:     minAmt,
				AssetRateLimit:  rateLimit,
				ExecutionPolicy: policy,
			}
			rpcReq, err := rpcMarshalBuyRequest(buyReq)
			require.NoError(t, err)

			rpcCon, err = buyConstraints(rpcReq)
			require.NoError(t, err)

			req = buyReq
		} else {
			toMsat := func(v uint64) lnwire.MilliSatoshi {
				return lnwire.MilliSatoshi(v)
			}
			sellReq := &rfqmsg.SellRequest{
				PaymentMaxAmt:   lnwire.MilliSatoshi(maxAmt),
				PaymentMinAmt:   fn.MapOption(toMsat)(minAmt),
				AssetRateLimit:  rateLimit,
				ExecutionPolicy: policy,
			}
			rpcReq, err := rpcMarshalSellRequest(sellReq)
			require.NoError(t, err)

			rpcCon, err = sellConstraints(rpcReq)
			require.NoError(t, err)

			req = sellReq
		}

		want := req.Constraints()
		if !isFOK(want.ExecutionPolicy) {
			want.ExecutionPolicy = fn.None[rfqmsg.ExecutionPolicy]()
		}
		require.Equal(t, want, rpcCon)

		require.Equal(
			t, CheckConstraints(req.Constraints(), rate, fill),
			CheckConstraints(rpcCon, rate, fill),
		)
	})
}

// TestMarshalPortfolioQuoteRespStatus checks that every RPC quote
// response status round-trips through the local enum, and that every
// other local status fails to marshal.
func TestMarshalPortfolioQuoteRespStatus(t *testing.T) {
	t.Parallel()

	mapped := make(map[QuoteRespStatus]bool)
	for v := range pilotrpc.QuoteRespStatus_name {
		rpcStatus := pilotrpc.QuoteRespStatus(v)

		status, err := rpcUnmarshalQuoteRespStatus(rpcStatus)
		require.NoError(t, err)

		got, err := MarshalPortfolioQuoteRespStatus(status)
		require.NoError(t, err)
		require.Equal(t, rpcStatus, got)

		mapped[status] = true
	}

	for v := 0; v <= math.MaxUint8; v++ {
		status := QuoteRespStatus(v)
		if mapped[status] {
			continue
		}

		_, err := MarshalPortfolioQuoteRespStatus(status)
		require.ErrorContains(t, err, "no RPC counterpart")
	}
}

// TestMarshalPortfolioRejectErr checks that every RPC reject code
// round-trips through the local enum, that every other local code
// marshals to REJECT_CODE_UNSPECIFIED, and that the message is kept.
func TestMarshalPortfolioRejectErr(t *testing.T) {
	t.Parallel()

	const msg = "reject message"

	mapped := make(map[rfqmsg.RejectCode]bool)
	for v := range pilotrpc.RejectCode_name {
		rpcCode := pilotrpc.RejectCode(v)
		code := rpcUnmarshalRejectCode(rpcCode)

		got := MarshalPortfolioRejectErr(rfqmsg.RejectErr{
			Code: code,
			Msg:  msg,
		})
		require.Equal(t, rpcCode, got.Code)
		require.Equal(t, msg, got.Message)

		mapped[code] = true
	}

	for v := 0; v <= math.MaxUint8; v++ {
		code := rfqmsg.RejectCode(v)
		if mapped[code] {
			continue
		}

		got := MarshalPortfolioRejectErr(rfqmsg.RejectErr{
			Code: code,
			Msg:  msg,
		})
		require.Equal(
			t, pilotrpc.RejectCode_REJECT_CODE_UNSPECIFIED,
			got.Code,
		)
		require.Equal(t, msg, got.Message)
	}
}

// fixedRatePilotServer is a mock portfolio pilot server that accepts every
// quote request, and answers every asset rate query, with the same asset
// rate, whose fixed point may be nil.
type fixedRatePilotServer struct {
	pilotrpc.UnimplementedPortfolioPilotServer

	rate *pilotrpc.FixedPoint
}

// assetRate returns the server's fixed asset rate, expiring in the future.
func (p *fixedRatePilotServer) assetRate() *pilotrpc.AssetRate {
	expiry := time.Now().Add(5 * time.Minute).Unix()

	return &pilotrpc.AssetRate{
		Rate:            p.rate,
		ExpiryTimestamp: uint64(expiry),
	}
}

// ResolveRequest accepts the quote request at the server's fixed asset rate.
func (p *fixedRatePilotServer) ResolveRequest(_ context.Context,
	_ *pilotrpc.ResolveRequestRequest) (*pilotrpc.ResolveRequestResponse,
	error) {

	return &pilotrpc.ResolveRequestResponse{
		Result: &pilotrpc.ResolveRequestResponse_Accept{
			Accept: p.assetRate(),
		},
	}, nil
}

// QueryAssetRates replies with the server's fixed asset rate.
func (p *fixedRatePilotServer) QueryAssetRates(_ context.Context,
	_ *pilotrpc.QueryAssetRatesRequest) (*pilotrpc.QueryAssetRatesResponse,
	error) {

	return &pilotrpc.QueryAssetRatesResponse{
		AssetRate: p.assetRate(),
	}, nil
}

// TestRpcPortfolioPilotInvalidRate asserts that both request resolution and
// asset rate queries reject a pilot reply whose asset rate is missing or not
// positive.
func TestRpcPortfolioPilotInvalidRate(t *testing.T) {
	spec := asset.NewSpecifierFromId(asset.ID{0xCC})

	testCases := []struct {
		name        string
		rate        *pilotrpc.FixedPoint
		expectedErr string
	}{{
		name:        "missing rate",
		expectedErr: "asset rate fixed point is nil",
	}, {
		name: "zero rate",
		rate: &pilotrpc.FixedPoint{
			Coefficient: "0",
			Scale:       3,
		},
		expectedErr: "asset rate must be positive",
	}, {
		name: "negative rate",
		rate: &pilotrpc.FixedPoint{
			Coefficient: "-42000",
			Scale:       3,
		},
		expectedErr: "asset rate must be positive",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			grpcServer := grpc.NewServer(
				grpc.Creds(insecure.NewCredentials()),
			)
			server := &fixedRatePilotServer{rate: tc.rate}
			pilotrpc.RegisterPortfolioPilotServer(
				grpcServer, server,
			)
			addr, cleanup, err := grpcmock.StartMockGRPCServer(
				t, grpcServer, false,
			)
			require.NoError(t, err)
			t.Cleanup(cleanup)

			serviceAddr := fmt.Sprintf(
				"%s://%s", PortfolioPilotRpcAddrScheme, addr,
			)
			pilot, err := NewRpcPortfolioPilot(
				serviceAddr, insecureTLS(t),
				fn.None[grpc.DialOption](),
			)
			require.NoError(t, err)
			t.Cleanup(func() {
				require.NoError(t, pilot.Close())
			})

			ctx := context.Background()

			request, err := rfqmsg.NewBuyRequest(
				route.Vertex{}, spec, 42, fn.None[uint64](),
				fn.None[rfqmath.BigIntFixedPoint](),
				fn.None[rfqmsg.AssetRate](), "",
				fn.None[rfqmsg.ExecutionPolicy](),
			)
			require.NoError(t, err)

			_, err = pilot.ResolveRequest(ctx, request)
			require.ErrorContains(t, err, tc.expectedErr)

			_, err = pilot.QueryAssetRates(ctx, AssetRateQuery{
				AssetSpecifier: spec,
				Direction:      AssetTransferBuy,
				Intent:         IntentRecvPaymentHint,
			})
			require.ErrorContains(t, err, tc.expectedErr)
		})
	}
}
