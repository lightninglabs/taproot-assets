package rfq

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/rfqmath"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// testCaseIncomingSellAccept is a test case for the handling of an incoming
// sell accept message.
type testCaseIncomingSellAccept struct {
	// name is the name of the test case.
	name string

	// incomingSellAcceptRate is the rate in the incoming sell accept
	// message.
	incomingSellAcceptRate rfqmsg.AssetRate

	// priceOracleAskPrice is the rate returned by the price oracle.
	priceOracleAskPrice rfqmsg.AssetRate

	// acceptPriceDeviationPpm is the acceptable price deviation in ppm.
	acceptPriceDeviationPpm uint64

	// quoteRespStatus is the expected status of the quote check.
	quoteRespStatus fn.Option[QuoteRespStatus]
}

// mockPortfolioPilot is a minimal portfolio pilot used to control
// ResolveRequest responses in tests.
type mockPortfolioPilot struct {
	// resp is the response returned by the portfolio pilot.
	resp ResolveResp

	// err is the error returned by the portfolio pilot.
	err error

	// rateQueries records the asset rate queries received.
	rateQueries []AssetRateQuery

	// queryRate, if set, is the rate returned by QueryAssetRates.
	queryRate fn.Option[rfqmsg.AssetRate]
}

// ResolveRequest returns the configured response.
func (s *mockPortfolioPilot) ResolveRequest(context.Context,
	rfqmsg.Request) (ResolveResp, error) {

	return s.resp, s.err
}

// VerifyAcceptQuote verifies that an accepted quote from a peer meets
// acceptable conditions.
func (s *mockPortfolioPilot) VerifyAcceptQuote(context.Context,
	rfqmsg.Accept) (QuoteRespStatus, error) {

	return ValidAcceptQuoteRespStatus, nil
}

// QueryAssetRates returns mock asset rate information.
func (s *mockPortfolioPilot) QueryAssetRates(_ context.Context,
	query AssetRateQuery) (rfqmsg.AssetRate, error) {

	s.rateQueries = append(s.rateQueries, query)

	// Return the configured rate, or a default asset rate for testing.
	return s.queryRate.UnwrapOr(rfqmsg.AssetRate{
		Rate:   rfqmath.NewBigIntFixedPoint(1000, 0),
		Expiry: time.Now().Add(time.Hour),
	}), nil
}

func (s *mockPortfolioPilot) Close() error {
	return nil
}

// assertIncomingSellAcceptTestCase asserts the handling of an incoming sell
// accept message for a test case.
func assertIncomingSellAcceptTestCase(
	t *testing.T, tc testCaseIncomingSellAccept) {

	// Create a mock price oracle.
	mockPriceOracle := &MockPriceOracle{}

	// Register an expected call and response for price oracle method
	// QuerySellPrice.
	mockPriceOracle.On(
		"QuerySellPrice", mock.Anything, mock.Anything,
		mock.Anything, mock.Anything, mock.Anything, mock.Anything,
		mock.Anything, mock.Anything, mock.Anything,
	).Return(
		&OracleResponse{
			AssetRate: tc.priceOracleAskPrice,
		}, nil,
	)

	// Define sell request and sell accept messages.
	var (
		assetSpecifier = asset.NewSpecifierFromId(asset.ID{1, 2, 3})
		peerID         = route.Vertex{1, 2, 3}
		msgID          = rfqmsg.ID{1, 2, 3}
	)

	sellRequest := rfqmsg.SellRequest{
		Peer:           peerID,
		ID:             msgID,
		AssetSpecifier: assetSpecifier,
		PaymentMaxAmt:  lnwire.MilliSatoshi(1000),
		AssetRateHint:  fn.None[rfqmsg.AssetRate](),
	}

	sellAccept := rfqmsg.SellAccept{
		Request:   sellRequest,
		AssetRate: tc.incomingSellAcceptRate,
	}

	// Create the negotiator.
	errChan := make(chan error, 1)
	negotiator, err := NewNegotiator(NegotiatorCfg{
		PriceOracle:             mockPriceOracle,
		OutgoingMessages:        make(chan rfqmsg.OutgoingMsg, 1),
		AcceptPriceDeviationPpm: tc.acceptPriceDeviationPpm,
		ErrChan:                 errChan,
	})
	require.NoError(t, err)

	// Define the finalise callback function.
	finalise := func(msg rfqmsg.SellAccept,
		event fn.Option[InvalidQuoteRespEvent]) {

		// If the actual event is none and the expected status is none,
		// then we don't need to check anything.
		if event.IsNone() && tc.quoteRespStatus.IsNone() {
			return
		}

		require.Equal(t, tc.quoteRespStatus.IsSome(), event.IsSome())

		// Extract the actual event status.
		var actualEventStatus QuoteRespStatus
		event.WhenSome(func(e InvalidQuoteRespEvent) {
			actualEventStatus = e.Status
		})

		// Extract the expected event status.
		var expectedStatus QuoteRespStatus
		tc.quoteRespStatus.WhenSome(func(e QuoteRespStatus) {
			expectedStatus = e
		})

		// Ensure that the actual and expected event statuses are equal.
		require.Equal(t, expectedStatus, actualEventStatus)
	}

	// Handle the incoming sell accept message.
	ctx := context.Background()
	negotiator.HandleIncomingSellAccept(ctx, sellAccept, finalise)

	// Check that there are no errors.
	select {
	case err := <-errChan:
		t.Fatalf("unexpected error: %v", err)
	default:
	}

	// Wait for the negotiator to finish.
	negotiator.Wg.Wait()
}

// TestHandleIncomingSellAccept tests the handling of an incoming sell accept
// message.
func TestHandleIncomingSellAccept(t *testing.T) {
	defaultQuoteExpiry := time.Now().Add(time.Hour)

	testCases := []testCaseIncomingSellAccept{
		{
			name: "accept price just within bounds 1",
			incomingSellAcceptRate: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(1000, 0),
				Expiry: defaultQuoteExpiry,
			},
			priceOracleAskPrice: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(1052, 0),
				Expiry: defaultQuoteExpiry,
			},
			acceptPriceDeviationPpm: DefaultAcceptPriceDeviationPpm,
		},
		{
			name: "accept price just within bounds 2",
			incomingSellAcceptRate: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(1000, 0),
				Expiry: defaultQuoteExpiry,
			},
			priceOracleAskPrice: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(950, 0),
				Expiry: defaultQuoteExpiry,
			},
			acceptPriceDeviationPpm: DefaultAcceptPriceDeviationPpm,
		},
		{
			name: "accept price outside bounds, higher than oracle",
			incomingSellAcceptRate: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(8000, 0),
				Expiry: defaultQuoteExpiry,
			},
			priceOracleAskPrice: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(1000, 0),
				Expiry: defaultQuoteExpiry,
			},
			acceptPriceDeviationPpm: DefaultAcceptPriceDeviationPpm,
			quoteRespStatus: fn.Some[QuoteRespStatus](
				InvalidAssetRatesQuoteRespStatus,
			),
		},
		{
			name: "accept price outside bounds, lower than oracle",
			incomingSellAcceptRate: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(1000, 0),
				Expiry: defaultQuoteExpiry,
			},
			priceOracleAskPrice: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(8000, 0),
				Expiry: defaultQuoteExpiry,
			},
			acceptPriceDeviationPpm: DefaultAcceptPriceDeviationPpm,
			quoteRespStatus: fn.Some[QuoteRespStatus](
				InvalidAssetRatesQuoteRespStatus,
			),
		},
	}

	for idx := range testCases {
		tc := testCases[idx]

		success := t.Run(tc.name, func(t *testing.T) {
			assertIncomingSellAcceptTestCase(t, tc)
		})
		if !success {
			break
		}
	}
}

// testCaseIncomingBuyAccept is a test case for the handling of an incoming
// buy accept message.
type testCaseIncomingBuyAccept struct {
	// name is the name of the test case.
	name string

	// incomingBuyAcceptRate is the rate in the incoming buy accept
	// message.
	incomingBuyAcceptRate rfqmsg.AssetRate

	// priceOracleBidPrice is the rate returned by the price oracle.
	priceOracleBidPrice rfqmsg.AssetRate

	// acceptPriceDeviationPpm is the acceptable price deviation in ppm.
	acceptPriceDeviationPpm uint64

	// quoteRespStatus is the expected status of the quote check.
	quoteRespStatus fn.Option[QuoteRespStatus]
}

// assertIncomingBuyAcceptTestCase asserts the handling of an incoming buy
// accept message for a test case.
func assertIncomingBuyAcceptTestCase(
	t *testing.T, tc testCaseIncomingBuyAccept) {

	// Create a mock price oracle.
	mockPriceOracle := &MockPriceOracle{}

	// Register an expected call and response for price oracle method
	// QueryBuyPrice.
	mockPriceOracle.On(
		"QueryBuyPrice", mock.Anything, mock.Anything,
		mock.Anything, mock.Anything, mock.Anything, mock.Anything,
		mock.Anything, mock.Anything, mock.Anything,
	).Return(
		&OracleResponse{
			AssetRate: tc.priceOracleBidPrice,
		}, nil,
	)

	// Define buy request and buy accept messages.
	var (
		assetSpecifier = asset.NewSpecifierFromId(asset.ID{1, 2, 3})
		peerID         = route.Vertex{1, 2, 3}
		msgID          = rfqmsg.ID{1, 2, 3}
	)

	buyRequest := rfqmsg.BuyRequest{
		Peer:           peerID,
		ID:             msgID,
		AssetSpecifier: assetSpecifier,
		AssetMaxAmt:    1000,
		AssetRateHint:  fn.None[rfqmsg.AssetRate](),
	}

	buyAccept := rfqmsg.BuyAccept{
		Request:   buyRequest,
		AssetRate: tc.incomingBuyAcceptRate,
	}

	// Create the negotiator.
	errChan := make(chan error, 1)
	negotiator, err := NewNegotiator(NegotiatorCfg{
		PriceOracle:             mockPriceOracle,
		OutgoingMessages:        make(chan rfqmsg.OutgoingMsg, 1),
		AcceptPriceDeviationPpm: tc.acceptPriceDeviationPpm,
		ErrChan:                 errChan,
	})
	require.NoError(t, err)

	// Define the finalise callback function.
	finalise := func(msg rfqmsg.BuyAccept,
		event fn.Option[InvalidQuoteRespEvent]) {

		// If the actual event is none and the expected status is none,
		// then we don't need to check anything.
		if event.IsNone() && tc.quoteRespStatus.IsNone() {
			return
		}

		require.Equal(t, tc.quoteRespStatus.IsSome(), event.IsSome())

		// Extract the actual event status.
		var actualEventStatus QuoteRespStatus
		event.WhenSome(func(e InvalidQuoteRespEvent) {
			actualEventStatus = e.Status
		})

		// Extract the expected event status.
		var expectedStatus QuoteRespStatus
		tc.quoteRespStatus.WhenSome(func(e QuoteRespStatus) {
			expectedStatus = e
		})

		// Ensure that the actual and expected event statuses are equal.
		require.Equal(t, expectedStatus, actualEventStatus)
	}

	// Handle the incoming buy accept message.
	ctx := context.Background()
	negotiator.HandleIncomingBuyAccept(ctx, buyAccept, finalise)

	// Check that there are no errors.
	select {
	case err := <-errChan:
		t.Fatalf("unexpected error: %v", err)
	default:
	}

	// Wait for the negotiator to finish.
	negotiator.Wg.Wait()
}

// TestHandleIncomingBuyAccept tests the handling of an incoming buy accept
// message.
func TestHandleIncomingBuyAccept(t *testing.T) {
	defaultQuoteExpiry := time.Now().Add(time.Hour)

	testCases := []testCaseIncomingBuyAccept{
		{
			name: "accept price just within bounds 1",
			incomingBuyAcceptRate: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(1000, 0),
				Expiry: defaultQuoteExpiry,
			},
			priceOracleBidPrice: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(1052, 0),
				Expiry: defaultQuoteExpiry,
			},
			acceptPriceDeviationPpm: DefaultAcceptPriceDeviationPpm,
		},
		{
			name: "accept price just within bounds 2",
			incomingBuyAcceptRate: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(1000, 0),
				Expiry: defaultQuoteExpiry,
			},
			priceOracleBidPrice: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(950, 0),
				Expiry: defaultQuoteExpiry,
			},
			acceptPriceDeviationPpm: DefaultAcceptPriceDeviationPpm,
		},
		{
			name: "accept price outside bounds, higher than oracle",
			incomingBuyAcceptRate: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(8000, 0),
				Expiry: defaultQuoteExpiry,
			},
			priceOracleBidPrice: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(1000, 0),
				Expiry: defaultQuoteExpiry,
			},
			acceptPriceDeviationPpm: DefaultAcceptPriceDeviationPpm,
			quoteRespStatus: fn.Some[QuoteRespStatus](
				InvalidAssetRatesQuoteRespStatus,
			),
		},
		{
			name: "accept price outside bounds, lower than oracle",
			incomingBuyAcceptRate: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(1000, 0),
				Expiry: defaultQuoteExpiry,
			},
			priceOracleBidPrice: rfqmsg.AssetRate{
				Rate:   rfqmath.NewBigIntFixedPoint(8000, 0),
				Expiry: defaultQuoteExpiry,
			},
			acceptPriceDeviationPpm: DefaultAcceptPriceDeviationPpm,
			quoteRespStatus: fn.Some[QuoteRespStatus](
				InvalidAssetRatesQuoteRespStatus,
			),
		},
	}

	for idx := range testCases {
		tc := testCases[idx]

		success := t.Run(tc.name, func(t *testing.T) {
			assertIncomingBuyAcceptTestCase(t, tc)
		})
		if !success {
			break
		}
	}
}

// TestHandleIncomingQuoteRequestError sends a reject to the peer when the
// portfolio pilot returns an error.
func TestHandleIncomingQuoteRequestError(t *testing.T) {
	pilotErr := errors.New("pilot failure")
	assetSpec := asset.NewSpecifierFromId(asset.ID{8, 8, 8})

	id, err := rfqmsg.NewID()
	require.NoError(t, err)

	testCases := []struct {
		name    string
		request rfqmsg.Request
	}{
		{
			name: "buy request",
			request: &rfqmsg.BuyRequest{
				Peer:           route.Vertex{9, 9, 9},
				ID:             id,
				AssetSpecifier: assetSpec,
				AssetMaxAmt:    123,
			},
		},
		{
			name: "sell request",
			request: &rfqmsg.SellRequest{
				Peer:           route.Vertex{9, 9, 9},
				ID:             id,
				AssetSpecifier: assetSpec,
				PaymentMaxAmt:  lnwire.MilliSatoshi(123),
			},
		},
	}

	for _, tc := range testCases {
		tc := tc

		t.Run(tc.name, func(t *testing.T) {
			outgoing := make(chan rfqmsg.OutgoingMsg, 1)
			errChan := make(chan error, 1)

			negotiator, err := NewNegotiator(NegotiatorCfg{
				PortfolioPilot: &mockPortfolioPilot{
					err: pilotErr,
				},
				fetchChannel: func(_ context.Context,
					_ asset.Specifier, peer *route.Vertex,
					_ ChanIntention) (PeerChanMap, error) {

					funded := []rfqmsg.JsonAssetUtxo{{}}
					info := rfqmsg.JsonAssetChannel{
						FundingAssets: funded,
						RemoteBalance: 1,
					}

					return PeerChanMap{
						*peer: {{AssetInfo: info}},
					}, nil
				},
				OutgoingMessages: outgoing,
				ErrChan:          errChan,
			})
			require.NoError(t, err)

			ctx := context.Background()
			err = negotiator.HandleIncomingQuoteRequest(
				ctx, tc.request,
			)
			require.NoError(t, err)
			negotiator.Wg.Wait()

			select {
			case msg := <-outgoing:
				reject, ok := msg.(*rfqmsg.Reject)
				require.True(t, ok, "expected reject message")
				require.Equal(
					t, tc.request.MsgPeer(),
					reject.MsgPeer(),
				)
				require.Equal(
					t, tc.request.MsgID(), reject.MsgID(),
				)
				require.Equal(
					t, rfqmsg.ErrUnknownReject,
					reject.Err.Val,
				)

			default:
				t.Fatalf("expected reject message on " +
					"outgoing channel")
			}

			select {
			case err := <-errChan:
				require.ErrorContains(
					t, err, "resolve quote request",
				)
				require.ErrorIs(t, err, pilotErr)
			default:
				t.Fatalf("expected error on errChan")
			}
		})
	}
}

// TestHandleIncomingQuoteRequestRateScale sends a reject, and no accept, to
// the peer when the portfolio pilot accepts at a rate with a scale above
// MaxRateScale.
func TestHandleIncomingQuoteRequestRateScale(t *testing.T) {
	t.Parallel()

	peer := route.Vertex{9, 9, 9}
	assetSpec := asset.NewSpecifierFromId(asset.ID{8, 8, 8})
	expiry := time.Now().Add(time.Hour)

	// The request ID must yield an SCID alias, as every ID we create does.
	id, err := rfqmsg.NewID()
	require.NoError(t, err)

	buyReq := &rfqmsg.BuyRequest{
		Peer:           peer,
		ID:             id,
		AssetSpecifier: assetSpec,
		AssetMaxAmt:    123,
	}
	sellReq := &rfqmsg.SellRequest{
		Peer:           peer,
		ID:             id,
		AssetSpecifier: assetSpec,
		PaymentMaxAmt:  lnwire.MilliSatoshi(123),
	}

	testCases := []struct {
		name       string
		request    rfqmsg.Request
		scale      uint8
		wantReject bool
	}{
		{
			name:    "buy rate at max scale",
			request: buyReq,
			scale:   rfqmsg.MaxRateScale,
		},
		{
			name:       "buy rate above max scale",
			request:    buyReq,
			scale:      rfqmsg.MaxRateScale + 1,
			wantReject: true,
		},
		{
			name:    "sell rate at max scale",
			request: sellReq,
			scale:   rfqmsg.MaxRateScale,
		},
		{
			name:       "sell rate above max scale",
			request:    sellReq,
			scale:      rfqmsg.MaxRateScale + 1,
			wantReject: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// The pilot accepts at 100k units per BTC, expressed at
			// the test case's scale.
			rate := rfqmsg.NewAssetRate(
				rfqmath.NewBigIntFixedPoint(100_000, 0).ScaleTo(
					tc.scale,
				),
				expiry,
			)

			outgoing := make(chan rfqmsg.OutgoingMsg, 2)
			errChan := make(chan error, 1)

			negotiator, err := NewNegotiator(NegotiatorCfg{
				PortfolioPilot: &mockPortfolioPilot{
					resp: NewAcceptResolveResp(
						rate, fn.None[uint64](),
					),
				},
				fetchChannel: func(_ context.Context,
					_ asset.Specifier, peer *route.Vertex,
					_ ChanIntention) (PeerChanMap, error) {

					funded := []rfqmsg.JsonAssetUtxo{{}}
					info := rfqmsg.JsonAssetChannel{
						FundingAssets: funded,
						RemoteBalance: 1,
					}

					return PeerChanMap{
						*peer: {{AssetInfo: info}},
					}, nil
				},
				OutgoingMessages: outgoing,
				ErrChan:          errChan,
			})
			require.NoError(t, err)

			err = negotiator.HandleIncomingQuoteRequest(
				context.Background(), tc.request,
			)
			require.NoError(t, err)
			negotiator.Wg.Wait()

			var msg rfqmsg.OutgoingMsg
			select {
			case msg = <-outgoing:
			default:
				t.Fatalf("expected message on outgoing channel")
			}

			if !tc.wantReject {
				_, ok := msg.(rfqmsg.Accept)
				require.True(t, ok, "expected accept message")
				require.Empty(t, errChan)

				return
			}

			reject, ok := msg.(*rfqmsg.Reject)
			require.True(t, ok, "expected reject message")
			require.Equal(t, tc.request.MsgID(), reject.MsgID())
			require.Equal(
				t, rfqmsg.ErrUnknownReject, reject.Err.Val,
			)
			require.Empty(t, outgoing, "unexpected accept message")

			select {
			case err := <-errChan:
				require.ErrorContains(
					t, err, "scale 19 exceeds maximum",
				)
			default:
				t.Fatalf("expected error on errChan")
			}
		})
	}
}

// TestHandleIncomingQuoteRequestNonAliasScid makes sure a quote request whose
// ID yields an SCID that isn't an alias is rejected, even if the portfolio
// pilot would accept it.
func TestHandleIncomingQuoteRequestNonAliasScid(t *testing.T) {
	t.Parallel()

	// The request ID's SCID is that of a confirmed channel.
	var id rfqmsg.ID
	chanID := lnwire.ShortChannelID{BlockHeight: 800_000, TxIndex: 1}
	binary.BigEndian.PutUint64(id[24:], chanID.ToUint64())

	rate := rfqmsg.NewAssetRate(
		rfqmath.NewBigIntFixedPoint(100, 0), time.Now().Add(time.Hour),
	)
	assetSpec := asset.NewSpecifierFromId(asset.ID{8, 8, 8})

	testCases := []struct {
		name    string
		request rfqmsg.Request
	}{{
		name: "buy request",
		request: &rfqmsg.BuyRequest{
			Peer:           route.Vertex{9, 9, 9},
			ID:             id,
			AssetSpecifier: assetSpec,
			AssetMaxAmt:    123,
		},
	}, {
		name: "sell request",
		request: &rfqmsg.SellRequest{
			Peer:           route.Vertex{9, 9, 9},
			ID:             id,
			AssetSpecifier: assetSpec,
			PaymentMaxAmt:  lnwire.MilliSatoshi(123_000),
		},
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			outgoing := make(chan rfqmsg.OutgoingMsg, 1)
			errChan := make(chan error, 1)

			negotiator, err := NewNegotiator(NegotiatorCfg{
				PortfolioPilot: &mockPortfolioPilot{
					resp: NewAcceptResolveResp(
						rate, fn.None[uint64](),
					),
				},
				fetchChannel: func(_ context.Context,
					_ asset.Specifier, peer *route.Vertex,
					_ ChanIntention) (PeerChanMap, error) {

					funded := []rfqmsg.JsonAssetUtxo{{}}
					info := rfqmsg.JsonAssetChannel{
						FundingAssets: funded,
						RemoteBalance: 1_000,
					}

					return PeerChanMap{
						*peer: {{AssetInfo: info}},
					}, nil
				},
				OutgoingMessages: outgoing,
				ErrChan:          errChan,
			})
			require.NoError(t, err)

			err = negotiator.HandleIncomingQuoteRequest(
				context.Background(), tc.request,
			)
			require.NoError(t, err)
			negotiator.Wg.Wait()

			select {
			case msg := <-outgoing:
				reject, ok := msg.(*rfqmsg.Reject)
				require.True(t, ok, "expected reject message")
				require.Equal(t, id, reject.MsgID())
				require.Contains(
					t, reject.Err.Val.Msg, "not an alias",
				)

			default:
				t.Fatalf("expected reject message on " +
					"outgoing channel")
			}

			select {
			case err := <-errChan:
				require.ErrorContains(t, err, "not an alias")

			default:
				t.Fatalf("expected error on errChan")
			}
		})
	}
}

// TestSellRequestChannelAdmission verifies that incoming sell quotes require
// matching channel backing and that accepted fills are capped by it.
func TestSellRequestChannelAdmission(t *testing.T) {
	t.Parallel()

	peer := route.Vertex{9, 8, 7}
	id, err := rfqmsg.NewID()
	require.NoError(t, err)

	request := &rfqmsg.SellRequest{
		Peer:           peer,
		ID:             id,
		AssetSpecifier: asset.NewSpecifierFromId(asset.ID{3, 2, 1}),
		PaymentMaxAmt:  lnwire.MilliSatoshi(3_000_000_000),
	}
	rate := rfqmsg.NewAssetRate(
		rfqmath.NewBigIntFixedPoint(100, 0), time.Now().Add(time.Hour),
	)

	t.Run("backed fill is capped", func(t *testing.T) {
		outgoing := make(chan rfqmsg.OutgoingMsg, 1)
		errChan := make(chan error, 1)
		negotiator, err := NewNegotiator(NegotiatorCfg{
			PortfolioPilot: &mockPortfolioPilot{
				resp: NewAcceptResolveResp(
					rate, fn.None[uint64](),
				),
			},
			fetchChannel: func(_ context.Context,
				spec asset.Specifier, requestPeer *route.Vertex,
				intention ChanIntention) (PeerChanMap, error) {

				assert.Equal(t, request.AssetSpecifier, spec)
				assert.Equal(t, peer, *requestPeer)
				assert.Equal(t, ReceiveIntention, intention)

				funded := []rfqmsg.JsonAssetUtxo{{}}
				info1 := rfqmsg.JsonAssetChannel{
					FundingAssets: funded,
					RemoteBalance: 1,
				}
				info2 := rfqmsg.JsonAssetChannel{
					FundingAssets: funded,
					RemoteBalance: 2,
				}
				info3 := rfqmsg.JsonAssetChannel{
					RemoteBalance: 100,
				}

				return PeerChanMap{
					peer: {
						{AssetInfo: info1},
						{AssetInfo: info2},
						{AssetInfo: info3},
					},
				}, nil
			},
			OutgoingMessages: outgoing,
			ErrChan:          errChan,
		})
		require.NoError(t, err)
		require.NoError(t, negotiator.HandleIncomingQuoteRequest(
			context.Background(), request,
		))
		negotiator.Wg.Wait()

		var msg rfqmsg.OutgoingMsg
		select {
		case msg = <-outgoing:
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for sell accept")
		}
		accept, ok := msg.(*rfqmsg.SellAccept)
		require.True(t, ok)
		require.Equal(
			t, uint64(2_000_000_000),
			accept.AcceptedMaxAmount.UnwrapOr(0),
		)
		select {
		case err := <-errChan:
			t.Fatalf("unexpected admission error: %v", err)
		default:
		}
	})

	t.Run("lookup failure rejects", func(t *testing.T) {
		outgoing := make(chan rfqmsg.OutgoingMsg, 1)
		errChan := make(chan error, 1)
		lookupErr := errors.New("channel lookup failed")
		negotiator, err := NewNegotiator(NegotiatorCfg{
			PortfolioPilot: &mockPortfolioPilot{
				resp: NewAcceptResolveResp(
					rate, fn.None[uint64](),
				),
			},
			fetchChannel: func(context.Context, asset.Specifier,
				*route.Vertex, ChanIntention) (
				PeerChanMap, error) {

				return nil, lookupErr
			},
			OutgoingMessages: outgoing,
			ErrChan:          errChan,
		})
		require.NoError(t, err)
		require.NoError(t, negotiator.HandleIncomingQuoteRequest(
			context.Background(), request,
		))
		negotiator.Wg.Wait()

		select {
		case msg := <-outgoing:
			_, ok := msg.(*rfqmsg.Reject)
			require.True(t, ok)
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for quote reject")
		}
		select {
		case err = <-errChan:
			require.ErrorIs(t, err, lookupErr)
			require.ErrorContains(t, err, "admit quote request")
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for admission error")
		}
	})
}

// TestMaxRemoteChannelBalance verifies that only a positive, funded channel
// belonging to the requesting peer can back a quote.
func TestMaxRemoteChannelBalance(t *testing.T) {
	t.Parallel()

	peer := route.Vertex{1}
	otherPeer := route.Vertex{2}
	req := &rfqmsg.SellRequest{
		Peer:           peer,
		AssetSpecifier: asset.NewSpecifierFromId(asset.ID{3}),
	}
	funded := []rfqmsg.JsonAssetUtxo{{}}

	tests := []struct {
		name       string
		channels   PeerChanMap
		expected   uint64
		errMessage string
	}{
		{
			name: "wrong peer",
			channels: PeerChanMap{
				otherPeer: {{AssetInfo: rfqmsg.JsonAssetChannel{
					FundingAssets: funded, RemoteBalance: 5,
				}}},
			},
			errMessage: "no remote asset channel balance",
		},
		{
			name: "zero and unfunded balances",
			channels: PeerChanMap{
				peer: {
					{AssetInfo: rfqmsg.JsonAssetChannel{
						FundingAssets: funded,
					}},
					{AssetInfo: rfqmsg.JsonAssetChannel{
						RemoteBalance: 100,
					}},
				},
			},
			errMessage: "no remote asset channel balance",
		},
		{
			name: "largest eligible balance",
			channels: PeerChanMap{
				peer: {
					{AssetInfo: rfqmsg.JsonAssetChannel{
						FundingAssets: funded,
						RemoteBalance: 5,
					}},
					{AssetInfo: rfqmsg.JsonAssetChannel{
						FundingAssets: funded,
						RemoteBalance: 9,
					}},
				},
			},
			expected: 9,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			negotiator := &Negotiator{cfg: NegotiatorCfg{
				fetchChannel: func(
					context.Context, asset.Specifier,
					*route.Vertex, ChanIntention,
				) (PeerChanMap, error) {

					return test.channels, nil
				},
			}}
			balance, err := negotiator.maxRemoteChannelBalance(
				context.Background(), req,
			)
			if test.errMessage != "" {
				require.ErrorContains(t, err, test.errMessage)
				return
			}

			require.NoError(t, err)
			require.Equal(t, test.expected, balance)
		})
	}
}

// TestBackedSellRequestFillRejectsZeroRate verifies that an external pilot
// cannot trigger a divide-by-zero panic with an invalid accepted rate.
func TestBackedSellRequestFillRejectsZeroRate(t *testing.T) {
	t.Parallel()

	req := &rfqmsg.SellRequest{
		PaymentMaxAmt: 1_000,
	}
	zeroRate := rfqmsg.NewAssetRate(
		rfqmath.NewBigIntFixedPoint(0, 0), time.Now().Add(time.Hour),
	)
	fill, err := backedSellRequestFill(
		req, zeroRate, fn.None[uint64](), 1,
	)
	require.ErrorContains(t, err, "asset rate is zero")
	require.True(t, fill.IsNone())
}

// TestHandleOutgoingSellOrderSwapAmt asserts that the swap amount of a sell
// order is forwarded both to the rate hint query and to the outgoing sell
// request, while the max amount is left untouched.
func TestHandleOutgoingSellOrderSwapAmt(t *testing.T) {
	t.Parallel()

	const (
		paymentMaxAmt  = lnwire.MilliSatoshi(11_000)
		paymentSwapAmt = lnwire.MilliSatoshi(10_000)
	)

	testCases := []struct {
		name    string
		swapAmt fn.Option[lnwire.MilliSatoshi]
	}{
		{
			name:    "swap amount set",
			swapAmt: fn.Some(paymentSwapAmt),
		},
		{
			name:    "swap amount unset",
			swapAmt: fn.None[lnwire.MilliSatoshi](),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			outgoing := make(chan rfqmsg.OutgoingMsg, 1)
			errChan := make(chan error, 1)
			pilot := &mockPortfolioPilot{}

			negotiator, err := NewNegotiator(NegotiatorCfg{
				PortfolioPilot:   pilot,
				OutgoingMessages: outgoing,
				ErrChan:          errChan,
				SendPriceHint:    true,
			})
			require.NoError(t, err)

			order := SellOrder{
				AssetSpecifier: asset.NewSpecifierFromId(
					asset.ID{4, 2},
				),
				PaymentMaxAmt:  paymentMaxAmt,
				PaymentSwapAmt: tc.swapAmt,
				Expiry:         time.Now().Add(time.Hour),
				Peer:           fn.Some(route.Vertex{1, 2, 3}),
			}

			_, err = negotiator.HandleOutgoingSellOrder(
				context.Background(), order,
			)
			require.NoError(t, err)

			// The rate hint query must carry both amounts.
			require.Len(t, pilot.rateQueries, 1)
			query := pilot.rateQueries[0]
			require.Equal(
				t, fn.Some(paymentMaxAmt), query.PaymentAmount,
			)
			require.Equal(t, tc.swapAmt, query.PaymentSwapAmount)

			// And so must the sell request sent to the peer.
			var msg rfqmsg.OutgoingMsg
			select {
			case msg = <-outgoing:
			default:
				t.Fatalf("expected sell request on outgoing " +
					"channel")
			}

			req, ok := msg.(*rfqmsg.SellRequest)
			require.True(t, ok, "expected sell request")
			require.Equal(t, paymentMaxAmt, req.PaymentMaxAmt)
			require.Equal(t, tc.swapAmt, req.PaymentSwapAmt)

			select {
			case err := <-errChan:
				t.Fatalf("unexpected error: %v", err)
			default:
			}
		})
	}
}

// TestOutgoingRequestRateHintScale checks that an outgoing request carries
// the portfolio pilot's rate hint only if its scale is at most MaxRateScale.
func TestOutgoingRequestRateHintScale(t *testing.T) {
	t.Parallel()

	peer := route.Vertex{1, 2, 3}
	assetSpec := asset.NewSpecifierFromId(asset.ID{4, 2})
	expiry := time.Now().Add(time.Hour)

	testCases := []struct {
		name     string
		scale    uint8
		wantHint bool
	}{
		{
			name:     "hint at max scale",
			scale:    rfqmsg.MaxRateScale,
			wantHint: true,
		},
		{
			name:  "hint above max scale",
			scale: rfqmsg.MaxRateScale + 1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// The pilot hints at 100k units per BTC, expressed at
			// the test case's scale.
			rate := rfqmsg.NewAssetRate(
				rfqmath.NewBigIntFixedPoint(100_000, 0).ScaleTo(
					tc.scale,
				),
				expiry,
			)

			outgoing := make(chan rfqmsg.OutgoingMsg, 2)
			errChan := make(chan error, 2)

			negotiator, err := NewNegotiator(NegotiatorCfg{
				PortfolioPilot: &mockPortfolioPilot{
					queryRate: fn.Some(rate),
				},
				OutgoingMessages: outgoing,
				ErrChan:          errChan,
				SendPriceHint:    true,
			})
			require.NoError(t, err)

			ctx := context.Background()
			buyOrder := BuyOrder{
				AssetSpecifier: assetSpec,
				AssetMaxAmt:    100,
				Expiry:         expiry,
				Peer:           fn.Some(peer),
			}
			_, err = negotiator.HandleOutgoingBuyOrder(
				ctx, buyOrder,
			)
			require.NoError(t, err)

			sellOrder := SellOrder{
				AssetSpecifier: assetSpec,
				PaymentMaxAmt:  100_000,
				Expiry:         expiry,
				Peer:           fn.Some(peer),
			}
			_, err = negotiator.HandleOutgoingSellOrder(
				ctx, sellOrder,
			)
			require.NoError(t, err)

			// Both requests are sent, carrying the hint only if
			// its scale is within bounds.
			buyReq, ok := (<-outgoing).(*rfqmsg.BuyRequest)
			require.True(t, ok, "expected buy request")
			require.Equal(
				t, tc.wantHint, buyReq.AssetRateHint.IsSome(),
			)

			sellReq, ok := (<-outgoing).(*rfqmsg.SellRequest)
			require.True(t, ok, "expected sell request")
			require.Equal(
				t, tc.wantHint, sellReq.AssetRateHint.IsSome(),
			)
		})
	}
}

// TestHandleIncomingAcceptConstraints checks that an accept that violates
// the constraints of its request is invalid, with a portfolio pilot that
// accepts every quote, both with and without quote accept verification.
func TestHandleIncomingAcceptConstraints(t *testing.T) {
	t.Parallel()

	// At the limit rate, one asset unit is worth msatPerUnit, so the
	// sell request amounts are the buy request amounts in msat.
	const (
		limit       = 1_000_000
		msatPerUnit = 100_000
		maxUnits    = 100
	)

	type event = fn.Option[InvalidQuoteRespEvent]

	tests := []struct {
		name string

		// beyondLimit quotes one unit per BTC beyond the rate limit.
		beyondLimit bool

		// min and fill are in asset units.
		min  fn.Option[uint64]
		fill fn.Option[uint64]
		fok  bool

		want fn.Option[QuoteRespStatus]
	}{{
		name: "valid",
		min:  fn.Some[uint64](50),
		fill: fn.Some[uint64](60),
	}, {
		name:        "rate beyond limit",
		beyondLimit: true,
		want:        fn.Some(RateBoundMissQuoteRespStatus),
	}, {
		name: "fill below minimum",
		min:  fn.Some[uint64](50),
		fill: fn.Some[uint64](40),
		want: fn.Some(MinFillNotMetQuoteRespStatus),
	}, {
		name: "fill above maximum",
		fill: fn.Some[uint64](maxUnits + 1),
		want: fn.Some(FillExceedsMaxQuoteRespStatus),
	}, {
		name: "short fill under fill-or-kill",
		fill: fn.Some[uint64](90),
		fok:  true,
		want: fn.Some(FOKNotViableQuoteRespStatus),
	}}

	spec := asset.NewSpecifierFromId(asset.ID{1, 2, 3})
	rateLimit := fn.Some(rfqmath.NewBigIntFixedPoint(limit, 0))
	rate := func(v uint64) rfqmsg.AssetRate {
		return rfqmsg.NewAssetRate(
			rfqmath.NewBigIntFixedPoint(v, 0),
			time.Now().Add(time.Hour),
		)
	}
	toMsat := fn.MapOption(func(v uint64) uint64 {
		return v * msatPerUnit
	})
	statusOf := fn.MapOption(
		func(e InvalidQuoteRespEvent) QuoteRespStatus {
			return e.Status
		},
	)

	for _, skip := range []bool{false, true} {
		negotiator, err := NewNegotiator(NegotiatorCfg{
			PortfolioPilot:        &mockPortfolioPilot{},
			OutgoingMessages:      make(chan rfqmsg.OutgoingMsg, 1),
			SkipQuoteAcceptVerify: skip,
			ErrChan:               make(chan error, 1),
		})
		require.NoError(t, err)

		ctx := context.Background()

		for _, tc := range tests {
			policy := fn.None[rfqmsg.ExecutionPolicy]()
			if tc.fok {
				policy = fn.Some(rfqmsg.ExecutionPolicyFOK)
			}

			// The rate limit of a buy request is a floor.
			buyRate := uint64(limit)
			if tc.beyondLimit {
				buyRate--
			}
			buy := rfqmsg.BuyAccept{
				Request: rfqmsg.BuyRequest{
					AssetSpecifier:  spec,
					AssetMaxAmt:     maxUnits,
					AssetMinAmt:     tc.min,
					AssetRateLimit:  rateLimit,
					ExecutionPolicy: policy,
				},
				AssetRate:         rate(buyRate),
				AcceptedMaxAmount: tc.fill,
			}

			var (
				got   event
				fired bool
			)
			onBuy := func(_ rfqmsg.BuyAccept, e event) {
				got, fired = e, true
			}
			negotiator.HandleIncomingBuyAccept(ctx, buy, onBuy)
			negotiator.Wg.Wait()
			require.True(
				t, fired, "buy %s, skip=%v: not finalised",
				tc.name, skip,
			)
			require.Equal(
				t, tc.want, statusOf(got), "buy %s, skip=%v",
				tc.name, skip,
			)

			// The rate limit of a sell request is a ceiling.
			sellRate := uint64(limit)
			if tc.beyondLimit {
				sellRate++
			}
			minMsat := fn.MapOption(
				func(v uint64) lnwire.MilliSatoshi {
					return lnwire.MilliSatoshi(v)
				},
			)(toMsat(tc.min))
			sell := rfqmsg.SellAccept{
				Request: rfqmsg.SellRequest{
					AssetSpecifier: spec,
					PaymentMaxAmt: lnwire.MilliSatoshi(
						maxUnits * msatPerUnit,
					),
					PaymentMinAmt:   minMsat,
					AssetRateLimit:  rateLimit,
					ExecutionPolicy: policy,
				},
				AssetRate:         rate(sellRate),
				AcceptedMaxAmount: toMsat(tc.fill),
			}

			got, fired = fn.None[InvalidQuoteRespEvent](), false
			onSell := func(_ rfqmsg.SellAccept, e event) {
				got, fired = e, true
			}
			negotiator.HandleIncomingSellAccept(ctx, sell, onSell)
			negotiator.Wg.Wait()
			require.True(
				t, fired, "sell %s, skip=%v: not finalised",
				tc.name, skip,
			)
			require.Equal(
				t, tc.want, statusOf(got), "sell %s, skip=%v",
				tc.name, skip,
			)
		}
	}
}
