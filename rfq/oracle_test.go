package rfq

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/internal/test/grpcmock"
	"github.com/lightninglabs/taproot-assets/rfqmath"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	"github.com/lightninglabs/taproot-assets/rpcutils"
	"github.com/lightninglabs/taproot-assets/taprpc/priceoraclerpc"
	"github.com/lightninglabs/taproot-assets/taptls"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	// testAssetRate is the asset units to BTC rate used in the test cases.
	testAssetRate uint64 = 42_000
)

// mockRpcPriceOracleServer is a mock implementation of the price oracle server.
type mockRpcPriceOracleServer struct {
	priceoraclerpc.UnimplementedPriceOracleServer
}

// QueryAssetRates is a mock implementation of the QueryAssetRates RPC endpoint.
func (p *mockRpcPriceOracleServer) QueryAssetRates(_ context.Context,
	req *priceoraclerpc.QueryAssetRatesRequest) (
	*priceoraclerpc.QueryAssetRatesResponse, error) {

	// Specify a default asset rate in case an asset rates hint is not
	// provided.
	expiry := time.Now().Add(5 * time.Minute).Unix()
	subjectAssetRate := rfqmath.NewBigIntFixedPoint(testAssetRate, 3)

	// Marshal the subject asset rate to a fixed point.
	subjectAssetFp, err := rpcutils.MarshalBigIntFixedPoint(
		subjectAssetRate,
	)
	if err != nil {
		return nil, err
	}

	assetRates := priceoraclerpc.AssetRates{
		SubjectAssetRate: subjectAssetFp,
		ExpiryTimestamp:  uint64(expiry),
	}

	err = validateAssetRatesRequest(req)
	if err != nil {
		return nil, err
	}

	// If a asset rates hint is provided, return it.
	if req.AssetRatesHint != nil {
		assetRates.SubjectAssetRate =
			req.AssetRatesHint.SubjectAssetRate
		assetRates.ExpiryTimestamp = req.AssetRatesHint.ExpiryTimestamp
	}

	return &priceoraclerpc.QueryAssetRatesResponse{
		Result: &priceoraclerpc.QueryAssetRatesResponse_Ok{
			Ok: &priceoraclerpc.QueryAssetRatesOkResponse{
				AssetRates: &assetRates,
			},
		},
	}, nil
}

// validateAssetRatesRequest validates the given asset rates query RPC request.
func validateAssetRatesRequest(
	req *priceoraclerpc.QueryAssetRatesRequest) error {

	var zeroAssetID [32]byte
	if req.SubjectAsset == nil {
		return fmt.Errorf("subject asset must be specified")
	}
	if len(req.SubjectAsset.GetAssetId()) != 32 {
		return fmt.Errorf("invalid subject asset ID length")
	}
	if bytes.Equal(req.SubjectAsset.GetAssetId(), zeroAssetID[:]) {
		return fmt.Errorf("subject asset ID must NOT be all zero")
	}

	if req.PaymentAsset == nil {
		return fmt.Errorf("payment asset must be specified")
	}
	if len(req.PaymentAsset.GetAssetId()) != 32 {
		return fmt.Errorf("invalid payment asset ID length")
	}
	if !bytes.Equal(req.PaymentAsset.GetAssetId(), zeroAssetID[:]) {
		return fmt.Errorf("payment asset ID must be all zero")
	}

	return nil
}

// startBackendRPC starts the given RPC server and blocks until the server is
// shut down.
func startBackendRPC(t *testing.T, grpcServer *grpc.Server) string {
	server := mockRpcPriceOracleServer{}
	priceoraclerpc.RegisterPriceOracleServer(grpcServer, &server)
	mockAddr, cleanup, err := grpcmock.StartMockGRPCServer(
		t, grpcServer, false,
	)
	require.NoError(t, err)

	t.Cleanup(cleanup)

	return mockAddr
}

// testCaseQuerySalePrice is a test case for the RPC price oracle client
// QuerySellPrice function.
type testCaseQuerySalePrice struct {
	name string

	expectError bool

	assetId       *asset.ID
	assetGroupKey *btcec.PublicKey

	suggestedAssetRate uint64
}

// runQuerySalePriceTest runs the RPC price oracle client QuerySellPrice test.
func runQuerySalePriceTest(t *testing.T, tc *testCaseQuerySalePrice) {
	// Start the mock RPC price oracle service.
	serverOpts := []grpc.ServerOption{
		grpc.Creds(insecure.NewCredentials()),
	}
	backendService := grpc.NewServer(serverOpts...)
	testServiceAddress := startBackendRPC(t, backendService)

	// Create a new RPC price oracle client and connect to the mock service.
	serviceAddr := fmt.Sprintf("rfqrpc://%s", testServiceAddress)
	insecureTLS := insecureTLS(t)
	client, err := NewRpcPriceOracle(
		serviceAddr, insecureTLS,
		fn.None[grpc.DialOption](),
		fn.None[route.Vertex](),
	)
	require.NoError(t, err)

	// Query for an ask price.
	ctx := context.Background()
	assetMaxAmt := uint64(42)
	bidPrice := lnwire.MilliSatoshi(tc.suggestedAssetRate)

	inAssetRate := rfqmath.NewBigIntFixedPoint(
		tc.suggestedAssetRate, 3,
	)
	expiry := time.Now().Add(rfqmsg.DefaultQuoteLifetime).UTC()
	assetRateHint := rfqmsg.NewAssetRate(inAssetRate, expiry)

	// Construct the asset specifier. Note: In the test case, both the asset
	// ID and asset group key may be missing, but we intentionally do not
	// raise an error here.
	assetSpecifier, err := asset.NewSpecifier(
		tc.assetId, tc.assetGroupKey, nil, false,
	)
	require.NoError(t, err)

	resp, err := client.QuerySellPrice(
		ctx, assetSpecifier, fn.Some[uint64](assetMaxAmt),
		fn.None[lnwire.MilliSatoshi](), fn.None[lnwire.MilliSatoshi](),
		fn.Some(assetRateHint), fn.None[route.Vertex](), "",
		IntentRecvPayment,
	)

	// If we expect an error, ensure that it is returned.
	if tc.expectError {
		require.Error(t, err)
		return
	}

	// Otherwise, ensure that the response is valid.
	require.NoError(t, err)

	// The mock server should return the asset rates hint.
	require.NotNil(t, resp.AssetRate)
	require.Equal(
		t, uint64(bidPrice), resp.AssetRate.Rate.Coefficient.ToUint64(),
	)

	// Ensure that the expiry timestamp is in the future.
	require.True(t, resp.AssetRate.Expiry.After(time.Now()))
}

// TestRpcPriceOracle tests the RPC price oracle client QuerySellPrice function.
func TestRpcPriceOracleQueryAskPrice(t *testing.T) {
	// Create a random asset ID and asset group key.
	var assetId asset.ID
	copy(assetId[:], test.RandBytes(32))

	assetGroupKey := test.RandPubKey(t)

	testCases := []*testCaseQuerySalePrice{
		{
			name:               "asset ID only",
			assetId:            &assetId,
			suggestedAssetRate: 42_000,
		},
		{
			name: "asset group key only, expect " +
				"error: asset ID must be specified",
			expectError:        true,
			assetGroupKey:      assetGroupKey,
			suggestedAssetRate: 42_000,
		},
		{
			name: "asset ID and asset group key " +
				"missing",
			expectError:        true,
			suggestedAssetRate: 42_000,
		},
		{
			name: "asset ID only; suggested asset " +
				"rate 0",
			expectError:        true,
			assetId:            &assetId,
			suggestedAssetRate: 0,
		},
	}

	for _, tc := range testCases {
		runQuerySalePriceTest(t, tc)
	}
}

// testCaseQueryPurchasePrice is a test case for the RPC price oracle client
// QueryBuyPrice function.
type testCaseQueryPurchasePrice struct {
	name string

	expectError bool

	assetId       *asset.ID
	assetGroupKey *btcec.PublicKey
}

// insecureTLS returns a TLS policy with TLS disabled.
func insecureTLS(t *testing.T) taptls.Policy {
	policy, err := taptls.New(taptls.Config{Mode: taptls.ModePlaintext})
	require.NoError(t, err)

	return policy
}

// runQueryPurchasePriceTest runs the RPC price oracle client QueryBuyPrice
// test.
func runQueryPurchasePriceTest(t *testing.T, tc *testCaseQueryPurchasePrice) {
	// Start the mock RPC price oracle service.
	serverOpts := []grpc.ServerOption{
		grpc.Creds(insecure.NewCredentials()),
	}
	backendService := grpc.NewServer(serverOpts...)
	testServiceAddress := startBackendRPC(t, backendService)

	// Create a new RPC price oracle client and connect to the mock service.
	serviceAddr := fmt.Sprintf("rfqrpc://%s", testServiceAddress)
	client, err := NewRpcPriceOracle(
		serviceAddr, insecureTLS(t),
		fn.None[grpc.DialOption](),
		fn.None[route.Vertex](),
	)
	require.NoError(t, err)

	// Query for an ask price.
	ctx := context.Background()
	assetMaxAmt := uint64(42)

	// Construct the asset specifier. Note: In the test case, both the asset
	// ID and asset group key may be missing, but we intentionally do not
	// raise an error here.
	assetSpecifier, err := asset.NewSpecifier(
		tc.assetId, tc.assetGroupKey, nil, false,
	)
	require.NoError(t, err)

	resp, err := client.QueryBuyPrice(
		ctx, assetSpecifier, fn.Some[uint64](assetMaxAmt),
		fn.None[lnwire.MilliSatoshi](), fn.None[lnwire.MilliSatoshi](),
		fn.None[rfqmsg.AssetRate](), fn.None[route.Vertex](), "",
		IntentPayInvoice,
	)

	// If we expect an error, ensure that it is returned.
	if tc.expectError {
		require.Error(t, err)
		return
	}

	// Otherwise, ensure that the response is valid.
	require.NoError(t, err)

	// The mock server should return the asset rates hint.
	require.NotNil(t, resp.AssetRate)
	require.Equal(
		t, testAssetRate, resp.AssetRate.Rate.Coefficient.ToUint64(),
	)

	// Ensure that the expiry timestamp is in the future.
	require.True(t, resp.AssetRate.Expiry.After(time.Now()))
}

// TestRpcPriceOracleQueryPurchasePrice tests the RPC price oracle client
// QueryBuyPrice function.
func TestRpcPriceOracleQueryPurchasePrice(t *testing.T) {
	// Create a random asset ID and asset group key.
	var assetId asset.ID
	copy(assetId[:], test.RandBytes(32))

	assetGroupKey := test.RandPubKey(t)

	testCases := []*testCaseQueryPurchasePrice{
		{
			name:    "asset ID only",
			assetId: &assetId,
		},
		{
			name: "asset group key only, expect " +
				"error: asset ID must be specified",
			expectError:   true,
			assetGroupKey: assetGroupKey,
		},
		{
			name: "asset ID and asset group key " +
				"missing",
			expectError: true,
		},
	}

	for _, tc := range testCases {
		runQueryPurchasePriceTest(t, tc)
	}
}

// fixedRateOracleServer is a mock price oracle server that replies to every
// query with the same subject asset rate, which may be nil.
type fixedRateOracleServer struct {
	priceoraclerpc.UnimplementedPriceOracleServer

	rate *priceoraclerpc.FixedPoint
}

// QueryAssetRates replies with the server's fixed subject asset rate.
func (p *fixedRateOracleServer) QueryAssetRates(_ context.Context,
	_ *priceoraclerpc.QueryAssetRatesRequest) (
	*priceoraclerpc.QueryAssetRatesResponse, error) {

	expiry := time.Now().Add(5 * time.Minute).Unix()

	return &priceoraclerpc.QueryAssetRatesResponse{
		Result: &priceoraclerpc.QueryAssetRatesResponse_Ok{
			Ok: &priceoraclerpc.QueryAssetRatesOkResponse{
				AssetRates: &priceoraclerpc.AssetRates{
					SubjectAssetRate: p.rate,
					ExpiryTimestamp:  uint64(expiry),
				},
			},
		},
	}, nil
}

// TestRpcPriceOracleInvalidRate asserts that both the sell and buy price
// queries reject an oracle reply whose subject asset rate is missing or not
// positive.
func TestRpcPriceOracleInvalidRate(t *testing.T) {
	var assetID asset.ID
	copy(assetID[:], test.RandBytes(32))

	specifier, err := asset.NewSpecifier(&assetID, nil, nil, false)
	require.NoError(t, err)

	testCases := []struct {
		name        string
		rate        *priceoraclerpc.FixedPoint
		expectedErr string
	}{{
		name:        "missing rate",
		expectedErr: "fixed point is nil",
	}, {
		name: "zero rate",
		rate: &priceoraclerpc.FixedPoint{
			Coefficient: "0",
			Scale:       3,
		},
		expectedErr: "asset rate must be positive",
	}, {
		name: "negative rate",
		rate: &priceoraclerpc.FixedPoint{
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
			server := &fixedRateOracleServer{rate: tc.rate}
			priceoraclerpc.RegisterPriceOracleServer(
				grpcServer, server,
			)
			addr, cleanup, err := grpcmock.StartMockGRPCServer(
				t, grpcServer, false,
			)
			require.NoError(t, err)
			t.Cleanup(cleanup)

			serviceAddr := fmt.Sprintf("rfqrpc://%s", addr)
			client, err := NewRpcPriceOracle(
				serviceAddr, insecureTLS(t),
				fn.None[grpc.DialOption](),
				fn.None[route.Vertex](),
			)
			require.NoError(t, err)

			ctx := context.Background()
			maxAmt := fn.Some[uint64](42)

			_, err = client.QuerySellPrice(
				ctx, specifier, maxAmt,
				fn.None[lnwire.MilliSatoshi](),
				fn.None[lnwire.MilliSatoshi](),
				fn.None[rfqmsg.AssetRate](),
				fn.None[route.Vertex](), "", IntentRecvPayment,
			)
			require.ErrorContains(t, err, tc.expectedErr)

			_, err = client.QueryBuyPrice(
				ctx, specifier, maxAmt,
				fn.None[lnwire.MilliSatoshi](),
				fn.None[lnwire.MilliSatoshi](),
				fn.None[rfqmsg.AssetRate](),
				fn.None[route.Vertex](), "", IntentPayInvoice,
			)
			require.ErrorContains(t, err, tc.expectedErr)
		})
	}
}
