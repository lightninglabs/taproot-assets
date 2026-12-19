package rpcserver

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/lightninglabs/lndclient"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	"github.com/lightninglabs/taproot-assets/tapconfig"
	tchrpc "github.com/lightninglabs/taproot-assets/taprpc/tapchannelrpc"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnrpc/invoicesrpc"
	"github.com/lightningnetwork/lnd/lnrpc/routerrpc"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeInvoicesRPC is a fake lnd invoices RPC client that only implements
// LookupInvoiceV2.
type fakeInvoicesRPC struct {
	invoicesrpc.InvoicesClient

	invoice *lnrpc.Invoice
	err     error
	lastReq *invoicesrpc.LookupInvoiceMsg
}

func (f *fakeInvoicesRPC) LookupInvoiceV2(_ context.Context,
	req *invoicesrpc.LookupInvoiceMsg,
	_ ...grpc.CallOption) (*lnrpc.Invoice, error) {

	f.lastReq = req

	return f.invoice, f.err
}

// fakeInvoicesClient is a fake lndclient invoices client that hands out the
// wrapped raw RPC client.
type fakeInvoicesClient struct {
	lndclient.InvoicesClient

	raw *fakeInvoicesRPC
}

func (f *fakeInvoicesClient) RawClientWithMacAuth(
	ctx context.Context) (context.Context, time.Duration,
	invoicesrpc.InvoicesClient) {

	return ctx, 0, f.raw
}

// fakeTrackStream is a fake TrackPaymentV2 stream that returns a single
// payment update (or error) and records the stream context.
type fakeTrackStream struct {
	grpc.ClientStream

	ctx     context.Context
	payment *lnrpc.Payment
	err     error
}

func (f *fakeTrackStream) Recv() (*lnrpc.Payment, error) {
	return f.payment, f.err
}

// fakeRouterRPC is a fake lnd router RPC client that only implements
// TrackPaymentV2.
type fakeRouterRPC struct {
	routerrpc.RouterClient

	stream  *fakeTrackStream
	err     error
	lastReq *routerrpc.TrackPaymentRequest
}

func (f *fakeRouterRPC) TrackPaymentV2(ctx context.Context,
	req *routerrpc.TrackPaymentRequest,
	_ ...grpc.CallOption) (routerrpc.Router_TrackPaymentV2Client, error) {

	f.lastReq = req
	if f.err != nil {
		return nil, f.err
	}

	f.stream.ctx = ctx

	return f.stream, nil
}

// fakeRouterClient is a fake lndclient router client that hands out the
// wrapped raw RPC client.
type fakeRouterClient struct {
	lndclient.RouterClient

	raw *fakeRouterRPC
}

func (f *fakeRouterClient) RawClientWithMacAuth(
	ctx context.Context) (context.Context, time.Duration,
	routerrpc.RouterClient) {

	return ctx, 0, f.raw
}

// newLookupTestServer returns an RPC server whose lnd connection is backed by
// the given fake raw clients.
func newLookupTestServer(invoices *fakeInvoicesRPC,
	router *fakeRouterRPC) *RPCServer {

	return &RPCServer{
		cfg: &tapconfig.Config{
			Lnd: &lndclient.LndServices{
				Invoices: &fakeInvoicesClient{raw: invoices},
				Router:   &fakeRouterClient{raw: router},
			},
		},
	}
}

// requireStatusCode asserts that err is a gRPC status error with the given
// code.
func requireStatusCode(t *testing.T, err error, code codes.Code) {
	t.Helper()

	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok, "expected gRPC status error, got %v", err)
	require.Equal(t, code, st.Code())
}

// TestLookupInvoice tests that LookupInvoice forwards the lookup request to
// lnd and only returns invoices that involve assets.
func TestLookupInvoice(t *testing.T) {
	t.Parallel()

	assetID := asset.ID{1}
	assetHtlc := rfqmsg.NewHtlc([]*rfqmsg.AssetBalance{
		rfqmsg.NewAssetBalance(assetID, 1000),
	}, fn.None[rfqmsg.ID](), fn.None[[]rfqmsg.ID]())
	assetRecords, err := assetHtlc.ToCustomRecords()
	require.NoError(t, err)

	payHash := bytes.Repeat([]byte{0xaa}, 32)
	lookupReq := &invoicesrpc.LookupInvoiceMsg{
		InvoiceRef: &invoicesrpc.LookupInvoiceMsg_PaymentHash{
			PaymentHash: payHash,
		},
	}

	assetInvoice := &lnrpc.Invoice{
		RHash: payHash,
		State: lnrpc.Invoice_SETTLED,
		Htlcs: []*lnrpc.InvoiceHTLC{{
			State:         lnrpc.InvoiceHTLCState_SETTLED,
			CustomRecords: assetRecords,
		}},
	}
	btcInvoice := &lnrpc.Invoice{
		RHash: payHash,
		State: lnrpc.Invoice_SETTLED,
		Htlcs: []*lnrpc.InvoiceHTLC{{
			State: lnrpc.InvoiceHTLCState_SETTLED,
		}},
	}

	t.Run("asset invoice", func(t *testing.T) {
		t.Parallel()

		fake := &fakeInvoicesRPC{invoice: assetInvoice}
		server := newLookupTestServer(fake, nil)

		resp, err := server.LookupInvoice(
			context.Background(), &tchrpc.LookupInvoiceRequest{
				Request: lookupReq,
			},
		)
		require.NoError(t, err)
		require.Same(t, lookupReq, fake.lastReq)
		require.Same(t, assetInvoice, resp.Invoice)
		require.Len(t, resp.AssetAmounts, 1)
		require.Equal(t, assetID[:], resp.AssetAmounts[0].AssetId)
		require.EqualValues(t, 1000, resp.AssetAmounts[0].Amount)
	})

	t.Run("non-asset invoice", func(t *testing.T) {
		t.Parallel()

		fake := &fakeInvoicesRPC{invoice: btcInvoice}
		server := newLookupTestServer(fake, nil)

		_, err := server.LookupInvoice(
			context.Background(), &tchrpc.LookupInvoiceRequest{
				Request: lookupReq,
			},
		)
		requireStatusCode(t, err, codes.NotFound)
	})

	t.Run("missing request", func(t *testing.T) {
		t.Parallel()

		fake := &fakeInvoicesRPC{invoice: assetInvoice}
		server := newLookupTestServer(fake, nil)

		_, err := server.LookupInvoice(
			context.Background(), &tchrpc.LookupInvoiceRequest{},
		)
		requireStatusCode(t, err, codes.InvalidArgument)
		require.Nil(t, fake.lastReq)
	})

	t.Run("lnd error", func(t *testing.T) {
		t.Parallel()

		lndErr := status.Error(codes.NotFound, "unable to locate "+
			"invoice")
		fake := &fakeInvoicesRPC{err: lndErr}
		server := newLookupTestServer(fake, nil)

		_, err := server.LookupInvoice(
			context.Background(), &tchrpc.LookupInvoiceRequest{
				Request: lookupReq,
			},
		)
		require.ErrorIs(t, err, lndErr)
	})
}

// TestLookupPayment tests that LookupPayment returns the first update of lnd's
// payment tracking stream, only for payments that involve assets, and cancels
// the stream afterwards.
func TestLookupPayment(t *testing.T) {
	t.Parallel()

	assetID := asset.ID{1}
	jsonHtlc, err := json.Marshal(&rfqmsg.JsonHtlc{
		Balances: []*rfqmsg.JsonAssetTranche{{
			AssetID: hex.EncodeToString(assetID[:]),
			Amount:  42,
		}},
	})
	require.NoError(t, err)

	payHash := bytes.Repeat([]byte{0xbb}, 32)
	assetPayment := paymentWithRouteData(jsonHtlc)
	assetPayment.Status = lnrpc.Payment_SUCCEEDED
	btcPayment := paymentWithRouteData(nil)
	btcPayment.Status = lnrpc.Payment_SUCCEEDED

	t.Run("asset payment", func(t *testing.T) {
		t.Parallel()

		fake := &fakeRouterRPC{
			stream: &fakeTrackStream{payment: assetPayment},
		}
		server := newLookupTestServer(nil, fake)

		resp, err := server.LookupPayment(
			context.Background(), &tchrpc.LookupPaymentRequest{
				PaymentHash: payHash,
			},
		)
		require.NoError(t, err)
		require.Equal(t, payHash, fake.lastReq.PaymentHash)
		require.False(t, fake.lastReq.NoInflightUpdates)
		require.Same(t, assetPayment, resp.Payment)
		require.Len(t, resp.AssetAmounts, 1)
		require.Equal(t, assetID[:], resp.AssetAmounts[0].AssetId)
		require.EqualValues(t, 42, resp.AssetAmounts[0].Amount)

		// The tracking stream must be released once we're done.
		require.ErrorIs(t, fake.stream.ctx.Err(), context.Canceled)
	})

	t.Run("non-asset payment", func(t *testing.T) {
		t.Parallel()

		fake := &fakeRouterRPC{
			stream: &fakeTrackStream{payment: btcPayment},
		}
		server := newLookupTestServer(nil, fake)

		_, err := server.LookupPayment(
			context.Background(), &tchrpc.LookupPaymentRequest{
				PaymentHash: payHash,
			},
		)
		requireStatusCode(t, err, codes.NotFound)
	})

	t.Run("invalid payment hash", func(t *testing.T) {
		t.Parallel()

		fake := &fakeRouterRPC{
			stream: &fakeTrackStream{payment: assetPayment},
		}
		server := newLookupTestServer(nil, fake)

		_, err := server.LookupPayment(
			context.Background(), &tchrpc.LookupPaymentRequest{
				PaymentHash: payHash[:31],
			},
		)
		requireStatusCode(t, err, codes.InvalidArgument)
		require.Nil(t, fake.lastReq)
	})

	t.Run("lnd stream error", func(t *testing.T) {
		t.Parallel()

		lndErr := status.Error(codes.NotFound, "payment isn't "+
			"initiated")
		fake := &fakeRouterRPC{
			stream: &fakeTrackStream{err: lndErr},
		}
		server := newLookupTestServer(nil, fake)

		_, err := server.LookupPayment(
			context.Background(), &tchrpc.LookupPaymentRequest{
				PaymentHash: payHash,
			},
		)
		require.ErrorIs(t, err, lndErr)
	})

	t.Run("empty stream", func(t *testing.T) {
		t.Parallel()

		fake := &fakeRouterRPC{
			stream: &fakeTrackStream{err: io.EOF},
		}
		server := newLookupTestServer(nil, fake)

		_, err := server.LookupPayment(
			context.Background(), &tchrpc.LookupPaymentRequest{
				PaymentHash: payHash,
			},
		)
		requireStatusCode(t, err, codes.NotFound)
	})

	t.Run("track error", func(t *testing.T) {
		t.Parallel()

		lndErr := errors.New("router unavailable")
		fake := &fakeRouterRPC{err: lndErr}
		server := newLookupTestServer(nil, fake)

		_, err := server.LookupPayment(
			context.Background(), &tchrpc.LookupPaymentRequest{
				PaymentHash: payHash,
			},
		)
		require.ErrorIs(t, err, lndErr)
	})
}
