//go:build itest

package custom_channels

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/lightninglabs/taproot-assets/itest"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	"github.com/lightninglabs/taproot-assets/taprpc/mintrpc"
	tchrpc "github.com/lightninglabs/taproot-assets/taprpc/tapchannelrpc"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnrpc/invoicesrpc"
	"github.com/lightningnetwork/lnd/lnrpc/routerrpc"
	"github.com/lightningnetwork/lnd/lntest/node"
	"github.com/lightningnetwork/lnd/lntest/port"
	"github.com/lightningnetwork/lnd/lntest/wait"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// testCustomChannelsListInvoicesAndPayments asserts that tapd's ListInvoices,
// ListPayments, LookupInvoice and LookupPayment RPCs return the expected
// asset-aware view of invoices and payments, filter out records that don't
// involve any asset, and pass pagination offsets through from lnd.
//
//nolint:lll
func testCustomChannelsListInvoicesAndPayments(_ context.Context,
	net *itest.IntegratedNetworkHarness, t *ccHarnessTest) {

	lndArgs := slices.Clone(lndArgsTemplate)
	tapdArgs := slices.Clone(tapdArgsTemplate)

	// We use Alice as the proof courier. But in order for Alice to also
	// use itself, we need to define its port upfront.
	alicePort := port.NextAvailablePort()
	tapdArgs = append(tapdArgs, fmt.Sprintf(
		"--proofcourieraddr=%s://%s",
		proof.UniverseRpcCourierType,
		fmt.Sprintf(node.ListenerFormat, alicePort),
	))

	aliceLndArgs := slices.Clone(lndArgs)
	aliceLndArgs = append(aliceLndArgs, fmt.Sprintf(
		"--rpclisten=127.0.0.1:%d", alicePort,
	))
	alice := net.NewNode("Alice", aliceLndArgs, tapdArgs)
	bob := net.NewNode("Bob", lndArgs, tapdArgs)

	nodes := []*itest.IntegratedNode{alice, bob}
	connectAllNodes(t.t, net, nodes)
	fundAllNodes(t.t, net, nodes)

	// Mint a grouped asset on Alice (we use a group so we can verify that
	// the response surfaces the tweaked group key alongside the tranche
	// asset_id) and open an asset channel from Alice to Bob.
	groupedAsset := &mintrpc.MintAsset{
		AssetType:       ccItestAsset.AssetType,
		Name:            ccItestAsset.Name,
		AssetMeta:       ccItestAsset.AssetMeta,
		Amount:          ccItestAsset.Amount,
		NewGroupedAsset: true,
	}
	mintedAssets := itest.MintAssetsConfirmBatch(
		t.t, net.Miner, asTapd(alice),
		[]*mintrpc.MintAssetRequest{
			{Asset: groupedAsset},
		},
	)
	cents := mintedAssets[0]
	assetID := cents.AssetGenesis.AssetId
	require.NotNil(t.t, cents.AssetGroup)
	expectedGroupKey := cents.AssetGroup.TweakedGroupKey

	t.Logf("Minted %d lightning cents, syncing universes...", cents.Amount)
	syncUniverses(t.t, alice, bob)

	ctx := context.Background()
	t.Logf("Opening asset channel...")
	assetFundResp, err := asTapd(alice).FundChannel(
		ctx, &tchrpc.FundChannelRequest{
			AssetAmount:        fundingAmount,
			AssetId:            assetID,
			PeerPubkey:         bob.PubKey[:],
			FeeRateSatPerVbyte: 5,
		},
	)
	require.NoError(t.t, err)

	assetChanPoint := &lnrpc.ChannelPoint{
		OutputIndex: uint32(assetFundResp.OutputIndex),
		FundingTxid: &lnrpc.ChannelPoint_FundingTxidStr{
			FundingTxidStr: assetFundResp.Txid,
		},
	}

	// With the channel open, mine a block to confirm it.
	mineBlocks(t, net, 6, 1)

	require.NoError(t.t, net.AssertNodeKnown(alice, bob))
	require.NoError(t.t, net.AssertNodeKnown(bob, alice))

	// AddInvoice runs on Bob and reads Alice's (inbound) policy via
	// getInboundPolicy when constructing RFQ hop hints. On a freshly-opened
	// channel that edge update may not have propagated to Bob's graph yet,
	// so wait for it before proceeding.
	assertPeerPolicyKnown(t.t, bob, alice, assetChanPoint)

	subCtx, cancelSubscriptions := context.WithTimeout(
		ctx, 2*wait.DefaultTimeout,
	)
	defer cancelSubscriptions()

	bobInvoiceStream, err := asTapd(bob).SubscribeInvoices(
		subCtx, &tchrpc.SubscribeInvoicesRequest{
			Request: &lnrpc.InvoiceSubscription{},
		},
	)
	require.NoError(t.t, err)

	alicePaymentStream, err := asTapd(alice).SubscribePayments(
		subCtx, &tchrpc.SubscribePaymentsRequest{
			Request: &routerrpc.TrackPaymentsRequest{
				NoInflightUpdates: true,
			},
		},
	)
	require.NoError(t.t, err)

	btcPaymentHash := sendKeySendPayment(t.t, alice, bob, btcutil.Amount(10))
	btcPaymentHashHex := hex.EncodeToString(btcPaymentHash[:])

	// Alice also sends a BTC keysend payment with a custom record that
	// uses the asset HTLC amount type, but isn't a valid balance list. Any
	// payer can put such a record into the onion payload. Bob must still
	// be able to read his invoices, both through lnd and through tapd. The
	// subscriptions opened above must survive the invoice as well.
	var htlcAmountType rfqmsg.HtlcAmountRecordType
	badRecordType := uint64(htlcAmountType.TypeVal())
	badRecordHash := sendKeySendPayment(
		t.t, alice, bob, btcutil.Amount(10), withDestCustomRecords(
			map[uint64][]byte{
				badRecordType: {0xfd, 0x08, 0x01},
			},
		),
	)

	_, err = bob.LightningClient.ListInvoices(
		ctx, &lnrpc.ListInvoiceRequest{
			NumMaxInvoices: 100,
		},
	)
	require.NoError(t.t, err)

	var badRecordInvoice *lnrpc.Invoice
	err = wait.NoError(func() error {
		var err error
		badRecordInvoice, err = bob.LightningClient.LookupInvoice(
			ctx, &lnrpc.PaymentHash{
				RHash: badRecordHash[:],
			},
		)
		if err != nil {
			return err
		}

		if badRecordInvoice.State != lnrpc.Invoice_SETTLED {
			return fmt.Errorf("invoice state is %v, want %v",
				badRecordInvoice.State, lnrpc.Invoice_SETTLED)
		}

		return nil
	}, wait.DefaultTimeout)
	require.NoError(t.t, err)
	require.Len(t.t, badRecordInvoice.Htlcs, 1)

	// The record is still reported as is, but there is no custom channel
	// data for the HTLC as it doesn't carry any asset.
	badRecordHtlc := badRecordInvoice.Htlcs[0]
	require.Contains(t.t, badRecordHtlc.CustomRecords, badRecordType)
	require.Empty(t.t, badRecordHtlc.CustomChannelData)

	_, err = asTapd(bob).ListInvoices(
		ctx, &tchrpc.ListInvoicesRequest{
			Request: &lnrpc.ListInvoiceRequest{
				NumMaxInvoices: 100,
			},
		},
	)
	require.NoError(t.t, err)

	// Create a plain BTC invoice on Alice. We never settle it, but we use
	// it later to verify that tapd's ListInvoices filters out invoices
	// that don't involve any asset.
	btcInvoice := createNormalInvoice(t.t, alice, btcutil.Amount(1234))
	require.NotEmpty(t.t, btcInvoice.RHash)

	// Create a plain BTC invoice on Bob after subscribing. The subscription
	// should filter it out and only forward later asset invoice updates.
	bobBTCInvoice := createNormalInvoice(t.t, bob, btcutil.Amount(2345))
	require.NotEmpty(t.t, bobBTCInvoice.RHash)

	// Create and pay an asset invoice on Bob.
	const assetInvoiceAmount = 1_500
	invoiceResp := createAssetInvoice(
		t.t, alice, bob, assetInvoiceAmount, assetID,
	)
	assetInvoiceAddUpdate := waitForAssetInvoiceUpdate(
		t.t, bobInvoiceStream, invoiceResp.RHash, bobBTCInvoice.RHash,
	)
	require.Equal(t.t, lnrpc.Invoice_OPEN, assetInvoiceAddUpdate.Invoice.State)
	require.Empty(t.t, assetInvoiceAddUpdate.AssetAmounts)

	sentUnits, _ := payInvoiceWithAssets(
		t.t, alice, bob, invoiceResp.PaymentRequest, assetID,
	)
	require.NotZero(t.t, sentUnits)
	t.Logf("Paid asset invoice: %d units sent", sentUnits)

	waitForAssetChannelHtlcSettlement(t.t, alice, assetChanPoint)

	assetInvoiceUpdate := waitForAssetInvoiceUpdate(
		t.t, bobInvoiceStream, invoiceResp.RHash, bobBTCInvoice.RHash,
	)
	require.Len(t.t, assetInvoiceUpdate.AssetAmounts, 1)
	require.Equal(t.t, assetID, assetInvoiceUpdate.AssetAmounts[0].AssetId)
	require.Equal(t.t, sentUnits, assetInvoiceUpdate.AssetAmounts[0].Amount)
	require.Equal(
		t.t, expectedGroupKey, assetInvoiceUpdate.AssetAmounts[0].GroupKey,
	)

	assetPaymentUpdate := waitForAssetPaymentUpdate(
		t.t, alicePaymentStream, hex.EncodeToString(invoiceResp.RHash),
		btcPaymentHashHex,
	)
	require.Equal(t.t, lnrpc.Payment_SUCCEEDED, assetPaymentUpdate.Payment.Status)
	require.Len(t.t, assetPaymentUpdate.AssetAmounts, 1)
	require.Equal(t.t, assetID, assetPaymentUpdate.AssetAmounts[0].AssetId)
	require.Equal(t.t, sentUnits, assetPaymentUpdate.AssetAmounts[0].Amount)

	trackCtx, cancelTrackPayment := context.WithTimeout(
		ctx, wait.DefaultTimeout,
	)
	defer cancelTrackPayment()

	trackPaymentStream, err := asTapd(alice).TrackPayment(
		trackCtx, &tchrpc.TrackPaymentRequest{
			Request: &routerrpc.TrackPaymentRequest{
				PaymentHash:       invoiceResp.RHash,
				NoInflightUpdates: true,
			},
		},
	)
	require.NoError(t.t, err)

	trackedPayment := waitForAssetPaymentUpdate(
		t.t, trackPaymentStream, hex.EncodeToString(invoiceResp.RHash),
		"",
	)
	require.Equal(t.t, lnrpc.Payment_SUCCEEDED, trackedPayment.Payment.Status)
	require.Len(t.t, trackedPayment.AssetAmounts, 1)
	require.Equal(t.t, assetID, trackedPayment.AssetAmounts[0].AssetId)
	require.Equal(t.t, sentUnits, trackedPayment.AssetAmounts[0].Amount)

	btcTrackCtx, cancelBTCTrack := context.WithTimeout(
		ctx, wait.DefaultTimeout,
	)
	defer cancelBTCTrack()

	btcTrackPaymentStream, err := asTapd(alice).TrackPayment(
		btcTrackCtx, &tchrpc.TrackPaymentRequest{
			Request: &routerrpc.TrackPaymentRequest{
				PaymentHash:       btcPaymentHash[:],
				NoInflightUpdates: true,
			},
		},
	)
	require.NoError(t.t, err)
	assertNoAssetPaymentUpdate(t.t, btcTrackPaymentStream)

	// Create an asset hodl invoice, send an HTLC to it, then cancel it.
	// ListInvoices should still include the invoice as asset-related, but
	// should not count the canceled HTLC's asset amount as delivered.
	const canceledAssetInvoiceAmount = 750
	canceledInvoice := createAssetHodlInvoice(
		t.t, alice, bob, canceledAssetInvoiceAmount, assetID,
	)
	payInvoiceWithAssets(
		t.t, alice, bob, canceledInvoice.payReq, assetID,
		withFailure(lnrpc.Payment_IN_FLIGHT, failureNone),
	)
	assertInvoiceState(
		t.t, bob, canceledInvoice.payAddr, lnrpc.Invoice_ACCEPTED,
	)

	canceledHash := canceledInvoice.preimage.Hash()
	_, err = bob.InvoicesClient.CancelInvoice(
		ctx, &invoicesrpc.CancelInvoiceMsg{
			PaymentHash: canceledHash[:],
		},
	)
	require.NoError(t.t, err)
	assertNumHtlcsAll(t.t, 0, alice, bob)

	canceledPaymentUpdate := waitForAssetPaymentUpdate(
		t.t, alicePaymentStream, hex.EncodeToString(canceledHash[:]),
		btcPaymentHashHex,
	)
	require.Equal(
		t.t, lnrpc.Payment_FAILED, canceledPaymentUpdate.Payment.Status,
	)
	require.Empty(t.t, canceledPaymentUpdate.AssetAmounts)

	// Create another asset hodl invoice and settle it explicitly. This
	// exercises the same hodl invoice code path as the canceled case above,
	// but verifies that settled HTLC amounts are still reported by
	// ListInvoices.
	const settledHodlInvoiceAmount = 900
	settledHodlInvoice := createAssetHodlInvoice(
		t.t, alice, bob, settledHodlInvoiceAmount, assetID,
	)
	settledHodlUnits, _ := payInvoiceWithAssets(
		t.t, alice, bob, settledHodlInvoice.payReq, assetID,
		withFailure(lnrpc.Payment_IN_FLIGHT, failureNone),
	)
	require.NotZero(t.t, settledHodlUnits)
	assertInvoiceState(
		t.t, bob, settledHodlInvoice.payAddr, lnrpc.Invoice_ACCEPTED,
	)

	settledHodlHash := settledHodlInvoice.preimage.Hash()
	_, err = bob.InvoicesClient.SettleInvoice(
		ctx, &invoicesrpc.SettleInvoiceMsg{
			Preimage: settledHodlInvoice.preimage[:],
		},
	)
	require.NoError(t.t, err)
	waitForAssetChannelHtlcSettlement(t.t, alice, assetChanPoint)

	// -----------------------------------------------------------------
	// ListInvoices on Bob: Bob has three asset invoices: the asset
	// invoice we explicitly paid, the canceled hodl invoice, and the
	// settled hodl invoice above. We locate the settled invoices by
	// payment hash and verify their decoded asset metadata.
	// -----------------------------------------------------------------
	var bobInvoices *tchrpc.ListInvoicesResponse
	err = wait.NoError(func() error {
		var err error
		bobInvoices, err = asTapd(bob).ListInvoices(
			ctx, &tchrpc.ListInvoicesRequest{
				Request: &lnrpc.ListInvoiceRequest{
					NumMaxInvoices: 100,
				},
			},
		)
		if err != nil {
			return err
		}

		canceledInv := findAssetInvoiceOptional(
			bobInvoices, canceledHash[:],
		)
		if canceledInv == nil {
			return fmt.Errorf("canceled asset invoice not listed")
		}
		if canceledInv.Invoice.State != lnrpc.Invoice_CANCELED {
			return fmt.Errorf("invoice state is %v, want %v",
				canceledInv.Invoice.State, lnrpc.Invoice_CANCELED)
		}
		if len(canceledInv.AssetAmounts) != 0 {
			return fmt.Errorf("canceled invoice has asset amounts: %v",
				canceledInv.AssetAmounts)
		}

		settledHodlInv := findAssetInvoiceOptional(
			bobInvoices, settledHodlHash[:],
		)
		if settledHodlInv == nil {
			return fmt.Errorf("settled hodl asset invoice not listed")
		}
		if settledHodlInv.Invoice.State != lnrpc.Invoice_SETTLED {
			return fmt.Errorf("invoice state is %v, want %v",
				settledHodlInv.Invoice.State,
				lnrpc.Invoice_SETTLED)
		}
		if len(settledHodlInv.AssetAmounts) != 1 {
			return fmt.Errorf("settled hodl invoice has %d asset "+
				"amounts, want 1", len(settledHodlInv.AssetAmounts))
		}

		return nil
	}, wait.DefaultTimeout)
	require.NoError(t.t, err)

	require.Len(t.t, bobInvoices.Invoices, 3)
	canceledInv := findAssetInvoice(t.t, bobInvoices, canceledHash[:])
	require.Equal(t.t, lnrpc.Invoice_CANCELED, canceledInv.Invoice.State)
	require.Empty(t.t, canceledInv.AssetAmounts)
	require.NotEmpty(t.t, canceledInv.Invoice.Htlcs)
	for _, htlc := range canceledInv.Invoice.Htlcs {
		require.Equal(
			t.t, lnrpc.InvoiceHTLCState_CANCELED, htlc.State,
		)
	}
	settledHodlInv := findAssetInvoice(
		t.t, bobInvoices, settledHodlHash[:],
	)
	require.Equal(t.t, lnrpc.Invoice_SETTLED, settledHodlInv.Invoice.State)
	require.Len(t.t, settledHodlInv.AssetAmounts, 1)
	require.Equal(t.t, assetID, settledHodlInv.AssetAmounts[0].AssetId)
	require.Equal(
		t.t, settledHodlUnits, settledHodlInv.AssetAmounts[0].Amount,
	)
	require.Equal(
		t.t, expectedGroupKey, settledHodlInv.AssetAmounts[0].GroupKey,
	)
	require.NotEmpty(t.t, settledHodlInv.Invoice.Htlcs)
	for _, htlc := range settledHodlInv.Invoice.Htlcs {
		require.Equal(t.t, lnrpc.InvoiceHTLCState_SETTLED, htlc.State)
	}

	assetInv := findAssetInvoice(t.t, bobInvoices, invoiceResp.RHash)
	require.NotNil(t.t, assetInv.Invoice)
	require.Len(t.t, assetInv.AssetAmounts, 1)
	require.Equal(t.t, assetID, assetInv.AssetAmounts[0].AssetId)
	require.Equal(
		t.t, sentUnits, assetInv.AssetAmounts[0].Amount,
	)
	require.Equal(
		t.t, expectedGroupKey, assetInv.AssetAmounts[0].GroupKey,
	)
	require.NotZero(t.t, assetInv.Invoice.SettleIndex)

	replaySettleCtx, cancelReplaySettle := context.WithTimeout(
		ctx, wait.DefaultTimeout,
	)
	defer cancelReplaySettle()

	replaySettleStream, err := asTapd(bob).SubscribeInvoices(
		replaySettleCtx, &tchrpc.SubscribeInvoicesRequest{
			Request: &lnrpc.InvoiceSubscription{
				SettleIndex: assetInv.Invoice.SettleIndex - 1,
			},
		},
	)
	require.NoError(t.t, err)

	replayedSettledInvoice := waitForAssetInvoiceUpdate(
		t.t, replaySettleStream, invoiceResp.RHash, bobBTCInvoice.RHash,
	)
	require.Equal(t.t, lnrpc.Invoice_SETTLED, replayedSettledInvoice.Invoice.State)
	require.Len(t.t, replayedSettledInvoice.AssetAmounts, 1)
	require.Equal(
		t.t, sentUnits, replayedSettledInvoice.AssetAmounts[0].Amount,
	)

	// Pagination offsets must come straight from lnd.
	require.NotZero(t.t, bobInvoices.LastIndexOffset)

	// -----------------------------------------------------------------
	// ListInvoices on Alice: she only has the BTC invoice, which must be
	// filtered out (no asset HTLCs).
	// -----------------------------------------------------------------
	aliceInvoices, err := asTapd(alice).ListInvoices(
		ctx, &tchrpc.ListInvoicesRequest{
			Request: &lnrpc.ListInvoiceRequest{
				NumMaxInvoices: 100,
			},
		},
	)
	require.NoError(t.t, err)
	require.Empty(t.t, aliceInvoices.Invoices)

	// Even though no asset invoices were returned, the BTC invoice in
	// lnd's DB advances the offset, so we expect it to be non-zero.
	require.NotZero(t.t, aliceInvoices.LastIndexOffset)

	// -----------------------------------------------------------------
	// ListPayments on Alice: Alice has three asset payments, the settled
	// invoice payment, the canceled hodl payment, and the settled hodl
	// payment. Include incomplete payments so the failed canceled hodl
	// payment is returned.
	// -----------------------------------------------------------------
	var alicePayments *tchrpc.ListPaymentsResponse
	err = wait.NoError(func() error {
		var err error
		alicePayments, err = asTapd(alice).ListPayments(
			ctx, &tchrpc.ListPaymentsRequest{
				Request: &lnrpc.ListPaymentsRequest{
					MaxPayments:       100,
					IncludeIncomplete: true,
				},
			},
		)
		if err != nil {
			return err
		}

		canceledPayment := findAssetPaymentOptional(
			alicePayments, hex.EncodeToString(canceledHash[:]),
		)
		if canceledPayment == nil {
			return fmt.Errorf("canceled asset payment not listed")
		}
		if canceledPayment.Payment.Status != lnrpc.Payment_FAILED {
			return fmt.Errorf("payment state is %v, want %v",
				canceledPayment.Payment.Status,
				lnrpc.Payment_FAILED)
		}
		if len(canceledPayment.AssetAmounts) != 0 {
			return fmt.Errorf("failed payment has asset amounts: %v",
				canceledPayment.AssetAmounts)
		}

		settledHodlPayment := findAssetPaymentOptional(
			alicePayments, hex.EncodeToString(settledHodlHash[:]),
		)
		if settledHodlPayment == nil {
			return fmt.Errorf("settled hodl asset payment not listed")
		}
		if settledHodlPayment.Payment.Status != lnrpc.Payment_SUCCEEDED {
			return fmt.Errorf("payment state is %v, want %v",
				settledHodlPayment.Payment.Status,
				lnrpc.Payment_SUCCEEDED)
		}
		if len(settledHodlPayment.AssetAmounts) != 1 {
			return fmt.Errorf("settled hodl payment has %d asset "+
				"amounts, want 1",
				len(settledHodlPayment.AssetAmounts))
		}

		return nil
	}, wait.DefaultTimeout)
	require.NoError(t.t, err)

	require.Len(t.t, alicePayments.Payments, 3)
	canceledPayment := findAssetPayment(
		t.t, alicePayments, hex.EncodeToString(canceledHash[:]),
	)
	require.Equal(t.t, lnrpc.Payment_FAILED, canceledPayment.Payment.Status)
	require.Empty(t.t, canceledPayment.AssetAmounts)

	settledHodlPayment := findAssetPayment(
		t.t, alicePayments, hex.EncodeToString(settledHodlHash[:]),
	)
	require.Equal(t.t, lnrpc.Payment_SUCCEEDED, settledHodlPayment.Payment.Status)
	require.Len(t.t, settledHodlPayment.AssetAmounts, 1)
	require.Equal(
		t.t, assetID, settledHodlPayment.AssetAmounts[0].AssetId,
	)
	require.Equal(
		t.t, settledHodlUnits,
		settledHodlPayment.AssetAmounts[0].Amount,
	)
	require.Equal(
		t.t, expectedGroupKey,
		settledHodlPayment.AssetAmounts[0].GroupKey,
	)

	wantHash := hex.EncodeToString(invoiceResp.RHash)
	assetPay := findAssetPayment(t.t, alicePayments, wantHash)
	require.NotNil(t.t, assetPay.Payment)
	require.Len(t.t, assetPay.AssetAmounts, 1)
	require.Equal(t.t, assetID, assetPay.AssetAmounts[0].AssetId)
	require.Equal(
		t.t, sentUnits, assetPay.AssetAmounts[0].Amount,
	)
	require.Equal(
		t.t, expectedGroupKey, assetPay.AssetAmounts[0].GroupKey,
	)

	require.NotZero(t.t, alicePayments.LastIndexOffset)

	// -----------------------------------------------------------------
	// LookupInvoice and LookupPayment: the asset invoice and payment can
	// be fetched by payment hash directly, without knowing the lnd
	// index, while BTC invoices and payments are reported as not found.
	// -----------------------------------------------------------------
	lookedUpInv, err := asTapd(bob).LookupInvoice(
		ctx, lookupInvoiceByHash(invoiceResp.RHash),
	)
	require.NoError(t.t, err)
	require.Equal(t.t, invoiceResp.RHash, lookedUpInv.Invoice.RHash)
	require.Equal(t.t, lnrpc.Invoice_SETTLED, lookedUpInv.Invoice.State)
	require.Len(t.t, lookedUpInv.AssetAmounts, 1)
	require.Equal(t.t, assetID, lookedUpInv.AssetAmounts[0].AssetId)
	require.Equal(t.t, sentUnits, lookedUpInv.AssetAmounts[0].Amount)
	require.Equal(
		t.t, expectedGroupKey, lookedUpInv.AssetAmounts[0].GroupKey,
	)

	_, err = asTapd(bob).LookupInvoice(
		ctx, lookupInvoiceByHash(bobBTCInvoice.RHash),
	)
	require.Equal(t.t, codes.NotFound, status.Code(err))

	lookedUpPay, err := asTapd(alice).LookupPayment(
		ctx, &tchrpc.LookupPaymentRequest{
			PaymentHash: invoiceResp.RHash,
		},
	)
	require.NoError(t.t, err)
	require.Equal(t.t, wantHash, lookedUpPay.Payment.PaymentHash)
	require.Equal(t.t, lnrpc.Payment_SUCCEEDED, lookedUpPay.Payment.Status)
	require.Len(t.t, lookedUpPay.AssetAmounts, 1)
	require.Equal(t.t, assetID, lookedUpPay.AssetAmounts[0].AssetId)
	require.Equal(t.t, sentUnits, lookedUpPay.AssetAmounts[0].Amount)
	require.Equal(
		t.t, expectedGroupKey, lookedUpPay.AssetAmounts[0].GroupKey,
	)

	_, err = asTapd(alice).LookupPayment(
		ctx, &tchrpc.LookupPaymentRequest{
			PaymentHash: btcPaymentHash[:],
		},
	)
	require.Equal(t.t, codes.NotFound, status.Code(err))

	// -----------------------------------------------------------------
	// ListPayments on Bob: he hasn't sent anything, so the result must
	// be empty.
	// -----------------------------------------------------------------
	bobPayments, err := asTapd(bob).ListPayments(
		ctx, &tchrpc.ListPaymentsRequest{
			Request: &lnrpc.ListPaymentsRequest{
				MaxPayments: 100,
			},
		},
	)
	require.NoError(t.t, err)
	require.Empty(t.t, bobPayments.Payments)
}

// lookupInvoiceByHash returns a LookupInvoice request for the invoice with the
// given payment hash.
func lookupInvoiceByHash(hash []byte) *tchrpc.LookupInvoiceRequest {
	return &tchrpc.LookupInvoiceRequest{
		Request: &invoicesrpc.LookupInvoiceMsg{
			InvoiceRef: &invoicesrpc.LookupInvoiceMsg_PaymentHash{
				PaymentHash: hash,
			},
		},
	}
}

type assetInvoiceStream interface {
	Recv() (*tchrpc.AssetInvoice, error)
}

type assetPaymentStream interface {
	Recv() (*tchrpc.AssetPayment, error)
}

// waitForAssetInvoiceUpdate reads asset invoice subscription updates until the
// target invoice is found. If the explicitly forbidden invoice is seen, the
// subscription failed to filter a non-asset invoice.
func waitForAssetInvoiceUpdate(t *testing.T, stream assetInvoiceStream,
	wantHash, forbiddenHash []byte) *tchrpc.AssetInvoice {

	t.Helper()

	for {
		inv, err := stream.Recv()
		require.NoError(t, err)
		require.NotNil(t, inv)
		require.NotNil(t, inv.Invoice)

		require.Falsef(
			t, bytes.Equal(inv.Invoice.RHash, forbiddenHash),
			"non-asset invoice %x was forwarded", forbiddenHash,
		)

		if bytes.Equal(inv.Invoice.RHash, wantHash) {
			return inv
		}
	}
}

// waitForAssetPaymentUpdate reads asset payment subscription updates until the
// target payment is found.
func waitForAssetPaymentUpdate(t *testing.T, stream assetPaymentStream,
	wantHash, forbiddenHash string) *tchrpc.AssetPayment {

	t.Helper()

	for {
		payment, err := stream.Recv()
		require.NoError(t, err)
		require.NotNil(t, payment)
		require.NotNil(t, payment.Payment)

		require.NotEqualf(
			t, forbiddenHash, payment.Payment.PaymentHash,
			"non-asset payment %s was forwarded", forbiddenHash,
		)

		if payment.Payment.PaymentHash == wantHash {
			return payment
		}
	}
}

// assertNoAssetPaymentUpdate asserts that a payment stream closes without
// forwarding any asset payment update.
func assertNoAssetPaymentUpdate(t *testing.T, stream assetPaymentStream) {
	t.Helper()

	payment, err := stream.Recv()
	require.ErrorIs(t, err, io.EOF)
	require.Nil(t, payment)
}

// findAssetInvoiceOptional locates the asset invoice with the given r_hash in
// the response, returning nil if none is found.
func findAssetInvoiceOptional(resp *tchrpc.ListInvoicesResponse,
	rHash []byte) *tchrpc.AssetInvoice {

	for _, inv := range resp.Invoices {
		if inv.Invoice != nil && bytes.Equal(inv.Invoice.RHash, rHash) {
			return inv
		}
	}

	return nil
}

// findAssetInvoice locates the asset invoice with the given r_hash in the
// response, failing the test if none is found.
func findAssetInvoice(t *testing.T, resp *tchrpc.ListInvoicesResponse,
	rHash []byte) *tchrpc.AssetInvoice {

	t.Helper()
	inv := findAssetInvoiceOptional(resp, rHash)
	if inv != nil {
		return inv
	}

	require.Failf(t, "asset invoice not found",
		"no asset invoice with r_hash %x in %d results", rHash,
		len(resp.Invoices))
	return nil
}

// findAssetPaymentOptional locates the asset payment with the given
// hex-encoded payment_hash in the response, returning nil if none is found.
func findAssetPaymentOptional(resp *tchrpc.ListPaymentsResponse,
	hash string) *tchrpc.AssetPayment {

	for _, p := range resp.Payments {
		if p.Payment != nil && p.Payment.PaymentHash == hash {
			return p
		}
	}

	return nil
}

// findAssetPayment locates the asset payment with the given hex-encoded
// payment_hash in the response, failing the test if none is found.
func findAssetPayment(t *testing.T, resp *tchrpc.ListPaymentsResponse,
	hash string) *tchrpc.AssetPayment {

	t.Helper()
	p := findAssetPaymentOptional(resp, hash)
	if p != nil {
		return p
	}

	require.Failf(t, "asset payment not found",
		"no asset payment with hash %s in %d results", hash,
		len(resp.Payments))
	return nil
}
