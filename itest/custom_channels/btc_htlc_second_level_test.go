//go:build itest

package custom_channels

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/itest"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/taprpc"
	"github.com/lightninglabs/taproot-assets/taprpc/mintrpc"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnrpc/invoicesrpc"
	"github.com/lightningnetwork/lnd/lnrpc/routerrpc"
	"github.com/lightningnetwork/lnd/lnrpc/walletrpc"
	"github.com/lightningnetwork/lnd/lntest/wait"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/stretchr/testify/require"
)

// testCustomChannelsBtcHtlcSecondLevelBatch tests that an asset HTLC and a
// BTC-only HTLC on the same local commitment can both be claimed through the
// second level. Carol pays two asset hold invoices and one plain BTC hold
// invoice of Dave over their asset channel. Dave force closes and settles one
// asset invoice and the BTC one.
//
// With deterministic HTLCs lnd doesn't batch the two second level success
// transactions, which share a deadline, into one sweep: each of them is
// pre-signed and published as it is, with its own CPFP anchor. Both have to
// confirm and both second level outputs have to be swept, or Carol times out
// the settled HTLCs instead.
func testCustomChannelsBtcHtlcSecondLevelBatch(ctx context.Context,
	net *itest.IntegratedNetworkHarness, t *ccHarnessTest) {

	lndArgs := slices.Clone(lndArgsTemplate)
	tapdArgs := slices.Clone(tapdArgsTemplate)

	zane := net.NewNode("Zane", lndArgs, tapdArgs)

	tapdArgs = append(tapdArgs, fmt.Sprintf(
		"--proofcourieraddr=%s://%s",
		proof.UniverseRpcCourierType, zane.RPCAddr(),
	))

	carol := net.NewNode("Carol", lndArgs, tapdArgs)
	dave := net.NewNode("Dave", lndArgs, tapdArgs)

	nodes := []*itest.IntegratedNode{carol, dave}
	connectAllNodes(t.t, net, nodes)
	fundAllNodes(t.t, net, nodes)

	mintedAssets := itest.MintAssetsConfirmBatch(
		t.t, net.Miner, asTapd(carol),
		[]*mintrpc.MintAssetRequest{{Asset: ccItestAsset}},
	)
	assetID := mintedAssets[0].AssetGenesis.AssetId
	syncUniverses(t.t, carol, dave)

	chanPoint := openAssetChannel(ctx, t, net, carol, dave, assetID)

	// The hop hints of Dave's asset invoices carry Carol's policy for the
	// channel, which Dave only knows once her channel update arrives.
	assertPeerPolicyKnown(t.t, dave, carol, chanPoint)

	// Carol pays two asset hold invoices of Dave. Both HTLCs stay in
	// flight.
	const assetInvoiceAmt = 10_000
	var assetInvoices []assetHodlInvoice
	for i := 0; i < 2; i++ {
		invoice := createAssetHodlInvoice(
			t.t, carol, dave, assetInvoiceAmt, assetID,
		)
		payInvoiceWithAssets(
			t.t, carol, dave, invoice.payReq, assetID,
			withFailure(lnrpc.Payment_IN_FLIGHT, failureNone),
		)
		assetInvoices = append(assetInvoices, invoice)
	}

	// Carol also pays a plain BTC hold invoice of Dave over the asset
	// channel, so that HTLC carries no assets.
	var btcPreimage lntypes.Preimage
	_, err := rand.Read(btcPreimage[:])
	require.NoError(t.t, err)
	btcPayHash := btcPreimage.Hash()

	btcInvoice, err := dave.InvoicesClient.AddHoldInvoice(
		ctx, &invoicesrpc.AddHoldInvoiceRequest{
			Value: 20_000,
			Hash:  btcPayHash[:],
		},
	)
	require.NoError(t.t, err)
	payPayReqWithSatoshi(
		t.t, carol, btcInvoice.PaymentRequest,
		withFailure(lnrpc.Payment_IN_FLIGHT, failureNone),
	)
	assertNumHtlcs(t.t, dave, 3)

	// lnd only batches second level transactions that share a deadline,
	// so the settled HTLCs must share an expiry.
	settledAsset := assetInvoices[0]
	expiryInfo := newCloseExpiryInfo(t.t, dave)
	assetExpiry, ok := expiryInfo.cltvDelays[settledAsset.preimage.Hash()]
	require.True(t.t, ok)
	btcExpiry, ok := expiryInfo.cltvDelays[btcPayHash]
	require.True(t.t, ok)
	require.Equal(t.t, assetExpiry, btcExpiry)

	// Dave force closes with all three HTLCs in flight.
	_, closeTxid, err := net.CloseChannel(dave, chanPoint, true)
	require.NoError(t.t, err)
	t.Logf("Dave force closed with txid %v", closeTxid)

	mineBlocks(t, net, 1, 1)

	// Dave settles one asset invoice and the BTC invoice. Both HTLCs are
	// on his own commitment, so he claims them with second level success
	// transactions.
	settleInvoice(t.t, dave, settledAsset.preimage)
	settleInvoice(t.t, dave, btcPreimage)

	// Dave publishes the pre-signed second level success transaction of
	// each of the two HTLCs. They show up one after the other, so we mine
	// until both have confirmed.
	var successTxs []*wire.MsgTx
	err = wait.NoError(func() error {
		block := mineBlocks(t, net, 1, 0)[0]
		successTxs = append(successTxs, preSignedSecondLevelTxs(
			block.Transactions[1:], *closeTxid, false,
		)...)

		if len(successTxs) < 2 {
			return fmt.Errorf("want 2 second level success txs, "+
				"have %d", len(successTxs))
		}

		return nil
	}, wait.DefaultTimeout)
	require.NoError(t.t, err)
	require.Len(t.t, successTxs, 2)

	// Carol learns both preimages from them, so her payments succeed.
	assertPaymentSucceeded(t, carol, settledAsset.preimage.Hash())
	assertPaymentSucceeded(t, carol, btcPayHash)

	// lnd only settles the invoices once their HTLCs are fully resolved,
	// which takes the sweep of the second level outputs after the CSV
	// delay.
	mineBlocks(t, net, expiryInfo.csvDelay, 0)
	assertSweepExists(
		t.t, dave, walletrpc.
			WitnessType_TAPROOT_HTLC_ACCEPTED_SUCCESS_SECOND_LEVEL,
	)
	mineUntilInvoicesSettled(
		t, net, dave, settledAsset.payAddr, btcInvoice.PaymentAddr,
	)

	// Dave's tapd imported the second level transaction of the asset HTLC
	// with valid proofs. The one of the BTC-only HTLC carries no assets.
	err = wait.NoError(func() error {
		var numTransfers int
		for _, successTx := range successTxs {
			resp, err := dave.ListTransfers(
				ctx, &taprpc.ListTransfersRequest{
					AnchorTxid: successTx.TxHash().String(),
				},
			)
			if err != nil {
				return err
			}
			numTransfers += len(resp.Transfers)
		}

		if numTransfers != 1 {
			return fmt.Errorf("want 1 asset transfer for the "+
				"second level txs, have %d", numTransfers)
		}

		return nil
	}, wait.DefaultTimeout)
	require.NoError(t.t, err)
}

// mineUntilInvoicesSettled mines blocks, one at a time, until all the
// invoices of the node with the given payment addresses are settled.
func mineUntilInvoicesSettled(t *ccHarnessTest,
	net *itest.IntegratedNetworkHarness, node *itest.IntegratedNode,
	payAddrs ...[]byte) {

	settled := func() error {
		for _, payAddr := range payAddrs {
			invoice, err := node.InvoicesClient.LookupInvoiceV2(
				context.Background(),
				&invoicesrpc.LookupInvoiceMsg{
					InvoiceRef: &invoicesrpc.
						LookupInvoiceMsg_PaymentAddr{
						PaymentAddr: payAddr,
					},
				},
			)
			if err != nil {
				return err
			}

			if invoice.State != lnrpc.Invoice_SETTLED {
				return fmt.Errorf("invoice with payment "+
					"address %x in state %v", payAddr,
					invoice.State)
			}
		}

		return nil
	}

	const maxBlocks = 10
	for i := 0; i < maxBlocks; i++ {
		if wait.NoError(settled, ccShortTimeout) == nil {
			return
		}

		mineBlocks(t, net, 1, 0)
	}

	require.NoError(t.t, wait.NoError(settled, ccShortTimeout))
}

// assertPaymentSucceeded waits for the payment with the given hash to
// succeed.
func assertPaymentSucceeded(t *ccHarnessTest, node *itest.IntegratedNode,
	payHash lntypes.Hash) {

	ctxt, cancel := context.WithTimeout(
		context.Background(), wait.DefaultTimeout,
	)
	defer cancel()

	stream, err := node.RouterClient.TrackPaymentV2(
		ctxt, &routerrpc.TrackPaymentRequest{
			PaymentHash:       payHash[:],
			NoInflightUpdates: true,
		},
	)
	require.NoError(t.t, err)

	payment, err := stream.Recv()
	require.NoError(t.t, err)
	require.Equal(t.t, lnrpc.Payment_SUCCEEDED, payment.Status)
}
