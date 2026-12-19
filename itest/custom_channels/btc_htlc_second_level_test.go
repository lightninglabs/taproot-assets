//go:build itest

package custom_channels

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"testing"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/itest"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/taprpc/mintrpc"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnrpc/invoicesrpc"
	"github.com/lightningnetwork/lnd/lnrpc/routerrpc"
	"github.com/lightningnetwork/lnd/lnrpc/walletrpc"
	"github.com/lightningnetwork/lnd/lntest/wait"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/stretchr/testify/require"
)

// testCustomChannelsBtcHtlcSecondLevelBatch tests that the second level
// success transactions of an asset HTLC and a BTC-only HTLC on the same local
// commitment can be swept in one batch. Carol pays two asset hold invoices
// and one plain BTC hold invoice of Dave over their asset channel. Dave force
// closes and settles one asset invoice and the BTC one, so lnd batches both
// second level success transactions, which share a deadline. The plain
// second level output of the BTC-only HTLC needs an exclusion proof in the
// proofs of the asset sweep, or the batch is never published and Carol times
// out the settled HTLCs instead.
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

	assertNumPendingSweeps(
		t.t, dave,
		walletrpc.WitnessType_TAPROOT_HTLC_ACCEPTED_LOCAL_SUCCESS, 2,
	)

	// The sweeper batches both second level transactions into one sweep
	// transaction.
	sweepTx := mineCommitSpend(t, net, *closeTxid, 2)
	t.Logf("Dave second level sweep %v", sweepTx.TxHash())

	// Dave's tapd registered the sweep with valid proofs.
	locateAssetTransfers(t.t, dave, sweepTx.TxHash())

	// Carol learns both preimages from the sweep, so her payments succeed.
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

// assertNumPendingSweeps waits until the node's sweeper holds at least the
// given number of inputs of the given witness type.
func assertNumPendingSweeps(t *testing.T, node *itest.IntegratedNode,
	witnessType walletrpc.WitnessType, num int) {

	err := wait.NoError(func() error {
		pendingSweeps, err := node.WalletKitClient.PendingSweeps(
			context.Background(),
			&walletrpc.PendingSweepsRequest{},
		)
		if err != nil {
			return err
		}

		var found int
		for _, sweep := range pendingSweeps.PendingSweeps {
			if sweep.WitnessType == witnessType {
				found++
			}
		}
		if found < num {
			return fmt.Errorf("want %d sweeps of type %v, have %d",
				num, witnessType, found)
		}

		return nil
	}, wait.DefaultTimeout)
	require.NoError(t, err)
}

// commitSpend returns the first of the given transactions that spends the
// given number of outputs of the commitment transaction, or nil.
func commitSpend(txs []*wire.MsgTx, commitTxid chainhash.Hash,
	numSpends int) *wire.MsgTx {

	for _, tx := range txs {
		var spends int
		for _, txIn := range tx.TxIn {
			if txIn.PreviousOutPoint.Hash == commitTxid {
				spends++
			}
		}
		if spends == numSpends {
			return tx
		}
	}

	return nil
}

// mineCommitSpend mines until a block confirms a transaction that spends the
// given number of outputs of the commitment transaction, and returns it. The
// transaction is matched by what it spends, as the sweeper may replace it.
func mineCommitSpend(t *ccHarnessTest, net *itest.IntegratedNetworkHarness,
	commitTxid chainhash.Hash, numSpends int) *wire.MsgTx {

	block := mineBlocks(t, net, 1, 0)[0]
	spendTx := commitSpend(block.Transactions, commitTxid, numSpends)
	if spendTx != nil {
		return spendTx
	}

	err := wait.NoError(func() error {
		var mempool []*wire.MsgTx
		for _, txid := range net.Miner.GetRawMempool() {
			tx, err := net.Miner.GetRawTransactionNoAssert(txid)
			if err != nil {
				continue
			}
			mempool = append(mempool, tx.MsgTx())
		}

		if commitSpend(mempool, commitTxid, numSpends) == nil {
			return fmt.Errorf("no mempool tx spends %d outputs "+
				"of %v", numSpends, commitTxid)
		}

		return nil
	}, wait.DefaultTimeout)
	require.NoError(t.t, err)

	block = mineBlocks(t, net, 1, 0)[0]
	spendTx = commitSpend(block.Transactions, commitTxid, numSpends)
	require.NotNil(t.t, spendTx)

	return spendTx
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
