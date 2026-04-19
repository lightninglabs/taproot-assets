package tapchannel

import (
	"context"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/internal/test/lndmock"
	"github.com/lightninglabs/taproot-assets/proof"
	cmsg "github.com/lightninglabs/taproot-assets/tapchannelmsg"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

// blockingCourier wraps a courier and parks every proof fetch until the test
// releases it. This stands in for a proof courier that does not answer, which
// is what parks the aux sweeper's contract resolver goroutine in production.
type blockingCourier struct {
	proof.Courier

	enteredOnce sync.Once
	entered     chan struct{}
	release     chan struct{}
}

func newBlockingCourier(inner proof.Courier) *blockingCourier {
	return &blockingCourier{
		Courier: inner,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (b *blockingCourier) ReceiveProof(ctx context.Context,
	recipient proof.Recipient, loc proof.Locator) (*proof.AnnotatedProof,
	error) {

	b.enteredOnce.Do(func() {
		close(b.entered)
	})

	<-b.release

	return b.Courier.ReceiveProof(ctx, recipient, loc)
}

// plainInput returns an input of a plain BTC channel: one without a
// resolution blob.
func plainInput(t *testing.T) input.Input {
	t.Helper()

	op := wire.OutPoint{Hash: test.RandHash(), Index: 1}

	return input.NewBaseInput(
		&op, input.TaprootLocalCommitSpend, &input.SignDescriptor{},
		100,
	)
}

// requireReturns runs fn and fails the test if it has not returned within
// the timeout. It is how we tell a hook that answered from one that is
// queued behind a parked goroutine.
func requireReturns(t *testing.T, name string, fn func()) {
	t.Helper()

	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not return while the contract resolver "+
			"was parked", name)
	}
}

// TestPlainChannelRequestsBypassParkedResolver asserts that a request for a
// plain BTC channel is answered by the aux sweeper even while its single
// contract resolver goroutine is parked on a proof fetch for an asset
// channel. lnd calls these hooks synchronously from the breach arbiter, the
// channel arbitrators and the sweeper for every channel, so a hanging
// courier for one asset channel must not hold up justice or sweeps for every
// other channel of the node.
func TestPlainChannelRequestsBypassParkedResolver(t *testing.T) {
	t.Parallel()

	channel := newOneSidedChannel(t)
	courier := newBlockingCourier(channel.courier)

	// The asset channel's whole balance sits on the remote side, so the
	// local commitment output being resolved has no assets. The
	// commitment still has to be imported, and that import is what
	// fetches the funding input proof through the courier.
	commit := cmsg.NewCommitment(
		nil, []*cmsg.AssetOutput{channel.assetOutput}, nil, nil,
		lnwallet.CommitAuxLeaves{}, false, false, false,
		cmsg.SigHashAll,
	)
	fundingProof := channel.fundingProof
	funding := cmsg.NewOpenChannel(
		[]*cmsg.AssetOutput{cmsg.NewAssetOutput(
			fundingProof.Asset.ID(), fundingProof.Asset.Amount,
			fundingProof,
		)}, 0, nil,
	)

	keyRing := lndmock.RandCommitmentKeyRing(t)
	const csvDelay = 144
	toLocalTree, err := input.NewLocalCommitScriptTree(
		csvDelay, keyRing.ToLocalKey, keyRing.RevocationKey,
		input.NoneTapLeaf(),
	)
	require.NoError(t, err)
	toLocalScript, err := txscript.PayToTaprootScript(
		toLocalTree.TaprootKey,
	)
	require.NoError(t, err)

	commitTx := wire.NewMsgTx(2)
	commitTx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: fundingProof.OutPoint(),
	})
	commitTx.AddTxOut(&wire.TxOut{
		Value:    1_000,
		PkScript: test.ComputeTaprootScript(t, test.RandPubKey(t)),
	})
	commitTx.AddTxOut(&wire.TxOut{
		Value:    90_000,
		PkScript: toLocalScript,
	})

	proofArchive := proof.NewMockProofArchive()
	sweeper := NewAuxSweeper(&AuxSweeperCfg{
		AddrBook: address.NewBook(address.BookConfig{
			Store: &scriptKeyStore{},
		}),
		ChainParams:        address.RegressionNetTap,
		TxSender:           &recordingPorter{},
		DefaultCourierAddr: &url.URL{},
		ProofFetcher: &proof.MockProofCourierDispatcher{
			Courier: courier,
		},
		ProofArchive: proofArchive,
		AnchoringRegistrar: &archiveReceiveStaker{
			t: t, archive: proofArchive,
		},
		HeaderVerifier: proof.MockHeaderVerifier,
		GroupVerifier:  proof.MockGroupVerifier,
		ChainBridge: &importProofChainBridge{
			block: &channel.fundingBlock,
		},
	})
	require.NoError(t, sweeper.Start())
	t.Cleanup(func() {
		require.NoError(t, sweeper.Stop())
	})

	// Resolve the asset channel's output through the public hook, the way
	// lnd's channel arbitrator does. This parks the contract resolver on
	// the courier.
	assetReq := lnwallet.ResolutionReq{
		ChanPoint:           fundingProof.OutPoint(),
		CommitBlob:          lfn.Some(commit.Bytes()),
		FundingBlob:         lfn.Some(funding.Bytes()),
		Type:                input.TaprootLocalCommitSpend,
		CloseType:           lnwallet.LocalForceClose,
		CommitTx:            commitTx,
		CommitTxBlockHeight: 100,
		KeyRing:             &keyRing,
		CsvDelay:            csvDelay,
	}
	assetRes := make(chan lfn.Result[[]byte], 1)
	go func() {
		assetRes <- sweeper.ResolveContract(assetReq)
	}()

	select {
	case <-courier.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("asset channel resolution never reached the courier")
	}

	// A second asset channel request would queue behind the parked
	// resolver. That is expected and out of scope here. Plain channel
	// requests must not.
	requireReturns(t, "ResolveContract", func() {
		res := sweeper.ResolveContract(lnwallet.ResolutionReq{
			ChanPoint: wire.OutPoint{Hash: test.RandHash()},
			Type:      input.TaprootCommitmentRevoke,
			CloseType: lnwallet.Breach,
		})
		require.NoError(t, res.Err())
		require.True(t, res.OkToSome().IsNone())
	})

	plainInputs := []input.Input{plainInput(t), plainInput(t)}
	requireReturns(t, "DeriveSweepAddr", func() {
		res := sweeper.DeriveSweepAddr(
			plainInputs, lnwallet.AddrWithKey{},
		)
		require.NoError(t, res.Err())
		require.True(t, res.OkToSome().IsNone())
	})

	requireReturns(t, "NotifyBroadcast", func() {
		err := sweeper.NotifyBroadcast(
			&sweep.BumpRequest{Inputs: plainInputs},
			wire.NewMsgTx(2), 1_000, nil,
		)
		require.NoError(t, err)
	})

	// Releasing the courier lets the asset channel resolution finish as
	// before.
	close(courier.release)
	select {
	case res := <-assetRes:
		require.NoError(t, res.Err())
		require.True(t, res.OkToSome().IsNone())
	case <-time.After(5 * time.Second):
		t.Fatal("asset channel resolution did not finish after the " +
			"courier was released")
	}
}
