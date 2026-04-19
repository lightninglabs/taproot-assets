package tapchannel

import (
	"context"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapchannelmsg"
	"github.com/lightninglabs/taproot-assets/tapfeatures"
	"github.com/lightninglabs/taproot-assets/tapsend"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwallet/chancloser"
	"github.com/lightningnetwork/lnd/lnwallet/types"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/stretchr/testify/require"
)

// legacyCloseTestChannel is an asset channel with assets on both sides, as
// the legacy close flow sees it.
type legacyCloseTestChannel struct {
	assetID      asset.ID
	fundingBlob  tlv.Blob
	commitBlob   tlv.Blob
	fundingBlock wire.MsgBlock
	fundingTxIn  wire.TxIn
}

func newLegacyCloseTestChannel(t *testing.T) *legacyCloseTestChannel {
	t.Helper()

	genesis := asset.RandGenesis(t, asset.Normal)

	fundingTx := wire.NewMsgTx(2)
	fundingTx.AddTxIn(&wire.TxIn{})
	fundingTx.AddTxOut(&wire.TxOut{Value: 1_000})
	fundingBlock := wire.MsgBlock{Transactions: []*wire.MsgTx{fundingTx}}
	fundingProof := proof.RandProof(
		t, genesis, test.RandPubKey(t), fundingBlock, 0,
		FundingOutputIndex,
	)
	fundingProof.Asset.Amount = 100
	fundingProof.Asset.LockTime = 0
	fundingProof.Asset.RelativeLockTime = 0
	assetID := fundingProof.Asset.ID()

	funding := tapchannelmsg.NewOpenChannel(
		[]*tapchannelmsg.AssetOutput{tapchannelmsg.NewAssetOutput(
			assetID, fundingProof.Asset.Amount, fundingProof,
		)}, 0, nil,
	)

	localProof := fundingProof
	localProof.Asset = *fundingProof.Asset.Copy()
	localProof.Asset.Amount = 60
	localProof.Asset.SplitCommitmentRoot = mssmt.NewComputedBranch(
		mssmt.NodeHash(test.RandHash()), 60,
	)
	remoteProof := fundingProof
	remoteProof.Asset = *fundingProof.Asset.Copy()
	remoteProof.Asset.Amount = 40

	commitment := tapchannelmsg.NewCommitment(
		[]*tapchannelmsg.AssetOutput{tapchannelmsg.NewAssetOutput(
			assetID, 60, localProof,
		)},
		[]*tapchannelmsg.AssetOutput{tapchannelmsg.NewAssetOutput(
			assetID, 40, remoteProof,
		)},
		nil, nil, lnwallet.CommitAuxLeaves{}, false, false, false,
		tapchannelmsg.SigHashAll,
	)

	return &legacyCloseTestChannel{
		assetID:      assetID,
		fundingBlob:  funding.Bytes(),
		commitBlob:   commitment.Bytes(),
		fundingBlock: fundingBlock,
		fundingTxIn: wire.TxIn{PreviousOutPoint: wire.OutPoint{
			Hash:  fundingTx.TxHash(),
			Index: FundingOutputIndex,
		}},
	}
}

// shutdownParty is a party of the close with its shutdown keys.
type shutdownParty struct {
	btcKey    *btcec.PublicKey
	assetKey  *btcec.PublicKey
	scriptKey *btcec.PublicKey
	records   lnwire.CustomRecords
}

func newShutdownParty(t *testing.T, assetID asset.ID) shutdownParty {
	t.Helper()

	return newShutdownPartyWithKeys(
		t, assetID, test.RandPubKey(t), test.RandPubKey(t),
		test.RandPubKey(t),
	)
}

// newShutdownPartyWithKeys returns a party of the close with the given BTC
// internal key, asset internal key and asset script key.
func newShutdownPartyWithKeys(t *testing.T, assetID asset.ID, btcKey,
	assetKey, scriptKey *btcec.PublicKey) shutdownParty {

	t.Helper()

	msg := tapchannelmsg.NewAuxShutdownMsg(
		btcKey, assetKey, tapchannelmsg.ScriptKeyMap{
			assetID: *scriptKey,
		}, nil,
	)
	records, err := tlv.RecordsToMap(msg.EncodeRecords())
	require.NoError(t, err)

	return shutdownParty{
		btcKey:    btcKey,
		assetKey:  assetKey,
		scriptKey: scriptKey,
		records:   records,
	}
}

// withNewBtcKey returns the party with a new BTC internal key and the asset
// keys kept, as a peer that re-sends shutdown with another delivery address.
func (p shutdownParty) withNewBtcKey(t *testing.T,
	assetID asset.ID) shutdownParty {

	return newShutdownPartyWithKeys(
		t, assetID, test.RandPubKey(t), p.assetKey, p.scriptKey,
	)
}

func (c *legacyCloseTestChannel) closeDesc(t *testing.T,
	chanPoint wire.OutPoint, local, remote shutdownParty,
	closeFee btcutil.Amount) types.AuxCloseDesc {

	return c.closeDescWithAmt(
		t, chanPoint, local, remote, closeFee, 100_000,
	)
}

// closeDescWithAmt returns the close description with the given settled BTC
// amount of the local party, before the commitment fee is returned and the
// close fee is paid.
func (c *legacyCloseTestChannel) closeDescWithAmt(t *testing.T,
	chanPoint wire.OutPoint, local, remote shutdownParty,
	closeFee, localAmt btcutil.Amount) types.AuxCloseDesc {

	return types.AuxCloseDesc{
		AuxShutdownReq: types.AuxShutdownReq{
			ChanPoint:   chanPoint,
			Initiator:   true,
			CommitBlob:  lfn.Some(c.commitBlob),
			FundingBlob: lfn.Some(c.fundingBlob),
		},
		CloseFee:  closeFee,
		CommitFee: 1_000,
		LocalCloseOutput: lfn.Some(types.CloseOutput{
			Amt:             localAmt,
			DustLimit:       354,
			PkScript:        bip86Script(t, local.btcKey),
			ShutdownRecords: local.records,
		}),
		RemoteCloseOutput: lfn.Some(types.CloseOutput{
			Amt:             100_000,
			DustLimit:       354,
			PkScript:        bip86Script(t, remote.btcKey),
			ShutdownRecords: remote.records,
		}),
	}
}

// buildLegacyCloseTx builds the close transaction lnd signs for the given
// aux close outputs.
func (c *legacyCloseTestChannel) buildLegacyCloseTx(t *testing.T,
	desc types.AuxCloseDesc,
	outputs chancloser.AuxCloseOutputs) *wire.MsgTx {

	local := desc.LocalCloseOutput.UnsafeFromSome()
	remote := desc.RemoteCloseOutput.UnsafeFromSome()
	tx, err := lnwallet.CreateCooperativeCloseTx(
		c.fundingTxIn, local.DustLimit, remote.DustLimit,
		settledBtcAmount(desc, true, local.Amt),
		settledBtcAmount(desc, false, remote.Amt),
		local.PkScript, remote.PkScript,
		lnwallet.WithExtraTxCloseOutputs(outputs.ExtraCloseOutputs),
		lnwallet.WithCustomTxSort(outputs.CustomSort),
	)
	require.NoError(t, err)

	return tx
}

func newLegacyCloseTestCloser(t *testing.T, closeStore AuxCloseStore,
	block *wire.MsgBlock) (*AuxChanCloser, *recordingPorter) {

	porter := &recordingPorter{}
	closer := NewAuxChanCloser(AuxChanCloserCfg{
		ChainParams:       &address.RegressionNetTap,
		ChainBridge:       &importProofChainBridge{block: block},
		TxSender:          porter,
		AuxChanNegotiator: tapfeatures.NewAuxChannelNegotiator(),
		CloseStore:        closeStore,
	})

	return closer, porter
}

// signLegacyCloseRound asks the closer for the asset outputs of a legacy
// close round with the given remote shutdown records and returns the close
// transaction lnd signs for them.
func signLegacyCloseRound(t *testing.T, closer *AuxChanCloser,
	ch *legacyCloseTestChannel, desc types.AuxCloseDesc) *wire.MsgTx {

	t.Helper()

	outputs, err := closer.AuxCloseOutputs(desc)
	require.NoError(t, err)
	require.True(t, outputs.IsSome())

	return ch.buildLegacyCloseTx(t, desc, outputs.UnsafeFromSome())
}

// requireLegacyCloseFinalized finalizes the close with the given transaction
// and asserts that it was shipped and the close state of the channel is
// gone.
func requireLegacyCloseFinalized(t *testing.T, closer *AuxChanCloser,
	porter *recordingPorter, closeStore AuxCloseStore,
	desc types.AuxCloseDesc, closeTx *wire.MsgTx) {

	t.Helper()

	require.NoError(t, closer.FinalizeClose(desc, closeTx))
	require.Len(t, porter.shipped, 1)

	_, err := closeStore.Get(context.Background(), desc.ChanPoint)
	require.ErrorIs(t, err, ErrNoAuxCloseInfo)
	require.NotContains(t, closer.closeInfos, desc.ChanPoint)
}

// TestLegacyCloseEveryProposalKept asserts that the close info of every
// close transaction signed in a legacy close negotiation is kept until one
// confirms. lnd signs a new close transaction for every shutdown of the
// peer, which may carry other asset keys after a reconnect, and the peer may
// complete any of them.
func TestLegacyCloseEveryProposalKept(t *testing.T) {
	t.Parallel()

	ch := newLegacyCloseTestChannel(t)
	local := newShutdownParty(t, ch.assetID)
	remote1 := newShutdownParty(t, ch.assetID)
	remote2 := newShutdownParty(t, ch.assetID)

	// newCloser returns a closer and its store with the two proposals
	// signed: the peer answered with records K1 and we signed tx1, then
	// reconnected with records K2 and we signed tx2.
	type closeRounds struct {
		closer     *AuxChanCloser
		porter     *recordingPorter
		closeStore AuxCloseStore
		desc1      types.AuxCloseDesc
		desc2      types.AuxCloseDesc
		tx1        *wire.MsgTx
		tx2        *wire.MsgTx
	}
	newCloser := func(t *testing.T) *closeRounds {
		chanPoint := test.RandOp(t)
		closeStore := NewSQLAuxCloseStore(
			newMemBlobStore(), errBlobMissing,
		)
		closer, porter := newLegacyCloseTestCloser(
			t, closeStore, &ch.fundingBlock,
		)

		desc1 := ch.closeDesc(t, chanPoint, local, remote1, 500)
		tx1 := signLegacyCloseRound(t, closer, ch, desc1)
		desc2 := ch.closeDesc(t, chanPoint, local, remote2, 500)
		tx2 := signLegacyCloseRound(t, closer, ch, desc2)
		require.NotEqual(t, tx1.TxHash(), tx2.TxHash())

		require.Len(t, closer.closeInfos[chanPoint], 2)
		chanClose, err := closeStore.Get(
			context.Background(), chanPoint,
		)
		require.NoError(t, err)
		require.Len(t, chanClose.closeInfos, 2)

		return &closeRounds{
			closer:     closer,
			porter:     porter,
			closeStore: closeStore,
			desc1:      desc1,
			desc2:      desc2,
			tx1:        tx1,
			tx2:        tx2,
		}
	}

	t.Run("earlier proposal confirms", func(t *testing.T) {
		r := newCloser(t)
		requireLegacyCloseFinalized(
			t, r.closer, r.porter, r.closeStore, r.desc1, r.tx1,
		)
	})

	t.Run("latest proposal confirms", func(t *testing.T) {
		r := newCloser(t)
		requireLegacyCloseFinalized(
			t, r.closer, r.porter, r.closeStore, r.desc2, r.tx2,
		)
	})

	t.Run("earlier proposal confirms after restart", func(t *testing.T) {
		r := newCloser(t)

		restarted, porter := newLegacyCloseTestCloser(
			t, r.closeStore, &ch.fundingBlock,
		)
		requireLegacyCloseFinalized(
			t, restarted, porter, r.closeStore, r.desc1, r.tx1,
		)
	})

	t.Run("latest proposal confirms after restart", func(t *testing.T) {
		r := newCloser(t)

		restarted, porter := newLegacyCloseTestCloser(
			t, r.closeStore, &ch.fundingBlock,
		)
		requireLegacyCloseFinalized(
			t, restarted, porter, r.closeStore, r.desc2, r.tx2,
		)
	})

	t.Run("unknown transaction", func(t *testing.T) {
		r := newCloser(t)

		remote3 := newShutdownParty(t, ch.assetID)
		desc3 := ch.closeDesc(
			t, r.desc1.ChanPoint, local, remote3, 500,
		)
		other, _ := newLegacyCloseTestCloser(t, nil, &ch.fundingBlock)
		tx3 := signLegacyCloseRound(t, other, ch, desc3)

		err := r.closer.FinalizeClose(desc3, tx3)
		require.ErrorContains(
			t, err, "doesn't carry the outputs of any of the 2 "+
				"close infos",
		)
		require.Empty(t, r.porter.shipped)
		require.Len(t, r.closer.closeInfos[desc3.ChanPoint], 2)
	})

	t.Run("same asset outputs replace", func(t *testing.T) {
		r := newCloser(t)

		// Another round with the same records and a fee that keeps
		// the order of the outputs, as after a reconnect without new
		// keys, builds the same asset outputs again.
		desc := ch.closeDesc(
			t, r.desc2.ChanPoint, local, remote2, 600,
		)
		tx := signLegacyCloseRound(t, r.closer, ch, desc)
		require.Len(t, r.closer.closeInfos[desc.ChanPoint], 2)
		chanClose, err := r.closeStore.Get(
			context.Background(), desc.ChanPoint,
		)
		require.NoError(t, err)
		require.Len(t, chanClose.closeInfos, 2)

		requireLegacyCloseFinalized(
			t, r.closer, r.porter, r.closeStore, desc, tx,
		)
	})

	t.Run("too many proposals", func(t *testing.T) {
		r := newCloser(t)

		kept := len(r.closer.closeInfos[r.desc1.ChanPoint])
		for i := kept; i < maxCloseInfoCount; i++ {
			remote := newShutdownParty(t, ch.assetID)
			desc := ch.closeDesc(
				t, r.desc1.ChanPoint, local, remote, 500,
			)
			signLegacyCloseRound(t, r.closer, ch, desc)
		}

		remote := newShutdownParty(t, ch.assetID)
		desc := ch.closeDesc(t, r.desc1.ChanPoint, local, remote, 500)
		_, err := r.closer.AuxCloseOutputs(desc)
		require.ErrorIs(t, err, ErrTooManyCloseInfos)

		// The proposals signed so far are still served.
		requireLegacyCloseFinalized(
			t, r.closer, r.porter, r.closeStore, r.desc1, r.tx1,
		)
	})
}

// TestLegacyCloseInfoSelection asserts that the close info of a confirmed
// legacy close transaction is found when the kept close infos share their
// asset outputs: a peer that re-sends shutdown with another BTC key, and a
// settled BTC output that is merged into the asset output at one fee and
// kept at another.
func TestLegacyCloseInfoSelection(t *testing.T) {
	t.Parallel()

	ch := newLegacyCloseTestChannel(t)
	local := newShutdownParty(t, ch.assetID)
	remote := newShutdownParty(t, ch.assetID)

	// finalizeEach signs both close transactions and finalizes each of
	// them on its own closer, with and without a restart in between.
	finalizeEach := func(t *testing.T, desc1, desc2 types.AuxCloseDesc) {
		t.Helper()

		finalize := func(t *testing.T, restart bool, confirmed int) {
			closeStore := NewSQLAuxCloseStore(
				newMemBlobStore(), errBlobMissing,
			)
			closer, porter := newLegacyCloseTestCloser(
				t, closeStore, &ch.fundingBlock,
			)
			tx1 := signLegacyCloseRound(t, closer, ch, desc1)
			tx2 := signLegacyCloseRound(t, closer, ch, desc2)
			require.NotEqual(t, tx1.TxHash(), tx2.TxHash())
			require.Len(t, closer.closeInfos[desc1.ChanPoint], 2)

			if restart {
				closer, porter = newLegacyCloseTestCloser(
					t, closeStore, &ch.fundingBlock,
				)
			}

			desc, tx := desc1, tx1
			if confirmed == 2 {
				desc, tx = desc2, tx2
			}
			requireLegacyCloseFinalized(
				t, closer, porter, closeStore, desc, tx,
			)
		}
		for _, restart := range []bool{false, true} {
			for _, confirmed := range []int{1, 2} {
				finalize(t, restart, confirmed)
			}
		}
	}

	t.Run("new btc key of the peer", func(t *testing.T) {
		chanPoint := test.RandOp(t)
		desc1 := ch.closeDesc(t, chanPoint, local, remote, 500)
		remote2 := remote.withNewBtcKey(t, ch.assetID)
		desc2 := ch.closeDesc(t, chanPoint, local, remote2, 500)
		finalizeEach(t, desc1, desc2)
	})

	t.Run("settled output merged at one fee", func(t *testing.T) {
		chanPoint := test.RandOp(t)

		// The local settled output is 1_500 sats at the first fee,
		// 500 sats after the anchor amount of the asset output, and
		// 1_200 sats at the second, 200 sats after the anchor amount,
		// below the dust limit, so it is merged into the local asset
		// output.
		desc1 := ch.closeDescWithAmt(
			t, chanPoint, local, remote, 500, 1_000,
		)
		desc2 := ch.closeDescWithAmt(
			t, chanPoint, local, remote, 800, 1_000,
		)
		finalizeEach(t, desc1, desc2)
		finalizeEach(t, desc2, desc1)
	})
}

// TestSameCloseOutputs asserts what tells the close infos of a channel
// apart: the asset outputs, the BTC keys of the settled outputs and the
// close template.
func TestSameCloseOutputs(t *testing.T) {
	t.Parallel()

	btcKey1, btcKey2 := test.RandPubKey(t), test.RandPubKey(t)
	assetOutputs := []closeAssetOutput{{
		outputIndex: 0,
		pkScript:    test.RandBytes(34),
		value:       1_000,
		isLocal:     true,
	}}
	otherAssetOutputs := []closeAssetOutput{{
		outputIndex: 0,
		pkScript:    test.RandBytes(34),
		value:       1_000,
		isLocal:     true,
	}}
	btcAlloc := func(k *btcec.PublicKey) *tapsend.Allocation {
		return &tapsend.Allocation{
			Type:        tapsend.AllocationTypeNoAssets,
			InternalKey: k,
		}
	}
	btcAllocs := func(keys ...*btcec.PublicKey) []*tapsend.Allocation {
		return fn.Map(keys, btcAlloc)
	}
	var templateID closeTemplateID
	templateID[0] = 1

	base := &assetCloseInfo{
		assetOutputs: assetOutputs,
		allocations:  btcAllocs(btcKey1, btcKey2),
	}

	testCases := []struct {
		name  string
		other *assetCloseInfo
		same  bool
	}{{
		name: "same outputs",
		other: &assetCloseInfo{
			assetOutputs: assetOutputs,
			allocations:  btcAllocs(btcKey1, btcKey2),
		},
		same: true,
	}, {
		name: "same outputs in another order",
		other: &assetCloseInfo{
			assetOutputs: assetOutputs,
			allocations:  btcAllocs(btcKey2, btcKey1),
		},
		same: true,
	}, {
		name: "other asset outputs",
		other: &assetCloseInfo{
			assetOutputs: otherAssetOutputs,
			allocations:  btcAllocs(btcKey1, btcKey2),
		},
	}, {
		name: "other btc key",
		other: &assetCloseInfo{
			assetOutputs: assetOutputs,
			allocations:  btcAllocs(btcKey1, test.RandPubKey(t)),
		},
	}, {
		name: "settled output merged",
		other: &assetCloseInfo{
			assetOutputs: assetOutputs,
			allocations:  btcAllocs(btcKey2),
		},
	}, {
		name: "close template",
		other: &assetCloseInfo{
			assetOutputs: assetOutputs,
			allocations:  btcAllocs(btcKey1, btcKey2),
			templateID:   templateID,
		},
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(
				t, tc.same, sameCloseOutputs(base, tc.other),
			)
			require.Equal(
				t, tc.same, sameCloseOutputs(tc.other, base),
			)
		})
	}
}
