package tapchannel

import (
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/internal/test/lndmock"
	cmsg "github.com/lightninglabs/taproot-assets/tapchannelmsg"
	"github.com/lightninglabs/taproot-assets/tapscript"
	"github.com/lightningnetwork/lnd/channeldb"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/stretchr/testify/require"
)

// secondLevelCsvSetup holds the fixture for the second-level CSV delay
// tests: a key ring whose HTLC keys have known private keys, an asset
// carrying HTLC output whose script key is the tweaked HTLC script key
// (exactly as commitment.go derives it), and the data needed to derive
// the second-level virtual packet for it.
type secondLevelCsvSetup struct {
	keyRing        lnwallet.CommitmentKeyRing
	remoteHtlcPriv *btcec.PrivateKey

	htlcIndex uint64
	timeout   uint32
	rHash     lnwallet.PaymentHash

	commitTx    *wire.MsgTx
	commitBlob  []byte
	htlcOutputs []*cmsg.AssetOutput

	// leafScript is the sender-timeout leaf we verify/sign for an
	// outgoing HTLC on our local commitment.
	leafScript []byte
}

// newSecondLevelCsvSetup builds the fixture for an outgoing asset HTLC
// (we offered it) on our local commitment: the peer must give us a sig
// on the timeout leaf for the second-level refund transaction.
func newSecondLevelCsvSetup(t *testing.T) *secondLevelCsvSetup {
	t.Helper()

	remoteHtlcPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	keyRing := lndmock.RandCommitmentKeyRing(t)
	keyRing.RemoteHtlcKey = remoteHtlcPriv.PubKey()

	const (
		htlcIndex = uint64(3)
		timeout   = uint32(800_000)
	)
	rHash := lnwallet.PaymentHash(test.RandBytes(32))

	// The HTLC script tree for an outgoing HTLC on our local commitment:
	// the sender tree, whose timeout leaf is
	//   <local_htlc_key> OP_CHECKSIGVERIFY <remote_htlc_key> OP_CHECKSIG
	htlcScript, err := lnwallet.GenTaprootHtlcScript(
		false, lntypes.Local, timeout, rHash, &keyRing,
		lfn.None[txscript.TapLeaf](),
	)
	require.NoError(t, err)

	// The asset-level script key of the HTLC output is the HTLC tree's
	// taproot key with the internal key tweaked by the HTLC index.
	tweakedTree := TweakHtlcTree(htlcScript.Tree(), htlcIndex)

	// Build the asset-carrying HTLC output: a random proof whose asset
	// we retrofit with the tweaked HTLC script key, so the whole
	// sign/verify chain is internally consistent.
	inputProof := randProof(t)
	inputProof.Asset.Amount = 1000
	inputProof.Asset.ScriptKey = asset.NewScriptKey(tweakedTree.TaprootKey)

	htlcOutputs := []*cmsg.AssetOutput{
		cmsg.NewAssetOutput(
			inputProof.Asset.ID(), inputProof.Asset.Amount,
			inputProof,
		),
	}

	outgoingHtlcs := make(map[input.HtlcIndex][]*cmsg.AssetOutput)
	outgoingHtlcs[htlcIndex] = htlcOutputs
	com := cmsg.NewCommitment(
		nil, nil, outgoingHtlcs, nil, lnwallet.CommitAuxLeaves{}, false,
		false, false, cmsg.SigHashAll,
	)

	return &secondLevelCsvSetup{
		keyRing:        keyRing,
		remoteHtlcPriv: remoteHtlcPriv,
		htlcIndex:      htlcIndex,
		timeout:        timeout,
		rHash:          rHash,
		commitTx:       &inputProof.AnchorTx,
		commitBlob:     com.Bytes(),
		htlcOutputs:    htlcOutputs,
		leafScript:     htlcScript.WitnessScriptToSign(),
	}
}

// csvChanState returns an AuxChanState with the given CSV delays for the
// local and remote channel configs, so the two sides of a channel can be
// simulated with their own views of the negotiated to_self_delays.
func csvChanState(localCsv, remoteCsv uint16) lnwallet.AuxChanState {
	return lnwallet.AuxChanState{
		ChanType: channeldb.AnchorOutputsBit |
			channeldb.ScidAliasChanBit | channeldb.SingleFunderBit |
			channeldb.SimpleTaprootFeatureBit |
			channeldb.TapscriptRootBit,
		IsInitiator: true,
		LocalChanCfg: channeldb.ChannelConfig{
			CommitmentParams: channeldb.CommitmentParams{
				CsvDelay: localCsv,
			},
		},
		RemoteChanCfg: channeldb.ChannelConfig{
			CommitmentParams: channeldb.CommitmentParams{
				CsvDelay: remoteCsv,
			},
		},
	}
}

// signSecondLevel computes the exact sighash that generateHtlcSignature
// signs for the second-level virtual transaction of the given
// commitment, and signs it with the given key.
func signSecondLevel(t *testing.T, s *secondLevelCsvSetup,
	chainState lnwallet.AuxChanState, whoseCommit lntypes.ChannelParty,
	hashType txscript.SigHashType, priv *btcec.PrivateKey) lnwire.Sig {

	t.Helper()

	baseJob := lnwallet.BaseAuxJob{
		KeyRing: s.keyRing,
		HTLC: lnwallet.AuxHtlcDescriptor{
			RHash:     s.rHash,
			Timeout:   s.timeout,
			Amount:    lnwire.NewMSatFromSatoshis(1000),
			HtlcIndex: s.htlcIndex,
			EntryType: lnwallet.Add,
		},
		Incoming:   false,
		CommitBlob: lfn.Some(s.commitBlob),
	}
	htlcTimeout := fn.Some(s.timeout)

	vPackets, err := htlcSecondLevelPacketsFromCommit(
		testChainParams, chainState, whoseCommit, s.commitTx, s.keyRing,
		s.htlcOutputs, baseJob, htlcTimeout, s.htlcIndex, false,
	)
	require.NoError(t, err)
	require.Len(t, vPackets, 1)

	vIn := vPackets[0].Inputs[0]
	vOut := vPackets[0].Outputs[0]

	prevAssets := commitment.InputSet{
		vIn.PrevID: vIn.Asset(),
	}
	virtualTx, _, err := tapscript.VirtualTx(vOut.Asset, prevAssets)
	require.NoError(t, err)

	prevOutFetcher, err := tapscript.InputPrevOutFetcher(*vIn.Asset())
	require.NoError(t, err)

	virtualTxCopy := asset.VirtualTxWithInput(
		virtualTx, vOut.Asset.LockTime, vOut.Asset.RelativeLockTime, 0,
		nil,
	)
	sigHashes := txscript.NewTxSigHashes(virtualTxCopy, prevOutFetcher)

	leafToSign := txscript.TapLeaf{
		Script:      s.leafScript,
		LeafVersion: txscript.BaseLeafVersion,
	}
	sigHash, err := txscript.CalcTapscriptSignaturehash(
		sigHashes, hashType, virtualTxCopy, 0, prevOutFetcher,
		leafToSign,
	)
	require.NoError(t, err)

	sig, err := schnorr.Sign(priv, sigHash)
	require.NoError(t, err)

	lnSig, err := lnwire.NewSigFromSchnorrRawSignature(sig.Serialize())
	require.NoError(t, err)

	return lnSig
}

// secondLevelVerifyJob packs the given asset sigs into the blob form lnd
// hands to VerifySecondLevelSigs for a single HTLC.
func secondLevelVerifyJob(s *secondLevelCsvSetup,
	sigs ...*cmsg.AssetSig) lnwallet.AuxVerifyJob {

	sigList := &cmsg.AssetSigListRecord{Sigs: sigs}

	return lnwallet.AuxVerifyJob{
		SigBlob: lfn.Some(sigList.Bytes()),
		BaseAuxJob: lnwallet.BaseAuxJob{
			KeyRing: s.keyRing,
			HTLC: lnwallet.AuxHtlcDescriptor{
				RHash:     s.rHash,
				Timeout:   s.timeout,
				Amount:    lnwire.NewMSatFromSatoshis(1000),
				HtlcIndex: s.htlcIndex,
				EntryType: lnwallet.Add,
			},
			Incoming:    false,
			CommitBlob:  lfn.Some(s.commitBlob),
			WhoseCommit: lntypes.Local,
			HtlcTimeout: lfn.Some(s.timeout),
		},
	}
}

// TestSecondLevelCsvDelayAsymmetry simulates the sign/verify round trip
// of an asset HTLC second-level signature between two peers that
// negotiated different to_self_delays:
//
//   - The signer (peer) signs our commitment's second-level transaction.
//     It runs generateHtlcSignature, which signs the remote (our)
//     commitment and must derive the second-level asset tree with the
//     commitment owner's CSV delay (its RemoteChanCfg.CsvDelay).
//   - We verify with VerifySecondLevelSigs, deriving the tree for our
//     own commitment with our LocalChanCfg.CsvDelay.
//
// The delay on our commitment's to-self outputs is the value our peer
// advertised (144 here); the delay on their commitment is the value we
// advertised (1008). Both sides must derive the same second-level asset
// script tree, since the sighash commits to the output asset's script
// key, which embeds the CSV delay.
func TestSecondLevelCsvDelayAsymmetry(t *testing.T) {
	s := newSecondLevelCsvSetup(t)

	assetID := s.htlcOutputs[0].AssetID.Val

	// The peer's view: its local config carries the delay of its own
	// commitment (1008, what we advertised). Ours carries the delay of
	// our commitment (144, what the peer advertised).
	peerState := csvChanState(1008, 144)
	ourState := csvChanState(144, 1008)

	const chanHashType = txscript.SigHashSingle |
		txscript.SigHashAnyOneCanPay

	// Control: with matching delays both sides derive the same tree and
	// the sig verifies.
	equalState := csvChanState(144, 144)
	peerSigEqual := signSecondLevel(
		t, s, equalState, lntypes.Remote, chanHashType,
		s.remoteHtlcPriv,
	)
	jobEqual := secondLevelVerifyJob(s, cmsg.NewAssetSig(
		assetID, peerSigEqual, chanHashType,
	))

	err := VerifySecondLevelSigs(
		testChainParams, equalState, s.commitTx,
		[]lnwallet.AuxVerifyJob{jobEqual},
	)
	require.NoError(t, err, "control: matching CSV delays must verify")

	// The peer signs our commitment's second-level virtual transaction.
	// Its signer must use the delay of the commitment it signs (our
	// commitment, 144, its RemoteChanCfg.CsvDelay), not the delay of its
	// own commitment (1008, its LocalChanCfg.CsvDelay).
	peerSig := signSecondLevel(
		t, s, peerState, lntypes.Remote, chanHashType, s.remoteHtlcPriv,
	)
	job := secondLevelVerifyJob(s, cmsg.NewAssetSig(
		assetID, peerSig, chanHashType,
	))

	err = VerifySecondLevelSigs(
		testChainParams, ourState, s.commitTx,
		[]lnwallet.AuxVerifyJob{job},
	)
	require.NoError(
		t, err, "second-level sig must verify across asymmetric "+
			"to_self_delays: signer must use the commitment "+
			"owner's CSV delay",
	)
}
