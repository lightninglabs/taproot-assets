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
	"github.com/lightninglabs/taproot-assets/tappsbt"
	"github.com/lightninglabs/taproot-assets/tapscript"
	"github.com/lightninglabs/taproot-assets/vm"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/stretchr/testify/require"
)

// sighashTestSetup holds the shared fixture for the second-level sighash
// tests: a key ring whose HTLC keys have known private keys, asset carrying
// HTLC outputs (each input asset's script key is the tweaked HTLC script
// key), and the second-level virtual packets derived for them.
type sighashTestSetup struct {
	keyRing        lnwallet.CommitmentKeyRing
	localHtlcPriv  *btcec.PrivateKey
	remoteHtlcPriv *btcec.PrivateKey

	incoming  bool
	htlcIndex uint64
	timeout   uint32
	rHash     lnwallet.PaymentHash

	commitTx    *wire.MsgTx
	commitBlob  []byte
	htlcOutputs []*cmsg.AssetOutput

	// leafScript is the second-level leaf the peer signs: the sender
	// timeout leaf for outgoing HTLCs, the receiver success leaf for
	// incoming ones.
	leafScript []byte
}

// newSighashTestSetup builds the fixture for an asset HTLC on our local
// commitment. If incoming is true, the peer must give us a sig on the
// success leaf, otherwise on the timeout leaf.
func newSighashTestSetup(t *testing.T, incoming bool,
	numAssets int) *sighashTestSetup {

	t.Helper()

	localHtlcPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	remoteHtlcPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	keyRing := lndmock.RandCommitmentKeyRing(t)
	keyRing.LocalHtlcKey = localHtlcPriv.PubKey()
	keyRing.RemoteHtlcKey = remoteHtlcPriv.PubKey()

	const (
		htlcIndex = uint64(3)
		timeout   = uint32(800_000)
	)
	rHash := lnwallet.PaymentHash(test.RandBytes(32))

	htlcScript, err := lnwallet.GenTaprootHtlcScript(
		incoming, lntypes.Local, timeout, rHash, &keyRing,
		lfn.None[txscript.TapLeaf](),
	)
	require.NoError(t, err)

	// The asset-level script key of the HTLC output is the HTLC tree's
	// taproot key with the internal key tweaked by the HTLC index.
	tweakedTree := TweakHtlcTree(htlcScript.Tree(), htlcIndex)

	htlcOutputs := make([]*cmsg.AssetOutput, numAssets)
	for i := range htlcOutputs {
		htlcOutputs[i] = newSighashHtlcOutput(t, tweakedTree.TaprootKey)
	}

	// Multiple assets in one HTLC must belong to the same asset group,
	// otherwise the second-level packet creation rejects them.
	for i := 1; i < numAssets; i++ {
		p := &htlcOutputs[i].Proof.Val
		p.Asset.GroupKey = htlcOutputs[0].Proof.Val.Asset.GroupKey
		p.InclusionProof.CommitmentProof.AssetProof.TapKey =
			p.Asset.TapCommitmentKey()
	}

	outgoingHtlcs := make(map[input.HtlcIndex][]*cmsg.AssetOutput)
	incomingHtlcs := make(map[input.HtlcIndex][]*cmsg.AssetOutput)
	if incoming {
		incomingHtlcs[htlcIndex] = htlcOutputs
	} else {
		outgoingHtlcs[htlcIndex] = htlcOutputs
	}
	com := cmsg.NewCommitment(
		nil, nil, outgoingHtlcs, incomingHtlcs,
		lnwallet.CommitAuxLeaves{}, false, false, false,
		cmsg.SigHashAll,
	)

	return &sighashTestSetup{
		keyRing:        keyRing,
		localHtlcPriv:  localHtlcPriv,
		remoteHtlcPriv: remoteHtlcPriv,
		incoming:       incoming,
		htlcIndex:      htlcIndex,
		timeout:        timeout,
		rHash:          rHash,
		commitTx:       &htlcOutputs[0].Proof.Val.AnchorTx,
		commitBlob:     com.Bytes(),
		htlcOutputs:    htlcOutputs,
		leafScript:     htlcScript.WitnessScriptToSign(),
	}
}

// newSighashHtlcOutput builds an asset output for the HTLC: a random proof
// whose asset is retrofitted with the tweaked HTLC script key, so the whole
// verify/sweep chain is internally consistent.
func newSighashHtlcOutput(t *testing.T,
	scriptKey *btcec.PublicKey) *cmsg.AssetOutput {

	t.Helper()

	inputProof := randProof(t)
	inputProof.Asset.Amount = 1000
	inputProof.Asset.ScriptKey = asset.NewScriptKey(scriptKey)

	return cmsg.NewAssetOutput(
		inputProof.Asset.ID(), inputProof.Asset.Amount, inputProof,
	)
}

// baseJob returns the aux job descriptor matching the fixture.
func (s *sighashTestSetup) baseJob() lnwallet.BaseAuxJob {
	// The job states the commitment the signature is for and the timeout
	// of the second-level path, like lnd does for the CommitSig flow.
	var htlcTimeout lfn.Option[uint32]
	if !s.incoming {
		htlcTimeout = lfn.Some(s.timeout)
	}

	return lnwallet.BaseAuxJob{
		KeyRing: s.keyRing,
		HTLC: lnwallet.AuxHtlcDescriptor{
			RHash:     s.rHash,
			Timeout:   s.timeout,
			Amount:    lnwire.NewMSatFromSatoshis(1000),
			HtlcIndex: s.htlcIndex,
			EntryType: lnwallet.Add,
		},
		Incoming:    s.incoming,
		CommitBlob:  lfn.Some(s.commitBlob),
		WhoseCommit: lntypes.Local,
		HtlcTimeout: htlcTimeout,
	}
}

// secondLevelPackets derives the second-level virtual packets for the
// fixture, the same way verifyHtlcSignature does.
func (s *sighashTestSetup) secondLevelPackets(
	t *testing.T) []*tappsbt.VPacket {

	t.Helper()

	var htlcTimeout fn.Option[uint32]
	if !s.incoming {
		htlcTimeout = fn.Some(s.timeout)
	}

	vPackets, err := htlcSecondLevelPacketsFromCommit(
		testChainParams, chanState, lntypes.Local, s.commitTx,
		s.keyRing, s.htlcOutputs, s.baseJob(), htlcTimeout,
		s.htlcIndex, false,
	)
	require.NoError(t, err)
	require.Len(t, vPackets, len(s.htlcOutputs))

	return vPackets
}

// signSecondLevel computes the exact sighash that verifyHtlcSignature
// computes for a second-level signature and signs it with the given key.
func (s *sighashTestSetup) signSecondLevel(t *testing.T,
	vPacket *tappsbt.VPacket, hashType txscript.SigHashType,
	priv *btcec.PrivateKey) lnwire.Sig {

	t.Helper()

	vIn := vPacket.Inputs[0]
	vOut := vPacket.Outputs[0]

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

	leafToVerify := txscript.TapLeaf{
		Script:      s.leafScript,
		LeafVersion: txscript.BaseLeafVersion,
	}
	sigHash, err := txscript.CalcTapscriptSignaturehash(
		sigHashes, hashType, virtualTxCopy, 0, prevOutFetcher,
		leafToVerify,
	)
	require.NoError(t, err)

	sig, err := schnorr.Sign(priv, sigHash)
	require.NoError(t, err)

	lnSig, err := lnwire.NewSigFromSchnorrRawSignature(sig.Serialize())
	require.NoError(t, err)

	return lnSig
}

// assetSig signs the given second-level packet and packs the result into an
// asset sig record with the given sighash type.
func (s *sighashTestSetup) assetSig(t *testing.T, vPacket *tappsbt.VPacket,
	hashType txscript.SigHashType, priv *btcec.PrivateKey) *cmsg.AssetSig {

	t.Helper()

	sig := s.signSecondLevel(t, vPacket, hashType, priv)

	return cmsg.NewAssetSig(
		vPacket.Inputs[0].PrevID.ID, sig, hashType,
	)
}

// verifyJob packs the given asset sigs into the blob form lnd hands to
// VerifySecondLevelSigs for a single HTLC.
func (s *sighashTestSetup) verifyJob(
	sigs ...*cmsg.AssetSig) lnwallet.AuxVerifyJob {

	sigList := &cmsg.AssetSigListRecord{Sigs: sigs}

	return lnwallet.AuxVerifyJob{
		SigBlob:    lfn.Some(sigList.Bytes()),
		BaseAuxJob: s.baseJob(),
	}
}

// TestIssue166SecondLevelSigHashTypeRestricted asserts that a peer
// second-level signature whose advertised sighash type is SIGHASH_DEFAULT
// (0x00) is rejected by VerifySecondLevelSigs, on both the timeout and the
// success path. The sig is genuinely valid for the default sighash, but the
// sweep path re-encodes it by appending the stored sighash byte, and a
// 65-byte taproot sig ending in 0x00 is invalid per BIP-341, so the
// second-level asset witness could never be completed and the asset units
// would burn on force close (issue #166). The honest channel-standard
// SIGHASH_SINGLE|SIGHASH_ANYONECANPAY (0x83) sig must keep verifying.
func TestIssue166SecondLevelSigHashTypeRestricted(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		incoming bool
	}{{
		name:     "timeout path",
		incoming: false,
	}, {
		name:     "success path",
		incoming: true,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := newSighashTestSetup(t, tc.incoming, 1)
			vPackets := s.secondLevelPackets(t)

			// Control: the honest peer's sig with the
			// channel-standard 0x83 must be accepted. This proves
			// the fixture produces genuinely valid signatures.
			honestJob := s.verifyJob(s.assetSig(
				t, vPackets[0], secondLevelSigHashType,
				s.remoteHtlcPriv,
			))

			err := VerifySecondLevelSigs(
				testChainParams, chanState, s.commitTx,
				[]lnwallet.AuxVerifyJob{honestJob},
			)
			require.NoError(
				t, err, "control: honest 0x83 second-level "+
					"sig must verify",
			)

			// Attack: the peer signs the second-level virtual
			// transaction with SIGHASH_DEFAULT and labels the
			// record with type 0x00.
			poisonJob := s.verifyJob(s.assetSig(
				t, vPackets[0], txscript.SigHashDefault,
				s.remoteHtlcPriv,
			))

			err = VerifySecondLevelSigs(
				testChainParams, chanState, s.commitTx,
				[]lnwallet.AuxVerifyJob{poisonJob},
			)
			require.Error(
				t, err, "second-level sig with unencodable "+
					"sighash type (0x00) must be rejected "+
					"at verify time",
			)
		})
	}
}

// TestIssue166SecondLevelSigHashTypeMultiSig asserts that the sighash type
// restriction is applied to every signature in the sig list: a poisoned
// 0x00 sig must be rejected even when the other sigs in the same HTLC are
// honest.
func TestIssue166SecondLevelSigHashTypeMultiSig(t *testing.T) {
	t.Parallel()

	s := newSighashTestSetup(t, false, 2)
	vPackets := s.secondLevelPackets(t)

	honestSig := s.assetSig(
		t, vPackets[0], secondLevelSigHashType, s.remoteHtlcPriv,
	)
	poisonSig := s.assetSig(
		t, vPackets[1], txscript.SigHashDefault, s.remoteHtlcPriv,
	)

	err := VerifySecondLevelSigs(
		testChainParams, chanState, s.commitTx,
		[]lnwallet.AuxVerifyJob{s.verifyJob(honestSig, poisonSig)},
	)
	require.Error(
		t, err, "poisoned 0x00 sig must be rejected even alongside "+
			"an honest sig",
	)

	err = VerifySecondLevelSigs(
		testChainParams, chanState, s.commitTx,
		[]lnwallet.AuxVerifyJob{s.verifyJob(poisonSig, honestSig)},
	)
	require.Error(
		t, err, "poisoned 0x00 sig must be rejected even as first "+
			"list entry",
	)
}

// TestIssue166SecondLevelSigHashZeroBreaksSweepWitness demonstrates the harm
// of accepting a SIGHASH_DEFAULT-labeled second-level sig: at sweep time the
// peer's sig is inserted into the asset witness with its stored sighash byte
// appended, producing a 65-byte element ending in 0x00, which the tapscript
// engine inside the asset VM rejects. The second-level asset transfer is
// therefore permanently invalid while the BTC half of the second-level
// transaction still confirms, so the asset units are burned. This is the
// outcome the sighash type restriction in verifyHtlcSignature prevents.
func TestIssue166SecondLevelSigHashZeroBreaksSweepWitness(t *testing.T) {
	t.Parallel()

	s := newSighashTestSetup(t, false, 1)
	vPackets := s.secondLevelPackets(t)

	vIn := vPackets[0].Inputs[0]
	newAsset := vPackets[0].Outputs[0].Asset

	prevAssets := commitment.InputSet{
		vIn.PrevID: vIn.Asset(),
	}

	// The control block for the timeout leaf against the tweaked
	// (asset-level) HTLC script key.
	htlcScript, err := lnwallet.GenTaprootHtlcScript(
		false, lntypes.Local, s.timeout, s.rHash, &s.keyRing,
		lfn.None[txscript.TapLeaf](),
	)
	require.NoError(t, err)
	tweakedTree := TweakHtlcTree(htlcScript.Tree(), s.htlcIndex)

	ctrlBlock := input.MakeTaprootCtrlBlock(
		s.leafScript, tweakedTree.InternalKey,
		tweakedTree.TapscriptTree,
	)
	ctrlBlockBytes, err := ctrlBlock.ToBytes()
	require.NoError(t, err)

	// Our own sig always uses the channel-standard 0x83.
	ourSig := s.signSecondLevel(
		t, vPackets[0], secondLevelSigHashType, s.localHtlcPriv,
	)
	ourSigBytes := append(
		ourSig.RawBytes(), byte(secondLevelSigHashType),
	)

	// The peer's poisoned sig: valid for SIGHASH_DEFAULT, stored with
	// type 0x00. The sweep reassembles the witness element by appending
	// the stored sighash byte.
	poisonSig := s.signSecondLevel(
		t, vPackets[0], txscript.SigHashDefault, s.remoteHtlcPriv,
	)
	theirSigBytes := append(
		poisonSig.RawBytes(), byte(txscript.SigHashDefault),
	)

	// The witness element is 65 bytes ending in 0x00: invalid per
	// BIP-341 ("if the sig is 65 bytes, the last byte is the sighash,
	// which must not be 0x00").
	require.Len(t, theirSigBytes, 65)
	require.Equal(t, byte(0x00), theirSigBytes[64])

	// Witness layout of the sender-timeout leaf spend:
	//   <remote sig> <local sig> <script> <control block>
	newAsset.PrevWitnesses[0].TxWitness = [][]byte{
		theirSigBytes, ourSigBytes, s.leafScript, ctrlBlockBytes,
	}

	engine, err := vm.New(
		newAsset, nil, prevAssets, vm.WithSkipTimeLockValidation(),
	)
	require.NoError(t, err)
	err = engine.Execute()
	require.Error(
		t, err, "poisoned 0x00 sig must make the second-level "+
			"asset witness invalid: asset units unspendable",
	)

	// Control: the same witness with the honest 0x83 peer sig executes
	// cleanly, proving the fixture is otherwise correct.
	honestSig := s.signSecondLevel(
		t, vPackets[0], secondLevelSigHashType, s.remoteHtlcPriv,
	)
	honestSigBytes := append(
		honestSig.RawBytes(), byte(secondLevelSigHashType),
	)
	newAsset.PrevWitnesses[0].TxWitness = [][]byte{
		honestSigBytes, ourSigBytes, s.leafScript, ctrlBlockBytes,
	}

	engine, err = vm.New(
		newAsset, nil, prevAssets, vm.WithSkipTimeLockValidation(),
	)
	require.NoError(t, err)
	require.NoError(
		t, engine.Execute(), "control: honest 0x83 second-level "+
			"witness must be valid",
	)
}
