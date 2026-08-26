package tapchannel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"net/url"
	"slices"
	"sync"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/internal/test/lndmock"
	"github.com/lightninglabs/taproot-assets/proof"
	cmsg "github.com/lightninglabs/taproot-assets/tapchannelmsg"
	"github.com/lightninglabs/taproot-assets/tapfreighter"
	"github.com/lightninglabs/taproot-assets/tapnode"
	"github.com/lightninglabs/taproot-assets/tappsbt"
	"github.com/lightninglabs/taproot-assets/tapscript"
	"github.com/lightninglabs/taproot-assets/tapsend"
	"github.com/lightninglabs/taproot-assets/vm"
	"github.com/lightningnetwork/lnd/channeldb"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwallet/btcwallet"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/sweep"
	"github.com/stretchr/testify/require"
)

// importProofChainBridge returns the block containing the funding transaction.
// The embedded interface supplies the methods importOutputProofs doesn't use.
type importProofChainBridge struct {
	tapnode.ChainBridge

	block *wire.MsgBlock
}

type archiveReceiveStaker struct {
	t       *testing.T
	archive proof.Archiver
}

func (s *archiveReceiveStaker) StakeReceive(ctx context.Context,
	p *proof.AnnotatedProof) error {

	verified, err := proof.VerifyAnnotatedProofsWithVerifier(
		ctx, proof.NewMockVerifier(s.t), proof.MockVerifierCtx, p,
	)
	if err != nil {
		return err
	}

	return s.archive.ImportVerifiedProofs(ctx, false, verified...)
}

func (b *importProofChainBridge) GetBlockByHeight(context.Context,
	int64) (*wire.MsgBlock, error) {

	return b.block, nil
}

// recordingProofCourier records the locators requested from its underlying
// courier.
type recordingProofCourier struct {
	proof.Courier

	mu       sync.Mutex
	received []proof.Locator
}

func (c *recordingProofCourier) ReceiveProof(ctx context.Context,
	recipient proof.Recipient,
	locator proof.Locator) (*proof.AnnotatedProof, error) {

	c.mu.Lock()
	c.received = append(c.received, locator)
	c.mu.Unlock()

	return c.Courier.ReceiveProof(ctx, recipient, locator)
}

// fetchInputTestProof returns an output proof with one structurally valid
// input reference. Tests can mutate it to exercise preflight validation.
func fetchInputTestProof(t *testing.T) (proof.Proof, asset.PrevID) {
	t.Helper()

	outputProof := randFundingProof(t)
	prevID := asset.PrevID{
		OutPoint: test.RandOp(t),
		ID:       outputProof.Asset.ID(),
		ScriptKey: asset.ToSerialized(
			outputProof.Asset.ScriptKey.PubKey,
		),
	}
	outputProof.Asset.PrevWitnesses = []asset.Witness{{PrevID: &prevID}}
	outputProof.PrevOut = prevID.OutPoint
	outputProof.AdditionalInputs = nil
	outputProof.AnchorTx.TxIn = []*wire.TxIn{{
		PreviousOutPoint: prevID.OutPoint,
	}}

	return outputProof, prevID
}

// TestImportOutputProofsMerge is an assembly-level test that ensures a funding
// output merging multiple inputs fetches and embeds every input proof. The
// single-asset multi-input itest covers verification and cooperative close.
func TestImportOutputProofsMerge(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	genesis := asset.RandGenesis(t, asset.Normal)

	inputTx := wire.NewMsgTx(2)
	inputTx.AddTxIn(&wire.TxIn{})
	inputTx.AddTxOut(&wire.TxOut{Value: 1_000})
	inputTx.AddTxOut(&wire.TxOut{Value: 1_000})
	inputBlock := wire.MsgBlock{
		Transactions: []*wire.MsgTx{inputTx},
	}

	inputProofs := []proof.Proof{
		proof.RandProof(
			t, genesis, test.RandPubKey(t), inputBlock, 0, 0,
		),
		proof.RandProof(
			t, genesis, test.RandPubKey(t), inputBlock, 0, 1,
		),
	}
	prevIDs := make([]asset.PrevID, len(inputProofs))
	inputProofs[1].Asset.GroupKey = inputProofs[0].Asset.GroupKey
	for idx := range inputProofs {
		prevIDs[idx] = asset.PrevID{
			OutPoint: inputProofs[idx].OutPoint(),
			ID:       inputProofs[idx].Asset.ID(),
			ScriptKey: asset.ToSerialized(
				inputProofs[idx].Asset.ScriptKey.PubKey,
			),
		}
	}

	mergedAsset := inputProofs[0].Asset.Copy()
	mergedAsset.Amount = inputProofs[0].Asset.Amount +
		inputProofs[1].Asset.Amount
	mergedAsset.ScriptKey = asset.NewScriptKey(test.RandPubKey(t))
	mergedAsset.PrevWitnesses = []asset.Witness{
		{PrevID: &prevIDs[0]},
		{PrevID: &prevIDs[1]},
	}

	outputProof := randFundingProof(t)
	outputProof.Asset = *mergedAsset
	outputProof.PrevOut = prevIDs[0].OutPoint
	outputProof.ChallengeWitness = nil
	outputProof.AnchorTx.TxIn = []*wire.TxIn{
		{PreviousOutPoint: prevIDs[0].OutPoint},
		{PreviousOutPoint: prevIDs[1].OutPoint},
	}

	fundingBlock := &wire.MsgBlock{
		Header:       outputProof.BlockHeader,
		Transactions: []*wire.MsgTx{&outputProof.AnchorTx},
	}
	chainBridge := &importProofChainBridge{block: fundingBlock}

	courier := proof.NewMockProofCourier()
	for idx := range inputProofs {
		inputFile, err := proof.NewFile(proof.V0, inputProofs[idx])
		require.NoError(t, err)

		var inputFileBuf bytes.Buffer
		require.NoError(t, inputFile.Encode(&inputFileBuf))

		scriptKey := inputProofs[idx].Asset.ScriptKey.PubKey
		err = courier.DeliverProof(
			ctx, proof.Recipient{}, &proof.AnnotatedProof{
				Locator: proof.Locator{
					AssetID:   &prevIDs[idx].ID,
					ScriptKey: *scriptKey,
					OutPoint:  &prevIDs[idx].OutPoint,
				},
				Blob:          inputFileBuf.Bytes(),
				AssetSnapshot: &proof.AssetSnapshot{},
			}, nil,
		)
		require.NoError(t, err)
	}

	archive := proof.NewMockProofArchive()
	recordingCourier := &recordingProofCourier{Courier: courier}
	dispatch := &proof.MockProofCourierDispatcher{
		Courier: recordingCourier,
	}
	err := importOutputProofs(
		ctx, lnwire.ShortChannelID{}, []*proof.Proof{&outputProof},
		&url.URL{}, dispatch, chainBridge, archive,
		&archiveReceiveStaker{t: t, archive: archive},
	)
	require.NoError(t, err)
	require.Len(t, recordingCourier.received, len(inputProofs))
	for _, locator := range recordingCourier.received {
		require.NotNil(t, locator.GroupKey)
		require.True(
			t, locator.GroupKey.IsEqual(
				&mergedAsset.GroupKey.GroupPubKey,
			),
		)
	}

	outputOutPoint := outputProof.OutPoint()
	importedBlob, err := archive.FetchProof(ctx, proof.Locator{
		AssetID:   &prevIDs[0].ID,
		ScriptKey: *mergedAsset.ScriptKey.PubKey,
		OutPoint:  &outputOutPoint,
	})
	require.NoError(t, err)

	var importedFile proof.File
	require.NoError(t, importedFile.Decode(bytes.NewReader(importedBlob)))
	require.Equal(t, 2, importedFile.NumProofs())

	lineageInput, err := importedFile.ProofAt(0)
	require.NoError(t, err)
	require.Equal(t, prevIDs[0].OutPoint, lineageInput.OutPoint())
	require.Equal(
		t, prevIDs[0].ScriptKey,
		asset.ToSerialized(lineageInput.Asset.ScriptKey.PubKey),
	)

	importedOutput, err := importedFile.LastProof()
	require.NoError(t, err)
	require.Len(t, importedOutput.AdditionalInputs, 1)

	additionalInput, err := importedOutput.AdditionalInputs[0].LastProof()
	require.NoError(t, err)
	require.Equal(t, prevIDs[1].OutPoint, additionalInput.OutPoint())
	require.Equal(
		t, prevIDs[1].ScriptKey,
		asset.ToSerialized(additionalInput.Asset.ScriptKey.PubKey),
	)
}

// TestImportOutputProofsUsesConfirmedFundingTx ensures the fallback import
// validates funding inputs against the transaction identified by the short
// channel ID, not the peer-supplied transaction stored in the proof suffix.
func TestImportOutputProofsUsesConfirmedFundingTx(t *testing.T) {
	t.Parallel()

	outputProof, _ := fetchInputTestProof(t)
	confirmedTx := wire.NewMsgTx(2)
	confirmedTx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: test.RandOp(t),
	})
	confirmedTx.AddTxOut(&wire.TxOut{Value: 1_000})
	chainBridge := &importProofChainBridge{
		block: &wire.MsgBlock{
			Transactions: []*wire.MsgTx{confirmedTx},
		},
	}
	recordingCourier := &recordingProofCourier{
		Courier: proof.NewMockProofCourier(),
	}
	dispatch := &proof.MockProofCourierDispatcher{
		Courier: recordingCourier,
	}

	err := importOutputProofs(
		context.Background(), lnwire.ShortChannelID{},
		[]*proof.Proof{&outputProof}, &url.URL{}, dispatch,
		chainBridge, proof.NewMockProofArchive(),
		&archiveReceiveStaker{
			t: t, archive: proof.NewMockProofArchive(),
		},
	)
	require.ErrorContains(t, err, "does not spend input")
	require.Empty(t, recordingCourier.received)
}

// TestFetchInputProofFilesRejectsMalformed ensures malformed persisted funding
// proofs fail before any courier is created.
func TestFetchInputProofFilesRejectsMalformed(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		mutate    func(*proof.Proof, asset.PrevID)
		expectErr string
	}{
		{
			name: "peer supplied additional inputs",
			mutate: func(p *proof.Proof, _ asset.PrevID) {
				p.AdditionalInputs = []proof.File{{}}
			},
			expectErr: "carries additional inputs",
		},
		{
			name: "missing witnesses",
			mutate: func(p *proof.Proof, _ asset.PrevID) {
				p.Asset.PrevWitnesses = nil
			},
			expectErr: "missing previous witnesses",
		},
		{
			name: "too many witnesses",
			mutate: func(p *proof.Proof, prevID asset.PrevID) {
				numInputs := maxFundingInputProofs + 1
				p.Asset.PrevWitnesses = make(
					[]asset.Witness, numInputs,
				)
				for idx := range p.Asset.PrevWitnesses {
					witness := &p.Asset.PrevWitnesses[idx]
					witness.PrevID = &prevID
				}
			},
			expectErr: "too many funding input witnesses",
		},
		{
			name: "nil previous ID",
			mutate: func(p *proof.Proof, _ asset.PrevID) {
				p.Asset.PrevWitnesses = []asset.Witness{{}}
			},
			expectErr: "has no previous ID",
		},
		{
			name: "duplicate input",
			mutate: func(p *proof.Proof, prevID asset.PrevID) {
				p.Asset.PrevWitnesses = []asset.Witness{
					{PrevID: &prevID}, {PrevID: &prevID},
				}
			},
			expectErr: "duplicate funding input",
		},
		{
			name: "primary outpoint mismatch",
			mutate: func(p *proof.Proof, _ asset.PrevID) {
				p.PrevOut = test.RandOp(t)
			},
			expectErr: "does not match primary input",
		},
		{
			name: "unspent anchor input",
			mutate: func(p *proof.Proof, _ asset.PrevID) {
				p.AnchorTx.TxIn = nil
			},
			expectErr: "does not spend input",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			outputProof, prevID := fetchInputTestProof(t)
			testCase.mutate(&outputProof, prevID)

			_, err := fetchInputProofFiles(
				context.Background(), &outputProof,
				&url.URL{}, nil,
			)
			require.ErrorContains(t, err, testCase.expectErr)
		})
	}
}

// TestFetchInputProofFilesRejectsMismatchedProof ensures a courier cannot
// satisfy a locator with a proof file whose tip identifies another input.
func TestFetchInputProofFilesRejectsMismatchedProof(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	outputProof, prevID := fetchInputTestProof(t)

	wrongProof := randFundingProof(t)
	wrongFile, err := proof.NewFile(proof.V0, wrongProof)
	require.NoError(t, err)

	var wrongFileBuf bytes.Buffer
	require.NoError(t, wrongFile.Encode(&wrongFileBuf))

	courier := proof.NewMockProofCourier()
	err = courier.DeliverProof(
		ctx, proof.Recipient{}, &proof.AnnotatedProof{
			Locator: proof.Locator{
				AssetID:   &prevID.ID,
				ScriptKey: *outputProof.Asset.ScriptKey.PubKey,
				OutPoint:  &prevID.OutPoint,
			},
			Blob:          wrongFileBuf.Bytes(),
			AssetSnapshot: &proof.AssetSnapshot{},
		}, nil,
	)
	require.NoError(t, err)

	dispatch := &proof.MockProofCourierDispatcher{Courier: courier}
	_, err = fetchInputProofFiles(
		ctx, &outputProof, &url.URL{}, dispatch,
	)
	require.ErrorContains(t, err, "input proof mismatch")
}

// TestFetchInputProofFilesRejectsGroupMismatch ensures an untrusted courier
// cannot satisfy an input request with a history from another group namespace.
func TestFetchInputProofFilesRejectsGroupMismatch(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		mutate func(*proof.Proof, *proof.Proof)
	}{
		{
			name: "different group key",
			mutate: func(_ *proof.Proof, inputProof *proof.Proof) {
				otherProof := randFundingProof(t)
				inputProof.Asset.GroupKey =
					otherProof.Asset.GroupKey
			},
		},
		{
			name: "grouped request with ungrouped history",
			mutate: func(_ *proof.Proof, inputProof *proof.Proof) {
				inputProof.Asset.GroupKey = nil
			},
		},
		{
			name: "ungrouped request with grouped history",
			mutate: func(outputProof, _ *proof.Proof) {
				outputProof.Asset.GroupKey = nil
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			inputProof := randFundingProof(t)
			outputProof := randFundingProof(t)
			outputProof.Asset.GroupKey = inputProof.Asset.GroupKey

			prevID := asset.PrevID{
				OutPoint: inputProof.OutPoint(),
				ID:       inputProof.Asset.ID(),
				ScriptKey: asset.ToSerialized(
					inputProof.Asset.ScriptKey.PubKey,
				),
			}
			outputProof.Asset.PrevWitnesses = []asset.Witness{{
				PrevID: &prevID,
			}}
			outputProof.PrevOut = prevID.OutPoint
			outputProof.AdditionalInputs = nil
			outputProof.AnchorTx.TxIn = []*wire.TxIn{{
				PreviousOutPoint: prevID.OutPoint,
			}}

			testCase.mutate(&outputProof, &inputProof)

			inputFile, err := proof.NewFile(proof.V0, inputProof)
			require.NoError(t, err)
			var inputFileBuf bytes.Buffer
			require.NoError(t, inputFile.Encode(&inputFileBuf))

			inputScriptKey := inputProof.Asset.ScriptKey.PubKey
			courier := proof.NewMockProofCourier()
			err = courier.DeliverProof(
				context.Background(), proof.Recipient{},
				&proof.AnnotatedProof{
					Locator: proof.Locator{
						AssetID:   &prevID.ID,
						ScriptKey: *inputScriptKey,
						OutPoint:  &prevID.OutPoint,
					},
					Blob:          inputFileBuf.Bytes(),
					AssetSnapshot: &proof.AssetSnapshot{},
				}, nil,
			)
			require.NoError(t, err)

			dispatch := &proof.MockProofCourierDispatcher{
				Courier: courier,
			}
			_, err = fetchInputProofFiles(
				context.Background(), &outputProof, &url.URL{},
				dispatch,
			)
			require.ErrorContains(
				t, err, "input proof group mismatch",
			)
		})
	}
}

// TestAuxSweeperStop ensures that stopping the sweeper closes its quit
// channel, which is what aborts any in-flight funding proof import.
func TestAuxSweeperStop(t *testing.T) {
	t.Parallel()

	sweeper := NewAuxSweeper(&AuxSweeperCfg{})
	require.NoError(t, sweeper.Start())
	require.NoError(t, sweeper.Stop())

	select {
	case <-sweeper.quit:
	default:
		t.Fatal("quit channel still open after Stop")
	}

	// A second stop must be a no-op instead of a double close.
	require.NoError(t, sweeper.Stop())
}

// scriptKeyStore is an address book store that accepts script key imports
// and nothing else, which is all the resolution path asks of it.
type scriptKeyStore struct {
	address.Storage
}

func (s *scriptKeyStore) InsertScriptKey(context.Context, asset.ScriptKey,
	asset.ScriptKeyType) error {

	return nil
}

// recordingPorter records shipment requests. It knows no prior parcels, so
// every commitment transaction it is asked about gets imported.
type recordingPorter struct {
	tapfreighter.Porter

	shipped []tapfreighter.Parcel
}

func (p *recordingPorter) QueryParcels(context.Context,
	fn.Option[chainhash.Hash], bool) ([]*tapfreighter.OutboundParcel,
	error) {

	return nil, nil
}

func (p *recordingPorter) RequestShipment(
	parcel tapfreighter.Parcel) (*tapfreighter.OutboundParcel, error) {

	p.shipped = append(p.shipped, parcel)
	return nil, nil
}

// oneSidedChannel is an asset channel whose whole balance sits on one side:
// a single funding asset and a single commitment output carrying all of it.
// The funding input proof is served by the mock courier, so the sweeper's
// commitment import can run against it.
type oneSidedChannel struct {
	fundingProof proof.Proof
	fundingBlock wire.MsgBlock
	assetOutput  *cmsg.AssetOutput
	courier      *proof.MockProofCourier
}

func newOneSidedChannel(t *testing.T) *oneSidedChannel {
	t.Helper()

	ctx := context.Background()
	genesis := asset.RandGenesis(t, asset.Normal)

	// The funding input is a genesis output the courier can serve.
	inputTx := wire.NewMsgTx(2)
	inputTx.AddTxIn(&wire.TxIn{})
	inputTx.AddTxOut(&wire.TxOut{Value: 1_000})
	inputBlock := wire.MsgBlock{Transactions: []*wire.MsgTx{inputTx}}
	inputProof := proof.RandProof(
		t, genesis, test.RandPubKey(t), inputBlock, 0, 0,
	)
	prevID := asset.PrevID{
		OutPoint: inputProof.OutPoint(),
		ID:       inputProof.Asset.ID(),
		ScriptKey: asset.ToSerialized(
			inputProof.Asset.ScriptKey.PubKey,
		),
	}

	// The funding output spends that input in full. Funding assets never
	// carry time locks.
	fundingTx := wire.NewMsgTx(2)
	fundingTx.AddTxIn(&wire.TxIn{PreviousOutPoint: prevID.OutPoint})
	fundingTx.AddTxOut(&wire.TxOut{Value: 1_000})
	fundingBlock := wire.MsgBlock{Transactions: []*wire.MsgTx{fundingTx}}
	fundingProof := proof.RandProof(
		t, genesis, test.RandPubKey(t), fundingBlock, 0,
		FundingOutputIndex,
	)
	fundingProof.Asset.GroupKey = inputProof.Asset.GroupKey
	fundingProof.Asset.LockTime = 0
	fundingProof.Asset.RelativeLockTime = 0
	fundingProof.Asset.PrevWitnesses = []asset.Witness{{PrevID: &prevID}}
	fundingProof.PrevOut = prevID.OutPoint
	fundingProof.AdditionalInputs = nil

	// The commitment proof must speak of the asset as it now stands.
	fundingCommitment, err := commitment.FromAssets(
		nil, &fundingProof.Asset,
	)
	require.NoError(t, err)
	_, fundingCommitmentProof, err := fundingCommitment.Proof(
		fundingProof.Asset.TapCommitmentKey(),
		fundingProof.Asset.AssetCommitmentKey(),
	)
	require.NoError(t, err)
	fundingProof.InclusionProof.CommitmentProof.Proof =
		*fundingCommitmentProof

	inputFile, err := proof.NewFile(proof.V0, inputProof)
	require.NoError(t, err)
	var inputFileBuf bytes.Buffer
	require.NoError(t, inputFile.Encode(&inputFileBuf))

	courier := proof.NewMockProofCourier()
	err = courier.DeliverProof(
		ctx, proof.Recipient{}, &proof.AnnotatedProof{
			Locator: proof.Locator{
				AssetID:   &prevID.ID,
				ScriptKey: *inputProof.Asset.ScriptKey.PubKey,
				OutPoint:  &prevID.OutPoint,
			},
			Blob:          inputFileBuf.Bytes(),
			AssetSnapshot: &proof.AssetSnapshot{},
		}, nil,
	)
	require.NoError(t, err)

	// The commitment output moves the whole funding balance to a fresh
	// script key.
	outputProof := fundingProof
	outputProof.Asset = *fundingProof.Asset.Copy()
	outputProof.Asset.ScriptKey = asset.NewScriptKey(test.RandPubKey(t))

	return &oneSidedChannel{
		fundingProof: fundingProof,
		fundingBlock: fundingBlock,
		assetOutput: cmsg.NewAssetOutput(
			outputProof.Asset.ID(), outputProof.Asset.Amount,
			outputProof,
		),
		courier: courier,
	}
}

// TestResolveContractNoAssetOutputs ensures that resolving an output that
// carries no assets yields an empty resolution rather than an error, so lnd
// sweeps the plain BTC output and the force close completes. That is a
// commitment output whose side of the channel holds no assets, or a
// sat-only HTLC, which has no entry in the commitment's HTLC asset maps.
// The commitment transaction must still be imported and handed to the
// porter, so its transfer is recorded.
func TestResolveContractNoAssetOutputs(t *testing.T) {
	t.Parallel()

	// Each case places the whole asset balance on the side opposite to
	// the output being resolved. The HTLC cases resolve an HTLC index the
	// commitment knows no assets for.
	testCases := []struct {
		name        string
		witnessType input.WitnessType
		closeType   lnwallet.CloseType
		assetsLocal bool
		htlc        bool
	}{{
		name:        "local commit spend",
		witnessType: input.TaprootLocalCommitSpend,
		closeType:   lnwallet.LocalForceClose,
	}, {
		name:        "remote commit spend",
		witnessType: input.TaprootRemoteCommitSpend,
		closeType:   lnwallet.RemoteForceClose,
		assetsLocal: true,
	}, {
		name:        "commitment revoke",
		witnessType: input.TaprootCommitmentRevoke,
		closeType:   lnwallet.Breach,
	}, {
		name:        "remote htlc timeout",
		witnessType: input.TaprootHtlcOfferedRemoteTimeout,
		closeType:   lnwallet.RemoteForceClose,
		assetsLocal: true,
		htlc:        true,
	}, {
		name:        "local htlc timeout",
		witnessType: input.TaprootHtlcLocalOfferedTimeout,
		closeType:   lnwallet.LocalForceClose,
		htlc:        true,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			channel := newOneSidedChannel(t)
			assets := []*cmsg.AssetOutput{channel.assetOutput}
			var localAssets, remoteAssets []*cmsg.AssetOutput
			if tc.assetsLocal {
				localAssets = assets
			} else {
				remoteAssets = assets
			}
			commit := cmsg.NewCommitment(
				localAssets, remoteAssets, nil, nil,
				lnwallet.CommitAuxLeaves{}, false, false,
				false, cmsg.SigHashAll,
			)
			fundingProof := channel.fundingProof
			funding := cmsg.NewOpenChannel(
				[]*cmsg.AssetOutput{cmsg.NewAssetOutput(
					fundingProof.Asset.ID(),
					fundingProof.Asset.Amount, fundingProof,
				)}, 0, nil,
			)

			// The commitment transaction carries the asset output
			// first and the BTC-only to-local output second.
			keyRing := lndmock.RandCommitmentKeyRing(t)
			const csvDelay = 144
			toLocalTree, err := input.NewLocalCommitScriptTree(
				csvDelay, keyRing.ToLocalKey,
				keyRing.RevocationKey, input.NoneTapLeaf(),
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
				Value: 1_000,
				PkScript: test.ComputeTaprootScript(
					t, test.RandPubKey(t),
				),
			})
			commitTx.AddTxOut(&wire.TxOut{
				Value:    90_000,
				PkScript: toLocalScript,
			})

			porter := &recordingPorter{}
			proofArchive := proof.NewMockProofArchive()
			sweeper := NewAuxSweeper(&AuxSweeperCfg{
				AddrBook: address.NewBook(address.BookConfig{
					Store: &scriptKeyStore{},
				}),
				ChainParams:        address.RegressionNetTap,
				TxSender:           porter,
				DefaultCourierAddr: &url.URL{},
				ProofFetcher: &proof.MockProofCourierDispatcher{
					Courier: channel.courier,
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

			req := lnwallet.ResolutionReq{
				ChanPoint:           fundingProof.OutPoint(),
				CommitBlob:          lfn.Some(commit.Bytes()),
				FundingBlob:         lfn.Some(funding.Bytes()),
				Type:                tc.witnessType,
				CloseType:           tc.closeType,
				CommitTx:            commitTx,
				CommitTxBlockHeight: 100,
				KeyRing:             &keyRing,
				CsvDelay:            csvDelay,
			}
			if tc.htlc {
				req.HtlcID = lfn.Some(input.HtlcIndex(7))
				req.PayHash = lfn.Some([32]byte{1})
				req.CltvDelay = lfn.Some[uint32](500)
			}

			res := sweeper.resolveContract(req)
			require.NoError(t, res.Err())
			require.True(t, res.OkToSome().IsNone())

			// The commitment transaction was still handed to the
			// porter, anchored at its confirmation height.
			require.Len(t, porter.shipped, 1)
			shipped := porter.shipped[0]
			parcel, ok := shipped.(*tapfreighter.PreAnchoredParcel)
			require.True(t, ok)
			require.Equal(
				t, fn.Some[uint32](100), parcel.HeightHint(),
			)
		})
	}
}

// p2trScript returns a P2TR pkScript for a fresh random key.
func p2trScript(t *testing.T) []byte {
	t.Helper()

	pkScript, err := txscript.PayToTaprootScript(test.RandPubKey(t))
	require.NoError(t, err)

	return pkScript
}

// TestReanchorDirectSweeps asserts that direct sweep packets are pointed at
// the actual position of the asset output within the sweep transaction, which
// is located by pkScript rather than assumed to be the first output.
func TestReanchorDirectSweeps(t *testing.T) {
	t.Parallel()

	iKeyDesc, _ := test.RandKeyDesc(t)

	requiredScript := p2trScript(t)
	anchorScript := p2trScript(t)

	// The sweep transaction places a required output before the asset
	// output.
	sweepTx := wire.NewMsgTx(2)
	sweepTx.AddTxOut(&wire.TxOut{PkScript: requiredScript, Value: 1_000})
	sweepTx.AddTxOut(&wire.TxOut{PkScript: anchorScript, Value: 1_000})

	extraTxOut := sweep.SweepOutput{
		TxOut: wire.TxOut{
			PkScript: anchorScript,
			Value:    1_000,
		},
		InternalKey: lfn.Some(iKeyDesc),
	}

	directPkts := []*tappsbt.VPacket{{
		Outputs: []*tappsbt.VOutput{{}},
	}}

	err := reanchorDirectSweeps(directPkts, sweepTx, extraTxOut, 0)
	require.NoError(t, err)

	vOut := directPkts[0].Outputs[0]
	require.EqualValues(t, 1, vOut.AnchorOutputIndex)
	require.Equal(t, iKeyDesc.PubKey, vOut.AnchorOutputInternalKey)

	// An extra output whose pkScript doesn't appear in the transaction
	// must be rejected.
	missingTxOut := extraTxOut
	missingTxOut.TxOut.PkScript = p2trScript(t)
	err = reanchorDirectSweeps(directPkts, sweepTx, missingTxOut, 0)
	require.ErrorContains(t, err, "unable to find asset sweep output")

	// An extra output without an internal key must be rejected.
	noKeyTxOut := extraTxOut
	noKeyTxOut.InternalKey = lfn.None[keychain.KeyDescriptor]()
	err = reanchorDirectSweeps(directPkts, sweepTx, noKeyTxOut, 0)
	require.ErrorContains(t, err, "internal key not populated")
}

// secondLevelChanType is the channel type of an asset channel, and
// secondLevelCsvDelay the CSV delay of the second level HTLC outputs of its
// local commitment.
const (
	secondLevelChanType = channeldb.SingleFunderTweaklessBit |
		channeldb.AnchorOutputsBit | channeldb.ZeroHtlcTxFeeBit |
		channeldb.SimpleTaprootFeatureBit | channeldb.TapscriptRootBit

	secondLevelCsvDelay = 144
)

// secondLevelAnchor returns the allocation of the second level output of the
// asset HTLC with the given index on the commitment with the given key ring,
// along with the tapscript sibling its anchor output carries.
func secondLevelAnchor(t *testing.T, keyRing lnwallet.CommitmentKeyRing,
	htlcIdx uint64) (*tapsend.Allocation, *commitment.TapscriptPreimage) {

	t.Helper()

	allocs, err := createSecondLevelHtlcAllocations(
		secondLevelChanType, true, nil, 50_000, secondLevelCsvDelay,
		keyRing, fn.Some[uint32](3), fn.Some[uint32](500), htlcIdx,
		false,
	)
	require.NoError(t, err)
	require.Len(t, allocs, 1)

	nodes, err := asset.TapTreeNodesFromLeaves(allocs[0].NonAssetLeaves)
	require.NoError(t, err)
	sibling, err := commitment.NewPreimageFromTapscriptTreeNodes(*nodes)
	require.NoError(t, err)

	return allocs[0], sibling
}

// btcOnlySecondLevelTx returns the second level success transaction lnd
// creates for a BTC-only HTLC on the commitment with the given key ring. As
// such an HTLC has no aux leaves, its output is a plain one.
func btcOnlySecondLevelTx(t *testing.T,
	keyRing lnwallet.CommitmentKeyRing) *wire.MsgTx {

	t.Helper()

	successTx, err := lnwallet.CreateHtlcSuccessTx(
		secondLevelChanType, true, test.RandOp(t), 20_000,
		secondLevelCsvDelay, 0, keyRing.RevocationKey,
		keyRing.ToLocalKey, lfn.None[txscript.TapLeaf](), false,
	)
	require.NoError(t, err)

	return successTx
}

// TestSweepExclusionProofGen asserts that exclusion proofs are derived from
// the outputs of the actual sweep transaction: a BIP-86 proof for the change
// output wherever (and only if) it exists, a tapscript proof for each plain
// second level output that shares the script tree of an asset output, nothing
// for non-P2TR outputs, and an error for foreign P2TR outputs that can't be
// proven.
func TestSweepExclusionProofGen(t *testing.T) {
	t.Parallel()

	changeKeyDesc, _ := test.RandKeyDesc(t)
	changeScript, err := txscript.PayToTaprootScript(changeKeyDesc.PubKey)
	require.NoError(t, err)

	changeAddr := lnwallet.AddrWithKey{
		DeliveryAddress: lnwire.DeliveryAddress(changeScript),
		InternalKey:     lfn.Some(changeKeyDesc),
	}
	noKeyChangeAddr := lnwallet.AddrWithKey{
		DeliveryAddress: lnwire.DeliveryAddress(changeScript),
		InternalKey:     lfn.None[keychain.KeyDescriptor](),
	}

	assetScript := p2trScript(t)
	requiredScript := p2trScript(t)
	foreignScript := p2trScript(t)
	p2wpkhScript := append(
		[]byte{0x00, 0x14}, bytes.Repeat([]byte{0x01}, 20)...,
	)

	// The second level output of an asset HTLC carries the internal key
	// and tapscript sibling that the plain second level output of a
	// BTC-only HTLC on the same commitment commits to alone.
	keyRing := lnwallet.CommitmentKeyRing{
		RevocationKey: test.RandPubKey(t),
		ToLocalKey:    test.RandPubKey(t),
	}
	alloc, sibling := secondLevelAnchor(t, keyRing, 7)
	secondLevelPkts := []*tappsbt.VPacket{{
		Outputs: []*tappsbt.VOutput{{
			AnchorOutputInternalKey:      alloc.InternalKey,
			AnchorOutputTapscriptSibling: sibling,
		}},
	}}
	plainScript := btcOnlySecondLevelTx(t, keyRing).TxOut[0].PkScript

	// The plain second level output of another commitment doesn't share
	// the script tree.
	otherKeyRing := lnwallet.CommitmentKeyRing{
		RevocationKey: test.RandPubKey(t),
		ToLocalKey:    keyRing.ToLocalKey,
	}
	otherTx := btcOnlySecondLevelTx(t, otherKeyRing)
	otherPlainScript := otherTx.TxOut[0].PkScript

	testCases := []struct {
		name string

		outputs [][]byte

		// anchorOutputs is the set of output indexes that carry an
		// asset commitment.
		anchorOutputs map[uint32]bool

		// vPkts are the packets anchored in the sweep transaction.
		vPkts []*tappsbt.VPacket

		changeAddr lnwallet.AddrWithKey

		// expectedProofs is the set of output indexes we expect a
		// tapscript exclusion proof for.
		expectedProofs []uint32

		expectedErr string
	}{{
		name:           "asset plus change",
		outputs:        [][]byte{assetScript, changeScript},
		anchorOutputs:  map[uint32]bool{0: true},
		changeAddr:     changeAddr,
		expectedProofs: []uint32{1},
	}, {
		name: "required outputs precede asset and change",
		outputs: [][]byte{
			requiredScript, requiredScript, assetScript,
			changeScript,
		},
		anchorOutputs:  map[uint32]bool{0: true, 1: true, 2: true},
		changeAddr:     changeAddr,
		expectedProofs: []uint32{3},
	}, {
		name:           "dust change omitted",
		outputs:        [][]byte{assetScript},
		anchorOutputs:  map[uint32]bool{0: true},
		changeAddr:     changeAddr,
		expectedProofs: nil,
	}, {
		name:           "non-P2TR output skipped",
		outputs:        [][]byte{assetScript, p2wpkhScript},
		anchorOutputs:  map[uint32]bool{0: true},
		changeAddr:     changeAddr,
		expectedProofs: nil,
	}, {
		name:          "foreign P2TR output rejected",
		outputs:       [][]byte{assetScript, foreignScript},
		anchorOutputs: map[uint32]bool{0: true},
		changeAddr:    changeAddr,
		expectedErr:   "unknown P2TR output",
	}, {
		name:          "change internal key missing",
		outputs:       [][]byte{assetScript, changeScript},
		anchorOutputs: map[uint32]bool{0: true},
		changeAddr:    noKeyChangeAddr,
		expectedErr:   "change internal key not populated",
	}, {
		name: "plain second level outputs proven",
		outputs: [][]byte{
			plainScript, assetScript, plainScript, changeScript,
		},
		anchorOutputs:  map[uint32]bool{1: true},
		vPkts:          secondLevelPkts,
		changeAddr:     changeAddr,
		expectedProofs: []uint32{0, 2, 3},
	}, {
		name:          "plain output of other commitment rejected",
		outputs:       [][]byte{otherPlainScript, assetScript},
		anchorOutputs: map[uint32]bool{1: true},
		vPkts:         secondLevelPkts,
		changeAddr:    changeAddr,
		expectedErr:   "unknown P2TR output 0",
	}, {
		name:          "foreign P2TR output rejected with packets",
		outputs:       [][]byte{assetScript, foreignScript},
		anchorOutputs: map[uint32]bool{0: true},
		vPkts:         secondLevelPkts,
		changeAddr:    changeAddr,
		expectedErr:   "unknown P2TR output 1",
	}}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			sweepTx := wire.NewMsgTx(2)
			for _, pkScript := range testCase.outputs {
				sweepTx.AddTxOut(&wire.TxOut{
					PkScript: pkScript,
					Value:    1_000,
				})
			}

			gen := sweepExclusionProofGen(
				sweepTx, testCase.changeAddr, testCase.vPkts,
			)

			target := &proof.BaseProofParams{}
			err := gen(target, func(idx uint32) bool {
				return testCase.anchorOutputs[idx]
			})

			if testCase.expectedErr != "" {
				require.ErrorContains(
					t, err, testCase.expectedErr,
				)

				return
			}
			require.NoError(t, err)

			var proofIndexes []uint32
			for _, eProof := range target.ExclusionProofs {
				proofIndexes = append(
					proofIndexes, eProof.OutputIndex,
				)
				require.NotNil(t, eProof.TapscriptProof)

				outIdx := eProof.OutputIndex
				pkScript := sweepTx.TxOut[outIdx].PkScript
				if bytes.Equal(pkScript, changeScript) {
					require.Equal(
						t, changeKeyDesc.PubKey,
						eProof.InternalKey,
					)
					require.True(
						t, eProof.TapscriptProof.Bip86,
					)

					continue
				}

				// A plain second level output is proven by
				// the sibling leaf it shares with the asset
				// output.
				require.Equal(
					t, alloc.InternalKey,
					eProof.InternalKey,
				)
				require.Equal(
					t, sibling,
					eProof.TapscriptProof.TapPreimage1,
				)
				tapKey, err := eProof.DeriveByTapscriptProof()
				require.NoError(t, err)
				derived, err := txscript.PayToTaprootScript(
					tapKey,
				)
				require.NoError(t, err)
				require.Equal(t, pkScript, derived)
			}

			require.Equal(
				t, testCase.expectedProofs, proofIndexes,
			)
		})
	}
}

// heightChainBridge reports a fixed best height. The embedded interface
// supplies the methods registerAndBroadcastSweep doesn't use.
type heightChainBridge struct {
	tapnode.ChainBridge
}

func (heightChainBridge) CurrentHeight(context.Context) (uint32, error) {
	return 100, nil
}

// TestRegisterAndBroadcastSweepLayout asserts that when lnd places a required
// output ahead of the asset output, the direct sweep packet is anchored to the
// asset output's actual position, and its proof verifies against the final
// sweep transaction.
func TestRegisterAndBroadcastSweepLayout(t *testing.T) {
	t.Parallel()

	params := &address.RegressionNetTap

	// The direct sweep packet is provisionally anchored at index 0 and
	// carries no anchor internal key, as createSweepVpackets leaves it.
	sweepAsset := asset.RandAsset(t, asset.Normal)
	prevID := asset.PrevID{
		OutPoint:  test.RandOp(t),
		ID:        sweepAsset.ID(),
		ScriptKey: asset.ToSerialized(sweepAsset.ScriptKey.PubKey),
	}
	sweepAsset.PrevWitnesses = []asset.Witness{{PrevID: &prevID}}

	vPkt := &tappsbt.VPacket{
		Inputs: []*tappsbt.VInput{{
			PrevID: prevID,
			Anchor: tappsbt.Anchor{
				InternalKey: test.RandPubKey(t),
			},
		}},
		Outputs: []*tappsbt.VOutput{{
			Amount:       sweepAsset.Amount,
			AssetVersion: sweepAsset.Version,
			Type:         tappsbt.TypeSimple,
			Interactive:  true,
			Asset:        sweepAsset,
			ScriptKey:    sweepAsset.ScriptKey,
		}},
		ChainParams: params,
		Version:     tappsbt.V1,
	}
	vPkt.SetInputAsset(0, sweepAsset.Copy())

	var blob bytes.Buffer
	res := cmsg.NewContractResolution(
		[]*tappsbt.VPacket{vPkt}, nil,
		lfn.None[cmsg.TapscriptSigDesc](), true, true,
	)
	require.NoError(t, res.Encode(&blob))

	assetInput := input.MakeBaseInput(
		&prevID.OutPoint, input.TaprootLocalCommitSpend,
		&input.SignDescriptor{}, 0, nil,
		input.WithResolutionBlob(lfn.Some(blob.Bytes())),
	)

	// The asset output commits to the sweep packet, with the alt leaves of
	// an output we alone create, under a fresh internal key, as
	// DeriveSweepAddr derives it.
	iKeyDesc, _ := test.RandKeyDesc(t)
	commitSet := vPktsWithInput{
		vPkts:        []*tappsbt.VPacket{vPkt.Copy()},
		stxoFeatures: sweepOutputSTXOFeatures,
	}
	require.NoError(t, addAltLeaves([]vPktsWithInput{commitSet}))
	commitments, err := tapsend.CreateOutputCommitments(
		commitSet.vPkts, tapsend.WithNoSTXOProofs(),
	)
	require.NoError(t, err)
	assetScript, _, _, err := tapsend.AnchorOutputScript(
		iKeyDesc.PubKey, nil, commitments[0],
	)
	require.NoError(t, err)

	// A pre-signed second level HTLC input of a non-taproot channel
	// commits to a P2WSH required output.
	requiredTxOut := &wire.TxOut{
		PkScript: append([]byte{0x00, 0x20}, test.RandBytes(32)...),
		Value:    1_000,
	}
	htlcTx := wire.NewMsgTx(2)
	htlcTx.AddTxIn(&wire.TxIn{PreviousOutPoint: test.RandOp(t)})
	htlcTx.AddTxOut(requiredTxOut)
	requiredInput := input.MakeHtlcSecondLevelTimeoutAnchorInput(
		htlcTx, &input.SignDetails{}, 0,
	)

	changeKeyDesc, _ := test.RandKeyDesc(t)
	changeScript, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootKeyNoScript(changeKeyDesc.PubKey),
	)
	require.NoError(t, err)

	// lnd places the required output first, then the asset output, then
	// the change output.
	sweepTx := wire.NewMsgTx(2)
	sweepTx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: requiredInput.OutPoint(),
	})
	sweepTx.AddTxIn(&wire.TxIn{PreviousOutPoint: prevID.OutPoint})
	sweepTx.AddTxOut(requiredTxOut)
	sweepTx.AddTxOut(&wire.TxOut{
		PkScript: assetScript,
		Value:    int64(tapsend.DummyAmtSats),
	})
	sweepTx.AddTxOut(&wire.TxOut{PkScript: changeScript, Value: 10_000})

	req := &sweep.BumpRequest{
		Inputs: []input.Input{&requiredInput, &assetInput},
		DeliveryAddress: lnwallet.AddrWithKey{
			DeliveryAddress: changeScript,
			InternalKey:     lfn.Some(changeKeyDesc),
		},
		ExtraTxOut: lfn.Some(sweep.SweepOutput{
			TxOut:       *sweepTx.TxOut[1],
			IsExtra:     true,
			InternalKey: lfn.Some(iKeyDesc),
		}),
	}
	outpointToTxIndex := map[wire.OutPoint]int{
		requiredInput.OutPoint(): 0,
	}

	porter := &recordingPorter{}
	sweeper := NewAuxSweeper(&AuxSweeperCfg{
		ChainParams: *params,
		TxSender:    porter,
		ChainBridge: heightChainBridge{},
	})

	err = sweeper.registerAndBroadcastSweep(
		req, sweepTx, 1_000, outpointToTxIndex,
	)
	require.NoError(t, err)

	require.Len(t, porter.shipped, 1)
	parcel, ok := porter.shipped[0].(*tapfreighter.PreAnchoredParcel)
	require.True(t, ok)

	vPkts := parcel.VirtualPackets()
	require.Len(t, vPkts, 1)
	require.Len(t, vPkts[0].Outputs, 1)
	vOut := vPkts[0].Outputs[0]

	// The packet is anchored to the asset output under its internal key.
	require.EqualValues(t, 1, vOut.AnchorOutputIndex)
	require.Equal(t, iKeyDesc.PubKey, vOut.AnchorOutputInternalKey)

	// Its proof includes the asset in the asset output and proves
	// exclusion for the change output, the only other P2TR output.
	suffix := vOut.ProofSuffix
	require.NotNil(t, suffix)
	require.EqualValues(t, 1, suffix.InclusionProof.OutputIndex)
	require.Len(t, suffix.ExclusionProofs, 1)
	require.EqualValues(t, 2, suffix.ExclusionProofs[0].OutputIndex)

	_, err = suffix.VerifyProofs()
	require.NoError(t, err)
}

// TestRegisterAndBroadcastSweepPlainSecondLevel asserts that when lnd batches
// the plain second level output of a BTC-only HTLC ahead of the second level
// output of an asset HTLC of the same commitment, the plain output is proven
// by the script tree it shares with the asset output, and the proof of the
// asset output verifies against the final sweep transaction.
func TestRegisterAndBroadcastSweepPlainSecondLevel(t *testing.T) {
	t.Parallel()

	params := &address.RegressionNetTap

	keyRing := lnwallet.CommitmentKeyRing{
		RevocationKey: test.RandPubKey(t),
		ToLocalKey:    test.RandPubKey(t),
	}

	// The BTC-only HTLC is swept by lnd's pre-signed second level success
	// transaction, which commits to its plain output as a required one.
	btcOnlyTx := btcOnlySecondLevelTx(t, keyRing)
	btcOnlyInput := input.MakeHtlcSecondLevelSuccessTaprootInput(
		btcOnlyTx, &input.SignDetails{}, lntypes.Preimage{}, 0,
	)

	// The second level packet of the asset HTLC is anchored, at the index
	// of the HTLC output on the commitment, under the internal key and
	// tapscript sibling of its allocation.
	alloc, sibling := secondLevelAnchor(t, keyRing, 7)
	htlcAsset := asset.RandAsset(t, asset.Normal)
	prevID := asset.PrevID{
		OutPoint:  test.RandOp(t),
		ID:        htlcAsset.ID(),
		ScriptKey: asset.ToSerialized(htlcAsset.ScriptKey.PubKey),
	}
	htlcAsset.PrevWitnesses = []asset.Witness{{PrevID: &prevID}}

	vPkt := &tappsbt.VPacket{
		Inputs: []*tappsbt.VInput{{
			PrevID: prevID,
			Anchor: tappsbt.Anchor{
				InternalKey: test.RandPubKey(t),
			},
		}},
		Outputs: []*tappsbt.VOutput{{
			Amount:                       htlcAsset.Amount,
			AssetVersion:                 htlcAsset.Version,
			Type:                         tappsbt.TypeSimple,
			Interactive:                  true,
			AnchorOutputIndex:            alloc.OutputIndex,
			AnchorOutputInternalKey:      alloc.InternalKey,
			AnchorOutputTapscriptSibling: sibling,
			Asset:                        htlcAsset,
			ScriptKey:                    htlcAsset.ScriptKey,
		}},
		ChainParams: params,
		Version:     tappsbt.V1,
	}
	vPkt.SetInputAsset(0, htlcAsset.Copy())

	var blob bytes.Buffer
	res := cmsg.NewContractResolution(
		[]*tappsbt.VPacket{vPkt}, nil,
		lfn.None[cmsg.TapscriptSigDesc](), true, true,
	)
	require.NoError(t, res.Encode(&blob))

	// The asset second level output commits to the packet, with the alt
	// leaves of the commitment it belongs to, next to the sibling leaf.
	commitSet := vPktsWithInput{
		vPkts:        []*tappsbt.VPacket{vPkt.Copy()},
		stxoFeatures: STXOFeatures{STXO: true, Spender: true},
	}
	require.NoError(t, addAltLeaves([]vPktsWithInput{commitSet}))
	commitments, err := tapsend.CreateOutputCommitments(
		commitSet.vPkts, tapsend.WithNoSTXOProofs(),
	)
	require.NoError(t, err)
	assetScript, _, _, err := tapsend.AnchorOutputScript(
		alloc.InternalKey, sibling, commitments[alloc.OutputIndex],
	)
	require.NoError(t, err)

	assetTx := wire.NewMsgTx(2)
	assetTx.AddTxIn(&wire.TxIn{PreviousOutPoint: prevID.OutPoint})
	assetTx.AddTxOut(&wire.TxOut{PkScript: assetScript, Value: 1_000})
	assetInput := input.MakeHtlcSecondLevelTimeoutTaprootInput(
		assetTx, &input.SignDetails{}, 0,
		input.WithResolutionBlob(lfn.Some(blob.Bytes())),
	)

	changeKeyDesc, _ := test.RandKeyDesc(t)
	changeScript, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootKeyNoScript(changeKeyDesc.PubKey),
	)
	require.NoError(t, err)

	// lnd places the required outputs first, in input order, then the
	// change output.
	sweepTx := wire.NewMsgTx(2)
	sweepTx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: btcOnlyInput.OutPoint(),
	})
	sweepTx.AddTxIn(&wire.TxIn{PreviousOutPoint: assetInput.OutPoint()})
	sweepTx.AddTxOut(btcOnlyTx.TxOut[0])
	sweepTx.AddTxOut(assetTx.TxOut[0])
	sweepTx.AddTxOut(&wire.TxOut{PkScript: changeScript, Value: 10_000})

	req := &sweep.BumpRequest{
		Inputs: []input.Input{&btcOnlyInput, &assetInput},
		DeliveryAddress: lnwallet.AddrWithKey{
			DeliveryAddress: changeScript,
			InternalKey:     lfn.Some(changeKeyDesc),
		},
	}
	outpointToTxIndex := map[wire.OutPoint]int{
		btcOnlyInput.OutPoint(): 0,
		assetInput.OutPoint():   1,
	}

	porter := &recordingPorter{}
	sweeper := NewAuxSweeper(&AuxSweeperCfg{
		ChainParams: *params,
		TxSender:    porter,
		ChainBridge: heightChainBridge{},
	})

	err = sweeper.registerAndBroadcastSweep(
		req, sweepTx, 1_000, outpointToTxIndex,
	)
	require.NoError(t, err)

	require.Len(t, porter.shipped, 1)
	parcel, ok := porter.shipped[0].(*tapfreighter.PreAnchoredParcel)
	require.True(t, ok)

	vPkts := parcel.VirtualPackets()
	require.Len(t, vPkts, 1)
	require.Len(t, vPkts[0].Outputs, 1)
	vOut := vPkts[0].Outputs[0]
	require.EqualValues(t, 1, vOut.AnchorOutputIndex)

	// The proof includes the asset in its second level output, proves
	// exclusion for the plain second level output by the sibling leaf
	// alone, and for the change output as a BIP-86 one.
	suffix := vOut.ProofSuffix
	require.NotNil(t, suffix)
	require.EqualValues(t, 1, suffix.InclusionProof.OutputIndex)
	require.Len(t, suffix.ExclusionProofs, 2)

	plainProof := suffix.ExclusionProofs[0]
	require.EqualValues(t, 0, plainProof.OutputIndex)
	require.Equal(t, keyRing.RevocationKey, plainProof.InternalKey)
	require.NotNil(t, plainProof.TapscriptProof)
	require.Equal(t, sibling, plainProof.TapscriptProof.TapPreimage1)
	require.Nil(t, plainProof.TapscriptProof.TapPreimage2)

	changeProof := suffix.ExclusionProofs[1]
	require.EqualValues(t, 2, changeProof.OutputIndex)
	require.True(t, changeProof.TapscriptProof.Bip86)

	_, err = suffix.VerifyProofs()
	require.NoError(t, err)

	// The proof verifies the same way once encoded, as it is stored and
	// delivered.
	var suffixBuf bytes.Buffer
	require.NoError(t, suffix.Encode(&suffixBuf))
	var decoded proof.Proof
	require.NoError(t, decoded.Decode(&suffixBuf))
	_, err = decoded.VerifyProofs()
	require.NoError(t, err)
}

// TestImportCommitTxBtcOnlyHtlc is a regression test for
// https://github.com/lightninglabs/taproot-assets/issues/2393. A remote
// force close with a plain BTC-only HTLC in flight could not be imported:
// the exclusion proofs generated for the commitment only covered the
// balance and anchor outputs, so the plain HTLC output failed proof
// verification and the channel stayed in waiting close. The fix stashes
// the HTLC descriptors that lnd reports when it fetches the aux leaves of
// the commitment, and derives exclusion proofs for those outputs as well.
func TestImportCommitTxBtcOnlyHtlc(t *testing.T) {
	t.Parallel()

	keyRing := lndmock.RandCommitmentKeyRing(t)
	const csvDelay = 144

	// The anchor outputs of the commitment transaction.
	localAnchorTree, err := input.NewAnchorScriptTree(keyRing.ToLocalKey)
	require.NoError(t, err)
	localAnchorScript, err := txscript.PayToTaprootScript(
		localAnchorTree.TaprootKey,
	)
	require.NoError(t, err)

	remoteAnchorTree, err := input.NewAnchorScriptTree(
		keyRing.ToRemoteKey,
	)
	require.NoError(t, err)
	remoteAnchorScript, err := txscript.PayToTaprootScript(
		remoteAnchorTree.TaprootKey,
	)
	require.NoError(t, err)

	// The BTC-only HTLC output is a plain HTLC output that commits to no
	// assets, built exactly as it is when the commitment is created.
	var rHash [32]byte
	_, _ = rand.Read(rHash[:])
	const htlcTimeout = 800
	htlcTree, err := lnwallet.GenTaprootHtlcScript(
		false, lntypes.Remote, htlcTimeout, rHash, &keyRing,
		lfn.None[txscript.TapLeaf](),
	)
	require.NoError(t, err)
	htlcScript, err := txscript.PayToTaprootScript(htlcTree.TaprootKey)
	require.NoError(t, err)

	// The to-remote output carries the channel's assets.
	toRemoteTree, err := input.NewRemoteCommitScriptTree(
		keyRing.ToRemoteKey, input.NoneTapLeaf(),
	)
	require.NoError(t, err)

	transferAsset := asset.RandAsset(t, asset.Normal)
	transferAsset.PrevWitnesses[0].PrevID = &asset.PrevID{
		ID:        transferAsset.ID(),
		ScriptKey: asset.ToSerialized(transferAsset.ScriptKey.PubKey),
	}

	// buildCommitTx assembles the force-close commitment: the two
	// anchors, optionally the plain HTLC output at index 2, and the
	// asset carrying to-remote output last.
	buildCommitTx := func(withHtlc bool) *wire.MsgTx {
		assetCommitment, err := commitment.FromAssets(
			nil, transferAsset,
		)
		require.NoError(t, err)
		toRemoteScript, err := tapscript.PayToAddrScript(
			*toRemoteTree.InternalKey, nil, *assetCommitment,
		)
		require.NoError(t, err)

		commitTx := wire.NewMsgTx(2)
		commitTx.AddTxIn(&wire.TxIn{})
		commitTx.AddTxOut(&wire.TxOut{
			Value:    330,
			PkScript: localAnchorScript,
		})
		commitTx.AddTxOut(&wire.TxOut{
			Value:    330,
			PkScript: remoteAnchorScript,
		})
		if withHtlc {
			commitTx.AddTxOut(&wire.TxOut{
				Value:    5_000,
				PkScript: htlcScript,
			})
		}
		commitTx.AddTxOut(&wire.TxOut{
			Value:    90_000,
			PkScript: toRemoteScript,
		})

		return commitTx
	}

	// importCommitTxProof runs the exact sequence importCommitTx runs to
	// import a force-close commitment: derive the no-asset allocations,
	// then create the output commitments and the proof suffix with
	// exclusion proofs for those allocations.
	importCommitTxProof := func(commitTx *wire.MsgTx,
		stash *CommitHtlcStash) (*proof.Proof, []*tapsend.Allocation) {

		internalKey := toRemoteTree.InternalKey
		assetIdx := uint32(len(commitTx.TxOut) - 1)
		vPkt := &tappsbt.VPacket{
			Inputs: []*tappsbt.VInput{{
				PrevID: asset.PrevID{
					ID: transferAsset.ID(),
				},
			}},
			Outputs: []*tappsbt.VOutput{{
				Amount:       transferAsset.Amount,
				AssetVersion: transferAsset.Version,
				Type:         tappsbt.TypeSimple,
				Interactive:  true,
				Asset:        transferAsset,
				ScriptKey:    transferAsset.ScriptKey,

				AnchorOutputIndex:       assetIdx,
				AnchorOutputInternalKey: internalKey,
			}},
			ChainParams: &address.RegressionNetTap,
		}
		vPkt.SetInputAsset(0, transferAsset)

		req := lnwallet.ResolutionReq{
			CommitTx: commitTx,
			KeyRing:  &keyRing,
			CsvDelay: csvDelay,
		}
		vPackets := []*tappsbt.VPacket{vPkt}

		allocations, err := commitOutputAllocations(
			req, vPackets, stash,
		).Unpack()
		require.NoError(t, err)

		outCommitments, err := tapsend.CreateOutputCommitments(
			vPackets, tapsend.WithNoSTXOProofs(),
		)
		require.NoError(t, err)

		proofSuffix, err := tapsend.CreateProofSuffixCustom(
			commitTx, vPkt, outCommitments, 0, vPackets,
			tapsend.NonAssetExclusionProofs(allocations),
			proof.WithNoSTXOProofs(),
		)
		require.NoError(t, err)

		return proofSuffix, allocations
	}

	verify := func(proofSuffix *proof.Proof) error {
		_, err := proofSuffix.Verify(
			context.Background(), &proof.AssetSnapshot{
				Asset: transferAsset,
			}, proof.MockChainLookup, proof.MockVerifierCtx,
		)

		return err
	}

	commitTx := buildCommitTx(true)

	// Without the HTLC descriptors, the plain HTLC output at index 2
	// gets no exclusion proof, and the porter's pre-broadcast
	// verification rejects the commitment import exactly as reported in
	// the issue.
	t.Run("missing htlc data fails verification", func(t *testing.T) {
		proofSuffix, allocations := importCommitTxProof(
			commitTx, NewCommitHtlcStash(10),
		)

		covered := make(map[uint32]bool)
		for _, alloc := range allocations {
			covered[alloc.OutputIndex] = true
		}
		require.False(t, covered[2])

		err := verify(proofSuffix)
		require.ErrorIs(t, err, proof.ErrInvalidCommitmentProof)
		require.ErrorContains(t, err, "missing exclusion proofs")
	})

	// With the HTLC descriptors stashed, as the aux leaf store does when
	// lnd fetches the leaves of the commitment, the import produces a
	// full set of exclusion proofs and verification only fails on the
	// unsigned transfer witness, which is the last check.
	t.Run("stashed htlc data verifies", func(t *testing.T) {
		stash := NewCommitHtlcStash(10)
		StashCommitHtlcs(stash, channeldb.ChannelCommitment{
			CommitTx:   commitTx,
			CustomBlob: lfn.Some([]byte{1}),
			Htlcs: []channeldb.HTLC{{
				RHash:         rHash,
				RefundTimeout: htlcTimeout,
				Incoming:      false,
				HtlcIndex:     7,
			}},
		}, lntypes.Remote)

		proofSuffix, allocations := importCommitTxProof(
			commitTx, stash,
		)

		covered := make(map[uint32]bool)
		for _, alloc := range allocations {
			covered[alloc.OutputIndex] = true
		}
		require.True(t, covered[0])
		require.True(t, covered[1])
		require.True(t, covered[2])
		require.False(t, covered[3])

		err := verify(proofSuffix)
		require.ErrorIs(t, err, vm.Error{
			Kind: vm.ErrInvalidTransferWitness,
			Inner: txscript.Error{
				ErrorCode: txscript.ErrTaprootSigInvalid,
			},
		})
	})

	// A commitment without HTLC outputs verifies the same way, so the
	// plain HTLC exclusion proof is the only piece that was missing.
	t.Run("no htlc output verifies", func(t *testing.T) {
		proofSuffix, _ := importCommitTxProof(
			buildCommitTx(false), NewCommitHtlcStash(10),
		)

		err := verify(proofSuffix)
		require.ErrorIs(t, err, vm.Error{
			Kind: vm.ErrInvalidTransferWitness,
			Inner: txscript.Error{
				ErrorCode: txscript.ErrTaprootSigInvalid,
			},
		})
	})
}

// TestCommitHtlcStash tests the basic store, fetch, and eviction behavior
// of the commitment HTLC stash.
func TestCommitHtlcStash(t *testing.T) {
	t.Parallel()

	stash := NewCommitHtlcStash(2)

	tx1 := wire.NewMsgTx(2)
	tx1.AddTxIn(&wire.TxIn{})
	tx2 := wire.NewMsgTx(2)
	tx2.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 1}})
	tx3 := wire.NewMsgTx(2)
	tx3.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: 2}})

	htlcs := []channeldb.HTLC{{
		RHash:         [32]byte{1},
		RefundTimeout: 500,
		Incoming:      true,
		HtlcIndex:     3,
	}}
	blob := lfn.Some([]byte{1})

	// A nil stash is a no-op and safe to use.
	StashCommitHtlcs(nil, channeldb.ChannelCommitment{
		CommitTx: tx1, CustomBlob: blob, Htlcs: htlcs,
	}, lntypes.Remote)

	StashCommitHtlcs(stash, channeldb.ChannelCommitment{
		CommitTx: tx1, CustomBlob: blob, Htlcs: htlcs,
	}, lntypes.Remote)

	whoseCommit, fetched, ok := stash.Fetch(tx1.TxHash())
	require.True(t, ok)
	require.Equal(t, lntypes.Remote, whoseCommit)
	require.Len(t, fetched, 1)
	require.Equal(t, [32]byte{1}, fetched[0].RHash)
	require.EqualValues(t, 500, fetched[0].Timeout)
	require.True(t, fetched[0].Incoming)
	require.EqualValues(t, 3, fetched[0].Index)

	// Fetching an unknown commitment reports no entry.
	_, _, ok = stash.Fetch(tx2.TxHash())
	require.False(t, ok)

	// The oldest entry is evicted once the stash exceeds its capacity.
	StashCommitHtlcs(stash, channeldb.ChannelCommitment{
		CommitTx: tx2, CustomBlob: blob,
	}, lntypes.Local)
	StashCommitHtlcs(stash, channeldb.ChannelCommitment{
		CommitTx: tx3, CustomBlob: blob,
	}, lntypes.Local)

	_, _, ok = stash.Fetch(tx1.TxHash())
	require.False(t, ok)
	_, _, ok = stash.Fetch(tx2.TxHash())
	require.True(t, ok)
	_, _, ok = stash.Fetch(tx3.TxHash())
	require.True(t, ok)

	// A commitment without a transaction is not recorded.
	StashCommitHtlcs(stash, channeldb.ChannelCommitment{}, lntypes.Local)
	_, _, ok = stash.Fetch(tx2.TxHash())
	require.True(t, ok)
}

// TestCommitHtlcStashEviction tests that the commitment HTLC stash only
// records commitments that carry assets, evicts the least recently stashed
// entry first, and keeps pinned entries until they're released.
func TestCommitHtlcStashEviction(t *testing.T) {
	t.Parallel()

	txs := make([]*wire.MsgTx, 5)
	for i := range txs {
		txs[i] = wire.NewMsgTx(2)
		txs[i].AddTxIn(&wire.TxIn{
			PreviousOutPoint: wire.OutPoint{Index: uint32(i)},
		})
	}

	stashTx := func(stash *CommitHtlcStash, tx *wire.MsgTx) {
		StashCommitHtlcs(stash, channeldb.ChannelCommitment{
			CommitTx: tx, CustomBlob: lfn.Some([]byte{1}),
		}, lntypes.Local)
	}
	stashed := func(stash *CommitHtlcStash, tx *wire.MsgTx) bool {
		_, _, ok := stash.Fetch(tx.TxHash())
		return ok
	}

	t.Run("commitments without assets", func(t *testing.T) {
		stash := NewCommitHtlcStash(2)

		StashCommitHtlcs(stash, channeldb.ChannelCommitment{
			CommitTx: txs[0],
		}, lntypes.Local)
		require.False(t, stashed(stash, txs[0]))

		revocation := channeldb.NewRevocationLog(
			0, 1, txs[1].TxHash(), lfn.None[lnwire.MilliSatoshi](),
			lfn.None[lnwire.MilliSatoshi](), nil,
			lfn.None[[]byte](),
		)
		StashRevokedHtlcs(stash, &revocation)
		require.False(t, stashed(stash, txs[1]))

		revocation = channeldb.NewRevocationLog(
			0, 1, txs[1].TxHash(), lfn.None[lnwire.MilliSatoshi](),
			lfn.None[lnwire.MilliSatoshi](), nil,
			lfn.Some([]byte{1}),
		)
		StashRevokedHtlcs(stash, &revocation)
		require.True(t, stashed(stash, txs[1]))
	})

	t.Run("stashing again refreshes an entry", func(t *testing.T) {
		stash := NewCommitHtlcStash(2)

		stashTx(stash, txs[0])
		stashTx(stash, txs[1])
		stashTx(stash, txs[0])
		stashTx(stash, txs[2])

		require.True(t, stashed(stash, txs[0]))
		require.False(t, stashed(stash, txs[1]))
		require.True(t, stashed(stash, txs[2]))
	})

	t.Run("pinned entries are kept until released", func(t *testing.T) {
		stash := NewCommitHtlcStash(2)

		// An entry pinned before it is stashed is kept as well.
		stash.Pin(txs[0].TxHash())
		stashTx(stash, txs[0])
		stashTx(stash, txs[1])
		stash.Pin(txs[1].TxHash())

		// With both entries pinned, the stash holds them and the most
		// recent other entry.
		stashTx(stash, txs[2])
		stashTx(stash, txs[3])
		require.True(t, stashed(stash, txs[0]))
		require.True(t, stashed(stash, txs[1]))
		require.False(t, stashed(stash, txs[2]))
		require.True(t, stashed(stash, txs[3]))

		// Once released, an entry is evicted as usual.
		stash.Release(txs[0].TxHash())
		require.False(t, stashed(stash, txs[0]))
		require.True(t, stashed(stash, txs[1]))
		require.True(t, stashed(stash, txs[3]))

		stashTx(stash, txs[4])
		require.True(t, stashed(stash, txs[1]))
		require.False(t, stashed(stash, txs[3]))
		require.True(t, stashed(stash, txs[4]))
	})
}

// TestImportCommitTxHtlcVariants tests that plain HTLC outputs get proper
// exclusion proofs on commitment import for all HTLC directions and
// commitment owners, and for commitments with multiple plain HTLCs.
func TestImportCommitTxHtlcVariants(t *testing.T) {
	t.Parallel()

	keyRing := lndmock.RandCommitmentKeyRing(t)
	const csvDelay = 144

	localAnchorTree, err := input.NewAnchorScriptTree(keyRing.ToLocalKey)
	require.NoError(t, err)
	localAnchorScript, err := txscript.PayToTaprootScript(
		localAnchorTree.TaprootKey,
	)
	require.NoError(t, err)

	remoteAnchorTree, err := input.NewAnchorScriptTree(
		keyRing.ToRemoteKey,
	)
	require.NoError(t, err)
	remoteAnchorScript, err := txscript.PayToTaprootScript(
		remoteAnchorTree.TaprootKey,
	)
	require.NoError(t, err)

	toRemoteTree, err := input.NewRemoteCommitScriptTree(
		keyRing.ToRemoteKey, input.NoneTapLeaf(),
	)
	require.NoError(t, err)

	transferAsset := asset.RandAsset(t, asset.Normal)
	transferAsset.PrevWitnesses[0].PrevID = &asset.PrevID{
		ID:        transferAsset.ID(),
		ScriptKey: asset.ToSerialized(transferAsset.ScriptKey.PubKey),
	}

	// buildAndVerify builds a commitment with the two anchors first, one
	// output per given HTLC descriptor, and the asset output last. It
	// then runs the importCommitTx proof creation with the stashed HTLC
	// descriptors and verifies the resulting proof. Verification must
	// pass all proof checks and only fail on the unsigned transfer
	// witness, which is the last check.
	buildAndVerify := func(t *testing.T, whoseCommit lntypes.ChannelParty,
		htlcs []HtlcDescriptor) {

		assetCommitment, err := commitment.FromAssets(
			nil, transferAsset,
		)
		require.NoError(t, err)
		toRemoteScript, err := tapscript.PayToAddrScript(
			*toRemoteTree.InternalKey, nil, *assetCommitment,
		)
		require.NoError(t, err)

		commitTx := wire.NewMsgTx(2)
		commitTx.AddTxIn(&wire.TxIn{})
		commitTx.AddTxOut(&wire.TxOut{
			Value:    330,
			PkScript: localAnchorScript,
		})
		commitTx.AddTxOut(&wire.TxOut{
			Value:    330,
			PkScript: remoteAnchorScript,
		})

		dbHtlcs := make([]channeldb.HTLC, 0, len(htlcs))
		for idx, htlc := range htlcs {
			htlcTree, err := lnwallet.GenTaprootHtlcScript(
				htlc.Incoming, whoseCommit, htlc.Timeout,
				htlc.RHash, &keyRing,
				lfn.None[txscript.TapLeaf](),
			)
			require.NoError(t, err)
			htlcScript, err := txscript.PayToTaprootScript(
				htlcTree.TaprootKey,
			)
			require.NoError(t, err)

			commitTx.AddTxOut(&wire.TxOut{
				Value:    5_000,
				PkScript: htlcScript,
			})
			dbHtlcs = append(dbHtlcs, channeldb.HTLC{
				RHash:         htlc.RHash,
				RefundTimeout: htlc.Timeout,
				Incoming:      htlc.Incoming,
				HtlcIndex:     uint64(idx),
			})
		}
		commitTx.AddTxOut(&wire.TxOut{
			Value:    90_000,
			PkScript: toRemoteScript,
		})

		internalKey := toRemoteTree.InternalKey
		assetIdx := uint32(len(commitTx.TxOut) - 1)
		vPkt := &tappsbt.VPacket{
			Inputs: []*tappsbt.VInput{{
				PrevID: asset.PrevID{
					ID: transferAsset.ID(),
				},
			}},
			Outputs: []*tappsbt.VOutput{{
				Amount:       transferAsset.Amount,
				AssetVersion: transferAsset.Version,
				Type:         tappsbt.TypeSimple,
				Interactive:  true,
				Asset:        transferAsset,
				ScriptKey:    transferAsset.ScriptKey,

				AnchorOutputIndex:       assetIdx,
				AnchorOutputInternalKey: internalKey,
			}},
			ChainParams: &address.RegressionNetTap,
		}
		vPkt.SetInputAsset(0, transferAsset)

		stash := NewCommitHtlcStash(10)
		StashCommitHtlcs(stash, channeldb.ChannelCommitment{
			CommitTx:   commitTx,
			CustomBlob: lfn.Some([]byte{1}),
			Htlcs:      dbHtlcs,
		}, whoseCommit)

		req := lnwallet.ResolutionReq{
			CommitTx: commitTx,
			KeyRing:  &keyRing,
			CsvDelay: csvDelay,
		}
		vPackets := []*tappsbt.VPacket{vPkt}

		allocations, err := commitOutputAllocations(
			req, vPackets, stash,
		).Unpack()
		require.NoError(t, err)

		outCommitments, err := tapsend.CreateOutputCommitments(
			vPackets, tapsend.WithNoSTXOProofs(),
		)
		require.NoError(t, err)

		proofSuffix, err := tapsend.CreateProofSuffixCustom(
			commitTx, vPkt, outCommitments, 0, vPackets,
			tapsend.NonAssetExclusionProofs(allocations),
			proof.WithNoSTXOProofs(),
		)
		require.NoError(t, err)

		_, err = proofSuffix.Verify(
			context.Background(), &proof.AssetSnapshot{
				Asset: transferAsset,
			}, proof.MockChainLookup, proof.MockVerifierCtx,
		)
		require.ErrorIs(t, err, vm.Error{
			Kind: vm.ErrInvalidTransferWitness,
			Inner: txscript.Error{
				ErrorCode: txscript.ErrTaprootSigInvalid,
			},
		})
	}

	randHash := func() (h [32]byte) {
		_, _ = rand.Read(h[:])

		return h
	}
	dupHash := randHash()

	testCases := []struct {
		name        string
		whoseCommit lntypes.ChannelParty
		htlcs       []HtlcDescriptor
	}{{
		name:        "outgoing htlc on remote commitment",
		whoseCommit: lntypes.Remote,
		htlcs: []HtlcDescriptor{{
			RHash: randHash(), Timeout: 800,
		}},
	}, {
		name:        "incoming htlc on remote commitment",
		whoseCommit: lntypes.Remote,
		htlcs: []HtlcDescriptor{{
			RHash: randHash(), Timeout: 800, Incoming: true,
		}},
	}, {
		name:        "outgoing htlc on local commitment",
		whoseCommit: lntypes.Local,
		htlcs: []HtlcDescriptor{{
			RHash: randHash(), Timeout: 800,
		}},
	}, {
		name:        "incoming htlc on local commitment",
		whoseCommit: lntypes.Local,
		htlcs: []HtlcDescriptor{{
			RHash: randHash(), Timeout: 800, Incoming: true,
		}},
	}, {
		name:        "two htlcs in both directions",
		whoseCommit: lntypes.Remote,
		htlcs: []HtlcDescriptor{
			{RHash: randHash(), Timeout: 800},
			{RHash: randHash(), Timeout: 900, Incoming: true},
		},
	}, {
		// Two plain HTLCs with the same payment hash and timeout in
		// the same direction (e.g. MPP shards) produce identical
		// outputs on the commitment. Each must still get its own
		// exclusion proof.
		name:        "duplicate htlcs same payment hash",
		whoseCommit: lntypes.Remote,
		htlcs: []HtlcDescriptor{
			{RHash: dupHash, Timeout: 800},
			{RHash: dupHash, Timeout: 800},
		},
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			buildAndVerify(t, tc.whoseCommit, tc.htlcs)
		})
	}
}

// TestRevocationSweepDescSignVerify tests that the revocation sweep descriptor
// functions produce taproot output keys consistent with the signing key derived
// from the same base material. For each revocation type (offered, accepted,
// second-level), it performs a full sign+verify round-trip using the same
// routines used in production to create the scripts and derive the keys.
func TestRevocationSweepDescSignVerify(t *testing.T) {
	t.Parallel()

	// Generate base key material. In production, revokeBasePriv is our
	// revocation base point secret, and commitSecret is the per-commitment
	// secret revealed when the remote party broadcasts a revoked
	// commitment.
	revokeBasePriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	commitSecret, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	// Generate HTLC keys and delay key for the commitment keyring.
	localHtlcPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	remoteHtlcPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	toLocalPriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	// Derive the revocation public key using the standard LND routine.
	// This key becomes the internal key of all HTLC taproot outputs.
	revocationKey := input.DeriveRevocationPubkey(
		revokeBasePriv.PubKey(), commitSecret.PubKey(),
	)

	keyRing := &lnwallet.CommitmentKeyRing{
		RevocationKey: revocationKey,
		LocalHtlcKey:  localHtlcPriv.PubKey(),
		RemoteHtlcKey: remoteHtlcPriv.PubKey(),
		ToLocalKey:    toLocalPriv.PubKey(),
	}

	payHash := sha256.Sum256([]byte("test preimage"))
	htlcIndex := input.HtlcIndex(42)
	csvDelay := uint32(144)
	htlcExpiry := uint32(800_000)

	// Derive the signing private key that the LND signer computes when
	// processing a breach sweep:
	// 1. DeriveRevocationPrivKey (DoubleTweak): recovers the revocation
	//    private key from our base secret and the revealed commit secret.
	// 2. TweakPrivKey with HTLC index (SingleTweak): applies the
	//    asset-level HTLC index tweak.
	revocationPriv := input.DeriveRevocationPrivKey(
		revokeBasePriv, commitSecret,
	)

	tweakScalar := ScriptKeyTweakFromHtlcIndex(htlcIndex)
	var singleTweak [32]byte
	tweakScalar.PutBytesUnchecked(singleTweak[:])
	signingPriv := input.TweakPrivKey(revocationPriv, singleTweak[:])

	// Verify that the private key tweak path is consistent with the public
	// key tweak path. This confirms that TweakPrivKey + SingleTweak on the
	// private side produces the same result as TweakPubKeyWithTweak on the
	// public side.
	derivedInternalKey := input.TweakPubKeyWithTweak(
		revocationKey, singleTweak[:],
	)
	require.Equal(
		t, derivedInternalKey.SerializeCompressed(),
		signingPriv.PubKey().SerializeCompressed(),
		"private key tweak path should match public key tweak path",
	)

	testCases := []struct {
		name          string
		getSweepDescs func() lfn.Result[tapscriptSweepDescs]
	}{
		{
			name: "offered HTLC revocation",
			getSweepDescs: func() lfn.Result[tapscriptSweepDescs] {
				return htlcOfferedRevokeSweepDesc(
					keyRing, payHash[:], htlcExpiry,
					htlcIndex,
				)
			},
		},
		{
			name: "accepted HTLC revocation",
			getSweepDescs: func() lfn.Result[tapscriptSweepDescs] {
				return htlcAcceptedRevokeSweepDesc(
					keyRing, payHash[:], htlcIndex,
				)
			},
		},
		{
			name: "second-level HTLC revocation",
			getSweepDescs: func() lfn.Result[tapscriptSweepDescs] {
				return htlcSecondLevelRevokeSweepDesc(
					keyRing, csvDelay, htlcIndex,
				)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Get the sweep descriptor.
			descs := tc.getSweepDescs().UnwrapOrFail(t)
			desc := descs.firstLevel

			// Revocation sweeps use keyspend (no control block).
			require.Empty(t, desc.ctrlBlockBytes,
				"revocation sweep should use keyspend")

			// Verify the descriptor's internal key matches what
			// we derived from applying both tweaks to the base
			// keys on the public key side.
			tree := desc.scriptTree.Tree()
			require.Equal(
				t,
				derivedInternalKey.SerializeCompressed(),
				tree.InternalKey.SerializeCompressed(),
				"descriptor internal key should match "+
					"derived key",
			)

			// Apply the taproot tweak for keyspend signing.
			// This mirrors what RawTxInTaprootSignature does
			// internally.
			tapTweak := desc.scriptTree.TapTweak()
			taprootPriv := txscript.TweakTaprootPrivKey(
				*signingPriv, tapTweak,
			)

			// Sign a test message.
			testMsg := sha256.Sum256([]byte(tc.name))
			sig, err := schnorr.Sign(taprootPriv, testMsg[:])
			require.NoError(t, err)

			// Verify the signature against the taproot output
			// key from the descriptor. This is the key that the
			// UTXO is locked to on-chain.
			require.True(
				t, sig.Verify(testMsg[:], tree.TaprootKey),
				"signature should verify against taproot "+
					"output key",
			)
		})
	}

	// Finally, close the loop with the commitment-construction path:
	// the second-level revoke desc must reproduce the exact asset-level
	// script key that createSecondLevelHtlcAllocations committed to when
	// the second-level transaction was originally constructed. Otherwise
	// the sweep desc would sign for a key that never appeared on the
	// revoked commitment.
	t.Run("second-level desc matches allocation script key",
		func(t *testing.T) {
			chanType := channeldb.SimpleTaprootFeatureBit |
				channeldb.AnchorOutputsBit |
				channeldb.ZeroHtlcTxFeeBit |
				channeldb.SingleFunderTweaklessBit |
				channeldb.TapscriptRootBit

			allocs, err := createSecondLevelHtlcAllocations(
				chanType, true, nil, 1200, csvDelay, *keyRing,
				fn.None[uint32](), fn.None[uint32](),
				htlcIndex, true,
			)
			require.NoError(t, err)
			require.NotEmpty(t, allocs)

			allocScriptKey, err := allocs[0].GenScriptKey(
				asset.ID{},
			)
			require.NoError(t, err)

			descs := htlcSecondLevelRevokeSweepDesc(
				keyRing, csvDelay, htlcIndex,
			).UnwrapOrFail(t)
			tree := descs.firstLevel.scriptTree.Tree()

			// Compare x-only: the two paths may normalize the
			// key's Y parity differently, which is irrelevant
			// for taproot outputs.
			require.Equal(
				t,
				schnorr.SerializePubKey(allocScriptKey.PubKey),
				schnorr.SerializePubKey(tree.TaprootKey),
				"revoke sweep desc must sign for the script "+
					"key committed at commitment "+
					"construction",
			)
		})
}

// TestApplySignDescTweakRoundTrip closes the loop between the sweeper's PSBT
// encoding and the wallet signer's decoding: applySignDescToVIn packs the
// revocation (double) and HTLC index (single) tweaks as PSBT unknowns on the
// virtual input, and lnd's wallet signer re-derives the signing key from
// those unknowns in the order they appear. This test re-derives the private
// key exactly like the signer does and asserts it matches both the manual
// derivation chain and the public key applySignDescToVIn reports.
func TestApplySignDescTweakRoundTrip(t *testing.T) {
	t.Parallel()

	revokeBasePriv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	commitSecret, err := btcec.NewPrivateKey()
	require.NoError(t, err)

	revocationKey := input.DeriveRevocationPubkey(
		revokeBasePriv.PubKey(), commitSecret.PubKey(),
	)

	htlcIndex := input.HtlcIndex(42)
	tweakScalar := ScriptKeyTweakFromHtlcIndex(htlcIndex)
	var singleTweak [32]byte
	tweakScalar.PutBytesUnchecked(singleTweak[:])

	// The manual derivation chain, mirroring what the breach sweep needs:
	// base -> DoubleTweak (revocation) -> SingleTweak (HTLC index).
	expectedPriv := input.TweakPrivKey(
		input.DeriveRevocationPrivKey(revokeBasePriv, commitSecret),
		singleTweak[:],
	)

	signDesc := input.SignDescriptor{
		KeyDesc: keychain.KeyDescriptor{
			PubKey: revokeBasePriv.PubKey(),
		},
		SingleTweak: singleTweak[:],
		DoubleTweak: commitSecret,
	}

	vIn := &tappsbt.VInput{}
	signingKey, leaf := applySignDescToVIn(
		signDesc, vIn, testChainParams, nil, true,
	)

	// Breach key spends carry no leaf script.
	require.Empty(t, leaf.Script)

	// The reported signing key must equal the tweaked revocation key.
	expectedPub := input.TweakPubKeyWithTweak(
		revocationKey, singleTweak[:],
	)
	require.Equal(
		t, expectedPub.SerializeCompressed(),
		signingKey.SerializeCompressed(),
	)

	// Drive the actual consumer used on tapd's own signing path:
	// tapsend.AddKeyTweaks reads the unknowns back into a sign
	// descriptor before SignOutputRaw. Both tweaks must survive the
	// round trip.
	var spendDesc asset.SignDescriptor
	tapsend.AddKeyTweaks(vIn.Unknowns, &spendDesc)
	require.Equal(t, singleTweak[:], spendDesc.SingleTweak)
	require.NotNil(t, spendDesc.DoubleTweak)
	require.Equal(
		t, commitSecret.Serialize(),
		spendDesc.DoubleTweak.Serialize(),
	)

	// lnd's direct signer (lnwallet/btcwallet/signer.go,
	// maybeTweakPrivKey) derives from the SignDescriptor fields: double
	// (revocation) tweak first, then single (HTLC index).
	signerPriv := input.TweakPrivKey(
		input.DeriveRevocationPrivKey(
			revokeBasePriv, spendDesc.DoubleTweak,
		),
		spendDesc.SingleTweak,
	)
	require.Equal(
		t, expectedPriv.PubKey().SerializeCompressed(),
		signerPriv.PubKey().SerializeCompressed(),
	)

	// lnd's remote-signer path (lnwallet/btcwallet/psbt.go,
	// maybeTweakPrivKeyPsbt) collects the tweaks from the PSBT unknowns
	// and applies them combined in the same double-then-single order,
	// regardless of the order the unknowns appear in. Replicate that
	// derivation for both orderings of the unknowns to pin the
	// order-independence this comment block relies on.
	psbtDerive := func(unknowns []*psbt.Unknown) *btcec.PrivateKey {
		var single, double []byte
		for _, unknown := range unknowns {
			if bytes.Equal(
				unknown.Key,
				btcwallet.PsbtKeyTypeInputSignatureTweakSingle,
			) {

				single = unknown.Value
			}
			if bytes.Equal(
				unknown.Key,
				btcwallet.PsbtKeyTypeInputSignatureTweakDouble,
			) {

				double = unknown.Value
			}
		}
		require.NotNil(t, single)
		require.NotNil(t, double)

		doubleTweak, _ := btcec.PrivKeyFromBytes(double)
		return input.TweakPrivKey(
			input.DeriveRevocationPrivKey(
				revokeBasePriv, doubleTweak,
			),
			single,
		)
	}

	psbtPriv := psbtDerive(vIn.Unknowns)

	reversed := make([]*psbt.Unknown, len(vIn.Unknowns))
	copy(reversed, vIn.Unknowns)
	slices.Reverse(reversed)
	psbtPrivReversed := psbtDerive(reversed)

	// All derivation paths must land on the same key, which is the
	// public key the sweeper verifies against.
	require.Equal(
		t, expectedPriv.PubKey().SerializeCompressed(),
		psbtPriv.PubKey().SerializeCompressed(),
	)
	require.Equal(
		t, psbtPriv.PubKey().SerializeCompressed(),
		psbtPrivReversed.PubKey().SerializeCompressed(),
	)
	require.Equal(
		t, signingKey.SerializeCompressed(),
		psbtPriv.PubKey().SerializeCompressed(),
	)
}
