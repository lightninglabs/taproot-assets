package tapcustody

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapreorg"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/stretchr/testify/require"
)

// TestVerifyReceiveOutput makes sure a receive is refused when its anchor
// output commits to more than its proofs disclose.
func TestVerifyReceiveOutput(t *testing.T) {
	t.Parallel()

	newAltLeaf := func() asset.AltLeaf[asset.Asset] {
		leaf, err := asset.NewAltLeaf(
			asset.NewScriptKey(test.RandPubKey(t)), asset.ScriptV0,
		)
		require.NoError(t, err)
		return leaf
	}

	var (
		paid      = asset.RandAsset(t, asset.Normal)
		tranche   = asset.RandAsset(t, asset.Normal)
		hidden    = asset.RandAsset(t, asset.Normal)
		leafA     = newAltLeaf()
		leafB     = newAltLeaf()
		leafOther = newAltLeaf()
		altLeaves = []asset.AltLeaf[asset.Asset]{leafA, leafB}
		altRev    = []asset.AltLeaf[asset.Asset]{leafB, leafA}
		altDiff   = []asset.AltLeaf[asset.Asset]{leafA, leafOther}
		version   = commitment.TapCommitmentV2
	)

	sibling, err := commitment.NewPreimageFromLeaf(
		txscript.NewBaseTapLeaf([]byte{txscript.OP_TRUE}),
	)
	require.NoError(t, err)

	testCases := []struct {
		name      string
		committed []*asset.Asset
		altLeaves []asset.AltLeaf[asset.Asset]
		disclosed []*asset.Asset
		proofAlts [][]asset.AltLeaf[asset.Asset]
		sibling   *commitment.TapscriptPreimage
		err       error
	}{{
		name:      "disclosed asset",
		committed: []*asset.Asset{paid},
		disclosed: []*asset.Asset{paid},
	}, {
		name:      "disclosed assets",
		committed: []*asset.Asset{paid, tranche},
		disclosed: []*asset.Asset{paid, tranche},
	}, {
		name:      "disclosed alt leaves",
		committed: []*asset.Asset{paid},
		altLeaves: altLeaves,
		disclosed: []*asset.Asset{paid},
		proofAlts: [][]asset.AltLeaf[asset.Asset]{altLeaves},
	}, {
		name:      "disclosed assets with reordered alt leaves",
		committed: []*asset.Asset{paid, tranche},
		altLeaves: altLeaves,
		disclosed: []*asset.Asset{paid, tranche},
		proofAlts: [][]asset.AltLeaf[asset.Asset]{altLeaves, altRev},
	}, {
		name:      "tapscript sibling",
		committed: []*asset.Asset{paid},
		disclosed: []*asset.Asset{paid},
		sibling:   sibling,
	}, {
		name:      "undisclosed asset",
		committed: []*asset.Asset{paid, hidden},
		disclosed: []*asset.Asset{paid},
		err:       ErrUndisclosedAssets,
	}, {
		name:      "undisclosed alt leaves",
		committed: []*asset.Asset{paid},
		altLeaves: altLeaves,
		disclosed: []*asset.Asset{paid},
		err:       ErrUndisclosedAssets,
	}, {
		name:      "second proof drops alt leaves",
		committed: []*asset.Asset{paid, tranche},
		altLeaves: altLeaves,
		disclosed: []*asset.Asset{paid, tranche},
		proofAlts: [][]asset.AltLeaf[asset.Asset]{altLeaves, nil},
		err:       ErrUndisclosedAssets,
	}, {
		name:      "first proof drops alt leaves",
		committed: []*asset.Asset{paid, tranche},
		altLeaves: altLeaves,
		disclosed: []*asset.Asset{paid, tranche},
		proofAlts: [][]asset.AltLeaf[asset.Asset]{nil, altLeaves},
		err:       ErrUndisclosedAssets,
	}, {
		name:      "second proof alters alt leaves",
		committed: []*asset.Asset{paid, tranche},
		altLeaves: altLeaves,
		disclosed: []*asset.Asset{paid, tranche},
		proofAlts: [][]asset.AltLeaf[asset.Asset]{altLeaves, altDiff},
		err:       ErrUndisclosedAssets,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tapCommitment, err := commitment.FromAssets(
				&version, tc.committed...,
			)
			require.NoError(t, err)
			require.NoError(
				t, tapCommitment.MergeAltLeaves(tc.altLeaves),
			)

			var siblingHash *chainhash.Hash
			if tc.sibling != nil {
				siblingHash, err = tc.sibling.TapHash()
				require.NoError(t, err)
			}

			addr := &address.Tap{
				Version:          address.V2,
				InternalKey:      *test.RandPubKey(t),
				TapscriptSibling: tc.sibling,
			}
			root := tapCommitment.TapscriptRoot(siblingHash)
			pkScript, err := txscript.PayToTaprootScript(
				txscript.ComputeTaprootOutputKey(
					&addr.InternalKey, root[:],
				),
			)
			require.NoError(t, err)

			anchorTx := wire.NewMsgTx(2)
			anchorTx.AddTxIn(&wire.TxIn{
				PreviousOutPoint: wire.OutPoint{
					Hash: test.RandHash(),
				},
			})
			anchorTx.AddTxOut(&wire.TxOut{
				Value:    1_000,
				PkScript: pkScript,
			})
			op := wire.OutPoint{Hash: anchorTx.TxHash()}

			var proofs []*proof.AnnotatedProof
			for idx, a := range tc.disclosed {
				_, assetProof, err := tapCommitment.Proof(
					a.TapCommitmentKey(),
					a.AssetCommitmentKey(),
				)
				require.NoError(t, err)

				var proofAlt []asset.AltLeaf[asset.Asset]
				if idx < len(tc.proofAlts) {
					proofAlt = tc.proofAlts[idx]
				}

				inclusion := proof.TaprootProof{
					InternalKey: &addr.InternalKey,
					CommitmentProof: &proof.CommitmentProof{
						Proof: *assetProof,
					},
				}
				p := proof.Proof{
					AnchorTx:       *anchorTx,
					Asset:          *a,
					InclusionProof: inclusion,
					AltLeaves:      proofAlt,
				}

				var buf bytes.Buffer
				require.NoError(t, p.Encode(&buf))

				proofs = append(proofs, &proof.AnnotatedProof{
					Blob: buf.Bytes(),
				})
			}

			err = verifyReceiveOutput(addr, op, proofs)
			if tc.err == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.err)
		})
	}
}

// TestVerifyReceiveOutputMissingScriptKey makes sure a proof whose decoded
// asset omits the script-key TLV is rejected with an error instead of panicking
// during commitment construction.
func TestVerifyReceiveOutputMissingScriptKey(t *testing.T) {
	t.Parallel()

	paid := asset.RandAsset(t, asset.Normal)
	version := commitment.TapCommitmentV2
	tapCommitment, err := commitment.FromAssets(&version, paid)
	require.NoError(t, err)

	addr := &address.Tap{
		Version:     address.V2,
		InternalKey: *test.RandPubKey(t),
	}
	root := tapCommitment.TapscriptRoot(nil)
	pkScript, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootOutputKey(&addr.InternalKey, root[:]),
	)
	require.NoError(t, err)

	anchorTx := wire.NewMsgTx(2)
	anchorTx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: wire.OutPoint{
			Hash: test.RandHash(),
		},
	})
	anchorTx.AddTxOut(&wire.TxOut{
		Value:    1_000,
		PkScript: pkScript,
	})
	op := wire.OutPoint{Hash: anchorTx.TxHash()}

	_, assetProof, err := tapCommitment.Proof(
		paid.TapCommitmentKey(), paid.AssetCommitmentKey(),
	)
	require.NoError(t, err)

	inclusion := proof.TaprootProof{
		InternalKey: &addr.InternalKey,
		CommitmentProof: &proof.CommitmentProof{
			Proof: *assetProof,
		},
	}

	// Encode an asset TLV payload without the script-key record so
	// AsSingleProof succeeds with a nil ScriptKey.PubKey.
	var assetBuf bytes.Buffer
	assetStream, err := tlv.NewStream(
		asset.NewLeafVersionRecord(&paid.Version),
		asset.NewLeafGenesisRecord(&paid.Genesis),
		asset.NewLeafTypeRecord(&paid.Type),
		asset.NewLeafAmountRecord(&paid.Amount),
		asset.NewLeafScriptVersionRecord(&paid.ScriptVersion),
	)
	require.NoError(t, err)
	require.NoError(t, assetStream.Encode(&assetBuf))

	assetBytes := assetBuf.Bytes()
	assetRecord := tlv.MakePrimitiveRecord(proof.AssetLeafType, &assetBytes)

	var proofBuf bytes.Buffer
	_, err = proofBuf.Write(proof.PrefixMagicBytes[:])
	require.NoError(t, err)

	proofStream, err := tlv.NewStream(
		proof.AnchorTxRecord(anchorTx),
		assetRecord,
		proof.InclusionProofRecord(&inclusion),
	)
	require.NoError(t, err)
	require.NoError(t, proofStream.Encode(&proofBuf))

	blob := proof.Blob(proofBuf.Bytes())
	decoded, err := blob.AsSingleProof()
	require.NoError(t, err)
	require.Nil(t, decoded.Asset.ScriptKey.PubKey)

	err = verifyReceiveOutput(addr, op, []*proof.AnnotatedProof{{
		Blob: blob,
	}})
	require.ErrorContains(t, err, "script key is missing")
}

// secondFailsVerifier accepts the first file it verifies like stubVerifier and
// rejects every later one. It stands in for a receive whose second proof
// discloses its leaf at the tip but has a history that fails verification.
type secondFailsVerifier struct {
	calls atomic.Int32
}

func (v *secondFailsVerifier) Verify(ctx context.Context, r io.Reader,
	vCtx proof.VerifierCtx, opts ...proof.VerifyOption) (
	*proof.AssetSnapshot, error) {

	if v.calls.Add(1) > 1 {
		return nil, fmt.Errorf("invalid proof history")
	}

	return stubVerifier{}.Verify(ctx, r, vCtx, opts...)
}

// TestReceiveProofsVerifiesAllBeforeImport makes sure a receive whose second
// proof fails verification imports none of its proofs, so no asset is taken
// into custody in an output that commits to an asset we hold no valid proof
// for.
func TestReceiveProofsVerifiesAllBeforeImport(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	version := commitment.TapCommitmentV2

	// Both assets belong to the group of a V2 address and carry the script
	// keys the address derives for them, so the receive passes the checks
	// against its fragment and only full verification refuses it.
	addr := &address.Tap{
		Version:          address.V2,
		GroupKey:         test.RandPubKey(t),
		ScriptKey:        *test.RandPubKey(t),
		InternalKey:      *test.RandPubKey(t),
		ProofCourierAddr: url.URL{Scheme: "mock", Host: "x"},
	}

	newAsset := func() *asset.Asset {
		a := asset.RandAsset(t, asset.Normal)
		a.GroupKey = &asset.GroupKey{GroupPubKey: *addr.GroupKey}
		a.PrevWitnesses = []asset.Witness{{PrevID: &asset.PrevID{}}}

		scriptKey, err := asset.DeriveUniqueScriptKey(
			addr.ScriptKey, a.ID(),
			asset.ScriptKeyDerivationUniquePedersen,
		)
		require.NoError(t, err)
		a.ScriptKey = scriptKey

		return a
	}
	assets := []*asset.Asset{newAsset(), newAsset()}

	tapCommitment, err := commitment.FromAssets(&version, assets...)
	require.NoError(t, err)
	root := tapCommitment.TapscriptRoot(nil)
	pkScript, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootOutputKey(&addr.InternalKey, root[:]),
	)
	require.NoError(t, err)

	anchorTx := wire.NewMsgTx(2)
	anchorTx.AddTxIn(wire.NewTxIn(&wire.OutPoint{}, nil, nil))
	anchorTx.AddTxOut(&wire.TxOut{Value: 1_000, PkScript: pkScript})
	op := wire.OutPoint{Hash: anchorTx.TxHash()}

	courier := proof.NewMockProofCourier()
	outputs := make(map[asset.ID]address.AssetOutput)
	locators := make([]proof.Locator, 0, len(assets))
	for _, a := range assets {
		_, assetProof, err := tapCommitment.Proof(
			a.TapCommitmentKey(), a.AssetCommitmentKey(),
		)
		require.NoError(t, err)

		p := proof.Proof{
			BlockHeader: wire.BlockHeader{
				Version:    1,
				MerkleRoot: chainhash.Hash{0xaa, 0xbb},
			},
			BlockHeight: 700,
			AnchorTx:    *anchorTx,
			Asset:       *a,
			InclusionProof: proof.TaprootProof{
				InternalKey: &addr.InternalKey,
				CommitmentProof: &proof.CommitmentProof{
					Proof: *assetProof,
				},
			},
		}
		f, err := proof.NewFile(proof.V0, p)
		require.NoError(t, err)

		var buf bytes.Buffer
		require.NoError(t, f.Encode(&buf))

		loc := proof.Locator{
			AssetID:   fn.Ptr(a.ID()),
			ScriptKey: *a.ScriptKey.PubKey,
			OutPoint:  &op,
		}
		locators = append(locators, loc)
		require.NoError(t, courier.DeliverProof(
			ctx, proof.Recipient{}, &proof.AnnotatedProof{
				Locator:       loc,
				Blob:          buf.Bytes(),
				AssetSnapshot: &proof.AssetSnapshot{},
			}, nil,
		))
		outputs[a.ID()] = address.AssetOutput{
			Amount:    a.Amount,
			ScriptKey: a.ScriptKey,
		}
	}

	archive, err := proof.NewFileArchiver(t.TempDir())
	require.NoError(t, err)
	registrar := tapreorg.NewMockRegistrar()
	registrar.SetBestHeight(705)
	c := NewCustodian(&Config{
		ProofArchive:       archive,
		AnchoringWatcher:   registrar,
		AnchoringLog:       &archiveStakingLog{archive: archive},
		AnchoringThreshold: 6,
		ProofVerifier:      &secondFailsVerifier{},
		ProofCourierDispatcher: &proof.MockProofCourierDispatcher{
			Courier: courier,
		},
	})
	t.Cleanup(c.proofSubscription.Stop)

	// Drain the subscription channel so an import never blocks.
	go func() {
		for range c.proofSubscription.NewItemCreated.ChanOut() {
		}
	}()

	err = c.receiveProofs(
		&address.AddrWithKeyInfo{Tap: addr}, op, outputs, 700,
	)
	require.ErrorContains(t, err, "invalid proof history")

	// The receive was refused, so none of its assets may be in custody.
	for _, loc := range locators {
		has, err := archive.HasProof(ctx, loc)
		require.NoError(t, err)
		require.False(t, has)
	}
}

// TestCheckProofOutputs makes sure the proofs of a V2 receive must match its
// outputs one to one, by asset, script key and amount.
func TestCheckProofOutputs(t *testing.T) {
	t.Parallel()

	version := commitment.TapCommitmentV2
	addr := &address.Tap{
		Version:     address.V2,
		GroupKey:    test.RandPubKey(t),
		ScriptKey:   *test.RandPubKey(t),
		InternalKey: *test.RandPubKey(t),
	}
	keyAddr := &address.AddrWithKeyInfo{Tap: addr}

	newAsset := func() *asset.Asset {
		a := asset.RandAsset(t, asset.Normal)
		a.GroupKey = &asset.GroupKey{GroupPubKey: *addr.GroupKey}
		a.PrevWitnesses = []asset.Witness{{PrevID: &asset.PrevID{}}}

		scriptKey, err := asset.DeriveUniqueScriptKey(
			addr.ScriptKey, a.ID(),
			asset.ScriptKeyDerivationUniquePedersen,
		)
		require.NoError(t, err)
		a.ScriptKey = scriptKey

		return a
	}
	assetA, assetB := newAsset(), newAsset()

	tapCommitment, err := commitment.FromAssets(&version, assetA, assetB)
	require.NoError(t, err)

	anchorTx := wire.NewMsgTx(2)
	anchorTx.AddTxIn(wire.NewTxIn(&wire.OutPoint{}, nil, nil))
	anchorTx.AddTxOut(&wire.TxOut{Value: 1_000})

	proofOf := func(a *asset.Asset) *proof.AnnotatedProof {
		_, assetProof, err := tapCommitment.Proof(
			a.TapCommitmentKey(), a.AssetCommitmentKey(),
		)
		require.NoError(t, err)

		f, err := proof.NewFile(proof.V0, proof.Proof{
			BlockHeader: wire.BlockHeader{Version: 1},
			AnchorTx:    *anchorTx,
			Asset:       *a,
			InclusionProof: proof.TaprootProof{
				InternalKey: &addr.InternalKey,
				CommitmentProof: &proof.CommitmentProof{
					Proof: *assetProof,
				},
			},
		})
		require.NoError(t, err)

		var buf bytes.Buffer
		require.NoError(t, f.Encode(&buf))

		return &proof.AnnotatedProof{Blob: buf.Bytes()}
	}
	outputOf := func(a *asset.Asset) address.AssetOutput {
		return address.AssetOutput{
			Amount:    a.Amount,
			ScriptKey: a.ScriptKey,
		}
	}
	outputs := map[asset.ID]address.AssetOutput{
		assetA.ID(): outputOf(assetA),
		assetB.ID(): outputOf(assetB),
	}
	proofs := []*proof.AnnotatedProof{proofOf(assetA), proofOf(assetB)}

	// A proof of each output passes.
	require.NoError(t, checkProofOutputs(keyAddr, outputs, proofs))

	// The proof of one output, returned at the locator of the other,
	// leaves the other unchecked and is refused.
	err = checkProofOutputs(
		keyAddr, outputs,
		[]*proof.AnnotatedProof{proofOf(assetA), proofOf(assetA)},
	)
	require.ErrorContains(t, err, "more than one proof")

	// So is a receive missing the proof of an output.
	err = checkProofOutputs(
		keyAddr, outputs, []*proof.AnnotatedProof{proofOf(assetA)},
	)
	require.ErrorContains(t, err, "1 proofs for 2 outputs")

	// And a proof whose asset has a script key other than its output's.
	otherKey := map[asset.ID]address.AssetOutput{
		assetA.ID(): {
			Amount:    assetA.Amount,
			ScriptKey: asset.NewScriptKey(test.RandPubKey(t)),
		},
		assetB.ID(): outputOf(assetB),
	}
	err = checkProofOutputs(keyAddr, otherKey, proofs)
	require.ErrorContains(t, err, "script key of its output")

	// And one whose amount differs from its output's.
	otherAmount := map[asset.ID]address.AssetOutput{
		assetA.ID(): {
			Amount:    assetA.Amount + 1,
			ScriptKey: assetA.ScriptKey,
		},
		assetB.ID(): outputOf(assetB),
	}
	err = checkProofOutputs(keyAddr, otherAmount, proofs)
	require.ErrorContains(t, err, "doesn't match output amount")
}
