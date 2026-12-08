package tapcustody

import (
	"bytes"
	"testing"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/proof"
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
