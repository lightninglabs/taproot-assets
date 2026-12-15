package tapsend_test

import (
	"math"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/tappsbt"
	"github.com/lightninglabs/taproot-assets/tapsend"
	"github.com/stretchr/testify/require"
)

// TestValidateAnchoredPackets tests that virtual packets that create or
// destroy asset units are rejected.
func TestValidateAnchoredPackets(t *testing.T) {
	t.Parallel()

	var (
		op          = wire.OutPoint{Hash: chainhash.Hash{1}}
		internalKey = test.RandPubKey(t)
		inputAsset  = asset.RandAsset(t, asset.Normal)
		otherAsset  = asset.RandAsset(t, asset.Normal)
		amount      = inputAsset.Amount
		versions    = []mssmt.BranchVersion{mssmt.BranchV0}
	)

	inputCommitment, err := commitment.FromAssets(nil, inputAsset)
	require.NoError(t, err)

	pkScript, merkleRoot, _, err := tapsend.AnchorOutputScript(
		internalKey, nil, inputCommitment,
	)
	require.NoError(t, err)

	anchorPkt := &psbt.Packet{
		UnsignedTx: &wire.MsgTx{
			TxIn: []*wire.TxIn{{PreviousOutPoint: op}},
		},
		Inputs: []psbt.PInput{{
			TaprootInternalKey: schnorr.SerializePubKey(
				internalKey,
			),
			WitnessUtxo: &wire.TxOut{PkScript: pkScript},
		}},
	}

	withAmount := func(a *asset.Asset, amt uint64) *asset.Asset {
		withAmt := a.Copy()
		withAmt.Amount = amt

		return withAmt
	}

	// newPacket returns a packet that spends the input asset into the
	// given output assets.
	newPacket := func(outputs ...*asset.Asset) *tappsbt.VPacket {
		vPkt := &tappsbt.VPacket{
			ChainParams: &address.RegressionNetTap,
			Inputs: []*tappsbt.VInput{{
				PrevID: asset.PrevID{OutPoint: op},
				Anchor: tappsbt.Anchor{
					InternalKey: internalKey,
					MerkleRoot:  merkleRoot[:],
				},
			}},
		}
		vPkt.SetInputAsset(0, inputAsset)

		for _, a := range outputs {
			vPkt.Outputs = append(vPkt.Outputs, &tappsbt.VOutput{
				Asset: a,
			})
		}

		return vPkt
	}

	testCases := []struct {
		name         string
		outputs      []*asset.Asset
		errSubstring string
	}{
		{
			name: "balanced",
			outputs: []*asset.Asset{
				withAmount(inputAsset, 1),
				withAmount(inputAsset, amount-1),
			},
		},
		{
			name: "units destroyed",
			outputs: []*asset.Asset{
				withAmount(inputAsset, amount-1),
			},
			errSubstring: "balances don't match",
		},
		{
			name: "output balance overflows",
			outputs: []*asset.Asset{
				withAmount(inputAsset, math.MaxUint64),
				withAmount(inputAsset, amount+1),
			},
			errSubstring: "overflows",
		},
		{
			name: "units of unspent asset created",
			outputs: []*asset.Asset{
				withAmount(inputAsset, amount),
				withAmount(otherAsset, 1),
			},
			errSubstring: "balances don't match",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tapsend.ValidateAnchoredPackets(
				anchorPkt,
				[]*tappsbt.VPacket{newPacket(tc.outputs...)},
				nil, versions,
			)
			if tc.errSubstring == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorContains(t, err, tc.errSubstring)
		})
	}
}
