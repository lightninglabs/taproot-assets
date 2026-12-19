package address

import (
	"testing"
	"time"

	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/stretchr/testify/require"
)

// TestNewTransferFromFragmentRoot asserts that a send fragment is only
// accepted if its Taproot Asset root, under the internal key and tapscript
// sibling of the address, produces the script of the output it names.
func TestNewTransferFromFragmentRoot(t *testing.T) {
	t.Parallel()

	sibling, err := commitment.NewPreimageFromLeaf(
		txscript.NewBaseTapLeaf([]byte("sibling")),
	)
	require.NoError(t, err)

	tests := []struct {
		name      string
		sibling   *commitment.TapscriptPreimage
		wrongRoot bool
	}{{
		name: "matching root without sibling",
	}, {
		name:    "matching root with sibling",
		sibling: sibling,
	}, {
		name:      "wrong root without sibling",
		wrongRoot: true,
	}, {
		name:      "wrong root with sibling",
		sibling:   sibling,
		wrongRoot: true,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			courier := RandProofCourierAddrForVersion(t, V2)
			addr, _, _ := RandAddrWithVersion(
				t, &RegressionNetTap, courier, V2,
			)
			addr.TapscriptSibling = tc.sibling

			// The anchor output commits to an asset under the
			// internal key and tapscript sibling of the address.
			ac, err := commitment.NewAssetCommitment(
				asset.RandAsset(t, asset.Normal),
			)
			require.NoError(t, err)
			tapCommitment, err := commitment.NewTapCommitment(
				nil, ac,
			)
			require.NoError(t, err)

			_, siblingHash, err :=
				commitment.MaybeEncodeTapscriptPreimage(
					tc.sibling,
				)
			require.NoError(t, err)

			root := tapCommitment.TapscriptRoot(siblingHash)
			pkScript, err := txscript.PayToTaprootScript(
				txscript.ComputeTaprootOutputKey(
					&addr.InternalKey, root[:],
				),
			)
			require.NoError(t, err)

			tx := wire.NewMsgTx(2)
			tx.AddTxOut(&wire.TxOut{
				Value: 1000, PkScript: []byte{0x51},
			})
			tx.AddTxOut(&wire.TxOut{
				Value: 1000, PkScript: pkScript,
			})

			block := &wire.MsgBlock{
				Header: wire.BlockHeader{
					Timestamp: time.Now(),
				},
				Transactions: []*wire.MsgTx{tx},
			}

			fragment := &proof.SendFragment{
				Version:     proof.SendFragmentV1,
				BlockHeader: block.Header,
				BlockHeight: 100,
				OutPoint: wire.OutPoint{
					Hash:  tx.TxHash(),
					Index: 1,
				},
				TaprootAssetRoot: tapCommitment.TapscriptRoot(
					nil,
				),
			}
			if tc.wrongRoot {
				fragment.TaprootAssetRoot = test.RandHash()
			}

			xfer, err := NewTransferFromFragment(
				addr, block, fragment, nil,
			)
			if tc.wrongRoot {
				require.ErrorContains(t, err, "doesn't match")
				return
			}

			require.NoError(t, err)
			require.Equal(
				t, fragment.TaprootAssetRoot,
				xfer.TaprootAssetRoot,
			)
		})
	}
}
