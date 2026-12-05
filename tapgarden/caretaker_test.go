package tapgarden

import (
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/stretchr/testify/require"
)

func TestBatchCaretakerRestoresAnchorOutputIndex(t *testing.T) {
	t.Parallel()

	_, batchKey := btcec.PrivKeyFromBytes([]byte{1})
	testCases := []struct {
		name   string
		packet *FundedMintAnchorPsbt
		want   uint32
	}{
		{name: "unfunded"},
		{
			name:   "anchor first",
			packet: &FundedMintAnchorPsbt{AssetAnchorOutIdx: 0},
		},
		{
			name:   "change first",
			packet: &FundedMintAnchorPsbt{AssetAnchorOutIdx: 1},
			want:   1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			batch := &MintingBatch{
				BatchKey:      keychain.KeyDescriptor{PubKey: batchKey},
				GenesisPacket: tc.packet,
			}
			if tc.packet != nil {
				batch.UpdateState(BatchStateBroadcast)
			}

			caretaker := NewBatchCaretaker(&BatchCaretakerConfig{
				Batch: batch,
			})
			require.Equal(t, tc.want, caretaker.anchorOutputIndex)
		})
	}
}
