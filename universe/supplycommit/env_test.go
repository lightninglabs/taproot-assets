package supplycommit

import (
	"testing"

	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/stretchr/testify/require"
)

// TestNewPreCommitFromProof tests that the supply pre-commitment output is
// extracted from a grouped issuance proof, and that an issuance proof for an
// ungrouped asset is rejected.
func TestNewPreCommitFromProof(t *testing.T) {
	t.Parallel()

	delegationKey := test.RandPubKey(t)
	preCommitTxOut, err := PreCommitTxOut(*delegationKey)
	require.NoError(t, err)

	// newProof returns an issuance proof whose anchor transaction carries
	// the pre-commitment output for the delegation key at index 1.
	newProof := func(groupKey *asset.GroupKey) proof.Proof {
		return proof.Proof{
			BlockHeight: 100,
			AnchorTx: wire.MsgTx{
				Version: 2,
				TxOut: []*wire.TxOut{
					{Value: 1000, PkScript: []byte{0x51}},
					&preCommitTxOut,
				},
			},
			Asset: asset.Asset{
				GroupKey: groupKey,
			},
		}
	}

	t.Run("grouped asset", func(t *testing.T) {
		groupKey := &asset.GroupKey{
			GroupPubKey: *test.RandPubKey(t),
		}

		preCommit, err := NewPreCommitFromProof(
			newProof(groupKey), *delegationKey,
		)
		require.NoError(t, err)
		require.EqualValues(t, 1, preCommit.OutIdx)
		require.True(
			t, preCommit.GroupPubKey.IsEqual(&groupKey.GroupPubKey),
		)
	})

	t.Run("ungrouped asset", func(t *testing.T) {
		_, err := NewPreCommitFromProof(newProof(nil), *delegationKey)
		require.ErrorContains(t, err, "missing asset group key")
	})
}
