package tapfreighter

import (
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tappsbt"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/stretchr/testify/require"
)

func TestPassivePacketGroupDescriptor(t *testing.T) {
	t.Parallel()

	first := asset.RandAsset(t, asset.Collectible)
	second := asset.RandAssetWithValues(
		t, asset.RandGenesis(t, asset.Collectible),
		first.GroupKey, asset.RandScriptKey(t),
	)
	var anchor wire.OutPoint
	active := &tappsbt.VPacket{
		ChainParams: &address.RegressionNetTap,
		Version:     tappsbt.V1,
		Inputs: []*tappsbt.VInput{{
			PrevID: asset.PrevID{OutPoint: anchor},
		}},
	}
	anchorKey := first.GroupKey.RawKey
	proofAsset := second.Copy()
	proofAsset.GroupKey.RawKey = keychain.KeyDescriptor{}
	inputProof := &proof.Proof{Asset: *proofAsset}

	passive, err := createPassivePacket(
		second, []*tappsbt.VPacket{active}, 0, anchorKey, anchor,
		inputProof,
	)
	require.NoError(t, err)
	want, err := commitment.NewAssetCommitment(first, second)
	require.NoError(t, err)
	got, err := commitment.NewAssetCommitment(
		first, passive.Inputs[0].Asset(),
	)
	require.NoError(t, err)
	require.Equal(t, want.TreeRoot.NodeHash(), got.TreeRoot.NodeHash())
	require.Nil(t, inputProof.Asset.GroupKey.RawKey.PubKey)

	other, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	inputProof.Asset.GroupKey.GroupPubKey = *other.PubKey()
	_, err = createPassivePacket(
		second, []*tappsbt.VPacket{active}, 0, anchorKey, anchor,
		inputProof,
	)
	require.ErrorContains(t, err, "group public key mismatch")
}
