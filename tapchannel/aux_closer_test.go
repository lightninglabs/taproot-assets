package tapchannel

import (
	"bytes"
	"context"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapchannelmsg"
	"github.com/lightninglabs/taproot-assets/tappsbt"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/stretchr/testify/require"
)

// TestCreateCloseAllocMissingAssetKey asserts that shutdown records without
// an asset internal key are rejected instead of crashing the allocation.
func TestCreateCloseAllocMissingAssetKey(t *testing.T) {
	t.Parallel()

	priv, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubKey := priv.PubKey()

	full := tapchannelmsg.NewAuxShutdownMsg(
		pubKey, pubKey, tapchannelmsg.ScriptKeyMap{}, nil,
	)

	// A complete set of records produces an allocation.
	alloc, err := createCloseAlloc(true, true, 1, *full)
	require.NoError(t, err)
	require.Equal(t, pubKey, alloc.InternalKey)

	// Encode only the BTC key and script key records. The asset key is
	// optional on the wire, so the message decodes with a nil key.
	stream, err := tlv.NewStream(
		full.BtcInternalKey.Record(), full.ScriptKeys.Record(),
	)
	require.NoError(t, err)

	var buf bytes.Buffer
	require.NoError(t, stream.Encode(&buf))

	partial, err := tapchannelmsg.DecodeAuxShutdownMsg(buf.Bytes())
	require.NoError(t, err)
	require.Nil(t, partial.AssetInternalKey.Val)

	_, err = createCloseAlloc(true, true, 1, *partial)
	require.ErrorContains(t, err, "no asset internal key")
}

// newCloseShutdownMsg returns a shutdown message for the given asset that
// carries the given raw proof delivery address.
func newCloseShutdownMsg(t *testing.T, assetID asset.ID,
	addr string) tapchannelmsg.AuxShutdownMsg {

	msg := tapchannelmsg.NewAuxShutdownMsg(
		test.RandPubKey(t), test.RandPubKey(t),
		tapchannelmsg.ScriptKeyMap{assetID: *test.RandPubKey(t)}, nil,
	)
	type addrType = tapchannelmsg.ProofDeliveryAddrShutdownType
	msg.ProofDeliveryAddr = tlv.SomeRecordT(
		tlv.NewPrimitiveRecord[addrType]([]byte(addr)),
	)

	return *msg
}

// remoteCloseVPackets creates the co-op close virtual packets of a channel
// that has its whole asset balance on the remote side.
func remoteCloseVPackets(channel *oneSidedChannel,
	remoteShutdown tapchannelmsg.AuxShutdownMsg) ([]*tappsbt.VPacket,
	error) {

	remoteAssets := []*tapchannelmsg.AssetOutput{channel.assetOutput}
	commitState := tapchannelmsg.NewCommitment(
		nil, remoteAssets, nil, nil, lnwallet.CommitAuxLeaves{}, false,
		false, false, tapchannelmsg.SigHashAll,
	)

	return CommitmentToPackets(
		commitState, []*proof.Proof{&channel.fundingProof},
		&address.RegressionNetTap, tapchannelmsg.AuxShutdownMsg{},
		remoteShutdown, 0, 1, tappsbt.V1,
	)
}

// TestCloseInvalidProofDeliveryAddr asserts that a proof delivery address
// that couldn't be read back from the persisted close info is rejected when
// building the co-op close outputs.
func TestCloseInvalidProofDeliveryAddr(t *testing.T) {
	t.Parallel()

	channel := newOneSidedChannel(t)
	assetID := channel.assetOutput.AssetID.Val

	invalidAddrs := []string{
		"", "foo", "x/y", "?q", "#f",

		// This address parses, but its string form has the non-ASCII
		// zone byte escaped, which doesn't.
		"universerpc://[::1%25\x90]:10029",
	}
	for _, addr := range invalidAddrs {
		shutdownMsg := newCloseShutdownMsg(t, assetID, addr)

		_, err := createCloseAlloc(false, false, 1, shutdownMsg)
		require.ErrorContains(
			t, err, "proof delivery address", "addr=%q", addr,
		)

		_, err = remoteCloseVPackets(channel, shutdownMsg)
		require.ErrorContains(
			t, err, "proof delivery address", "addr=%q", addr,
		)
	}
}

// TestCloseProofDeliveryAddrPersisted asserts that a valid proof delivery
// address survives the round trip through the persisted close info.
func TestCloseProofDeliveryAddrPersisted(t *testing.T) {
	t.Parallel()

	channel := newOneSidedChannel(t)
	assetID := channel.assetOutput.AssetID.Val
	store := NewSQLAuxCloseStore(newMemBlobStore(), errBlobMissing)
	ctx := context.Background()

	validAddrs := []string{
		"universerpc://127.0.0.1:10029",
		"hashmail://mailbox.terminal.lightning.today:443",
		"http://h/p?q=1",
	}
	for idx, addr := range validAddrs {
		shutdownMsg := newCloseShutdownMsg(t, assetID, addr)

		alloc, err := createCloseAlloc(false, false, 1, shutdownMsg)
		require.NoError(t, err)
		require.Equal(t, addr, alloc.ProofDeliveryAddress.String())

		vPackets, err := remoteCloseVPackets(channel, shutdownMsg)
		require.NoError(t, err)

		chanPoint := wire.OutPoint{Index: uint32(idx)}
		err = store.Put(ctx, chanPoint, &persistedChanClose{
			closeInfos: []*persistedCloseInfo{{
				vPackets:         vPackets,
				pristineVPackets: vPackets,
			}},
		})
		require.NoError(t, err)

		saved, err := store.Get(ctx, chanPoint)
		require.NoError(t, err)
		require.Len(t, saved.closeInfos, 1)

		info := saved.closeInfos[0]
		require.Len(t, info.vPackets, 1)
		require.Len(t, info.pristineVPackets, 1)
		for _, vPkt := range []*tappsbt.VPacket{
			info.vPackets[0], info.pristineVPackets[0],
		} {
			require.Len(t, vPkt.Outputs, 1)

			vOut := vPkt.Outputs[0]
			require.NotNil(t, vOut.ProofDeliveryAddress)
			require.Equal(
				t, addr, vOut.ProofDeliveryAddress.String(),
			)
		}
	}
}
