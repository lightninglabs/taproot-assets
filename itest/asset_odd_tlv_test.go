//go:build itest

package itest

import (
	"context"
	"fmt"

	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/backup"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tappsbt"
	"github.com/lightninglabs/taproot-assets/taprpc"
	wrpc "github.com/lightninglabs/taproot-assets/taprpc/assetwalletrpc"
	"github.com/lightninglabs/taproot-assets/taprpc/mintrpc"
	"github.com/lightninglabs/taproot-assets/tapsend"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/stretchr/testify/require"
)

// testAssetOddTLV exercises both local output creation and proof import.
func testAssetOddTLV(t *harnessTest) {
	ctx := context.Background()
	r := require.New(t.t)
	node := func(name string) *tapdHarness {
		n := t.lndHarness.NewNodeWithCoins(name, nil)
		return setupTapdHarness(t.t, t, n, t.universeServer)
	}
	a, b := node("AliceOdd"), node("BobOdd")
	defer func() { r.NoError(a.stop(true)) }()
	defer func() { r.NoError(b.stop(true)) }()
	miner := t.lndHarness.Miner()
	req := &mintrpc.MintAssetRequest{Asset: &mintrpc.MintAsset{
		AssetMeta: &taprpc.AssetMeta{Data: []byte("opaque")},
		Name:      "opaque",
		Amount:    1,
		AssetType: taprpc.AssetType_COLLECTIBLE,
	}}
	g := MintAssetsConfirmBatch(t.t, miner, t.tapd,
		[]*mintrpc.MintAssetRequest{req})[0].AssetGenesis
	id := asset.ID(g.AssetId)
	records := tlv.TypeMap{101: {0, 255, 42}, 1001: {7, 0, 9}}
	hops := [][2]*tapdHarness{{t.tapd, a}, {a, a}, {a, b}, {b, a}}
	for i, pair := range hops {
		sender, receiver := pair[0], pair[1]
		key, anchor := DeriveKeys(t.t, receiver)
		v := tappsbt.ForInteractiveSend(
			id, 1, key, 0, 0, 0, anchor, asset.V0,
			&address.RegressionNetTap,
		)
		fund, err := maybeFundPacket(t, sender, v)
		r.NoError(err)
		pkt := deserializeVPacket(t.t, fund.FundedPsbt)
		r.Len(pkt.Outputs, 1)
		// Introduce the records only on the local self-transfer.
		if i == 1 {
			pkt.Outputs[0].Asset.UnknownOddTypes = records
		}
		if i > 1 {
			r.Equal(records, pkt.Inputs[0].Asset().UnknownOddTypes)
			r.Equal(records, pkt.Outputs[0].Asset.UnknownOddTypes)
		}
		raw, err := fn.Serialize(pkt)
		r.NoError(err)
		signed, err := sender.SignVirtualPsbt(
			ctx, &wrpc.SignVirtualPsbtRequest{FundedPsbt: raw},
		)
		r.NoError(err)
		active := []*tappsbt.VPacket{
			deserializeVPacket(t.t, signed.SignedPsbt),
		}
		btc, err := tapsend.PrepareAnchoringTemplate(active)
		r.NoError(err)
		btc, active, passive, commit := CommitVirtualPsbts(
			t.t, sender, btc, active, nil, -1,
		)
		btc = FinalizeFullySigned(
			t.t, signPacket(t.t, sender.cfg.LndNode, btc),
		)
		resp := PublishAndLogTransfer(
			t.t, sender, btc, active, passive, commit,
		)
		idx := 0
		// Alice already has one outbound transfer.
		if i == 2 {
			idx = 1
		}
		ConfirmAndAssertOutboundTransferWithOutputs(t.t, miner, sender,
			resp, g.AssetId, []uint64{1}, idx, idx+1, 1)
		miner.MineBlocks(5)
		pf := exportProof(
			t, sender, resp, key.PubKey.SerializeCompressed(), g,
		)
		verified, err := receiver.VerifyProof(ctx, pf)
		r.NoError(err)
		r.True(verified.Valid)
		last, err := proof.Blob(pf.RawProofFile).AsSingleProof()
		r.NoError(err)
		r.Equal(id, last.Asset.ID())
		if i > 0 {
			r.Equal(records, last.Asset.UnknownOddTypes)
		}
		t.t.Logf("hop %d anchored at %v", i, last.OutPoint())
		if sender != receiver {
			ImportProofFile(t, receiver, pf.RawProofFile)
		}
		// Wait for the new anchor to reach the wallet backup before
		// stopping the daemon. The previous output has the same amount.
		if i > 0 {
			client, err := t.newLndClient(receiver.cfg.LndNode)
			r.NoError(err)
			defer client.Close()

			point := last.OutPoint()
			ready := func(w *backup.WalletBackup) error {
				if len(w.Assets) == 1 &&
					w.Assets[0].AnchorOutpoint == point {

					return nil
				}
				return fmt.Errorf("waiting for %v", point)
			}
			_, wb := waitForBackupFile(t, receiver, client, ready)
			r.Equal(records, wb.Assets[0].Asset.UnknownOddTypes)
		}
		if i == 1 || i == 2 {
			r.NoError(receiver.stop(false))
			r.NoError(receiver.start(false))
		}
	}
}
