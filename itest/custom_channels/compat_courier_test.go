//go:build itest

package custom_channels

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/itest"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tappsbt"
	"github.com/lightninglabs/taproot-assets/taprpc"
	wrpc "github.com/lightninglabs/taproot-assets/taprpc/assetwalletrpc"
	"github.com/lightninglabs/taproot-assets/taprpc/mintrpc"
	unirpc "github.com/lightninglabs/taproot-assets/taprpc/universerpc"
	fn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/lightningnetwork/lnd/lntest/wait"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestBackwardsCompatCourier runs, for each historical version in
// compatVersions, a scenario in which a node running the older release
// (Charlie) and a node running the current build (Dave) exchange grouped assets
// through a universe and proof courier running the current build (Zane). The
// current build keys universe leaves by asset ID, and a node of an older
// release must still be able to send and receive proofs through its courier,
// while universe sync between the two versions is refused.
func TestBackwardsCompatCourier(t *testing.T) {
	if len(compatVersions) == 0 {
		t.Skip("no compat versions configured")
	}

	for _, version := range compatVersions {
		t.Run(version.tag, func(t *testing.T) {
			oldBinary := buildCompatBinary(t, version)
			t.Logf("Using compat binary for %s: %s", version.tag,
				oldBinary)

			runWithCompatHarness(t, func(ctx context.Context,
				net *itest.IntegratedNetworkHarness,
				ht *ccHarnessTest) {

				runCompatCourierScenario(
					ctx, net, ht, oldBinary, version.tag,
				)
			})
		})
	}
}

// runCompatCourierScenario exercises the proof courier and universe of a node
// running the current build (Zane) from a node running a pinned historical
// binary (Charlie) and a node running the current build (Dave). It sends the
// tranches of a grouped asset from Charlie to Dave and back, sends them to
// Charlie again after Dave has moved them to one outpoint and script key, and
// checks that universe sync between the versions is refused in both
// directions.
func runCompatCourierScenario(ctx context.Context,
	net *itest.IntegratedNetworkHarness, t *ccHarnessTest,
	oldBinary, version string) {

	lndArgs := slices.Clone(lndArgsTemplate)
	tapdArgs := slices.Clone(tapdArgsTemplate)

	// Zane runs the current build and serves as the universe and proof
	// courier of the other nodes.
	zane := net.NewNode("Zane", lndArgs, tapdArgs)
	courierAddr := fmt.Sprintf(
		"%s://%s", proof.UniverseRpcCourierType, zane.RPCAddr(),
	)
	tapdArgs = append(tapdArgs, "--proofcourieraddr="+courierAddr)

	charlie := net.NewNodeWithBinary(
		"Charlie", oldBinary, lndArgs, tapdArgs,
	)
	dave := net.NewNode("Dave", lndArgs, tapdArgs)
	fundAllNodes(t.t, net, []*itest.IntegratedNode{charlie, dave})

	charlieInfo, err := asTapd(charlie).GetInfo(
		ctx, &taprpc.GetInfoRequest{},
	)
	require.NoError(t.t, err)
	require.Contains(
		t.t, charlieInfo.Version, strings.TrimPrefix(version, "v"),
		"Charlie should report the pinned %s version", version,
	)

	// ----------------------------------------------------------------
	// Part 1: grouped asset tranches, Charlie -> Dave -> Charlie.
	// ----------------------------------------------------------------

	// Charlie mints two tranches of a grouped asset.
	trancheReq := itest.CopyRequest(&mintrpc.MintAssetRequest{
		Asset: ccItestAsset,
	})
	trancheReq.Asset.NewGroupedAsset = true
	tranche1 := itest.MintAssetsConfirmBatch(
		t.t, net.Miner, asTapd(charlie),
		[]*mintrpc.MintAssetRequest{trancheReq},
	)[0]
	groupKey := tranche1.AssetGroup.TweakedGroupKey

	trancheReq = itest.CopyRequest(&mintrpc.MintAssetRequest{
		Asset: ccItestAsset,
	})
	trancheReq.Asset.Name = "itest-asset-cents-tranche-2"
	trancheReq.Asset.GroupedAsset = true
	trancheReq.Asset.GroupKey = groupKey
	tranche2 := itest.MintAssetsConfirmBatch(
		t.t, net.Miner, asTapd(charlie),
		[]*mintrpc.MintAssetRequest{trancheReq},
	)[0]
	tranches := []*taprpc.Asset{tranche1, tranche2}

	// Zane learns the tranches from Charlie, and Dave learns them from
	// Zane, which serves the same universe tree version.
	for _, a := range tranches {
		importIssuanceProof(t.t, charlie, zane, a)
	}
	_, err = asTapd(dave).SyncUniverse(ctx, &unirpc.SyncRequest{
		UniverseHost: zane.RPCAddr(),
		SyncMode:     unirpc.UniverseSyncMode_SYNC_ISSUANCE_ONLY,
	})
	require.NoError(t.t, err)

	// Each tranche goes to Dave and partly back to Charlie, its proofs
	// travelling through Zane both ways.
	const (
		trancheSendAmt   = 20_000
		trancheReturnAmt = 5_000
	)
	for i, a := range tranches {
		compatSend(
			t, net, charlie, dave, a.AssetGenesis.AssetId,
			trancheSendAmt, courierAddr, i+1,
		)
	}
	for i, a := range tranches {
		compatSend(
			t, net, dave, charlie, a.AssetGenesis.AssetId,
			trancheReturnAmt, courierAddr, i+1,
		)
	}

	for _, a := range tranches {
		assetID := a.AssetGenesis.AssetId
		assertBalance(
			t.t, charlie, a.Amount-trancheSendAmt+trancheReturnAmt,
			itest.WithAssetID(assetID),
		)
		assertBalance(
			t.t, dave, trancheSendAmt-trancheReturnAmt,
			itest.WithAssetID(assetID),
		)
	}

	// ----------------------------------------------------------------
	// Part 2: two tranches at one outpoint and script key,
	// Dave -> Charlie.
	// ----------------------------------------------------------------

	// Dave moves what he holds of both tranches to a single script key in
	// a single output.
	scriptKey, internalKey := itest.DeriveKeys(t.t, asTapd(dave))
	const siblingAmt = trancheSendAmt - trancheReturnAmt
	signedPkts := make([][]byte, 0, len(tranches))
	for _, a := range tranches {
		var assetID asset.ID
		copy(assetID[:], a.AssetGenesis.AssetId)

		vPkt := tappsbt.ForInteractiveSend(
			assetID, siblingAmt, scriptKey, 0, 0, 0, internalKey,
			asset.V0, &address.RegressionNetTap,
		)
		signedPkts = append(
			signedPkts, fundAndSignVPacket(t.t, dave, vPkt),
		)
	}
	_, err = asTapd(dave).AnchorVirtualPsbts(
		ctx, &wrpc.AnchorVirtualPsbtsRequest{
			VirtualPsbts: signedPkts,
		},
	)
	require.NoError(t.t, err)
	mineBlocks(t, net, 1, 1)

	scriptKeyBytes := scriptKey.PubKey.SerializeCompressed()
	var siblings []*taprpc.Asset
	err = wait.NoError(func() error {
		resp, err := asTapd(dave).ListAssets(
			ctx, &taprpc.ListAssetRequest{},
		)
		if err != nil {
			return err
		}

		siblings = fn.Filter(
			resp.Assets, func(a *taprpc.Asset) bool {
				return bytes.Equal(a.ScriptKey, scriptKeyBytes)
			},
		)
		if len(siblings) != len(tranches) {
			return fmt.Errorf("want %d assets at script key, "+
				"have %d", len(tranches), len(siblings))
		}

		return nil
	}, wait.DefaultTimeout)
	require.NoError(t.t, err)

	sibling1, sibling2 := siblings[0], siblings[1]
	require.Equal(
		t.t, sibling1.ChainAnchor.AnchorOutpoint,
		sibling2.ChainAnchor.AnchorOutpoint,
	)

	// Zane holds a leaf for each of them. A key without an asset ID names
	// neither, which Zane reports as not found, the code on which an older
	// courier retries with the asset's ID universe.
	for _, a := range siblings {
		importIssuanceProof(t.t, dave, zane, a)
	}

	leafKey := &unirpc.AssetKey{
		Outpoint: &unirpc.AssetKey_OpStr{
			OpStr: sibling1.ChainAnchor.AnchorOutpoint,
		},
		ScriptKey: &unirpc.AssetKey_ScriptKeyBytes{
			ScriptKeyBytes: scriptKeyBytes,
		},
	}
	_, err = asTapd(zane).QueryProof(ctx, &unirpc.UniverseKey{
		Id: &unirpc.ID{
			Id: &unirpc.ID_GroupKey{
				GroupKey: groupKey,
			},
			ProofType: unirpc.ProofType_PROOF_TYPE_TRANSFER,
		},
		LeafKey: leafKey,
	})
	require.Equal(t.t, codes.NotFound, status.Code(err), err)

	for _, a := range siblings {
		resp, err := asTapd(zane).QueryProof(ctx, &unirpc.UniverseKey{
			Id: &unirpc.ID{
				Id: &unirpc.ID_AssetId{
					AssetId: a.AssetGenesis.AssetId,
				},
				ProofType: unirpc.ProofType_PROOF_TYPE_TRANSFER,
			},
			LeafKey: leafKey,
		})
		require.NoError(t.t, err)
		require.Equal(
			t.t, a.AssetGenesis.AssetId,
			resp.AssetLeaf.Asset.AssetGenesis.AssetId,
		)
	}

	// Part of each goes to Charlie, whose courier fetches the proof of the
	// shared outpoint and script key from Zane on the way back to the
	// tranche's issuance.
	const siblingSendAmt = 4_000
	for i, a := range siblings {
		compatSend(
			t, net, dave, charlie, a.AssetGenesis.AssetId,
			siblingSendAmt, courierAddr, len(tranches)+i+1,
		)
	}

	for _, a := range tranches {
		assetID := a.AssetGenesis.AssetId
		assertBalance(
			t.t, charlie, a.Amount-trancheSendAmt+trancheReturnAmt+
				siblingSendAmt,
			itest.WithAssetID(assetID),
		)
		assertBalance(
			t.t, dave, siblingAmt-siblingSendAmt,
			itest.WithAssetID(assetID),
		)
	}

	// ----------------------------------------------------------------
	// Part 3: universe sync between the versions is refused.
	// ----------------------------------------------------------------

	// Zane refuses Charlie the leaf keys of the universes that differ,
	// and Charlie's universe is left as it was.
	charlieRoots := assetRoots(t.t, charlie)
	_, err = asTapd(charlie).SyncUniverse(ctx, &unirpc.SyncRequest{
		UniverseHost: zane.RPCAddr(),
		SyncMode:     unirpc.UniverseSyncMode_SYNC_FULL,
	})
	require.ErrorContains(t.t, err, "universe tree version 1 required")
	require.True(t.t, itest.AssertUniverseRootsEqual(
		charlieRoots, assetRoots(t.t, charlie),
	))

	// Dave refuses to sync with Charlie, who serves no tree version, and
	// Dave's universe is left as it was.
	daveRoots := assetRoots(t.t, dave)
	_, err = asTapd(dave).SyncUniverse(ctx, &unirpc.SyncRequest{
		UniverseHost: charlie.RPCAddr(),
		SyncMode:     unirpc.UniverseSyncMode_SYNC_FULL,
	})
	require.ErrorContains(t.t, err, "serves tree version 0, not 1")
	require.True(t.t, itest.AssertUniverseRootsEqual(
		daveRoots, assetRoots(t.t, dave),
	))

	// All nodes are still up.
	for _, n := range []*itest.IntegratedNode{charlie, dave, zane} {
		_, err := asTapd(n).GetInfo(ctx, &taprpc.GetInfoRequest{})
		require.NoError(t.t, err)
	}
}

// compatSend sends amt units of the given asset from sender to a new V1
// address of receiver, which names the given proof courier, and waits for the
// receiver to complete the receive, its numRecv-th.
func compatSend(t *ccHarnessTest, net *itest.IntegratedNetworkHarness,
	sender, receiver *itest.IntegratedNode, assetID []byte, amt uint64,
	courierAddr string, numRecv int) {

	ctx := context.Background()
	addr, err := asTapd(receiver).NewAddr(ctx, &taprpc.NewAddrRequest{
		AssetId:        assetID,
		Amt:            amt,
		AddressVersion: taprpc.AddrVersion_ADDR_VERSION_V1,
	})
	require.NoError(t.t, err)
	require.Equal(t.t, courierAddr, addr.ProofCourierAddr)

	t.Logf("Sending %d units of %x from %s to %s...", amt, assetID,
		sender.Cfg.Name, receiver.Cfg.Name)

	_, err = asTapd(sender).SendAsset(ctx, &taprpc.SendAssetRequest{
		TapAddrs: []string{addr.Encoded},
	})
	require.NoError(t.t, err)

	mineBlocks(t, net, 1, 1)
	itest.AssertNonInteractiveRecvComplete(t.t, asTapd(receiver), numRecv)
}

// fundAndSignVPacket funds and signs the given virtual packet with the wallet
// of the given node, and returns the encoded signed packet.
func fundAndSignVPacket(t *testing.T, n *itest.IntegratedNode,
	vPkt *tappsbt.VPacket) []byte {

	t.Helper()

	ctx := context.Background()
	rawPkt, err := tappsbt.Encode(vPkt)
	require.NoError(t, err)

	fundResp, err := asTapd(n).FundVirtualPsbt(
		ctx, &wrpc.FundVirtualPsbtRequest{
			Template: &wrpc.FundVirtualPsbtRequest_Psbt{
				Psbt: rawPkt,
			},
		},
	)
	require.NoError(t, err)
	require.Empty(t, fundResp.PassiveAssetPsbts)

	signResp, err := asTapd(n).SignVirtualPsbt(
		ctx, &wrpc.SignVirtualPsbtRequest{
			FundedPsbt: fundResp.FundedPsbt,
		},
	)
	require.NoError(t, err)

	return signResp.SignedPsbt
}

// assetRoots returns the universe roots of the given node.
func assetRoots(t *testing.T,
	n *itest.IntegratedNode) *unirpc.AssetRootResponse {

	t.Helper()

	roots, err := asTapd(n).AssetRoots(
		context.Background(), &unirpc.AssetRootRequest{},
	)
	require.NoError(t, err)

	return roots
}
