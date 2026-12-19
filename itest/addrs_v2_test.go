package itest

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapfreighter"
	"github.com/lightninglabs/taproot-assets/tappsbt"
	"github.com/lightninglabs/taproot-assets/taprpc"
	wrpc "github.com/lightninglabs/taproot-assets/taprpc/assetwalletrpc"
	"github.com/lightninglabs/taproot-assets/taprpc/mintrpc"
	"github.com/lightningnetwork/lnd/lntest/wait"
	"github.com/stretchr/testify/require"
)

// testAddressV2WithSimpleAsset tests the various RPC calls related to addresses
// V2 with simple (non-grouped) assets.
func testAddressV2WithSimpleAsset(t *harnessTest) {
	// First, mint a few assets, so we have some to create addresses for.
	// We mint all of them in individual batches to avoid needing to sign
	// for multiple internal asset transfers when only sending one of them
	// to an external address.
	rpcAssets := MintAssetsConfirmBatch(
		t.t, t.lndHarness.Miner(), t.tapd,
		[]*mintrpc.MintAssetRequest{
			simpleAssets[0], simpleAssets[1],
		},
	)

	ctx := context.Background()

	// We'll make a second node now that'll be the receiver of all the
	// assets made above.
	bobLnd := t.lndHarness.NewNodeWithCoins("Bob", nil)
	secondTapd := setupTapdHarness(t.t, t, bobLnd, t.universeServer)
	defer func() {
		require.NoError(t.t, secondTapd.stop(!*noDelete))
	}()

	var addresses []*taprpc.Addr
	for idx, a := range rpcAssets {
		// In order to force a split, we don't try to send the full
		// asset. But we can't split a collectible, so we send the whole
		// asset.
		amountToRequest := uint64(0)
		amountToSend := a.Amount - 1
		if amountToSend == 0 {
			amountToSend = a.Amount
			amountToRequest = 1
		}

		addr, events := NewAddrWithEventStream(
			t.t, secondTapd, &taprpc.NewAddrRequest{
				AssetId:        a.AssetGenesis.AssetId,
				AssetVersion:   a.Version,
				AddressVersion: addrV2,
				Amt:            amountToRequest,
			},
		)
		addresses = append(addresses, addr)

		AssertAddrCreated(t.t, secondTapd, a, addr)

		sendResp, sendEvents := sendAsset(t, t.tapd, withAddV2Receiver(
			amountToSend, addr,
		))
		sendRespJSON, err := formatProtoJSON(sendResp)
		require.NoError(t.t, err)

		t.Logf("Got response from sending assets: %v", sendRespJSON)

		// Mine a block to make sure the events are marked as confirmed.
		MineBlocks(t.t, t.lndHarness.Miner(), 1, 1)

		// Eventually the event should be marked as confirmed.
		AssertAddrEvent(t.t, secondTapd, addr, 1, statusConfirmed)

		// Make sure we have imported and finalized all proofs.
		AssertNonInteractiveRecvComplete(t.t, secondTapd, idx+1)
		AssertSendEventsComplete(t.t, addr.ScriptKey, sendEvents)

		// Make sure the receiver has received all events in order for
		// the address.
		AssertReceiveEventsCustom(t.t, events, []taprpc.AddrEventStatus{
			statusConfirmed,
			proofReceived,
		})

		// Make sure the asset meta is also fetched correctly.
		assetResp, err := secondTapd.FetchAssetMeta(
			ctx, &taprpc.FetchAssetMetaRequest{
				Asset: &taprpc.FetchAssetMetaRequest_AssetId{
					AssetId: a.AssetGenesis.AssetId,
				},
			},
		)
		require.NoError(t.t, err)
		require.Equal(t.t, a.AssetGenesis.MetaHash, assetResp.MetaHash)

		// We also make sure that we can't create an address for a
		// collectible asset that doesn't specify an amount of exactly
		// one.
		if a.AssetGenesis.AssetType == taprpc.AssetType_COLLECTIBLE {
			_, err := secondTapd.NewAddr(
				ctx, &taprpc.NewAddrRequest{
					AssetId:        a.AssetGenesis.AssetId,
					AssetVersion:   a.Version,
					AddressVersion: addrV2,
				},
			)
			require.ErrorContains(
				t.t, err, "collectible asset amount not one",
			)
		}
	}

	// Now sanity-check that we can actually list the transfer.
	err := wait.NoError(func() error {
		resp, err := t.tapd.ListTransfers(
			ctx, &taprpc.ListTransfersRequest{},
		)
		require.NoError(t.t, err)

		require.Len(t.t, resp.Transfers, len(rpcAssets))
		require.Len(t.t, resp.Transfers[0].Outputs, 2)

		firstOut := resp.Transfers[0].Outputs[0]
		require.EqualValues(t.t, 1, firstOut.Amount)
		require.Equal(
			t.t, addresses[0].AssetVersion, firstOut.AssetVersion,
		)

		firstIn := resp.Transfers[0].Inputs[0]
		require.Equal(
			t.t, rpcAssets[0].AssetGenesis.AssetId, firstIn.AssetId,
		)

		return nil
	}, defaultTimeout/2)
	require.NoError(t.t, err)

	// Let's make sure we can send all the assets back to the sender.
	// In order to force a split, we don't try to send the full
	// asset.
	for idx, a := range rpcAssets {
		// We can't split a collectible, so we send the whole asset
		// back.
		amount := a.Amount - 1
		if amount == 0 {
			amount = a.Amount
		}

		addr, events := NewAddrWithEventStream(
			t.t, t.tapd, &taprpc.NewAddrRequest{
				AssetId:      a.AssetGenesis.AssetId,
				Amt:          amount,
				AssetVersion: a.Version,
			},
		)
		addresses = append(addresses, addr)

		AssertAddrCreated(t.t, t.tapd, a, addr)

		sendResp, sendEvents := sendAssetsToAddr(t, secondTapd, addr)
		sendRespJSON, err := formatProtoJSON(sendResp)
		require.NoError(t.t, err)

		t.Logf("Got response from sending assets: %v", sendRespJSON)

		// Make sure that eventually we see a single event for the
		// address.
		AssertAddrEvent(t.t, t.tapd, addr, 1, statusDetected)

		// Mine a block to make sure the events are marked as confirmed.
		MineBlocks(t.t, t.lndHarness.Miner(), 1, 1)

		// Eventually the event should be marked as confirmed.
		AssertAddrEvent(t.t, t.tapd, addr, 1, statusConfirmed)

		// Make sure we have imported and finalized all proofs.
		AssertNonInteractiveRecvComplete(t.t, t.tapd, idx+1)
		AssertSendEventsComplete(t.t, addr.ScriptKey, sendEvents)

		// Make sure the receiver has received all events in order for
		// the address.
		AssertReceiveEvents(t.t, addr, events)
	}
}

// testAddressV2WithGroupKey tests that we can create an address with version 2
// that uses a group key, and that we can send assets to it. It also tests that
// we can send assets to the same address multiple times, using different
// amounts.
func testAddressV2WithGroupKey(t *harnessTest) {
	// We begin by minting a new asset group with a group key.
	firstTrancheReq := CopyRequest(issuableAssets[0])

	firstTranche := MintAssetsConfirmBatch(
		t.t, t.lndHarness.Miner(), t.tapd,
		[]*mintrpc.MintAssetRequest{firstTrancheReq},
	)
	firstAsset := firstTranche[0]
	firstAssetID := firstAsset.AssetGenesis.AssetId
	groupKey := firstAsset.AssetGroup.TweakedGroupKey

	// And then we mint a second tranche of the same asset group.
	secondTrancheReq := CopyRequest(firstTrancheReq)
	secondTrancheReq.Asset.Name = "itestbuxx-money-printer-brrr-tranche-2"
	secondTrancheReq.Asset.GroupedAsset = true
	secondTrancheReq.Asset.NewGroupedAsset = false
	secondTrancheReq.Asset.GroupKey = groupKey

	secondTranche := MintAssetsConfirmBatch(
		t.t, t.lndHarness.Miner(), t.tapd,
		[]*mintrpc.MintAssetRequest{secondTrancheReq},
	)
	secondAsset := secondTranche[0]
	secondAssetID := secondAsset.AssetGenesis.AssetId

	totalAmount := firstAsset.Amount + secondAsset.Amount
	t.Logf("Minted %d units for group %x", totalAmount, groupKey)

	// Now we can create an address with the group key.
	// We'll make a second node now that'll be the receiver of all the
	// assets made above.
	bobLnd := t.lndHarness.NewNodeWithCoins("Bob", nil)
	bobTapd := setupTapdHarness(t.t, t, bobLnd, t.universeServer)
	defer func() {
		require.NoError(t.t, bobTapd.stop(!*noDelete))
	}()

	ctx := context.Background()

	// We don't want the user to be able to create a V2 address that just
	// specifies the asset ID but is for a grouped asset.
	_, err := bobTapd.NewAddr(ctx, &taprpc.NewAddrRequest{
		AddressVersion: taprpc.AddrVersion_ADDR_VERSION_V2,
		AssetId:        firstAssetID,
	})
	require.ErrorContains(
		t.t, err, "version 2 addresses for grouped assets must use "+
			"group key only",
	)

	groupAddrBob, addrEvents := NewAddrWithEventStream(
		t.t, bobTapd, &taprpc.NewAddrRequest{
			AddressVersion: taprpc.AddrVersion_ADDR_VERSION_V2,
			GroupKey:       groupKey,
		},
	)

	t.Logf("Got group addr: %v", toJSON(t.t, groupAddrBob))

	sendResp, err := t.tapd.SendAsset(ctx, &taprpc.SendAssetRequest{
		AddressesWithAmounts: []*taprpc.AddressWithAmount{
			{
				TapAddr: groupAddrBob.Encoded,
				Amount:  totalAmount,
			},
		},
	})
	require.NoError(t.t, err)

	t.Logf("Sent asset to group addr: %v", toJSON(t.t, sendResp))

	AssertAssetOutboundTransferWithOutputs(
		t.t, t.lndHarness.Miner(), t.tapd,
		sendResp.Transfer, [][]byte{firstAssetID, secondAssetID},
		[]uint64{firstAsset.Amount, secondAsset.Amount}, 0, 1, 2, true,
	)
	AssertReceiveEventsCustom(t.t, addrEvents, []taprpc.AddrEventStatus{
		statusConfirmed,
		proofReceived,
	})
	AssertAddrEventByStatus(t.t, bobTapd, statusCompleted, 1)
	AssertBalanceByGroup(
		t.t, bobTapd, hex.EncodeToString(groupKey), totalAmount,
		WithNumUtxos(2),
	)

	// We now make sure we can spend those assets again by sending
	// them back to ourselves, using an address with an amount.
	groupAddrBob2, _ := NewAddrWithEventStream(
		t.t, bobTapd, &taprpc.NewAddrRequest{
			Amt:            totalAmount,
			AddressVersion: addrV2,
			GroupKey:       groupKey,
		},
	)

	t.Logf("Got group addr: %v", toJSON(t.t, groupAddrBob2))

	_, err = bobTapd.SendAsset(ctx, &taprpc.SendAssetRequest{
		AddressesWithAmounts: []*taprpc.AddressWithAmount{
			{
				TapAddr: groupAddrBob2.Encoded,
			},
		},
	})
	require.NoError(t.t, err)

	MineBlocks(t.t, t.lndHarness.Miner(), 1, 1)
	AssertAddrEventByStatus(t.t, bobTapd, statusCompleted, 1)
	AssertBalanceByGroup(
		t.t, bobTapd, hex.EncodeToString(groupKey), totalAmount,
		WithNumUtxos(2),
	)

	// We now make sure we can send to two different addresses of the same
	// group at the same time, using different amounts, in the same
	// transaction.
	groupAddrAlice1, _ := NewAddrWithEventStream(
		t.t, t.tapd, &taprpc.NewAddrRequest{
			AddressVersion: addrV2,
			GroupKey:       groupKey,
		},
	)
	groupAddrAlice2, _ := NewAddrWithEventStream(
		t.t, t.tapd, &taprpc.NewAddrRequest{
			AddressVersion: addrV2,
			GroupKey:       groupKey,
		},
	)
	t.Logf("Got group addr: %v", toJSON(t.t, groupAddrAlice1))
	t.Logf("Got group addr: %v", toJSON(t.t, groupAddrAlice2))

	sendResp3, err := bobTapd.SendAsset(ctx, &taprpc.SendAssetRequest{
		AddressesWithAmounts: []*taprpc.AddressWithAmount{
			{
				TapAddr: groupAddrAlice1.Encoded,
				Amount:  totalAmount/2 - 50,
			},
			{
				TapAddr: groupAddrAlice2.Encoded,
				Amount:  totalAmount/2 + 50,
			},
		},
	})
	require.NoError(t.t, err)

	AssertAssetOutboundTransferWithOutputs(
		t.t, t.lndHarness.Miner(), bobTapd,
		sendResp3.Transfer, [][]byte{firstAssetID, secondAssetID},
		[]uint64{totalAmount/2 - 50, 50, totalAmount / 2}, 1, 2, 3,
		true,
	)
	AssertBalanceByGroup(
		t.t, t.tapd, hex.EncodeToString(groupKey), totalAmount,
		WithNumUtxos(4),
	)
	AssertAddrEventByStatus(t.t, t.tapd, statusCompleted, 2)

	// The sending node should only have two tombstone outputs, but the
	// total value should be zero.
	AssertBalanceByGroup(
		t.t, bobTapd, hex.EncodeToString(groupKey), 0, WithNumUtxos(2),
		WithAllScriptKeyTypes(),
	)

	// And finally, we make sure we can use Bob's very first address again
	// to send assets. This will spend the largest UTXO by default, which
	// we'll need to know to make the assertion below.
	bobUtxo := LargestUtxo(t.t, t.tapd, nil, groupKey)
	sendResp4, err := t.tapd.SendAsset(ctx, &taprpc.SendAssetRequest{
		AddressesWithAmounts: []*taprpc.AddressWithAmount{
			{
				TapAddr: groupAddrBob.Encoded,
				Amount:  1234,
			},
		},
	})
	require.NoError(t.t, err)

	AssertAssetOutboundTransferWithOutputs(
		t.t, t.lndHarness.Miner(), t.tapd,
		sendResp4.Transfer, [][]byte{bobUtxo.AssetGenesis.AssetId},
		[]uint64{bobUtxo.Amount - 1234, 1234}, 1, 2, 2, true,
	)
	AssertAddrEventByStatus(t.t, bobTapd, statusCompleted, 3)
	AssertBalanceByGroup(
		t.t, bobTapd, hex.EncodeToString(groupKey), 1234,
		WithNumUtxos(2),
	)
}

// testAddressV2WithGroupKeyMultipleRoundTrips tests what we can send assets
// back and forth multiple times using V2 addresses.
func testAddressV2WithGroupKeyMultipleRoundTrips(t *harnessTest) {
	// We begin by minting a new asset group with a group key.
	firstTrancheReq := CopyRequest(issuableAssets[0])

	firstTrancheReq.Asset.Amount = 212e5

	firstTranche := MintAssetsConfirmBatch(
		t.t, t.lndHarness.Miner(), t.tapd,
		[]*mintrpc.MintAssetRequest{firstTrancheReq},
	)
	firstAsset := firstTranche[0]
	firstAssetID := firstAsset.AssetGenesis.AssetId
	groupKey := firstAsset.AssetGroup.TweakedGroupKey

	// And then we mint a second tranche of the same asset group.
	secondTrancheReq := CopyRequest(firstTrancheReq)
	secondTrancheReq.Asset.Name = "itestbuxx-money-printer-brrr-tranche-2"
	secondTrancheReq.Asset.GroupedAsset = true
	secondTrancheReq.Asset.NewGroupedAsset = false
	secondTrancheReq.Asset.GroupKey = groupKey

	secondTrancheReq.Asset.Amount = 202e5

	secondTranche := MintAssetsConfirmBatch(
		t.t, t.lndHarness.Miner(), t.tapd,
		[]*mintrpc.MintAssetRequest{secondTrancheReq},
	)
	secondAsset := secondTranche[0]
	secondAssetID := secondAsset.AssetGenesis.AssetId

	// And then we mint a third tranche of the same asset group.
	thirdTrancheReq := CopyRequest(firstTrancheReq)
	thirdTrancheReq.Asset.Name = "itestbuxx-money-printer-brrr-tranche-3"
	thirdTrancheReq.Asset.GroupedAsset = true
	thirdTrancheReq.Asset.NewGroupedAsset = false
	thirdTrancheReq.Asset.GroupKey = groupKey

	thirdTrancheReq.Asset.Amount = 182e5

	thirdTranche := MintAssetsConfirmBatch(
		t.t, t.lndHarness.Miner(), t.tapd,
		[]*mintrpc.MintAssetRequest{thirdTrancheReq},
	)
	thirdAsset := thirdTranche[0]
	thirdAssetID := thirdAsset.AssetGenesis.AssetId

	totalAmount := firstAsset.Amount + secondAsset.Amount +
		thirdAsset.Amount
	t.Logf("Minted %d units for group %x", totalAmount, groupKey)

	// Now we can create an address with the group key.
	// We'll make a second node now that'll be the receiver of all the
	// assets made above.
	bobLnd := t.lndHarness.NewNodeWithCoins("Bob", nil)
	bobTapd := setupTapdHarness(t.t, t, bobLnd, t.universeServer)
	defer func() {
		require.NoError(t.t, bobTapd.stop(!*noDelete))
	}()

	groupAddrBob, _ := NewAddrWithEventStream(
		t.t, bobTapd, &taprpc.NewAddrRequest{
			AddressVersion: taprpc.AddrVersion_ADDR_VERSION_V2,
			GroupKey:       groupKey,
		},
	)

	t.Logf("Got group addr: %v", toJSON(t.t, groupAddrBob))

	currentTransferIdx := -1
	numTransfers := 0

	bobCurrentTransferIdx := -1
	bobNumTransfers := 0

	// We send the first tranche from alice to bob.
	currentTransferIdx += 1
	numTransfers += 1

	ctx := context.Background()
	sendResp, err := t.tapd.SendAsset(ctx, &taprpc.SendAssetRequest{
		AddressesWithAmounts: []*taprpc.AddressWithAmount{
			{
				TapAddr: groupAddrBob.Encoded,
				Amount:  firstAsset.Amount,
			},
		},
	})
	require.NoError(t.t, err)
	t.Logf("Sent asset to group addr: %v", toJSON(t.t, sendResp))
	AssertAssetOutboundTransferWithOutputs(
		t.t, t.lndHarness.Miner(), t.tapd,
		sendResp.Transfer, [][]byte{firstAssetID},
		[]uint64{firstAsset.Amount}, currentTransferIdx,
		numTransfers, 1, true,
	)

	AssertAddrEventByStatus(t.t, bobTapd, statusCompleted, numTransfers)

	// Then we send the second tranche from alice to bob.
	currentTransferIdx += 1
	numTransfers += 1

	sendResp, err = t.tapd.SendAsset(ctx, &taprpc.SendAssetRequest{
		AddressesWithAmounts: []*taprpc.AddressWithAmount{
			{
				TapAddr: groupAddrBob.Encoded,
				Amount:  secondAsset.Amount,
			},
		},
	})
	require.NoError(t.t, err)
	t.Logf("Sent asset to group addr: %v", toJSON(t.t, sendResp))
	AssertAssetOutboundTransferWithOutputs(
		t.t, t.lndHarness.Miner(), t.tapd,
		sendResp.Transfer, [][]byte{secondAssetID},
		[]uint64{secondAsset.Amount}, currentTransferIdx,
		numTransfers, 1, true,
	)

	AssertAddrEventByStatus(t.t, bobTapd, statusCompleted, numTransfers)

	// And now the third tranche from alice to bob.
	currentTransferIdx += 1
	numTransfers += 1

	sendResp, err = t.tapd.SendAsset(ctx, &taprpc.SendAssetRequest{
		AddressesWithAmounts: []*taprpc.AddressWithAmount{
			{
				TapAddr: groupAddrBob.Encoded,
				Amount:  thirdAsset.Amount,
			},
		},
	})
	require.NoError(t.t, err)
	t.Logf("Sent asset to group addr: %v", toJSON(t.t, sendResp))
	AssertAssetOutboundTransferWithOutputs(
		t.t, t.lndHarness.Miner(), t.tapd,
		sendResp.Transfer, [][]byte{thirdAssetID},
		[]uint64{thirdAsset.Amount}, currentTransferIdx,
		numTransfers, 1, true,
	)

	AssertAddrEventByStatus(t.t, bobTapd, statusCompleted, numTransfers)

	// We now make sure we can spend those assets again by sending
	// them from bob back to Alice, using an address with an amount.
	// this time, we'll send back all 3 tranches at once.
	groupAddrAlice, _ := NewAddrWithEventStream(
		t.t, t.tapd, &taprpc.NewAddrRequest{
			Amt:            totalAmount,
			AddressVersion: addrV2,
			GroupKey:       groupKey,
		},
	)

	t.Logf("Got group addr: %v", toJSON(t.t, groupAddrAlice))

	bobCurrentTransferIdx += 1
	bobNumTransfers += 1

	sendResp, err = bobTapd.SendAsset(ctx, &taprpc.SendAssetRequest{
		AddressesWithAmounts: []*taprpc.AddressWithAmount{
			{
				TapAddr: groupAddrAlice.Encoded,
			},
		},
	})
	require.NoError(t.t, err)

	t.Logf("Sent asset to group addr: %v", toJSON(t.t, sendResp))

	MineBlocks(t.t, t.lndHarness.Miner(), 1, 1)

	AssertAddrEventByStatus(t.t, t.tapd, statusCompleted, bobNumTransfers)

	// Now we send back from alice to bob again, but this time all at once
	// instead of individually.
	for i := 0; i < 4; i++ {
		currentTransferIdx += 1
		numTransfers += 1

		sendResp, err = t.tapd.SendAsset(ctx, &taprpc.SendAssetRequest{
			AddressesWithAmounts: []*taprpc.AddressWithAmount{
				{
					TapAddr: groupAddrBob.Encoded,
					Amount:  totalAmount,
				},
			},
		})
		require.NoError(t.t, err)
		t.Logf("Sent asset to group addr: %v", toJSON(t.t, sendResp))
		MineBlocks(t.t, t.lndHarness.Miner(), 1, 1)
		AssertAddrEventByStatus(
			t.t, bobTapd, statusCompleted, numTransfers,
		)

		// We again return all three tranches back to Alice.
		bobCurrentTransferIdx += 1
		bobNumTransfers += 1

		addrReq := []*taprpc.AddressWithAmount{
			{
				TapAddr: groupAddrAlice.Encoded,
			},
		}
		sendResp, err = bobTapd.SendAsset(
			ctx, &taprpc.SendAssetRequest{
				AddressesWithAmounts: addrReq,
			},
		)
		require.NoError(t.t, err)
		t.Logf("Sent asset to group addr: %v", toJSON(t.t, sendResp))
		MineBlocks(t.t, t.lndHarness.Miner(), 1, 1)
		AssertAddrEventByStatus(
			t.t, t.tapd, statusCompleted, bobNumTransfers,
		)
	}

	// We now send each tranche back to bob individually, to make sure they
	// are spendable individually.
	amounts := []uint64{
		firstAsset.Amount, secondAsset.Amount, thirdAsset.Amount,
	}
	assetIDs := [][]byte{
		firstAssetID, secondAssetID, thirdAssetID,
	}
	for idx, amount := range amounts {
		currentTransferIdx += 1
		numTransfers += 1

		sendResp, err = t.tapd.SendAsset(ctx, &taprpc.SendAssetRequest{
			AddressesWithAmounts: []*taprpc.AddressWithAmount{
				{
					TapAddr: groupAddrBob.Encoded,
					Amount:  amount,
				},
			},
		})
		require.NoError(t.t, err)
		t.Logf("Sent asset to group addr: %v", toJSON(t.t, sendResp))
		AssertAssetOutboundTransferWithOutputs(
			t.t, t.lndHarness.Miner(), t.tapd,
			sendResp.Transfer, [][]byte{assetIDs[idx]},
			[]uint64{amount}, currentTransferIdx, numTransfers, 1,
			true,
		)

		AssertAddrEventByStatus(
			t.t, bobTapd, statusCompleted, numTransfers,
		)
	}
}

// testAddressV2SelfSend exercises repeated self-sends to a single reusable
// V2 group address on the same node, asserting that each send produces a
// distinct AddrEvent. Regression coverage for issue #2148, where the
// second self-send was silently dropped because the per-send unique script
// key became locally known after the first receive.
func testAddressV2SelfSend(t *harnessTest) {
	// Mint a single grouped asset on the only node (t.tapd). The bug
	// requires the same asset ID across both sends so that
	// DeriveUniqueScriptKey yields the same derived key each time.
	mintReq := CopyRequest(issuableAssets[0])
	mintReq.Asset.Amount = 1000

	tranche := MintAssetsConfirmBatch(
		t.t, t.lndHarness.Miner(), t.tapd,
		[]*mintrpc.MintAssetRequest{mintReq},
	)
	mintedAsset := tranche[0]
	groupKey := mintedAsset.AssetGroup.TweakedGroupKey

	// Create a reusable amountless V2 group address on the same node;
	// this is the self-send case.
	ctx := context.Background()
	selfAddr, err := t.tapd.NewAddr(ctx, &taprpc.NewAddrRequest{
		AddressVersion: addrV2,
		GroupKey:       groupKey,
	})
	require.NoError(t.t, err)
	t.Logf("Got self group addr: %v", toJSON(t.t, selfAddr))

	// First self-send.
	_, err = t.tapd.SendAsset(ctx, &taprpc.SendAssetRequest{
		AddressesWithAmounts: []*taprpc.AddressWithAmount{
			{
				TapAddr: selfAddr.Encoded,
				Amount:  1,
			},
		},
	})
	require.NoError(t.t, err)
	MineBlocks(t.t, t.lndHarness.Miner(), 1, 1)
	AssertAddrEventByStatus(t.t, t.tapd, statusCompleted, 1)

	// Second self-send to the same reusable V2 address. Without the
	// fix in #2148 this would silently produce no new AddrEvent and
	// the assertion below would fail.
	_, err = t.tapd.SendAsset(ctx, &taprpc.SendAssetRequest{
		AddressesWithAmounts: []*taprpc.AddressWithAmount{
			{
				TapAddr: selfAddr.Encoded,
				Amount:  1,
			},
		},
	})
	require.NoError(t.t, err)
	MineBlocks(t.t, t.lndHarness.Miner(), 1, 1)
	AssertAddrEventByStatus(t.t, t.tapd, statusCompleted, 2)
}

// testAddressV2WithGroupKeyRestart tests that we can re-try and properly
// continue the address v2 send process in various scenarios.
func testAddressV2WithGroupKeyRestart(t *harnessTest) {
	ctx := context.Background()

	// We start by minting an asset group with a group key. We'll only use
	// one tranche for this test.
	firstTranche := MintAssetsConfirmBatch(
		t.t, t.lndHarness.Miner(), t.tapd,
		[]*mintrpc.MintAssetRequest{issuableAssets[0]},
	)
	firstAsset := firstTranche[0]
	firstAssetID := firstAsset.AssetGenesis.AssetId
	groupKey := firstAsset.AssetGroup.TweakedGroupKey

	// Now we can create two more tapd nodes that we can start and stop
	// independently. To save some time, we'll use the same lnd node.
	bobLnd := t.lndHarness.NewNodeWithCoins("Bob", nil)
	bobTapd := setupTapdHarness(t.t, t, bobLnd, t.universeServer)
	defer func() {
		require.NoError(t.t, bobTapd.stop(!*noDelete))
	}()
	charlieLnd := t.lndHarness.NewNodeWithCoins("Charlie", nil)
	charlieTapd := setupTapdHarness(t.t, t, charlieLnd, t.universeServer)
	defer func() {
		require.NoError(t.t, charlieTapd.stop(!*noDelete))
	}()

	// We now create an address with the group key on Bob's and Charlie's
	// tapd node.
	bobAddr, err := bobTapd.NewAddr(ctx, &taprpc.NewAddrRequest{
		AddressVersion: addrV2,
		GroupKey:       groupKey,
	})
	require.NoError(t.t, err)
	charlieAddr, err := charlieTapd.NewAddr(ctx, &taprpc.NewAddrRequest{
		AddressVersion: addrV2,
		GroupKey:       groupKey,
	})
	require.NoError(t.t, err)

	// We also create an address for Charlie that uses Bob as the universe,
	// to make sure that Charlie can receive two transfers from different
	// auth mailboxes at the same time.
	charlieAddrBobUni, err := charlieTapd.NewAddr(
		ctx, &taprpc.NewAddrRequest{
			AddressVersion: addrV2,
			GroupKey:       groupKey,
			ProofCourierAddr: fmt.Sprintf(
				"%s://%s", proof.UniverseRpcCourierType,
				bobTapd.rpcHost(),
			),
		},
	)
	require.NoError(t.t, err)

	// We wait a bit for the two nodes to connect to the universe server for
	// the initial proof courier ping check.
	time.Sleep(500 * time.Millisecond)

	// We now stop Bob and Charlie's tapd nodes. We can't stop the universe
	// yet, because the preliminary ping will attempt to connect to it.
	t.Logf("Stopping Bob and Charlie's tapd nodes...")
	require.NoError(t.t, bobTapd.stop(false))
	require.NoError(t.t, charlieTapd.stop(false))

	// We should still be able to send assets to the address, but we won't
	// be able to complete the send process past the proof courier step.
	// This is because the tapd nodes are stopped, so they won't be able to
	const (
		bobAmount     = 200
		charlieAmount = 300
	)
	sendResp, sendEvents := sendAsset(
		t, t.tapd, withAddV2Receiver(bobAmount, bobAddr),
		withAddV2Receiver(charlieAmount, charlieAddr),
	)

	// Now that we've sent the assets, we can stop the universe server.
	require.NoError(t.t, t.universeServer.Stop())

	time.Sleep(500 * time.Millisecond)

	// Mine a block to make sure the events are marked as confirmed.
	t.Logf("Universe stopped, going to mine a block to confirm the send...")
	_ = MineBlocks(t.t, t.lndHarness.Miner(), 1, 1)

	AssertSendEvents(
		t.t, nil, sendEvents, tapfreighter.SendStateWaitTxConf,
		tapfreighter.SendStateStorePostAnchorTxConf,
	)

	// We now restart the sender and then start the universe server again.
	// The send event should then eventually complete.
	t.Logf("Restarting tapd node...")
	_ = sendEvents.CloseSend()
	sendEvents.Cancel()
	require.NoError(t.t, t.tapd.stop(false))
	require.NoError(t.t, t.tapd.start(false))

	t.Logf("Restarted tapd node, registering for send events...")
	ctxc, streamCancel := context.WithCancel(context.Background())
	stream, err := t.tapd.SubscribeSendEvents(
		ctxc, &taprpc.SubscribeSendEventsRequest{
			FilterLabel: sendResp.Transfer.Label,
		},
	)
	require.NoError(t.t, err)

	// Formulate a subscription handler for the send event stream.
	sendEvents = &EventSubscription[*taprpc.SendEvent]{
		ClientEventStream: stream,
		Cancel:            streamCancel,
	}

	t.Logf("Starting universe server...")
	require.NoError(t.t, t.universeServer.Start(nil))

	AssertSendEvents(
		t.t, nil, sendEvents,
		tapfreighter.SendStateTransferProofs,
		tapfreighter.SendStateComplete,
	)
	_ = sendEvents.CloseSend()
	sendEvents.Cancel()

	// We now start Bob and expect it to detect and import the transfer.
	t.Logf("Starting Bob's tapd node...")
	require.NoError(t.t, bobTapd.start(false))

	AssertAddrEventByStatus(t.t, bobTapd, statusCompleted, 1)
	AssertBalanceByGroup(
		t.t, bobTapd, hex.EncodeToString(groupKey), bobAmount,
		WithNumUtxos(1),
	)

	// And we restart Bob to make sure it doesn't process the same messages
	// again.
	t.Logf("Restarting Bob's tapd node...")
	require.NoError(t.t, bobTapd.stop(false))
	require.NoError(t.t, bobTapd.start(false))

	AssertBalanceByGroup(
		t.t, bobTapd, hex.EncodeToString(groupKey), bobAmount,
		WithNumUtxos(1),
	)

	// We now forward the assets from Bob to Charlie, using the address
	// where Bob is the universe.
	sendResp2, err := bobTapd.SendAsset(ctx, &taprpc.SendAssetRequest{
		AddressesWithAmounts: []*taprpc.AddressWithAmount{
			{
				TapAddr: charlieAddrBobUni.Encoded,
				Amount:  bobAmount / 2,
			},
		},
	})
	require.NoError(t.t, err)

	AssertAssetOutboundTransferWithOutputs(
		t.t, t.lndHarness.Miner(), bobTapd,
		sendResp2.Transfer, [][]byte{firstAssetID},
		[]uint64{bobAmount / 2, bobAmount / 2}, 0, 1, 2, true,
	)

	AssertBalanceByGroup(
		t.t, bobTapd, hex.EncodeToString(groupKey), bobAmount/2,
		WithNumUtxos(1),
	)

	t.Logf("Starting Charlies's tapd node...")
	require.NoError(t.t, charlieTapd.start(false))

	AssertAddrEventByStatus(t.t, charlieTapd, statusCompleted, 2)
	AssertBalanceByGroup(
		t.t, charlieTapd, hex.EncodeToString(groupKey),
		charlieAmount+bobAmount/2, WithNumUtxos(2),
	)
}

// testAddressV2ImportFailsWithoutCourier verifies that tapd remains running
// when creating a V2 address with an unreachable mailbox courier and the
// upfront connection check is skipped. The custodian fails to subscribe to the
// mailbox, the address import fails as expected, and the failure does not cause
// tapd to crash or terminate.
func testAddressV2ImportFailsWithoutCourier(t *harnessTest) {
	ctx := context.Background()

	// Spin up a dedicated tapd with aggressive backoff so the mailbox
	// subscription fails quickly within the test deadline.
	lndHarness := t.lndHarness.NewNodeWithCoins("AddrV2CourierFail", nil)
	tapd := setupTapdHarness(
		t.t, t, lndHarness, t.universeServer,
		func(p *tapdHarnessParams) {
			p.proofSendBackoffCfg = &proof.BackoffCfg{
				NumTries: 1,
			}
		},
	)
	defer func() {
		require.NoError(t.t, tapd.stop(!*noDelete))
	}()

	assets := MintAssetsConfirmBatch(
		t.t, t.lndHarness.Miner(), tapd,
		[]*mintrpc.MintAssetRequest{simpleAssets[0]},
	)
	asset := assets[0]

	badCourier := fmt.Sprintf(
		"%s://%s", proof.AuthMailboxUniRpcCourierType,
		"nonexistent.invalid:65500",
	)

	t.Logf("Trying to create an address with bad mailbox %s", badCourier)
	_, err := tapd.NewAddr(ctx, &taprpc.NewAddrRequest{
		AssetId:          asset.AssetGenesis.AssetId,
		Amt:              asset.Amount,
		AssetVersion:     asset.Version,
		AddressVersion:   addrV2,
		ProofCourierAddr: badCourier,

		// Skip the upfront connection check, so we can test the
		// authmailbox subscription attempt failure.
		SkipProofCourierConnCheck: true,
	})
	require.Error(t.t, err)
	require.Contains(
		t.t, err.Error(), "unable to start mailbox subscription",
	)

	t.Logf("Ensure tapd is still up and running")
	infoCtx, infoCancel := context.WithTimeout(ctx, defaultWaitTimeout)
	defer infoCancel()

	_, err = tapd.GetInfo(infoCtx, &taprpc.GetInfoRequest{})
	require.NoError(t.t, err)
	t.Logf("Tapd is still up and running")
}

// testAddressV2UndisclosedAsset makes sure a V2 address receive whose anchor
// output also commits to an asset the sender does not disclose is refused. A
// wallet must re-anchor every asset of an output it spends, so it could never
// spend that output.
func testAddressV2UndisclosedAsset(t *harnessTest) {
	ctx := context.Background()
	miner := t.lndHarness.Miner()

	// The sender pays with the first asset and hides the second one in
	// the receiver's anchor output. Separate batches keep the two assets
	// in separate anchors.
	paid := MintAssetsConfirmBatch(
		t.t, miner, t.tapd,
		[]*mintrpc.MintAssetRequest{simpleAssets[0]},
	)[0]
	hidden := MintAssetsConfirmBatch(
		t.t, miner, t.tapd,
		[]*mintrpc.MintAssetRequest{simpleAssets[1]},
	)[0]

	var hiddenID asset.ID
	copy(hiddenID[:], hidden.AssetGenesis.AssetId)

	bobLnd := t.lndHarness.NewNodeWithCoins("Bob", nil)
	bobTapd := setupTapdHarness(t.t, t, bobLnd, t.universeServer)
	defer func() {
		require.NoError(t.t, bobTapd.stop(!*noDelete))
	}()

	newAddr := func(tapd *tapdHarness) *taprpc.Addr {
		addr, err := tapd.NewAddr(ctx, &taprpc.NewAddrRequest{
			AssetId:        paid.AssetGenesis.AssetId,
			AddressVersion: addrV2,
		})
		require.NoError(t.t, err)

		return addr
	}

	// Bob first receives a regular payment.
	const firstAmt, secondAmt, returnAmt = 1000, 2000, 100
	sendAsset(t, t.tapd, withAddV2Receiver(firstAmt, newAddr(bobTapd)))
	MineBlocks(t.t, miner, 1, 1)
	AssertAddrEventByStatus(t.t, bobTapd, statusCompleted, 1)
	AssertBalanceByID(t.t, bobTapd, paid.AssetGenesis.AssetId, firstAmt)

	// The second payment shares its anchor output with the hidden asset.
	secondAddr, events := NewAddrWithEventStream(
		t.t, bobTapd, &taprpc.NewAddrRequest{
			AssetId:        paid.AssetGenesis.AssetId,
			AddressVersion: addrV2,
		},
	)
	template := &wrpc.TxTemplate{
		AddressesWithAmounts: []*taprpc.AddressWithAmount{{
			TapAddr: secondAddr.Encoded,
			Amount:  secondAmt,
		}},
	}
	fundResp, err := t.tapd.FundVirtualPsbt(
		ctx, &wrpc.FundVirtualPsbtRequest{
			Template: &wrpc.FundVirtualPsbtRequest_Raw{
				Raw: template,
			},
		},
	)
	require.NoError(t.t, err)
	paidPkt, err := tappsbt.Decode(fundResp.FundedPsbt)
	require.NoError(t.t, err)

	var bobOut *tappsbt.VOutput
	for _, vOut := range paidPkt.Outputs {
		if vOut.Address != nil {
			bobOut = vOut
		}
	}
	require.NotNil(t.t, bobOut)

	scriptKey, internalKey := DeriveKeys(t.t, t.tapd)
	hiddenPkt := tappsbt.ForInteractiveSend(
		hiddenID, hidden.Amount, scriptKey, 0, 0,
		bobOut.AnchorOutputIndex, internalKey, asset.V0, chainParams,
	)
	hiddenFund := fundPacket(t, t.tapd, hiddenPkt)
	hiddenPkt, err = tappsbt.Decode(hiddenFund.FundedPsbt)
	require.NoError(t.t, err)
	require.Len(t.t, hiddenPkt.Outputs, 1)

	hiddenOut := hiddenPkt.Outputs[0]
	hiddenOut.AnchorOutputIndex = bobOut.AnchorOutputIndex
	hiddenOut.AnchorOutputInternalKey = bobOut.AnchorOutputInternalKey
	hiddenOut.AnchorOutputBip32Derivation =
		bobOut.AnchorOutputBip32Derivation
	hiddenOut.AnchorOutputTaprootBip32Derivation =
		bobOut.AnchorOutputTaprootBip32Derivation
	hiddenOut.AnchorOutputTapscriptSibling =
		bobOut.AnchorOutputTapscriptSibling

	var signed [][]byte
	for _, vPkt := range []*tappsbt.VPacket{paidPkt, hiddenPkt} {
		signedPkt := signVirtualPacket(t.t, t.tapd, vPkt)
		rawPkt, err := tappsbt.Encode(signedPkt)
		require.NoError(t.t, err)

		signed = append(signed, rawPkt)
	}

	_, err = t.tapd.AnchorVirtualPsbts(ctx, &wrpc.AnchorVirtualPsbtsRequest{
		VirtualPsbts: signed,
	})
	require.NoError(t.t, err)
	MineBlocks(t.t, miner, 1, 1)

	// Bob refuses the second payment.
	time.AfterFunc(defaultWaitTimeout, events.Cancel)
	for {
		event, err := events.Recv()
		require.NoError(t.t, err)
		require.NotEqual(t.t, statusCompleted, event.Status)

		if strings.Contains(event.Error, "proofs do not disclose") {
			break
		}
	}
	events.Cancel()

	AssertAddrEventByStatus(t.t, bobTapd, statusCompleted, 1)
	AssertBalanceByID(t.t, bobTapd, paid.AssetGenesis.AssetId, firstAmt)

	// His first coin stays spendable.
	_, err = bobTapd.SendAsset(ctx, &taprpc.SendAssetRequest{
		AddressesWithAmounts: []*taprpc.AddressWithAmount{{
			TapAddr: newAddr(t.tapd).Encoded,
			Amount:  returnAmt,
		}},
	})
	require.NoError(t.t, err)

	MineBlocks(t.t, miner, 1, 1)
	AssertBalanceByID(
		t.t, bobTapd, paid.AssetGenesis.AssetId, firstAmt-returnAmt,
	)
}
