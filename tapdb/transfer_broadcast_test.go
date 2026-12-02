package tapdb

import (
	"bytes"
	"context"
	"math/rand"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/tapfreighter"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/stretchr/testify/require"
)

// TestTransferBroadcastStateAndAbandonment verifies the durable broadcast_at
// column, UnbroadcastParcels filtering, and AbandonUnbroadcastTransfer lease
// release and guards.
func TestTransferBroadcastStateAndAbandonment(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, assetsStore, _ := newAssetStore(t)

	// Mint three distinct input assets on separate anchor outpoints so we
	// can create independent transfers as well as a rival transfer sharing
	// an input.
	assetGen := newAssetGenerator(t, 3, 3)
	scriptKeyA := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
		PubKey: test.RandPubKey(t),
		KeyLocator: keychain.KeyLocator{
			Family: test.RandInt[keychain.KeyFamily](),
			Index:  uint32(test.RandInt[int32]()),
		},
	})
	scriptKeyB := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
		PubKey: test.RandPubKey(t),
		KeyLocator: keychain.KeyLocator{
			Family: test.RandInt[keychain.KeyFamily](),
			Index:  uint32(test.RandInt[int32]()),
		},
	})
	scriptKeyC := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
		PubKey: test.RandPubKey(t),
		KeyLocator: keychain.KeyLocator{
			Family: test.RandInt[keychain.KeyFamily](),
			Index:  uint32(test.RandInt[int32]()),
		},
	})
	assetGen.genAssets(t, assetsStore, []assetDesc{
		{
			assetGen:    assetGen.assetGens[0],
			anchorPoint: assetGen.anchorPoints[0],
			scriptKey:   &scriptKeyA,
			amt:         100,
		},
		{
			assetGen:    assetGen.assetGens[1],
			anchorPoint: assetGen.anchorPoints[1],
			scriptKey:   &scriptKeyB,
			amt:         200,
		},
		{
			assetGen:    assetGen.assetGens[2],
			anchorPoint: assetGen.anchorPoints[2],
			scriptKey:   &scriptKeyC,
			amt:         50,
		},
	})

	inScriptKeys := []asset.ScriptKey{scriptKeyA, scriptKeyB, scriptKeyC}
	makeParcel := func(inIdx int, amount uint64,
		skipBroadcast bool, tag byte) *tapfreighter.OutboundParcel {

		tx := wire.NewMsgTx(2)
		inPoint := assetGen.anchorPoints[inIdx]
		tx.AddTxIn(wire.NewTxIn(&inPoint, nil, nil))
		tx.AddTxOut(&wire.TxOut{
			Value:    1000,
			PkScript: bytes.Repeat([]byte{tag}, 34),
		})
		txid := tx.TxHash()

		outKey := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
			PubKey: test.RandPubKey(t),
			KeyLocator: keychain.KeyLocator{
				Family: keychain.KeyFamily(rand.Int31()),
				Index:  uint32(rand.Int31()),
			},
		})
		inScriptKey := inScriptKeys[inIdx]
		transferTime := time.Now().UTC().Truncate(time.Second)
		inAssetID := assetGen.assetGens[inIdx].ID()
		assetRoot := bytes.Repeat([]byte{tag}, 32)
		merkleRoot := bytes.Repeat([]byte{tag + 1}, 32)

		return &tapfreighter.OutboundParcel{
			AnchorTx:              tx,
			AnchorTxHeightHint:    100,
			TransferTime:          transferTime,
			ChainFees:             500,
			SkipAnchorTxBroadcast: skipBroadcast,
			Inputs: []tapfreighter.TransferInput{{
				PrevID: asset.PrevID{
					OutPoint: inPoint,
					ID:       inAssetID,
					ScriptKey: asset.ToSerialized(
						inScriptKey.PubKey,
					),
				},
				Amount: amount,
			}},
			Outputs: []tapfreighter.TransferOutput{{
				Anchor: tapfreighter.Anchor{
					OutPoint: wire.OutPoint{
						Hash:  txid,
						Index: 0,
					},
					Value: 1000,
					InternalKey: keychain.KeyDescriptor{
						PubKey: test.RandPubKey(t),
					},
					TaprootAssetRoot: assetRoot,
					MerkleRoot:       merkleRoot,
				},
				ScriptKey:      outKey,
				ScriptKeyLocal: true,
				Amount:         amount,
				Position:       0,
			}},
		}
	}

	// Absent transfer reports ErrTransferNotFound.
	_, err := assetsStore.FetchTransferState(ctx, chainhash.Hash{0xaa})
	require.ErrorIs(t, err, tapfreighter.ErrTransferNotFound)

	// Log a self-published transfer (parcelA) and an external-broadcast
	// transfer (parcelB).
	parcelA := makeParcel(0, 100, false, 0x01)
	parcelB := makeParcel(1, 200, true, 0x02)
	leaseOwner := [32]byte{0x01}
	leaseExpiry := time.Now().Add(time.Hour)

	require.NoError(t, assetsStore.LogPendingParcel(
		ctx, parcelA, leaseOwner, leaseExpiry,
	))
	require.NoError(t, assetsStore.LogPendingParcel(
		ctx, parcelB, leaseOwner, leaseExpiry,
	))

	// Only parcelA should appear in UnbroadcastParcels; parcelB has
	// SkipAnchorTxBroadcast=true.
	unbroadcast, err := assetsStore.UnbroadcastParcels(ctx)
	require.NoError(t, err)
	require.Len(t, unbroadcast, 1)
	require.Equal(t, parcelA.AnchorTx.TxHash(),
		unbroadcast[0].AnchorTx.TxHash())
	require.True(t, unbroadcast[0].BroadcastAt.IsNone())
	require.False(t, unbroadcast[0].Abandoned)
	require.False(t, unbroadcast[0].Superseded)

	// Mark parcelA broadcast and verify COALESCE preserves the first
	// timestamp.
	txidA := parcelA.AnchorTx.TxHash()
	firstTime := time.Unix(1_700_000_000, 0).UTC()
	secondTime := time.Unix(1_700_000_500, 0).UTC()
	require.NoError(t, assetsStore.MarkTransferBroadcast(
		ctx, txidA, firstTime,
	))
	require.NoError(t, assetsStore.MarkTransferBroadcast(
		ctx, txidA, secondTime,
	))

	stateA, err := assetsStore.FetchTransferState(ctx, txidA)
	require.NoError(t, err)
	require.Equal(t, firstTime, stateA.BroadcastAt.UnwrapOr(time.Time{}))
	require.False(t, stateA.Abandoned)
	require.False(t, stateA.Superseded)

	// QueryParcels must expose BroadcastAt on OutboundParcel.
	queried, err := assetsStore.QueryParcels(ctx, &txidA, false)
	require.NoError(t, err)
	require.Len(t, queried, 1)
	require.Equal(
		t, firstTime, queried[0].BroadcastAt.UnwrapOr(time.Time{}),
	)

	// Now no unbroadcast pending parcels remain.
	unbroadcast, err = assetsStore.UnbroadcastParcels(ctx)
	require.NoError(t, err)
	require.Empty(t, unbroadcast)

	// AbandonUnbroadcastTransfer must be a no-op for an already-broadcast
	// transfer.
	require.NoError(t, assetsStore.AbandonUnbroadcastTransfer(ctx, txidA))
	stateA, err = assetsStore.FetchTransferState(ctx, txidA)
	require.NoError(t, err)
	require.False(t, stateA.Abandoned)

	// Log a third unbroadcast transfer on its own input and abandon it
	// before broadcast.
	parcelC := makeParcel(2, 50, false, 0x03)
	txidC := parcelC.AnchorTx.TxHash()
	require.NoError(t, assetsStore.LogPendingParcel(
		ctx, parcelC, leaseOwner, leaseExpiry,
	))

	// Confirm the input UTXO is leased before abandonment.
	utxoBefore, err := assetsStore.FetchManagedUTXO(
		ctx, assetGen.anchorPoints[2],
	)
	require.NoError(t, err)
	require.NotNil(t, utxoBefore.LeaseOwner)

	// Abandon before broadcast: transfer becomes abandoned & superseded,
	// input lease is released, and PendingParcels/UnbroadcastParcels
	// exclude it while QueryParcels(pending=false) surfaces Abandoned=true.
	require.NoError(t, assetsStore.AbandonUnbroadcastTransfer(ctx, txidC))

	utxoAfter, err := assetsStore.FetchManagedUTXO(
		ctx, assetGen.anchorPoints[2],
	)
	require.NoError(t, err)
	require.Empty(t, utxoAfter.LeaseOwner)

	stateC, err := assetsStore.FetchTransferState(ctx, txidC)
	require.NoError(t, err)
	require.True(t, stateC.Abandoned)
	require.True(t, stateC.Superseded)

	unbroadcast, err = assetsStore.UnbroadcastParcels(ctx)
	require.NoError(t, err)
	require.Empty(t, unbroadcast)

	pendingC, err := assetsStore.QueryParcels(ctx, &txidC, true)
	require.NoError(t, err)
	require.Empty(t, pendingC)

	allC, err := assetsStore.QueryParcels(ctx, &txidC, false)
	require.NoError(t, err)
	require.Len(t, allC, 1)
	require.True(t, allC[0].Abandoned)
	require.True(t, allC[0].Superseded)

	// Abandoning an unbroadcast rival that shares an input with live
	// parcelA must mark the rival abandoned without releasing parcelA's
	// input lease.
	parcelD := makeParcel(0, 100, false, 0x04)
	txidD := parcelD.AnchorTx.TxHash()
	require.NoError(t, assetsStore.LogPendingParcel(
		ctx, parcelD, leaseOwner, leaseExpiry,
	))
	require.NoError(t, assetsStore.AbandonUnbroadcastTransfer(ctx, txidD))

	stateD, err := assetsStore.FetchTransferState(ctx, txidD)
	require.NoError(t, err)
	require.True(t, stateD.Abandoned)
	require.True(t, stateD.Superseded)

	utxoShared, err := assetsStore.FetchManagedUTXO(
		ctx, assetGen.anchorPoints[0],
	)
	require.NoError(t, err)
	require.Equal(t, leaseOwner[:], utxoShared.LeaseOwner)
}
