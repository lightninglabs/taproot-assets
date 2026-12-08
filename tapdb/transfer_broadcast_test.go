package tapdb

import (
	"bytes"
	"context"
	"database/sql"
	"math/rand"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/lightninglabs/taproot-assets/tapfreighter"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/stretchr/testify/require"
)

// TestTransferBroadcastState verifies the durable broadcast_at column,
// UnbroadcastParcels filtering, and OutboundParcel lifecycle flags exposed by
// QueryParcels and FetchTransferState.
func TestTransferBroadcastState(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	testDB := NewTestDB(t)
	_, assetsStore := newAssetStoreFromDB(testDB.BaseDB)
	executor := NewTransactionExecutor(
		testDB.BaseDB, func(tx *sql.Tx) *sqlc.Queries {
			return testDB.WithTx(tx)
		},
	)

	// Mint three distinct input assets on separate anchor outpoints so we
	// can exercise self-published, skip-broadcast, and watcher-abandoned
	// transfers independently.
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

	// Log a third unbroadcast transfer and abandon it through the watcher
	// compensation path (ApplyTransferAbandonment).
	parcelC := makeParcel(2, 50, false, 0x03)
	txidC := parcelC.AnchorTx.TxHash()
	require.NoError(t, assetsStore.LogPendingParcel(
		ctx, parcelC, leaseOwner, leaseExpiry,
	))

	err = executor.ExecTx(
		ctx, WriteTxOption(), func(q *sqlc.Queries) error {
			_, err := assetsStore.ApplyTransferAbandonment(
				ctx, q, txidC, nil,
			)
			return err
		},
	)
	require.NoError(t, err)

	stateC, err := assetsStore.FetchTransferState(ctx, txidC)
	require.NoError(t, err)
	require.True(t, stateC.Abandoned)
	require.True(t, stateC.Superseded)

	// Abandoned transfers must be excluded from UnbroadcastParcels and
	// PendingParcels while QueryParcels(pending=false) surfaces
	// Abandoned=true.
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
}
