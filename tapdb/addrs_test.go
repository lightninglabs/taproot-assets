package tapdb

import (
	"bytes"
	"context"
	"database/sql"
	"math/rand"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/lndclient"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/lightningnetwork/lnd/clock"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/stretchr/testify/require"
)

var (
	chainParams = &address.RegressionNetTap
)

// newAddrBook makes a new instance of the TapAddressBook book.
func newAddrBook(t *testing.T,
	clock clock.Clock) (*TapAddressBook, sqlc.Querier) {

	db := NewTestDB(t)

	txCreator := func(tx *sql.Tx) AddrBook {
		return db.WithTx(tx)
	}

	addrTx := NewTransactionExecutor(db, txCreator)
	return NewTapAddressBook(addrTx, chainParams, clock), db
}

func confirmTx(tx *lndclient.Transaction) {
	blockHash := test.RandHash()
	tx.Confirmations = rand.Int31n(50) + 1
	tx.BlockHash = blockHash.String()
	tx.BlockHeight = rand.Int31n(700_000)
}

func randWalletTx() *lndclient.Transaction {
	tx := &lndclient.Transaction{
		Tx:          wire.NewMsgTx(2),
		Timestamp:   time.Now(),
		BlockHeight: rand.Int31n(700_000),
		BlockHash:   test.RandHash().String(),
	}
	numInputs := rand.Intn(10) + 1
	numOutputs := rand.Intn(5) + 1

	for idx := 0; idx < numInputs; idx++ {
		in := &wire.TxIn{}
		_, _ = rand.Read(in.PreviousOutPoint.Hash[:])
		in.PreviousOutPoint.Index = rand.Uint32()
		tx.Tx.AddTxIn(in)
		tx.PreviousOutpoints = append(
			tx.PreviousOutpoints, &lnrpc.PreviousOutPoint{
				Outpoint:    in.PreviousOutPoint.String(),
				IsOurOutput: rand.Int31()%2 == 0,
			},
		)
	}
	for idx := 0; idx < numOutputs; idx++ {
		out := &wire.TxOut{
			Value: rand.Int63n(5000000),
		}
		out.PkScript = make([]byte, 34)
		_, _ = rand.Read(out.PkScript)
		tx.Tx.AddTxOut(out)
		tx.OutputDetails = append(
			tx.OutputDetails, &lnrpc.OutputDetail{
				Amount:       out.Value,
				IsOurAddress: rand.Int31()%2 == 0,
			},
		)
	}

	return tx
}

func randOutputs(t *testing.T) map[asset.ID]address.AssetOutput {
	numOutputs := test.RandIntn(10)
	outputs := make(map[asset.ID]address.AssetOutput, numOutputs)
	for j := 0; j < numOutputs; j++ {
		assetID := asset.RandID(t)
		amount := rand.Uint64() % 100_000
		outputs[assetID] = address.AssetOutput{
			Amount: amount,
			ScriptKey: asset.NewScriptKeyBip86(
				keychain.KeyDescriptor{
					PubKey: test.RandPubKey(t),
				},
			),
		}
	}
	return outputs
}

// assertEqualAddrs makes sure the given actual addresses match the expected
// ones.
func assertEqualAddrs(t *testing.T, expected, actual []address.AddrWithKeyInfo) {
	require.Len(t, actual, len(expected))
	for idx := range actual {
		assertEqualAddr(t, expected[idx], actual[idx])
	}
}

// assertEqualAddr makes sure the given actual address matches the expected
// one
func assertEqualAddr(t *testing.T, expected, actual address.AddrWithKeyInfo) {
	t.Helper()

	// Time values cannot be compared based on their struct contents
	// since the same time can be represented in different ways.
	// We compare the addresses without the timestamps and then
	// compare the unix timestamps separately.
	actualTime := actual.CreationTime
	expectedTime := expected.CreationTime

	actual.CreationTime = time.Time{}
	expected.CreationTime = time.Time{}

	require.Equal(t, expected, actual)
	require.Equal(t, expectedTime.Unix(), actualTime.Unix())
}

// assertEqualAddrEvents makes sure the given actual address events match the
// expected ones.
func assertEqualAddrEvents(t *testing.T, expected, actual []*address.Event) {
	require.Len(t, actual, len(expected))
	for idx := range actual {
		assertEqualAddrEvent(t, *expected[idx], *actual[idx])
	}
}

// assertEqualAddrEvent makes sure the given actual address event matches the
// expected one.
func assertEqualAddrEvent(t *testing.T, expected, actual address.Event) {
	assertEqualAddr(t, *expected.Addr, *actual.Addr)
	actual.Addr = nil
	expected.Addr = nil

	// Time values cannot be compared based on their struct contents
	// since the same time can be represented in different ways.
	// We compare the addresses without the timestamps and then
	// compare the unix timestamps separately.
	actualTime := actual.CreationTime
	expectedTime := expected.CreationTime

	actual.CreationTime = time.Time{}
	expected.CreationTime = time.Time{}

	require.Equal(t, expected, actual)
	require.Equal(t, expectedTime.Unix(), actualTime.Unix())
}

// newTransfer creates a new address event source from the given address,
// transaction and output index.
func newTransfer(t *testing.T, addr *address.AddrWithKeyInfo,
	txn *lndclient.Transaction,
	outputIndex uint32) address.IncomingTransfer {

	src, err := address.NewTransferFromWalletTx(
		addr, &address.WalletTx{
			Tx:            txn.Tx,
			Confirmations: txn.Confirmations,
			BlockHash:     txn.BlockHash,
			BlockHeight:   txn.BlockHeight,
		}, outputIndex, randOutputs(t),
	)
	require.NoError(t, err)

	return src
}

// TestAddressInsertion tests that we're always able to retrieve an address we
// inserted into the DB.
func TestAddressInsertion(t *testing.T) {
	t.Parallel()

	// First, make a new addr book instance we'll use in the test below.
	testClock := clock.NewTestClock(time.Now())
	addrBook, _ := newAddrBook(t, testClock)
	ctx := context.Background()

	var writeTxOpts AddrBookTxOptions

	// Make a series of new addrs, then insert them into the DB.
	const numAddrs = 5
	addrVersion := address.RandVersion()
	proofCourierAddr := address.RandProofCourierAddrForVersion(
		t, addrVersion,
	)
	addrs := make([]address.AddrWithKeyInfo, numAddrs)
	for i := 0; i < numAddrs; i++ {
		addr, assetGen, assetGroup := address.RandAddrWithVersion(
			t, chainParams, proofCourierAddr, addrVersion,
		)

		addrs[i] = *addr

		err := addrBook.db.ExecTx(
			ctx, &writeTxOpts,
			insertFullAssetGen(ctx, assetGen, assetGroup),
		)
		require.NoError(t, err)
	}
	require.NoError(t, addrBook.InsertAddrs(ctx, addrs...))

	// Now insert the addresses again, to test that upsert works as well.
	require.NoError(t, addrBook.InsertAddrs(ctx, addrs...))

	// Changing an address' creation time should not affect the insertion
	// process but should not change the database either.
	addrTime := addrs[0].CreationTime
	addrs[0].CreationTime = addrTime.Add(time.Second)
	require.NoError(t, addrBook.InsertAddrs(ctx, addrs[0]))
	addrs[0].CreationTime = addrTime

	// Now change the amount, which upon upsert should trigger an error.
	addrs[0].Amount += 1
	require.ErrorIs(t,
		addrBook.InsertAddrs(ctx, addrs[0]), ErrConflictingAddress,
	)
	addrs[0].Amount -= 1

	// Now we should be able to fetch the complete set of addresses with
	// the query method without specifying any special params.
	dbAddrs, err := addrBook.QueryAddrs(ctx, address.QueryParams{})
	require.NoError(t, err)

	// The returned addresses should match up exactly.
	require.Len(t, dbAddrs, numAddrs)
	assertEqualAddrs(t, addrs, dbAddrs)

	// Make sure that we can fetch each address by its Taproot output key as
	// well.
	for _, addr := range addrs {
		dbAddr, err := addrBook.AddrByTaprootOutput(
			ctx, &addr.TaprootOutputKey,
		)
		require.NoError(t, err)
		assertEqualAddr(t, addr, *dbAddr)

		// Also make sure the script key for this address was inserted
		// correctly.
		scriptKey, err := addrBook.FetchScriptKey(ctx, &addr.ScriptKey)
		require.NoError(t, err)
		require.NotNil(t, scriptKey.RawKey.PubKey)
		require.False(t, scriptKey.RawKey.IsEmpty())
		require.Equal(t, addr.ScriptKeyTweak.RawKey, scriptKey.RawKey)

		// And the internal key as well.
		internalKeyLoc, err := addrBook.FetchInternalKeyLocator(
			ctx, &addr.InternalKey,
		)
		require.NoError(t, err)
		require.False(t, internalKeyLoc.IsEmpty())
		require.Equal(
			t, addr.InternalKeyDesc.KeyLocator, internalKeyLoc,
		)
	}

	// All addresses should be unmanaged at this point.
	dbAddrs, err = addrBook.QueryAddrs(ctx, address.QueryParams{
		UnmanagedOnly: true,
	})
	require.NoError(t, err)
	require.Len(t, dbAddrs, numAddrs)
	assertEqualAddrs(t, addrs, dbAddrs)

	// Declare the first two addresses as managed.
	managedFrom := time.Now()
	err = addrBook.SetAddrManaged(ctx, &dbAddrs[0], managedFrom)
	require.NoError(t, err)
	err = addrBook.SetAddrManaged(ctx, &dbAddrs[1], managedFrom)
	require.NoError(t, err)

	// Make sure the unmanaged are now distinct from the rest.
	dbAddrs, err = addrBook.QueryAddrs(ctx, address.QueryParams{
		UnmanagedOnly: true,
	})
	require.NoError(t, err)
	require.Len(t, dbAddrs, 3)

	// The ORDER BY clause should make sure the unmanaged addresses are
	// actually the last three.
	assertEqualAddr(t, addrs[2], dbAddrs[0])
	assertEqualAddr(t, addrs[3], dbAddrs[1])
	assertEqualAddr(t, addrs[4], dbAddrs[2])

	// But a query with no filter still returns all addresses.
	dbAddrs, err = addrBook.QueryAddrs(ctx, address.QueryParams{})
	require.NoError(t, err)
	require.Len(t, dbAddrs, numAddrs)

	require.Equal(t, managedFrom.Unix(), dbAddrs[0].ManagedAfter.Unix())
	require.Equal(t, managedFrom.Unix(), dbAddrs[1].ManagedAfter.Unix())
}

// TestAddressQuery tests that we're able to properly retrieve rows based on
// various combinations of the query parameters.
func TestAddressQuery(t *testing.T) {
	t.Parallel()

	// First, make a new addr book instance we'll use in the test below.
	testClock := clock.NewTestClock(time.Now())
	addrBook, _ := newAddrBook(t, testClock)

	var writeTxOpts AddrBookTxOptions

	ctx := context.Background()

	// Make a series of new addrs, then insert them into the DB.
	const numAddrs = 5
	addrVersion := address.RandVersion()
	proofCourierAddr := address.RandProofCourierAddrForVersion(
		t, addrVersion,
	)
	addrs := make([]address.AddrWithKeyInfo, numAddrs)
	for i := 0; i < numAddrs; i++ {
		addr, assetGen, assetGroup := address.RandAddrWithVersion(
			t, chainParams, proofCourierAddr, addrVersion,
		)

		err := addrBook.db.ExecTx(
			ctx, &writeTxOpts,
			insertFullAssetGen(ctx, assetGen, assetGroup),
		)
		require.NoError(t, err)

		addrs[i] = *addr
	}
	require.NoError(t, addrBook.InsertAddrs(ctx, addrs...))

	tests := []struct {
		name string

		createdAfter  time.Time
		createdBefore time.Time
		limit         int32
		offset        int32
		unmanagedOnly bool

		numAddrs   int
		firstIndex int
	}{
		// No params, all rows should be returned.
		{
			name: "no params",

			numAddrs: numAddrs,
		},

		// Limit value should be respected.
		{
			name: "limit",

			limit:    2,
			numAddrs: 2,
		},

		// We should be able to offset from the limit.
		{
			name: "limit+offset",

			limit:  2,
			offset: 1,

			numAddrs:   2,
			firstIndex: 1,
		},

		// Created after in the future should return no rows.
		{
			name: "created after",

			createdAfter: time.Now().Add(time.Hour * 24),
			numAddrs:     0,
		},

		// Created before in the future should return all the rows.
		{
			name: "created before",

			createdBefore: time.Now().Add(time.Hour * 24),
			numAddrs:      numAddrs,
		},

		// Created before in the past should return all the rows.
		{
			name: "created before past",

			createdBefore: time.Now().Add(-time.Hour * 24),
			numAddrs:      0,
		},

		// Unmanaged only, which is the full list.
		{
			name: "unmanaged only",

			unmanagedOnly: true,
			numAddrs:      numAddrs,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dbAddrs, err := addrBook.QueryAddrs(
				ctx, address.QueryParams{
					CreatedAfter:  tc.createdAfter,
					CreatedBefore: tc.createdBefore,
					Offset:        tc.offset,
					Limit:         tc.limit,
					UnmanagedOnly: tc.unmanagedOnly,
				},
			)
			require.NoError(t, err)
			require.Len(t, dbAddrs, tc.numAddrs)
		})
	}
}

// TestAddrEventStatusDBEnum makes sure we cannot insert an event with an
// invalid status into the database.
func TestAddrEventStatusDBEnum(t *testing.T) {
	t.Parallel()

	// First, make a new addr book instance we'll use in the test below.
	testClock := clock.NewTestClock(time.Now())
	addrBook, _ := newAddrBook(t, testClock)

	ctx := context.Background()

	// Make sure an event with an invalid status cannot be created. This
	// should be protected by a CHECK constraint on the column. If this
	// fails, you need to update that constraint in the DB!
	addrVersion := test.RandFlip(address.V0, address.V1)
	proofCourierAddr := address.RandProofCourierAddrForVersion(
		t, addrVersion,
	)
	addr, assetGen, assetGroup := address.RandAddrWithVersion(
		t, chainParams, proofCourierAddr, addrVersion,
	)

	var writeTxOpts AddrBookTxOptions
	err := addrBook.db.ExecTx(
		ctx, &writeTxOpts, insertFullAssetGen(ctx, assetGen, assetGroup),
	)
	require.NoError(t, err)

	err = addrBook.InsertAddrs(ctx, *addr)
	require.NoError(t, err)

	txn := randWalletTx()
	outputIndex := rand.Intn(len(txn.Tx.TxOut))

	_, err = addrBook.GetOrCreateEvent(
		ctx, address.Status(4),
		newTransfer(t, addr, txn, uint32(outputIndex)),
	)
	require.Error(t, err)
	require.Contains(t, err.Error(), "constraint")
}

// TestAddrEventCreation tests that address events can be created and updated
// correctly.
func TestAddrEventCreation(t *testing.T) {
	t.Parallel()

	// First, make a new addr book instance we'll use in the test below.
	testClock := clock.NewTestClock(time.Now())
	addrBook, _ := newAddrBook(t, testClock)

	ctx := context.Background()

	// Before we start, the last height for any version should be 0, as
	// we don't have any events yet.
	height, err := addrBook.LastEventHeightByVersion(ctx, address.V0)
	require.NoError(t, err)
	require.EqualValues(t, 0, height)
	height, err = addrBook.LastEventHeightByVersion(ctx, address.V1)
	require.NoError(t, err)
	require.EqualValues(t, 0, height)
	height, err = addrBook.LastEventHeightByVersion(ctx, address.V2)
	require.NoError(t, err)
	require.EqualValues(t, 0, height)

	// Create 5 addresses and then events with unconfirmed transactions.
	const numAddrs = 5

	// We create an event source from a wallet transaction, which means we
	// need to use a V0 or V1 address type.
	addrVersion := test.RandFlip(address.V0, address.V1)
	proofCourierAddr := address.RandProofCourierAddrForVersion(
		t, addrVersion,
	)
	txns := make([]*lndclient.Transaction, numAddrs)
	events := make([]*address.Event, numAddrs)
	for i := 0; i < numAddrs; i++ {
		addr, assetGen, assetGroup := address.RandAddrWithVersion(
			t, chainParams, proofCourierAddr, addrVersion,
		)

		var writeTxOpts AddrBookTxOptions
		err := addrBook.db.ExecTx(
			ctx, &writeTxOpts,
			insertFullAssetGen(ctx, assetGen, assetGroup),
		)
		require.NoError(t, err)

		err = addrBook.InsertAddrs(ctx, *addr)
		require.NoError(t, err)

		txns[i] = randWalletTx()
		outputIndex := rand.Intn(len(txns[i].Tx.TxOut))

		event, err := addrBook.GetOrCreateEvent(
			ctx, address.StatusTransactionDetected,
			newTransfer(t, addr, txns[i], uint32(outputIndex)),
		)
		require.NoError(t, err)

		events[i] = event

		// We need to advance the test clock a tiny bit to make our
		// event timestamps unique.
		testClock.SetTime(testClock.Now().Add(time.Millisecond))
	}

	// All 5 events should be returned when querying pending events.
	pendingEvents, err := addrBook.QueryAddrEvents(
		ctx, address.EventQueryParams{},
	)
	require.NoError(t, err)
	assertEqualAddrEvents(t, events, pendingEvents)

	// When querying by timestamp of the 3rd event, we should only get that
	// event and all events that were created after it.
	timedEvents, err := addrBook.QueryAddrEvents(
		ctx, address.EventQueryParams{
			CreationTimeFrom: &events[2].CreationTime,
		},
	)
	require.NoError(t, err)
	assertEqualAddrEvents(t, events[2:], timedEvents)

	// If we try to create the same events again, we should just get the
	// exact same event back.
	for idx := range events {
		src := newTransfer(
			t, events[idx].Addr, txns[idx],
			events[idx].Outpoint.Index,
		)
		src.Outputs = events[idx].Outputs
		actual, err := addrBook.GetOrCreateEvent(
			ctx, address.StatusTransactionDetected, src,
		)
		require.NoError(t, err)

		assertEqualAddrEvent(t, *events[idx], *actual)
	}

	// Now we update the status of our event, make the transaction confirmed
	// and set the tapscript sibling to nil for all of them.
	maxHeightByVersion := make(map[address.Version]int32)
	for idx, event := range events {
		txn := txns[idx]
		confirmTx(txns[idx])
		events[idx].Status = address.StatusTransactionConfirmed
		events[idx].ConfirmationHeight = uint32(txn.BlockHeight)

		src := newTransfer(
			t, event.Addr, txns[idx], event.Outpoint.Index,
		)
		src.Outputs = event.Outputs

		actual, err := addrBook.GetOrCreateEvent(
			ctx, address.StatusTransactionConfirmed, src,
		)
		require.NoError(t, err)

		assertEqualAddrEvent(t, *events[idx], *actual)

		// We didn't store any proofs for the event. So the HasAllProofs
		// field should only be true if there are no outputs (which can
		// only happen in this unit test in the first place).
		require.Equal(
			t, len(events[idx].Outputs) == 0, actual.HasAllProofs,
		)

		if maxHeightByVersion[event.Addr.Version] < txn.BlockHeight {
			maxHeightByVersion[event.Addr.Version] = txn.BlockHeight
		}
	}

	for version, maxHeight := range maxHeightByVersion {
		height, err := addrBook.LastEventHeightByVersion(ctx, version)
		require.NoError(t, err)
		require.EqualValues(t, maxHeight, height)
	}
}

// newOutputsEvent inserts a new address and creates an event for it with the
// given outputs. It returns the event and the transfer it was created from.
func newOutputsEvent(t *testing.T, addrBook *TapAddressBook,
	outputs map[asset.ID]address.AssetOutput) (*address.Event,
	address.IncomingTransfer) {

	ctx := context.Background()

	addrVersion := test.RandFlip(address.V0, address.V1)
	proofCourierAddr := address.RandProofCourierAddrForVersion(
		t, addrVersion,
	)
	addr, assetGen, assetGroup := address.RandAddrWithVersion(
		t, chainParams, proofCourierAddr, addrVersion,
	)
	err := addrBook.db.ExecTx(
		ctx, WriteTxOption(),
		insertFullAssetGen(ctx, assetGen, assetGroup),
	)
	require.NoError(t, err)
	require.NoError(t, addrBook.InsertAddrs(ctx, *addr))

	xfer := newTransfer(t, addr, randWalletTx(), 0)
	xfer.Outputs = outputs
	event, err := addrBook.GetOrCreateEvent(
		ctx, address.StatusTransactionConfirmed, xfer,
	)
	require.NoError(t, err)
	require.Equal(t, outputs, event.Outputs)

	return event, xfer
}

// randOutput returns an asset output of the given amount under a random
// script key.
func randOutput(t *testing.T, amount uint64) address.AssetOutput {
	return address.AssetOutput{
		Amount: amount,
		ScriptKey: asset.NewScriptKeyBip86(keychain.KeyDescriptor{
			PubKey: test.RandPubKey(t),
		}),
	}
}

// TestGetOrCreateEventKeepsOutputs tests that creating an event that already
// exists leaves its outputs unchanged.
func TestGetOrCreateEventKeepsOutputs(t *testing.T) {
	t.Parallel()

	testClock := clock.NewTestClock(time.Now())
	addrBook, _ := newAddrBook(t, testClock)
	ctx := context.Background()

	idA, idB := asset.RandID(t), asset.RandID(t)
	outputs := map[asset.ID]address.AssetOutput{
		idA: randOutput(t, 100),
	}
	event, xfer := newOutputsEvent(t, addrBook, outputs)

	// The same transfer, with another amount and script key for its asset
	// and an output for another asset.
	xfer.Outputs = map[asset.ID]address.AssetOutput{
		idA: randOutput(t, 99),
		idB: randOutput(t, 1),
	}

	actual, err := addrBook.GetOrCreateEvent(
		ctx, address.StatusTransactionConfirmed, xfer,
	)
	require.NoError(t, err)
	require.Equal(t, event.ID, actual.ID)
	require.Equal(t, outputs, actual.Outputs)

	stored, err := addrBook.QueryEvent(ctx, event.Addr, event.Outpoint)
	require.NoError(t, err)
	require.Equal(t, outputs, stored.Outputs)
}

// TestSetEventOutputs tests that the outputs of an event can be replaced with
// a given set, which drops the outputs not in it.
func TestSetEventOutputs(t *testing.T) {
	t.Parallel()

	testClock := clock.NewTestClock(time.Now())
	addrBook, _ := newAddrBook(t, testClock)
	ctx := context.Background()

	idA, idB, idC := asset.RandID(t), asset.RandID(t), asset.RandID(t)
	event, _ := newOutputsEvent(
		t, addrBook, map[asset.ID]address.AssetOutput{
			idA: randOutput(t, 100),
			idB: randOutput(t, 5),
		},
	)

	outputs := map[asset.ID]address.AssetOutput{
		idA: randOutput(t, 99),
		idC: randOutput(t, 6),
	}
	actual, err := addrBook.SetEventOutputs(
		ctx, event.Addr, event.Outpoint, outputs,
	)
	require.NoError(t, err)
	require.Equal(t, event.ID, actual.ID)
	require.Equal(t, outputs, actual.Outputs)

	stored, err := addrBook.QueryEvent(ctx, event.Addr, event.Outpoint)
	require.NoError(t, err)
	require.Equal(t, outputs, stored.Outputs)

	// There is no event to set the outputs of at another outpoint.
	_, err = addrBook.SetEventOutputs(
		ctx, event.Addr, test.RandOp(t), outputs,
	)
	require.ErrorIs(t, err, address.ErrNoEvent)
}

// TestAddressEventQuery tests that we're able to properly retrieve rows based
// on various combinations of the query parameters.
func TestAddressEventQuery(t *testing.T) {
	t.Parallel()

	// First, make a new addr book instance we'll use in the test below.
	testClock := clock.NewTestClock(time.Now())
	addrBook, _ := newAddrBook(t, testClock)

	ctx := context.Background()

	var writeTxOpts AddrBookTxOptions

	// Make a series of new addrs, then insert them into the DB.
	const numAddrs = 5

	// We create an event source from a wallet transaction, which means we
	// need to use a V0 or V1 address type.
	addrVersion := test.RandFlip(address.V0, address.V1)
	proofCourierAddr := address.RandProofCourierAddrForVersion(
		t, addrVersion,
	)
	addrs := make([]address.AddrWithKeyInfo, numAddrs)
	for i := 0; i < numAddrs; i++ {
		addr, assetGen, assetGroup := address.RandAddrWithVersion(
			t, chainParams, proofCourierAddr, addrVersion,
		)

		err := addrBook.db.ExecTx(
			ctx, &writeTxOpts,
			insertFullAssetGen(ctx, assetGen, assetGroup),
		)
		require.NoError(t, err)

		require.NoError(t, addrBook.InsertAddrs(ctx, *addr))

		txn := randWalletTx()
		outputIndex := rand.Intn(len(txn.Tx.TxOut))

		// Make sure we use all states at least once.
		status := address.Status(i % int(address.StatusCompleted+1))
		event, err := addrBook.GetOrCreateEvent(
			ctx, status,
			newTransfer(t, addr, txn, uint32(outputIndex)),
		)
		require.NoError(t, err)
		require.EqualValues(t, i+1, event.ID)

		addrs[i] = *addr
	}

	var (
		confirmed = address.StatusTransactionConfirmed
		invalid   = address.Status(123)
	)

	tests := []struct {
		name string

		addrTaprootKey []byte
		stateFrom      *address.Status
		stateTo        *address.Status

		numAddrs int
		firstID  int
	}{
		// No params, all rows should be returned.
		{
			name: "no params",

			numAddrs: numAddrs,
		},

		// Invalid status.
		{
			name: "invalid status",

			stateFrom: &invalid,
			numAddrs:  0,
		},

		// Invalid key.
		{
			name: "invalid address taproot key",

			addrTaprootKey: []byte{99, 99},
			numAddrs:       0,
		},

		// Exactly one status.
		{
			name:      "single status",
			stateFrom: &confirmed,
			stateTo:   &confirmed,

			numAddrs: 1,
			firstID:  2,
		},

		// Empty taproot key slice.
		{
			name: "empty address taproot key",

			addrTaprootKey: []byte{},
			numAddrs:       5,
		},

		// Correct key.
		{
			name: "correct address taproot key",

			addrTaprootKey: schnorr.SerializePubKey(
				&addrs[4].TaprootOutputKey,
			),
			numAddrs: 1,
			firstID:  5,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc := tc
			dbAddrs, err := addrBook.QueryAddrEvents(
				ctx, address.EventQueryParams{
					AddrTaprootOutputKey: tc.addrTaprootKey,
					StatusFrom:           tc.stateFrom,
					StatusTo:             tc.stateTo,
				},
			)
			require.NoError(t, err)
			require.Len(t, dbAddrs, tc.numAddrs)

			if tc.firstID > 0 {
				require.EqualValues(
					t, dbAddrs[0].ID, tc.firstID,
				)
			}

			// Make sure we get the correct error if we're querying
			// for an invalid status.
			_, err = addrBook.QueryEvent(
				ctx, &addrs[0], wire.OutPoint{},
			)
			require.ErrorIs(t, err, address.ErrNoEvent)

			// If we did get any events returned in the first query,
			// make sure we can also fetch them using the QueryEvent
			// method.
			for _, dbEvent := range dbAddrs {
				event, err := addrBook.QueryEvent(
					ctx, dbEvent.Addr, dbEvent.Outpoint,
				)
				require.NoError(t, err)
				assertEqualAddrEvent(t, *dbEvent, *event)
			}
		})
	}
}

// randScriptKey makes a random script key with a tweak.
func randScriptKey(t *testing.T) asset.ScriptKey {
	scriptKey := asset.RandScriptKey(t)
	scriptKey.TweakedScriptKey = &asset.TweakedScriptKey{
		RawKey: keychain.KeyDescriptor{
			PubKey: asset.RandScriptKey(t).PubKey,
		},
	}

	return scriptKey
}

func assertKeyKnowledge(t *testing.T, ctx context.Context,
	addrBook *TapAddressBook, scriptKey asset.ScriptKey,
	keyType asset.ScriptKeyType) {

	dbScriptKey, err := addrBook.FetchScriptKey(ctx, scriptKey.PubKey)
	require.NoError(t, err)
	require.Equal(t, keyType, dbScriptKey.Type)
}

func assertTweak(t *testing.T, ctx context.Context, addrBook *TapAddressBook,
	scriptKey asset.ScriptKey, tweak []byte) {

	dbScriptKey, err := addrBook.FetchScriptKey(ctx, scriptKey.PubKey)
	require.NoError(t, err)
	require.Equal(t, tweak, dbScriptKey.Tweak)
}

// TestScriptKeyTweakUpsert tests that we can insert a script key, then insert
// it again when we know the tweak for it.
func TestScriptKeyTweakUpsert(t *testing.T) {
	t.Parallel()

	// First, make a new addr book instance we'll use in the test below.
	testClock := clock.NewTestClock(time.Now())
	addrBook, _ := newAddrBook(t, testClock)

	ctx := context.Background()

	// In this test, we insert the tweak as NULL, and make sure we overwrite
	// it with an actual value again later.
	t.Run("null_to_value", func(t *testing.T) {
		scriptKey := randScriptKey(t)
		scriptKey.Tweak = nil

		// We'll insert a random script key into the database. We won't
		// declare it as known though, and it doesn't have the tweak.
		err := addrBook.InsertScriptKey(
			ctx, scriptKey, asset.ScriptKeyUnknown,
		)
		require.NoError(t, err)

		// We'll fetch the script key and confirm that it's not known.
		assertKeyKnowledge(
			t, ctx, addrBook, scriptKey, asset.ScriptKeyUnknown,
		)
		assertTweak(t, ctx, addrBook, scriptKey, nil)

		randTweak := test.RandBytes(32)
		scriptKey.Tweak = randTweak

		// We'll now insert it again, but this time declare it as known
		// and also know the tweak.
		err = addrBook.InsertScriptKey(
			ctx, scriptKey, asset.ScriptKeyScriptPathExternal,
		)
		require.NoError(t, err)

		// We'll fetch the script key and confirm that it's known.
		assertKeyKnowledge(
			t, ctx, addrBook, scriptKey,
			asset.ScriptKeyScriptPathExternal,
		)
		assertTweak(t, ctx, addrBook, scriptKey, randTweak)
	})
}

// TestScriptKeyTypeUpsert tests that we can insert a script key, then insert
// it again when we know the type for it.
func TestScriptKeyTypeUpsert(t *testing.T) {
	t.Parallel()

	// First, make a new addr book instance we'll use in the test below.
	testClock := clock.NewTestClock(time.Now())
	addrBook, _ := newAddrBook(t, testClock)

	ctx := context.Background()

	// In this test, we insert the type as unknown, and make sure we
	// overwrite it with an actual value again later.
	t.Run("null_to_value", func(t *testing.T) {
		scriptKey := randScriptKey(t)
		scriptKey.Tweak = nil

		// We'll insert a random script key into the database. It is
		// declared as known, but doesn't have a known type.
		err := addrBook.InsertScriptKey(
			ctx, scriptKey, asset.ScriptKeyUnknown,
		)
		require.NoError(t, err)

		// We'll fetch the script key and confirm that it's not known.
		assertKeyKnowledge(
			t, ctx, addrBook, scriptKey, asset.ScriptKeyUnknown,
		)
		assertTweak(t, ctx, addrBook, scriptKey, nil)

		// We'll now insert it again, but this time declare it as known
		// and also know the tweak.
		err = addrBook.InsertScriptKey(
			ctx, scriptKey, asset.ScriptKeyBip86,
		)
		require.NoError(t, err)

		// We'll fetch the script key and confirm that it's known.
		assertKeyKnowledge(
			t, ctx, addrBook, scriptKey, asset.ScriptKeyBip86,
		)
	})
}

// TestQueryAddrEvents tests that we can query address events by their taproot
// output key.
func TestQueryAddrEvents(t *testing.T) {
	t.Parallel()

	// First, make a new addr book instance we'll use in the test below.
	testClock := clock.NewTestClock(time.Now())
	addrBook, _ := newAddrBook(t, testClock)

	ctx := context.Background()

	// Insert a test address and event into the database. We create an event
	// source from a wallet transaction, which means we need to use a V0 or
	// V1 address type.
	addrVersion := test.RandFlip(address.V0, address.V1)
	proofCourierAddr := address.RandProofCourierAddrForVersion(
		t, addrVersion,
	)
	addr, assetGen, assetGroup := address.RandAddrWithVersion(
		t, chainParams, proofCourierAddr, addrVersion,
	)
	err := addrBook.db.ExecTx(
		ctx, WriteTxOption(),
		insertFullAssetGen(ctx, assetGen, assetGroup),
	)
	require.NoError(t, err)

	err = addrBook.InsertAddrs(ctx, *addr)
	require.NoError(t, err)

	tx := randWalletTx()
	event, err := addrBook.GetOrCreateEvent(
		ctx, address.StatusTransactionDetected,
		newTransfer(t, addr, tx, 0),
	)
	require.NoError(t, err)

	// Query events for the address.
	queryParams := address.EventQueryParams{
		AddrTaprootOutputKey: schnorr.SerializePubKey(
			&addr.TaprootOutputKey,
		),
	}
	events, err := addrBook.QueryAddrEvents(ctx, queryParams)
	require.NoError(t, err)
	require.Len(t, events, 1)

	// Verify the returned event matches the inserted event.
	require.Equal(t, event.ID, events[0].ID)
	require.Equal(t, event.Status, events[0].Status)
	require.Equal(t, event.Outpoint, events[0].Outpoint)
}

// TestQueryAddrEventsPagination tests that query parameters for pagination are
// applied when listing address events.
func TestQueryAddrEventsPagination(t *testing.T) {
	t.Parallel()

	// First, make a new addr book instance we'll use in the test below.
	testClock := clock.NewTestClock(time.Now())
	addrBook, _ := newAddrBook(t, testClock)

	ctx := context.Background()

	// Insert a test address.
	addrVersion := test.RandFlip(address.V0, address.V1)
	proofCourierAddr := address.RandProofCourierAddrForVersion(
		t, addrVersion,
	)
	addr, assetGen, assetGroup := address.RandAddrWithVersion(
		t, chainParams, proofCourierAddr, addrVersion,
	)
	err := addrBook.db.ExecTx(
		ctx, WriteTxOption(),
		insertFullAssetGen(ctx, assetGen, assetGroup),
	)
	require.NoError(t, err)
	require.NoError(t, addrBook.InsertAddrs(ctx, *addr))

	// Insert events.
	const numEvents = 3
	events := make([]*address.Event, numEvents)
	baseTime := testClock.Now().Add(-time.Duration(numEvents) * time.Second)
	for i := range numEvents {
		testClock.SetTime(baseTime.Add(time.Duration(i) * time.Second))
		tx := randWalletTx()
		event, err := addrBook.GetOrCreateEvent(
			ctx, address.StatusTransactionDetected,
			newTransfer(t, addr, tx, 0),
		)
		require.NoError(t, err)
		events[i] = event
	}

	testCases := []struct {
		testName       string
		params         address.EventQueryParams
		expectedEvents []*address.Event
	}{
		{
			testName:       "all events",
			params:         address.EventQueryParams{},
			expectedEvents: events,
		},
		{
			testName: "limit",
			params: address.EventQueryParams{
				Limit: 2,
			},
			expectedEvents: events[:2],
		},
		{
			testName: "offset and limit",
			params: address.EventQueryParams{
				Limit:  2,
				Offset: 2,
			},
			expectedEvents: events[2:3],
		},
		{
			testName: "ordering asc",
			params: address.EventQueryParams{
				SortDirection: address.AscSortDirection,
			},
			expectedEvents: events,
		},
		{
			testName: "ordering desc",
			params: address.EventQueryParams{
				SortDirection: address.DescSortDirection,
			},
			expectedEvents: []*address.Event{
				events[2], events[1], events[0],
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.testName, func(t *testing.T) {
			dbEvents, err := addrBook.QueryAddrEvents(
				ctx, tc.params,
			)
			require.NoError(t, err)

			assertEqualAddrEvents(t, tc.expectedEvents, dbEvents)
		})
	}
}

// TestAddrByScriptKeyAndVersion tests that we can retrieve an address by its
// script key and version.
func TestAddrByScriptKeyAndVersion(t *testing.T) {
	t.Parallel()

	// First, make a new addr book instance we'll use in the test below.
	testClock := clock.NewTestClock(time.Now())
	addrBook, _ := newAddrBook(t, testClock)

	ctx := context.Background()

	// Insert a test address into the database.
	addrVersion := address.RandVersion()
	proofCourierAddr := address.RandProofCourierAddrForVersion(
		t, addrVersion,
	)
	addr, assetGen, assetGroup := address.RandAddrWithVersion(
		t, chainParams, proofCourierAddr, addrVersion,
	)
	err := addrBook.db.ExecTx(
		ctx, WriteTxOption(),
		insertFullAssetGen(ctx, assetGen, assetGroup),
	)
	require.NoError(t, err)

	err = addrBook.InsertAddrs(ctx, *addr)
	require.NoError(t, err)

	// Query the address by script key and version.
	result, err := addrBook.AddrByScriptKeyAndVersion(
		ctx, &addr.ScriptKey, addr.Version,
	)
	require.NoError(t, err)
	require.NotNil(t, result)

	// Verify the returned address matches the inserted address.
	require.Equal(t, addr.ScriptKey, result.ScriptKey)
	require.Equal(t, addr.Version, result.Version)
}

// TestCompleteEventGroupedReceive follows the grouped-receive shape —
// two assets under one script key at one outpoint, each with its own
// proof — through address event completion: the event names each
// asset it holds, and completion must find each asset's proof by
// asset, not by the shared script key and outpoint alone.
func TestCompleteEventGroupedReceive(t *testing.T) {
	t.Parallel()

	db := NewTestDB(t)
	_, assetsStore := newAssetStoreFromDB(db.BaseDB)
	ctx := context.Background()

	sharedKey := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
		PubKey: test.RandPubKey(t),
		KeyLocator: keychain.KeyLocator{
			Family: test.RandInt[keychain.KeyFamily](),
			Index:  uint32(test.RandInt[int32]()),
		},
	})

	assetGen := newAssetGenerator(t, 2, 1)
	assetGen.genAssets(t, assetsStore, []assetDesc{{
		assetGen:    assetGen.assetGens[0],
		anchorPoint: assetGen.anchorPoints[0],
		scriptKey:   &sharedKey,
		amt:         10,
	}, {
		assetGen:    assetGen.assetGens[1],
		anchorPoint: assetGen.anchorPoints[0],
		scriptKey:   &sharedKey,
		amt:         20,
	}})
	anchorTx := assetGen.anchorTxs[0]
	anchorPoint := assetGen.anchorPoints[0]

	assets, err := assetsStore.FetchAllAssets(ctx, true, true, nil)
	require.NoError(t, err)
	require.Len(t, assets, 2)

	// Each leaf's proof file, stored against its own asset row.
	outputs := make(map[asset.ID]address.AssetOutput, 2)
	for _, a := range assets {
		tipProof := randProof(t, a.Asset)
		tipProof.AnchorTx = *anchorTx
		file, err := proof.NewFile(proof.V0, *tipProof)
		require.NoError(t, err)
		var buf bytes.Buffer
		require.NoError(t, file.Encode(&buf))

		var dbID int64
		assetID := a.ID()
		err = db.DB.QueryRowContext(
			ctx, "SELECT assets.asset_id FROM assets "+
				"JOIN genesis_assets ON assets.genesis_id = "+
				"genesis_assets.gen_asset_id "+
				"WHERE genesis_assets.asset_id = $1",
			assetID[:],
		).Scan(&dbID)
		require.NoError(t, err)
		require.NoError(t, db.UpsertAssetProofByID(
			ctx, ProofUpdateByID{
				AssetID:   dbID,
				ProofFile: buf.Bytes(),
			},
		))

		outputs[assetID] = address.AssetOutput{
			Amount:    a.Amount,
			ScriptKey: sharedKey,
		}
	}

	// The address event names both assets at the shared script key:
	// the shape a V2 grouped receive records. The V1 wallet-transaction
	// constructor builds the same event from the outputs handed to it,
	// without the block and fragment the V2 constructor wants.
	testClock := clock.NewTestClock(time.Now())
	addrTx := NewTransactionExecutor(
		db, func(tx *sql.Tx) AddrBook {
			return db.WithTx(tx)
		},
	)
	addrBook := NewTapAddressBook(addrTx, chainParams, testClock)

	proofCourierAddr := address.RandProofCourierAddrForVersion(
		t, address.V1,
	)
	addr, addrGen, addrGroup := address.RandAddrWithVersion(
		t, chainParams, proofCourierAddr, address.V1,
	)
	err = addrTx.ExecTx(
		ctx, WriteTxOption(),
		insertFullAssetGen(ctx, addrGen, addrGroup),
	)
	require.NoError(t, err)
	require.NoError(t, addrBook.InsertAddrs(ctx, *addr))

	transfer, err := address.NewTransferFromWalletTx(
		addr, &address.WalletTx{
			Tx: anchorTx,
		}, anchorPoint.Index, outputs,
	)
	require.NoError(t, err)
	event, err := addrBook.GetOrCreateEvent(
		ctx, address.StatusProofReceived, transfer,
	)
	require.NoError(t, err)
	require.Len(t, event.Outputs, 2)

	// Completion finds each asset's proof and links both.
	err = addrBook.CompleteEvent(
		ctx, event, address.StatusCompleted, anchorPoint,
	)
	require.NoError(t, err)

	completed, err := addrBook.QueryEvent(ctx, addr, anchorPoint)
	require.NoError(t, err)
	require.Equal(t, address.StatusCompleted, completed.Status)

	var linked int
	err = db.DB.QueryRowContext(
		ctx, "SELECT COUNT(*) FROM addr_event_proofs "+
			"WHERE addr_event_id = $1", event.ID,
	).Scan(&linked)
	require.NoError(t, err)
	require.Equal(t, 2, linked)
}
