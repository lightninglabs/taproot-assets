package tapfreighter

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapnode"
	"github.com/lightninglabs/taproot-assets/tapreorg"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/stretchr/testify/require"
)

// memExportLog is an in-memory ExportLog for unit-testing ChainPorter broadcast
// durability, resumption, backoff, and driver recovery.
type memExportLog struct {
	ExportLog

	mu        sync.Mutex
	parcels   map[chainhash.Hash]*OutboundParcel
	states    map[chainhash.Hash]*TransferBroadcastState
	completed map[chainhash.Hash]bool
}

func newMemExportLog() *memExportLog {
	return &memExportLog{
		parcels:   make(map[chainhash.Hash]*OutboundParcel),
		states:    make(map[chainhash.Hash]*TransferBroadcastState),
		completed: make(map[chainhash.Hash]bool),
	}
}

func (m *memExportLog) markCompleted(txid chainhash.Hash) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.completed[txid] = true
}

func (m *memExportLog) add(parcel *OutboundParcel) {
	m.mu.Lock()
	defer m.mu.Unlock()

	txid := parcel.AnchorTx.TxHash()
	m.parcels[txid] = parcel.Copy()
	m.states[txid] = &TransferBroadcastState{
		BroadcastAt:           parcel.BroadcastAt,
		SkipAnchorTxBroadcast: parcel.SkipAnchorTxBroadcast,
		Confirmed:             parcel.AnchorTxBlockHash.IsSome(),
		Superseded:            parcel.Superseded,
		Abandoned:             parcel.Abandoned,
	}
}

func (m *memExportLog) PendingParcels(_ context.Context) ([]*OutboundParcel,
	error) {

	m.mu.Lock()
	defer m.mu.Unlock()

	var out []*OutboundParcel
	for txid, p := range m.parcels {
		st := m.states[txid]
		if st.Superseded || st.Abandoned || st.Confirmed {
			continue
		}
		out = append(out, m.snapshotLocked(txid, p, st))
	}

	return out, nil
}

func (m *memExportLog) UnbroadcastParcels(_ context.Context) ([]*OutboundParcel,
	error) {

	m.mu.Lock()
	defer m.mu.Unlock()

	var out []*OutboundParcel
	for txid, p := range m.parcels {
		st := m.states[txid]
		if st.BroadcastAt.IsSome() || st.SkipAnchorTxBroadcast ||
			st.Superseded || st.Abandoned || st.Confirmed {

			continue
		}
		out = append(out, m.snapshotLocked(txid, p, st))
	}

	return out, nil
}

func (m *memExportLog) FetchTransferState(_ context.Context,
	anchorTxid chainhash.Hash) (TransferBroadcastState, error) {

	m.mu.Lock()
	defer m.mu.Unlock()

	st, ok := m.states[anchorTxid]
	if !ok {
		return TransferBroadcastState{}, ErrTransferNotFound
	}

	return *st, nil
}

func (m *memExportLog) MarkTransferBroadcast(_ context.Context,
	anchorTxid chainhash.Hash, broadcastAt time.Time) error {

	m.mu.Lock()
	defer m.mu.Unlock()

	st, ok := m.states[anchorTxid]
	if !ok {
		return nil
	}
	if st.BroadcastAt.IsNone() {
		st.BroadcastAt = fn.Some(broadcastAt)
	}

	return nil
}

func (m *memExportLog) QueryParcels(_ context.Context,
	anchorTxHash *chainhash.Hash, pending bool) ([]*OutboundParcel, error) {

	m.mu.Lock()
	defer m.mu.Unlock()

	var out []*OutboundParcel
	for txid, p := range m.parcels {
		if anchorTxHash != nil && txid != *anchorTxHash {
			continue
		}
		st := m.states[txid]
		if pending && (st.Superseded || st.Abandoned ||
			m.completed[txid]) {

			continue
		}
		out = append(out, m.snapshotLocked(txid, p, st))
	}

	return out, nil
}

func (m *memExportLog) ParcelsForAdoption(_ context.Context,
	_ uint32) ([]*OutboundParcel, error) {

	return nil, nil
}

func (m *memExportLog) snapshotLocked(_ chainhash.Hash, p *OutboundParcel,
	st *TransferBroadcastState) *OutboundParcel {

	cp := p.Copy()
	cp.BroadcastAt = st.BroadcastAt
	cp.Superseded = st.Superseded
	cp.Abandoned = st.Abandoned
	return cp
}

// stubPublishBridge lets tests control PublishTransaction responses and count
// broadcast attempts.
type stubPublishBridge struct {
	tapnode.ChainBridge

	mu    sync.Mutex
	err   error
	calls atomic.Int32
}

func (s *stubPublishBridge) setErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.err = err
}

func (s *stubPublishBridge) PublishTransaction(_ context.Context,
	_ *wire.MsgTx, _ string) error {

	s.calls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.err
}

// stubBroadcastAnchoringLog satisfies AnchoringLog for unit tests that advance
// through confirmation without a real database.
type stubBroadcastAnchoringLog struct {
	AnchoringLog

	log     *memExportLog
	rebuilt atomic.Int32
}

func (s *stubBroadcastAnchoringLog) RebuildConfirmEvent(_ context.Context,
	tx *wire.MsgTx, _ chainhash.Hash, _, _ uint32, _ wire.BlockHeader,
	_ proof.TxMerkleProof, _ string) (*AssetConfirmEvent, []*AssetBurn,
	error) {

	s.rebuilt.Add(1)
	if s.log != nil && tx != nil {
		s.log.markCompleted(tx.TxHash())
	}
	return &AssetConfirmEvent{}, nil, nil
}

func (s *stubBroadcastAnchoringLog) NotifyProofs(...proof.Blob) {}

func newBroadcastTestParcel(t *testing.T,
	skipBroadcast bool) (*OutboundParcel, wire.OutPoint, proof.Blob) {

	t.Helper()

	inputPkScript := append(
		[]byte{0x51, 0x20}, bytes.Repeat([]byte{0xaa}, 32)...,
	)
	inputAnchorTx := wire.NewMsgTx(2)
	inputAnchorTx.AddTxIn(wire.NewTxIn(&wire.OutPoint{}, nil, nil))
	inputAnchorTx.AddTxOut(&wire.TxOut{
		Value:    1_000,
		PkScript: inputPkScript,
	})
	inputBlock := wire.MsgBlock{
		Transactions: []*wire.MsgTx{inputAnchorTx},
	}
	inputProof := proof.RandProof(
		t, asset.RandGenesis(t, asset.Normal), test.RandPubKey(t),
		inputBlock, 0, 0,
	)
	file, err := proof.NewFile(proof.V0, inputProof)
	require.NoError(t, err)
	var fileBuf bytes.Buffer
	require.NoError(t, file.Encode(&fileBuf))

	inputOutPoint := inputProof.OutPoint()
	anchorTx := wire.NewMsgTx(2)
	anchorTx.AddTxIn(wire.NewTxIn(&inputOutPoint, nil, nil))
	anchorTx.AddTxOut(&wire.TxOut{
		Value:    900,
		PkScript: inputPkScript,
	})

	parcel := &OutboundParcel{
		AnchorTx:              anchorTx,
		AnchorTxHeightHint:    100,
		TransferTime:          time.Now().UTC().Truncate(time.Second),
		SkipAnchorTxBroadcast: skipBroadcast,
		Inputs: []TransferInput{{
			PrevID: asset.PrevID{
				OutPoint: inputOutPoint,
				ID:       inputProof.Asset.ID(),
				ScriptKey: asset.ToSerialized(
					inputProof.Asset.ScriptKey.PubKey,
				),
			},
			Amount: 1,
		}},
	}

	return parcel, inputOutPoint, fileBuf.Bytes()
}

// TestEnsureBroadcastRecordsFactAndIsIdempotent verifies that ensureBroadcast
// publishes an unbroadcast parcel once, persists broadcast_at, and skips
// repeated publication when forceRepublish is false, while still republishing
// on startup resumption (forceRepublish=true) without overwriting broadcast_at.
func TestEnsureBroadcastRecordsFactAndIsIdempotent(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	log := newMemExportLog()
	bridge := &stubPublishBridge{}
	parcel, _, _ := newBroadcastTestParcel(t, false)
	log.add(parcel)

	porter := NewChainPorter(&ChainPorterConfig{
		ExportLog:   log,
		ChainBridge: bridge,
	})

	require.NoError(t, porter.ensureBroadcast(ctx, parcel, false))
	require.Equal(t, int32(1), bridge.calls.Load())
	require.True(t, parcel.BroadcastAt.IsSome())

	state, err := log.FetchTransferState(ctx, parcel.AnchorTx.TxHash())
	require.NoError(t, err)
	require.True(t, state.BroadcastAt.IsSome())
	firstBroadcast := state.BroadcastAt

	// Non-forced call (replay/loop) sees broadcast_at and skips publish.
	require.NoError(t, porter.ensureBroadcast(ctx, parcel, false))
	require.Equal(t, int32(1), bridge.calls.Load())

	// Startup resumption (forceRepublish=true) republishes unconfirmed
	// anchors and preserves the original broadcast_at timestamp.
	require.NoError(t, porter.ensureBroadcast(ctx, parcel, true))
	require.Equal(t, int32(2), bridge.calls.Load())
	state, err = log.FetchTransferState(ctx, parcel.AnchorTx.TxHash())
	require.NoError(t, err)
	require.Equal(t, firstBroadcast, state.BroadcastAt)

	// Once confirmed, even forceRepublish=true does not republish.
	log.mu.Lock()
	log.states[parcel.AnchorTx.TxHash()].Confirmed = true
	log.mu.Unlock()
	require.NoError(t, porter.ensureBroadcast(ctx, parcel, true))
	require.Equal(t, int32(2), bridge.calls.Load())
}

// TestEnsureBroadcastSkipFlagNeverPublishes verifies that parcels marked with
// SkipAnchorTxBroadcast are never published and never receive broadcast_at.
func TestEnsureBroadcastSkipFlagNeverPublishes(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	log := newMemExportLog()
	bridge := &stubPublishBridge{}
	parcel, _, _ := newBroadcastTestParcel(t, true)
	log.add(parcel)

	porter := NewChainPorter(&ChainPorterConfig{
		ExportLog:   log,
		ChainBridge: bridge,
	})

	require.NoError(t, porter.EnsureBroadcast(ctx, parcel))
	require.Zero(t, bridge.calls.Load())
	require.True(t, parcel.BroadcastAt.IsNone())
}

// TestEnsureBroadcastDoubleSpendStaysPendingAndRecovers verifies that a
// pre-broadcast ErrDoubleSpend (which lnd also returns for missing parent
// inputs or transient mempool conflicts) does not permanently abandon the
// transfer: the first call returns the error, and a subsequent retry succeeds
// once the rejection clears.
func TestEnsureBroadcastDoubleSpendStaysPendingAndRecovers(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	log := newMemExportLog()
	bridge := &stubPublishBridge{err: lnwallet.ErrDoubleSpend}
	parcel, _, _ := newBroadcastTestParcel(t, false)
	log.add(parcel)

	porter := NewChainPorter(&ChainPorterConfig{
		ExportLog:   log,
		ChainBridge: bridge,
	})

	err := porter.EnsureBroadcast(ctx, parcel)
	require.ErrorIs(t, err, lnwallet.ErrDoubleSpend)
	require.NotErrorIs(t, err, ErrTransferAbandoned)
	require.Equal(t, int32(1), bridge.calls.Load())
	require.False(t, parcel.Abandoned)

	state, err := log.FetchTransferState(ctx, parcel.AnchorTx.TxHash())
	require.NoError(t, err)
	require.False(t, state.Abandoned)
	require.False(t, state.Superseded)
	require.True(t, state.BroadcastAt.IsNone())

	// Once the missing parent or mempool conflict clears, a retry must
	// publish and record broadcast_at.
	bridge.setErr(nil)
	require.NoError(t, porter.ensureBroadcast(ctx, parcel, false))
	require.Equal(t, int32(2), bridge.calls.Load())
	require.True(t, parcel.BroadcastAt.IsSome())
}

// TestEnsureBroadcastRejectsSupersededAndAbandoned verifies both the fast-path
// parcel flag checks in EnsureBroadcast and the re-checked DB state guards in
// ensureBroadcast when a caller holds a stale parcel snapshot.
func TestEnsureBroadcastRejectsSupersededAndAbandoned(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	t.Run("parcel superseded flag rejected", func(t *testing.T) {
		t.Parallel()

		log := newMemExportLog()
		bridge := &stubPublishBridge{}
		parcel, _, _ := newBroadcastTestParcel(t, false)
		parcel.Superseded = true
		log.add(parcel)

		porter := NewChainPorter(&ChainPorterConfig{
			ExportLog:   log,
			ChainBridge: bridge,
		})

		err := porter.EnsureBroadcast(ctx, parcel)
		require.ErrorIs(t, err, ErrTransferSuperseded)
		require.Zero(t, bridge.calls.Load())
	})

	t.Run("stale parcel sees DB superseded", func(t *testing.T) {
		t.Parallel()

		log := newMemExportLog()
		bridge := &stubPublishBridge{}
		parcel, _, _ := newBroadcastTestParcel(t, false)
		log.add(parcel)

		// Flip DB state to superseded while caller still holds the
		// pre-supersession parcel snapshot.
		log.mu.Lock()
		log.states[parcel.AnchorTx.TxHash()].Superseded = true
		log.mu.Unlock()

		porter := NewChainPorter(&ChainPorterConfig{
			ExportLog:   log,
			ChainBridge: bridge,
		})

		err := porter.EnsureBroadcast(ctx, parcel)
		require.ErrorIs(t, err, ErrTransferSuperseded)
		require.True(t, parcel.Superseded)
		require.Zero(t, bridge.calls.Load())
	})

	t.Run("stale parcel sees DB abandoned", func(t *testing.T) {
		t.Parallel()

		log := newMemExportLog()
		bridge := &stubPublishBridge{}
		parcel, _, _ := newBroadcastTestParcel(t, false)
		log.add(parcel)

		log.mu.Lock()
		log.states[parcel.AnchorTx.TxHash()].Abandoned = true
		log.states[parcel.AnchorTx.TxHash()].Superseded = true
		log.mu.Unlock()

		porter := NewChainPorter(&ChainPorterConfig{
			ExportLog:   log,
			ChainBridge: bridge,
		})

		err := porter.EnsureBroadcast(ctx, parcel)
		require.ErrorIs(t, err, ErrTransferAbandoned)
		require.True(t, parcel.Abandoned)
		require.Zero(t, bridge.calls.Load())
	})
}

// TestEnsureBroadcastRejectsWatcherAbandoned verifies that EnsureBroadcast
// reports ErrTransferAbandoned when the anchoring watcher has already sensed
// abandonment, even before OnAbandoned delivery has flipped the DB flag.
func TestEnsureBroadcastRejectsWatcherAbandoned(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	log := newMemExportLog()
	bridge := &stubPublishBridge{}
	registrar := tapreorg.NewMockRegistrar()

	parcel, inputOP, proofBlob := newBroadcastTestParcel(t, false)
	log.add(parcel)

	porter := NewChainPorter(&ChainPorterConfig{
		ExportLog:          log,
		ChainBridge:        bridge,
		AnchoringWatcher:   registrar,
		ProofReader:        &stubProofExporter{blob: proofBlob},
		AnchoringThreshold: 6,
	})

	id, err := porter.registerResumedParcelAnchoring(
		ctx, &sendPackage{OutboundPkg: parcel}, nil,
	)
	require.NoError(t, err)

	foreignTx := wire.NewMsgTx(2)
	foreignTx.AddTxIn(wire.NewTxIn(&inputOP, nil, nil))
	foreignTx.AddTxOut(&wire.TxOut{Value: 800, PkScript: []byte{0x51}})
	require.NoError(t, registrar.Abandon(
		id, foreignTx, chainhash.Hash{0xbb}, 200, 0,
	))

	err = porter.EnsureBroadcast(ctx, parcel)
	require.ErrorIs(t, err, ErrTransferAbandoned)
	require.Zero(t, bridge.calls.Load())
}

// TestStartParcelDriverDeduplicates verifies that startParcelDriver launches
// at most one live advanceState driver per anchor txid while a driver is
// active, and allows a fresh driver once the previous one exits.
func TestStartParcelDriverDeduplicates(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	log := newMemExportLog()
	bridge := &stubPublishBridge{}
	registrar := tapreorg.NewMockRegistrar()
	anchoringLog := &stubBroadcastAnchoringLog{log: log}

	parcel, _, proofBlob := newBroadcastTestParcel(t, false)
	parcel.BroadcastAt = fn.Some(time.Now().UTC().Truncate(time.Second))
	log.add(parcel)

	porter := NewChainPorter(&ChainPorterConfig{
		ExportLog:          log,
		ChainBridge:        bridge,
		AnchoringWatcher:   registrar,
		AnchoringLog:       anchoringLog,
		ProofReader:        &stubProofExporter{blob: proofBlob},
		AnchoringThreshold: 6,
	})

	anchoringID, err := porter.registerResumedParcelAnchoring(
		ctx, &sendPackage{OutboundPkg: parcel}, nil,
	)
	require.NoError(t, err)

	// First driver starts and blocks in SendStateWaitTxConf.
	p1 := newDriverParcel(parcel.Copy())
	require.True(t, porter.startParcelDriver(p1.pkg(), p1.kit()))
	require.True(t, porter.isActiveParcel(parcel.AnchorTx.TxHash()))

	// A second launch for the same anchor txid must be rejected.
	p2 := newDriverParcel(parcel.Copy())
	require.False(t, porter.startParcelDriver(p2.pkg(), p2.kit()))

	// Confirm the anchor and verify only a single driver completes it and
	// untracks the txid on exit.
	confirmed, err := registrar.ConfirmSpend(
		parcel.AnchorTx, chainhash.Hash{0xcc}, 250, 0,
		wire.BlockHeader{Nonce: 7}, proof.TxMerkleProof{},
	)
	require.NoError(t, err)
	require.Equal(t, 1, confirmed)

	require.Eventually(t, func() bool {
		porter.OnAnchoringDelivered(
			anchoringID, PorterSiteID, tapreorg.Witnessed{},
		)
		return !porter.isActiveParcel(parcel.AnchorTx.TxHash())
	}, 2*time.Second, 10*time.Millisecond)
	require.Equal(t, int32(1), anchoringLog.rebuilt.Load())
}

// TestBroadcastBackoffDelay verifies exponential doubling and capping for the
// periodic broadcast retry backoff calculation.
func TestBroadcastBackoffDelay(t *testing.T) {
	t.Parallel()

	base := 15 * time.Second
	maxDelay := 10 * time.Minute

	require.Equal(
		t, 15*time.Second, broadcastBackoffDelay(base, maxDelay, 1),
	)
	require.Equal(
		t, 30*time.Second, broadcastBackoffDelay(base, maxDelay, 2),
	)
	require.Equal(
		t, time.Minute, broadcastBackoffDelay(base, maxDelay, 3),
	)
	require.Equal(
		t, 2*time.Minute, broadcastBackoffDelay(base, maxDelay, 4),
	)
	require.Equal(
		t, 4*time.Minute, broadcastBackoffDelay(base, maxDelay, 5),
	)
	require.Equal(
		t, 8*time.Minute, broadcastBackoffDelay(base, maxDelay, 6),
	)
	require.Equal(t, maxDelay, broadcastBackoffDelay(base, maxDelay, 7))
	require.Equal(t, maxDelay, broadcastBackoffDelay(base, maxDelay, 100))
}

// TestBroadcastLoopBackoffAndRecovery verifies that retryUnbroadcastParcels
// respects per-transfer backoff on repeated failures and prunes the backoff
// entry once broadcast succeeds.
func TestBroadcastLoopBackoffAndRecovery(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	log := newMemExportLog()
	bridge := &stubPublishBridge{err: errors.New("temporary relay error")}
	parcel, _, _ := newBroadcastTestParcel(t, false)
	txHash := parcel.AnchorTx.TxHash()
	log.add(parcel)

	porter := NewChainPorter(&ChainPorterConfig{
		ExportLog:   log,
		ChainBridge: bridge,
	})
	// Mark the txid active so ensureParcelDriver does not launch a
	// confirmation driver in this unit test focused on backoff state.
	require.True(t, porter.trackActiveParcel(txHash))

	backoffs := make(map[chainhash.Hash]broadcastBackoff)

	// First pass attempts broadcast and schedules backoff.
	porter.retryUnbroadcastParcels(ctx, backoffs, time.Hour, 2*time.Hour)
	require.Equal(t, int32(1), bridge.calls.Load())
	require.Equal(t, uint32(1), backoffs[txHash].attempts)

	// Immediate second pass must skip the transfer while backed off.
	porter.retryUnbroadcastParcels(ctx, backoffs, time.Hour, 2*time.Hour)
	require.Equal(t, int32(1), bridge.calls.Load())

	// Once the backoff window expires and the bridge heals, the next pass
	// broadcasts and clears the backoff map entry.
	st := backoffs[txHash]
	st.nextAttempt = time.Now().Add(-time.Second)
	backoffs[txHash] = st
	bridge.setErr(nil)

	porter.retryUnbroadcastParcels(ctx, backoffs, time.Hour, 2*time.Hour)
	require.Equal(t, int32(2), bridge.calls.Load())
	require.Empty(t, backoffs)
}

// failingMarkExportLog is a memExportLog that cannot record a broadcast.
type failingMarkExportLog struct {
	*memExportLog
}

func (f *failingMarkExportLog) MarkTransferBroadcast(context.Context,
	chainhash.Hash, time.Time) error {

	return errors.New("unable to record broadcast")
}

// TestBroadcastLoopBacksOffUnrecordedBroadcast verifies that a transfer whose
// anchor publishes, but whose broadcast cannot be recorded, is backed off by
// the periodic retry loop rather than republished on every pass.
func TestBroadcastLoopBacksOffUnrecordedBroadcast(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	log := &failingMarkExportLog{memExportLog: newMemExportLog()}
	bridge := &stubPublishBridge{}
	parcel, _, _ := newBroadcastTestParcel(t, false)
	txHash := parcel.AnchorTx.TxHash()
	log.add(parcel)

	porter := NewChainPorter(&ChainPorterConfig{
		ExportLog:   log,
		ChainBridge: bridge,
	})
	// Mark the txid active so ensureParcelDriver does not launch a
	// confirmation driver in this unit test focused on backoff state.
	require.True(t, porter.trackActiveParcel(txHash))

	backoffs := make(map[chainhash.Hash]broadcastBackoff)

	// The first pass publishes the anchor but cannot record it, so the
	// transfer stays unbroadcast and is backed off.
	porter.retryUnbroadcastParcels(ctx, backoffs, time.Hour, 2*time.Hour)
	require.Equal(t, int32(1), bridge.calls.Load())
	require.Equal(t, uint32(1), backoffs[txHash].attempts)

	// An immediate second pass must not republish it.
	porter.retryUnbroadcastParcels(ctx, backoffs, time.Hour, 2*time.Hour)
	require.Equal(t, int32(1), bridge.calls.Load())
}

// TestBroadcastLoopRecoversFailedBroadcast verifies that a pending transfer
// whose initial broadcast fails is retried by the periodic broadcast loop
// without requiring a restart, records broadcast_at upon recovery, and drives
// the parcel through confirmation once mined.
func TestBroadcastLoopRecoversFailedBroadcast(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	log := newMemExportLog()
	bridge := &stubPublishBridge{err: errors.New("temporary relay error")}
	registrar := tapreorg.NewMockRegistrar()
	anchoringLog := &stubBroadcastAnchoringLog{log: log}

	parcel, _, proofBlob := newBroadcastTestParcel(t, false)
	txHash := parcel.AnchorTx.TxHash()
	log.add(parcel)

	porter := NewChainPorter(&ChainPorterConfig{
		ExportLog:                log,
		ChainBridge:              bridge,
		AnchoringWatcher:         registrar,
		AnchoringLog:             anchoringLog,
		ProofReader:              &stubProofExporter{blob: proofBlob},
		AnchoringThreshold:       6,
		BroadcastRetryInterval:   20 * time.Millisecond,
		MaxBroadcastRetryBackoff: 40 * time.Millisecond,
	})

	// Register the anchoring so waitForAnchoringOutcome finds it.
	anchoringID, err := porter.registerResumedParcelAnchoring(
		ctx, &sendPackage{OutboundPkg: parcel}, nil,
	)
	require.NoError(t, err)

	// Simulate an initial failed SendStateBroadcast before starting the
	// porter.
	err = porter.ensureBroadcast(ctx, parcel, false)
	require.ErrorContains(t, err, "temporary relay error")
	require.Equal(t, int32(1), bridge.calls.Load())

	require.NoError(t, porter.Start())
	defer func() {
		require.NoError(t, porter.Stop())
	}()

	// Wait for at least one periodic retry while the error persists.
	require.Eventually(t, func() bool {
		return bridge.calls.Load() >= 2
	}, 2*time.Second, 10*time.Millisecond)

	// Now heal the chain bridge. The periodic loop must publish the anchor,
	// record broadcast_at, and launch a parcel driver.
	bridge.setErr(nil)
	require.Eventually(t, func() bool {
		st, err := log.FetchTransferState(ctx, txHash)
		return err == nil && st.BroadcastAt.IsSome()
	}, 2*time.Second, 10*time.Millisecond)

	require.Eventually(t, func() bool {
		return porter.isActiveParcel(txHash)
	}, 2*time.Second, 10*time.Millisecond)

	// Confirm the anchor in the mock watcher and nudge the porter. The
	// recovered driver must advance through SendStateStorePostAnchorTxConf.
	confirmed, err := registrar.ConfirmSpend(
		parcel.AnchorTx, chainhash.Hash{0xcc}, 250, 0,
		wire.BlockHeader{Nonce: 7}, proof.TxMerkleProof{},
	)
	require.NoError(t, err)
	require.Equal(t, 1, confirmed)
	require.Eventually(t, func() bool {
		porter.OnAnchoringDelivered(
			anchoringID, PorterSiteID, tapreorg.Witnessed{},
		)
		return anchoringLog.rebuilt.Load() == 1 &&
			!porter.isActiveParcel(txHash)
	}, 2*time.Second, 10*time.Millisecond)
	require.Equal(t, int32(1), anchoringLog.rebuilt.Load())
}

// TestOnAnchoringDeliveredResumesDriverlessParcel verifies that if a transfer
// confirms after its driver exited (e.g. an ambiguous broadcast timeout where
// the transaction still propagated), OnAnchoringDelivered resumes a driver to
// complete post-confirmation proof import and delivery.
func TestOnAnchoringDeliveredResumesDriverlessParcel(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	log := newMemExportLog()
	bridge := &stubPublishBridge{}
	registrar := tapreorg.NewMockRegistrar()
	anchoringLog := &stubBroadcastAnchoringLog{log: log}

	parcel, _, proofBlob := newBroadcastTestParcel(t, false)
	log.add(parcel)

	porter := NewChainPorter(&ChainPorterConfig{
		ExportLog:              log,
		ChainBridge:            bridge,
		AnchoringWatcher:       registrar,
		AnchoringLog:           anchoringLog,
		ProofReader:            &stubProofExporter{blob: proofBlob},
		AnchoringThreshold:     6,
		BroadcastRetryInterval: time.Hour,
	})

	anchoringID, err := porter.registerResumedParcelAnchoring(
		ctx, &sendPackage{OutboundPkg: parcel}, nil,
	)
	require.NoError(t, err)

	// Mark the transfer confirmed in the export log as OnWitnessed does
	// inside the watcher delivery transaction, before starting the porter
	// with no active driver for the parcel.
	blockHash := chainhash.Hash{0xdd}
	log.mu.Lock()
	log.states[parcel.AnchorTx.TxHash()].Confirmed = true
	log.parcels[parcel.AnchorTx.TxHash()].AnchorTxBlockHash = fn.Some(
		blockHash,
	)
	log.parcels[parcel.AnchorTx.TxHash()].AnchorTxBlockHeight = 300
	log.mu.Unlock()

	require.NoError(t, porter.Start())
	defer func() {
		require.NoError(t, porter.Stop())
	}()

	confirmed, err := registrar.ConfirmSpend(
		parcel.AnchorTx, blockHash, 300, 0,
		wire.BlockHeader{Nonce: 9}, proof.TxMerkleProof{},
	)
	require.NoError(t, err)
	require.Equal(t, 1, confirmed)

	porter.OnAnchoringDelivered(
		anchoringID, PorterSiteID, tapreorg.Witnessed{},
	)

	require.Eventually(t, func() bool {
		return anchoringLog.rebuilt.Load() == 1 &&
			!porter.isActiveParcel(parcel.AnchorTx.TxHash())
	}, 2*time.Second, 10*time.Millisecond)

	// Because the transfer was already confirmed, PublishTransaction must
	// not have been called.
	require.Zero(t, bridge.calls.Load())
}
