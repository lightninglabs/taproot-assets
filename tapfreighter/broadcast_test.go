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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// memExportLog is an in-memory ExportLog for unit-testing ChainPorter broadcast
// durability, abandonment, and driver recovery.
type memExportLog struct {
	ExportLog

	mu      sync.Mutex
	parcels map[chainhash.Hash]*OutboundParcel
	states  map[chainhash.Hash]*TransferBroadcastState

	abandonedTxids []chainhash.Hash
}

func newMemExportLog() *memExportLog {
	return &memExportLog{
		parcels: make(map[chainhash.Hash]*OutboundParcel),
		states:  make(map[chainhash.Hash]*TransferBroadcastState),
	}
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

func (m *memExportLog) AbandonUnbroadcastTransfer(_ context.Context,
	anchorTxid chainhash.Hash) error {

	m.mu.Lock()
	defer m.mu.Unlock()

	st, ok := m.states[anchorTxid]
	if !ok {
		return nil
	}
	if st.BroadcastAt.IsSome() || st.Confirmed || st.Superseded ||
		st.Abandoned {

		return nil
	}

	st.Superseded = true
	st.Abandoned = true
	m.abandonedTxids = append(m.abandonedTxids, anchorTxid)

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
		if pending && (st.Superseded || st.Abandoned) {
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

	rebuilt atomic.Int32
}

func (s *stubBroadcastAnchoringLog) RebuildConfirmEvent(_ context.Context,
	_ *wire.MsgTx, _ chainhash.Hash, _, _ uint32, _ wire.BlockHeader,
	_ proof.TxMerkleProof, _ string) (*AssetConfirmEvent, []*AssetBurn,
	error) {

	s.rebuilt.Add(1)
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
// repeated publication on subsequent calls.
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

	require.NoError(t, porter.ensureBroadcast(ctx, parcel))
	require.Equal(t, int32(1), bridge.calls.Load())
	require.True(t, parcel.BroadcastAt.IsSome())

	state, err := log.FetchTransferState(ctx, parcel.AnchorTx.TxHash())
	require.NoError(t, err)
	require.True(t, state.BroadcastAt.IsSome())

	// Second call sees broadcast_at in the DB and skips PublishTransaction.
	require.NoError(t, porter.ensureBroadcast(ctx, parcel))
	require.Equal(t, int32(1), bridge.calls.Load())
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

// TestEnsureBroadcastPreBroadcastDoubleSpendAbandons verifies that a double
// spend rejected before broadcast (whether direct or wrapped as a gRPC status
// error) permanently abandons the transfer and prevents future retries.
func TestEnsureBroadcastPreBroadcastDoubleSpendAbandons(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
	}{{
		name: "direct ErrDoubleSpend",
		err:  lnwallet.ErrDoubleSpend,
	}, {
		name: "grpc wrapped ErrDoubleSpend",
		err: status.Error(
			codes.Unknown, lnwallet.ErrDoubleSpend.Error(),
		),
	}}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			log := newMemExportLog()
			bridge := &stubPublishBridge{err: tc.err}
			parcel, _, _ := newBroadcastTestParcel(t, false)
			log.add(parcel)

			porter := NewChainPorter(&ChainPorterConfig{
				ExportLog:   log,
				ChainBridge: bridge,
			})

			err := porter.EnsureBroadcast(ctx, parcel)
			require.ErrorIs(t, err, ErrTransferAbandoned)
			require.Equal(t, int32(1), bridge.calls.Load())
			require.True(t, parcel.Abandoned)

			state, err := log.FetchTransferState(
				ctx, parcel.AnchorTx.TxHash(),
			)
			require.NoError(t, err)
			require.True(t, state.Abandoned)
			require.True(t, state.Superseded)
			require.True(t, state.BroadcastAt.IsNone())

			// A subsequent replay sees the abandoned state and does
			// not attempt to publish again.
			err = porter.EnsureBroadcast(ctx, parcel)
			require.ErrorIs(t, err, ErrTransferAbandoned)
			require.Equal(t, int32(1), bridge.calls.Load())
		})
	}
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

	// Even with SkipAnchorTxBroadcast or BroadcastAt set, an abandoned
	// transfer must error on replay.
	err = porter.EnsureBroadcast(ctx, parcel)
	require.ErrorIs(t, err, ErrTransferAbandoned)
	require.Zero(t, bridge.calls.Load())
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
	anchoringLog := &stubBroadcastAnchoringLog{}

	parcel, _, proofBlob := newBroadcastTestParcel(t, false)
	txHash := parcel.AnchorTx.TxHash()
	log.add(parcel)

	porter := NewChainPorter(&ChainPorterConfig{
		ExportLog:              log,
		ChainBridge:            bridge,
		AnchoringWatcher:       registrar,
		AnchoringLog:           anchoringLog,
		ProofReader:            &stubProofExporter{blob: proofBlob},
		AnchoringThreshold:     6,
		BroadcastRetryInterval: 20 * time.Millisecond,
	})

	// Register the anchoring so waitForAnchoringOutcome finds it.
	anchoringID, err := porter.registerResumedParcelAnchoring(
		ctx, &sendPackage{OutboundPkg: parcel}, nil,
	)
	require.NoError(t, err)

	// Simulate an initial failed SendStateBroadcast before starting the
	// porter (or while running).
	err = porter.ensureBroadcast(ctx, parcel)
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
	porter.OnAnchoringDelivered(
		anchoringID, PorterSiteID, tapreorg.Witnessed{},
	)

	require.Eventually(t, func() bool {
		return anchoringLog.rebuilt.Load() == 1
	}, 2*time.Second, 10*time.Millisecond)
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
	anchoringLog := &stubBroadcastAnchoringLog{}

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
		return anchoringLog.rebuilt.Load() == 1
	}, 2*time.Second, 10*time.Millisecond)

	// Because the transfer was already confirmed, PublishTransaction must
	// not have been called.
	require.Zero(t, bridge.calls.Load())
}
