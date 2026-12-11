package rpcserver

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/tapconfig"
	"github.com/lightninglabs/taproot-assets/tapfreighter"
	wrpc "github.com/lightninglabs/taproot-assets/taprpc/assetwalletrpc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// publicationPorter exposes recorded parcels and EnsureBroadcast only. Replays
// must never reach RequestShipment or revalidate the spent asset inputs.
type publicationPorter struct {
	tapfreighter.Porter
	t            *testing.T
	txid         chainhash.Hash
	parcels      []*tapfreighter.OutboundParcel
	queryErr     error
	ensureErr    error
	ensureCalled int

	// entered, if set, is signalled on every lookup, which then blocks
	// until release is closed.
	entered chan struct{}
	release chan struct{}
}

func (p *publicationPorter) QueryParcels(_ context.Context,
	txid fn.Option[chainhash.Hash], pending bool) (
	[]*tapfreighter.OutboundParcel, error) {

	assert.Equal(p.t, fn.Some(p.txid), txid)
	assert.False(p.t, pending)

	if p.entered != nil {
		p.entered <- struct{}{}
		<-p.release
	}

	return p.parcels, p.queryErr
}

func (p *publicationPorter) EnsureBroadcast(_ context.Context,
	parcel *tapfreighter.OutboundParcel) error {

	p.ensureCalled++
	if p.ensureErr != nil {
		return p.ensureErr
	}
	if parcel.Abandoned {
		return tapfreighter.ErrTransferAbandoned
	}
	if parcel.Superseded {
		return tapfreighter.ErrTransferSuperseded
	}

	return nil
}

// newPublicationRequest returns a request whose anchor PSBT is finalized,
// together with its extracted transaction.
func newPublicationRequest(t *testing.T) (*wrpc.PublishAndLogRequest,
	*wire.MsgTx) {

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{}, nil, nil))
	tx.AddTxOut(wire.NewTxOut(1000, []byte{0x51}))
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)
	packet.Inputs[0].FinalScriptWitness = []byte{1, 1, 1}
	var anchor bytes.Buffer
	require.NoError(t, packet.Serialize(&anchor))
	tx, err = psbt.Extract(packet)
	require.NoError(t, err)

	return &wrpc.PublishAndLogRequest{
		AnchorPsbt:   anchor.Bytes(),
		VirtualPsbts: [][]byte{{1}},
	}, tx
}

// newUnsignedAnchorPublicationRequest returns a request with SignAnchorInputs
// enabled whose Taproot anchor input is not yet signed, along with the expected
// final txid (identical to the unsigned transaction's txid because Taproot
// witnesses do not change txid).
func newUnsignedAnchorPublicationRequest(t *testing.T) (
	*wrpc.PublishAndLogRequest, *wire.MsgTx) {

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Index: 1}, nil, nil))
	tx.AddTxOut(wire.NewTxOut(1000, []byte{0x51}))
	packet, err := psbt.NewFromUnsignedTx(tx)
	require.NoError(t, err)
	var anchor bytes.Buffer
	require.NoError(t, packet.Serialize(&anchor))

	return &wrpc.PublishAndLogRequest{
		AnchorPsbt:       anchor.Bytes(),
		VirtualPsbts:     [][]byte{{1}},
		SignAnchorInputs: true,
	}, tx
}

func newPublicationServer(porter tapfreighter.Porter) *RPCServer {
	r := NewRPCServer()
	r.cfg = &tapconfig.Config{
		DatabaseConfig: &tapconfig.DatabaseConfig{},
		ChainPorter:    porter,
	}

	return r
}

// TestPublicationReplay verifies that recorded transfers bypass input
// validation and delegate broadcast assurance to the porter, while abandoned,
// superseded, broadcast-failing, and absent transfers return the expected
// errors.
func TestPublicationReplay(t *testing.T) {
	t.Parallel()

	req, tx := newPublicationRequest(t)
	want, err := fn.Serialize(tx)
	require.NoError(t, err)

	now := time.Now().UTC().Truncate(time.Second)

	abandonedErr := tapfreighter.ErrTransferAbandoned.Error()
	supersededErr := tapfreighter.ErrTransferSuperseded.Error()

	tests := []struct {
		name             string
		recorded         bool
		blockHeight      uint32
		broadcastAt      fn.Option[time.Time]
		abandoned        bool
		superseded       bool
		queryErr         error
		ensureErr        error
		wantErr          string
		wantEnsureCalled int
	}{
		{
			name:             "pending broadcast",
			recorded:         true,
			broadcastAt:      fn.Some(now),
			wantEnsureCalled: 1,
		},
		{
			name:             "pending unbroadcast recovers",
			recorded:         true,
			wantEnsureCalled: 1,
		},
		{
			name:             "confirmed",
			recorded:         true,
			blockHeight:      100,
			broadcastAt:      fn.Some(now),
			wantEnsureCalled: 1,
		},
		{
			name:             "abandoned returns error",
			recorded:         true,
			abandoned:        true,
			wantErr:          abandonedErr,
			wantEnsureCalled: 1,
		},
		{
			name:             "superseded returns error",
			recorded:         true,
			superseded:       true,
			wantErr:          supersededErr,
			wantEnsureCalled: 1,
		},
		{
			name:             "broadcast failure propagates error",
			recorded:         true,
			ensureErr:        errors.New("relay rejected"),
			wantErr:          "relay rejected",
			wantEnsureCalled: 1,
		},
		{
			name:    "absent takes normal validation path",
			wantErr: "error decoding active packets",
		},
		{
			name:     "lookup failure",
			queryErr: errors.New("lookup failed"),
			wantErr:  "lookup failed",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			porter := &publicationPorter{
				t:         t,
				txid:      tx.TxHash(),
				queryErr:  test.queryErr,
				ensureErr: test.ensureErr,
			}
			if test.recorded {
				parcel := &tapfreighter.OutboundParcel{
					AnchorTx:            tx,
					TransferTime:        now,
					AnchorTxBlockHeight: test.blockHeight,
					BroadcastAt:         test.broadcastAt,
					Abandoned:           test.abandoned,
					Superseded:          test.superseded,
				}
				porter.parcels = []*tapfreighter.OutboundParcel{
					parcel,
				}
			}
			r := newPublicationServer(porter)
			resp, err := r.PublishAndLogTransfer(
				t.Context(), req,
			)
			require.Equal(
				t, test.wantEnsureCalled, porter.ensureCalled,
			)
			if test.wantErr != "" {
				require.ErrorContains(t, err, test.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, want, resp.Transfer.AnchorTx)
			require.Equal(t, test.blockHeight,
				resp.Transfer.AnchorTxBlockHeight)
		})
	}
}

// TestPublicationReplaySignAnchorInputs verifies that retrying a
// SignAnchorInputs=true request with the original unsigned anchor PSBT resolves
// the exact anchor txid and replays the recorded transfer without attempting
// to revalidate or re-sign spent inputs.
func TestPublicationReplaySignAnchorInputs(t *testing.T) {
	t.Parallel()

	req, tx := newUnsignedAnchorPublicationRequest(t)
	want, err := fn.Serialize(tx)
	require.NoError(t, err)

	porter := &publicationPorter{
		t:    t,
		txid: tx.TxHash(),
		parcels: []*tapfreighter.OutboundParcel{{
			AnchorTx:            tx,
			TransferTime:        time.Now().UTC(),
			AnchorTxBlockHeight: 42,
		}},
	}
	r := newPublicationServer(porter)

	resp, err := r.PublishAndLogTransfer(t.Context(), req)
	require.NoError(t, err)
	require.Equal(t, 1, porter.ensureCalled)
	require.Equal(t, want, resp.Transfer.AnchorTx)
	require.Equal(t, uint32(42), resp.Transfer.AnchorTxBlockHeight)
}

// TestPublicationSerialized verifies that a submission of an anchor
// transaction that is already being published waits for that publication
// instead of running alongside it.
func TestPublicationSerialized(t *testing.T) {
	t.Parallel()

	req, tx := newPublicationRequest(t)
	porter := &publicationPorter{
		t:       t,
		txid:    tx.TxHash(),
		entered: make(chan struct{}, 2),
		release: make(chan struct{}),
	}
	r := newPublicationServer(porter)

	const callers = 2
	errs := make(chan error, callers)
	for range callers {
		go func() {
			_, err := r.PublishAndLogTransfer(
				t.Context(), req,
			)
			errs <- err
		}()
	}

	<-porter.entered
	select {
	case <-porter.entered:
		t.Fatal("overlapping submission looked up the transfer")

	case <-time.After(100 * time.Millisecond):
	}
	close(porter.release)

	for range callers {
		err := <-errs
		require.ErrorContains(t, err, "error decoding active packets")
	}
}
