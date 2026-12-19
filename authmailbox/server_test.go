package authmailbox

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/internal/test/lndmock"
	"github.com/lightninglabs/taproot-assets/proof"
	mboxrpc "github.com/lightninglabs/taproot-assets/taprpc/authmailboxrpc"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// TestCleanupSpentOutpoints verifies that cleanupSpentOutpoints deletes
// outpoints that the checker reports as spent and keeps unspent ones.
func TestCleanupSpentOutpoints(t *testing.T) {
	t.Parallel()

	store := NewMockStore()
	ctx := context.Background()

	// Create test messages with known outpoints.
	spentOP := wire.OutPoint{
		Hash:  test.RandHash(),
		Index: 0,
	}
	unspentOP := wire.OutPoint{
		Hash:  test.RandHash(),
		Index: 1,
	}
	errorOP := wire.OutPoint{
		Hash:  test.RandHash(),
		Index: 2,
	}

	receiverKey := test.RandPubKey(t)

	// Store 3 messages with distinct outpoints.
	for _, op := range []wire.OutPoint{spentOP, unspentOP, errorOP} {
		txProof := proof.MockTxProof(t)
		txProof.ClaimedOutPoint = op

		_, err := store.StoreMessage(ctx, *txProof, &Message{
			ReceiverKey:      *receiverKey,
			EncryptedPayload: []byte("payload"),
			ArrivalTimestamp: time.Now(),
		})
		require.NoError(t, err)
	}

	require.EqualValues(t, 3, store.NumMessages(ctx))

	// Track which outpoints were checked.
	var checkedMu sync.Mutex
	checkedOutpoints := make(map[wire.OutPoint]bool)

	// Create a checker that marks spentOP as spent, unspentOP as unspent,
	// and returns a context error for errorOP (simulating timeout).
	checker := func(ctx context.Context, op wire.OutPoint,
		_ []byte, _ uint32) (bool, error) {

		checkedMu.Lock()
		checkedOutpoints[op] = true
		checkedMu.Unlock()

		switch op {
		case spentOP:
			return true, nil
		case errorOP:
			return false, context.DeadlineExceeded
		default:
			return false, nil
		}
	}

	srv := &Server{
		cfg: &ServerConfig{
			MsgStore:            store,
			OutpointChecker:     checker,
			CleanupCheckTimeout: time.Second,
		},
		ContextGuard: lfn.NewContextGuard(),
	}

	// Run cleanup.
	srv.cleanupSpentOutpoints()

	// Verify the spent outpoint was deleted.
	_, err := store.FetchMessageByOutPoint(ctx, spentOP)
	require.ErrorIs(t, err, ErrMessageNotFound)

	// The unspent outpoint should still exist.
	msg, err := store.FetchMessageByOutPoint(ctx, unspentOP)
	require.NoError(t, err)
	require.NotNil(t, msg)

	// The error outpoint should still exist (we don't delete on error).
	msg, err = store.FetchMessageByOutPoint(ctx, errorOP)
	require.NoError(t, err)
	require.NotNil(t, msg)

	// Total count should be 2 (only the spent one was removed).
	require.EqualValues(t, 2, store.NumMessages(ctx))

	// All 3 outpoints should have been checked.
	checkedMu.Lock()
	require.Len(t, checkedOutpoints, 3)
	checkedMu.Unlock()
}

// newRemoveTestServer creates a Server with a MockMsgStore pre-populated with
// messages for two different receivers, and a MockSigner with a 64-byte
// signature that passes Schnorr size validation.
func newRemoveTestServer(t *testing.T) (*Server, *MockMsgStore,
	[]uint64, []uint64) {

	t.Helper()

	store := NewMockStore()
	ctx := context.Background()

	signer := lndmock.NewMockSigner()
	signer.Signature = test.RandBytes(schnorr.SignatureSize)

	receiverA := test.RandPubKey(t)
	receiverB := test.RandPubKey(t)

	// Store 3 messages for receiverA.
	var idsA []uint64
	for i := 0; i < 3; i++ {
		txProof := proof.MockTxProof(t)
		id, err := store.StoreMessage(ctx, *txProof, &Message{
			ReceiverKey:      *receiverA,
			EncryptedPayload: []byte("payload-a"),
			ArrivalTimestamp: time.Now(),
		})
		require.NoError(t, err)
		idsA = append(idsA, id)
	}

	// Store 2 messages for receiverB.
	var idsB []uint64
	for i := 0; i < 2; i++ {
		txProof := proof.MockTxProof(t)
		id, err := store.StoreMessage(ctx, *txProof, &Message{
			ReceiverKey:      *receiverB,
			EncryptedPayload: []byte("payload-b"),
			ArrivalTimestamp: time.Now(),
		})
		require.NoError(t, err)
		idsB = append(idsB, id)
	}

	srv := &Server{
		cfg: &ServerConfig{
			MsgStore: store,
			Signer:   signer,
		},
		ContextGuard: lfn.NewContextGuard(),
	}

	return srv, store, idsA, idsB
}

// TestRemoveMessageValid verifies that RemoveMessage successfully deletes
// messages belonging to the authenticated receiver.
func TestRemoveMessageValid(t *testing.T) {
	t.Parallel()

	srv, store, idsA, _ := newRemoveTestServer(t)
	ctx := context.Background()

	// The mock signer's VerifyMessage returns true when the signature
	// equals signer.Signature. Grab it for our request.
	sig := srv.cfg.Signer.(*lndmock.MockSigner).Signature
	receiverA, _ := store.FetchMessage(ctx, idsA[0])
	receiverABytes := receiverA.ReceiverKey.SerializeCompressed()

	// Remove the first two messages for receiverA.
	resp, err := srv.RemoveMessage(ctx, &mboxrpc.RemoveMessageRequest{
		ReceiverId: receiverABytes,
		MessageIds: idsA[:2],
		Signature:  sig,
	})
	require.NoError(t, err)
	require.EqualValues(t, 2, resp.NumRemoved)

	// Those messages should be gone.
	for _, id := range idsA[:2] {
		_, err := store.FetchMessage(ctx, id)
		require.Error(t, err)
	}

	// The third message for receiverA should still exist.
	msg, err := store.FetchMessage(ctx, idsA[2])
	require.NoError(t, err)
	require.NotNil(t, msg)

	// Total: started with 5, removed 2, expect 3.
	require.EqualValues(t, 3, store.NumMessages(ctx))
}

// TestRemoveMessageWrongReceiver verifies that RemoveMessage does not delete
// messages belonging to a different receiver, even with a valid signature.
func TestRemoveMessageWrongReceiver(t *testing.T) {
	t.Parallel()

	srv, store, _, idsB := newRemoveTestServer(t)
	ctx := context.Background()

	sig := srv.cfg.Signer.(*lndmock.MockSigner).Signature

	// Try to remove receiverB's messages using receiverA's identity.
	receiverA, _ := store.FetchMessage(ctx, 1) // idsA[0] == 1
	receiverABytes := receiverA.ReceiverKey.SerializeCompressed()

	resp, err := srv.RemoveMessage(ctx, &mboxrpc.RemoveMessageRequest{
		ReceiverId: receiverABytes,
		MessageIds: idsB,
		Signature:  sig,
	})
	require.NoError(t, err)

	// Nothing should be removed because those messages belong to
	// receiverB.
	require.EqualValues(t, 0, resp.NumRemoved)

	// ReceiverB's messages should still exist.
	for _, id := range idsB {
		msg, err := store.FetchMessage(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, msg)
	}
}

// TestRemoveMessageNonExistent verifies that RemoveMessage gracefully handles
// message IDs that don't exist.
func TestRemoveMessageNonExistent(t *testing.T) {
	t.Parallel()

	srv, store, idsA, _ := newRemoveTestServer(t)
	ctx := context.Background()

	sig := srv.cfg.Signer.(*lndmock.MockSigner).Signature
	receiverA, _ := store.FetchMessage(ctx, idsA[0])
	receiverABytes := receiverA.ReceiverKey.SerializeCompressed()

	// Include one valid ID and two non-existent ones.
	resp, err := srv.RemoveMessage(ctx, &mboxrpc.RemoveMessageRequest{
		ReceiverId: receiverABytes,
		MessageIds: []uint64{idsA[0], 99999, 88888},
		Signature:  sig,
	})
	require.NoError(t, err)

	// Only the one valid message should be removed.
	require.EqualValues(t, 1, resp.NumRemoved)

	// 5 - 1 = 4 messages remaining.
	require.EqualValues(t, 4, store.NumMessages(ctx))
}

// TestRemoveMessageEmptyIDs verifies that RemoveMessage with no message IDs
// returns immediately with zero removed.
func TestRemoveMessageEmptyIDs(t *testing.T) {
	t.Parallel()

	srv, store, idsA, _ := newRemoveTestServer(t)
	ctx := context.Background()

	receiverA, _ := store.FetchMessage(ctx, idsA[0])
	receiverABytes := receiverA.ReceiverKey.SerializeCompressed()

	resp, err := srv.RemoveMessage(ctx, &mboxrpc.RemoveMessageRequest{
		ReceiverId: receiverABytes,
		MessageIds: nil,
		// No signature needed for empty request.
	})
	require.NoError(t, err)
	require.EqualValues(t, 0, resp.NumRemoved)
	require.EqualValues(t, 5, store.NumMessages(ctx))
}

// TestRemoveMessageInvalidSignature verifies that RemoveMessage rejects
// requests with an invalid signature.
func TestRemoveMessageInvalidSignature(t *testing.T) {
	t.Parallel()

	srv, store, idsA, _ := newRemoveTestServer(t)
	ctx := context.Background()

	receiverA, _ := store.FetchMessage(ctx, idsA[0])
	receiverABytes := receiverA.ReceiverKey.SerializeCompressed()

	// Use a wrong signature (different from signer.Signature).
	wrongSig := make([]byte, schnorr.SignatureSize)
	copy(wrongSig, []byte("wrong-sig-padding-to-64-bytes"+
		"-00000000000000000000000000000000000"))

	_, err := srv.RemoveMessage(ctx, &mboxrpc.RemoveMessageRequest{
		ReceiverId: receiverABytes,
		MessageIds: idsA[:1],
		Signature:  wrongSig,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "signature not valid")

	// Nothing should have been deleted.
	require.EqualValues(t, 5, store.NumMessages(ctx))
}

// TestRemoveMessageBadSignatureLength verifies that a signature with the wrong
// length is rejected before any verification takes place.
func TestRemoveMessageBadSignatureLength(t *testing.T) {
	t.Parallel()

	srv, store, idsA, _ := newRemoveTestServer(t)
	ctx := context.Background()

	receiverA, _ := store.FetchMessage(ctx, idsA[0])
	receiverABytes := receiverA.ReceiverKey.SerializeCompressed()

	_, err := srv.RemoveMessage(ctx, &mboxrpc.RemoveMessageRequest{
		ReceiverId: receiverABytes,
		MessageIds: idsA[:1],
		Signature:  []byte("too-short"),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid signature length")
	require.EqualValues(t, 5, store.NumMessages(ctx))
}

// TestRemoveMessageIdempotent verifies that removing the same message twice
// succeeds without error (second call finds nothing to delete).
func TestRemoveMessageIdempotent(t *testing.T) {
	t.Parallel()

	srv, store, idsA, _ := newRemoveTestServer(t)
	ctx := context.Background()

	sig := srv.cfg.Signer.(*lndmock.MockSigner).Signature
	receiverA, _ := store.FetchMessage(ctx, idsA[0])
	receiverABytes := receiverA.ReceiverKey.SerializeCompressed()

	// First removal should succeed.
	resp, err := srv.RemoveMessage(ctx, &mboxrpc.RemoveMessageRequest{
		ReceiverId: receiverABytes,
		MessageIds: idsA[:1],
		Signature:  sig,
	})
	require.NoError(t, err)
	require.EqualValues(t, 1, resp.NumRemoved)

	// Second removal of the same ID should succeed but remove nothing.
	resp, err = srv.RemoveMessage(ctx, &mboxrpc.RemoveMessageRequest{
		ReceiverId: receiverABytes,
		MessageIds: idsA[:1],
		Signature:  sig,
	})
	require.NoError(t, err)
	require.EqualValues(t, 0, resp.NumRemoved)

	// Total: 5 - 1 = 4 (only the first removal counted).
	require.EqualValues(t, 4, store.NumMessages(ctx))
}

// TestRemoveMessageChallengeConsistency verifies that the challenge hash is
// deterministic and order-dependent.
func TestRemoveMessageChallengeConsistency(t *testing.T) {
	t.Parallel()

	receiverID := test.RandBytes(33)
	ids := []uint64{1, 2, 3}

	// Same inputs produce same hash.
	h1 := RemoveMessageChallenge(receiverID, ids)
	h2 := RemoveMessageChallenge(receiverID, ids)
	require.Equal(t, h1, h2)

	// Different order produces different hash.
	h3 := RemoveMessageChallenge(receiverID, []uint64{3, 2, 1})
	require.NotEqual(t, h1, h3)

	// Different receiver produces different hash.
	otherReceiver := test.RandBytes(33)
	h4 := RemoveMessageChallenge(otherReceiver, ids)
	require.NotEqual(t, h1, h4)

	// Different IDs produce different hash.
	h5 := RemoveMessageChallenge(receiverID, []uint64{1, 2, 4})
	require.NotEqual(t, h1, h5)

	// Empty IDs produces a valid hash (just SHA256 of receiver_id).
	h6 := RemoveMessageChallenge(receiverID, nil)
	require.NotEqual(t, h1, h6)
	require.NotEqual(t, h6, [32]byte{})
}

// registerTestStream constructs a mailboxStream wired the same
// way as the live ReceiveMessages path: registered both as a
// connected stream and as a message subscriber, with the
// maxSubscriberOverflow cap applied.
func registerTestStream(t *testing.T, srv *Server,
	streamID uint64) *mailboxStream {

	t.Helper()

	stream, err := newMailboxStream(streamID, srv.Done())
	require.NoError(t, err)

	srv.connectedStreamsMtx.Lock()
	srv.connectedStreams[streamID] = stream
	srv.connectedStreamsMtx.Unlock()

	err = srv.RegisterSubscriber(
		stream.msgReceiver, false, MessageFilter{},
	)
	require.NoError(t, err)

	return stream
}

// TestSlowSubscriberEviction verifies that publishMessage does
// not stall when one subscriber fails to drain its queue. After
// enough publishes to fill the stalled subscriber's overflow
// cap, it must be evicted, its owning stream torn down, and a
// healthy subscriber must continue receiving every message.
func TestSlowSubscriberEviction(t *testing.T) {
	t.Parallel()

	srv := &Server{
		msgEventsSubs: make(
			map[uint64]*fn.EventReceiver[[]*Message],
		),
		connectedStreams: make(map[uint64]*mailboxStream),
		cfg: &ServerConfig{
			MsgStore: NewMockStore(),
		},
		ContextGuard: lfn.NewContextGuard(),
	}
	t.Cleanup(func() { _ = srv.Stop() })

	healthy := registerTestStream(t, srv, 1)
	stalled := registerTestStream(t, srv, 2)

	// Drain the healthy subscriber as fast as the queue
	// produces.
	var healthyReceived atomic.Int64
	drainerStarted := make(chan struct{})
	drainerDone := make(chan struct{})
	go func() {
		close(drainerStarted)
		for {
			select {
			case msgs := <-healthy.msgReceiver.
				NewItemCreated.ChanOut():

				healthyReceived.Add(
					int64(len(msgs)),
				)

			case <-drainerDone:
				return
			}
		}
	}()
	t.Cleanup(func() { close(drainerDone) })
	<-drainerStarted

	// Publish enough messages to overflow the stalled
	// subscriber: chanOut buffer + cap + slack so we
	// comfortably trip the >= maxSubscriberOverflow
	// threshold.
	totalPublishes := fn.DefaultQueueSize +
		maxSubscriberOverflow + 5
	receiverKey := test.RandPubKey(t)

	publishDone := make(chan struct{})
	go func() {
		defer close(publishDone)
		for i := 0; i < totalPublishes; i++ {
			srv.publishMessage(&Message{
				ReceiverKey:      *receiverKey,
				EncryptedPayload: []byte("payload"),
				ArrivalTimestamp: time.Now(),
			})
		}
	}()

	// The publish loop must complete promptly. If a slow
	// subscriber could stall publishMessage, this is where
	// the test would hang.
	select {
	case <-publishDone:
	case <-time.After(5 * time.Second):
		t.Fatal("publishMessage stalled on slow subscriber")
	}

	// The stalled subscriber must be evicted from the
	// subscriber map.
	require.Eventually(t, func() bool {
		srv.msgEventsSubsMtx.Lock()
		_, present := srv.msgEventsSubs[stalled.
			msgReceiver.ID()]
		srv.msgEventsSubsMtx.Unlock()
		return !present
	}, 2*time.Second, 10*time.Millisecond,
		"stalled subscriber was not evicted")

	// abortSlowStreams must remove the stalled stream from
	// connectedStreams and close its quitConn.
	srv.connectedStreamsMtx.Lock()
	_, stillConnected := srv.connectedStreams[stalled.streamID]
	srv.connectedStreamsMtx.Unlock()
	require.False(t, stillConnected,
		"stalled stream still in connectedStreams")

	select {
	case <-stalled.quitConn:
	default:
		t.Fatal("stalled stream quitConn was not closed")
	}

	// The healthy subscriber must still be registered and
	// must have received every published message.
	srv.msgEventsSubsMtx.Lock()
	_, healthyPresent := srv.msgEventsSubs[healthy.
		msgReceiver.ID()]
	srv.msgEventsSubsMtx.Unlock()
	require.True(t, healthyPresent,
		"healthy subscriber was incorrectly evicted")

	require.Eventually(t, func() bool {
		return healthyReceived.Load() ==
			int64(totalPublishes)
	}, 2*time.Second, 10*time.Millisecond,
		"healthy subscriber received %d / %d messages",
		healthyReceived.Load(), totalPublishes)
}

// TestDisconnectUnauthStreamStopsReceiver verifies that tearing down a stream
// whose client never authenticated, and which thus never registered its event
// receiver as a subscriber, still stops that receiver.
func TestDisconnectUnauthStreamStopsReceiver(t *testing.T) {
	t.Parallel()

	srv := &Server{
		msgEventsSubs: make(
			map[uint64]*fn.EventReceiver[[]*Message],
		),
		connectedStreams: make(map[uint64]*mailboxStream),
		cfg: &ServerConfig{
			MsgStore: NewMockStore(),
		},
		ContextGuard: lfn.NewContextGuard(),
	}
	t.Cleanup(func() { _ = srv.Stop() })

	stream, err := newMailboxStream(1, srv.Done())
	require.NoError(t, err)

	srv.connectedStreamsMtx.Lock()
	srv.connectedStreams[stream.streamID] = stream
	srv.connectedStreamsMtx.Unlock()

	// A running queue accepts an item right away, a stopped one never
	// does.
	running := func(q *fn.ConcurrentQueue[[]*Message]) bool {
		select {
		case q.ChanIn() <- nil:
			return true
		case <-time.After(100 * time.Millisecond):
			return false
		}
	}
	require.True(t, running(stream.msgReceiver.NewItemCreated))

	require.NoError(t, srv.disconnectClient(stream))

	require.False(t, running(stream.msgReceiver.NewItemCreated))
	require.False(t, running(stream.msgReceiver.ItemRemoved))

	srv.connectedStreamsMtx.Lock()
	require.Empty(t, srv.connectedStreams)
	srv.connectedStreamsMtx.Unlock()
}

// mockAuthStream is a minimal serverStream implementation that records sent
// messages, for testing handleAuthMessage without a live gRPC connection.
type mockAuthStream struct {
	grpc.ServerStream
	sent []*toClientMsg
}

func (m *mockAuthStream) Send(msg *toClientMsg) error {
	m.sent = append(m.sent, msg)
	return nil
}

func (m *mockAuthStream) Recv() (*toServerMsg, error) {
	return nil, fmt.Errorf("not implemented")
}

// TestAuthInitAfterAuthSigRejected verifies that an Init message pipelined
// after a valid AuthSig cannot overwrite the stream's receiver ID and filter
// before handleStream processes the auth success signal. Before the fix, the
// Init branch only checked isAuthenticated, which stays false until
// handleStream runs, so a second Init could rebind the stream to a different
// receiver.
func TestAuthInitAfterAuthSigRejected(t *testing.T) {
	t.Parallel()

	signer := lndmock.NewMockSigner()
	signer.Signature = test.RandBytes(schnorr.SignatureSize)

	stream, err := newMailboxStream(1, make(chan struct{}))
	require.NoError(t, err)

	grpcStream := &mockAuthStream{}
	ctx := context.Background()

	receiverA := test.RandPubKey(t)
	receiverB := test.RandPubKey(t)

	// Step 1: Init for receiver A.
	err = handleAuthMessage(ctx, signer, &toServerMsg{
		RequestType: &reqTypeInit{
			Init: &mboxrpc.InitReceive{
				ReceiverId: receiverA.SerializeCompressed(),
			},
		},
	}, grpcStream, stream)
	require.NoError(t, err)

	stream.RLock()
	require.True(t, stream.receiverID.IsEqual(receiverA))
	stream.RUnlock()

	// Step 2: valid AuthSig for receiver A. The auth success signal is
	// buffered, so handleStream has not necessarily processed it yet.
	err = handleAuthMessage(ctx, signer, &toServerMsg{
		RequestType: &reqTypeAuthSig{
			AuthSig: &mboxrpc.AuthSignature{
				Signature: signer.Signature,
			},
		},
	}, grpcStream, stream)
	require.NoError(t, err)

	// Step 3: pipelined Init for receiver B, arriving before handleStream
	// was scheduled. This must be rejected and must not mutate the
	// stream's receiver ID or filter.
	err = handleAuthMessage(ctx, signer, &toServerMsg{
		RequestType: &reqTypeInit{
			Init: &mboxrpc.InitReceive{
				ReceiverId: receiverB.SerializeCompressed(),
			},
		},
	}, grpcStream, stream)
	require.Error(t, err)
	require.Contains(t, err.Error(), "already authenticated")

	// A repeated AuthSig must be rejected as well.
	err = handleAuthMessage(ctx, signer, &toServerMsg{
		RequestType: &reqTypeAuthSig{
			AuthSig: &mboxrpc.AuthSignature{
				Signature: signer.Signature,
			},
		},
	}, grpcStream, stream)
	require.ErrorContains(t, err, "already authenticated")

	stream.RLock()
	defer stream.RUnlock()
	require.True(t, stream.receiverID.IsEqual(receiverA))
	require.True(t, stream.filter.ReceiverKey.IsEqual(receiverA))

	// The auth success signal was sent exactly once.
	require.Len(t, stream.authSuccessChan, 1)
}

// TestPipelinedInitRejectedOnStream verifies over a real gRPC stream that an
// Init message for a third party's key, pipelined right after a valid AuthSig
// for the attacker's own key, terminates the stream and does not deliver the
// third party's messages to the attacker.
func TestPipelinedInitRejectedOnStream(t *testing.T) {
	t.Parallel()

	harness := NewMockServer(t)
	t.Cleanup(func() { harness.Stop(t) })
	sig := harness.cfg.Signer.(*lndmock.MockSigner).Signature

	attackerKey := test.RandPubKey(t)
	victimKey := test.RandPubKey(t)

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	// A message waits for the victim. It must never be delivered on the
	// attacker's stream.
	_, err := harness.MsgStore().StoreMessage(
		ctx, *proof.MockTxProof(t), &Message{
			ReceiverKey:      *victimKey,
			EncryptedPayload: []byte("victim-payload"),
			ArrivalTimestamp: time.Now(),
		},
	)
	require.NoError(t, err)

	conn, err := grpc.NewClient(
		harness.ListenAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	stream, err := mboxrpc.NewMailboxClient(conn).ReceiveMessages(ctx)
	require.NoError(t, err)

	// Init for the attacker's own key and wait for the challenge.
	err = stream.Send(&toServerMsg{
		RequestType: &reqTypeInit{
			Init: &mboxrpc.InitReceive{
				ReceiverId: attackerKey.SerializeCompressed(),
			},
		},
	})
	require.NoError(t, err)

	resp, err := stream.Recv()
	require.NoError(t, err)
	require.NotNil(t, resp.GetChallenge())

	// Pipeline a valid AuthSig for the attacker's key immediately
	// followed by an Init for the victim's key, without waiting for the
	// AuthSuccess message in between.
	err = stream.Send(&toServerMsg{
		RequestType: &reqTypeAuthSig{
			AuthSig: &mboxrpc.AuthSignature{Signature: sig},
		},
	})
	require.NoError(t, err)
	err = stream.Send(&toServerMsg{
		RequestType: &reqTypeInit{
			Init: &mboxrpc.InitReceive{
				ReceiverId: victimKey.SerializeCompressed(),
			},
		},
	})
	require.NoError(t, err)

	// The server must terminate the stream with an auth error. The
	// AuthSuccess for the attacker's own key may or may not be observed
	// before that, depending on scheduling. Anything else, in particular
	// the victim's message, fails the test.
	for {
		resp, err = stream.Recv()
		if err != nil {
			require.ErrorContains(t, err, "already authenticated")
			break
		}

		require.True(t, resp.GetAuthSuccess(), "unexpected %v", resp)
	}

	// The server tears the stream down, so no stream or subscriber that
	// could receive the victim's messages remains registered.
	require.Eventually(t, func() bool {
		harness.srv.connectedStreamsMtx.Lock()
		defer harness.srv.connectedStreamsMtx.Unlock()
		harness.srv.msgEventsSubsMtx.Lock()
		defer harness.srv.msgEventsSubsMtx.Unlock()

		return len(harness.srv.connectedStreams) == 0 &&
			len(harness.srv.msgEventsSubs) == 0
	}, testTimeout, testMinBackoff)
}
