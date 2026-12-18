package taprootassets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/gorilla/websocket"
	proxy "github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/lightninglabs/lndclient"
	"github.com/lightninglabs/taproot-assets/authmailbox"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/internal/test/lndmock"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/taprpc"
	mboxrpc "github.com/lightninglabs/taproot-assets/taprpc/authmailboxrpc"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnrpc/signrpc"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

const (
	restTestTimeout   = 5 * time.Second
	mailboxReceiveURI = "/v1/taproot-assets/mailbox/receive"
)

// TestRESTClientStreamingURIs makes newly added client-streaming RPCs require
// an explicit REST route and an exported WebSocket pattern.
func TestRESTClientStreamingURIs(t *testing.T) {
	t.Parallel()

	routes := map[protoreflect.FullName]string{
		"authmailboxrpc.Mailbox.ReceiveMessages": mailboxReceiveURI,
	}
	registered := make(map[protoreflect.FullName]string)
	const rpcPackage = "github.com/lightninglabs/taproot-assets/taprpc"
	checkFile := func(file protoreflect.FileDescriptor) bool {
		options, ok := file.Options().(*descriptorpb.FileOptions)
		if !ok {
			return true
		}
		goPackage, _, _ := strings.Cut(options.GetGoPackage(), ";")
		if goPackage != rpcPackage &&
			!strings.HasPrefix(goPackage, rpcPackage+"/") {

			return true
		}

		services := file.Services()
		for i := 0; i < services.Len(); i++ {
			methods := services.Get(i).Methods()
			for j := 0; j < methods.Len(); j++ {
				method := methods.Get(j)
				if !method.IsStreamingClient() {
					continue
				}
				name := method.FullName()
				uri, ok := routes[name]
				require.Truef(t, ok,
					"unlisted streaming RPC: %s", name,
				)
				registered[name] = uri
			}
		}
		return true
	}
	protoregistry.GlobalFiles.RangeFiles(checkFile)
	require.Equal(t, routes, registered)
	require.Len(t, taprpc.TapClientStreamingURIs, len(routes))
	for _, uri := range registered {
		matches := 0
		for _, pattern := range taprpc.TapClientStreamingURIs {
			if pattern.MatchString(uri) {
				matches++
			}
			require.False(t, pattern.MatchString(uri+"/extra"))
			require.False(t, pattern.MatchString("/extra"+uri))
		}
		require.Equal(t, 1, matches, "route %s", uri)
	}
}

// newMailboxRESTServer runs the real mailbox server behind its gRPC gateway and
// the same WebSocket handler used by tapd. The signer and store are mocked.
func newMailboxRESTServer(t *testing.T,
	authTimeout time.Duration) (*httptest.Server,
	*authmailbox.MockMsgStore, []byte) {

	t.Helper()

	signer := lndmock.NewMockSigner()
	signer.Signature = test.RandBytes(64)
	server, store := newMailboxRESTServerWithSigner(t, authTimeout, signer)
	return server, store, signer.Signature
}

func newMailboxRESTServerWithSigner(t *testing.T, authTimeout time.Duration,
	signer lndclient.SignerClient) (*httptest.Server,
	*authmailbox.MockMsgStore) {

	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	store := authmailbox.NewMockStore()
	mailbox := authmailbox.NewServer()
	require.NoError(t, mailbox.Start(&authmailbox.ServerConfig{
		AuthTimeout: authTimeout,
		Signer:      signer,
		MsgStore:    store,
	}))

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	require.NoError(t, mailbox.RegisterWithGrpcServer(server))
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- server.Serve(lis)
	}()
	t.Cleanup(func() {
		server.Stop()
		require.NoError(t, <-serveErr)
		require.NoError(t, mailbox.Stop())
	})

	mux := proxy.NewServeMux(proxy.WithMarshalerOption(
		proxy.MIMEWildcard, &proxy.JSONPb{
			MarshalOptions:   *taprpc.RESTJsonMarshalOpts,
			UnmarshalOptions: *taprpc.RESTJsonUnmarshalOpts,
		},
	))
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}
	err = mailbox.RegisterWithRestProxy(ctx, mux, opts, lis.Addr().String())
	require.NoError(t, err)

	rest := httptest.NewServer(newRESTHandler(mux, 0, 0))
	t.Cleanup(rest.Close)

	return rest, store
}

// restVerifyingSigner follows lnd's untagged Schnorr message verification.
// Other signer operations remain unused by the receive handshake.
type restVerifyingSigner struct {
	lndclient.SignerClient
}

func (s *restVerifyingSigner) VerifyMessage(_ context.Context, msg, sig []byte,
	key [33]byte, options ...lndclient.VerifyMessageOption) (bool, error) {

	request := &signrpc.VerifyMessageReq{}
	for _, option := range options {
		option(request)
	}
	if !request.IsSchnorrSig || len(request.Tag) != 0 {
		return false, errors.New(
			"expected untagged Schnorr verification",
		)
	}
	pubKey, err := btcec.ParsePubKey(key[:])
	if err != nil {
		return false, err
	}
	signature, err := schnorr.ParseSignature(sig)
	if err != nil {
		return false, err
	}
	digest := sha256.Sum256(msg)
	return signature.Verify(digest[:], pubKey), nil
}

// TestRESTMailboxChallengeSignature verifies that the signature covers the
// server's challenge and belongs to the receiver named in the init message.
func TestRESTMailboxChallengeSignature(t *testing.T) {
	t.Parallel()

	for _, scenario := range []string{
		"valid", "wrong key", "wrong challenge",
	} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()

			server, _ := newMailboxRESTServerWithSigner(
				t, restTestTimeout, &restVerifyingSigner{},
			)
			key, err := btcec.NewPrivateKey()
			require.NoError(t, err)
			t.Cleanup(key.Zero)
			conn := dialRESTWebSocket(
				t, server, mailboxReceiveURI+"?method=POST",
			)
			init := &mboxrpc.InitReceive{
				ReceiverId: key.PubKey().SerializeCompressed(),
			}
			initRequest := &mboxrpc.ReceiveMessagesRequest_Init{
				Init: init,
			}
			writeMailboxRequest(
				t, conn, &mboxrpc.ReceiveMessagesRequest{
					RequestType: initRequest,
				},
			)
			challenge := readMailboxResponse(t, conn).GetChallenge()
			require.NotNil(t, challenge)
			require.Len(t, challenge.ChallengeHash, sha256.Size)
			if scenario == "wrong challenge" {
				challenge.ChallengeHash[0] ^= 1
			}
			if scenario == "wrong key" {
				key, err = btcec.NewPrivateKey()
				require.NoError(t, err)
				t.Cleanup(key.Zero)
			}
			digest := sha256.Sum256(challenge.ChallengeHash)
			signature, err := schnorr.Sign(key, digest[:])
			require.NoError(t, err)
			authSig := &mboxrpc.AuthSignature{
				Signature: signature.Serialize(),
			}
			authRequest := &mboxrpc.ReceiveMessagesRequest_AuthSig{
				AuthSig: authSig,
			}
			writeMailboxRequest(
				t, conn, &mboxrpc.ReceiveMessagesRequest{
					RequestType: authRequest,
				},
			)
			if scenario != "valid" {
				assertMailboxClosed(
					t, conn, "signature not valid",
				)
				return
			}
			require.True(t,
				readMailboxResponse(t, conn).GetAuthSuccess())
		})
	}
}

func dialRESTWebSocket(t *testing.T, server *httptest.Server,
	path string) *websocket.Conn {

	t.Helper()

	url := "ws" + strings.TrimPrefix(server.URL, "http") + path
	conn, response, err := websocket.DefaultDialer.Dial(url, nil)
	if response != nil {
		t.Cleanup(func() {
			require.NoError(t, response.Body.Close())
		})
	}
	require.NoError(t, err)
	require.Equal(t, http.StatusSwitchingProtocols, response.StatusCode)
	t.Cleanup(func() {
		require.NoError(t, conn.Close())
	})
	deadline := time.Now().Add(restTestTimeout)
	require.NoError(t, conn.SetReadDeadline(deadline))
	require.NoError(t, conn.SetWriteDeadline(deadline))

	return conn
}

func writeMailboxRequest(t *testing.T, conn *websocket.Conn,
	request *mboxrpc.ReceiveMessagesRequest) {

	t.Helper()

	payload, err := taprpc.RESTJsonMarshalOpts.Marshal(request)
	require.NoError(t, err)
	require.NoError(t, conn.WriteMessage(websocket.TextMessage, payload))
}

func readMailboxResponse(t *testing.T,
	conn *websocket.Conn) *mboxrpc.ReceiveMessagesResponse {

	t.Helper()

	_, payload, err := conn.ReadMessage()
	require.NoError(t, err)
	var envelope struct {
		Result json.RawMessage `json:"result"`
	}
	require.NoError(t, json.Unmarshal(payload, &envelope))
	require.NotEmpty(t, envelope.Result, string(payload))
	response := &mboxrpc.ReceiveMessagesResponse{}
	require.NoError(t, taprpc.RESTJsonUnmarshalOpts.Unmarshal(
		envelope.Result, response,
	))

	return response
}

// TestRESTMailboxWebSocket covers the init, challenge and signature exchange,
// delivery of the authenticated recipient's backlog, and signature rejection.
func TestRESTMailboxWebSocket(t *testing.T) {
	t.Parallel()

	for _, validSignature := range []bool{true, false} {
		name := "valid signature"
		if !validSignature {
			name = "invalid signature"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server, store, signature := newMailboxRESTServer(
				t, restTestTimeout,
			)
			receiver := test.RandPubKey(t)
			message := &authmailbox.Message{
				ID:               1,
				ReceiverKey:      *receiver,
				EncryptedPayload: []byte("encrypted proof"),
				ProofBlockHeight: 1,
			}
			_, err := store.StoreMessage(
				t.Context(), proof.TxProof{
					ClaimedOutPoint: test.RandOp(t),
				}, message,
			)
			require.NoError(t, err)
			other := *message
			other.ID = 2
			other.ReceiverKey = *test.RandPubKey(t)
			_, err = store.StoreMessage(
				t.Context(), proof.TxProof{
					ClaimedOutPoint: test.RandOp(t),
				}, &other,
			)
			require.NoError(t, err)

			conn := dialRESTWebSocket(
				t, server, mailboxReceiveURI+"?method=POST",
			)
			init := &mboxrpc.InitReceive{
				ReceiverId: receiver.SerializeCompressed(),
			}
			init.StartBlockHeightInclusive = 1
			initRequest := &mboxrpc.ReceiveMessagesRequest_Init{
				Init: init,
			}
			writeMailboxRequest(
				t, conn, &mboxrpc.ReceiveMessagesRequest{
					RequestType: initRequest,
				},
			)
			challenge := readMailboxResponse(t, conn).GetChallenge()
			require.NotNil(t, challenge)
			require.Len(t, challenge.ChallengeHash, 32)

			if !validSignature {
				signature = bytes.Clone(signature)
				signature[0] ^= 1
			}
			authSig := &mboxrpc.AuthSignature{Signature: signature}
			authRequest := &mboxrpc.ReceiveMessagesRequest_AuthSig{
				AuthSig: authSig,
			}
			writeMailboxRequest(
				t, conn, &mboxrpc.ReceiveMessagesRequest{
					RequestType: authRequest,
				},
			)
			if !validSignature {
				_, payload, err := conn.ReadMessage()
				require.NoError(t, err)
				require.Contains(t, string(payload),
					"signature not valid")
				require.NotContains(t, string(payload),
					"auth_success")
				return
			}

			auth := readMailboxResponse(t, conn)
			require.True(t, auth.GetAuthSuccess())
			messages := readMailboxResponse(t, conn).GetMessages()
			require.NotNil(t, messages)
			require.Len(t, messages.Messages, 1)
			expected := authmailbox.MarshalMessage(message)
			require.True(t, proto.Equal(
				expected, messages.Messages[0],
			))
		})
	}
}

// initMailboxReceive starts the receive handshake without authenticating.
func initMailboxReceive(t *testing.T,
	conn *websocket.Conn) *mboxrpc.ReceiveMessagesRequest {

	t.Helper()

	receiver := test.RandPubKey(t)
	init := &mboxrpc.InitReceive{ReceiverId: receiver.SerializeCompressed()}
	request := &mboxrpc.ReceiveMessagesRequest{
		RequestType: &mboxrpc.ReceiveMessagesRequest_Init{Init: init},
	}
	writeMailboxRequest(t, conn, request)
	challenge := readMailboxResponse(t, conn).GetChallenge()
	require.NotNil(t, challenge)
	require.Len(t, challenge.ChallengeHash, 32)

	return request
}

// assertMailboxClosed checks both the server's error and socket teardown. A
// client-side read deadline must not be mistaken for a server disconnect.
func assertMailboxClosed(t *testing.T, conn *websocket.Conn, reason string) {
	t.Helper()

	_, payload, err := conn.ReadMessage()
	require.NoError(t, err)
	require.Contains(t, string(payload), reason)
	_, _, err = conn.ReadMessage()
	var closeErr *websocket.CloseError
	require.ErrorAs(t, err, &closeErr)
}

// TestRESTMailboxAuthTimeout verifies clients cannot keep an unauthenticated
// WebSocket open by sending nothing, an incomplete JSON document, or only Init.
func TestRESTMailboxAuthTimeout(t *testing.T) {
	t.Parallel()

	const authTimeout = 100 * time.Millisecond
	for _, input := range []string{"nothing", "partial JSON", "init only"} {
		t.Run(input, func(t *testing.T) {
			t.Parallel()

			server, _, _ := newMailboxRESTServer(t, authTimeout)
			conn := dialRESTWebSocket(
				t, server, mailboxReceiveURI+"?method=POST",
			)
			deadline := time.Now().Add(authTimeout + time.Second)
			require.NoError(t, conn.SetReadDeadline(deadline))
			switch input {
			case "nothing":
			case "partial JSON":
				payload := []byte(`{"init":`)
				require.NoError(t, conn.WriteMessage(
					websocket.TextMessage, payload,
				))
			case "init only":
				initMailboxReceive(t, conn)
			}
			assertMailboxClosed(
				t, conn, "no auth received before timeout",
			)
		})
	}
}

// TestRESTMailboxPostAuthMessage verifies extra authentication messages close
// an authenticated stream instead of restarting its handshake or subscription.
func TestRESTMailboxPostAuthMessage(t *testing.T) {
	t.Parallel()

	for _, input := range []string{"init", "auth signature"} {
		t.Run(input, func(t *testing.T) {
			t.Parallel()

			server, _, signature := newMailboxRESTServer(
				t, restTestTimeout,
			)
			conn := dialRESTWebSocket(
				t, server, mailboxReceiveURI+"?method=POST",
			)
			init := initMailboxReceive(t, conn)
			sig := &mboxrpc.AuthSignature{Signature: signature}
			authSig := &mboxrpc.ReceiveMessagesRequest_AuthSig{
				AuthSig: sig,
			}
			auth := &mboxrpc.ReceiveMessagesRequest{
				RequestType: authSig,
			}
			writeMailboxRequest(t, conn, auth)
			require.True(t,
				readMailboxResponse(t, conn).GetAuthSuccess())

			request := init
			if input == "auth signature" {
				request = auth
			}
			writeMailboxRequest(t, conn, request)
			assertMailboxClosed(t, conn, "already authenticated")
		})
	}
}

// TestRESTWebSocketUnary verifies other routes still half-close their request
// after the first message, including paths resembling the receive route.
func TestRESTWebSocketUnary(t *testing.T) {
	t.Parallel()

	for _, path := range []string{
		"/v1/taproot-assets/mailbox/info",
		"/v1/taproot-assets/mailbox/send",
		"/v1/taproot-assets/mailbox/remove",
		"/v1/taproot-assets/mailbox/receive/extra",
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()

			backend := http.HandlerFunc(func(w http.ResponseWriter,
				r *http.Request) {

				payload, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(
						w, err.Error(),
						http.StatusBadRequest,
					)
					return
				}
				_, _ = w.Write(payload)
			})
			handler := newRESTHandler(backend, 0, 0)
			server := httptest.NewServer(handler)
			t.Cleanup(server.Close)
			conn := dialRESTWebSocket(
				t, server, path+"?method=POST",
			)
			require.NoError(t, conn.WriteMessage(
				websocket.TextMessage, []byte("{}"),
			))
			_, payload, err := conn.ReadMessage()
			require.NoError(t, err)
			require.JSONEq(t, "{}", string(payload))
		})
	}
}

// TestRESTWebSocketReadLimit ensures oversized messages are rejected by the
// proxy before being forwarded, independently of gRPC message validation.
func TestRESTWebSocketReadLimit(t *testing.T) {
	t.Parallel()

	forwarded := make(chan int64, 1)
	backend := http.HandlerFunc(func(_ http.ResponseWriter,
		r *http.Request) {

		// lnd's WebSocket proxy drops the request body without reading
		// it when it is copied to io.Discard, so hide io.Discard to
		// make the copy read every frame.
		n, _ := io.Copy(struct{ io.Writer }{io.Discard}, r.Body)
		forwarded <- n
	})
	server := httptest.NewServer(newRESTHandler(backend, 0, 0))
	t.Cleanup(server.Close)
	conn := dialRESTWebSocket(t, server, mailboxReceiveURI+"?method=POST")

	// The peer may close the socket while WriteMessage is still writing.
	writeErr := conn.WriteMessage(websocket.TextMessage,
		bytes.Repeat([]byte("x"), lnrpc.MaxWsMsgSize+1))
	t.Logf("oversized message write: %v", writeErr)
	_, _, err := conn.ReadMessage()
	require.True(t, websocket.IsCloseError(
		err, websocket.CloseMessageTooBig,
	), "expected size-limit close, got %v", err)
	select {
	case n := <-forwarded:
		require.Zero(t, n)
	case <-time.After(restTestTimeout):
		t.Fatal("backend did not finish after size-limit rejection")
	}
}

// TestRESTMailboxInfo verifies ordinary HTTP requests still reach the gateway.
func TestRESTMailboxInfo(t *testing.T) {
	t.Parallel()

	server, _, _ := newMailboxRESTServer(t, restTestTimeout)
	client := &http.Client{Timeout: restTestTimeout}
	url := server.URL + "/v1/taproot-assets/mailbox/info"
	response, err := client.Get(url)
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	payload, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	info := &mboxrpc.MailboxInfoResponse{}
	err = taprpc.RESTJsonUnmarshalOpts.Unmarshal(payload, info)
	require.NoError(t, err)
	require.Positive(t, info.ServerTime)
	require.Zero(t, info.MessageCount)
}
