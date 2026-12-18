package taprootassets

import (
	"net/http"
	"time"

	"github.com/lightninglabs/taproot-assets/taprpc"
	"github.com/lightningnetwork/lnd/lnrpc"
)

// newRESTHandler wraps the REST gateway with WebSocket support. The mailbox
// receive RPC needs the request stream to remain open after its first message
// so the client can answer the authentication challenge on the same connection.
func newRESTHandler(mux http.Handler, pingInterval,
	pongWait time.Duration) http.Handler {

	return lnrpc.NewWebSocketProxy(
		mux, rpcsLog, pingInterval, pongWait,
		taprpc.TapClientStreamingURIs,
	)
}
