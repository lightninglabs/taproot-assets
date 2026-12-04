package taprootassets

import (
	"net/http"
	"regexp"
	"time"

	"github.com/lightningnetwork/lnd/lnrpc"
)

const mailboxReceiveURI = "/v1/taproot-assets/mailbox/receive"

// newRESTHandler wraps the REST gateway with WebSocket support. The mailbox
// receive RPC needs the request stream to remain open after its first message
// so the client can answer the authentication challenge on the same connection.
func newRESTHandler(mux http.Handler, pingInterval,
	pongWait time.Duration) http.Handler {

	return lnrpc.NewWebSocketProxy(
		mux, rpcsLog, pingInterval, pongWait,
		[]*regexp.Regexp{
			regexp.MustCompile("^" + mailboxReceiveURI + "$"),
		},
	)
}
