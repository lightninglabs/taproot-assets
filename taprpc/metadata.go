package taprpc

import "regexp"

// TapClientStreamingURIs lists REST routes whose WebSocket request stream must
// remain open after the first message. Standalone tapd and embedding servers,
// such as LiT, must pass these patterns to lnrpc.NewWebSocketProxy in addition
// to any client-streaming routes provided by other services.
var TapClientStreamingURIs = []*regexp.Regexp{
	regexp.MustCompile("^/v1/taproot-assets/mailbox/receive$"),
}
