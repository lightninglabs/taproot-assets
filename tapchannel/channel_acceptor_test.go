package tapchannel

import (
	"context"
	"testing"

	"github.com/lightninglabs/lndclient"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/stretchr/testify/require"
)

// TestChannelAcceptorUnknownCommitType tests that the channel acceptor rejects
// a channel without a commitment type, and returns no error.
func TestChannelAcceptorUnknownCommitType(t *testing.T) {
	t.Parallel()

	f := &FundingController{}

	resp, err := f.channelAcceptor(
		context.Background(), &lndclient.AcceptorRequest{
			NodePubkey: route.Vertex{0x01},
		},
	)
	require.NoError(t, err)
	require.False(t, resp.Accept)
	require.NotEmpty(t, resp.Error)
}
