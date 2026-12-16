package rfq

import (
	"context"
	"testing"

	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/taprpc/rfqrpc"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/stretchr/testify/require"
)

// TestRfqToHopHint tests that RfqToHopHint builds a hop hint from the peer's
// inbound policy, and refuses to build one while that policy isn't known yet.
func TestRfqToHopHint(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	peer := route.NewVertex(test.RandPubKey(t))
	quote := &rfqrpc.PeerAcceptedBuyQuote{
		Scid: 1234,
	}
	const chanID = 5678

	policy := &lnrpc.RoutingPolicy{
		FeeBaseMsat:      1000,
		FeeRateMilliMsat: 10,
		TimeLockDelta:    80,
	}
	knownPolicy := func(context.Context, uint64,
		string) (*lnrpc.RoutingPolicy, error) {

		return policy, nil
	}
	unknownPolicy := func(context.Context, uint64,
		string) (*lnrpc.RoutingPolicy, error) {

		return nil, nil
	}

	m := &Manager{}

	hopHint, err := m.RfqToHopHint(
		ctx, knownPolicy, chanID, peer, quote, true,
	)
	require.NoError(t, err)
	require.Equal(t, quote.Scid, hopHint.ChannelID)
	require.Equal(t, uint32(policy.FeeBaseMsat), hopHint.FeeBaseMSat)
	require.Equal(
		t, uint32(policy.FeeRateMilliMsat),
		hopHint.FeeProportionalMillionths,
	)
	require.Equal(t, uint16(policy.TimeLockDelta), hopHint.CLTVExpiryDelta)

	_, err = m.RfqToHopHint(ctx, unknownPolicy, chanID, peer, quote, true)
	require.ErrorContains(t, err, "not known yet")
}
