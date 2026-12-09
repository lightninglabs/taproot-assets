package tapchannel

import (
	"context"
	"testing"

	"github.com/lightninglabs/lndclient"
	"github.com/lightninglabs/taproot-assets/tapfeatures"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/stretchr/testify/require"
)

// TestChannelAcceptorSplitTreeV1 tests that the channel acceptor rejects an
// asset channel from a peer that doesn't signal the split-tree-v1 feature, and
// accepts one from a peer that does.
func TestChannelAcceptorSplitTreeV1(t *testing.T) {
	t.Parallel()

	negotiator := tapfeatures.NewAuxChannelNegotiator()
	v0Peer, v1Peer := route.Vertex{0x01}, route.Vertex{0x02}
	v1Bits := lnwire.NewRawFeatureVector(
		tapfeatures.STXOOptional, tapfeatures.STXOSpenderOptional,
		tapfeatures.SplitTreeV1Optional,
	)

	// The init message of v0Peer carries no aux feature record, so the
	// negotiator holds no features for it.
	require.NoError(t, negotiator.ProcessInitRecords(
		v0Peer, lnwire.CustomRecords{},
	))
	require.NoError(t, negotiator.ProcessInitRecords(
		v1Peer, auxInitRecords(t, v1Bits),
	))

	f := &FundingController{
		cfg: FundingControllerCfg{AuxChanNegotiator: negotiator},
	}
	commitType := lnwallet.CommitmentTypeSimpleTaprootOverlay

	resp, err := f.channelAcceptor(
		context.Background(), &lndclient.AcceptorRequest{
			NodePubkey:     v0Peer,
			CommitmentType: &commitType,
		},
	)
	require.NoError(t, err)
	require.False(t, resp.Accept)
	require.Contains(t, resp.Error, ErrSplitTreeV1Required.Error())

	resp, err = f.channelAcceptor(
		context.Background(), &lndclient.AcceptorRequest{
			NodePubkey:     v1Peer,
			CommitmentType: &commitType,
		},
	)
	require.NoError(t, err)
	require.True(t, resp.Accept)
}
