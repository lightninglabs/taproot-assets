package tapfeatures

import (
	"bytes"
	"testing"

	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/stretchr/testify/require"
)

// TestFeatureBits tests that the behavior of the feature vector matches our
// expectations when using the custom feature bits for taproot asset channels.
func TestFeatureBits(t *testing.T) {
	featuresA := lnwire.NewFeatureVector(
		lnwire.NewRawFeatureVector(NoOpHTLCsOptional), featureNames,
	)

	featuresB := lnwire.NewFeatureVector(
		lnwire.NewRawFeatureVector(STXOOptional), featureNames,
	)

	require.True(t, featuresA.HasFeature(NoOpHTLCsOptional))
	require.True(t, featuresB.HasFeature(STXOOptional))

	require.False(t, featuresA.HasFeature(STXOOptional))
	require.False(t, featuresB.HasFeature(NoOpHTLCsOptional))

	require.False(t, featuresA.RequiresFeature(NoOpHTLCsOptional))
	require.False(t, featuresB.RequiresFeature(STXOOptional))

	err := checkRequiredBits(
		featuresA.RawFeatureVector, featuresB.RawFeatureVector,
	)

	require.NoError(t, err)

	featuresA = lnwire.NewFeatureVector(
		lnwire.NewRawFeatureVector(NoOpHTLCsRequired), featureNames,
	)

	featuresB = lnwire.NewFeatureVector(
		lnwire.NewRawFeatureVector(STXORequired), featureNames,
	)

	require.True(t, featuresA.HasFeature(NoOpHTLCsOptional))
	require.True(t, featuresB.HasFeature(STXOOptional))

	require.False(t, featuresA.HasFeature(STXOOptional))
	require.False(t, featuresB.HasFeature(NoOpHTLCsOptional))

	require.True(t, featuresA.RequiresFeature(NoOpHTLCsOptional))
	require.True(t, featuresB.RequiresFeature(STXOOptional))

	err = checkRequiredBits(
		featuresA.RawFeatureVector, featuresB.RawFeatureVector,
	)

	require.Error(t, err)
}

// TestNegotiatedChanCfgFeature asserts that we advertise the negotiated channel
// config feature as optional. Flipping it to required is a deliberate,
// separate step, as it rejects every peer that doesn't signal the feature.
func TestNegotiatedChanCfgFeature(t *testing.T) {
	local := LocalFeatures()

	require.True(t, local.HasFeature(NegotiatedChanCfgOptional))
	require.False(t, local.RequiresFeature(NegotiatedChanCfgOptional))

	// A peer that doesn't know the feature at all must still pass our
	// required bits check while the feature is optional.
	peer := lnwire.NewRawFeatureVector(
		NoOpHTLCsOptional, STXOOptional, STXOSpenderOptional,
		SplitTreeV1Optional,
	)
	require.NoError(t, checkRequiredBits(getLocalFeatureVec(), peer))

	// Once we require it, such a peer is rejected at init.
	required := lnwire.NewRawFeatureVector(NegotiatedChanCfgRequired)
	require.Error(t, checkRequiredBits(required, peer))

	peer.Set(NegotiatedChanCfgOptional)
	require.NoError(t, checkRequiredBits(required, peer))
}

// TestRbfCoopCloseFeature asserts that we advertise the RBF co-op close
// feature as optional, and that a peer only counts as supporting it when it
// signals the bit itself.
func TestRbfCoopCloseFeature(t *testing.T) {
	local := LocalFeatures()

	require.True(t, local.HasFeature(RbfCoopCloseOptional))
	require.False(t, local.RequiresFeature(RbfCoopCloseOptional))

	// A peer that doesn't know the feature still passes our required
	// bits check, it just won't use the RBF flow for asset channels.
	peer := lnwire.NewRawFeatureVector(
		NoOpHTLCsOptional, STXOOptional, STXOSpenderOptional,
		SplitTreeV1Optional,
	)
	require.NoError(t, checkRequiredBits(getLocalFeatureVec(), peer))

	negotiator := NewAuxChannelNegotiator()
	peerVertex := route.Vertex{1, 2, 3}

	// Without any init records from the peer, the feature is unknown.
	peerFeatures := negotiator.GetPeerFeatures(peerVertex)
	require.False(t, peerFeatures.HasFeature(RbfCoopCloseOptional))

	// Process init records without the bit, it stays unsupported.
	records, err := initRecordsFor(peer)
	require.NoError(t, err)
	require.NoError(t, negotiator.ProcessInitRecords(peerVertex, records))
	peerFeatures = negotiator.GetPeerFeatures(peerVertex)
	require.False(t, peerFeatures.HasFeature(RbfCoopCloseOptional))

	// Once the peer signals the bit, it's supported.
	peer.Set(RbfCoopCloseOptional)
	records, err = initRecordsFor(peer)
	require.NoError(t, err)
	require.NoError(t, negotiator.ProcessInitRecords(peerVertex, records))
	peerFeatures = negotiator.GetPeerFeatures(peerVertex)
	require.True(t, peerFeatures.HasFeature(RbfCoopCloseOptional))
}

// initRecordsFor encodes the given feature vector the way a peer would put it
// into its init message.
func initRecordsFor(features *lnwire.RawFeatureVector) (lnwire.CustomRecords,
	error) {

	var buf bytes.Buffer
	if err := features.Encode(&buf); err != nil {
		return nil, err
	}

	tlvMap := make(tlv.TypeMap, 1)
	tlvMap[AuxFeatureBitsTLV] = buf.Bytes()

	return lnwire.NewCustomRecords(tlvMap)
}

// TestRequiredFeatures tests that the negotiator advertises the stxo-proofs,
// stxo-spender and split-tree-v1 features as required, and rejects a peer that
// doesn't support all of them.
func TestRequiredFeatures(t *testing.T) {
	t.Parallel()

	negotiator := NewAuxChannelNegotiator()

	records, err := negotiator.GetInitRecords(route.Vertex{})
	require.NoError(t, err)

	local := lnwire.NewRawFeatureVector()
	err = local.Decode(bytes.NewReader(records[uint64(AuxFeatureBitsTLV)]))
	require.NoError(t, err)
	require.True(t, local.IsSet(STXORequired))
	require.True(t, local.IsSet(STXOSpenderRequired))
	require.False(t, local.IsSet(STXOOptional))
	require.False(t, local.IsSet(STXOSpenderOptional))
	require.True(t, local.IsSet(SplitTreeV1Required))
	require.False(t, local.IsSet(SplitTreeV1Optional))

	testCases := []struct {
		name  string
		bits  []lnwire.FeatureBit
		valid bool
	}{{
		name: "no stxo features",
		bits: []lnwire.FeatureBit{
			NoOpHTLCsOptional, SplitTreeV1Optional,
		},
	}, {
		name: "stxo-proofs only",
		bits: []lnwire.FeatureBit{
			NoOpHTLCsOptional, STXOOptional, SplitTreeV1Optional,
		},
	}, {
		name: "stxo-spender only",
		bits: []lnwire.FeatureBit{
			NoOpHTLCsOptional, STXOSpenderOptional,
			SplitTreeV1Optional,
		},
	}, {
		name: "no split-tree-v1",
		bits: []lnwire.FeatureBit{
			NoOpHTLCsOptional, STXOOptional, STXOSpenderOptional,
		},
	}, {
		name: "optional features",
		bits: []lnwire.FeatureBit{
			NoOpHTLCsOptional, STXOOptional, STXOSpenderOptional,
			SplitTreeV1Optional,
		},
		valid: true,
	}, {
		name: "required features",
		bits: []lnwire.FeatureBit{
			NoOpHTLCsOptional, STXORequired, STXOSpenderRequired,
			SplitTreeV1Required,
		},
		valid: true,
	}}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := lnwire.NewRawFeatureVector(tc.bits...).Encode(
				&buf,
			)
			require.NoError(t, err)

			err = negotiator.ProcessInitRecords(
				route.Vertex{0x01}, lnwire.CustomRecords{
					uint64(AuxFeatureBitsTLV): buf.Bytes(),
				},
			)
			if !tc.valid {
				require.ErrorContains(
					t, err, "does not support required",
				)
				return
			}

			require.NoError(t, err)
		})
	}
}
