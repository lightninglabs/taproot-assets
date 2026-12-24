package tapfeatures

import "github.com/lightningnetwork/lnd/lnwire"

const (
	// NoOpHTLCsRequired is a feature bit that declares the noop-htlcs as a
	// required feature.
	NoOpHTLCsRequired lnwire.FeatureBit = 0

	// NoOpHTLCsOptional is a feature bit that declares the noop-htlcs as an
	// optional feature.
	NoOpHTLCsOptional lnwire.FeatureBit = 1

	// STXORequired is a feature bit that declares STXO proofs as a required
	// feature.
	STXORequired lnwire.FeatureBit = 2

	// STXOOptional is a feature bit that declares the STXO proofs as an
	// optional feature.
	STXOOptional lnwire.FeatureBit = 3

	// STXOSpenderRequired is a feature bit that declares the spender
	// leaves, committed to next to the STXOs, as a required feature.
	STXOSpenderRequired lnwire.FeatureBit = 4

	// STXOSpenderOptional is a feature bit that declares the spender
	// leaves, committed to next to the STXOs, as an optional feature.
	STXOSpenderOptional lnwire.FeatureBit = 5

	// NegotiatedChanCfgRequired is a feature bit that declares as required
	// that the initial (height zero) commitment of an asset channel is
	// derived from the negotiated local and remote channel configs (dust
	// limit, CSV delay).
	NegotiatedChanCfgRequired lnwire.FeatureBit = 6

	// NegotiatedChanCfgOptional is a feature bit that declares as optional
	// that the initial commitment of an asset channel is derived from the
	// negotiated local and remote channel configs. We always derive it
	// that way, whether or not the peer signals this feature, as every
	// supported peer does.
	NegotiatedChanCfgOptional lnwire.FeatureBit = 7

	// RbfCoopCloseRequired is a feature bit that declares as required
	// that asset channels are closed cooperatively with lnd's RBF close
	// flow (option_simple_close), with the aux closer hooks driven from
	// within that flow.
	RbfCoopCloseRequired lnwire.FeatureBit = 8

	// RbfCoopCloseOptional is a feature bit that declares as optional
	// that asset channels are closed cooperatively with lnd's RBF close
	// flow. Both peers need to signal it for an asset channel to use the
	// RBF flow, otherwise the legacy close negotiation is used.
	RbfCoopCloseOptional lnwire.FeatureBit = 9

	// SplitTreeV1Required is a feature bit that declares as required that
	// the split commitment trees of an asset channel's transactions have
	// BranchV1 branches.
	SplitTreeV1Required lnwire.FeatureBit = 10

	// SplitTreeV1Optional is a feature bit that declares as optional that
	// the split commitment trees of an asset channel's transactions have
	// BranchV1 branches.
	SplitTreeV1Optional lnwire.FeatureBit = 11

	// DeterministicHTLCsRequired is a feature bit that enables
	// deterministic second-level HTLC transactions as a required
	// feature. When negotiated, second-level HTLC transactions use
	// SigHashDefault (making them fully deterministic), and the
	// revoking party includes dual-path AuxSigs in RevokeAndAck
	// so the honest party can reconstruct valid proofs for breach
	// recovery.
	DeterministicHTLCsRequired lnwire.FeatureBit = 12

	// DeterministicHTLCsOptional is the optional variant of the
	// deterministic HTLCs feature bit.
	DeterministicHTLCsOptional lnwire.FeatureBit = 13
)

// featureNames keeps track of the string description of known features.
var featureNames = map[lnwire.FeatureBit]string{
	NoOpHTLCsRequired:   "noop-htlcs",
	NoOpHTLCsOptional:   "noop-htlcs",
	STXORequired:        "stxo-proofs",
	STXOOptional:        "stxo-proofs",
	STXOSpenderRequired: "stxo-spender",
	STXOSpenderOptional: "stxo-spender",

	NegotiatedChanCfgRequired: "negotiated-chan-cfg",
	NegotiatedChanCfgOptional: "negotiated-chan-cfg",

	RbfCoopCloseRequired: "rbf-coop-close",
	RbfCoopCloseOptional: "rbf-coop-close",

	SplitTreeV1Required: "split-tree-v1",
	SplitTreeV1Optional: "split-tree-v1",

	DeterministicHTLCsRequired: "deterministic-htlcs",
	DeterministicHTLCsOptional: "deterministic-htlcs",
}

// ourFeatures returns a slice containing all of the locally supported features.
func ourFeatures() []lnwire.FeatureBit {
	// TODO(george): instead of hosting the supported features in the
	// following slice we could make something more explicit / modular.
	return []lnwire.FeatureBit{
		NoOpHTLCsOptional,
		STXORequired,
		STXOSpenderRequired,
		NegotiatedChanCfgOptional,
		RbfCoopCloseOptional,
		SplitTreeV1Required,
		DeterministicHTLCsOptional,
	}
}

// LocalFeatures returns the feature vector that we advertise to our peers.
func LocalFeatures() lnwire.FeatureVector {
	return *lnwire.NewFeatureVector(getLocalFeatureVec(), featureNames)
}

// getLocalFeatureVec returns the feature vector of the currently supported
// features. This set of features may change between different versions of tapd,
// and that exactly is its purpose. This feature vector denotes which features
// of tap channels are currently supported, in order to maintain compatibility
// with our peers.
func getLocalFeatureVec() *lnwire.RawFeatureVector {
	ourFeatures := ourFeatures()
	return lnwire.NewRawFeatureVector(
		ourFeatures...,
	)
}
