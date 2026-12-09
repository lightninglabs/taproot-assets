package proof

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/vm"
	lfn "github.com/lightningnetwork/lnd/fn/v2"
	"golang.org/x/exp/maps"
	"golang.org/x/sync/errgroup"
)

// ChainLookupGenerator is an interface that allows the creation of a chain
// lookup interface for a given proof file or single proof.
type ChainLookupGenerator interface {
	// GenFileChainLookup generates a chain lookup interface for the given
	// proof file that can be used to validate proofs.
	GenFileChainLookup(f *File) asset.ChainLookup

	// GenProofChainLookup generates a chain lookup interface for the given
	// single proof that can be used to validate proofs.
	GenProofChainLookup(p *Proof) (asset.ChainLookup, error)
}

// AssetPoint is similar to PrevID but is meant to be used for created asset
// outputs rather than those that are spent. This is similar to the concept of
// an outpoint in normal Bitcoin.
type AssetPoint = asset.PrevID

// IgnoreChecker is used during proof validation to optionally fail validation
// if a proof is known to be invalid. This can be used as a caching mechanism to
// avoid expensive validation for already known invalid proofs.
type IgnoreChecker interface {
	// IsIgnored returns true if the given prevID is known to be invalid. A
	// prevID is used here, but the check should be tested against a proof
	// result, or produced output.
	IsIgnored(ctx context.Context, prevID AssetPoint) lfn.Result[bool]
}

// VerifierCtx is a context struct that is used to pass in various interfaces
// needed during proof verification.
type VerifierCtx struct {
	HeaderVerifier HeaderVerifier

	MerkleVerifier MerkleVerifier

	GroupVerifier GroupVerifier

	GroupAnchorVerifier GroupAnchorVerifier

	ChainLookupGen ChainLookupGenerator

	IgnoreChecker lfn.Option[IgnoreChecker]

	// trustedRoot propagates the trust boundary used by VerifyProofSuffix
	// into its nested input files.
	trustedRoot bool

	// skipTimeLockValidation propagates the skip requested by
	// WithSkipTimeLockValidationForAllProofs into nested input files.
	skipTimeLockValidation bool

	// ActivationHeight is the block height from which transition proofs
	// must satisfy the activation rules. A confirmed proof anchored below
	// it is exempt only if chain verification binds a non-zero claimed
	// height to the anchor block. An unconfirmed proof is exempt only
	// while the block after the verifier's chain tip lies below it.
	//
	// If unset, the default set by SetDefaultActivationHeight applies.
	ActivationHeight lfn.Option[uint32]

	// SplitTreeActivationHeight is the block height from which split
	// commitment trees must have BranchV1 branches, on the same terms as
	// ActivationHeight.
	//
	// If unset, the default set by SetDefaultSplitTreeActivationHeight
	// applies.
	SplitTreeActivationHeight lfn.Option[uint32]
}

// Verifier abstracts away from the task of verifying a proof file blob.
type Verifier interface {
	// Verify takes the passed serialized proof file, and returns a nil
	// error if the proof file is valid. A valid file should return an
	// AssetSnapshot of the final state transition of the file.
	Verify(c context.Context, blobReader io.Reader,
		ctx VerifierCtx, opts ...VerifyOption) (*AssetSnapshot, error)
}

// VerifyOption is a functional option that modifies proof file verification
// behavior.
type VerifyOption func(*verifyOptions)

// verifyOptions contains optional settings for proof file verification.
type verifyOptions struct {
	// skipChainForFinalProof skips header and merkle checks for the final
	// proof in a file.
	skipChainForFinalProof bool

	// skipTimeLockValidationForFinalProof skips locktime checks for the
	// final proof in a file.
	skipTimeLockValidationForFinalProof bool

	// skipTimeLockValidation skips locktime checks for all proofs in a
	// file and in the files of their additional inputs. This is used when
	// verifying proofs without access to the chain backend (e.g. during
	// backup pre-verification).
	skipTimeLockValidation bool

	// trustedRoot permits a proof file to start at a proof other than a
	// genesis proof. This is reserved for suffix verification, where the
	// caller supplies the current input states as its trust boundary.
	trustedRoot bool
}

// defaultVerifyOptions returns a default set of proof verification options.
func defaultVerifyOptions() *verifyOptions {
	return &verifyOptions{}
}

// WithSkipChainVerificationForFinalProof skips chain verification for the
// final proof in the file.
func WithSkipChainVerificationForFinalProof() VerifyOption {
	return func(o *verifyOptions) {
		o.skipChainForFinalProof = true
	}
}

// WithSkipTimeLockValidationForFinalProof skips locktime checks for the final
// proof in the file.
func WithSkipTimeLockValidationForFinalProof() VerifyOption {
	return func(o *verifyOptions) {
		o.skipTimeLockValidationForFinalProof = true
	}
}

// WithSkipTimeLockValidationForAllProofs skips locktime checks for
// every proof in the file, and in the files of their additional inputs.
// Use this when verifying proofs without access to the chain backend.
func WithSkipTimeLockValidationForAllProofs() VerifyOption {
	return func(o *verifyOptions) {
		o.skipTimeLockValidation = true
	}
}

// withTrustedRoot permits a proof file to start at a state whose history is
// not established by the file itself. Only VerifyProofSuffix uses this option
// because its caller supplies the trusted input boundary.
func withTrustedRoot() VerifyOption {
	return func(o *verifyOptions) {
		o.trustedRoot = true
	}
}

// BaseVerifier implements a simple verifier that loads the entire proof file
// into memory and then verifies it all at once.
type BaseVerifier struct {
}

// verifyAnchorInputs checks that the anchor transaction spends each outpoint
// referenced by the asset's input witnesses.
func verifyAnchorInputs(anchorTx *wire.MsgTx, proofAsset *asset.Asset) error {
	for idx, witness := range proofAsset.Witnesses() {
		if witness.PrevID == nil {
			return fmt.Errorf("%w: input witness %d has no "+
				"previous ID",
				commitment.ErrInvalidTaprootProof, idx)
		}

		if !TxSpendsPrevOut(anchorTx, &witness.PrevID.OutPoint) {
			return fmt.Errorf("%w: anchor transaction does not "+
				"spend input %v",
				commitment.ErrInvalidTaprootProof,
				*witness.PrevID)
		}
	}

	return nil
}

// VerifyProofSuffix verifies an unconfirmed transition proof suffix against
// the proof files of the assets it spends. The suffix must not carry
// additional inputs itself; every input, including the primary one, is
// supplied through inputProofFiles, keyed by the witness PrevID it satisfies.
//
// Verification of each input file starts at the first proof contained in
// that file. Nothing here requires a file to begin at a genesis proof: a
// file whose first proof carries a challenge witness proves control of the
// current script key only, and establishes no provenance at all. Callers
// that need full provenance must supply files rooted at genesis or otherwise
// independently trusted.
//
// The suffix's anchor transaction has not been confirmed yet, so only its
// block header, transaction merkle proof and time lock checks are skipped.
// Everything else still runs: proof integrity, inclusion/exclusion proofs,
// anchor input spending checks, and the asset VM. Consequently, the chain
// fields of the returned snapshot (anchor block, height, merkle inclusion
// and time lock maturity) are unverified for the suffix and must not be
// relied upon until the anchor transaction confirms.
//
// The caller also remains responsible for binding the suffix to its
// expected context: the identity of the anchor transaction, the committed
// asset root, the anchor output index, and the exact set of assets and
// amounts the suffix is supposed to cover.
func VerifyProofSuffix(ctx context.Context, suffix *Proof,
	inputProofFiles map[asset.PrevID]*File, verifier Verifier,
	vCtx VerifierCtx) (*AssetSnapshot, error) {

	if suffix == nil {
		return nil, fmt.Errorf("proof suffix is nil")
	}
	if verifier == nil {
		return nil, fmt.Errorf("proof verifier is nil")
	}
	if len(suffix.ChallengeWitness) != 0 {
		return nil, fmt.Errorf("proof suffix has a challenge witness")
	}
	if len(suffix.AdditionalInputs) != 0 {
		return nil, fmt.Errorf("proof suffix carries additional " +
			"inputs; inputs must be supplied through the input " +
			"proof files")
	}

	// A structurally incomplete suffix must be rejected before it is
	// re-encoded below, since the TLV size functions cannot report
	// errors for missing mandatory fields.
	if err := checkProofEncodable(suffix); err != nil {
		return nil, fmt.Errorf("invalid proof suffix: %w", err)
	}

	primaryPrevID, err := suffix.Asset.PrimaryPrevID()
	if err != nil {
		return nil, fmt.Errorf("unable to determine primary input: %w",
			err)
	}
	if primaryPrevID == nil {
		return nil, fmt.Errorf("primary input is nil")
	}
	if suffix.PrevOut != primaryPrevID.OutPoint {
		return nil, fmt.Errorf("proof suffix previous outpoint %v "+
			"does not match primary input %v", suffix.PrevOut,
			primaryPrevID.OutPoint)
	}

	// Work on a copy because the additional inputs are populated from the
	// verified input proof files below, and we must not mutate the suffix
	// that the caller will persist.
	suffixCopy := *suffix

	err = verifyAnchorInputs(&suffix.AnchorTx, &suffix.Asset)
	if err != nil {
		return nil, err
	}

	witnesses := suffix.Asset.Witnesses()
	seenInputs := make(map[asset.PrevID]struct{}, len(witnesses))
	var primaryInputFile *File

	for idx := range witnesses {
		prevID := witnesses[idx].PrevID
		if prevID == nil {
			return nil, fmt.Errorf("input witness %d has no "+
				"previous ID", idx)
		}
		if _, ok := seenInputs[*prevID]; ok {
			return nil, fmt.Errorf("duplicate input witness %v",
				*prevID)
		}
		seenInputs[*prevID] = struct{}{}

		inputFile, ok := inputProofFiles[*prevID]
		if !ok || inputFile == nil {
			return nil, fmt.Errorf("no verified input proof for %v",
				*prevID)
		}

		lastProof, err := inputFile.LastProof()
		if err != nil {
			return nil, fmt.Errorf("unable to read input proof "+
				"%v: %w", *prevID, err)
		}
		lastPrevID := asset.PrevID{
			OutPoint: lastProof.OutPoint(),
			ID:       lastProof.Asset.ID(),
			ScriptKey: asset.ToSerialized(
				lastProof.Asset.ScriptKey.PubKey,
			),
		}
		if lastPrevID != *prevID {
			return nil, fmt.Errorf("input proof mismatch: "+
				"expected %v, got %v", *prevID, lastPrevID)
		}

		if *prevID == *primaryPrevID {
			primaryInputFile, err = cloneProofFile(inputFile)
			if err != nil {
				return nil, fmt.Errorf("unable to copy "+
					"primary input proof: %w", err)
			}
			continue
		}

		suffixCopy.AdditionalInputs = append(
			suffixCopy.AdditionalInputs, *inputFile,
		)
	}

	if primaryInputFile == nil {
		return nil, fmt.Errorf("primary input proof not found")
	}
	if err := primaryInputFile.AppendProof(suffixCopy); err != nil {
		return nil, fmt.Errorf("unable to append proof suffix: %w", err)
	}

	var proofFileBuf bytes.Buffer
	if err := primaryInputFile.Encode(&proofFileBuf); err != nil {
		return nil, fmt.Errorf("unable to encode proof file: %w", err)
	}

	return verifier.Verify(
		ctx, bytes.NewReader(proofFileBuf.Bytes()), vCtx,
		WithSkipChainVerificationForFinalProof(),
		WithSkipTimeLockValidationForFinalProof(),
		withTrustedRoot(),
	)
}

// checkProofEncodable rejects proofs whose mandatory pointer fields are
// absent. Nothing at the decoding layer enforces the presence of these
// fields, and the TLV size functions panic on encoding errors, so a decoded
// proof must be checked before it is re-encoded.
func checkProofEncodable(p *Proof) error {
	if err := p.Asset.Validate(); err != nil {
		return fmt.Errorf("invalid asset: %w", err)
	}

	if p.InclusionProof.InternalKey == nil {
		return fmt.Errorf("inclusion proof is missing the internal " +
			"key")
	}
	for idx := range p.ExclusionProofs {
		if p.ExclusionProofs[idx].InternalKey == nil {
			return fmt.Errorf("exclusion proof %d is missing "+
				"the internal key", idx)
		}
	}
	if p.SplitRootProof != nil && p.SplitRootProof.InternalKey == nil {
		return fmt.Errorf("split root proof is missing the internal " +
			"key")
	}

	return nil
}

// cloneProofFile returns an independent copy of a proof file.
func cloneProofFile(file *File) (*File, error) {
	if file == nil {
		return nil, fmt.Errorf("proof file is nil")
	}

	var fileBuf bytes.Buffer
	if err := file.Encode(&fileBuf); err != nil {
		return nil, err
	}

	fileCopy := NewEmptyFile(file.Version)
	err := fileCopy.Decode(bytes.NewReader(fileBuf.Bytes()))
	if err != nil {
		return nil, err
	}

	return fileCopy, nil
}

// P2TROutputsSTXOs is used to track stxo proofs per p2tr output in the anchor
// transaction.
type P2TROutputsSTXOs = map[uint32]fn.Set[asset.SerializedKey]

// CommittedVersions is a map that tracks what output index uses what commitment
// versions.
type CommittedVersions = map[uint32][]commitment.TapCommitmentVersion

// Verify takes the passed serialized proof file, and returns a nil
// error if the proof file is valid. A valid file should return an
// AssetSnapshot of the final state transition of the file.
func (b *BaseVerifier) Verify(ctx context.Context, blobReader io.Reader,
	vCtx VerifierCtx, opts ...VerifyOption) (*AssetSnapshot, error) {

	var proofFile File
	err := proofFile.Decode(blobReader)
	if err != nil {
		return nil, fmt.Errorf("unable to parse proof: %w", err)
	}

	return proofFile.Verify(ctx, vCtx, opts...)
}

// verifyTaprootProof attempts to verify a TaprootProof for inclusion or
// exclusion of an asset. If the taproot proof was an inclusion proof, then the
// TapCommitment is returned as well.
func verifyTaprootProof(anchor *wire.MsgTx, proof *TaprootProof,
	a *asset.Asset, inclusion bool) (*commitment.TapCommitment,
	error) {

	// The internal key is a mandatory field, but nothing at the decoding
	// layer enforces its presence, so a malformed proof must be rejected
	// here rather than crash the key derivation below.
	if proof.InternalKey == nil {
		return nil, fmt.Errorf("taproot proof is missing the " +
			"internal key")
	}

	// An internal key that is not on the curve is rejected.
	if !proof.InternalKey.IsOnCurve() {
		return nil, fmt.Errorf("taproot proof has an invalid " +
			"internal key")
	}

	// Extract the final taproot key from the output including/excluding the
	// asset, which we'll use to compare our derived key against.
	expectedTaprootKey, err := ExtractTaprootKey(anchor, proof.OutputIndex)
	if err != nil {
		return nil, err
	}

	// For each proof type, we'll map this to a single key based on the
	// self-identified pre-image type in the specified proof.
	var (
		derivedKeys ProofCommitmentKeys
		method      string
	)
	switch {
	// If this is an inclusion proof, then we'll derive the expected
	// taproot output key based on the revealed asset MS-SMT proof. The
	// root of this tree will then be used to assemble the top of the
	// tapscript tree, which will then be tweaked as normal with the
	// internal key to derive the expected output key.
	case inclusion:
		method = "inclusion"
		log.Tracef("Verifying inclusion proof for asset %v", a.ID())
		derivedKeys, err = proof.DeriveByAssetInclusion(a, nil)

	// If the commitment proof is present, then this is actually a
	// non-inclusion proof: we want to verify that either no root
	// commitment exists, or one does, but the asset in question isn't
	// present.
	case proof.CommitmentProof != nil:
		method = "exclusion"
		log.Tracef("Verifying exclusion proof for asset %v", a.ID())
		derivedKeys, err = proof.DeriveByAssetExclusion(
			a.AssetCommitmentKey(), a.TapCommitmentKey(),
		)

	// If this is a tapscript proof, then we want to verify that the target
	// output DOES NOT contain any sort of Taproot Asset commitment.
	case proof.TapscriptProof != nil:
		method = "tapscript"
		log.Tracef("Verifying tapscript proof")
		var derivedKey *btcec.PublicKey
		derivedKey, err = proof.DeriveByTapscriptProof()
		if err != nil {
			return nil, err
		}

		// The derived key must match the expected taproot key.
		if derivedKey.IsEqual(expectedTaprootKey) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}

	// One of the derived keys should match the expected key.
	expectedKey := schnorr.SerializePubKey(expectedTaprootKey)
	for derivedKey, derivedCommitment := range derivedKeys {
		if bytes.Equal(expectedKey, derivedKey.SchnorrSerialized()) {
			return derivedCommitment, nil
		}
	}

	keysForLog := fn.Map(
		maps.Keys(derivedKeys), func(k asset.SerializedKey) string {
			return fmt.Sprintf("%x", k[:])
		},
	)

	return nil, fmt.Errorf("%w: derived_keys=%s, expected_key=%x, "+
		"output_index=%d, internal_key=%x, asset_id=%s, method=%s",
		commitment.ErrInvalidTaprootProof, keysForLog, expectedKey,
		proof.OutputIndex, proof.InternalKey.SerializeCompressed(),
		a.ID().String(), method)
}

// verifyInclusionProof verifies the InclusionProof is valid.
func (p *Proof) verifyInclusionProof() (*commitment.TapCommitment, error) {
	// We always check the v0 inclusion proofs.
	v0Commitment, err := verifyTaprootProof(
		&p.AnchorTx, &p.InclusionProof, &p.Asset, true,
	)
	if err != nil {
		return nil, fmt.Errorf("error verifying v0 inclusion proof: %w",
			err)
	}

	// If this is a v1 proof, we decide whether we need to have a v1
	// inclusion proof based on whether this is a transfer root asset.
	needStxoProofs := p.IsVersionV1() && p.Asset.IsTransferRoot()
	hasStxoProofs := p.InclusionProof.CommitmentProof != nil &&
		len(p.InclusionProof.CommitmentProof.STXOProofs) > 0

	if needStxoProofs && !hasStxoProofs {
		return nil, fmt.Errorf("%w: missing STXO proofs",
			ErrStxoInputProofMissing)
	}

	// Only the root asset of a transfer spends inputs, so there is nothing
	// else to verify for any other type of asset.
	if !p.Asset.IsTransferRoot() {
		return v0Commitment, nil
	}

	// At this point we can be sure that if the STXO proofs are needed they
	// also are present (because of the check above). If they are not
	// needed, but still present we verify them for good measure.
	if hasStxoProofs {
		err = verifySTXOInclusion(
			&p.AnchorTx, p.InclusionProof, &p.Asset,
		)
		if err != nil {
			return nil, err
		}
	}

	err = verifySpenderInclusion(&p.AnchorTx, p.InclusionProof, &p.Asset)
	if err != nil {
		return nil, err
	}

	return v0Commitment, nil
}

// verifySTXOInclusion verifies that the STXO of every input spent by the given
// transfer root is committed to in the anchor output of the root's proof.
func verifySTXOInclusion(anchorTx *wire.MsgTx, rootProof TaprootProof,
	root *asset.Asset) error {

	// For an inclusion proof, there is only one output index that we need
	// to check.
	outIdx := rootProof.OutputIndex
	p2trOutputs := P2TROutputsSTXOs{
		outIdx: make(fn.Set[asset.SerializedKey]),
	}

	// Collect the STXOs from the transfer root.
	stxoAssets, err := asset.CollectSTXO(root)
	if err != nil {
		return fmt.Errorf("error collecting STXO assets: %w", err)
	}

	// Map STXOs by serialized key.
	assetMap := make(map[asset.SerializedKey]*asset.Asset)
	for idx := range stxoAssets {
		stxoAsset := stxoAssets[idx].(*asset.Asset)
		key := asset.ToSerialized(stxoAsset.ScriptKey.PubKey)
		assetMap[key] = stxoAsset
		p2trOutputs[outIdx].Add(key)
	}

	err = verifySTXOProofSet(
		anchorTx, rootProof, assetMap, p2trOutputs, true,
	)
	if err != nil {
		return fmt.Errorf("error verifying v1 inclusion proof: %w", err)
	}

	// Correctly validated proofs are removed from the set. That means, if
	// there are any outputs left in the set, it means that there are
	// missing proofs for those outputs.
	if len(p2trOutputs) > 0 {
		return fmt.Errorf("%w: missing inclusion proof",
			ErrStxoInputProofMissing)
	}

	return nil
}

// verifySpenderInclusion verifies that the anchor output of the root's proof
// names the given transfer root as the spender of every input it spends. The
// spender proofs are optional, so they are only verified if they are present,
// in which case they must cover all the inputs.
func verifySpenderInclusion(anchorTx *wire.MsgTx, rootProof TaprootProof,
	root *asset.Asset) error {

	if rootProof.CommitmentProof == nil ||
		len(rootProof.CommitmentProof.SpenderProofs) == 0 {

		return nil
	}

	// Collect the spender leaves that name the transfer root.
	spenderAssets, err := asset.CollectSpenders(root)
	if err != nil {
		return fmt.Errorf("error collecting spender assets: %w", err)
	}

	// Map the spender leaves by serialized key.
	assetMap := make(map[asset.SerializedKey]*asset.Asset)
	for idx := range spenderAssets {
		spenderAsset := spenderAssets[idx].(*asset.Asset)
		key := asset.ToSerialized(spenderAsset.ScriptKey.PubKey)
		assetMap[key] = spenderAsset
	}

	spenderProofs := rootProof.CommitmentProof.SpenderProofs
	for key := range spenderProofs {
		spenderProof := spenderProofs[key]
		spenderAsset, ok := assetMap[key]
		if !ok {
			return fmt.Errorf("missing spender asset for key %x",
				key[:])
		}

		combinedProof := MakeSTXOProof(rootProof, &spenderProof)

		_, err := verifyTaprootProof(
			anchorTx, &combinedProof, spenderAsset, true,
		)
		if err != nil {
			return fmt.Errorf("error verifying spender proof: %w",
				err)
		}

		delete(assetMap, key)
	}

	// Correctly validated proofs are removed from the map. That means, if
	// there are any spender leaves left in the map, it means that there
	// are missing proofs for those inputs.
	if len(assetMap) > 0 {
		return fmt.Errorf("%w: missing inclusion proof",
			ErrSpenderProofMissing)
	}

	return nil
}

// splitRootAsset returns the root asset embedded in the split commitment
// witness of a split asset.
func (p *Proof) splitRootAsset() *asset.Asset {
	return &p.Asset.PrevWitnesses[0].SplitCommitment.RootAsset
}

// hasSplitRootSTXOProofs returns true if the SplitRootProof carries STXO
// proofs. A split asset takes part in the transfer of its root asset, so
// their presence signals that the proof carries the full set of STXO proofs
// for the inputs of the root asset.
func (p *Proof) hasSplitRootSTXOProofs() bool {
	return p.SplitRootProof != nil &&
		p.SplitRootProof.CommitmentProof != nil &&
		len(p.SplitRootProof.CommitmentProof.STXOProofs) > 0
}

// verifySplitRootProof verifies the SplitRootProof is valid.
func (p *Proof) verifySplitRootProof() error {
	rootAsset := p.splitRootAsset()
	_, err := verifyTaprootProof(
		&p.AnchorTx, p.SplitRootProof, rootAsset, true,
	)
	if err != nil {
		return err
	}

	// STXO proofs are optional for a split asset, so we only verify them
	// if they are present.
	if p.hasSplitRootSTXOProofs() {
		err = verifySTXOInclusion(
			&p.AnchorTx, *p.SplitRootProof, rootAsset,
		)
		if err != nil {
			return err
		}
	}

	return verifySpenderInclusion(
		&p.AnchorTx, *p.SplitRootProof, rootAsset,
	)
}

// verifyExclusionProofs verifies all ExclusionProofs are valid.
func (p *Proof) verifyExclusionProofs() (*commitment.TapCommitmentVersion,
	error) {

	// Gather all P2TR outputs in the on-chain transaction. The STXO proofs
	// are tracked using a set of serialized keys. We ignore that set when
	// verifying V0 exclusion proofs.
	p2trOutputs := make(fn.Set[uint32])
	for i, txOut := range p.AnchorTx.TxOut {
		if uint32(i) == p.InclusionProof.OutputIndex {
			continue
		}
		if !txscript.IsPayToTaproot(txOut.PkScript) {
			continue
		}

		p2trOutputs.Add(uint32(i))
	}

	// There is nothing to check so return early.
	if len(p2trOutputs) == 0 {
		return nil, nil
	}

	commitVersions, err := p.verifyV0ExclusionProofs(
		maps.Clone(p2trOutputs),
	)
	if err != nil {
		return nil, fmt.Errorf("error verifying v0 exclusion proof: %w",
			err)
	}

	// If no asset commitments were present, it means there are no other
	// asset outputs and we can return early. No need to check for v1
	// proofs as there shouldn't be any.
	if len(commitVersions) == 0 {
		return nil, nil
	}

	// A split asset carries the STXO proofs of its root asset, which are
	// laid out relative to the anchor output of the root.
	if p.Asset.HasSplitCommitmentWitness() {
		if p.hasSplitRootSTXOProofs() {
			err = p.verifySplitRootExclusionProofs()
			if err != nil {
				return nil, fmt.Errorf("error verifying v1 "+
					"exclusion proof: %w", err)
			}
		}

		return assertVersionConsistency(commitVersions)
	}

	// If we have any valid v0 proofs, and the proof signals v1 and the
	// asset represents a root transfer, then we also _need_ to have v1
	// proofs.
	needStxoProofs := p.IsVersionV1() && len(commitVersions) > 0 &&
		p.Asset.IsTransferRoot()

	hasStxoProofs := len(p.ExclusionProofs) > 0 &&
		p.ExclusionProofs[0].CommitmentProof != nil &&
		len(p.ExclusionProofs[0].CommitmentProof.STXOProofs) > 0

	if needStxoProofs && !hasStxoProofs {
		return nil, fmt.Errorf("%w: missing STXO proofs",
			ErrStxoInputProofMissing)
	}

	// We ignore the STXO proofs if they're not needed for this type of
	// asset or if there are no STXO proofs. At this point we can be sure
	// that if they are needed they also are present (because of the check
	// above). If they are not needed, but still present we verify them for
	// good measure.
	if !p.Asset.IsTransferRoot() || !hasStxoProofs {
		return assertVersionConsistency(commitVersions)
	}

	// We know we need to check for v1 proofs, so we do that now.
	err = verifySTXOExclusion(
		&p.AnchorTx, &p.Asset, p.ExclusionProofs,
		maps.Clone(p2trOutputs),
	)
	if err != nil {
		return nil, fmt.Errorf("error verifying v1 exclusion proof: %w",
			err)
	}

	// All proofs must have similar versions.
	return assertVersionConsistency(commitVersions)
}

// verifyV0ExclusionProofs verifies all version 0 exclusion proofs.
func (p *Proof) verifyV0ExclusionProofs(
	p2trOutputs fn.Set[uint32]) (CommittedVersions, error) {

	// Verify all encoded v0 exclusion proofs.
	commitVersions := make(CommittedVersions)
	for idx := range p.ExclusionProofs {
		exclusionProof := p.ExclusionProofs[idx]

		derivedCommitment, err := verifyTaprootProof(
			&p.AnchorTx, &exclusionProof, &p.Asset, false,
		)
		if err != nil {
			return nil, fmt.Errorf("error verifying exclusion "+
				"proof for output %d: %w",
				exclusionProof.OutputIndex, err)
		}

		outputIdx := exclusionProof.OutputIndex
		delete(p2trOutputs, exclusionProof.OutputIndex)

		// Store commitment version if Taproot Asset commitment present.
		if derivedCommitment != nil {
			commitVersions[outputIdx] = append(
				commitVersions[outputIdx],
				derivedCommitment.Version,
			)
		}
	}

	// Correctly validated proofs are removed from the set. That means, if
	// there are any outputs left in the set, it means that there are
	// missing proofs for those outputs.
	if len(p2trOutputs) != 0 {
		// Collect and sort the missing output indexes for stable
		// logging/errors.
		indexes := make([]int, 0, len(p2trOutputs))
		for i := range p2trOutputs {
			indexes = append(indexes, int(i))
		}
		sort.Ints(indexes)

		// Format as "0, 3, 7".
		parts := make([]string, len(indexes))
		for i, v := range indexes {
			parts[i] = strconv.Itoa(v)
		}
		missing := strings.Join(parts, ", ")

		log.Errorf("Missing exclusion proofs for p2tr output "+
			"indexes: %s", missing)
		return nil, fmt.Errorf("%w: missing exclusion proofs for "+
			"outputs", ErrInvalidCommitmentProof)
	}

	return commitVersions, nil
}

// verifySplitRootExclusionProofs verifies that the STXOs of the inputs spent
// by the root asset of a split asset are excluded from every P2TR output other
// than the anchor output of the root. The proof for the anchor output of the
// split asset itself is carried by the InclusionProof.
func (p *Proof) verifySplitRootExclusionProofs() error {
	rootIdx := p.SplitRootProof.OutputIndex

	p2trOutputs := make(fn.Set[uint32])
	for i, txOut := range p.AnchorTx.TxOut {
		if uint32(i) == rootIdx {
			continue
		}
		if !txscript.IsPayToTaproot(txOut.PkScript) {
			continue
		}

		p2trOutputs.Add(uint32(i))
	}

	// The proofs are matched to the outputs by index, as the proof for the
	// anchor output of the root carries no STXO proofs.
	proofs := make([]TaprootProof, 0, len(p.ExclusionProofs)+1)
	if p.InclusionProof.OutputIndex != rootIdx {
		proofs = append(proofs, p.InclusionProof)
	}
	for idx := range p.ExclusionProofs {
		if p.ExclusionProofs[idx].OutputIndex == rootIdx {
			continue
		}

		proofs = append(proofs, p.ExclusionProofs[idx])
	}

	return verifySTXOExclusion(
		&p.AnchorTx, p.splitRootAsset(), proofs, p2trOutputs,
	)
}

// verifySTXOExclusion verifies that the STXO of every input spent by the given
// transfer root is excluded from all the given P2TR outputs, based on the
// STXO proofs carried by the given proofs.
func verifySTXOExclusion(anchorTx *wire.MsgTx, root *asset.Asset,
	proofs []TaprootProof, p2trOutputs fn.Set[uint32]) error {

	// Collect the STXOs from the transfer root.
	stxoAssets, err := asset.CollectSTXO(root)
	if err != nil {
		return fmt.Errorf("error collecting STXO assets: %w", err)
	}

	// Create a P2TROutputsSTXOs from p2trOutputs and map STXOs by
	// serialized key.
	assetMap := make(map[asset.SerializedKey]*asset.Asset)
	p2trOutputsSTXOs := make(P2TROutputsSTXOs)
	for outIdx := range p2trOutputs {
		p2trOutputsSTXOs[outIdx] = make(fn.Set[asset.SerializedKey])
	}

	for idx := range stxoAssets {
		stxoAsset := stxoAssets[idx].(*asset.Asset)
		key := asset.ToSerialized(stxoAsset.ScriptKey.PubKey)
		assetMap[key] = stxoAsset
		for outIdx := range p2trOutputs {
			p2trOutputsSTXOs[outIdx].Add(key)
		}
	}

	for idx := range proofs {
		exclusionProof := proofs[idx]

		// If an output does not contain any assets, we can skip it
		// altogether. We've already checked that the non-asset
		// exclusion proof (tapscript proof) is valid when checking the
		// v0 exclusion proofs.
		if exclusionProof.TapscriptProof != nil {
			delete(p2trOutputsSTXOs, exclusionProof.OutputIndex)
			continue
		}

		err := verifySTXOProofSet(
			anchorTx, exclusionProof, assetMap, p2trOutputsSTXOs,
			false,
		)
		if err != nil {
			return err
		}
	}

	// Correctly validated proofs are removed from the set. That means, if
	// there are any outputs left in the set, it means that there are
	// missing proofs for those outputs.
	if len(p2trOutputsSTXOs) > 0 {
		return fmt.Errorf("%w: missing STXO proofs",
			ErrStxoInputProofMissing)
	}

	return nil
}

// verifySTXOProofSet verifies a set of STXO proofs.
func verifySTXOProofSet(anchorTx *wire.MsgTx, baseProof TaprootProof,
	assetMap map[asset.SerializedKey]*asset.Asset,
	p2trOutputs P2TROutputsSTXOs, inclusion bool) error {

	if baseProof.CommitmentProof == nil {
		return fmt.Errorf("missing commitment proof")
	}

	for key := range baseProof.CommitmentProof.STXOProofs {
		stxoProof := baseProof.CommitmentProof.STXOProofs[key]
		stxoAsset, ok := assetMap[key]
		if !ok {
			return fmt.Errorf("missing STXO asset for key %x",
				key[:])
		}

		stxoCombinedProof := MakeSTXOProof(baseProof, &stxoProof)

		_, err := verifyTaprootProof(
			anchorTx, &stxoCombinedProof, stxoAsset, inclusion,
		)
		if err != nil {
			return fmt.Errorf("error verifying STXO proof: %w",
				err)
		}

		outIdx := stxoCombinedProof.OutputIndex
		delete(p2trOutputs[outIdx], key)
		if len(p2trOutputs[outIdx]) == 0 {
			delete(p2trOutputs, outIdx)
		}
	}

	return nil
}

// MakeSTXOProof creates a new proof for an STXO reusing the base proof while
// replacing commitmentProof but the stxoProof.
func MakeSTXOProof(baseProof TaprootProof,
	stxoProof *commitment.Proof) TaprootProof {

	return TaprootProof{
		OutputIndex: baseProof.OutputIndex,
		InternalKey: baseProof.InternalKey,
		CommitmentProof: &CommitmentProof{
			Proof: commitment.Proof{
				TaprootAssetProof: stxoProof.TaprootAssetProof,
				AssetProof:        stxoProof.AssetProof,
				UnknownOddTypes:   stxoProof.UnknownOddTypes,
			},
			TapSiblingPreimage: baseProof.CommitmentProof.
				TapSiblingPreimage,
		},
		TapscriptProof:  baseProof.TapscriptProof,
		UnknownOddTypes: baseProof.UnknownOddTypes,
	}
}

// assertVersionConsistency verifies all Taproot Asset commitment versions
// match.
func assertVersionConsistency(
	versions CommittedVersions) (*commitment.TapCommitmentVersion, error) {

	firstVersion := maps.Values(versions)[0][0]

	for outIdx, versions := range versions {
		for idx := range versions {
			ver := versions[idx]
			if !commitment.IsSimilarTapCommitmentVersion(
				&firstVersion, &ver,
			) {

				log.Tracef("Output %d commit version %d, "+
					"first version %d",
					outIdx, ver, firstVersion)

				return nil, fmt.Errorf("mixed anchor " +
					"commitment versions")
			}
		}
	}

	return &firstVersion, nil
}

// verifyAssetStateTransition verifies an asset's witnesses resulting from a
// state transition. This method returns the split asset information if this
// state transition represents an asset split.
func (p *Proof) verifyAssetStateTransition(ctx context.Context,
	prev *AssetSnapshot, chainLookup asset.ChainLookup,
	vCtx VerifierCtx, skipTimeLockValidation,
	skipChainVerification bool) (bool, error) {

	// Determine whether we have an asset split based on the resulting
	// asset's witness. If so, extract the root asset from the split asset.
	newAsset := &p.Asset
	var splitAsset *commitment.SplitAsset
	if newAsset.HasSplitCommitmentWitness() {
		// In this case, an asset was created via a split, so we need
		// to first verify that asset that created the split (the new
		// asset).
		splitAsset = &commitment.SplitAsset{
			Asset:       *newAsset,
			OutputIndex: p.InclusionProof.OutputIndex,
		}
		newAsset = &splitAsset.PrevWitnesses[0].SplitCommitment.RootAsset
	}

	// Gather the set of asset inputs leading to the state transition.
	prevAssets := make(commitment.InputSet)
	if prev != nil {
		prevAssets[asset.PrevID{
			OutPoint: p.PrevOut,
			ID:       prev.Asset.Genesis.ID(),
			ScriptKey: asset.ToSerialized(
				prev.Asset.ScriptKey.PubKey,
			),
		}] = prev.Asset
	}

	// We'll use an err group to be able to validate all the inputs in
	// parallel, limiting the total number of goroutines to the number of
	// available CPUs. We'll also pass in a context, which'll enable us to
	// bail out as soon as any of the active goroutines encounters an
	// error.
	errGroup, gCtx := errgroup.WithContext(ctx)
	errGroup.SetLimit(runtime.GOMAXPROCS(0))

	var assetsMtx sync.Mutex
	for _, inputProof := range p.AdditionalInputs {
		inputProof := inputProof

		errGroup.Go(func() error {
			result, err := inputProof.Verify(gCtx, vCtx)
			if err != nil {
				return err
			}

			assetsMtx.Lock()
			defer assetsMtx.Unlock()
			prevID := asset.PrevID{
				OutPoint: result.OutPoint,
				ID:       result.Asset.Genesis.ID(),
				ScriptKey: asset.ToSerialized(
					result.Asset.ScriptKey.PubKey,
				),
			}
			prevAssets[prevID] = result.Asset

			return nil
		})
	}
	if err := errGroup.Wait(); err != nil {
		return false, fmt.Errorf("inputs invalid: %w", err)
	}

	// Spawn a new VM instance to verify the asset's state transition.
	var splitAssets []*commitment.SplitAsset
	if splitAsset != nil {
		splitAssets = append(splitAssets, splitAsset)
	}

	// If the root asset carries a split commitment root, the VM's
	// non-inflation check only compares the sum of the inputs against the
	// split tree's sum. The root asset's own amount is not part of that
	// comparison, so we additionally need to prove that the split tree
	// contains a root locator leaf that matches the root asset's amount,
	// script key and anchor output index exactly.
	if newAsset.SplitCommitmentRoot != nil {
		rootLocatorSplit, err := p.rootLocatorSplitAsset(newAsset)
		if err != nil {
			return false, err
		}

		if rootLocatorSplit != nil {
			splitAssets = append(splitAssets, rootLocatorSplit)
		}
	}

	splitTreeVersions, err := p.splitTreeVersions(
		ctx, vCtx, skipChainVerification,
	)
	if err != nil {
		return false, err
	}

	verifyOpts := []vm.NewEngineOpt{
		vm.WithChainLookup(chainLookup),
		vm.WithBlockHeight(p.BlockHeight),
		vm.WithSplitTreeVersions(splitTreeVersions),
	}
	if skipTimeLockValidation {
		verifyOpts = append(verifyOpts, vm.WithSkipTimeLockValidation())
	}
	engine, err := vm.New(newAsset, splitAssets, prevAssets, verifyOpts...)
	if err != nil {
		return false, err
	}
	return splitAsset != nil, engine.Execute()
}

// rootLocatorSplitAsset reconstructs the canonical root locator split asset
// for a split transition and returns it as a SplitAsset that carries the root
// locator inclusion proof, such that the VM can validate its inclusion in the
// split commitment tree. A nil SplitAsset is returned (without error) if the
// proof doesn't carry a root locator proof.
func (p *Proof) rootLocatorSplitAsset(
	rootAsset *asset.Asset) (*commitment.SplitAsset, error) {

	if p.RootLocatorProof == nil {
		return nil, nil
	}

	// Determine the anchor output index of the root asset. For a proof of
	// the root asset itself, this is the inclusion proof's output index.
	// For a proof of a split asset, it is the output index of the split
	// root proof.
	rootOutputIndex := p.InclusionProof.OutputIndex
	if p.Asset.HasSplitCommitmentWitness() {
		if p.SplitRootProof == nil {
			return nil, ErrMissingSplitRootProof
		}

		rootOutputIndex = p.SplitRootProof.OutputIndex
	}

	return RootLocatorSplitAsset(
		rootAsset, *p.RootLocatorProof, rootOutputIndex,
	), nil
}

// RootLocatorSplitAsset reconstructs the canonical root locator split asset of
// the given root asset, anchored at the given output index and carrying the
// given inclusion proof into the root asset's split commitment tree.
func RootLocatorSplitAsset(rootAsset *asset.Asset, locatorProof mssmt.Proof,
	rootOutputIndex uint32) *commitment.SplitAsset {

	// Reconstruct the canonical root locator split asset: it is identical
	// to the root asset, except that it carries the canonical zero prev ID
	// split witness and does not carry the split commitment root itself.
	// The VM strips the split commitment and normalizes the lock times
	// before computing the split leaf, exactly as it does for any other
	// split asset, and then verifies the inclusion proof against the split
	// commitment root.
	splitAsset := rootAsset.Copy()
	splitAsset.SplitCommitmentRoot = nil
	splitAsset.PrevWitnesses = []asset.Witness{{
		PrevID:    &asset.ZeroPrevID,
		TxWitness: nil,
		SplitCommitment: &asset.SplitCommitment{
			Proof:     locatorProof,
			RootAsset: *rootAsset,
		},
	}}

	return &commitment.SplitAsset{
		Asset:       *splitAsset,
		OutputIndex: rootOutputIndex,
	}
}

// verifyChallengeWitness verifies the challenge witness by constructing a
// well-defined 1-in-1-out packet and verifying the witness is valid for that
// virtual transaction.
func (p *Proof) verifyChallengeWitness(_ context.Context,
	chainLookup asset.ChainLookup,
	challengeBytes fn.Option[[32]byte]) (bool, error) {

	// The challenge witness packet always has one input and one output,
	// independent of how the asset was created. The chain params are only
	// needed when encoding/decoding a vPkt, so it doesn't matter what
	// network we choose as we only need the packet to get the witness.
	ownedAsset := p.Asset.Copy()
	prevId, proofAsset := CreateOwnershipProofAsset(
		ownedAsset, challengeBytes,
	)

	// The 1-in-1-out packet for the challenge witness is well-defined, we
	// don't have to do any extra checks, just set the witness and then
	// validate it.
	proofAsset.PrevWitnesses[0].TxWitness = p.ChallengeWitness

	prevAssets := commitment.InputSet{
		prevId: ownedAsset,
	}

	verifyOpts := vm.WithChainLookup(chainLookup)
	engine, err := vm.New(proofAsset, nil, prevAssets, verifyOpts)
	if err != nil {
		return false, err
	}

	return p.Asset.HasSplitCommitmentWitness(), engine.Execute()
}

// CreateOwnershipProofAsset creates a virtual asset that can be used to prove
// ownership of an asset. The virtual asset is created by spending the full
// asset into a NUMS key. If a challenge is defined, the NUMS key will be
// modified based on that value.
func CreateOwnershipProofAsset(ownedAsset *asset.Asset,
	challengeBytes fn.Option[[32]byte]) (asset.PrevID, *asset.Asset) {

	// We create the ownership proof by creating a virtual input and output
	// that spends the full asset into a NUMS key. But in order to prevent
	// that witness to be used in an actual state transition by a malicious
	// actor, we create the signature over an empty outpoint. This means the
	// witness is fully valid, but a full transition proof can never be
	// created, as the previous outpoint would not match the one that
	// actually goes on chain.
	//
	// TODO(guggero): Revisit this proof once we support pocket universes.
	emptyOutPoint := wire.OutPoint{}
	prevId := asset.PrevID{
		ID:       ownedAsset.ID(),
		OutPoint: emptyOutPoint,
		ScriptKey: asset.ToSerialized(
			ownedAsset.ScriptKey.PubKey,
		),
	}

	// The ownership proof needs to be a 1-in-1-out transaction. So it will
	// definitely not have a split commitment. Keeping the split commitment
	// of the copied owned asset would lead to an issue with the
	// non-inflation check we have in the VM that takes the split commitment
	// root sum as the expected total output amount. We also clear any time
	// locks, as they don't apply to the ownership proof.
	//
	// This is handled by CopySpendTemplate.
	outputAsset := ownedAsset.CopySpendTemplate()

	outputAsset.ScriptKey = asset.GenChallengeNUMS(challengeBytes)
	outputAsset.PrevWitnesses = []asset.Witness{{
		PrevID: &prevId,
	}}

	return prevId, outputAsset
}

// verifyGenesisReveal checks that the genesis reveal present in the proof at
// minting validates against the asset ID and proof details.
func (p *Proof) verifyGenesisReveal() error {
	reveal := p.GenesisReveal
	if reveal == nil {
		return ErrGenesisRevealRequired
	}

	// Existing issuances carry hash-consistent metadata that external
	// minting tools mangled before committing to it, most often JSON that
	// was hex-encoded first. Nothing in verification parses the document,
	// so malformed JSON is tolerated here and rejected at mint time only.
	// Every other metadata rule still applies.
	if err := p.MetaReveal.Validate(); err != nil &&
		!errors.Is(err, ErrInvalidJSON) {

		return fmt.Errorf("invalid meta reveal: %w", err)
	}

	// Make sure the genesis reveal is consistent with the TLV fields in
	// the state transition proof.
	if reveal.FirstPrevOut != p.PrevOut {
		return ErrGenesisRevealPrevOutMismatch
	}

	// If this asset has an empty meta reveal, then the meta hash must be
	// empty. Otherwise, the meta hash must match the meta reveal.
	var proofMeta [asset.MetaHashLen]byte
	if p.MetaReveal == nil && reveal.MetaHash != proofMeta {
		return ErrGenesisRevealMetaRevealRequired
	}

	if p.MetaReveal != nil {
		proofMeta = p.MetaReveal.MetaHash()
	}

	if reveal.MetaHash != proofMeta {
		return ErrGenesisRevealMetaHashMismatch
	}

	if reveal.OutputIndex != p.InclusionProof.OutputIndex {
		return ErrGenesisRevealOutputIndexMismatch
	}

	// The genesis reveal determines the ID of an asset, so make sure it is
	// consistent. Since the asset ID commits to all fields of the genesis,
	// this is equivalent to checking equality for the genesis tag and type
	// fields that have not yet been verified.
	assetID := p.Asset.ID()
	if reveal.ID() != assetID {
		return ErrGenesisRevealAssetIDMismatch
	}

	return nil
}

// verifyGenesisGroupKey verifies that the group key attached to the asset in
// this proof has already been verified.
func (p *Proof) verifyGenesisGroupKey(groupVerifier GroupVerifier) error {
	groupKey := p.Asset.GroupKey.GroupPubKey
	err := groupVerifier(&groupKey)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrGroupKeyUnknown, err.Error())
	}

	return nil
}

// verifyGroupKeyReveal verifies that the group key reveal can be used to derive
// the same key as the group key specified for the asset.
func (p *Proof) verifyGroupKeyReveal() error {
	groupKey := p.Asset.GroupKey
	reveal := p.GroupKeyReveal

	revealedKey, err := reveal.GroupPubKey(p.Asset.ID())
	if err != nil {
		return err
	}

	// Make sure the derived key matches what we expect.
	if !groupKey.GroupPubKey.IsEqual(revealedKey) {
		return ErrGroupKeyRevealMismatch
	}

	return nil
}

// HeaderVerifier is a callback function which returns an error if the given
// block header is invalid (usually: not present on chain).
type HeaderVerifier func(blockHeader wire.BlockHeader, blockHeight uint32) error

// headerPrefetchWorkers is the maximum number of concurrent goroutines
// used to pre-fetch block headers during proof file verification. This
// is a backend-capacity knob (RPC concurrency), not a CPU knob.
const headerPrefetchWorkers = 8

// headerCacheKey uniquely identifies a block for header verification
// caching purposes.
type headerCacheKey struct {
	height uint32
	hash   chainhash.Hash
}

// cachingHeaderVerifier wraps a HeaderVerifier with a concurrency-safe
// cache keyed on (height, blockHash). The first call for each unique
// key delegates to the inner verifier; subsequent calls return the
// cached result. This deduplicates RPC calls when multiple proofs
// reference the same block.
type cachingHeaderVerifier struct {
	inner HeaderVerifier
	mu    sync.Mutex
	cache map[headerCacheKey]error
}

// newCachingHeaderVerifier returns a cachingHeaderVerifier that wraps
// the given HeaderVerifier.
func newCachingHeaderVerifier(
	inner HeaderVerifier) *cachingHeaderVerifier {

	return &cachingHeaderVerifier{
		inner: inner,
		cache: make(map[headerCacheKey]error),
	}
}

// verify checks the cache for a previous result and, on miss,
// delegates to the inner verifier and caches the outcome.
func (c *cachingHeaderVerifier) verify(header wire.BlockHeader,
	height uint32) error {

	key := headerCacheKey{
		height: height,
		hash:   header.BlockHash(),
	}

	c.mu.Lock()
	if err, ok := c.cache[key]; ok {
		c.mu.Unlock()
		return err
	}
	c.mu.Unlock()

	err := c.inner(header, height)
	if err != nil {
		return err
	}

	c.mu.Lock()
	c.cache[key] = nil
	c.mu.Unlock()

	return nil
}

// MerkleVerifier is a callback function which returns an error if the given
// merkle proof is invalid.
type MerkleVerifier func(tx *wire.MsgTx, proof *TxMerkleProof,
	merkleRoot [32]byte) error

// DefaultMerkleVerifier is a default implementation of the MerkleVerifier
// callback function. It verifies the merkle proof by checking that the
// transaction hash is included in the merkle tree with the given merkle root.
func DefaultMerkleVerifier(tx *wire.MsgTx, proof *TxMerkleProof,
	merkleRoot [32]byte) error {

	if !proof.Verify(tx, merkleRoot) {
		return ErrInvalidTxMerkleProof
	}

	return nil
}

// GroupVerifier is a callback function which returns an error if the given
// group key has not been imported by the tapd daemon. This can occur if the
// issuance proof for the group anchor has not been imported or synced.
type GroupVerifier func(groupKey *btcec.PublicKey) error

// GroupAnchorVerifier is a callback function which returns an error if the
// given genesis is not the asset genesis of the group anchor. This callback
// should return an error for any reissuance into an existing group.
type GroupAnchorVerifier func(gen *asset.Genesis,
	groupKey *asset.GroupKey) error

// ProofVerificationOption is an option that may be applied on
// *proofVerificationOpts.
type ProofVerificationOption func(p *proofVerificationParams)

// proofVerificationParams is a struct containing various options that may be
// used during proof verification
type proofVerificationParams struct {
	// ChallengeBytes is an optional field that is used when verifying an
	// ownership proof. This field is only populated when the corresponding
	// ProofVerificationOption option is defined.
	ChallengeBytes fn.Option[[32]byte]

	// SkipChainVerification skips header and merkle checks during proof
	// verification.
	SkipChainVerification bool

	// SkipTimeLockValidation skips locktime checks during proof
	// verification.
	SkipTimeLockValidation bool
}

// WithChallengeBytes is a ProofVerificationOption that defines some challenge
// bytes to be used when verifying this proof.
func WithChallengeBytes(challenge [32]byte) ProofVerificationOption {
	return func(p *proofVerificationParams) {
		var byteCopy [32]byte
		copy(byteCopy[:], challenge[:])
		p.ChallengeBytes = fn.Some(byteCopy)
	}
}

// WithSkipChainVerification skips header and merkle verification for a proof.
func WithSkipChainVerification() ProofVerificationOption {
	return func(p *proofVerificationParams) {
		p.SkipChainVerification = true
	}
}

// WithSkipTimeLockValidation skips locktime checks for a proof.
func WithSkipTimeLockValidation() ProofVerificationOption {
	return func(p *proofVerificationParams) {
		p.SkipTimeLockValidation = true
	}
}

// Verify verifies the proof by ensuring that:
//
//  0. A proof has a valid version.
//  1. A transaction that spends the previous asset output has a valid merkle
//     proof within a block in the chain.
//  2. A valid inclusion proof for the resulting asset is included.
//  3. A valid inclusion proof for the split root, if the resulting asset
//     is a split asset.
//  4. A set of valid exclusion proofs for the resulting asset are included.
//  5. A set of asset inputs with valid witnesses are included that satisfy the
//     resulting state transition.
func (p *Proof) Verify(ctx context.Context, prev *AssetSnapshot,
	chainLookup asset.ChainLookup, vCtx VerifierCtx,
	opts ...ProofVerificationOption) (*AssetSnapshot, error) {

	var verificationParams proofVerificationParams
	for _, opt := range opts {
		opt(&verificationParams)
	}

	// We call the VerifyProofIntegrity method to check the integrity of the
	// proof, which checks steps 0 to 7 (excluding step 1b that needs the
	// previous asset snapshot).
	tapCommitment, err := p.VerifyProofIntegrity(ctx, vCtx, opts...)
	if err != nil {
		return nil, err
	}

	// 1b. A transaction that spends the previous asset output has a valid
	// merkle proof within a block in the chain.
	if prev != nil && p.PrevOut != prev.OutPoint {
		return nil, fmt.Errorf("%w: prev output mismatch",
			commitment.ErrInvalidTaprootProof)
	}

	// 8. Verify the asset state transition. A standalone non-genesis
	// ownership proof carries no prior state and is verified through its
	// challenge witness alone. Genesis proofs are fully verifiable without
	// a prior snapshot, so they always run the transition checks.
	var splitAsset bool
	ownershipRoot := prev == nil && p.ChallengeWitness != nil &&
		!p.Asset.IsGenesisAsset()
	if !ownershipRoot {
		splitAsset, err = p.verifyAssetStateTransition(
			ctx, prev, chainLookup, vCtx,
			verificationParams.SkipTimeLockValidation,
			verificationParams.SkipChainVerification,
		)
	}
	if err != nil {
		return nil, err
	}

	// A challenge witness is verified whenever it is present.
	if p.ChallengeWitness != nil {
		ownershipSplit, err := p.verifyChallengeWitness(
			ctx, chainLookup, verificationParams.ChallengeBytes,
		)
		if err != nil {
			return nil, err
		}
		if ownershipRoot {
			splitAsset = ownershipSplit
		}
	}

	// 8. At this point we know there is an inclusion proof, which must be
	// a commitment proof. So we can extract the tapscript preimage directly
	// from there.
	tapscriptPreimage := p.InclusionProof.CommitmentProof.TapSiblingPreimage

	// TODO(roasbeef): need tx index as well

	return &AssetSnapshot{
		Asset:             &p.Asset,
		OutPoint:          p.OutPoint(),
		AnchorBlockHash:   p.BlockHeader.BlockHash(),
		AnchorBlockHeight: p.BlockHeight,
		AnchorTx:          &p.AnchorTx,
		OutputIndex:       p.InclusionProof.OutputIndex,
		InternalKey:       p.InclusionProof.InternalKey,
		ScriptRoot:        tapCommitment,
		TapscriptSibling:  tapscriptPreimage,
		SplitAsset:        splitAsset,
		MetaReveal:        p.MetaReveal,
	}, nil
}

// VerifyProofIntegrity verifies the integrity of the proof by checking all
// fields that can be checked without knowing the previous asset snapshot. These
// include steps 1 up to 7, but not 8 of the proof verification process as
// described in the BIP.
func (p *Proof) VerifyProofIntegrity(ctx context.Context, vCtx VerifierCtx,
	opts ...ProofVerificationOption) (*commitment.TapCommitment, error) {

	var verificationParams proofVerificationParams
	for _, opt := range opts {
		opt(&verificationParams)
	}

	// 0. Check only for the proof version.
	if p.IsUnknownVersion() {
		return nil, ErrUnknownVersion
	}

	err := p.verifyActivation(
		ctx, vCtx, verificationParams.SkipChainVerification,
	)
	if err != nil {
		return nil, err
	}

	// Ensure proof asset is valid.
	if err := p.Asset.Validate(); err != nil {
		return nil, fmt.Errorf("failed to validate proof asset: %w",
			err)
	}

	assetPoint := AssetPoint{
		OutPoint:  p.OutPoint(),
		ID:        p.Asset.ID(),
		ScriptKey: asset.ToSerialized(p.Asset.ScriptKey.PubKey),
	}

	// Before we do any other per-proof validation, check if this
	// proof is already known to be invalid. This is a rejection
	// caching mechanism. Note: when called from File.Verify, block
	// headers may have already been prefetched in parallel before
	// this point.
	fail, err := lfn.MapOptionZ(
		vCtx.IgnoreChecker, func(c IgnoreChecker) lfn.Result[bool] {
			return c.IsIgnored(ctx, assetPoint)
		},
	).Unpack()
	if err != nil {
		return nil, fmt.Errorf("failed to check if proof is ignored: "+
			"%w", err)
	}
	if fail {
		return nil, fmt.Errorf("%w: asset_point=%v is ignored",
			ErrProofInvalid, assetPoint)
	}

	// 1. A transaction that spends the previous asset output has a valid
	// merkle proof within a block in the chain.
	if !TxSpendsPrevOut(&p.AnchorTx, &p.PrevOut) {
		return nil, fmt.Errorf("%w: doesn't spend prev output",
			commitment.ErrInvalidTaprootProof)
	}

	// Genesis witnesses reference the zero PrevID. Their chain outpoint is
	// p.PrevOut, which was checked above.
	if !p.Asset.IsGenesisAsset() {
		err = verifyAnchorInputs(&p.AnchorTx, &p.Asset)
		if err != nil {
			return nil, err
		}
	}

	if !verificationParams.SkipChainVerification {
		// Cross-check block header with a bitcoin node.
		err = vCtx.HeaderVerifier(p.BlockHeader, p.BlockHeight)
		if err != nil {
			return nil, fmt.Errorf("failed to validate proof "+
				"block header: %w", err)
		}

		// Assert that the transaction is in the block via the merkle
		// proof.
		err = vCtx.MerkleVerifier(
			&p.AnchorTx, &p.TxMerkleProof, p.BlockHeader.MerkleRoot,
		)
		if err != nil {
			return nil, fmt.Errorf("%w: failed to validate "+
				"merkle proof: %w", err,
				ErrInvalidTxMerkleProof)
		}
	}

	// TODO(jhb): check for genesis asset and populate asset fields before
	// further verification

	// The VerifyProofs method will verify the following steps:
	// 2. A valid inclusion proof for the resulting asset is included.
	// 3. A valid inclusion proof for the split root, if the resulting asset
	//    is a split asset.
	// 4. A set of valid exclusion proofs for the resulting asset are
	//    included.
	tapCommitment, err := p.VerifyProofs()
	if err != nil {
		return nil, fmt.Errorf("error verifying proofs: %w", err)
	}

	// 5. If this is a genesis asset, start by verifying the
	// genesis reveal, which should be present for genesis assets.
	// Non-genesis assets must not have a genesis or meta reveal.
	isGenesisAsset := p.Asset.IsGenesisAsset()
	hasGenesisReveal := p.GenesisReveal != nil
	hasMetaReveal := p.MetaReveal != nil

	switch {
	case !isGenesisAsset && hasGenesisReveal:
		return nil, ErrNonGenesisAssetWithGenesisReveal
	case !isGenesisAsset && hasMetaReveal:
		return nil, ErrNonGenesisAssetWithMetaReveal
	case isGenesisAsset && !hasGenesisReveal:
		return nil, ErrGenesisRevealRequired
	case isGenesisAsset && hasGenesisReveal:
		if err := p.verifyGenesisReveal(); err != nil {
			return nil, err
		}
	}

	// 6. Verify group key and group key reveal for genesis assets. Not all
	// assets have a group key, and should therefore not have a group key
	// reveal. The group key reveal must be present for group anchors, and
	// the group key must be present for any reissuance into an asset group.
	hasGroupKeyReveal := p.GroupKeyReveal != nil
	hasGroupKey := p.Asset.GroupKey != nil
	switch {
	case !isGenesisAsset && hasGroupKeyReveal:
		return nil, ErrNonGenesisAssetWithGroupKeyReveal

	case isGenesisAsset && !hasGroupKey && hasGroupKeyReveal:
		return nil, ErrGroupKeyRequired

	case isGenesisAsset && hasGroupKey && !hasGroupKeyReveal:
		// A reissuance must be for an asset group that has already
		// been imported and verified.
		err := p.verifyGenesisGroupKey(vCtx.GroupVerifier)
		if err != nil {
			return nil, err
		}

	case isGenesisAsset && hasGroupKey && hasGroupKeyReveal:
		if err := p.verifyGroupKeyReveal(); err != nil {
			return nil, err
		}
	}

	// 7. Verify group key for asset transfers. Any asset with a group key
	// must carry a group key that has already been imported and verified.
	if !isGenesisAsset && hasGroupKey {
		err := p.verifyGenesisGroupKey(vCtx.GroupVerifier)
		if err != nil {
			return nil, err
		}
	}

	return tapCommitment, nil
}

// VerifyProofs verifies the inclusion and exclusion proofs as well as the split
// root proof.
func (p *Proof) VerifyProofs() (*commitment.TapCommitment, error) {
	// A structurally incomplete asset (such as one decoded without a
	// script key record) must be rejected before any commitment key
	// derivation.
	if err := p.Asset.Validate(); err != nil {
		return nil, fmt.Errorf("failed to validate proof asset: %w",
			err)
	}

	// A valid inclusion proof for the resulting asset is included.
	tapCommitment, err := p.verifyInclusionProof()
	if err != nil {
		return nil, fmt.Errorf("invalid inclusion proof: %w", err)
	}

	// A valid inclusion proof for the split root, if the resulting asset is
	// a split asset.
	if p.Asset.HasSplitCommitmentWitness() {
		if p.SplitRootProof == nil {
			return nil, ErrMissingSplitRootProof
		}

		if err := p.verifySplitRootProof(); err != nil {
			return nil, err
		}
	}

	// A set of valid exclusion proofs for the resulting asset are included.
	exclusionCommitVersion, err := p.verifyExclusionProofs()
	if err != nil {
		return nil, fmt.Errorf("invalid exclusion proof: %w", err)
	}

	// If all exclusion proofs were Tapscript proofs, then no version
	// checking is needed.
	if exclusionCommitVersion == nil {
		return tapCommitment, nil
	}

	// The inclusion proof must have a similar version to all exclusion
	// proofs.
	if !commitment.IsSimilarTapCommitmentVersion(
		&tapCommitment.Version, exclusionCommitVersion,
	) {

		return nil, fmt.Errorf("mixed commitment versions, inclusion "+
			"%d, exclusion %d", tapCommitment.Version,
			*exclusionCommitVersion)
	}

	return tapCommitment, nil
}

// filterIgnored removes proofs that the IgnoreChecker identifies as
// already known-invalid, so they don't incur unnecessary header RPCs
// during prefetch.
func filterIgnored(ctx context.Context,
	checker lfn.Option[IgnoreChecker],
	proofs []*Proof) ([]*Proof, error) {

	if checker.IsNone() {
		return proofs, nil
	}

	result := make([]*Proof, 0, len(proofs))
	for _, p := range proofs {
		assetPoint := AssetPoint{
			OutPoint: p.OutPoint(),
			ID:       p.Asset.ID(),
			ScriptKey: asset.ToSerialized(
				p.Asset.ScriptKey.PubKey,
			),
		}

		ignored, err := lfn.MapOptionZ(
			checker,
			func(c IgnoreChecker) lfn.Result[bool] {
				return c.IsIgnored(ctx, assetPoint)
			},
		).Unpack()
		if err != nil {
			return nil, fmt.Errorf("failed to check "+
				"if proof is ignored: %w", err)
		}

		if !ignored {
			result = append(result, p)
		}
	}

	return result, nil
}

// prefetchHeaders deduplicates block headers from the given proofs
// and verifies each unique header in parallel using the given caching
// verifier. This turns O(n) sequential RPC round-trips into bounded
// parallel batches.
func prefetchHeaders(ctx context.Context,
	proofs []*Proof, hv *cachingHeaderVerifier) error {

	type headerInfo struct {
		header wire.BlockHeader
		height uint32
	}

	seen := make(map[headerCacheKey]struct{})
	var unique []headerInfo

	for _, p := range proofs {
		key := headerCacheKey{
			height: p.BlockHeight,
			hash:   p.BlockHeader.BlockHash(),
		}
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			unique = append(unique, headerInfo{
				header: p.BlockHeader,
				height: p.BlockHeight,
			})
		}
	}

	g, gCtx := errgroup.WithContext(ctx)
	g.SetLimit(headerPrefetchWorkers)

	for _, h := range unique {
		if err := gCtx.Err(); err != nil {
			break
		}

		g.Go(func() error {
			select {
			case <-gCtx.Done():
				return gCtx.Err()
			default:
			}

			if err := hv.verify(h.header, h.height); err != nil {
				return err
			}

			ReportProgress(gCtx)

			return nil
		})
	}

	return g.Wait()
}

// Verify attempts to verify a full proof file starting from the asset's
// genesis.
//
// The passed context can be used to exit early from the inner proof
// verification loop.
//
// TODO(roasbeef): pass in the expected genesis point here?
func (f *File) Verify(ctx context.Context,
	vCtx VerifierCtx, opts ...VerifyOption) (*AssetSnapshot, error) {

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	verifyOpts := defaultVerifyOptions()
	for _, opt := range opts {
		opt(verifyOpts)
	}
	trustedRoot := verifyOpts.trustedRoot || vCtx.trustedRoot
	vCtx.trustedRoot = trustedRoot

	// The files of additional inputs are verified with vCtx, which carries
	// the skip for all proofs into them. The final proof options apply to
	// the tip of this file only, so they stay here.
	skipTimeLocks := verifyOpts.skipTimeLockValidation ||
		vCtx.skipTimeLockValidation
	vCtx.skipTimeLockValidation = skipTimeLocks

	// A proof file must contain at least one proof to establish an asset
	// state.
	if err := f.IsValid(); err != nil {
		return nil, err
	}

	// Decode all proofs upfront so we can batch-verify block
	// headers in parallel before the sequential verification
	// pass.
	decoded := make([]*Proof, len(f.proofs))
	for idx := range f.proofs {
		p, err := f.ProofAt(uint32(idx))
		if err != nil {
			return nil, err
		}
		decoded[idx] = p
	}

	// A full proof file links every state back to a genesis proof. The
	// suffix verifier is the only caller that supplies an already trusted
	// input state as the file root.
	if len(decoded) > 0 && !trustedRoot &&
		!decoded[0].Asset.IsGenesisAsset() {

		return nil, fmt.Errorf("%w: proof file does not start at "+
			"genesis", ErrProofFileInvalid)
	}

	// A challenge witness proves control of a script key for a standalone
	// ownership proof. A full proof file establishes provenance instead
	// and has no use for one, so its presence marks the file as invalid.
	// The suffix verifier is exempt, as its input files may be rooted at
	// an ownership proof.
	if !trustedRoot {
		for idx, p := range decoded {
			if p.ChallengeWitness == nil {
				continue
			}

			return nil, fmt.Errorf("%w: proof %d carries a "+
				"challenge witness", ErrProofFileInvalid, idx)
		}
	}

	chainLookup := vCtx.ChainLookupGen.GenFileChainLookup(f)

	// Wrap the header verifier with a cache and pre-fetch all
	// unique block headers in parallel. Nested File.Verify calls
	// (AdditionalInputs) inherit the cached verify function via
	// vCtx, so cross-file cache hits occur transitively.
	//
	// When skipChainForFinalProof is set, exclude the last proof
	// from the prefetch — its block may not yet be on chain.
	//
	// Filter out proofs that are already known to be invalid via
	// the IgnoreChecker rejection cache, so that ignored proofs
	// don't incur unnecessary header RPCs.
	prefetchSet := decoded
	if verifyOpts.skipChainForFinalProof && len(decoded) > 0 {
		prefetchSet = prefetchSet[:len(prefetchSet)-1]
	}

	prefetchSet, err := filterIgnored(
		ctx, vCtx.IgnoreChecker, prefetchSet,
	)
	if err != nil {
		return nil, err
	}

	cached := newCachingHeaderVerifier(vCtx.HeaderVerifier)
	if err := prefetchHeaders(
		ctx, prefetchSet, cached,
	); err != nil {
		return nil, err
	}
	vCtx.HeaderVerifier = cached.verify

	var prev *AssetSnapshot
	for idx, decodedProof := range decoded {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		var proofOpts []ProofVerificationOption

		// Skip timelocks for all proofs if requested.
		if skipTimeLocks && assetUsesTimeLock(&decodedProof.Asset) {
			proofOpts = append(
				proofOpts, WithSkipTimeLockValidation(),
			)
		}

		if idx == len(f.proofs)-1 {
			if verifyOpts.skipChainForFinalProof {
				proofOpts = append(
					proofOpts, WithSkipChainVerification(),
				)
			}

			if verifyOpts.skipTimeLockValidationForFinalProof &&
				assetUsesTimeLock(&decodedProof.Asset) {

				proofOpts = append(
					proofOpts, WithSkipTimeLockValidation(),
				)
			}
		}

		result, err := decodedProof.Verify(
			ctx, prev, chainLookup, vCtx, proofOpts...,
		)
		if err != nil {
			return nil, err
		}
		ReportProgress(ctx)

		// At this point, we'll check to see if we can halt
		// validation here, as the proof is already known to be
		// invalid. This can be used as a rejection caching
		// mechanism.
		fail, err := lfn.MapOptionZ(
			vCtx.IgnoreChecker,
			func(checker IgnoreChecker) lfn.Result[bool] {
				assetPoint := AssetPoint{
					OutPoint: result.OutPoint,
					ID:       result.Asset.ID(),
					ScriptKey: asset.ToSerialized(
						result.Asset.ScriptKey.PubKey,
					),
				}

				return checker.IsIgnored(ctx, assetPoint)
			},
		).Unpack()
		if err != nil {
			return nil, fmt.Errorf("failed to check if proof "+
				"file is ignored: %w", err)
		}
		if fail {
			return prev, ErrProofFileInvalid
		}

		prev = result
	}

	return prev, nil
}

// assetUsesTimeLock returns true if the asset has an active CLTV/CSV locktime.
func assetUsesTimeLock(a *asset.Asset) bool {
	if a == nil {
		return false
	}

	if a.LockTime != 0 {
		return true
	}

	if a.RelativeLockTime == 0 {
		return false
	}

	return a.RelativeLockTime&wire.SequenceLockTimeDisabled !=
		wire.SequenceLockTimeDisabled
}
