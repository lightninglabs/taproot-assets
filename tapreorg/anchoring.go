package tapreorg

import (
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightningnetwork/lnd/chainntnfs"
)

var (
	// ErrEmptyTriggerSet is returned when a trigger set is
	// constructed with no outpoints.
	ErrEmptyTriggerSet = errors.New("trigger set must not be empty")

	// ErrDuplicateTrigger is returned when a trigger set is
	// constructed with a repeated outpoint.
	ErrDuplicateTrigger = errors.New("duplicate trigger outpoint")

	// ErrIncompleteWitness is returned when a witness is
	// constructed from incomplete location data.
	ErrIncompleteWitness = errors.New("witness requires a " +
		"transaction and a complete chain location")
)

// SiteID identifies a subsystem that stakes local state on chain
// outcomes and registers anchorings with the watcher. Site IDs are
// stable strings; they are persisted with each anchoring and used to
// route signals back to the owning site's handlers after a restart.
type SiteID string

// AnchoringID is the registry-assigned identifier of an anchoring. It
// is a distinct type so that it cannot be confused with other integral
// identifiers.
type AnchoringID int64

// Verdict is a site's judgment of a candidate spending transaction:
// either the candidate realizes the site's anchoring (possibly in a
// different form than originally broadcast), or it is a foreign
// transaction that forecloses it.
type Verdict uint8

const (
	// VerdictSatisfies indicates the candidate realizes the
	// anchoring.
	VerdictSatisfies Verdict = 0

	// VerdictForeign indicates the candidate forecloses the
	// anchoring.
	VerdictForeign Verdict = 1
)

// NewVerdict converts a raw integer (e.g. from a database row) into a
// Verdict, rejecting unknown values.
func NewVerdict(v uint8) (Verdict, error) {
	switch Verdict(v) {
	case VerdictSatisfies:
		return VerdictSatisfies, nil

	case VerdictForeign:
		return VerdictForeign, nil

	default:
		return 0, fmt.Errorf("unknown verdict %d", v)
	}
}

// String returns a human-readable verdict.
func (v Verdict) String() string {
	switch v {
	case VerdictSatisfies:
		return "satisfies"

	case VerdictForeign:
		return "foreign"

	default:
		return fmt.Sprintf("unknown<%d>", uint8(v))
	}
}

// TriggerOutPoint is one outpoint of an anchoring's trigger set,
// together with the script and height hint needed to open a spend
// subscription on it.
type TriggerOutPoint struct {
	// OutPoint is the outpoint whose spending constitutes (or
	// forecloses) the anchoring event.
	OutPoint wire.OutPoint

	// PkScript is the output script of the outpoint.
	PkScript []byte

	// HeightHint is the earliest height at which the outpoint
	// could have been spent, or zero when the site does not know
	// it, in which case the watcher hints from the anchoring's
	// registration height. The watcher lowers either by the
	// deepest re-org the anchoring's threshold admits, so the
	// chain tip before the outpoint's spend was broadcast serves.
	HeightHint uint32
}

// TriggerSet is the non-empty, duplicate-free set of outpoints whose
// spending the watcher observes for an anchoring. Identity of the
// anchoring lives here: any admissible witness must spend the entire
// set (the whole-set rule), so a satisfying spend and a foreign spend
// can never coexist on a single chain. The watcher enforces the rule
// structurally — a transaction spending only part of the set is
// foreign by construction and never reaches the site's predicate —
// so a set must be consumed atomically or not at all; outpoints that
// can legitimately be realized in separate transactions belong to
// separate anchorings.
//
// Beware batching spenders the site does not control: lnd's sweeper
// may split a batch's inputs across separate transactions, realizing
// outpoints independently even when they were offered together — a
// multi-outpoint anchoring then reads as conflicted and abandoned
// though every outpoint was swept as intended. Sites should default
// to one outpoint per anchoring unless they control the spending
// transaction.
//
// Non-empty values in circulation originate from NewTriggerSet and
// are therefore well-formed by provenance. The zero value is the
// empty set, valid only for seed-candidate registrations (see
// RegistrationSpec.SeedCandidate): the seed is the witnessing
// transaction itself, and there is no prior outpoint to watch.
type TriggerSet struct {
	outpoints []TriggerOutPoint
}

// NewTriggerSet builds a trigger set, rejecting empty sets and
// duplicate outpoints.
func NewTriggerSet(points []TriggerOutPoint) (TriggerSet, error) {
	if len(points) == 0 {
		return TriggerSet{}, ErrEmptyTriggerSet
	}

	seen := make(map[wire.OutPoint]struct{}, len(points))
	copied := make([]TriggerOutPoint, len(points))
	for i, p := range points {
		if _, ok := seen[p.OutPoint]; ok {
			return TriggerSet{}, fmt.Errorf("%w: %v",
				ErrDuplicateTrigger, p.OutPoint)
		}
		seen[p.OutPoint] = struct{}{}

		copied[i] = TriggerOutPoint{
			OutPoint:   p.OutPoint,
			PkScript:   append([]byte(nil), p.PkScript...),
			HeightHint: p.HeightHint,
		}
	}

	return TriggerSet{outpoints: copied}, nil
}

// OutPoints returns a copy of the trigger outpoints.
func (t TriggerSet) OutPoints() []TriggerOutPoint {
	out := make([]TriggerOutPoint, len(t.outpoints))
	for i, p := range t.outpoints {
		out[i] = TriggerOutPoint{
			OutPoint:   p.OutPoint,
			PkScript:   append([]byte(nil), p.PkScript...),
			HeightHint: p.HeightHint,
		}
	}

	return out
}

// SpentBy returns the trigger outpoints the given transaction
// spends. The whole-set rule turns on its length: only a transaction
// spending every trigger outpoint can realize the anchoring, while
// one spending any strict subset forecloses it — whatever else the
// transaction spends alongside.
func (t TriggerSet) SpentBy(tx *wire.MsgTx) []wire.OutPoint {
	var spent []wire.OutPoint
	for _, p := range t.outpoints {
		for _, txIn := range tx.TxIn {
			if txIn.PreviousOutPoint == p.OutPoint {
				spent = append(spent, p.OutPoint)
				break
			}
		}
	}

	return spent
}

// Contains reports whether the given outpoint is part of the trigger
// set.
func (t TriggerSet) Contains(op wire.OutPoint) bool {
	for _, p := range t.outpoints {
		if p.OutPoint == op {
			return true
		}
	}

	return false
}

// Len returns the number of trigger outpoints.
func (t TriggerSet) Len() int {
	return len(t.outpoints)
}

// Witness is a transaction located on the chain: the transaction
// itself plus the block hash, height and transaction index of its
// inclusion. A witness for an anchoring is a satisfying spend of its
// trigger set; the same type also locates foreign spends.
//
// The zero value is invalid; values in circulation originate from
// NewWitness (or the phase decoder, which routes through it) and are
// therefore fully located by provenance: a partially-located witness
// is unrepresentable.
type Witness struct {
	txHash    chainhash.Hash
	blockHash chainhash.Hash
	height    uint32
	txIndex   uint32
	tx        *wire.MsgTx
}

// NewWitness builds a witness from a transaction and its complete
// chain location. The transaction is deep-copied.
func NewWitness(tx *wire.MsgTx, blockHash chainhash.Hash, height uint32,
	txIndex uint32) (Witness, error) {

	if tx == nil || height == 0 {
		return Witness{}, ErrIncompleteWitness
	}

	txCopy := tx.Copy()

	return Witness{
		txHash:    txCopy.TxHash(),
		blockHash: blockHash,
		height:    height,
		txIndex:   txIndex,
		tx:        txCopy,
	}, nil
}

// TxHash returns the hash of the located transaction.
func (w Witness) TxHash() chainhash.Hash {
	return w.txHash
}

// BlockHash returns the hash of the block containing the transaction.
func (w Witness) BlockHash() chainhash.Hash {
	return w.blockHash
}

// Height returns the height of the block containing the transaction.
func (w Witness) Height() uint32 {
	return w.height
}

// TxIndex returns the index of the transaction within its block.
func (w Witness) TxIndex() uint32 {
	return w.txIndex
}

// Tx returns a deep copy of the located transaction.
func (w Witness) Tx() *wire.MsgTx {
	return w.tx.Copy()
}

// WitnessContext extracts the given phase's witness candidate from the
// anchoring's Spends, with its block enrichment attached. The witness
// used is the phase's (current location), but the enrichment comes
// from the recorded candidate — the phase carries the witness
// identity, and the candidate carries the block header and merkle
// proof sensing enriched into it.
//
// Every site's Buried and Witnessed handler needs the same
// combination: mint reconfirmation, porter proof rebuilding, receive
// tip patching, supply-commit finalization. The pattern extracts here
// so the four sites don't each maintain their own copy of the same
// enrichment-lookup logic.
//
// Returns an error if the phase is not a witness-bearing phase, if
// the phase's witness is not among the anchoring's candidates, or if
// the matching candidate is missing block enrichment (a wiring
// invariant sensing is expected to have upheld).
func WitnessContext(anchoring *Anchoring,
	phase Phase) (*CandidateSpend, error) {

	var witness Witness
	switch p := phase.(type) {
	case Witnessed:
		witness = p.W

	case Buried:
		witness = p.W

	default:
		return nil, fmt.Errorf("no witness in phase %v", phase)
	}

	for idx := range anchoring.Spends {
		candidate := &anchoring.Spends[idx]
		if candidate.W.TxHash() != witness.TxHash() {
			continue
		}
		if candidate.BlockHeader == nil ||
			candidate.MerkleProof == nil {

			return nil, fmt.Errorf("witness %v lacks block "+
				"enrichment", witness.TxHash())
		}

		// Use the phase's witness location (the current one) with
		// the candidate's enrichment.
		enriched := *candidate
		enriched.W = witness

		return &enriched, nil
	}

	return nil, fmt.Errorf("witness %v not among candidates",
		witness.TxHash())
}

// VerifiedProofContext binds a witness-bearing phase to the block evidence
// sensed with it. The returned sealed value has already proved the witness
// transaction against the header's merkle root and checked that the witness,
// header and merkle proof describe one location.
func VerifiedProofContext(anchoring *Anchoring,
	phase Phase) (proof.VerifiedBlockContext, error) {

	candidate, err := WitnessContext(anchoring, phase)
	if err != nil {
		return nil, err
	}

	blockContext, err := proof.NewVerifiedBlockContext(
		candidate.W.Tx(), *candidate.BlockHeader,
		candidate.W.Height(), *candidate.MerkleProof,
	)
	if err != nil {
		return nil, fmt.Errorf("invalid witness block context: %w", err)
	}
	if blockContext.BlockHash() != candidate.W.BlockHash() {
		return nil, fmt.Errorf("witness block hash %v does not match "+
			"header %v", candidate.W.BlockHash(),
			blockContext.BlockHash())
	}
	if blockContext.TxIndex() != candidate.W.TxIndex() {
		return nil, fmt.Errorf("witness transaction index %d does not "+
			"match merkle proof index %d", candidate.W.TxIndex(),
			blockContext.TxIndex())
	}

	return blockContext, nil
}

// ForeignSpend is an observed foreign spend of a trigger outpoint: the
// spent outpoint plus the located spending transaction.
type ForeignSpend struct {
	// SpentOutPoint is the trigger outpoint the foreign
	// transaction spends.
	SpentOutPoint wire.OutPoint

	// W locates the foreign spending transaction on chain.
	W Witness
}

// VersionedBlob is the envelope in which all site-owned opaque data
// (match data, site payloads, effect payloads) travels and persists.
// The version tags the site's encoding so that a site can decode
// every version it has ever written.
type VersionedBlob struct {
	// Version is the site-owned encoding version of Data.
	Version uint16

	// Data is the opaque payload. The watcher never interprets it.
	Data []byte
}

// RegistrationSpec is the data a site supplies to register an
// anchoring. It contains only data — the no-closures rule is
// structural.
type RegistrationSpec struct {
	// Site is the registering site.
	Site SiteID

	// Triggers is the trigger set; see TriggerSet for the identity
	// semantics it carries.
	Triggers TriggerSet

	// MatchData is handed back to the site's predicate when a
	// candidate spend appears.
	MatchData VersionedBlob

	// Payload carries whatever the site needs to patch, finalize
	// or reverse its speculation. It must identify everything the
	// site keyed to the anchoring.
	Payload VersionedBlob

	// Threshold is the confirmation depth at which this site
	// considers an outcome final (act-confirmed). It must lie
	// within the chain notifier's supported range, 1 to
	// chainntnfs.MaxNumConfs. Zero defers to the watcher's
	// configured default, which carries the daemon's re-org
	// safety policy (--reorgsafedepth). A threshold of one makes
	// the very first confirmation act-final and absorbing — sound
	// only for sites that genuinely want single-confirmation
	// finality.
	Threshold uint32

	// MatchKey is the site's per-registration identity key. Two
	// registrations by the same site with the same MatchKey refer
	// to the same essential fact; the registry enforces this via a
	// unique index and sites use it to look up their own existing
	// anchorings in O(1) via LookupByMatchKey. Sites use the
	// anchor/genesis/commit txid as the key; empty is allowed for
	// tests and legacy rows and disables the uniqueness constraint.
	MatchKey []byte

	// SeedCandidate, when set, is a fully-enriched candidate spend
	// the caller already knows about (e.g. a received proof file's
	// tip anchor tx): the satisfying, not yet act-certified witness
	// at the location the caller's own evidence attests. The
	// registry inserts it at registration, derives the anchoring's
	// phase from it and delivers that phase to the site in the
	// registration transaction, so the anchoring is born on the
	// phase the caller's materialized state already reflects; the
	// sensor then subscribes to the seed's conf events for
	// act-certification and re-org detection, and verifies its
	// location on adoption, downgrading a seed that has gone stale.
	// A seed may accompany a trigger set or stand alone: a
	// registration without triggers watches no prior outpoint, so
	// the seed IS the witnessing transaction and there is nothing
	// for a foreign spender to foreclose against.
	SeedCandidate *CandidateSpend

	// Phase1OnAttach runs the phase-1 write when the registration
	// attaches to an existing anchoring as well. By default an
	// attach skips it: a porter's second form of one transfer must
	// not stake its parcel twice. A site whose phase-1 write stakes
	// state that is this registration's own — a received proof
	// file, which a second output of the same send carries
	// separately — sets it, so the stake and the custody covering it
	// commit together whether the anchoring is new or shared.
	Phase1OnAttach bool
}

// AnchorNeedsProtection reports whether a confirmation is still shallower
// than the site's act threshold at the given best height. Unknown policy or
// location data is treated conservatively: it still needs protection.
func AnchorNeedsProtection(bestHeight, blockHeight, threshold uint32) bool {
	if threshold == 0 || blockHeight == 0 || blockHeight > bestHeight {
		return true
	}

	// Subtract before adding one so heights near MaxUint32 cannot overflow.
	depth := bestHeight - blockHeight + 1

	return depth < threshold
}

// ProtectionFloor is the lowest known block height that still needs
// protection at the given best height: a confirmation at or above it
// satisfies AnchorNeedsProtection and one below it does not. A floor of
// zero means every height does. Unknown heights are outside its scope and
// always need protection.
func ProtectionFloor(bestHeight, threshold uint32) uint32 {
	switch {
	case threshold == 0:
		return 0

	// Nothing at or below the best height is shallower than one block.
	case threshold == 1:
		if bestHeight == ^uint32(0) {
			return bestHeight
		}

		return bestHeight + 1

	// The chain is shorter than the threshold, so every height is young.
	case bestHeight < threshold-2:
		return 0

	// depth < threshold, with depth = bestHeight - height + 1, holds
	// exactly for heights of at least bestHeight - (threshold - 2).
	default:
		return bestHeight - (threshold - 2)
	}
}

// Validate checks the spec's value-level invariants.
func (s *RegistrationSpec) Validate() error {
	if s.Site == "" {
		return errors.New("registration requires a site ID")
	}
	if s.Triggers.Len() == 0 && s.SeedCandidate == nil {
		return ErrEmptyTriggerSet
	}
	if s.Threshold == 0 {
		return errors.New("registration requires a threshold " +
			"of at least one confirmation")
	}
	if s.SeedCandidate != nil {
		if !s.SeedCandidate.OnChain {
			return errors.New("seed candidate must be on-chain")
		}
		if s.SeedCandidate.Verdict != VerdictSatisfies {
			return errors.New("seed candidate must be the " +
				"satisfying witness")
		}
		if s.SeedCandidate.ActCertified {
			return errors.New("seed candidate must not be " +
				"act-certified: certification is the " +
				"notifier's")
		}
		if s.SeedCandidate.BlockHeader == nil {
			return errors.New("seed candidate must carry its " +
				"block header")
		}
		if s.SeedCandidate.MerkleProof == nil {
			return errors.New("seed candidate must carry its " +
				"merkle proof")
		}
	}

	// The notifier rejects deeper subscriptions outright; an
	// anchoring past this bound could never certify, so it is
	// refused at the door rather than left to loop in the sweep.
	if s.Threshold > chainntnfs.MaxNumConfs {
		return fmt.Errorf("threshold %d exceeds the chain "+
			"notifier's maximum of %d confirmations",
			s.Threshold, uint32(chainntnfs.MaxNumConfs))
	}

	// The notifier parses every registered script and refuses
	// nonstandard classes. A trigger it cannot watch would pass
	// registration and then fail sensor adoption on every sweep,
	// leaving the anchoring live but blind; refuse it at the call
	// site instead, where the defect is attributable.
	for _, trigger := range s.Triggers.OutPoints() {
		_, err := txscript.ParsePkScript(trigger.PkScript)
		if err != nil {
			return fmt.Errorf("trigger %v: unwatchable "+
				"pkScript %x: %w", trigger.OutPoint,
				trigger.PkScript, err)
		}
	}

	return nil
}

// Anchoring is one act of staking local state on a future chain
// outcome, made first-class and durable. It is the unit of
// registration, sensing and delivery.
type Anchoring struct {
	// ID is the registry-assigned identifier.
	ID AnchoringID

	// Site is the owning site.
	Site SiteID

	// Triggers is the trigger set.
	Triggers TriggerSet

	// MatchData is the site's opaque predicate input.
	MatchData VersionedBlob

	// Payload is the site's opaque repair/finalize data.
	Payload VersionedBlob

	// MatchKey is the site's per-registration identity key; see
	// RegistrationSpec.MatchKey.
	MatchKey []byte

	// Threshold is the act-confirmation depth for this anchoring.
	Threshold uint32

	// CreatedHeight is the best height at registration time.
	CreatedHeight uint32

	// Phase is the sensed phase: the registry's derived truth.
	Phase Phase

	// DeliveredPhase is the last phase the owning site has durably
	// acknowledged. The site is converged when it equals Phase.
	DeliveredPhase Phase

	// Stuck indicates delivery has failed repeatedly; retries
	// continue at low frequency, and the condition is surfaced.
	Stuck bool

	// StuckReason is the last delivery error, surfaced once the
	// anchoring is flagged stuck. Empty otherwise.
	StuckReason string

	// DeliveryAttempts counts failed delivery attempts since the
	// last successful delivery.
	DeliveryAttempts uint32

	// Spends is the chain view: every candidate spend observed for
	// this anchoring, on-chain or not.
	Spends []CandidateSpend
}
