package tapfreighter

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/lightninglabs/taproot-assets/tapnode"
	"github.com/lightninglabs/taproot-assets/tapreorg"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

// genTxid draws an arbitrary 32-byte txid.
func genTxid(t *rapid.T, label string) chainhash.Hash {
	var h chainhash.Hash
	copy(h[:], rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(t, label))

	return h
}

// recordingPorterLog is an AnchoringLog that records which bodies the
// site handlers drove.
type recordingPorterLog struct {
	confirms    int
	unconfirms  int
	abandonment int

	lastTxid         chainhash.Hash
	lastNote         string
	lastForeclosures []*wire.MsgTx

	notified []proof.Blob
	// locators is what the proof-touching bodies report as written
	// or deleted, and so what the site must hand to the mirror: the
	// rebuilt confirmation carries one local output proof per
	// locator, and the abandonment reports them all deleted.
	locators []proof.Locator
}

// confirmEvent builds a confirmation event whose final proofs carry
// the log's locators, one local output per locator.
func (l *recordingPorterLog) confirmEvent() *AssetConfirmEvent {
	finalProofs := make(
		map[OutputIdentifier]*proof.AnnotatedProof, len(l.locators),
	)
	for idx := range l.locators {
		var key OutputIdentifier
		key[0] = byte(idx + 1)
		finalProofs[key] = &proof.AnnotatedProof{
			Locator: l.locators[idx],
		}
	}

	return &AssetConfirmEvent{FinalProofs: finalProofs}
}

func (l *recordingPorterLog) ApplyPendingParcel(_ context.Context,
	_ *sqlc.Queries, _ *OutboundParcel, _ [32]byte, _ time.Time) error {

	return nil
}

func (l *recordingPorterLog) ApplyAnchorTxConfirm(_ context.Context,
	_ *sqlc.Queries, conf *AssetConfirmEvent,
	_ []*AssetBurn) ([]OutputIdentifier, error) {

	l.confirms++

	// Every rebuilt local output's proof was stored.
	keys := make([]OutputIdentifier, 0, len(conf.FinalProofs))
	for key := range conf.FinalProofs {
		keys = append(keys, key)
	}

	return keys, nil
}

func (l *recordingPorterLog) RestampStoredProofs(_ context.Context,
	_ *sqlc.Queries, _ proof.VerifiedBlockContext) ([]proof.Locator,
	error) {

	return nil, nil
}

func (l *recordingPorterLog) ApplyAnchorTxUnconfirm(_ context.Context,
	_ *sqlc.Queries, anchorTxid chainhash.Hash) error {

	l.unconfirms++
	l.lastTxid = anchorTxid

	return nil
}

func (l *recordingPorterLog) ApplyTransferAbandonment(_ context.Context,
	_ *sqlc.Queries, anchorTxid chainhash.Hash,
	foreclosures []*wire.MsgTx) ([]proof.Locator, error) {

	l.abandonment++
	l.lastTxid = anchorTxid
	l.lastForeclosures = foreclosures

	return l.locators, nil
}

func (l *recordingPorterLog) RebuildAnchorConfirm(_ context.Context,
	_ *sqlc.Queries, anchorTx *wire.MsgTx, _ chainhash.Hash, _, _ uint32,
	_ wire.BlockHeader, _ proof.TxMerkleProof,
	burnNote string) (*AssetConfirmEvent, []*AssetBurn, error) {

	l.lastTxid = anchorTx.TxHash()
	l.lastNote = burnNote

	return l.confirmEvent(), nil, nil
}

func (l *recordingPorterLog) RebuildConfirmEvent(_ context.Context,
	_ *wire.MsgTx, _ chainhash.Hash, _, _ uint32,
	_ wire.BlockHeader, _ proof.TxMerkleProof,
	_ string) (*AssetConfirmEvent, []*AssetBurn, error) {

	return &AssetConfirmEvent{}, nil, nil
}

func (l *recordingPorterLog) NotifyProofs(blobs ...proof.Blob) {
	l.notified = append(l.notified, blobs...)
}

// recordingRegistryTx is a RegistryTx that records enqueued effects.
// porterWitnessAt returns a witness for tx at the given height and index in
// a block whose header commits to it, with the candidate carrying the block
// enrichment the site verifies before repairing proofs.
func porterWitnessAt(t *testing.T, tx *wire.MsgTx, nonce uint32,
	height, txIndex uint32) (tapreorg.Witness, tapreorg.CandidateSpend) {

	t.Helper()

	txs := make([]*wire.MsgTx, int(txIndex)+1)
	for i := range txs {
		filler := wire.NewMsgTx(2)
		filler.LockTime = nonce + uint32(i) + 1
		txs[i] = filler
	}
	txs[txIndex] = tx

	merkleProof, err := proof.NewTxMerkleProof(txs, int(txIndex))
	require.NoError(t, err)
	merkleRoot := tx.TxHash()
	for i := range merkleProof.Nodes {
		var left, right *chainhash.Hash
		if merkleProof.Bits[i] {
			left, right = &merkleRoot, &merkleProof.Nodes[i]
		} else {
			left, right = &merkleProof.Nodes[i], &merkleRoot
		}
		merkleRoot = blockchain.HashMerkleBranches(left, right)
	}

	header := &wire.BlockHeader{
		Version:    2,
		MerkleRoot: merkleRoot,
		Nonce:      nonce,
	}
	w, err := tapreorg.NewWitness(tx, header.BlockHash(), height, txIndex)
	require.NoError(t, err)

	return w, tapreorg.CandidateSpend{
		Verdict:     tapreorg.VerdictSatisfies,
		W:           w,
		OnChain:     true,
		BlockHeader: header,
		MerkleProof: merkleProof,
	}
}

type recordingRegistryTx struct {
	effects []tapreorg.OutboxEffect
}

func (r *recordingRegistryTx) Queries() *sqlc.Queries {
	return nil
}

func (r *recordingRegistryTx) EnqueueEffect(_ context.Context,
	effect tapreorg.OutboxEffect) error {

	r.effects = append(r.effects, effect)

	return nil
}

// mirrorLocator builds a locator the recording logs report as rewritten
// or deleted, and so the locator the site must hand to the mirror.
func mirrorLocator(t *testing.T, anchorTxid chainhash.Hash) proof.Locator {
	t.Helper()

	var assetID asset.ID
	assetID[0] = 0xaa

	return proof.Locator{
		AssetID:   &assetID,
		ScriptKey: *test.RandPubKey(t),
		OutPoint:  &wire.OutPoint{Hash: anchorTxid, Index: 0},
	}
}

// actGated filters the mirror-sync housekeeping out of the recorded
// effects, leaving the act-gated emissions.
func actGated(effects []tapreorg.OutboxEffect) []tapreorg.OutboxEffect {
	var out []tapreorg.OutboxEffect
	for _, effect := range effects {
		if effect.Kind != proof.MirrorSyncEffectKind {
			out = append(out, effect)
		}
	}

	return out
}

// requireMirrorSyncs asserts the recorded mirror-sync effects, in
// order: each is tied to the anchoring, carries the given op, and
// names exactly the given locator.
func requireMirrorSyncs(t *testing.T, effects []tapreorg.OutboxEffect,
	id tapreorg.AnchoringID, loc proof.Locator,
	ops ...proof.MirrorSyncOp) {

	t.Helper()

	var syncs []proof.MirrorSyncPayload
	for _, effect := range effects {
		if effect.Kind != proof.MirrorSyncEffectKind {
			continue
		}
		require.Equal(t, id, effect.Anchoring.UnwrapOr(0))

		payload, err := proof.DecodeMirrorSyncPayload(
			effect.Payload.Version, effect.Payload.Data,
		)
		require.NoError(t, err)
		syncs = append(syncs, payload)
	}

	require.Len(t, syncs, len(ops))
	for i, op := range ops {
		require.Equal(t, op, syncs[i].Op, "sync %d", i)
		require.Len(t, syncs[i].Locators, 1, "sync %d", i)

		got := syncs[i].Locators[0]
		require.Equal(t, loc.AssetID, got.AssetID, "sync %d", i)
		require.Equal(
			t, loc.ScriptKey.SerializeCompressed(),
			got.ScriptKey.SerializeCompressed(), "sync %d", i,
		)
		require.Equal(t, loc.OutPoint, got.OutPoint, "sync %d", i)
	}
}

// TestPorterSiteActGating pins the porter site's act-gating contract:
// the burn supply-commit events — irrevocable assertions to a receiver
// that re-checks nothing — are enqueued by the burial handler and only
// there. Every other handler converges local state without enqueueing
// anything act-gated; the confirmations and the abandonment enqueue
// only the file mirror's catch-up for the proofs they touched.
func TestPorterSiteActGating(t *testing.T) {
	t.Parallel()

	anchorTx := wire.NewMsgTx(2)
	anchorTx.AddTxIn(wire.NewTxIn(&wire.OutPoint{}, nil, nil))
	anchorTx.AddTxOut(wire.NewTxOut(1_000, []byte{0x51}))

	blob := porterBlob{
		AnchorTxid: anchorTx.TxHash(),
		Note:       "burn note",
	}
	payload := encodePorterBlob(blob)

	witness, candidate := porterWitnessAt(t, anchorTx, 1, 700, 1)
	anchoring := &tapreorg.Anchoring{
		ID:      9,
		Site:    PorterSiteID,
		Payload: payload,
		Spends:  []tapreorg.CandidateSpend{candidate},
	}

	loc := mirrorLocator(t, blob.AnchorTxid)
	log := &recordingPorterLog{locators: []proof.Locator{loc}}
	site := &porterSite{porter: NewChainPorter(&ChainPorterConfig{
		AnchoringLog: log,
	})}
	ctx := context.Background()

	// Witnessing converges the confirmation; nothing act-gated is
	// emitted, only the mirror's catch-up for the local output's
	// stored proof.
	tx := &recordingRegistryTx{}
	anchoring.Phase = tapreorg.Witnessed{W: witness}
	require.NoError(t, site.OnWitnessed(ctx, tx, anchoring))
	require.Equal(t, 1, log.confirms)
	require.Equal(t, blob.AnchorTxid, log.lastTxid)
	require.Equal(t, blob.Note, log.lastNote)
	require.Empty(t, actGated(tx.effects))
	requireMirrorSyncs(
		t, tx.effects, anchoring.ID, loc, proof.MirrorSyncRewrite,
	)

	// The soft downgrades emit nothing at all.
	anchoring.Phase = tapreorg.Unwitnessed{}
	require.NoError(t, site.OnUnwitnessed(ctx, tx, anchoring))
	require.Equal(t, 1, log.unconfirms)
	require.Len(t, tx.effects, 1)

	anchoring.Phase = tapreorg.Conflicted{}
	require.NoError(t, site.OnConflicted(ctx, tx, anchoring))
	require.Equal(t, 2, log.unconfirms)
	require.Len(t, tx.effects, 1)

	// Burial re-runs the convergent confirmation (covering
	// coalesced deliveries) and enqueues exactly the burn effect,
	// beside the confirmation's mirror catch-up.
	anchoring.Phase = tapreorg.Buried{W: witness}
	require.NoError(t, site.OnBuried(ctx, tx, anchoring))
	require.Equal(t, 2, log.confirms)
	burns := actGated(tx.effects)
	require.Len(t, burns, 1)
	require.Equal(t, BurnSupplyEventsEffectKind, burns[0].Kind)
	require.Equal(t, anchoring.ID, burns[0].Anchoring.UnwrapOr(0))
	require.Equal(t, payload, burns[0].Payload)
	requireMirrorSyncs(
		t, tx.effects, anchoring.ID, loc,
		proof.MirrorSyncRewrite, proof.MirrorSyncRewrite,
	)

	// Abandonment compensates locally; the burn events never went
	// out, so nothing further act-gated is emitted or retracted,
	// and the mirror sheds the deleted proof. Without a cause there
	// is no foreclosing transaction to hand down.
	anchoring.Phase = tapreorg.Abandoned{}
	require.NoError(t, site.OnAbandoned(ctx, tx, anchoring))
	require.Equal(t, 1, log.abandonment)
	require.Len(t, actGated(tx.effects), 1)
	requireMirrorSyncs(
		t, tx.effects, anchoring.ID, loc,
		proof.MirrorSyncRewrite, proof.MirrorSyncRewrite,
		proof.MirrorSyncDelete,
	)
	require.Empty(t, log.lastForeclosures)

	// A foreign burial names the transaction the chain decided for;
	// the compensation receives it so it can leave that
	// transaction's inputs alone.
	foreignTx := wire.NewMsgTx(2)
	foreignTx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Index: 7}, nil, nil))
	foreignTx.AddTxOut(wire.NewTxOut(500, []byte{0x51, 0xff}))
	foreignWitness, err := tapreorg.NewWitness(
		foreignTx, chainhash.Hash{0xdd}, 701, 2,
	)
	require.NoError(t, err)

	anchoring.Phase = tapreorg.Abandoned{
		Cause: tapreorg.ForeignBurial{
			Spend: tapreorg.ForeignSpend{W: foreignWitness},
		},
	}
	require.NoError(t, site.OnAbandoned(ctx, tx, anchoring))
	require.Equal(t, 2, log.abandonment)
	require.Len(t, log.lastForeclosures, 1)
	require.Equal(
		t, foreignTx.TxHash(), log.lastForeclosures[0].TxHash(),
	)
}

// TestPorterForeclosingTxs pins how the porter site bounds compensation
// on abandonment: the transactions handed down are the cause's witness
// and every other foreign candidate on the dominant chain, once each,
// with off-chain and satisfying candidates left out. A trigger set
// taken by several transactions must be compensated against all of
// them, or the inputs the cause did not consume are restored as if the
// node still held them.
func TestPorterForeclosingTxs(t *testing.T) {
	t.Parallel()

	newTx := func(index uint32) *wire.MsgTx {
		tx := wire.NewMsgTx(2)
		tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Index: index}, nil, nil))
		tx.AddTxOut(wire.NewTxOut(500, []byte{0x51, byte(index)}))

		return tx
	}
	newWitness := func(tx *wire.MsgTx, height uint32) tapreorg.Witness {
		w, err := tapreorg.NewWitness(
			tx, chainhash.Hash{byte(height)}, height, 1,
		)
		require.NoError(t, err)

		return w
	}
	txids := func(txs []*wire.MsgTx) []chainhash.Hash {
		hashes := make([]chainhash.Hash, len(txs))
		for i, tx := range txs {
			hashes[i] = tx.TxHash()
		}

		return hashes
	}

	ours, first, second, gone := newTx(1), newTx(2), newTx(3), newTx(4)
	oursW, firstW := newWitness(ours, 700), newWitness(first, 701)
	anchoring := &tapreorg.Anchoring{
		Spends: []tapreorg.CandidateSpend{{
			Verdict: tapreorg.VerdictSatisfies,
			W:       oursW,
			OnChain: true,
		}, {
			Verdict: tapreorg.VerdictForeign,
			W:       firstW,
			OnChain: true,
		}, {
			Verdict: tapreorg.VerdictForeign,
			W:       newWitness(second, 702),
			OnChain: true,
		}, {
			Verdict: tapreorg.VerdictForeign,
			W:       newWitness(gone, 703),
			OnChain: false,
		}},
	}

	// Not abandoned: nothing to hand down.
	anchoring.Phase = tapreorg.Buried{W: oursW}
	require.Nil(t, foreclosingTxs(anchoring))

	// The cause leads and the other on-chain foreign spend follows;
	// the cause is not repeated for also being among the candidates,
	// and the candidate the chain discarded is left out.
	anchoring.Phase = tapreorg.Abandoned{
		Cause: tapreorg.ForeignBurial{
			Spend: tapreorg.ForeignSpend{W: firstW},
		},
	}
	require.Equal(
		t, []chainhash.Hash{first.TxHash(), second.TxHash()},
		txids(foreclosingTxs(anchoring)),
	)

	// Without a cause the candidates alone bound the reversal.
	anchoring.Phase = tapreorg.Abandoned{}
	require.Equal(
		t, []chainhash.Hash{first.TxHash(), second.TxHash()},
		txids(foreclosingTxs(anchoring)),
	)
}

// TestPorterBlobRoundTrip asserts that every porter blob survives the
// encode/decode round trip, and that the encoding is canonical: the
// decoded value re-encodes to identical bytes.
func TestPorterBlobRoundTrip(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(rt *rapid.T) {
		blob := porterBlob{
			AnchorTxid: genTxid(rt, "txid"),
			Note: string(rapid.SliceOf(rapid.Byte()).Draw(
				rt, "note",
			)),
		}

		encoded := encodePorterBlob(blob)
		decoded, err := decodePorterBlob(encoded)
		require.NoError(rt, err)
		require.Equal(rt, blob, decoded)

		require.Equal(rt, encoded, encodePorterBlob(decoded))
	})
}

// TestPorterBlobDecodeRejects asserts the decoder rejects unknown
// versions and truncated payloads.
func TestPorterBlobDecodeRejects(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(rt *rapid.T) {
		data := rapid.SliceOfN(rapid.Byte(), 0, 64).Draw(rt, "data")

		version := rapid.Uint16().Draw(rt, "version")
		_, err := decodePorterBlob(tapreorg.VersionedBlob{
			Version: version,
			Data:    data,
		})

		switch {
		case version != porterBlobVersion:
			require.ErrorContains(rt, err, "unknown porter "+
				"blob version")

		case len(data) < 32:
			require.ErrorContains(rt, err, "porter blob too "+
				"short")

		default:
			require.NoError(rt, err)
		}
	})
}

// TestLocalProofBlobs pins the subscriber notification set on the
// anchoring path to the legacy one: the final proofs of the outputs
// the confirmation materializes locally — a local script key, a burn
// — plus every passive re-anchor, and nothing for a remote output.
func TestLocalProofBlobs(t *testing.T) {
	t.Parallel()

	anchorTxid := chainhash.Hash{0xaa}
	assetID := asset.ID{0xbb}
	prevID := asset.PrevID{
		OutPoint: wire.OutPoint{Hash: chainhash.Hash{0x01}},
		ID:       assetID,
	}

	localKey := test.RandPubKey(t)
	remoteKey := test.RandPubKey(t)
	burnKey := asset.DeriveBurnKey(prevID)

	output := func(index uint32, key *btcec.PublicKey, local bool,
		witness []asset.Witness) TransferOutput {

		return TransferOutput{
			Anchor: Anchor{
				OutPoint: wire.OutPoint{
					Hash:  anchorTxid,
					Index: index,
				},
			},
			ScriptKey:      asset.NewScriptKey(key),
			ScriptKeyLocal: local,
			Amount:         1,
			WitnessData:    witness,
		}
	}
	parcel := &OutboundParcel{
		Outputs: []TransferOutput{
			output(0, localKey, true, nil),
			output(1, remoteKey, false, nil),
			output(2, burnKey, false, []asset.Witness{{
				PrevID: &prevID,
			}}),
		},
	}

	annotated := func(index uint32, key *btcec.PublicKey,
		blob byte) *proof.AnnotatedProof {

		return &proof.AnnotatedProof{
			Locator: proof.Locator{
				AssetID:   &assetID,
				ScriptKey: *key,
				OutPoint: &wire.OutPoint{
					Hash:  anchorTxid,
					Index: index,
				},
			},
			Blob: proof.Blob{blob},
		}
	}
	conf := &AssetConfirmEvent{
		FinalProofs: map[OutputIdentifier]*proof.AnnotatedProof{
			NewOutputIdentifier(assetID, 0, *localKey): annotated(
				0, localKey, 0x10,
			),
			NewOutputIdentifier(assetID, 1, *remoteKey): annotated(
				1, remoteKey, 0x20,
			),
			NewOutputIdentifier(assetID, 2, *burnKey): annotated(
				2, burnKey, 0x30,
			),
		},
		PassiveAssetProofFiles: map[asset.ID][]*proof.AnnotatedProof{
			{0xcc}: {annotated(3, test.RandPubKey(t), 0x40)},
		},
	}

	require.ElementsMatch(
		t, []proof.Blob{{0x10}, {0x30}, {0x40}},
		localProofBlobs(parcel, conf),
	)
}

// verifyingChainBridge accepts every block header and serves mock chain
// lookups, so proofs verify without a chain backend.
type verifyingChainBridge struct {
	tapnode.ChainBridge
}

func (v *verifyingChainBridge) VerifyBlock(context.Context, wire.BlockHeader,
	uint32) error {

	return nil
}

func (v *verifyingChainBridge) GenFileChainLookup(
	*proof.File) asset.ChainLookup {

	return proof.MockChainLookup
}

func (v *verifyingChainBridge) GenProofChainLookup(
	*proof.Proof) (asset.ChainLookup, error) {

	return proof.MockChainLookup, nil
}

// rebuildingPorterLog is an AnchoringLog whose rebuilt confirmation
// carries the given final proofs.
type rebuildingPorterLog struct {
	AnchoringLog

	finalProofs map[OutputIdentifier]*proof.AnnotatedProof
}

func (r *rebuildingPorterLog) RebuildConfirmEvent(_ context.Context,
	_ *wire.MsgTx, _ chainhash.Hash, _, _ uint32, _ wire.BlockHeader,
	_ proof.TxMerkleProof, _ string) (*AssetConfirmEvent, []*AssetBurn,
	error) {

	return &AssetConfirmEvent{FinalProofs: r.finalProofs}, nil, nil
}

func (r *rebuildingPorterLog) NotifyProofs(...proof.Blob) {}

// TestImportConfirmedProofFilesKeepsVerifiedProofs checks that the final
// proofs the porter keeps for delivery carry the locator metadata that
// verification fills in, when the rebuilt proofs lack it.
func TestImportConfirmedProofFilesKeepsVerifiedProofs(t *testing.T) {
	t.Parallel()

	proofHex, err := os.ReadFile(filepath.Join(
		"..", "proof", "testdata", "proof-file.hex",
	))
	require.NoError(t, err)
	blob, err := hex.DecodeString(strings.TrimSpace(string(proofHex)))
	require.NoError(t, err)

	var file proof.File
	require.NoError(t, file.Decode(bytes.NewReader(blob)))
	last, err := file.LastProof()
	require.NoError(t, err)

	// The rebuilt final proof carries no asset ID.
	assetID := last.Asset.ID()
	scriptKey := *last.Asset.ScriptKey.PubKey
	key := NewOutputIdentifier(
		assetID, last.InclusionProof.OutputIndex, scriptKey,
	)
	rebuilt := &proof.AnnotatedProof{
		Locator: proof.Locator{
			ScriptKey: scriptKey,
		},
		Blob: blob,
	}

	archive := &stubProofArchive{}
	porter := NewChainPorter(&ChainPorterConfig{
		ChainBridge:   &verifyingChainBridge{},
		GroupVerifier: proof.MockGroupVerifier,
		ProofWriter:   archive,
		AnchoringLog: &rebuildingPorterLog{
			finalProofs: map[OutputIdentifier]*proof.AnnotatedProof{
				key: rebuilt,
			},
		},
	})

	_, witness := porterWitnessAt(t, &last.AnchorTx, 1, 100, 0)
	pkg := &sendPackage{OutboundPkg: &OutboundParcel{}}
	require.NoError(t, porter.importConfirmedProofFiles(
		t.Context(), pkg, &witness,
	))
	require.Len(t, archive.imported, 1)

	final, ok := pkg.FinalProofs[key]
	require.True(t, ok)
	require.NotNil(t, final.AssetID)
	require.Equal(t, assetID, *final.AssetID)
}

// TestPorterSiteEvaluateCandidate pins the porter site's verdict:
// exactly the transaction the porter logged satisfies the anchoring,
// any other spender of its inputs — a replacement published elsewhere,
// a conflicting sweep — is foreign, and a match blob the site cannot
// decode is an error rather than a verdict. A transaction spending only
// part of the trigger set never reaches the predicate — the watcher
// judges it foreign by the whole-set rule — so it is not a case here.
func TestPorterSiteEvaluateCandidate(t *testing.T) {
	t.Parallel()

	inputOp := test.RandOp(t)
	anchorTx := wire.NewMsgTx(2)
	anchorTx.AddTxIn(wire.NewTxIn(&inputOp, nil, nil))
	anchorTx.AddTxOut(wire.NewTxOut(1_000, []byte{0x51}))

	// A rival spends the same input to a different output.
	rivalTx := anchorTx.Copy()
	rivalTx.TxOut[0].Value++

	match := encodePorterBlob(porterBlob{
		AnchorTxid: anchorTx.TxHash(),
		Note:       "pinned",
	})

	tests := []struct {
		name    string
		match   tapreorg.VersionedBlob
		spender *wire.MsgTx
		want    tapreorg.Verdict
		wantErr bool
	}{{
		name:    "logged anchor transaction satisfies",
		match:   match,
		spender: anchorTx,
		want:    tapreorg.VerdictSatisfies,
	}, {
		name:    "other spender of the inputs is foreign",
		match:   match,
		spender: rivalTx,
		want:    tapreorg.VerdictForeign,
	}, {
		name: "undecodable match is an error",
		match: tapreorg.VersionedBlob{
			Version: porterBlobVersion,
			Data:    []byte{0x01},
		},
		spender: anchorTx,
		wantErr: true,
	}}

	site := &porterSite{}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			verdict, err := site.EvaluateCandidate(
				tc.match, tc.spender,
			)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, verdict)
		})
	}
}

// TestParcelTriggerScripts pins where a trigger's script comes from.
// The virtual packets' anchor information is used where the packet
// carries it; a packet that omits it — nothing before registration
// requires it of a packet built outside this node — falls back to the
// input's proof file, so no registration carries an empty script for
// the notifier's spend subscription to refuse on every sensing pass.
func TestParcelTriggerScripts(t *testing.T) {
	t.Parallel()

	// The input's proof file anchors it at output 1 of its anchor
	// transaction, which carries the script the fallback recovers.
	proofScript := append(
		[]byte{0x51, 0x20}, bytes.Repeat([]byte{0xaa}, 32)...,
	)
	inputAnchorTx := wire.NewMsgTx(2)
	inputAnchorTx.AddTxIn(wire.NewTxIn(&wire.OutPoint{}, nil, nil))
	inputAnchorTx.AddTxOut(&wire.TxOut{Value: 1_000})
	inputAnchorTx.AddTxOut(&wire.TxOut{
		Value:    1_000,
		PkScript: proofScript,
	})
	inputProof := proof.RandProof(
		t, asset.RandGenesis(t, asset.Normal), test.RandPubKey(t),
		wire.MsgBlock{Transactions: []*wire.MsgTx{inputAnchorTx}},
		0, 1,
	)
	file, err := proof.NewFile(proof.V0, inputProof)
	require.NoError(t, err)
	var fileBuf bytes.Buffer
	require.NoError(t, file.Encode(&fileBuf))

	inputOutPoint := inputProof.OutPoint()
	prevID := asset.PrevID{
		OutPoint: inputOutPoint,
		ID:       inputProof.Asset.ID(),
		ScriptKey: asset.ToSerialized(
			inputProof.Asset.ScriptKey.PubKey,
		),
	}
	porter := NewChainPorter(&ChainPorterConfig{
		ProofReader: &stubProofExporter{blob: fileBuf.Bytes()},
	})
	parcel := &OutboundParcel{
		AnchorTxHeightHint: 100,
		Inputs: []TransferInput{{
			PrevID: prevID,
			Amount: 1,
		}},
	}
	packetScript := append(
		[]byte{0x51, 0x20}, bytes.Repeat([]byte{0xbb}, 32)...,
	)
	ctx := context.Background()

	// The packet's script is used where the packet carries one.
	points, err := porter.parcelTriggerPoints(
		ctx, parcel, map[wire.OutPoint][]byte{
			inputOutPoint: packetScript,
		},
	)
	require.NoError(t, err)
	require.Len(t, points, 1)
	require.Equal(t, inputOutPoint, points[0].OutPoint)
	require.Equal(t, packetScript, points[0].PkScript)

	// An omitted script is recovered from the input's proof.
	points, err = porter.parcelTriggerPoints(
		ctx, parcel, map[wire.OutPoint][]byte{inputOutPoint: nil},
	)
	require.NoError(t, err)
	require.Len(t, points, 1)
	require.Equal(t, proofScript, points[0].PkScript)

	// A proof that anchors the input elsewhere cannot supply it.
	elsewhere := *parcel
	elsewhere.Inputs = []TransferInput{{
		PrevID: asset.PrevID{
			OutPoint:  test.RandOp(t),
			ID:        prevID.ID,
			ScriptKey: prevID.ScriptKey,
		},
		Amount: 1,
	}}
	_, err = porter.parcelTriggerPoints(ctx, &elsewhere, nil)
	require.ErrorContains(t, err, "anchors at")
}
