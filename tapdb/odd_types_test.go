package tapdb

import (
	"bytes"
	"context"
	"testing"

	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/lightningnetwork/lnd/tlv"
	"github.com/stretchr/testify/require"
)

func TestAssetOddTypes(t *testing.T) {
	ctx := context.Background()
	for _, v := range []asset.Version{asset.V0, asset.V1} {
		store := NewDbHandle(t).AssetStore
		a := randAsset(t, withAssetVersionGen(&v))
		a.UnknownOddTypes = tlv.TypeMap{
			101: {0, 255, 42}, 1001: {}, 99999: {1},
		}
		p := createTestProofWithAnchor(t, a, 0)
		verified, err := proof.VerifyAnnotatedProofsWithVerifier(ctx,
			snapshotVerifier{snapshot: p.AssetSnapshot},
			proof.MockVerifierCtx, p,
		)
		require.NoError(t, err)
		err = store.ImportVerifiedProofs(ctx, false, verified...)
		require.NoError(t, err)
		rows, err := store.FetchAllAssets(ctx, false, false, nil)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		require.Equal(t, a.UnknownOddTypes, rows[0].UnknownOddTypes)
		want, err := a.Leaf()
		require.NoError(t, err)
		got, err := rows[0].Asset.Leaf()
		require.NoError(t, err)
		require.Equal(t, want.NodeHash(), got.NodeHash())
	}
}

func TestOddTypeCodec(t *testing.T) {
	raw, err := encodeOddTypes(nil)
	require.NoError(t, err)
	require.Nil(t, raw)
	raw, err = encodeOddTypes(tlv.TypeMap{103: {}, 101: {0, 255}})
	require.NoError(t, err)
	require.Equal(t, []byte{101, 2, 0, 255, 103, 0}, raw)
	for _, bad := range [][]byte{
		{102, 0}, {101, 1}, {101, 0, 101, 0}, {103, 0, 101, 0},
	} {
		_, err = decodeOddTypes(bad)
		require.Error(t, err)
	}
	_, err = encodeOddTypes(tlv.TypeMap{102: {}})
	require.ErrorAs(t, err, &asset.ErrUnknownType{})
	// Simulate a type that has since become a known field.
	_, err = decodeOddTypes([]byte{byte(asset.LeafLockTime), 1, 1})
	require.ErrorContains(t, err, "requires migration")
	_, err = encodeOddTypes(tlv.TypeMap{asset.LeafLockTime: {1}})
	require.ErrorContains(t, err, "requires migration")
}

// oddProof builds a real inclusion path and matching anchor script.
func oddProof(t *testing.T) (*proof.AnnotatedProof, *proof.Proof) {
	t.Helper()
	a := randAsset(t, withGenesisAsset())
	a.UnknownOddTypes = tlv.TypeMap{101: {0, 1}, 103: {0xff}}
	ann := createTestProofWithAnchor(t, a, 0)
	_, path, err := ann.ScriptRoot.Proof(
		a.TapCommitmentKey(), a.AssetCommitmentKey(),
	)
	require.NoError(t, err)
	p := &proof.Proof{
		Asset: *a, AnchorTx: *ann.AnchorTx,
		InclusionProof: proof.TaprootProof{
			InternalKey:     ann.InternalKey,
			CommitmentProof: &proof.CommitmentProof{Proof: *path},
		},
		UnknownOddTypes: tlv.TypeMap{10001: {42}},
	}
	script, _, err := p.TaprootOutputScript()
	require.NoError(t, err)
	p.AnchorTx.TxOut[0].PkScript = script
	_, err = p.VerifyProofs()
	require.NoError(t, err)
	ann.AssetSnapshot.OutPoint = p.OutPoint()
	ann.Locator.OutPoint = &ann.AssetSnapshot.OutPoint
	ann.Blob, err = proof.EncodeAsProofFile(p)
	require.NoError(t, err)
	return ann, p
}

func TestMigration78OddTypes(t *testing.T) {
	ctx := context.Background()
	db := NewTestDBWithVersion(t, 76)
	_, store := newAssetStoreFromDB(db.BaseDB)
	ann, p := oddProof(t)
	verified, err := proof.VerifyAnnotatedProofsWithVerifier(ctx,
		snapshotVerifier{snapshot: ann.AssetSnapshot},
		proof.MockVerifierCtx, ann)
	require.NoError(t, err)
	seedLegacyAssets(t, db.BaseDB, func() {
		err := store.ImportVerifiedProofs(ctx, false, verified...)
		require.NoError(t, err)
	})
	require.NoError(t, db.ExecuteMigrations(TargetVersion(77)))

	clear := func() {
		_, err := db.ExecContext(ctx,
			"UPDATE assets SET unknown_odd_types = NULL")
		require.NoError(t, err)
	}
	rows, err := db.FetchOddTypeCandidates(ctx,
		sqlc.FetchOddTypeCandidatesParams{RowLimit: 2})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	row := rows[0]
	raw, err := recoverOddTypes(row)
	require.NoError(t, err)
	want, err := encodeOddTypes(p.Asset.UnknownOddTypes)
	require.NoError(t, err)
	require.Equal(t, want, raw)

	// Legacy archives may also contain a single proof.
	single := row
	single.ProofFile, err = p.Bytes()
	require.NoError(t, err)
	raw, err = recoverOddTypes(single)
	require.NoError(t, err)
	require.Equal(t, want, raw)

	changed := func(src []byte) []byte {
		b := bytes.Clone(src)
		b[0] ^= 1
		return b
	}
	type candidate = sqlc.FetchOddTypeCandidatesRow
	for _, mutate := range []func(*candidate){
		func(r *candidate) {
			r.GenesisAssetID = changed(r.GenesisAssetID)
		},
		func(r *candidate) {
			r.TweakedScriptKey = changed(r.TweakedScriptKey)
		},
		func(r *candidate) { r.Outpoint = changed(r.Outpoint) },
		func(r *candidate) {
			r.Outpoint = bytes.Clone(r.Outpoint)
			r.Outpoint[len(r.Outpoint)-1] ^= 1
		},
		func(r *candidate) {
			r.TaprootAssetRoot = changed(r.TaprootAssetRoot)
		},
		func(r *candidate) { r.ProofFile = []byte{1} },
	} {
		bad := row
		mutate(&bad)
		_, err := recoverOddTypes(bad)
		require.Error(t, err)
	}
	// Recompute the file checksum after changing only the committed
	// payload. The locator still matches, but inclusion must fail.
	decoded, err := ann.Blob.AsSingleProof()
	require.NoError(t, err)
	require.Equal(t, p.UnknownOddTypes, decoded.UnknownOddTypes)
	bad := row
	for _, mutate := range []func(tlv.TypeMap){
		func(m tlv.TypeMap) { m[101][0] ^= 1 },
		func(m tlv.TypeMap) { delete(m, 103) },
		func(m tlv.TypeMap) { m[105] = []byte{3} },
	} {
		altered, err := ann.Blob.AsSingleProof()
		require.NoError(t, err)
		mutate(altered.Asset.UnknownOddTypes)
		bad.ProofFile, err = proof.EncodeAsProofFile(altered)
		require.NoError(t, err)
		_, err = recoverOddTypes(bad)
		require.ErrorContains(t, err, "inclusion proof")
	}

	err = db.ExecuteMigrations(TargetLatest, WithProgrammaticMigrations(
		makeProgrammaticMigrations(db, programmaticMigrations, true),
	))
	require.NoError(t, err)
	check := func() {
		assets, err := store.FetchAllAssets(ctx, false, false, nil)
		require.NoError(t, err)
		require.Len(t, assets, 1)
		require.Equal(t, p.Asset.UnknownOddTypes,
			assets[0].UnknownOddTypes)
	}
	check()
	require.NoError(t, backfillOddTypes(ctx, db))
	check()
	clear()
	_, err = db.ExecContext(ctx, "UPDATE asset_proofs SET proof_file = $1",
		bad.ProofFile)
	require.NoError(t, err)
	require.NoError(t, backfillOddTypes(ctx, db))
	var data []byte
	require.NoError(t, db.QueryRowContext(ctx,
		"SELECT unknown_odd_types FROM assets").Scan(&data))
	require.Nil(t, data)
	_, err = store.StoreReceivedProofs(ctx, verified...)
	require.NoError(t, err)
	check()
	clear()
	err = store.ImportVerifiedProofs(ctx, true, verified...)
	require.NoError(t, err)
	check()
}

func TestOddTypesReopen(t *testing.T) {
	ctx := context.Background()
	db := NewTestSqliteDB(t)
	_, store := newAssetStoreFromDB(db.BaseDB)
	ann, p := oddProof(t)
	verified, err := proof.VerifyAnnotatedProofsWithVerifier(ctx,
		snapshotVerifier{snapshot: ann.AssetSnapshot},
		proof.MockVerifierCtx, ann)
	require.NoError(t, err)
	err = store.ImportVerifiedProofs(ctx, false, verified...)
	require.NoError(t, err)
	require.NoError(t, db.DB.Close())
	reopened := NewTestSqliteDbHandleFromPath(t, db.cfg.DatabaseFileName)
	_, store = newAssetStoreFromDB(reopened.BaseDB)
	// Asset listing must not need a proof archive.
	_, err = reopened.ExecContext(ctx, "DELETE FROM asset_proofs")
	require.NoError(t, err)
	rows, err := store.FetchAllAssets(ctx, false, false, nil)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, p.Asset.UnknownOddTypes, rows[0].UnknownOddTypes)
	root, err := commitment.FromAssets(
		&ann.ScriptRoot.Version, rows[0].Asset,
	)
	require.NoError(t, err)
	require.Equal(t, ann.ScriptRoot.TapscriptRoot(nil),
		root.TapscriptRoot(nil))
}
