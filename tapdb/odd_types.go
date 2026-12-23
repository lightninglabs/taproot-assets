package tapdb

import (
	"bytes"
	"context"
	"fmt"

	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/lightningnetwork/lnd/tlv"
)

// A newly recognized odd type must be promoted by a migration before
// normal reads. Decode its raw value into the new field, verify identical
// leaf bytes, then remove it from the opaque stream in the same transaction.
// Never filter known types here: that would silently change the commitment.
func checkOddTypes(records tlv.TypeMap) error {
	for typ, v := range records {
		if typ%2 == 0 {
			return asset.ErrUnknownType{
				UnknownType: typ, ValueBytes: v,
			}
		}
		if asset.KnownAssetLeafTypes.Contains(typ) {
			return fmt.Errorf("asset TLV %d requires "+
				"migration", typ)
		}
	}
	return nil
}

func encodeOddTypes(records tlv.TypeMap) ([]byte, error) {
	if len(records) == 0 {
		return nil, nil
	}
	if err := checkOddTypes(records); err != nil {
		return nil, err
	}
	stream, err := tlv.NewStream(asset.CombineRecords(nil, records)...)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := stream.Encode(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decodeOddTypes reads an opaque stream without registering any known fields.
func decodeOddTypes(raw []byte) (tlv.TypeMap, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	stream, err := tlv.NewStream()
	if err != nil {
		return nil, err
	}
	records, err := stream.DecodeWithParsedTypes(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	if err := checkOddTypes(records); err != nil {
		return nil, err
	}
	return records, nil
}

// recoverOddTypes verifies the tip against both the anchor output and the
// wallet's stored commitment. No chain backend is available during migration.
func recoverOddTypes(row sqlc.FetchOddTypeCandidatesRow) ([]byte, error) {
	p, err := proof.Blob(row.ProofFile).AsSingleProof()
	if err != nil {
		return nil, err
	}
	if p.IsUnknownVersion() {
		return nil, proof.ErrUnknownVersion
	}
	if err := p.Asset.Validate(); err != nil {
		return nil, err
	}
	id := p.Asset.ID()
	key := p.Asset.ScriptKey.PubKey.SerializeCompressed()
	out, err := encodeOutpoint(p.OutPoint())
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(id[:], row.GenesisAssetID) ||
		!bytes.Equal(key, row.TweakedScriptKey) ||
		!bytes.Equal(out, row.Outpoint) {

		return nil, fmt.Errorf("proof locator mismatch")
	}
	if len(p.Asset.UnknownOddTypes) == 0 {
		return nil, nil
	}
	c, err := p.VerifyProofs()
	if err != nil {
		return nil, err
	}
	root := c.TapscriptRoot(nil)
	if !bytes.Equal(root[:], row.TaprootAssetRoot) {
		return nil, fmt.Errorf("managed commitment mismatch")
	}
	return encodeOddTypes(p.Asset.UnknownOddTypes)
}

// backfillOddTypes scans legacy proof files once, including spent assets
// which can become spendable again after a reorganization.
func backfillOddTypes(ctx context.Context, q sqlc.Querier) error {
	var after int64
	for {
		params := sqlc.FetchOddTypeCandidatesParams{
			AfterProofID: after,
			RowLimit:     proofProvenanceBackfillPageSize,
		}
		rows, err := q.FetchOddTypeCandidates(ctx, params)
		if err != nil {
			return fmt.Errorf("fetch odd TLV candidates: %w", err)
		}
		if len(rows) == 0 {
			return nil
		}
		for _, row := range rows {
			after = row.ProofID
			raw, err := recoverOddTypes(row)
			if err != nil {
				log.Warnf("Skipping odd TLV recovery for "+
					"asset %d, proof %d: %v", row.AssetID,
					row.ProofID, err)
				continue
			}
			if len(raw) == 0 {
				continue
			}
			_, err = restoreOddTypes(ctx, q, row.AssetID, raw)
			if err != nil {
				return fmt.Errorf("restore asset %d: %w",
					row.AssetID, err)
			}
		}
	}
}

// restoreOddTypes only fills a missing value on an existing holding.
func restoreOddTypes(ctx context.Context, q UpsertAssetStore, id int64,
	raw []byte) (bool, error) {

	n, err := q.RestoreAssetOddTypes(ctx, sqlc.RestoreAssetOddTypesParams{
		AssetID:         id,
		UnknownOddTypes: raw,
	})
	return n != 0, err
}

// repairReceivedOddTypes repairs a verified duplicate receive skipped by
// migration 78. Look up the verified snapshot independently of the caller's
// locator and refresh the proof mirror only when repairing the row.
func repairReceivedOddTypes(ctx context.Context, q ActiveAssetsStore,
	p *proof.AnnotatedProof) (bool, error) {

	if p.AssetSnapshot == nil || p.Asset == nil ||
		len(p.Asset.UnknownOddTypes) == 0 {

		return false, nil
	}
	id := p.Asset.ID()
	key := p.Asset.ScriptKey.PubKey.SerializeCompressed()
	point, err := encodeOutpoint(p.AssetSnapshot.OutPoint)
	if err != nil {
		return false, err
	}
	ids, err := q.FetchAssetID(ctx, FetchAssetID{
		TweakedScriptKey: key,
		Outpoint:         point,
		GenesisAssetID:   id[:],
	})
	if err != nil {
		return false, err
	}
	if len(ids) != 1 {
		return false, fmt.Errorf("expected one asset at %v",
			p.AssetSnapshot.OutPoint)
	}
	raw, err := encodeOddTypes(p.Asset.UnknownOddTypes)
	if err != nil {
		return false, err
	}
	repaired, err := restoreOddTypes(ctx, q, ids[0], raw)
	if err != nil || !repaired {
		return false, err
	}
	indexed, err := NewIndexedProofFile(p.Blob)
	if err != nil {
		return false, err
	}
	return true, StoreIndexedAssetProof(ctx, q, ids[0], indexed)
}
