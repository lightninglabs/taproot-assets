package tapdb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"math/rand"
	"sort"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/davecgh/go-spew/spew"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/lightninglabs/taproot-assets/tapfreighter"
	"github.com/lightninglabs/taproot-assets/tappsbt"
	"github.com/lightninglabs/taproot-assets/tapscript"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/stretchr/testify/require"
)

type assetGenOptions struct {
	version asset.Version

	assetGen asset.Genesis

	customGroup bool

	groupAnchorGen *asset.Genesis

	groupAnchorGenPoint *wire.OutPoint

	noGroupKey bool

	genesisAsset bool

	numWitnesses int

	groupKeyPriv *btcec.PrivateKey

	amt uint64

	genesisPoint wire.OutPoint

	scriptKey asset.ScriptKey
}

func defaultAssetGenOpts(t *testing.T) *assetGenOptions {
	gen := asset.RandGenesis(t, asset.Normal)

	return &assetGenOptions{
		version:      asset.Version(rand.Int31n(2)),
		assetGen:     gen,
		groupKeyPriv: test.RandPrivKey(),
		amt:          uint64(test.RandInt[uint32]()),
		genesisPoint: test.RandOp(t),
		scriptKey: asset.NewScriptKeyBip86(keychain.KeyDescriptor{
			PubKey: test.RandPubKey(t),
			KeyLocator: keychain.KeyLocator{
				Family: test.RandInt[keychain.KeyFamily](),
				Index:  uint32(test.RandInt[int32]()),
			},
		}),
	}
}

type assetGenOpt func(*assetGenOptions)

func withAssetGenAmt(amt uint64) assetGenOpt {
	return func(opt *assetGenOptions) {
		opt.amt = amt
	}
}

func withAssetGenKeyGroup(key *btcec.PrivateKey) assetGenOpt {
	return func(opt *assetGenOptions) {
		opt.customGroup = true
		opt.groupKeyPriv = key
	}
}

func withGroupAnchorGen(g *asset.Genesis) assetGenOpt {
	return func(opt *assetGenOptions) {
		opt.groupAnchorGen = g
	}
}

func withGroupAnchorGenPoint(op wire.OutPoint) assetGenOpt {
	return func(opt *assetGenOptions) {
		opt.groupAnchorGenPoint = &op
	}
}

func withAssetGenPoint(op wire.OutPoint) assetGenOpt {
	return func(opt *assetGenOptions) {
		opt.genesisPoint = op
	}
}

func withAssetGen(g asset.Genesis) assetGenOpt {
	return func(opt *assetGenOptions) {
		opt.assetGen = g
	}
}

func withAssetVersionGen(v *asset.Version) assetGenOpt {
	return func(opt *assetGenOptions) {
		opt.version = *v
	}
}

func withScriptKey(k asset.ScriptKey) assetGenOpt {
	return func(opt *assetGenOptions) {
		opt.scriptKey = k
	}
}

func withNoGroupKey() assetGenOpt {
	return func(opt *assetGenOptions) {
		opt.noGroupKey = true
	}
}

func withGenesisAsset() assetGenOpt {
	return func(opt *assetGenOptions) {
		opt.genesisAsset = true
		opt.noGroupKey = true
	}
}

// withNumWitnesses makes the generated asset carry exactly num non-genesis
// witnesses. The number must be positive: zero keeps the default behavior of
// a randomly chosen witness shape.
func withNumWitnesses(num int) assetGenOpt {
	return func(opt *assetGenOptions) {
		opt.numWitnesses = num
	}
}

func randAsset(t *testing.T, genOpts ...assetGenOpt) *asset.Asset {
	opts := defaultAssetGenOpts(t)
	for _, optFunc := range genOpts {
		optFunc(opts)
	}

	genesis := opts.assetGen
	genesis.FirstPrevOut = opts.genesisPoint

	groupPriv := *opts.groupKeyPriv

	genSigner := asset.NewMockGenesisSigner(&groupPriv)
	genTxBuilder := tapscript.GroupTxBuilder{}

	var (
		groupKeyDesc = keychain.KeyDescriptor{
			PubKey: groupPriv.PubKey(),
		}
		assetGroupKey    *asset.GroupKey
		err              error
		initialGen       = genesis
		protoAsset       *asset.Asset
		lockTime         = uint64(test.RandInt[int32]())
		relativeLockTime = uint64(test.RandInt[int32]())
	)

	protoAsset = asset.NewAssetNoErr(
		t, genesis, opts.amt, lockTime, relativeLockTime,
		opts.scriptKey, nil, asset.WithAssetVersion(opts.version),
	)

	if opts.groupAnchorGen != nil {
		initialGen = *opts.groupAnchorGen
	}
	if opts.groupAnchorGenPoint != nil {
		initialGen.FirstPrevOut = *opts.groupAnchorGenPoint
	}

	groupReq := asset.NewGroupKeyRequestNoErr(
		t, groupKeyDesc, fn.None[asset.ExternalKey](), initialGen,
		protoAsset, nil, fn.None[chainhash.Hash](),
	)
	genTx, err := groupReq.BuildGroupVirtualTx(&genTxBuilder)
	require.NoError(t, err)

	assetGroupKey, err = asset.DeriveGroupKey(
		genSigner, *genTx, *groupReq, nil,
	)

	require.NoError(t, err)

	newAsset := &asset.Asset{
		Version:          opts.version,
		Genesis:          genesis,
		Amount:           opts.amt,
		LockTime:         lockTime,
		RelativeLockTime: relativeLockTime,
		ScriptKey:        opts.scriptKey,
	}

	// Go with an even amount to make the splits always work nicely.
	if newAsset.Amount%2 != 0 {
		newAsset.Amount++
	}

	// 50/50 chance that we'll actually have a group key. Or we'll always
	// use it if a custom group key was specified.
	switch {
	case opts.noGroupKey:
		break

	case opts.customGroup || test.RandInt[int]()%2 == 0:
		// If we're using a group key, we want to leave the asset with
		// the group witness and not a random witness.
		assetWithGroup := asset.NewAssetNoErr(
			t, genesis, newAsset.Amount, newAsset.LockTime,
			newAsset.RelativeLockTime, newAsset.ScriptKey,
			assetGroupKey, asset.WithAssetVersion(opts.version),
		)

		return assetWithGroup
	}

	// For the witnesses, we'll flip a coin: we'll either make a genesis
	// witness, or a set of actual witnesses. A specific number of
	// witnesses can also be requested explicitly.
	var witnesses []asset.Witness
	if opts.numWitnesses == 0 &&
		(opts.genesisAsset || test.RandInt[int]()%2 == 0) {

		witnesses = append(witnesses, asset.Witness{
			PrevID:          &asset.PrevID{},
			TxWitness:       nil,
			SplitCommitment: nil,
		})
	} else {
		numWitness := opts.numWitnesses
		if numWitness == 0 {
			numWitness = test.RandInt[int]() % 10
		}
		if numWitness == 0 {
			numWitness++
		}
		witnesses = make([]asset.Witness, numWitness)
		for i := 0; i < numWitness; i++ {
			scriptKey := asset.NewScriptKeyBip86(
				keychain.KeyDescriptor{
					PubKey: test.RandPubKey(t),
				},
			)
			witnesses[i] = asset.Witness{
				PrevID: &asset.PrevID{
					OutPoint: test.RandOp(t),
					ID:       asset.RandID(t),
					ScriptKey: asset.ToSerialized(
						scriptKey.PubKey,
					),
				},
				TxWitness: test.RandTxWitnesses(t),
				// For simplicity, we just use the base asset
				// itself as the "anchor" asset in the split
				// commitment.
				SplitCommitment: commitment.RandSplitCommit(
					t, *newAsset,
				),
			}
		}
	}

	newAsset.PrevWitnesses = witnesses

	return newAsset
}

func assertAssetEqual(t *testing.T, a, b *asset.Asset) {
	t.Helper()

	if equal := a.DeepEqual(b); !equal {
		// Print a nice diff if the native equality check fails.
		require.Equal(t, b, a)

		// Make sure we fail in any case, even if the above equality
		// check succeeds (which shouldn't be the case).
		t.Fatalf("asset equality failed!")
	}
}

// TestFetchAssetWitnesses tests that the witnesses of multiple assets are
// fetched correctly by the batched witness query, with the per-asset witness
// order preserved.
func TestFetchAssetWitnesses(t *testing.T) {
	t.Parallel()

	var (
		ctxb     = context.Background()
		dbHandle = NewDbHandle(t)
	)

	// We create one genesis asset and two assets with multiple witnesses
	// each, so the batched witness query has to group and order the
	// witnesses of several assets correctly.
	expected := make(map[asset.SerializedKey]*asset.Asset)
	numWitnesses := []int{0, 3, 5}
	for _, num := range numWitnesses {
		opts := []assetGenOpt{withNoGroupKey()}
		if num == 0 {
			opts = append(opts, withGenesisAsset())
		} else {
			opts = append(opts, withNumWitnesses(num))
		}

		testAsset, _ := dbHandle.AddRandomAssetProof(t, opts...)
		require.Len(t, testAsset.PrevWitnesses, max(num, 1))

		key := asset.ToSerialized(testAsset.ScriptKey.PubKey)
		expected[key] = testAsset
	}

	dbAssets, err := dbHandle.AssetStore.FetchAllAssets(
		ctxb, false, false, nil,
	)
	require.NoError(t, err)
	require.Len(t, dbAssets, len(numWitnesses))

	// Every asset read back from disk must match the imported one exactly,
	// including the order of its witnesses.
	for _, dbAsset := range dbAssets {
		key := asset.ToSerialized(dbAsset.ScriptKey.PubKey)
		require.Contains(t, expected, key)
		assertAssetEqual(t, expected[key], dbAsset.Asset)
	}
}

// TestQueryCommitmentsMissingProof tests that querying commitments for an
// asset that has no proof stored on disk reports the missing proof.
func TestQueryCommitmentsMissingProof(t *testing.T) {
	t.Parallel()

	db := NewTestDB(t)
	_, assetsStore := newAssetStoreFromDB(db.BaseDB)

	assetGen := newAssetGenerator(t, 1, 1)
	assetGen.genAssets(t, assetsStore, []assetDesc{{
		assetGen:    assetGen.assetGens[0],
		amt:         10,
		anchorPoint: assetGen.anchorPoints[0],
	}})

	ctx := context.Background()
	constraints := tapfreighter.CommitmentConstraints{
		MinAmt: 1,
	}

	// With the proof present, the asset is listed as an eligible coin.
	coins, err := assetsStore.ListEligibleCoins(ctx, constraints)
	require.NoError(t, err)
	require.Len(t, coins, 1)

	// After removing the proof from disk, the same query must report the
	// missing proof.
	_, err = db.ExecContext(ctx, "DELETE FROM asset_proofs")
	require.NoError(t, err)

	_, err = assetsStore.ListEligibleCoins(ctx, constraints)
	require.ErrorIs(t, err, proof.ErrProofNotFound)
}

// TestQueryCommitmentsSharedAnchor tests querying commitments for multiple
// assets that are anchored at the same outpoint. Only one proof per anchor
// point is read, so which of the assets misses its proof decides whether the
// query still succeeds.
func TestQueryCommitmentsSharedAnchor(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	constraints := tapfreighter.CommitmentConstraints{
		MinAmt: 1,
	}

	// The two assets live at the same anchor point, so they end up in the
	// same Taproot Asset commitment.
	genAssets := func(t *testing.T) (*AssetStore, *BaseDB) {
		db := NewTestDB(t)
		_, assetsStore := newAssetStoreFromDB(db.BaseDB)

		assetGen := newAssetGenerator(t, 2, 1)
		assetGen.genAssets(t, assetsStore, []assetDesc{
			{
				assetGen:    assetGen.assetGens[0],
				amt:         10,
				anchorPoint: assetGen.anchorPoints[0],
				noGroupKey:  true,
			},
			{
				assetGen:    assetGen.assetGens[1],
				amt:         20,
				anchorPoint: assetGen.anchorPoints[0],
				noGroupKey:  true,
			},
		})

		return assetsStore, db.BaseDB
	}

	// Both assets are listed, and each one carries the commitment of the
	// anchor point they share.
	assetsStore, _ := genAssets(t)
	coins, err := assetsStore.ListEligibleCoins(ctx, constraints)
	require.NoError(t, err)
	require.Len(t, coins, 2)

	require.Equal(t, coins[0].AnchorPoint, coins[1].AnchorPoint)
	assertAssetsEqual(t, coins[0].Commitment, coins[1].Commitment)

	// Each asset must also be reachable on its own, with the same
	// commitment as the listing returned.
	for _, coin := range coins {
		commit, err := assetsStore.FetchCommitment(
			ctx, coin.Asset.ID(), coin.AnchorPoint,
			coin.Asset.GroupKey, &coin.Asset.ScriptKey, false,
		)
		require.NoError(t, err)

		assertAssetEqual(t, coin.Asset, commit.Asset)
		assertAssetsEqual(t, coin.Commitment, commit.Commitment)
	}

	// The proof of the anchor point's representative asset, which is the
	// one with the lowest primary key, is the one that gets read. Dropping
	// any other asset's proof leaves the listing working.
	assetsStore, db := genAssets(t)
	_, err = db.ExecContext(
		ctx, "DELETE FROM asset_proofs WHERE asset_id = "+
			"(SELECT MAX(asset_id) FROM asset_proofs)",
	)
	require.NoError(t, err)

	coins, err = assetsStore.ListEligibleCoins(ctx, constraints)
	require.NoError(t, err)
	require.Len(t, coins, 2)

	// Dropping the representative's proof makes the query report the
	// missing proof instead.
	assetsStore, db = genAssets(t)
	_, err = db.ExecContext(
		ctx, "DELETE FROM asset_proofs WHERE asset_id = "+
			"(SELECT MIN(asset_id) FROM asset_proofs)",
	)
	require.NoError(t, err)

	_, err = assetsStore.ListEligibleCoins(ctx, constraints)
	require.ErrorIs(t, err, proof.ErrProofNotFound)
}

// TestImportAssetProof tests that given a valid asset proof (mainly the final
// snapshot information), we're able to properly import all the components on
// disk, then retrieve the asset as if it were ours.
func TestImportAssetProof(t *testing.T) {
	t.Parallel()

	var (
		ctxb = context.Background()

		dbHandle   = NewDbHandle(t)
		assetStore = dbHandle.AssetStore
	)

	// Add a random asset and corresponding proof into the database.
	testAsset, testProof := dbHandle.AddRandomAssetProof(t)
	initialBlob := testProof.Blob

	// We should now be able to retrieve the set of all assets inserted on
	// disk.
	assets, err := assetStore.FetchAllAssets(ctxb, false, false, nil)
	require.NoError(t, err)
	require.Len(t, assets, 1)

	// The DB asset should match the asset we inserted exactly.
	dbAsset := assets[0]

	assertAssetEqual(t, testAsset, dbAsset.Asset)

	// Finally, we'll verify all the anchor information that was inserted
	// on disk.
	require.Equal(t, testProof.AnchorBlockHash, dbAsset.AnchorBlockHash)
	require.Equal(
		t, testProof.AssetSnapshot.OutPoint, dbAsset.AnchorOutpoint,
	)
	require.Equal(t, testProof.AnchorTx.TxHash(), dbAsset.AnchorTx.TxHash())
	require.NotZero(t, dbAsset.AnchorBlockHeight)

	// We should also be able to fetch the proof we just inserted using the
	// script key of the new asset.
	currentBlob, err := assetStore.FetchProof(ctxb, proof.Locator{
		ScriptKey: *testAsset.ScriptKey.PubKey,
	})
	require.NoError(t, err)
	require.Equal(t, initialBlob, currentBlob)

	// We should also be able to fetch the created asset above based on
	// either the asset ID, or key group via the main coin selection
	// routine.
	assetConstraints := tapfreighter.CommitmentConstraints{
		AssetSpecifier: testAsset.Specifier(),
	}
	selectedAssets, err := assetStore.ListEligibleCoins(
		ctxb, assetConstraints,
	)
	require.NoError(t, err)
	require.Len(t, selectedAssets, 1)
	assertAssetEqual(t, testAsset, selectedAssets[0].Asset)

	// We'll now attempt to overwrite the proof with one that has different
	// block information (simulating a re-org).
	var updatedProof proof.Proof
	err = updatedProof.Decode(bytes.NewReader(initialBlob))
	require.NoError(t, err)
	updatedProof.BlockHeader.Nonce++
	updatedBlob, err := updatedProof.Bytes()
	require.NoError(t, err)

	testProof.AnchorBlockHash = chainhash.Hash{12, 34, 56}
	testProof.AnchorBlockHeight = 1234
	testProof.AnchorTxIndex = 5678
	testProof.Blob = updatedBlob
	verified, err := proof.VerifyAnnotatedProofsWithVerifier(
		ctxb, snapshotVerifier{snapshot: testProof.AssetSnapshot},
		proof.MockVerifierCtx, testProof,
	)
	require.NoError(t, err)
	require.NoError(t, assetStore.ImportVerifiedProofs(
		ctxb, true, verified...,
	))

	currentBlob, err = assetStore.FetchProof(ctxb, proof.Locator{
		ScriptKey: *testAsset.ScriptKey.PubKey,
	})
	require.NoError(t, err)
	require.Equal(t, updatedBlob, []byte(currentBlob))

	// Make sure we get the same result if we also query by proof outpoint.
	currentBlob, err = assetStore.FetchProof(ctxb, proof.Locator{
		ScriptKey: *testAsset.ScriptKey.PubKey,
		OutPoint:  &testProof.AssetSnapshot.OutPoint,
	})
	require.NoError(t, err)
	require.Equal(t, updatedBlob, []byte(currentBlob))

	// Make sure the chain TX was updated as well.
	assets, err = assetStore.FetchAllAssets(ctxb, false, false, nil)
	require.NoError(t, err)
	require.Len(t, assets, 1)

	// The DB asset should match the asset we inserted exactly.
	dbAsset = assets[0]

	assertAssetEqual(t, testAsset, dbAsset.Asset)

	// Finally, we'll verify all the anchor information that was inserted
	// on disk.
	require.Equal(t, testProof.AnchorBlockHash, dbAsset.AnchorBlockHash)
	require.Equal(
		t, testProof.AssetSnapshot.OutPoint, dbAsset.AnchorOutpoint,
	)
	require.Equal(t, testProof.AnchorTx.TxHash(), dbAsset.AnchorTx.TxHash())

	// We now add a second proof for the same script key but a different
	// outpoint and expect that to be stored and retrieved correctly.
	oldOutpoint := testProof.AssetSnapshot.OutPoint
	newChainTx := wire.NewMsgTx(2)
	newChainTx.TxIn = []*wire.TxIn{{
		PreviousOutPoint: test.RandOp(t),
	}}
	newChainTx.TxOut = []*wire.TxOut{{
		PkScript: bytes.Repeat([]byte{0x01}, 34),
	}}
	newOutpoint := wire.OutPoint{
		Hash:  newChainTx.TxHash(),
		Index: 0,
	}
	testProof.AssetSnapshot.AnchorTx = newChainTx
	testProof.AssetSnapshot.OutPoint = newOutpoint
	updatedProof.AnchorTx = *newChainTx
	testProof.Blob, err = updatedProof.Bytes()
	require.NoError(t, err)

	verified, err = proof.VerifyAnnotatedProofsWithVerifier(
		ctxb, snapshotVerifier{snapshot: testProof.AssetSnapshot},
		proof.MockVerifierCtx, testProof,
	)
	require.NoError(t, err)
	require.NoError(t, assetStore.ImportVerifiedProofs(
		ctxb, false, verified...,
	))

	// We should still be able to fetch the old proof.
	dbBlob, err := assetStore.FetchProof(ctxb, proof.Locator{
		ScriptKey: *testAsset.ScriptKey.PubKey,
		OutPoint:  &oldOutpoint,
	})
	require.NoError(t, err)
	require.Equal(t, updatedBlob, []byte(dbBlob))

	// But also the new one.
	dbBlob, err = assetStore.FetchProof(ctxb, proof.Locator{
		ScriptKey: *testAsset.ScriptKey.PubKey,
		OutPoint:  &newOutpoint,
	})
	require.NoError(t, err)
	require.EqualValues(t, testProof.Blob, []byte(dbBlob))
}

// TestInternalKeyUpsert tests that if we insert an internal key that's a
// duplicate, it works and we get the primary key of the key that was already
// inserted.
func TestInternalKeyUpsert(t *testing.T) {
	t.Parallel()

	// First, we'll create a new instance of the database.
	_, _, db := newAssetStore(t)

	testKey := test.RandPubKey(t)

	// Now we'll insert two internal keys that are the same. We should get
	// the same response back (the primary key) for both of them.
	ctx := context.Background()
	k1, err := db.UpsertInternalKey(ctx, InternalKey{
		RawKey:    testKey.SerializeCompressed(),
		KeyFamily: 1,
		KeyIndex:  2,
	})
	require.NoError(t, err)

	k2, err := db.UpsertInternalKey(ctx, InternalKey{
		RawKey:    testKey.SerializeCompressed(),
		KeyFamily: 1,
		KeyIndex:  2,
	})
	require.NoError(t, err)

	require.Equal(t, k1, k2)
}

type assetDesc struct {
	assetGen asset.Genesis

	groupAnchorGen *asset.Genesis

	groupAnchorGenPoint *wire.OutPoint

	anchorPoint wire.OutPoint

	keyGroup *btcec.PrivateKey

	noGroupKey bool

	scriptKey *asset.ScriptKey

	amt uint64

	spent bool

	leasedUntil time.Time

	assetVersion *asset.Version
}

type assetGenerator struct {
	assetGens []asset.Genesis

	anchorTxs []*wire.MsgTx

	anchorPoints          []wire.OutPoint
	anchorPointsToTx      map[wire.OutPoint]*wire.MsgTx
	anchorPointsToHeights map[wire.OutPoint]uint32

	groupKeys []*btcec.PrivateKey
}

func newAssetGenerator(t *testing.T,
	numAssetIDs, numGroupKeys int) *assetGenerator {

	anchorTxs := make([]*wire.MsgTx, numAssetIDs)
	for i := 0; i < numAssetIDs; i++ {
		pkScript := bytes.Repeat([]byte{byte(i)}, 34)
		anchorTxs[i] = &wire.MsgTx{
			TxIn: []*wire.TxIn{
				{},
			},
			TxOut: []*wire.TxOut{
				{
					PkScript: pkScript,
					Value:    10 * 8,
				},
			},
		}
	}

	anchorPoints := make([]wire.OutPoint, numAssetIDs)
	anchorPointsToTx := make(map[wire.OutPoint]*wire.MsgTx, numAssetIDs)
	anchorPointsToHeights := make(map[wire.OutPoint]uint32, numAssetIDs)
	for i, tx := range anchorTxs {
		tx := tx

		anchorPoint := wire.OutPoint{
			Hash:  tx.TxHash(),
			Index: 0,
		}

		anchorPoints[i] = anchorPoint
		anchorPointsToTx[anchorPoint] = tx
		anchorPointsToHeights[anchorPoint] = uint32(i + 500)
	}

	assetGens := make([]asset.Genesis, numAssetIDs)
	for i := 0; i < numAssetIDs; i++ {
		assetGens[i] = asset.RandGenesis(t, asset.Normal)
	}

	groupKeys := make([]*btcec.PrivateKey, numGroupKeys)
	for i := 0; i < numGroupKeys; i++ {
		groupKeys[i] = test.RandPrivKey()
	}

	return &assetGenerator{
		groupKeys:             groupKeys,
		assetGens:             assetGens,
		anchorPoints:          anchorPoints,
		anchorPointsToTx:      anchorPointsToTx,
		anchorPointsToHeights: anchorPointsToHeights,
		anchorTxs:             anchorTxs,
	}
}

func (a *assetGenerator) genAssets(t *testing.T, assetStore *AssetStore,
	assetDescs []assetDesc) ([]*asset.Asset, []proof.Proof) {

	ctx := context.Background()

	anchorPointsToAssetCommitments := make(
		map[wire.OutPoint][]*commitment.AssetCommitment,
	)
	newAssets := make([]*asset.Asset, len(assetDescs))
	for idx, desc := range assetDescs {
		desc := desc

		opts := []assetGenOpt{
			withAssetGenAmt(desc.amt),
			withAssetGenPoint(desc.anchorPoint),
			withAssetGen(desc.assetGen),
		}

		if desc.keyGroup != nil {
			opts = append(opts, withAssetGenKeyGroup(desc.keyGroup))
		}
		if desc.noGroupKey {
			opts = append(opts, withNoGroupKey())
		}
		if desc.scriptKey != nil {
			opts = append(opts, withScriptKey(*desc.scriptKey))
		}

		if desc.amt == 0 {
			opts = append(opts, withScriptKey(asset.NUMSScriptKey))
		}
		if desc.groupAnchorGen != nil {
			opts = append(opts, withGroupAnchorGen(
				desc.groupAnchorGen,
			))
		}
		if desc.groupAnchorGenPoint != nil {
			opts = append(opts, withGroupAnchorGenPoint(
				*desc.groupAnchorGenPoint,
			))
		}
		if desc.assetVersion != nil {
			opts = append(opts, withAssetVersionGen(
				desc.assetVersion,
			))
		}
		newAssets[idx] = randAsset(t, opts...)

		// Group assets by anchor point before building tap commitments.
		assetCommitment, err := commitment.NewAssetCommitment(
			newAssets[idx],
		)
		require.NoError(t, err)

		_, ok := anchorPointsToAssetCommitments[desc.anchorPoint]
		if !ok {
			anchorPointsToAssetCommitments[desc.anchorPoint] =
				[]*commitment.AssetCommitment{}
		}

		anchorPointsToAssetCommitments[desc.anchorPoint] = append(
			anchorPointsToAssetCommitments[desc.anchorPoint],
			assetCommitment,
		)
	}

	anchorPointsToTapCommitments := make(
		map[wire.OutPoint]*commitment.TapCommitment,
	)

	for anchorPoint, commitments := range anchorPointsToAssetCommitments {
		tapCommitment, err := commitment.NewTapCommitment(
			nil, commitments...,
		)
		require.NoError(t, err)

		anchorPointsToTapCommitments[anchorPoint] = tapCommitment
	}

	assetProofs := make([]proof.Proof, len(newAssets))
	for i, newAsset := range newAssets {
		desc := assetDescs[i]
		anchorPoint := a.anchorPointsToTx[desc.anchorPoint]
		height := a.anchorPointsToHeights[desc.anchorPoint]
		tapCommitment := anchorPointsToTapCommitments[desc.anchorPoint]

		// Encode a minimal proof so we have a valid proof blob to
		// store.
		assetProof := proof.Proof{}
		assetProof.AnchorTx = *anchorPoint
		assetProof.BlockHeight = height

		txMerkleProof, err := proof.NewTxMerkleProof(
			[]*wire.MsgTx{anchorPoint}, 0,
		)
		require.NoError(t, err)

		assetProof.TxMerkleProof = *txMerkleProof
		assetProof.Asset = *newAsset
		assetProof.InclusionProof = proof.TaprootProof{
			OutputIndex: 0,
			InternalKey: test.RandPubKey(t),
		}
		assetProofs[i] = assetProof

		proofBlob, err := proof.EncodeAsProofFile(&assetProof)
		require.NoError(t, err)

		err = assetStore.importAssetFromProof(
			ctx, assetStore.db, &proof.AnnotatedProof{
				AssetSnapshot: &proof.AssetSnapshot{
					AnchorTx:          anchorPoint,
					InternalKey:       test.RandPubKey(t),
					Asset:             newAsset,
					ScriptRoot:        tapCommitment,
					AnchorBlockHeight: height,
				},
				Blob: proofBlob,
			},
		)
		require.NoError(t, err)

		if desc.spent {
			opBytes, err := encodeOutpoint(desc.anchorPoint)
			require.NoError(t, err)

			var (
				scriptKey = newAsset.ScriptKey.PubKey
				id        = newAsset.ID()
			)
			params := SetAssetSpentParams{
				ScriptKey:   scriptKey.SerializeCompressed(),
				GenAssetID:  id[:],
				AnchorPoint: opBytes,
			}
			_, err = assetStore.db.SetAssetSpent(ctx, params)
			require.NoError(t, err)
		}

		if !desc.leasedUntil.IsZero() {
			owner := newAsset.ID()
			err = assetStore.LeaseCoins(
				ctx, owner, desc.leasedUntil, desc.anchorPoint,
			)
			require.NoError(t, err)
		}
	}

	return newAssets, assetProofs
}

func (a *assetGenerator) assetSpecifierAssetID(i int,
	op wire.OutPoint) asset.Specifier {

	gen := a.assetGens[i]
	gen.FirstPrevOut = op

	id := gen.ID()

	return asset.NewSpecifierFromId(id)
}

func (a *assetGenerator) assetSpecifierGroupKey(i int,
	op wire.OutPoint) asset.Specifier {

	gen := a.assetGens[i]
	gen.FirstPrevOut = op
	genTweak := gen.ID()

	groupPriv := *a.groupKeys[i]

	internalPriv := input.TweakPrivKey(&groupPriv, genTweak[:])
	tweakedPriv := txscript.TweakTaprootPrivKey(*internalPriv, nil)
	groupPubKey := tweakedPriv.PubKey()

	return asset.NewSpecifierFromGroupKey(*groupPubKey)
}

type filterOpt func(f *AssetQueryFilters)

func filterSpecifier(s asset.Specifier) filterOpt {
	return func(f *AssetQueryFilters) {
		f.AssetSpecifier = s
	}
}

func filterMinAmt(amt uint64) filterOpt {
	return func(f *AssetQueryFilters) {
		f.MinAmt = amt
	}
}

func filterMaxAmt(amt uint64) filterOpt {
	return func(f *AssetQueryFilters) {
		f.MaxAmt = amt
	}
}

func filterDistinctSpecifier() filterOpt {
	return func(f *AssetQueryFilters) {
		f.DistinctSpecifier = true
	}
}

func filterAnchorHeight(height int32) filterOpt {
	return func(f *AssetQueryFilters) {
		f.MinAnchorHeight = height
	}
}

func filterAnchorPoint(point *wire.OutPoint) filterOpt {
	return func(f *AssetQueryFilters) {
		f.AnchorPoint = point
	}
}

func filterScriptKey(key *asset.ScriptKey) filterOpt {
	return func(f *AssetQueryFilters) {
		f.ScriptKey = key
	}
}

func filterScriptKeyType(keyType asset.ScriptKeyType) filterOpt {
	return func(f *AssetQueryFilters) {
		f.ScriptKeyType = fn.Some(keyType)
	}
}

// TestFetchAllAssets tests that the different AssetQueryFilters work as
// expected.
func TestFetchAllAssets(t *testing.T) {
	t.Parallel()

	const (
		numAssetIDs  = 12
		numGroupKeys = 2
	)

	internalKey := test.RandPubKey(t)
	tweak := test.RandBytes(32)
	scriptPubKey := txscript.ComputeTaprootOutputKey(internalKey, tweak)

	scriptKeyWithScript := &asset.ScriptKey{
		PubKey: scriptPubKey,
		TweakedScriptKey: &asset.TweakedScriptKey{
			RawKey: keychain.KeyDescriptor{
				PubKey: internalKey,
			},
			Tweak: tweak,
		},
	}

	ctx := context.Background()
	assetGen := newAssetGenerator(t, numAssetIDs, numGroupKeys)
	availableAssets := []assetDesc{{
		assetGen:    assetGen.assetGens[0],
		anchorPoint: assetGen.anchorPoints[0],
		amt:         5,
	}, {
		assetGen:    assetGen.assetGens[1],
		anchorPoint: assetGen.anchorPoints[0],
		amt:         1,
	}, {
		assetGen:    assetGen.assetGens[2],
		anchorPoint: assetGen.anchorPoints[0],
		amt:         34,
		scriptKey:   scriptKeyWithScript,
	}, {
		assetGen:    assetGen.assetGens[3],
		anchorPoint: assetGen.anchorPoints[1],
		amt:         99,
		spent:       true,
	}, {
		assetGen:    assetGen.assetGens[4],
		anchorPoint: assetGen.anchorPoints[1],
		amt:         12,
	}, {
		assetGen:    assetGen.assetGens[5],
		anchorPoint: assetGen.anchorPoints[2],
		amt:         666,
		spent:       true,
	}, {
		assetGen:    assetGen.assetGens[6],
		anchorPoint: assetGen.anchorPoints[3],
		amt:         22,
		leasedUntil: time.Now().Add(time.Hour),
	}, {
		assetGen:    assetGen.assetGens[7],
		anchorPoint: assetGen.anchorPoints[3],
		amt:         666,
		spent:       true,
	}, {
		assetGen:    assetGen.assetGens[8],
		anchorPoint: assetGen.anchorPoints[4],
		amt:         34,
		leasedUntil: time.Now().Add(time.Hour),
	}, {
		assetGen:    assetGen.assetGens[9],
		anchorPoint: assetGen.anchorPoints[4],
		amt:         777,
		scriptKey:   scriptKeyWithScript,
	}, {
		assetGen:    assetGen.assetGens[10],
		anchorPoint: assetGen.anchorPoints[10],
		amt:         10,
		keyGroup:    assetGen.groupKeys[0],
	}, {
		assetGen:            assetGen.assetGens[11],
		anchorPoint:         assetGen.anchorPoints[11],
		amt:                 8,
		groupAnchorGen:      &assetGen.assetGens[10],
		groupAnchorGenPoint: &assetGen.anchorPoints[10],
		keyGroup:            assetGen.groupKeys[0],
	}}
	makeFilter := func(opts ...filterOpt) *AssetQueryFilters {
		var filter AssetQueryFilters
		for _, opt := range opts {
			opt(&filter)
		}

		return &filter
	}

	// First, we'll create a new assets store and then insert the set of
	// assets described by the asset descriptions.
	_, assetsStore, _ := newAssetStore(t)
	genAssets, _ := assetGen.genAssets(t, assetsStore, availableAssets)
	numGenAssets := len(genAssets)
	lastAsset := genAssets[numGenAssets-1]

	testCases := []struct {
		name          string
		includeSpent  bool
		includeLeased bool
		filter        *AssetQueryFilters
		numAssets     int
		err           error
	}{{
		name:      "no constraints",
		numAssets: 6,
	}, {
		name:          "no constraints, include leased",
		includeLeased: true,
		numAssets:     9,
	}, {
		name:         "no constraints, include spent",
		includeSpent: true,
		numAssets:    8,
	}, {
		name:          "no constraints, include leased, include spent",
		includeLeased: true,
		includeSpent:  true,
		numAssets:     12,
	}, {
		name: "min amount",
		filter: makeFilter(
			filterMinAmt(12),
		),
		numAssets: 2,
	}, {
		name: "min amount, include spent",
		filter: makeFilter(
			filterMinAmt(12),
		),
		includeSpent: true,
		numAssets:    4,
	}, {
		name: "min amount, include leased",
		filter: makeFilter(
			filterMinAmt(12),
		),
		includeLeased: true,
		numAssets:     5,
	}, {
		name: "min amount, include leased, include spent",
		filter: makeFilter(
			filterMinAmt(12),
		),
		includeLeased: true,
		includeSpent:  true,
		numAssets:     8,
	}, {
		name: "max amount",
		filter: makeFilter(
			filterMaxAmt(100),
		),
		numAssets: 6,
	}, {
		name: "max amount, include spent",
		filter: makeFilter(
			filterMaxAmt(100),
		),
		includeSpent: true,
		numAssets:    7,
	}, {
		name: "max amount, include leased",
		filter: makeFilter(
			filterMaxAmt(100),
		),
		includeLeased: true,
		numAssets:     8,
	}, {
		name: "max amount, include leased, include spent",
		filter: makeFilter(
			filterMaxAmt(100),
		),
		includeLeased: true,
		includeSpent:  true,
		numAssets:     9,
	}, {
		name: "default min height, include spent",
		filter: makeFilter(
			filterAnchorHeight(500),
		),
		includeSpent: true,
		numAssets:    8,
	}, {
		name: "specific height",
		filter: makeFilter(
			filterAnchorHeight(512),
		),
		numAssets: 0,
	}, {
		name: "specific height, include spent",
		filter: makeFilter(
			filterAnchorHeight(502),
		),
		includeSpent: true,
		numAssets:    3,
	}, {
		name: "script key with tapscript",
		filter: makeFilter(
			filterMinAmt(100),
			filterScriptKeyType(asset.ScriptKeyBip86),
		),
		numAssets: 0,
	}, {
		name: "query by script key",
		filter: makeFilter(
			filterScriptKey(scriptKeyWithScript),
		),
		numAssets: 1,
	}, {
		name: "query by script key, include leased",
		filter: makeFilter(
			filterScriptKey(scriptKeyWithScript),
		),
		includeLeased: true,
		numAssets:     2,
	}, {
		name: "query by group key only",
		filter: makeFilter(
			filterSpecifier(asset.NewSpecifierFromGroupKey(
				lastAsset.GroupKey.GroupPubKey,
			)),
		),
		numAssets: 2,
	}, {
		name: "query by group key and asset ID",
		filter: makeFilter(
			filterSpecifier(asset.NewSpecifierOptionalGroupPubKey(
				lastAsset.ID(), &lastAsset.GroupKey.GroupPubKey,
			)),
		),
		numAssets: 1,
	}, {
		name: "query by group key and asset ID but distinct",
		filter: makeFilter(
			filterSpecifier(asset.NewSpecifierOptionalGroupPubKey(
				lastAsset.ID(), &lastAsset.GroupKey.GroupPubKey,
			)), filterDistinctSpecifier(),
		),
		numAssets: 2,
	}, {
		name: "query by anchor point",
		filter: makeFilter(
			filterAnchorPoint(&assetGen.anchorPoints[0]),
		),
		numAssets: 3,
	}}

	for _, tc := range testCases {
		tc := tc

		t.Run(tc.name, func(t *testing.T) {
			// With the assets inserted, we'll now attempt to query
			// for the set of matching assets based on the filter.
			selectedAssets, err := assetsStore.FetchAllAssets(
				ctx, tc.includeSpent, tc.includeLeased,
				tc.filter,
			)
			require.ErrorIs(t, tc.err, err)

			require.Len(t, selectedAssets, tc.numAssets)
		})
	}
}

// TestFetchAllAssetsPagination tests that pagination (offset, limit, sort
// direction) works correctly when fetching assets.
func TestFetchAllAssetsPagination(t *testing.T) {
	t.Parallel()

	const numAssetIDs = 6

	ctx := context.Background()
	assetGen := newAssetGenerator(t, numAssetIDs, 0)

	// Create 6 simple unspent assets, each on its own anchor point.
	descs := make([]assetDesc, numAssetIDs)
	for i := 0; i < numAssetIDs; i++ {
		descs[i] = assetDesc{
			assetGen:    assetGen.assetGens[i],
			anchorPoint: assetGen.anchorPoints[i],
			amt:         uint64((i + 1) * 10),
		}
	}

	_, assetsStore, _ := newAssetStore(t)
	assetGen.genAssets(t, assetsStore, descs)

	makeFilter := func(opts ...filterOpt) *AssetQueryFilters {
		var filter AssetQueryFilters
		for _, opt := range opts {
			opt(&filter)
		}
		return &filter
	}

	filterLimit := func(l int32) filterOpt {
		return func(f *AssetQueryFilters) {
			f.Limit = l
		}
	}
	filterOffset := func(o int32) filterOpt {
		return func(f *AssetQueryFilters) {
			f.Offset = o
		}
	}
	filterDirection := func(d SortDirection) filterOpt {
		return func(f *AssetQueryFilters) {
			f.SortDirection = fn.Some(d)
		}
	}

	// Fetch all assets with a high limit to determine the full set
	// and the natural ascending order of primary keys.
	allAssets, err := assetsStore.FetchAllAssets(
		ctx, false, false, makeFilter(
			filterLimit(int32(numAssetIDs*2)),
		),
	)
	require.NoError(t, err)
	require.Len(t, allAssets, numAssetIDs)

	t.Run("limit", func(t *testing.T) {
		assets, err := assetsStore.FetchAllAssets(
			ctx, false, false, makeFilter(filterLimit(3)),
		)
		require.NoError(t, err)
		require.Len(t, assets, 3)

		// Should be the first 3 in ascending order.
		for i := 0; i < 3; i++ {
			require.Equal(
				t, allAssets[i].ScriptKey,
				assets[i].ScriptKey,
			)
		}
	})

	t.Run("offset and limit", func(t *testing.T) {
		assets, err := assetsStore.FetchAllAssets(
			ctx, false, false, makeFilter(
				filterOffset(2), filterLimit(2),
			),
		)
		require.NoError(t, err)
		require.Len(t, assets, 2)

		// Should match allAssets[2] and allAssets[3].
		for i := 0; i < 2; i++ {
			require.Equal(
				t, allAssets[2+i].ScriptKey,
				assets[i].ScriptKey,
			)
		}
	})

	t.Run("descending", func(t *testing.T) {
		assets, err := assetsStore.FetchAllAssets(
			ctx, false, false, makeFilter(
				filterLimit(int32(numAssetIDs*2)),
				filterDirection(SortDescending),
			),
		)
		require.NoError(t, err)
		require.Len(t, assets, numAssetIDs)

		// Should be the reverse of allAssets.
		for i := 0; i < numAssetIDs; i++ {
			require.Equal(
				t,
				allAssets[numAssetIDs-1-i].ScriptKey,
				assets[i].ScriptKey,
			)
		}
	})

	t.Run("paginate all in pages of 2", func(t *testing.T) {
		var collected []*asset.ChainAsset
		for offset := int32(0); ; offset += 2 {
			page, err := assetsStore.FetchAllAssets(
				ctx, false, false, makeFilter(
					filterOffset(offset),
					filterLimit(2),
				),
			)
			require.NoError(t, err)

			collected = append(collected, page...)
			if len(page) < 2 {
				break
			}
		}
		require.Len(t, collected, numAssetIDs)

		for i := 0; i < numAssetIDs; i++ {
			require.Equal(
				t, allAssets[i].ScriptKey,
				collected[i].ScriptKey,
			)
		}
	})

	t.Run("offset beyond total", func(t *testing.T) {
		assets, err := assetsStore.FetchAllAssets(
			ctx, false, false, makeFilter(
				filterOffset(100),
				filterLimit(10),
			),
		)
		require.NoError(t, err)
		require.Len(t, assets, 0)
	})

	t.Run("default limit when zero", func(t *testing.T) {
		// With limit=0 the store defaults to math.MaxInt32,
		// so all assets should be returned.
		assets, err := assetsStore.FetchAllAssets(
			ctx, false, false, makeFilter(),
		)
		require.NoError(t, err)
		require.Len(t, assets, numAssetIDs)
	})
}

// TestFetchProof tests that proofs can be fetched for different assets.
func TestFetchProof(t *testing.T) {
	t.Parallel()

	const (
		numAssetIDs  = 10
		numGroupKeys = 2
	)

	assetGen := newAssetGenerator(t, numAssetIDs, numGroupKeys)
	scriptKey := asset.RandScriptKey(t)
	anchorPoint1 := assetGen.anchorPoints[0]
	anchorPoint2 := assetGen.anchorPoints[1]

	ctx := context.Background()
	availableAssets := []assetDesc{{
		assetGen:    assetGen.assetGens[0],
		anchorPoint: anchorPoint1,
		amt:         777,
		scriptKey:   &scriptKey,
	}, {
		assetGen:    assetGen.assetGens[8],
		anchorPoint: anchorPoint2,
		amt:         10,
		keyGroup:    assetGen.groupKeys[0],
		scriptKey:   &scriptKey,
	}, {
		assetGen:            assetGen.assetGens[9],
		anchorPoint:         anchorPoint2,
		amt:                 8,
		groupAnchorGen:      &assetGen.assetGens[8],
		groupAnchorGenPoint: &anchorPoint2,
		keyGroup:            assetGen.groupKeys[0],
		scriptKey:           &scriptKey,
	}}

	// First, we'll create a new assets store and then insert the set of
	// assets described by the asset descriptions.
	_, assetsStore, _ := newAssetStore(t)
	genAssets, genProofs := assetGen.genAssets(
		t, assetsStore, availableAssets,
	)

	testCases := []struct {
		name          string
		locator       proof.Locator
		expectProofID int
		err           error
	}{{
		name: "script key only",
		locator: proof.Locator{
			ScriptKey: *scriptKey.PubKey,
		},
		err: proof.ErrMultipleProofs,
	}, {
		name: "script key and anchor point",
		locator: proof.Locator{
			ScriptKey: *scriptKey.PubKey,
			OutPoint:  &anchorPoint2,
		},
		err: proof.ErrMultipleProofs,
	}, {
		name: "script key, anchor point and group key",
		locator: proof.Locator{
			ScriptKey: *scriptKey.PubKey,
			OutPoint:  &anchorPoint2,
			GroupKey:  &genAssets[1].GroupKey.GroupPubKey,
		},
		err: proof.ErrMultipleProofs,
	}, {
		name: "script key, anchor point and asset ID",
		locator: proof.Locator{
			ScriptKey: *scriptKey.PubKey,
			OutPoint:  &anchorPoint2,
			AssetID:   fn.Ptr(genAssets[1].ID()),
		},
		expectProofID: 1,
	}, {
		name: "script key, anchor point, group key and asset ID",
		locator: proof.Locator{
			ScriptKey: *scriptKey.PubKey,
			OutPoint:  &anchorPoint2,
			GroupKey:  &genAssets[1].GroupKey.GroupPubKey,
			AssetID:   fn.Ptr(genAssets[2].ID()),
		},
		expectProofID: 2,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			blob, err := assetsStore.FetchProof(
				ctx, tc.locator,
			)
			if tc.err != nil {
				require.ErrorIs(t, tc.err, err)

				return
			}

			require.NoError(t, err)

			expectedFile, err := proof.NewFile(
				proof.V0, genProofs[tc.expectProofID],
			)
			require.NoError(t, err)

			var expectedBuf bytes.Buffer
			err = expectedFile.Encode(&expectedBuf)
			require.NoError(t, err)

			require.Equal(t, expectedBuf.Bytes(), []byte(blob))
		})
	}
}

// TestUTXOLeases tests that we're able to properly lease UTXOs in the DB,
// update and then remove them again.
func TestUTXOLeases(t *testing.T) {
	t.Parallel()

	_, assetsStore, _ := newAssetStore(t)
	ctx := context.Background()

	// First, we'll generate 3 assets, two of them sharing the same anchor
	// transaction, but all having distinct asset IDs.
	const numAssets = 3
	assetGen := newAssetGenerator(t, numAssets, 3)
	assetGen.genAssets(t, assetsStore, []assetDesc{
		{
			assetGen:    assetGen.assetGens[0],
			anchorPoint: assetGen.anchorPoints[0],

			amt: 16,
		},
		{
			assetGen:    assetGen.assetGens[1],
			anchorPoint: assetGen.anchorPoints[0],

			amt: 10,
		},
		{
			assetGen:    assetGen.assetGens[2],
			anchorPoint: assetGen.anchorPoints[1],

			amt: 6,
		},
	})

	// At first, none of the assets should be leased.
	selectedAssets, err := assetsStore.FetchAllAssets(
		ctx, false, false, nil,
	)
	require.NoError(t, err)
	require.Len(t, selectedAssets, numAssets)

	// Now we lease the first asset for 1 hour. This will cause the second
	// one also to be leased, since it's on the same anchor transaction.
	leaseOwner := fn.ToArray[[32]byte](test.RandBytes(32))
	leaseExpiry := time.Now().Add(time.Hour)
	err = assetsStore.LeaseCoins(
		ctx, leaseOwner, leaseExpiry, assetGen.anchorPoints[0],
	)
	require.NoError(t, err)

	// Only one asset should be returned that is not leased.
	selectedAssets, err = assetsStore.FetchAllAssets(
		ctx, false, false, nil,
	)
	require.NoError(t, err)
	require.Len(t, selectedAssets, 1)

	// Let's now update the lease.
	leaseExpiry = time.Now().Add(2 * time.Hour)
	err = assetsStore.LeaseCoins(
		ctx, leaseOwner, leaseExpiry, assetGen.anchorPoints[0],
	)
	require.NoError(t, err)

	// Fetch all assets, including the leased ones, and make sure the leased
	// ones have the updated lease time.
	selectedAssets, err = assetsStore.FetchAllAssets(
		ctx, false, true, nil,
	)
	require.NoError(t, err)
	require.Len(t, selectedAssets, numAssets)

	for idx := range selectedAssets {
		a := selectedAssets[idx]
		if a.AnchorOutpoint == assetGen.anchorPoints[0] {
			require.NotNil(t, a.AnchorLeaseExpiry)
			require.Equal(
				t, leaseExpiry.Unix(),
				a.AnchorLeaseExpiry.Unix(),
			)
			require.Equal(t, leaseOwner, a.AnchorLeaseOwner)
		}
	}

	// Update the lease again, but into the past, so that it should be
	// removed upon cleanup.
	leaseExpiry = time.Now().Add(-time.Hour)
	err = assetsStore.LeaseCoins(
		ctx, leaseOwner, leaseExpiry, assetGen.anchorPoints[0],
	)
	require.NoError(t, err)

	// Trigger the cleanup now.
	err = assetsStore.DeleteExpiredLeases(ctx)
	require.NoError(t, err)

	// All assets should be returned again as non-leased.
	selectedAssets, err = assetsStore.FetchAllAssets(
		ctx, false, false, nil,
	)
	require.NoError(t, err)
	require.Len(t, selectedAssets, numAssets)

	for idx := range selectedAssets {
		a := selectedAssets[idx]
		if a.AnchorOutpoint == assetGen.anchorPoints[0] {
			require.Nil(t, a.AnchorLeaseExpiry)
			require.Equal(t, [32]byte{}, a.AnchorLeaseOwner)
		}
	}
}

// TestSelectCommitment tests that the coin selection logic can properly select
// assets from a canned set that meet the specified set of constraints.
func TestSelectCommitment(t *testing.T) {
	t.Parallel()

	const (
		numAssetIDs  = 10
		numGroupKeys = 2
	)

	assetGen := newAssetGenerator(t, numAssetIDs, numGroupKeys)
	inOneHour := time.Now().Add(time.Hour)

	testCases := []struct {
		name string

		assets []assetDesc

		constraints tapfreighter.CommitmentConstraints

		numAssets int
		sum       int64

		err error
	}{
		// Only one asset that matches the constraints, should be the
		// only one returned.
		{
			name: "single asset exact match",
			assets: []assetDesc{
				{
					assetGen: assetGen.assetGens[0],
					amt:      6,

					anchorPoint: assetGen.anchorPoints[0],
				},
			},
			constraints: tapfreighter.CommitmentConstraints{
				AssetSpecifier: assetGen.assetSpecifierAssetID(
					0, assetGen.anchorPoints[0],
				),
				MinAmt: 2,
			},
			numAssets: 1,
			sum:       6,
		},

		// Asset matches all the params, but too small of a UTXO.  only
		// one returned.
		{
			name: "single asset no match min amt",
			assets: []assetDesc{
				{
					assetGen: assetGen.assetGens[0],
					amt:      5,

					anchorPoint: assetGen.anchorPoints[0],
				},
			},
			constraints: tapfreighter.CommitmentConstraints{
				AssetSpecifier: assetGen.assetSpecifierAssetID(
					0, assetGen.anchorPoints[0],
				),
				MinAmt: 10,
			},
			numAssets: 0,
			err:       tapfreighter.ErrMatchingAssetsNotFound,
		},

		// Asset ID not found on disk, no matches should be returned.
		{
			name: "no match wrong asset ID",
			assets: []assetDesc{
				{
					assetGen: assetGen.assetGens[0],
					amt:      5,

					anchorPoint: assetGen.anchorPoints[0],
				},
			},
			constraints: tapfreighter.CommitmentConstraints{
				AssetSpecifier: assetGen.assetSpecifierAssetID(
					1, assetGen.anchorPoints[1],
				),
				MinAmt: 10,
			},
			numAssets: 0,
			err:       tapfreighter.ErrMatchingAssetsNotFound,
		},

		// Create two assets, one has a group key the other doesn't.
		// We should only get one asset back.
		{
			name: "asset with group key",
			assets: []assetDesc{
				{
					assetGen: assetGen.assetGens[0],
					amt:      10,

					anchorPoint: assetGen.anchorPoints[0],

					keyGroup: assetGen.groupKeys[0],
				},
				{
					assetGen: assetGen.assetGens[1],
					amt:      12,

					anchorPoint: assetGen.anchorPoints[1],
					noGroupKey:  true,
				},
			},
			constraints: tapfreighter.CommitmentConstraints{
				AssetSpecifier: assetGen.assetSpecifierGroupKey(
					0, assetGen.anchorPoints[0],
				),
				MinAmt: 1,
			},
			numAssets: 1,
			sum:       10,
		},

		// Leased assets shouldn't be returned, and neither should other
		// assets on the same anchor transaction.
		{
			name: "multiple assets, one leased",
			assets: []assetDesc{
				{
					assetGen: assetGen.assetGens[0],
					amt:      5,

					anchorPoint: assetGen.anchorPoints[0],

					leasedUntil: inOneHour,
				},
				{
					assetGen: assetGen.assetGens[0],
					amt:      5,

					anchorPoint: assetGen.anchorPoints[0],
				},
			},
			constraints: tapfreighter.CommitmentConstraints{
				AssetSpecifier: assetGen.assetSpecifierAssetID(
					0, assetGen.anchorPoints[0],
				),
				MinAmt: 2,
			},
			numAssets: 0,
			err:       tapfreighter.ErrMatchingAssetsNotFound,
		},

		// Create three assets, the first two have a group key but
		// different asset IDs, the other doesn't have a group key.
		// We should only get the first two assets back.
		{
			name: "multiple different assets with same group key",
			assets: []assetDesc{
				{
					assetGen: assetGen.assetGens[0],
					amt:      10,

					anchorPoint: assetGen.anchorPoints[0],

					keyGroup: assetGen.groupKeys[0],
				},
				{
					assetGen: assetGen.assetGens[1],
					amt:      20,

					anchorPoint: assetGen.anchorPoints[0],

					keyGroup:            assetGen.groupKeys[0],
					groupAnchorGen:      &assetGen.assetGens[0],
					groupAnchorGenPoint: &assetGen.anchorPoints[0],
				},
				{
					assetGen: assetGen.assetGens[1],
					amt:      15,

					anchorPoint: assetGen.anchorPoints[1],
					noGroupKey:  true,
				},
			},
			constraints: tapfreighter.CommitmentConstraints{
				AssetSpecifier: assetGen.assetSpecifierGroupKey(
					0, assetGen.anchorPoints[0],
				),
				MinAmt: 1,
			},
			numAssets: 2,
			sum:       30,
		},
	}

	ctx := context.Background()
	for _, tc := range testCases {
		tc := tc

		t.Run(tc.name, func(t *testing.T) {
			// First, we'll create a new assets store and then
			// insert the set of assets described by the asset
			// descriptions.
			_, assetsStore, _ := newAssetStore(t)

			assetGen.genAssets(t, assetsStore, tc.assets)

			// With the assets inserted, we'll now attempt to query
			// for the set of matching assets based on the
			// constraints.
			selectedAssets, err := assetsStore.ListEligibleCoins(
				ctx, tc.constraints,
			)
			require.ErrorIs(t, err, tc.err)

			// The number of selected assets should match up
			// properly.
			require.Equal(t, tc.numAssets, len(selectedAssets))

			// Also verify the expected sum of asset amounts
			// selected.
			var sum int64
			for _, a := range selectedAssets {
				sum += int64(a.Asset.Amount)
			}
			require.Equal(t, tc.sum, sum)

			// If the expectation is to get a single asset, let's
			// make sure we can fetch the same asset commitment with
			// the FetchCommitment method.
			if tc.numAssets != 1 {
				return
			}

			sa := selectedAssets[0]
			assetCommitment, err := assetsStore.FetchCommitment(
				ctx, sa.Asset.ID(), sa.AnchorPoint,
				sa.Asset.GroupKey, &sa.Asset.ScriptKey, false,
			)
			require.NoError(t, err)

			assertAssetEqual(t, sa.Asset, assetCommitment.Asset)
			assertAssetsEqual(
				t, sa.Commitment, assetCommitment.Commitment,
			)

			// And make sure we get a proper error if we try to
			// fetch an asset with an invalid asset ID.
			wrongID := sa.Asset.ID()
			wrongID[0] ^= 0x01
			assetCommitment, err = assetsStore.FetchCommitment(
				ctx, wrongID, sa.AnchorPoint,
				sa.Asset.GroupKey, &sa.Asset.ScriptKey, false,
			)
			require.ErrorIs(
				t, err, tapfreighter.ErrMatchingAssetsNotFound,
			)
		})
	}
}

// TestListEligibleCoinsBounded tests that a bounded eligible coin listing
// returns coins in pages of descending amounts.
func TestListEligibleCoinsBounded(t *testing.T) {
	t.Parallel()

	const numAssets = 5

	assetGen := newAssetGenerator(t, numAssets, 1)
	_, assetsStore, _ := newAssetStore(t)

	// We create one asset per anchor point, with amounts that are neither
	// sorted nor aligned with the anchor point order.
	amounts := []uint64{10, 40, 20, 50, 30}
	assetDescs := make([]assetDesc, numAssets)
	for i := 0; i < numAssets; i++ {
		assetDescs[i] = assetDesc{
			assetGen:    assetGen.assetGens[0],
			amt:         amounts[i],
			anchorPoint: assetGen.anchorPoints[i],
		}
	}
	assetGen.genAssets(t, assetsStore, assetDescs)

	// The genesis (and with it the asset ID) of the generated assets
	// depends on the anchor point, so we use an empty specifier to match
	// all the created assets.
	ctx := context.Background()
	constraints := tapfreighter.CommitmentConstraints{
		MinAmt: 1,
	}

	listAmounts := func(coins []*tapfreighter.AnchoredCommitment) []uint64 {
		return fn.Map(
			coins, func(c *tapfreighter.AnchoredCommitment) uint64 {
				return c.Asset.Amount
			},
		)
	}

	// Page through the coins two at a time, expecting descending amounts.
	expectedPages := [][]uint64{{50, 40}, {30, 20}, {10}}
	for idx, expected := range expectedPages {
		constraints.CoinLimit = 2
		constraints.CoinOffset = int32(idx * 2)

		coins, err := assetsStore.ListEligibleCoins(ctx, constraints)
		require.NoError(t, err)
		require.Equal(t, expected, listAmounts(coins))
	}

	// A page past the end of the eligible coin set reports that no assets
	// were found.
	constraints.CoinOffset = numAssets + 1
	_, err := assetsStore.ListEligibleCoins(ctx, constraints)
	require.ErrorIs(t, err, tapfreighter.ErrMatchingAssetsNotFound)

	// An unbounded listing returns all the coins, in no particular order.
	unbounded, err := assetsStore.ListEligibleCoins(
		ctx, tapfreighter.CommitmentConstraints{
			MinAmt: 1,
		},
	)
	require.NoError(t, err)
	require.Len(t, unbounded, numAssets)

	smallest := unbounded[0]
	for _, c := range unbounded {
		if c.Asset.Amount < smallest.Asset.Amount {
			smallest = c
		}
	}

	// Specific inputs can be requested from an unbounded listing, as the
	// prev ID filter is applied after the query.
	coins, err := assetsStore.ListEligibleCoins(
		ctx, tapfreighter.CommitmentConstraints{
			MinAmt:  1,
			PrevIDs: []asset.PrevID{smallest.PrevID()},
		},
	)
	require.NoError(t, err)
	require.Len(t, coins, 1)
	require.Equal(t, smallest.Asset.Amount, coins[0].Asset.Amount)

	// Combining the two is a programming error, as a bounded listing could
	// hold none of the requested inputs.
	constraints.CoinLimit = 1
	constraints.CoinOffset = 0
	constraints.PrevIDs = []asset.PrevID{smallest.PrevID()}
	_, err = assetsStore.ListEligibleCoins(ctx, constraints)
	require.ErrorContains(t, err, "cannot be combined")
}

// TestListEligibleCoinsPinnedInputQuery verifies that a pinned-input listing
// materializes only assets anchored at the requested UTXOs.
func TestListEligibleCoinsPinnedInputQuery(t *testing.T) {
	t.Parallel()

	const numAssets = 64

	db := NewTestDB(t)
	_, assetsStore := newAssetStoreFromDB(db.BaseDB)
	assetGen := newAssetGenerator(t, numAssets, 1)
	descs := make([]assetDesc, numAssets)
	for i := range descs {
		descs[i] = assetDesc{
			assetGen:    assetGen.assetGens[i],
			anchorPoint: assetGen.anchorPoints[i],
			amt:         uint64(i + 1),
			noGroupKey:  true,
		}
	}
	assetGen.genAssets(t, assetsStore, descs)

	ctx := context.Background()
	allCoins, err := assetsStore.ListEligibleCoins(
		ctx, tapfreighter.CommitmentConstraints{MinAmt: 1},
	)
	require.NoError(t, err)
	require.Len(t, allCoins, numAssets)

	pinned := allCoins[numAssets/2]
	anchorPoint, err := encodeOutpoint(pinned.AnchorPoint)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `
		DELETE FROM asset_proofs
		WHERE asset_id NOT IN (
			SELECT assets.asset_id
			FROM assets
			JOIN managed_utxos utxos
				ON assets.anchor_utxo_id = utxos.utxo_id
			WHERE utxos.outpoint = $1
		)`, anchorPoint,
	)
	require.NoError(t, err)

	coins, err := assetsStore.ListEligibleCoins(
		ctx, tapfreighter.CommitmentConstraints{
			MinAmt:  1,
			PrevIDs: []asset.PrevID{pinned.PrevID()},
		},
	)
	require.NoError(t, err)
	require.Len(t, coins, 1)
	require.Equal(t, pinned.PrevID(), coins[0].PrevID())

	unknownPrevID := pinned.PrevID()
	unknownPrevID.ScriptKey[0] ^= 1
	_, err = assetsStore.ListEligibleCoins(
		ctx, tapfreighter.CommitmentConstraints{
			MinAmt:  1,
			PrevIDs: []asset.PrevID{unknownPrevID},
		},
	)
	require.ErrorIs(t, err, tapfreighter.ErrMatchingAssetsNotFound)
}

// TestListEligibleCoinsBoundedEqualAmounts tests that paging through a bounded
// eligible coin listing neither repeats nor skips coins when all the coins hold
// the same amount, which is the case where the amount ordering alone doesn't
// decide the order of the pages.
func TestListEligibleCoinsBoundedEqualAmounts(t *testing.T) {
	t.Parallel()

	const (
		numAssets = 5
		amount    = 10
	)

	assetGen := newAssetGenerator(t, numAssets, 1)
	_, assetsStore, _ := newAssetStore(t)

	assetDescs := make([]assetDesc, numAssets)
	for i := 0; i < numAssets; i++ {
		assetDescs[i] = assetDesc{
			assetGen:    assetGen.assetGens[0],
			amt:         amount,
			anchorPoint: assetGen.anchorPoints[i],
		}
	}
	assetGen.genAssets(t, assetsStore, assetDescs)

	ctx := context.Background()
	constraints := tapfreighter.CommitmentConstraints{
		MinAmt: 1,
	}

	// Page through all the coins, collecting them by prev ID. Every page
	// must be full until the coins run out.
	seen := fn.NewSet[asset.PrevID]()
	for offset := int32(0); offset < numAssets; offset += 2 {
		constraints.CoinLimit = 2
		constraints.CoinOffset = offset

		coins, err := assetsStore.ListEligibleCoins(ctx, constraints)
		require.NoError(t, err)

		expectedLen := min(2, numAssets-int(offset))
		require.Len(t, coins, expectedLen)

		for _, c := range coins {
			require.Equal(t, uint64(amount), c.Asset.Amount)

			// A coin must not show up on two pages.
			require.False(t, seen.Contains(c.PrevID()))
			seen.Add(c.PrevID())
		}
	}

	// And no coin may have been skipped either.
	require.Equal(t, numAssets, len(seen.ToSlice()))
}

// TestListEligibleCoinsSkipsBrokenAnchor tests that an anchor whose commitment
// can't be reconstructed is left out of a coin listing instead of failing it,
// while fetching that anchor's commitment directly still reports why.
func TestListEligibleCoinsSkipsBrokenAnchor(t *testing.T) {
	t.Parallel()

	db := NewTestDB(t)
	_, assetsStore := newAssetStoreFromDB(db.BaseDB)

	// Both anchors hold an asset of the same group. The broken one holds
	// the larger amount, so it sorts first in a bounded listing.
	assetGen := newAssetGenerator(t, 2, 1)
	goodPoint := assetGen.anchorPoints[0]
	badPoint := assetGen.anchorPoints[1]
	assets, _ := assetGen.genAssets(t, assetsStore, []assetDesc{{
		assetGen:    assetGen.assetGens[0],
		anchorPoint: goodPoint,
		amt:         10,
		keyGroup:    assetGen.groupKeys[0],
	}, {
		assetGen:            assetGen.assetGens[1],
		anchorPoint:         badPoint,
		amt:                 20,
		groupAnchorGen:      &assetGen.assetGens[0],
		groupAnchorGenPoint: &goodPoint,
		keyGroup:            assetGen.groupKeys[0],
	}})

	// The stored commitment root of the second anchor no longer matches
	// the commitment its assets and alt leaves rebuild.
	ctx := context.Background()
	badPointBytes, err := encodeOutpoint(badPoint)
	require.NoError(t, err)
	_, err = db.ExecContext(
		ctx, "UPDATE managed_utxos SET taproot_asset_root = $1 "+
			"WHERE outpoint = $2", test.RandBytes(32),
		badPointBytes,
	)
	require.NoError(t, err)

	constraints := tapfreighter.CommitmentConstraints{
		AssetSpecifier: assetGen.assetSpecifierGroupKey(0, goodPoint),
		MinAmt:         1,
	}

	// Both an unbounded and a bounded listing return the coin of the good
	// anchor only.
	for _, limit := range []int32{0, 2} {
		constraints.CoinLimit = limit

		coins, err := assetsStore.ListEligibleCoins(ctx, constraints)
		require.NoError(t, err)
		require.Len(t, coins, 1)
		require.Equal(t, goodPoint, coins[0].AnchorPoint)
	}

	// Fetching the commitment of the broken anchor still fails.
	badAsset := assets[1]
	_, err = assetsStore.FetchCommitment(
		ctx, badAsset.ID(), badPoint, badAsset.GroupKey,
		&badAsset.ScriptKey, false,
	)
	require.ErrorContains(t, err, "mismatch of managed utxo")
}

// TestAssetExportLog tests that were able to properly spend/transfer assets on
// disk. This ensures we can properly commit the end result of an asset
// transfer initiated at a higher level.
func TestAssetExportLog(t *testing.T) {
	t.Parallel()

	_, assetsStore, db := newAssetStore(t)
	ctx := context.Background()

	targetScriptKey := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
		PubKey: test.RandPubKey(t),
		KeyLocator: keychain.KeyLocator{
			Family: test.RandInt[keychain.KeyFamily](),
			Index:  uint32(test.RandInt[int32]()),
		},
	})

	assetVersionV0 := asset.V0
	assetVersionV1 := asset.V1

	// First, we'll generate 3 assets, each all sharing the same anchor
	// transaction, but having distinct asset IDs. Two of them will have a
	// V1 asset version.
	const numAssets = 3
	assetGen := newAssetGenerator(t, numAssets, 3)
	assetGen.genAssets(t, assetsStore, []assetDesc{
		{
			assetGen:    assetGen.assetGens[0],
			anchorPoint: assetGen.anchorPoints[0],

			// This is the script key of the asset we'll be
			// modifying.
			scriptKey: &targetScriptKey,

			amt:          16,
			assetVersion: &assetVersionV1,
		},
		{
			assetGen:    assetGen.assetGens[1],
			anchorPoint: assetGen.anchorPoints[0],

			amt:          10,
			assetVersion: &assetVersionV1,
		},
		{
			assetGen:    assetGen.assetGens[2],
			anchorPoint: assetGen.anchorPoints[0],

			amt:          6,
			assetVersion: &assetVersionV0,
		},
	})

	// We should see a single UTXO at this point, since the assets all had
	// the same anchor point.
	utxos, err := assetsStore.FetchManagedUTXOs(ctx)
	require.NoError(t, err)
	require.Len(t, utxos, 1)
	require.Equal(t, assetGen.anchorPoints[0], utxos[0].OutPoint)

	utxo, err := assetsStore.FetchManagedUTXO(ctx, assetGen.anchorPoints[0])
	require.NoError(t, err)
	require.Equal(t, utxos[0], utxo)

	_, err = assetsStore.FetchManagedUTXO(ctx, assetGen.anchorPoints[1])
	require.ErrorIs(t, err, sql.ErrNoRows)

	newAnchorTx := wire.NewMsgTx(2)
	newAnchorTx.AddTxIn(&wire.TxIn{})
	newAnchorTx.TxIn[0].SignatureScript = []byte{}
	newAnchorTx.AddTxOut(&wire.TxOut{
		PkScript: bytes.Repeat([]byte{0x01}, 34),
		Value:    1000,
	})
	newAnchorTx.AddTxOut(&wire.TxOut{
		PkScript: bytes.Repeat([]byte{0x02}, 34),
		Value:    1000,
	})

	const heightHint = 1450

	newScriptKey := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
		PubKey: test.RandPubKey(t),
		KeyLocator: keychain.KeyLocator{
			Index:  uint32(rand.Int31()),
			Family: keychain.KeyFamily(rand.Int31()),
		},
	})
	newScriptKey2 := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
		PubKey: test.RandPubKey(t),
		KeyLocator: keychain.KeyLocator{
			Index:  uint32(rand.Int31()),
			Family: keychain.KeyFamily(rand.Int31()),
		},
	})
	newAmt := 9

	newRootHash := sha256.Sum256([]byte("kek"))
	newRootValue := uint64(100)

	newWitness := asset.Witness{
		PrevID:          &asset.PrevID{},
		TxWitness:       [][]byte{{0x01}, {0x02}},
		SplitCommitment: nil,
	}

	chainFees := int64(100)

	leaseOwner := fn.ToArray[[32]byte](test.RandBytes(32))
	leaseExpiry := time.Now().Add(time.Hour)

	allAssets, err := assetsStore.FetchAllAssets(ctx, true, false, nil)
	require.NoError(t, err)
	require.Len(t, allAssets, numAssets)

	inputAsset := allAssets[0]
	senderAsset := inputAsset.Copy()
	senderAsset.ScriptKey = newScriptKey
	senderProof := randProof(t, senderAsset)
	receiverAsset := inputAsset.Copy()
	receiverAsset.ScriptKey = newScriptKey2
	receiverProof := randProof(t, receiverAsset)

	senderProofBytes, err := senderProof.Bytes()
	require.NoError(t, err)

	receiverProofBytes, err := receiverProof.Bytes()
	require.NoError(t, err)

	// With the assets inserted, we'll now construct the struct that will be
	// used to commit a new spend on disk.
	anchorTxHash := newAnchorTx.TxHash()
	spendDelta := &tapfreighter.OutboundParcel{
		AnchorTx:           newAnchorTx,
		AnchorTxHeightHint: heightHint,
		ChainFees:          chainFees,
		// We'll actually modify only one of the assets. This simulates
		// us create a split of the asset to send to another party.
		Inputs: []tapfreighter.TransferInput{{
			PrevID: asset.PrevID{
				OutPoint: wire.OutPoint{
					Hash:  assetGen.anchorTxs[0].TxHash(),
					Index: 0,
				},
				ID: inputAsset.ID(),
				ScriptKey: asset.ToSerialized(
					inputAsset.ScriptKey.PubKey,
				),
			},
			Amount: inputAsset.Amount,
		}},
		Outputs: []tapfreighter.TransferOutput{{
			Anchor: tapfreighter.Anchor{
				Value: 1000,
				OutPoint: wire.OutPoint{
					Hash:  anchorTxHash,
					Index: 0,
				},
				InternalKey: keychain.KeyDescriptor{
					PubKey: test.RandPubKey(t),
					KeyLocator: keychain.KeyLocator{
						Family: keychain.KeyFamily(
							rand.Int31(),
						),
						Index: uint32(
							test.RandInt[int32](),
						),
					},
				},
				// This can be anything since we assume the
				// application sets it properly.
				TaprootAssetRoot: bytes.Repeat([]byte{0x1}, 32),
				MerkleRoot:       bytes.Repeat([]byte{0x1}, 32),
				PkScript:         bytes.Repeat([]byte{0x1}, 34),
			},
			ScriptKey:        newScriptKey,
			ScriptKeyLocal:   true,
			Amount:           uint64(newAmt),
			LockTime:         1337,
			RelativeLockTime: 31337,
			WitnessData:      []asset.Witness{newWitness},
			SplitCommitmentRoot: mssmt.NewComputedNode(
				newRootHash, newRootValue,
			),
			// The receiver wants a V0 asset version.
			AssetVersion: asset.V0,
			ProofSuffix:  receiverProofBytes,
			Position:     0,
		}, {
			Anchor: tapfreighter.Anchor{
				Value: 1000,
				OutPoint: wire.OutPoint{
					Hash:  anchorTxHash,
					Index: 1,
				},
				InternalKey: keychain.KeyDescriptor{
					PubKey: test.RandPubKey(t),
					KeyLocator: keychain.KeyLocator{
						Family: keychain.KeyFamily(
							rand.Int31(),
						),
						Index: uint32(
							test.RandInt[int32](),
						),
					},
				},
				// This can be anything since we assume the
				// application sets it properly.
				TaprootAssetRoot: bytes.Repeat([]byte{0x1}, 32),
				MerkleRoot:       bytes.Repeat([]byte{0x1}, 32),
				PkScript:         bytes.Repeat([]byte{0x2}, 34),
			},
			ScriptKey:      newScriptKey2,
			ScriptKeyLocal: true,
			Amount:         inputAsset.Amount - uint64(newAmt),
			WitnessData:    []asset.Witness{newWitness},
			SplitCommitmentRoot: mssmt.NewComputedNode(
				newRootHash, newRootValue,
			),
			// As the sender, we'll send our change back to a V1
			// asset version.
			AssetVersion: asset.V1,
			ProofSuffix:  senderProofBytes,
			Position:     1,
		}},
	}
	require.NoError(t, assetsStore.LogPendingParcel(
		ctx, spendDelta, leaseOwner, leaseExpiry,
	))

	assetID := inputAsset.ID()
	receiverIdentifier := tapfreighter.NewOutputIdentifier(
		assetID, 0, *newScriptKey.PubKey,
	)
	senderIdentifier := tapfreighter.NewOutputIdentifier(
		assetID, 0, *newScriptKey2.PubKey,
	)
	proofs := map[tapfreighter.OutputIdentifier]*proof.AnnotatedProof{
		receiverIdentifier: {
			Locator: proof.Locator{
				AssetID:   &assetID,
				ScriptKey: *newScriptKey.PubKey,
			},
			Blob: receiverProofBytes,
		},
		senderIdentifier: {
			Locator: proof.Locator{
				AssetID:   &assetID,
				ScriptKey: *newScriptKey2.PubKey,
			},
			Blob: senderProofBytes,
		},
	}

	// At this point, we should be able to query for the log parcel, by
	// looking for all unconfirmed transfers.
	assetTransfers, err := db.QueryAssetTransfers(ctx, TransferQuery{
		PendingTransfersOnly: sqlBool(true),
	})
	require.NoError(t, err)
	require.Len(t, assetTransfers, 1)

	// This transfer's anchor transaction is unconfirmed. Therefore, the
	// anchor transaction block hash field of the transfer should be unset.
	require.Empty(t, assetTransfers[0].AnchorTxBlockHash)

	// We should also be able to find it based on its outpoint.
	firstOutput := spendDelta.Outputs[0]
	firstOutputAnchor := firstOutput.Anchor
	assetTransfers, err = db.QueryAssetTransfers(ctx, TransferQuery{
		AnchorTxHash: firstOutputAnchor.OutPoint.Hash[:],
	})
	require.NoError(t, err)
	require.Len(t, assetTransfers, 1)

	// Check that the new UTXO is found among our managed UTXOs.
	utxos, err = assetsStore.FetchManagedUTXOs(ctx)
	require.NoError(t, err)
	require.Len(t, utxos, 3)

	// First UTXO should remain unchanged. It should now have a lease
	// expiry and owner set.
	require.Equal(t, assetGen.anchorPoints[0], utxos[0].OutPoint)
	require.Equal(t, leaseOwner[:], utxos[0].LeaseOwner[:])
	require.NotZero(t, utxos[0].LeaseExpiry)

	// Second UTXO will be our new one.
	newUtxo := utxos[1]
	require.Equal(t, firstOutputAnchor.OutPoint, newUtxo.OutPoint)
	require.Equal(t, firstOutputAnchor.InternalKey, newUtxo.InternalKey)
	require.Equal(
		t, spendDelta.AnchorTx.TxOut[0].Value,
		int64(newUtxo.OutputValue),
	)
	require.Equal(
		t, firstOutputAnchor.TaprootAssetRoot, newUtxo.TaprootAssetRoot,
	)
	require.Equal(t, firstOutputAnchor.MerkleRoot, newUtxo.MerkleRoot)
	require.Equal(
		t, firstOutputAnchor.TapscriptSibling, newUtxo.TapscriptSibling,
	)

	// Finally, if we look for the set of confirmed transfers, nothing
	// should be returned.
	assetTransfers, err = db.QueryAssetTransfers(ctx, TransferQuery{
		PendingTransfersOnly: sqlBool(true),
	})
	require.NoError(t, err)
	require.Len(t, assetTransfers, 1)

	// This should also show up in the set of pending parcels. It should
	// also match exactly the inbound parcel we used to make the delta.
	parcels, err := assetsStore.PendingParcels(ctx)
	require.NoError(t, err)
	require.Len(t, parcels, 1)
	require.Equal(t, spendDelta, parcels[0])

	// We should also be able to query for the parcel when filtering on its
	// anchor transaction hash.
	parcels, err = assetsStore.QueryParcels(ctx, &anchorTxHash, true)
	require.NoError(t, err)
	require.Len(t, parcels, 1)
	require.Equal(t, spendDelta, parcels[0])

	// Startup adoption reads confirmed parcels only, so the pending
	// parcel is not returned even at a floor of zero.
	adoptable, err := assetsStore.ParcelsForAdoption(ctx, 0)
	require.NoError(t, err)
	require.Empty(t, adoptable)

	// With the asset delta committed and verified, we'll now mark the
	// delta as being confirmed on chain.
	fakeBlockHash := chainhash.Hash(sha256.Sum256([]byte("fake")))
	blockHeight := int32(100)
	txIndex := int32(10)
	err = assetsStore.LogAnchorTxConfirm(
		ctx, &tapfreighter.AssetConfirmEvent{
			AnchorTXID:  firstOutputAnchor.OutPoint.Hash,
			TxIndex:     txIndex,
			BlockHeight: blockHeight,
			BlockHash:   fakeBlockHash,
			FinalProofs: proofs,
		}, nil,
	)
	require.NoError(t, err)

	// Make sure that if we query for the asset transfer again, we now have
	// the block hash and height set.
	parcels, err = assetsStore.QueryParcels(ctx, &anchorTxHash, false)
	require.NoError(t, err)
	require.Len(t, parcels, 1)
	spendDelta.AnchorTxBlockHash = fn.Some(fakeBlockHash)
	spendDelta.AnchorTxBlockHeight = uint32(blockHeight)
	require.Equal(t, spendDelta, parcels[0])

	// Once confirmed, adoption returns the parcel for any floor at or
	// below its height and excludes it past that.
	adoptable, err = assetsStore.ParcelsForAdoption(
		ctx, uint32(blockHeight),
	)
	require.NoError(t, err)
	require.Len(t, adoptable, 1)
	require.Equal(t, spendDelta, adoptable[0])

	adoptable, err = assetsStore.ParcelsForAdoption(
		ctx, uint32(blockHeight)+1,
	)
	require.NoError(t, err)
	require.Empty(t, adoptable)

	// We'll now fetch all the assets to verify that they were updated
	// properly on disk.
	chainAssets, err := assetsStore.FetchAllAssets(ctx, false, true, nil)
	require.NoError(t, err)

	// We split one asset into two UTXOs, so there's now one more than
	// before.
	require.Equal(t, numAssets+1, len(chainAssets))

	var (
		mutationFound bool
		inputLeased   bool
	)
	for _, chainAsset := range chainAssets {
		switch {
		// We should find the mutated asset with its _new_ script key
		// and amount.
		case chainAsset.ScriptKey.PubKey.IsEqual(newScriptKey.PubKey):
			require.Equal(
				t, firstOutputAnchor.OutPoint,
				chainAsset.AnchorOutpoint,
			)
			require.True(t, chainAsset.Amount == uint64(newAmt))
			require.True(
				t, mssmt.IsEqualNode(
					chainAsset.SplitCommitmentRoot,
					firstOutput.SplitCommitmentRoot,
				), "split roots don't match",
			)

			// The version of the new asset should be V0, even
			// though it was initially a V1 asset.
			require.Equal(t, asset.V0, chainAsset.Version)

			mutationFound = true

		// Our two other assets should have their asset version
		// unchanged. These were passive assets in the transfer.
		case chainAsset.Genesis.Tag == assetGen.assetGens[1].Tag:
			require.Equal(t, asset.V1, chainAsset.Version)
		case chainAsset.Genesis.Tag == assetGen.assetGens[2].Tag:
			require.Equal(t, asset.V0, chainAsset.Version)

		// The newly created asset should have an asset version of V1.
		case chainAsset.ScriptKey.PubKey.IsEqual(newScriptKey2.PubKey):
			require.Equal(t, asset.V1, chainAsset.Version)

		default:
			t.Fatalf("unknown asset version not asserted: %v",
				spew.Sdump(chainAsset.Genesis))
		}

		// The single UTXO we had at the beginning should now be leased
		// for an hour.
		if chainAsset.AnchorOutpoint == utxos[0].OutPoint {
			require.Equal(
				t, leaseOwner, chainAsset.AnchorLeaseOwner,
			)
			require.NotNil(t, chainAsset.AnchorLeaseExpiry)
			require.Equal(
				t, leaseExpiry.Unix(),
				chainAsset.AnchorLeaseExpiry.Unix(),
			)
			inputLeased = true
		}
	}
	require.True(t, mutationFound)
	require.True(t, inputLeased)

	// As a final check for the asset, we'll fetch its blob to ensure it's
	// been updated on disk.
	diskSenderBlob, err := db.FetchAssetProof(ctx, FetchAssetProof{
		TweakedScriptKey: newScriptKey.PubKey.SerializeCompressed(),
	})
	require.NoError(t, err)
	require.Equal(t, receiverProofBytes, diskSenderBlob[0].ProofFile)

	// If we fetch the chain transaction again, then it should have the
	// conf information populated.
	anchorTx, err := db.FetchChainTx(ctx, anchorTxHash[:])
	require.NoError(t, err)
	require.Equal(t, fakeBlockHash[:], anchorTx.BlockHash[:])
	require.Equal(
		t, uint32(blockHeight),
		extractSqlInt32[uint32](anchorTx.BlockHeight),
	)
	require.Equal(
		t, uint32(txIndex), extractSqlInt32[uint32](anchorTx.TxIndex),
	)
	require.Equal(t, chainFees, anchorTx.ChainFees)

	// At this point, there should be no more pending parcels.
	parcels, err = assetsStore.PendingParcels(ctx)
	require.NoError(t, err)
	require.Len(t, parcels, 0)
}

// TestAssetGroupWitnessUpsert tests that if you try to insert another asset
// group witness with the same asset_gen_id, then only one is actually created.
func TestAssetGroupWitnessUpsert(t *testing.T) {
	t.Parallel()

	_, _, db := newAssetStore(t)
	ctx := context.Background()

	internalKey := test.RandPubKey(t)

	// First, we'll insert all the required rows we need to satisfy the
	// foreign key constraints needed to insert a new genesis witness.
	keyID, err := db.UpsertInternalKey(ctx, InternalKey{
		RawKey: internalKey.SerializeCompressed(),
	})
	require.NoError(t, err)

	genesisPointID, err := upsertGenesisPoint(ctx, db, test.RandOp(t))
	require.NoError(t, err)

	genAssetID, err := upsertGenesis(
		ctx, db, genesisPointID, asset.RandGenesis(t, asset.Normal),
	)
	require.NoError(t, err)

	groupID, err := db.UpsertAssetGroupKey(ctx, AssetGroupKey{
		TweakedGroupKey: internalKey.SerializeCompressed(),
		InternalKeyID:   keyID,
		GenesisPointID:  genesisPointID,
	})
	require.NoError(t, err)

	// With all the other items inserted, we'll now insert an asset group
	// witness.
	groupWitnessID, err := db.UpsertAssetGroupWitness(
		ctx, AssetGroupWitness{
			WitnessStack: []byte{0x01},
			GenAssetID:   genAssetID,
			GroupKeyID:   groupID,
		})
	require.NoError(t, err)

	// If we insert the very same sig, then we should get the same group sig
	// ID back.
	groupWitnessID2, err := db.UpsertAssetGroupWitness(
		ctx, AssetGroupWitness{
			WitnessStack: []byte{0x01},
			GenAssetID:   genAssetID,
			GroupKeyID:   groupID,
		})
	require.NoError(t, err)

	require.Equal(t, groupWitnessID, groupWitnessID2)
}

// TestAssetGroupComplexWitness tests that we can store and load an asset group
// witness of multiple elements.
func TestAssetGroupComplexWitness(t *testing.T) {
	t.Parallel()

	mintingStore, assetStore, db := newAssetStore(t)
	ctx := context.Background()

	internalKey := test.RandPubKey(t)
	groupAnchorGen := asset.RandGenesis(t, asset.RandAssetType(t))
	groupAnchorGen.MetaHash = [32]byte{}
	tapscriptRoot := test.RandBytes(32)
	groupSig := test.RandBytes(64)

	// First, we'll insert all the required rows we need to satisfy the
	// foreign key constraints needed to insert a new genesis witness.
	genesisPointID, err := upsertGenesisPoint(
		ctx, db, groupAnchorGen.FirstPrevOut,
	)
	require.NoError(t, err)

	genAssetID, err := upsertGenesis(
		ctx, db, genesisPointID, groupAnchorGen,
	)
	require.NoError(t, err)

	groupKey := asset.GroupKey{
		RawKey: keychain.KeyDescriptor{
			PubKey: internalKey,
		},
		GroupPubKey:   *internalKey,
		TapscriptRoot: tapscriptRoot,
		Witness:       fn.MakeSlice(tapscriptRoot, groupSig),
	}

	_, err = upsertGroupKey(
		ctx, &groupKey, assetStore.db, genesisPointID, genAssetID,
	)
	require.NoError(t, err)

	// If we fetch the group, it should have all the fields correctly
	// populated.

	storedGroup, err := mintingStore.FetchGroupByGroupKey(ctx, internalKey)
	require.NoError(t, err)

	require.Equal(t, groupAnchorGen, *storedGroup.Genesis)
	require.True(t, groupKey.IsEqual(storedGroup.GroupKey))
}

// TestStoreFetchAssetGroupV1 tests that we can store and fetch an asset group
// version 1.
func TestStoreFetchAssetGroupV1(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                string
		customTapscriptRoot fn.Option[chainhash.Hash]
		witnessData         [][]byte
		expectedError       error
	}{{
		name:                "group key with custom tapscript root",
		customTapscriptRoot: fn.Some(test.RandHash()),
		witnessData: [][]byte{
			test.RandBytes(32),
			test.RandBytes(64),
		},
		expectedError: nil,
	}, {
		name: "group key without custom tapscript " +
			"root",
		customTapscriptRoot: fn.None[chainhash.Hash](),
		witnessData: [][]byte{
			test.RandBytes(32),
			test.RandBytes(64),
		},
		expectedError: nil,
	}}

	for idx := range testCases {
		tc := testCases[idx]

		t.Run(tc.name, func(tt *testing.T) {
			tt.Parallel()

			mintingStore, assetStore, db := newAssetStore(tt)
			ctx := context.Background()

			internalKey := test.RandPubKey(tt)
			groupAnchorGen := asset.RandGenesis(
				tt, asset.RandAssetType(tt),
			)
			groupAnchorGen.MetaHash = [32]byte{}
			tapscriptRoot := test.RandBytes(32)

			// First, we'll insert all the required rows we need to
			// satisfy the foreign key constraints needed to insert
			// a new genesis witness.
			genesisPointID, err := upsertGenesisPoint(
				ctx, db, groupAnchorGen.FirstPrevOut,
			)
			require.NoError(tt, err)

			genAssetID, err := upsertGenesis(
				ctx, db, genesisPointID, groupAnchorGen,
			)
			require.NoError(tt, err)

			groupKey := asset.GroupKey{
				Version: asset.GroupKeyV1,
				RawKey: keychain.KeyDescriptor{
					PubKey: internalKey,
				},
				GroupPubKey:         *internalKey,
				TapscriptRoot:       tapscriptRoot,
				CustomTapscriptRoot: tc.customTapscriptRoot,
				Witness:             tc.witnessData,
			}

			// Upsert the group key.
			_, err = upsertGroupKey(
				ctx, &groupKey, assetStore.db, genesisPointID,
				genAssetID,
			)
			if tc.expectedError != nil {
				require.ErrorIs(tt, err, tc.expectedError)
				return
			}
			require.NoError(tt, err)

			// Fetch and verify the group key.
			storedGroup, err := mintingStore.FetchGroupByGroupKey(
				ctx, internalKey,
			)
			require.NoError(tt, err)

			// Verify the genesis matches.
			require.Equal(tt, groupAnchorGen, *storedGroup.Genesis)

			// Verify the group key matches.
			require.True(tt, groupKey.IsEqual(storedGroup.GroupKey))

			// Ensure that the group key version is set to V1.
			require.Equal(
				tt, asset.GroupKeyV1,
				storedGroup.GroupKey.Version,
			)
		})
	}
}

// TestAssetGroupKeyUpsert tests that if you try to insert another asset group
// key with the same tweaked_group_key, then only one is actually created.
func TestAssetGroupKeyUpsert(t *testing.T) {
	t.Parallel()

	_, _, db := newAssetStore(t)
	ctx := context.Background()

	internalKey := test.RandPubKey(t)
	groupKey := internalKey.SerializeCompressed()
	keyIndex := test.RandInt[int32]()
	scriptRoot := test.RandBytes(32)
	witness := test.RandBytes(64)

	// First, we'll insert all the required rows we need to satisfy the
	// foreign key constraints needed to insert a new genesis sig.
	keyID, err := db.UpsertInternalKey(ctx, InternalKey{
		RawKey:    groupKey,
		KeyFamily: asset.TaprootAssetsKeyFamily,
		KeyIndex:  keyIndex,
	})
	require.NoError(t, err)

	genesisPointID, err := upsertGenesisPoint(ctx, db, test.RandOp(t))
	require.NoError(t, err)

	// Now we'll insert an asset group key. We use a non-empty tapscript
	// root to test that we can fetch the tapscript root after the upsert,
	// even though we only store empty tapscript roots currently.
	groupID, err := db.UpsertAssetGroupKey(ctx, AssetGroupKey{
		TweakedGroupKey: groupKey,
		TapscriptRoot:   scriptRoot,
		InternalKeyID:   keyID,
		GenesisPointID:  genesisPointID,
	})
	require.NoError(t, err)

	// If we insert the very same group key, then we should get the same
	// group ID back.
	groupID2, err := db.UpsertAssetGroupKey(ctx, AssetGroupKey{
		TweakedGroupKey: groupKey,
		TapscriptRoot:   scriptRoot,
		InternalKeyID:   keyID,
		GenesisPointID:  genesisPointID,
	})
	require.NoError(t, err)

	require.Equal(t, groupID, groupID2)

	// Insert a genesis and group sig to fill out the group key view.
	genAssetID, err := upsertGenesis(
		ctx, db, genesisPointID, asset.RandGenesis(t, asset.Normal),
	)
	require.NoError(t, err)

	_, err = db.UpsertAssetGroupWitness(ctx, AssetGroupWitness{
		WitnessStack: witness,
		GenAssetID:   genAssetID,
		GroupKeyID:   groupID,
	})
	require.NoError(t, err)

	// If we fetch the group key, it should match the inserted fields.
	groupInfo, err := db.FetchGroupByGroupKey(ctx, groupKey[:])
	require.NoError(t, err)

	require.Equal(t, genAssetID, groupInfo.GenAssetID)
	require.Equal(t, groupKey, groupInfo.RawKey)
	require.EqualValues(
		t, asset.TaprootAssetsKeyFamily, groupInfo.KeyFamily,
	)
	require.Equal(t, keyIndex, groupInfo.KeyIndex)
	require.Equal(t, scriptRoot, groupInfo.TapscriptRoot)
	require.Equal(t, witness, groupInfo.WitnessStack)
}

// TestFetchGroupedAssets tests that the FetchGroupedAssets query correctly
// excludes assets with nil group keys, groups assets with matching group
// keys, and returns other asset fields accurately.
func TestFetchGroupedAssets(t *testing.T) {
	t.Parallel()

	_, assetsStore, _ := newAssetStore(t)
	ctx := context.Background()

	// Make four assets and create only two group keys. We want one asset
	// with no group, one group with only one asset, and two assets to be
	// in the same group.
	const numAssets = 4
	assetGen := newAssetGenerator(t, numAssets, 2)

	// Record the genesis information and anchor point of the third asset,
	// which is needed for reissuance into the same group.
	reissueGen := assetGen.assetGens[2]
	reissueGen.FirstPrevOut = assetGen.anchorPoints[2]

	// Need to add type variation also
	assetDescs := []assetDesc{
		{
			assetGen:    assetGen.assetGens[0],
			anchorPoint: assetGen.anchorPoints[0],
			noGroupKey:  true,
			amt:         88,
		},
		{
			assetGen:    assetGen.assetGens[1],
			anchorPoint: assetGen.anchorPoints[1],
			keyGroup:    assetGen.groupKeys[0],
			amt:         44,
		},
		{
			assetGen:    assetGen.assetGens[2],
			anchorPoint: assetGen.anchorPoints[2],
			keyGroup:    assetGen.groupKeys[1],
			amt:         22,
		},
		{
			assetGen:       assetGen.assetGens[3],
			groupAnchorGen: &reissueGen,
			anchorPoint:    assetGen.anchorPoints[3],
			keyGroup:       assetGen.groupKeys[1],
			amt:            2,
		},
	}

	assetGen.genAssets(t, assetsStore, assetDescs)

	groupedAssets, err := assetsStore.FetchGroupedAssets(ctx)
	require.Nil(t, err)

	// The one asset with no group should not be returned.
	require.Equal(t, numAssets-1, len(groupedAssets))

	// Sort the assets to match the order of the asset descriptors, for
	// easier comparison.
	sort.Slice(groupedAssets, func(i, j int) bool {
		return groupedAssets[i].Amount > groupedAssets[j].Amount
	})

	// Group keys should not match between assets 1 and 2, and match for
	// assets 2 and 3.
	require.NotEqual(
		t, groupedAssets[0].GroupKey.SerializeCompressed(),
		groupedAssets[1].GroupKey.SerializeCompressed(),
	)
	require.Equal(
		t, groupedAssets[1].GroupKey.SerializeCompressed(),
		groupedAssets[2].GroupKey.SerializeCompressed(),
	)

	// Fetch all assets to check the accuracy of other asset fields.
	allAssets, err := assetsStore.FetchAllAssets(ctx, false, false, nil)
	require.NoError(t, err)

	// Sort assets to match the order of the asset descriptors.
	sort.Slice(allAssets, func(i, j int) bool {
		return allAssets[i].Amount > allAssets[j].Amount
	})

	// Check for equality of all asset fields.
	equalityCheck := func(a *asset.Asset, b *AssetHumanReadable) {
		require.Equal(t, a.ID(), b.ID)
		require.Equal(t, a.Amount, b.Amount)
		require.Equal(t, a.LockTime, b.LockTime)
		require.Equal(t, a.RelativeLockTime, b.RelativeLockTime)
		require.Equal(t, a.Tag, b.Tag)
		require.Equal(t, a.MetaHash, b.MetaHash)
		require.Equal(t, a.Type, b.Type)
	}

	equalityCheck(allAssets[1].Asset, groupedAssets[0])
	equalityCheck(allAssets[2].Asset, groupedAssets[1])
	equalityCheck(allAssets[3].Asset, groupedAssets[2])
}

// TestTransferOutputProofDeliveryStatus tests that we can properly set the
// proof delivery status of a transfer output.
func TestTransferOutputProofDeliveryStatus(t *testing.T) {
	t.Parallel()

	// First, we'll create a new assets store. We'll use this to store the
	// asset and the outbound parcel in the database.
	_, assetsStore, db := newAssetStore(t)
	ctx := context.Background()

	// Generate a single asset.
	targetScriptKey := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
		PubKey: test.RandPubKey(t),
		KeyLocator: keychain.KeyLocator{
			Family: test.RandInt[keychain.KeyFamily](),
			Index:  uint32(test.RandInt[int32]()),
		},
	})

	assetVersionV0 := asset.V0

	const numAssets = 1
	assetGen := newAssetGenerator(t, numAssets, 1)
	assetGen.genAssets(t, assetsStore, []assetDesc{
		{
			assetGen:    assetGen.assetGens[0],
			anchorPoint: assetGen.anchorPoints[0],

			// This is the script key of the asset we'll be
			// modifying.
			scriptKey: &targetScriptKey,

			amt:          16,
			assetVersion: &assetVersionV0,
		},
	})

	// Formulate a spend delta outbound parcel. This parcel will be stored
	// in the database. We will then manipulate the proof delivery status
	// of the first transfer output.
	//
	// First, we'll generate a new anchor transaction for use in the parcel.
	newAnchorTx := wire.NewMsgTx(2)
	newAnchorTx.AddTxIn(&wire.TxIn{})
	newAnchorTx.TxIn[0].SignatureScript = []byte{}
	newAnchorTx.AddTxOut(&wire.TxOut{
		PkScript: bytes.Repeat([]byte{0x01}, 34),
		Value:    1000,
	})
	anchorTxHash := newAnchorTx.TxHash()

	// Next, we'll generate script keys for the two transfer outputs.
	newScriptKey := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
		PubKey: test.RandPubKey(t),
		KeyLocator: keychain.KeyLocator{
			Index:  uint32(rand.Int31()),
			Family: keychain.KeyFamily(rand.Int31()),
		},
	})

	newScriptKey2 := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
		PubKey: test.RandPubKey(t),
		KeyLocator: keychain.KeyLocator{
			Index:  uint32(rand.Int31()),
			Family: keychain.KeyFamily(rand.Int31()),
		},
	})

	// The outbound parcel will split the asset into two outputs. The first
	// will have an amount of 9, and the second will have the remainder of
	// the asset amount.
	newAmt := 9

	senderBlob := bytes.Repeat([]byte{0x01}, 100)
	receiverBlob := bytes.Repeat([]byte{0x02}, 100)

	newWitness := asset.Witness{
		PrevID:          &asset.PrevID{},
		TxWitness:       [][]byte{{0x01}, {0x02}},
		SplitCommitment: nil,
	}

	// Mock proof courier address.
	proofCourierAddrBytes := []byte("universerpc://localhost:10009")

	// Fetch the asset that was previously generated.
	allAssets, err := assetsStore.FetchAllAssets(ctx, true, false, nil)
	require.NoError(t, err)
	require.Len(t, allAssets, numAssets)

	inputAsset := allAssets[0]

	// Construct the outbound parcel that will be stored in the database.
	spendDelta := &tapfreighter.OutboundParcel{
		AnchorTx:           newAnchorTx,
		AnchorTxHeightHint: 1450,
		ChainFees:          int64(100),
		Inputs: []tapfreighter.TransferInput{{
			PrevID: asset.PrevID{
				OutPoint: wire.OutPoint{
					Hash:  assetGen.anchorTxs[0].TxHash(),
					Index: 0,
				},
				ID: inputAsset.ID(),
				ScriptKey: asset.ToSerialized(
					inputAsset.ScriptKey.PubKey,
				),
			},
			Amount: inputAsset.Amount,
		}},
		Outputs: []tapfreighter.TransferOutput{{
			Anchor: tapfreighter.Anchor{
				Value: 1000,
				OutPoint: wire.OutPoint{
					Hash:  anchorTxHash,
					Index: 0,
				},
				InternalKey: keychain.KeyDescriptor{
					PubKey: test.RandPubKey(t),
					KeyLocator: keychain.KeyLocator{
						Family: keychain.KeyFamily(
							rand.Int31(),
						),
						Index: uint32(
							test.RandInt[int32](),
						),
					},
				},
				TaprootAssetRoot: bytes.Repeat([]byte{0x1}, 32),
				MerkleRoot:       bytes.Repeat([]byte{0x1}, 32),
			},
			ScriptKey:             newScriptKey,
			ScriptKeyLocal:        false,
			Amount:                uint64(newAmt),
			LockTime:              1337,
			RelativeLockTime:      31337,
			WitnessData:           []asset.Witness{newWitness},
			SplitCommitmentRoot:   nil,
			AssetVersion:          asset.V0,
			ProofSuffix:           receiverBlob,
			ProofCourierAddr:      proofCourierAddrBytes,
			ProofDeliveryComplete: fn.Some[bool](false),
			Position:              0,
		}, {
			Anchor: tapfreighter.Anchor{
				Value: 1000,
				OutPoint: wire.OutPoint{
					Hash:  anchorTxHash,
					Index: 1,
				},
				InternalKey: keychain.KeyDescriptor{
					PubKey: test.RandPubKey(t),
					KeyLocator: keychain.KeyLocator{
						Family: keychain.KeyFamily(
							rand.Int31(),
						),
						Index: uint32(
							test.RandInt[int32](),
						),
					},
				},
				TaprootAssetRoot: bytes.Repeat([]byte{0x1}, 32),
				MerkleRoot:       bytes.Repeat([]byte{0x1}, 32),
			},
			ScriptKey:           newScriptKey2,
			ScriptKeyLocal:      true,
			Amount:              inputAsset.Amount - uint64(newAmt),
			WitnessData:         []asset.Witness{newWitness},
			SplitCommitmentRoot: nil,
			AssetVersion:        asset.V1,
			ProofSuffix:         senderBlob,
			Position:            1,
		}},
	}

	// Store the outbound parcel in the database.
	leaseOwner := fn.ToArray[[32]byte](test.RandBytes(32))
	leaseExpiry := time.Now().Add(time.Hour)
	require.NoError(t, assetsStore.LogPendingParcel(
		ctx, spendDelta, leaseOwner, leaseExpiry,
	))

	// At this point, we should be able to query for the log parcel, by
	// looking for all unconfirmed transfers.
	assetTransfers, err := db.QueryAssetTransfers(ctx, TransferQuery{
		PendingTransfersOnly: sqlBool(true),
	})
	require.NoError(t, err)
	require.Len(t, assetTransfers, 1)

	// This transfer's anchor transaction is unconfirmed. Therefore, the
	// anchor transaction block hash field of the transfer should be unset.
	require.Empty(t, assetTransfers[0].AnchorTxBlockHash)

	// At this point we will confirm the anchor tx on-chain.
	assetTransfer := assetTransfers[0]
	randBlockHash := test.RandHash()

	err = db.ConfirmChainAnchorTx(ctx, AnchorTxConf{
		Txid:        assetTransfer.Txid,
		BlockHash:   randBlockHash[:],
		BlockHeight: sqlInt32(441),
		TxIndex:     sqlInt32(1),
	})
	require.NoError(t, err)

	// Ensure that parcel is still pending. It should be pending due to the
	// incomplete proof delivery status of some transfer outputs.
	assetTransfers, err = db.QueryAssetTransfers(ctx, TransferQuery{
		PendingTransfersOnly: sqlBool(true),
	})
	require.NoError(t, err)
	require.Len(t, assetTransfers, 1)

	// We should also be able to find the transfer outputs.
	transferOutputs, err := db.FetchTransferOutputs(
		ctx, assetTransfers[0].ID,
	)
	require.NoError(t, err)
	require.Len(t, transferOutputs, 2)

	// Let's confirm that the proof has not been delivered for the first
	// transfer output and that the proof delivery status for the second
	// transfer output is still unset.
	require.Equal(
		t, sqlBool(false), transferOutputs[0].ProofDeliveryComplete,
	)
	require.Equal(
		t, sql.NullBool{}, transferOutputs[1].ProofDeliveryComplete,
	)

	// We will now set the status of the transfer output proof to
	// "delivered".
	//
	// nolint: lll
	err = db.SetTransferOutputProofDeliveryStatus(
		ctx, OutputProofDeliveryStatus{
			DeliveryComplete:         sqlBool(true),
			SerializedAnchorOutpoint: transferOutputs[0].AnchorOutpoint,
			Position:                 transferOutputs[0].Position,
		},
	)
	require.NoError(t, err)

	// We will check to ensure that the transfer output proof delivery
	// status has been updated correctly.
	transferOutputs, err = db.FetchTransferOutputs(
		ctx, assetTransfers[0].ID,
	)
	require.NoError(t, err)
	require.Len(t, transferOutputs, 2)

	// The proof delivery status of the first output should be set to
	// delivered (true).
	require.Equal(
		t, sqlBool(true), transferOutputs[0].ProofDeliveryComplete,
	)

	// The proof delivery status of the second output should be unset.
	require.Equal(
		t, sql.NullBool{}, transferOutputs[1].ProofDeliveryComplete,
	)

	// At this point the anchoring transaction has been confirmed on-chain
	// and the proof delivery status shows complete for all applicable
	// transfer outputs. Therefore, we should not be able to find any
	// pending transfers.
	assetTransfers, err = db.QueryAssetTransfers(ctx, TransferQuery{
		PendingTransfersOnly: sqlBool(true),
	})
	require.NoError(t, err)
	require.Len(t, assetTransfers, 0)

	// Given that the asset transfer is completely finalised, we should be
	// able to find it among the confirmed transfers. We will test this by
	// retrieving the transfer by not specifying the pending transfers only
	// flag and, in another attempt, by setting the flag to false.
	assetTransfers, err = db.QueryAssetTransfers(ctx, TransferQuery{})
	require.NoError(t, err)
	require.Len(t, assetTransfers, 1)

	assetTransfers, err = db.QueryAssetTransfers(ctx, TransferQuery{
		PendingTransfersOnly: sqlBool(false),
	})
	require.NoError(t, err)
	require.Len(t, assetTransfers, 1)

	// Ensure that the anchor transaction is confirmed on-chain by verifying
	// that the anchor transaction block hash field on the transfer is
	// correctly set.
	require.Equal(
		t, randBlockHash[:], assetTransfers[0].AnchorTxBlockHash,
	)
}

func TestQueryAssetBurns(t *testing.T) {
	t.Parallel()

	// First, we'll create a new assets store. We'll use this to store the
	// asset and the outbound parcel in the database.
	_, assetsStore, db := newAssetStore(t)
	ctx := context.Background()

	// Generate a single asset.
	targetScriptKey := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
		PubKey: test.RandPubKey(t),
		KeyLocator: keychain.KeyLocator{
			Family: test.RandInt[keychain.KeyFamily](),
			Index:  uint32(test.RandInt[int32]()),
		},
	})

	assetVersionV0 := asset.V0

	const numAssets = 1
	assetGen := newAssetGenerator(t, numAssets, 1)
	assetGen.genAssets(t, assetsStore, []assetDesc{
		{
			assetGen:    assetGen.assetGens[0],
			anchorPoint: assetGen.anchorPoints[0],

			// This is the script key of the asset we'll be
			// modifying.
			scriptKey: &targetScriptKey,

			amt:          16,
			assetVersion: &assetVersionV0,
		},
	})

	// Formulate a spend delta outbound parcel. This parcel will be stored
	// in the database. We will then manipulate the proof delivery status
	// of the first transfer output.
	//
	// First, we'll generate a new anchor transaction for use in the parcel.
	newAnchorTx := wire.NewMsgTx(2)
	newAnchorTx.AddTxIn(&wire.TxIn{})
	newAnchorTx.TxIn[0].SignatureScript = []byte{}
	newAnchorTx.AddTxOut(&wire.TxOut{
		PkScript: bytes.Repeat([]byte{0x01}, 34),
		Value:    1000,
	})
	anchorTxHash := newAnchorTx.TxHash()

	// Next, we'll generate script keys for the two transfer outputs.
	newScriptKey := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
		PubKey: test.RandPubKey(t),
		KeyLocator: keychain.KeyLocator{
			Index:  uint32(rand.Int31()),
			Family: keychain.KeyFamily(rand.Int31()),
		},
	})

	newScriptKey2 := asset.NewScriptKeyBip86(keychain.KeyDescriptor{
		PubKey: test.RandPubKey(t),
		KeyLocator: keychain.KeyLocator{
			Index:  uint32(rand.Int31()),
			Family: keychain.KeyFamily(rand.Int31()),
		},
	})

	// The outbound parcel will split the asset into two outputs. The first
	// will have an amount of 9, and the second will have the remainder of
	// the asset amount.
	newAmt := 9

	senderBlob := bytes.Repeat([]byte{0x01}, 100)
	receiverBlob := bytes.Repeat([]byte{0x02}, 100)

	newWitness := asset.Witness{
		PrevID:          &asset.PrevID{},
		TxWitness:       [][]byte{{0x01}, {0x02}},
		SplitCommitment: nil,
	}

	// Mock proof courier address.
	proofCourierAddrBytes := []byte("universerpc://localhost:10009")

	// Fetch the asset that was previously generated.
	allAssets, err := assetsStore.FetchAllAssets(ctx, true, false, nil)
	require.NoError(t, err)
	require.Len(t, allAssets, numAssets)

	inputAsset := allAssets[0]

	// Construct the outbound parcel that will be stored in the database.
	spendDelta := &tapfreighter.OutboundParcel{
		AnchorTx:           newAnchorTx,
		AnchorTxHeightHint: 1450,
		ChainFees:          int64(100),
		Inputs: []tapfreighter.TransferInput{{
			PrevID: asset.PrevID{
				OutPoint: wire.OutPoint{
					Hash:  assetGen.anchorTxs[0].TxHash(),
					Index: 0,
				},
				ID: inputAsset.ID(),
				ScriptKey: asset.ToSerialized(
					inputAsset.ScriptKey.PubKey,
				),
			},
			Amount: inputAsset.Amount,
		}},
		Outputs: []tapfreighter.TransferOutput{{
			Anchor: tapfreighter.Anchor{
				Value: 1000,
				OutPoint: wire.OutPoint{
					Hash:  anchorTxHash,
					Index: 0,
				},
				InternalKey: keychain.KeyDescriptor{
					PubKey: test.RandPubKey(t),
					KeyLocator: keychain.KeyLocator{
						Family: keychain.KeyFamily(
							rand.Int31(),
						),
						Index: uint32(
							test.RandInt[int32](),
						),
					},
				},
				TaprootAssetRoot: bytes.Repeat([]byte{0x1}, 32),
				MerkleRoot:       bytes.Repeat([]byte{0x1}, 32),
			},
			ScriptKey:             newScriptKey,
			ScriptKeyLocal:        false,
			Amount:                uint64(newAmt),
			LockTime:              1337,
			RelativeLockTime:      31337,
			WitnessData:           []asset.Witness{newWitness},
			SplitCommitmentRoot:   nil,
			AssetVersion:          asset.V0,
			ProofSuffix:           receiverBlob,
			ProofCourierAddr:      proofCourierAddrBytes,
			ProofDeliveryComplete: fn.Some[bool](false),
			Position:              0,
		}, {
			Anchor: tapfreighter.Anchor{
				Value: 1000,
				OutPoint: wire.OutPoint{
					Hash:  anchorTxHash,
					Index: 1,
				},
				InternalKey: keychain.KeyDescriptor{
					PubKey: test.RandPubKey(t),
					KeyLocator: keychain.KeyLocator{
						Family: keychain.KeyFamily(
							rand.Int31(),
						),
						Index: uint32(
							test.RandInt[int32](),
						),
					},
				},
				TaprootAssetRoot: bytes.Repeat([]byte{0x1}, 32),
				MerkleRoot:       bytes.Repeat([]byte{0x1}, 32),
			},
			ScriptKey:           newScriptKey2,
			ScriptKeyLocal:      true,
			Amount:              inputAsset.Amount - uint64(newAmt),
			WitnessData:         []asset.Witness{newWitness},
			SplitCommitmentRoot: nil,
			AssetVersion:        asset.V1,
			ProofSuffix:         senderBlob,
			Position:            1,
		}},
	}

	// Store the outbound parcel in the database.
	leaseOwner := fn.ToArray[[32]byte](test.RandBytes(32))
	leaseExpiry := time.Now().Add(time.Hour)
	require.NoError(t, assetsStore.LogPendingParcel(
		ctx, spendDelta, leaseOwner, leaseExpiry,
	))

	// At this point, we should be able to query for the log parcel, by
	// looking for all unconfirmed transfers.
	assetTransfers, err := db.QueryAssetTransfers(ctx, TransferQuery{
		PendingTransfersOnly: sqlBool(true),
	})
	require.NoError(t, err)
	require.Len(t, assetTransfers, 1)

	// This transfer's anchor transaction is unconfirmed. Therefore, the
	// anchor transaction block hash field of the transfer should be unset.
	require.Empty(t, assetTransfers[0].AnchorTxBlockHash)

	// At this point we will confirm the anchor tx on-chain.
	assetTransfer := assetTransfers[0]
	randBlockHash := test.RandHash()

	err = db.ConfirmChainAnchorTx(ctx, AnchorTxConf{
		Txid:        assetTransfer.Txid,
		BlockHash:   randBlockHash[:],
		BlockHeight: sqlInt32(441),
		TxIndex:     sqlInt32(1),
	})
	require.NoError(t, err)

	// We should also be able to find the transfer outputs.
	transferOutputs, err := db.FetchTransferOutputs(
		ctx, assetTransfers[0].ID,
	)
	require.NoError(t, err)
	require.Len(t, transferOutputs, 2)

	// We will now set the status of the transfer output proof to
	// "delivered".
	//
	// nolint: lll
	err = db.SetTransferOutputProofDeliveryStatus(
		ctx, OutputProofDeliveryStatus{
			DeliveryComplete:         sqlBool(true),
			SerializedAnchorOutpoint: transferOutputs[0].AnchorOutpoint,
			Position:                 transferOutputs[0].Position,
		},
	)
	require.NoError(t, err)

	// Given that the asset transfer is completely finalised, we should be
	// able to find it among the confirmed transfers. We will test this by
	// retrieving the transfer by not specifying the pending transfers only
	// flag and, in another attempt, by setting the flag to false.
	assetTransfers, err = db.QueryAssetTransfers(ctx, TransferQuery{})
	require.NoError(t, err)
	require.Len(t, assetTransfers, 1)

	// Let's insert a burn.
	assetID := inputAsset.ID()

	_, err = assetsStore.db.InsertBurn(ctx, sqlc.InsertBurnParams{
		TransferID: assetTransfers[0].ID,
		Note: sql.NullString{
			String: "burn",
			Valid:  true,
		},
		AssetID:  assetID[:],
		GroupKey: nil,
		Amount:   424242,
	})
	require.NoError(t, err)

	burns, err := assetsStore.QueryBurns(ctx, sqlc.QueryBurnsParams{})

	// We should have one burn.
	require.NoError(t, err)
	require.Len(t, burns, 1)
	require.Equal(t, inputAsset.Type, burns[0].AssetType)

	_, err = assetsStore.db.InsertBurn(ctx, sqlc.InsertBurnParams{
		TransferID: assetTransfers[0].ID,
		Note: sql.NullString{
			String: "burn",
			Valid:  true,
		},
		AssetID:  assetID[:],
		GroupKey: nil,
		Amount:   424242,
	})
	require.NoError(t, err)

	// If we filter burns by the asset ID we should have 2 burns.
	burns, err = assetsStore.QueryBurns(ctx, sqlc.QueryBurnsParams{
		AssetID: assetID[:],
	})
	require.NoError(t, err)
	require.Len(t, burns, 2)
}

func TestQueryAssetBalances(t *testing.T) {
	t.Parallel()

	_, assetsStore, _ := newAssetStore(t)
	ctx := context.Background()

	// First, we'll generate 3 assets, two of them sharing the same anchor
	// transaction, but all having distinct asset IDs.
	const numAssets = 4
	const numGroups = 2
	assetGen := newAssetGenerator(t, numAssets, numGroups)
	assetDesc := []assetDesc{
		{
			assetGen:    assetGen.assetGens[0],
			anchorPoint: assetGen.anchorPoints[0],
			keyGroup:    assetGen.groupKeys[0],
			amt:         16,
		},
		{
			assetGen:    assetGen.assetGens[1],
			anchorPoint: assetGen.anchorPoints[0],
			keyGroup:    assetGen.groupKeys[1],
			amt:         10,
		},
		{
			assetGen:            assetGen.assetGens[2],
			anchorPoint:         assetGen.anchorPoints[1],
			keyGroup:            assetGen.groupKeys[0],
			groupAnchorGen:      &assetGen.assetGens[0],
			groupAnchorGenPoint: &assetGen.anchorPoints[0],
			amt:                 6,
		},
		{
			assetGen:    assetGen.assetGens[3],
			anchorPoint: assetGen.anchorPoints[3],
			noGroupKey:  true,
			amt:         4,
		},
	}
	genAssets, _ := assetGen.genAssets(t, assetsStore, assetDesc)

	// Loop through assetDesc and sum the amt values
	totalBalances := uint64(0)
	for _, desc := range assetDesc {
		totalBalances += desc.amt
	}
	totalGroupedBalances := totalBalances - assetDesc[3].amt

	// At first, none of the assets should be leased.
	includeLeased := false
	balances, err := assetsStore.QueryBalancesByAsset(
		ctx, nil, includeLeased, fn.None[asset.ScriptKeyType](),
	)
	require.NoError(t, err)
	balancesByGroup, err := assetsStore.QueryAssetBalancesByGroup(
		ctx, nil, includeLeased, fn.None[asset.ScriptKeyType](),
	)
	require.NoError(t, err)
	require.Len(t, balances, numAssets)
	require.Len(t, balancesByGroup, len(assetGen.groupKeys))

	balanceSum := uint64(0)
	for _, balance := range balances {
		balanceSum += balance.Balance
	}
	require.Equal(t, totalBalances, balanceSum)

	balanceByGroupSum := uint64(0)
	for _, balance := range balancesByGroup {
		balanceByGroupSum += balance.Balance
	}
	require.Equal(t, totalGroupedBalances, balanceByGroupSum)

	// Verify that the new genesis info fields are populated correctly for
	// each group balance. The genesis info should match the group anchor
	// genesis (the first asset minted in each group).
	//
	// Build expected maps using the actual tweaked group keys from the
	// generated assets (not the raw internal keys from assetGen.groupKeys).
	// Assets 0 and 1 are the anchors for groups 0 and 1 respectively.
	group0Key := asset.ToSerialized(&genAssets[0].GroupKey.GroupPubKey)
	group1Key := asset.ToSerialized(&genAssets[1].GroupKey.GroupPubKey)

	expectedAnchorGenesis := map[asset.SerializedKey]asset.Genesis{
		group0Key: genAssets[0].Genesis,
		group1Key: genAssets[1].Genesis,
	}
	expectedAnchorPoints := map[asset.SerializedKey]wire.OutPoint{
		group0Key: assetGen.anchorPoints[0],
		group1Key: assetGen.anchorPoints[0],
	}

	for groupKey, balance := range balancesByGroup {
		gen := balance.Genesis.UnwrapToPtr()
		require.NotNil(t, gen, "group %x missing genesis", groupKey)

		// The genesis should match the group's anchor genesis,
		// including its genesis point.
		require.Equal(t, expectedAnchorGenesis[groupKey], *gen,
			"group %x has wrong genesis", groupKey)
		require.Equal(t, expectedAnchorPoints[groupKey],
			gen.FirstPrevOut, "group %x has wrong genesis point",
			groupKey)
	}

	// Now we lease the first asset for 1 hour. This will cause the second
	// one also to be leased, since it's on the same anchor transaction. The
	// second asset is in its own group, so when leased, the entire group is
	// leased.
	leaseOwner := fn.ToArray[[32]byte](test.RandBytes(32))
	leaseExpiry := time.Now().Add(time.Hour)
	err = assetsStore.LeaseCoins(
		ctx, leaseOwner, leaseExpiry, assetGen.anchorPoints[0],
	)
	require.NoError(t, err)
	// With the first two assets leased, the total balance of unleased
	// assets is the sum of the third and fourth asset.
	totalUnleasedBalances := assetDesc[2].amt + assetDesc[3].amt
	// The total of unleased grouped assets is only the third asset.
	totalUnleasedGroupedBalances := assetDesc[2].amt

	// Only two assets should be returned that is not leased.
	unleasedBalances, err := assetsStore.QueryBalancesByAsset(
		ctx, nil, includeLeased, fn.None[asset.ScriptKeyType](),
	)
	require.NoError(t, err)
	require.Len(t, unleasedBalances, numAssets-2)

	// Only one group should be returned that is not leased.
	unleasedBalancesByGroup, err := assetsStore.QueryAssetBalancesByGroup(
		ctx, nil, includeLeased, fn.None[asset.ScriptKeyType](),
	)
	require.NoError(t, err)
	require.Len(t, unleasedBalancesByGroup, numGroups-1)

	unleasedBalanceSum := uint64(0)
	for _, balance := range unleasedBalances {
		unleasedBalanceSum += balance.Balance
	}
	require.Equal(t, totalUnleasedBalances, unleasedBalanceSum)

	unleasedBalanceByGroupSum := uint64(0)
	for _, balance := range unleasedBalancesByGroup {
		unleasedBalanceByGroupSum += balance.Balance
	}
	require.Equal(
		t, totalUnleasedGroupedBalances, unleasedBalanceByGroupSum,
	)

	// Now we'll query with the leased assets included. This should return
	// the same results as when the assets where unleased.
	includeLeased = true
	includeLeasedBalances, err := assetsStore.QueryBalancesByAsset(
		ctx, nil, includeLeased, fn.None[asset.ScriptKeyType](),
	)
	require.NoError(t, err)
	require.Len(t, includeLeasedBalances, numAssets)
	includeLeasedBalByGroup, err := assetsStore.QueryAssetBalancesByGroup(
		ctx, nil, includeLeased, fn.None[asset.ScriptKeyType](),
	)
	require.NoError(t, err)
	require.Len(t, includeLeasedBalByGroup, len(assetGen.groupKeys))

	leasedBalanceSum := uint64(0)
	for _, balance := range includeLeasedBalances {
		leasedBalanceSum += balance.Balance
	}
	require.Equal(t, totalBalances, leasedBalanceSum)

	leasedBalanceByGroupSum := uint64(0)
	for _, balance := range includeLeasedBalByGroup {
		leasedBalanceByGroupSum += balance.Balance
	}
	require.Equal(t, totalGroupedBalances, leasedBalanceByGroupSum)
}

func TestQueryAssetBalancesCustomChannelFunding(t *testing.T) {
	t.Parallel()

	_, assetsStore, _ := newAssetStore(t)
	ctx := context.Background()

	// First, we'll generate 2 assets, one of them having a script key that
	// is the typical funding script key.
	const numAssets = 2
	const numGroups = 1
	assetGen := newAssetGenerator(t, numAssets, numGroups)

	fundingKey := tapscript.NewChannelFundingScriptTree()
	xOnlyKey, _ := schnorr.ParsePubKey(
		schnorr.SerializePubKey(fundingKey.TaprootKey),
	)
	fundingScriptKey := asset.ScriptKey{
		PubKey: xOnlyKey,
		TweakedScriptKey: &asset.TweakedScriptKey{
			RawKey: keychain.KeyDescriptor{
				PubKey: fundingKey.InternalKey,
			},
			Type: asset.ScriptKeyScriptPathChannel,
		},
	}

	assetDesc := []assetDesc{
		{
			assetGen:    assetGen.assetGens[0],
			anchorPoint: assetGen.anchorPoints[0],
			keyGroup:    assetGen.groupKeys[0],
			amt:         8,
			scriptKey:   &fundingScriptKey,
		},
		{
			assetGen:    assetGen.assetGens[1],
			anchorPoint: assetGen.anchorPoints[1],
			keyGroup:    assetGen.groupKeys[0],
			amt:         12,
		},
	}
	assetGen.genAssets(t, assetsStore, assetDesc)

	// Hit both balance queries, they should return the same result.
	includeLeased := false
	balances, err := assetsStore.QueryBalancesByAsset(
		ctx, nil, includeLeased, fn.None[asset.ScriptKeyType](),
	)
	require.NoError(t, err)
	balancesByGroup, err := assetsStore.QueryAssetBalancesByGroup(
		ctx, nil, includeLeased, fn.None[asset.ScriptKeyType](),
	)
	require.NoError(t, err)
	require.Len(t, balances, numAssets-1)
	require.Len(t, balancesByGroup, numAssets-1)

	// Both sums should be equal to the amount of the second asset; the
	// asset that is not part of a custom channel funding tx.
	balanceSum := uint64(0)
	for _, balance := range balances {
		balanceSum += balance.Balance
	}
	require.Equal(t, assetDesc[1].amt, balanceSum)

	balanceByGroupSum := uint64(0)
	for _, balance := range balancesByGroup {
		balanceByGroupSum += balance.Balance
	}
	require.Equal(t, assetDesc[1].amt, balanceByGroupSum)

	// If we explicitly query for channel related script keys, we should get
	// just those assets.
	balances, err = assetsStore.QueryBalancesByAsset(
		ctx, nil, includeLeased,
		fn.Some(asset.ScriptKeyScriptPathChannel),
	)
	require.NoError(t, err)
	balancesByGroup, err = assetsStore.QueryAssetBalancesByGroup(
		ctx, nil, includeLeased,
		fn.Some(asset.ScriptKeyScriptPathChannel),
	)
	require.NoError(t, err)
	require.Len(t, balances, numAssets-1)
	require.Len(t, balancesByGroup, numAssets-1)

	balanceSum = uint64(0)
	for _, balance := range balances {
		balanceSum += balance.Balance
	}
	require.Equal(t, assetDesc[0].amt, balanceSum)

	balanceByGroupSum = uint64(0)
	for _, balance := range balancesByGroup {
		balanceByGroupSum += balance.Balance
	}
	require.Equal(t, assetDesc[0].amt, balanceByGroupSum)
}

// TestQueryAssetBalancesByGroupNoWitnessAnchor tests that a group's balance
// is still reported when its genesis_point_id points at a genesis with no
// locally known witness, e.g. after an address registers a new, unreceived
// tranche of the group.
func TestQueryAssetBalancesByGroupNoWitnessAnchor(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, assetsStore, db := newAssetStore(t)

	assetGen := newAssetGenerator(t, 1, 1)
	groupPriv := assetGen.groupKeys[0]

	const witnessedAmt = uint64(1000)
	descs := []assetDesc{
		{
			assetGen:    assetGen.assetGens[0],
			anchorPoint: assetGen.anchorPoints[0],
			keyGroup:    groupPriv,
			amt:         witnessedAmt,
		},
	}
	newAssets, _ := assetGen.genAssets(t, assetsStore, descs)
	require.Len(t, newAssets, 1)
	witnessedGenesis := newAssets[0].Genesis
	groupKey := newAssets[0].GroupKey
	require.NotNil(t, groupKey)

	balances, err := assetsStore.QueryAssetBalancesByGroup(
		ctx, nil, false, fn.None[asset.ScriptKeyType](),
	)
	require.NoError(t, err)
	require.Len(t, balances, 1)

	// Register an address for a new, unreceived tranche of the same
	// group. This repoints genesis_point_id at a genesis with no
	// witness, via the ON CONFLICT DO UPDATE main already relies on.
	unreceivedPointBytes, err := encodeOutpoint(test.RandOp(t))
	require.NoError(t, err)
	unreceivedPointID, err := db.UpsertGenesisPoint(
		ctx, unreceivedPointBytes,
	)
	require.NoError(t, err)

	internalKeyID, err := db.UpsertInternalKey(ctx, InternalKey{
		RawKey: groupKey.GroupPubKey.SerializeCompressed(),
	})
	require.NoError(t, err)

	_, err = db.UpsertAssetGroupKey(ctx, AssetGroupKey{
		Version: int32(groupKey.Version),
		TweakedGroupKey: groupKey.GroupPubKey.
			SerializeCompressed(),
		InternalKeyID:  internalKeyID,
		GenesisPointID: unreceivedPointID,
	})
	require.NoError(t, err)

	// The balance and representative genesis should still come from the
	// witnessed tranche, not the witness-less anchor pointer.
	balances, err = assetsStore.QueryAssetBalancesByGroup(
		ctx, nil, false, fn.None[asset.ScriptKeyType](),
	)
	require.NoError(t, err)
	require.Len(t, balances, 1)

	for _, balance := range balances {
		require.Equal(t, witnessedAmt, balance.Balance)

		gen := balance.Genesis.UnwrapToPtr()
		require.NotNil(t, gen)
		require.Equal(t, witnessedGenesis, *gen)
	}
}

// TestQueryAssetBalancesByGroupSharedGenesisPoint tests that when multiple
// tranches of a group share a genesis point (e.g. a multi-asset-group mint),
// the representative genesis is picked deterministically rather than
// whichever row the backend happens to return last.
func TestQueryAssetBalancesByGroupSharedGenesisPoint(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, assetsStore, _ := newAssetStore(t)

	assetGen := newAssetGenerator(t, 2, 1)
	groupPriv := assetGen.groupKeys[0]
	sharedAnchor := assetGen.anchorPoints[0]

	const (
		firstAmt  = uint64(1000)
		secondAmt = uint64(2500)
	)
	descs := []assetDesc{
		{
			assetGen:    assetGen.assetGens[0],
			anchorPoint: sharedAnchor,
			keyGroup:    groupPriv,
			amt:         firstAmt,
		},
		{
			assetGen:    assetGen.assetGens[1],
			anchorPoint: sharedAnchor,

			// Pin the group-key tweak to tranche 0's genesis so
			// both tranches land in the same group despite having
			// distinct genesis identities.
			groupAnchorGen:      &assetGen.assetGens[0],
			groupAnchorGenPoint: &sharedAnchor,
			keyGroup:            groupPriv,
			amt:                 secondAmt,
		},
	}
	newAssets, _ := assetGen.genAssets(t, assetsStore, descs)
	require.Len(t, newAssets, 2)
	require.Equal(
		t, newAssets[0].Genesis.FirstPrevOut,
		newAssets[1].Genesis.FirstPrevOut,
	)

	balances, err := assetsStore.QueryAssetBalancesByGroup(
		ctx, nil, false, fn.None[asset.ScriptKeyType](),
	)
	require.NoError(t, err)
	require.Len(t, balances, 1)

	for _, balance := range balances {
		require.Equal(t, firstAmt+secondAmt, balance.Balance)

		// Representative genesis should be the first-witnessed
		// tranche. Comparing the asset IDs proves which tranche was
		// picked.
		gen := balance.Genesis.UnwrapToPtr()
		require.NotNil(t, gen)
		require.Equal(t, newAssets[0].Genesis.ID(), gen.ID())
		require.Equal(t, newAssets[0].Genesis, *gen)
	}

	// The pick must stay stable across repeated calls.
	balancesAgain, err := assetsStore.QueryAssetBalancesByGroup(
		ctx, nil, false, fn.None[asset.ScriptKeyType](),
	)
	require.NoError(t, err)
	for key, balance := range balances {
		require.Equal(t, balance.Genesis, balancesAgain[key].Genesis)
	}
}

// TestShouldSkipAssetCreation tests the behavior of the shouldSkipAssetCreation
// function for various asset transfer output scenarios.
func TestShouldSkipAssetCreation(t *testing.T) {
	t.Parallel()

	prevID := asset.PrevID{
		OutPoint:  test.RandOp(t),
		ID:        asset.RandID(t),
		ScriptKey: asset.RandSerializedKey(t),
	}

	testCases := []struct {
		name          string
		output        TransferOutputRow
		scriptKey     asset.ScriptKey
		witnessData   []asset.Witness
		expectedSkip  bool
		expectedSpent bool
	}{
		{
			name: "tombstone asset",
			output: TransferOutputRow{
				Amount:     0,
				OutputType: int16(tappsbt.TypeSplitRoot),
			},
			scriptKey:     asset.NUMSScriptKey,
			witnessData:   nil,
			expectedSkip:  false,
			expectedSpent: true,
		},
		{
			name: "burn asset",
			output: TransferOutputRow{
				Amount: 100,
			},
			scriptKey: asset.ScriptKey{
				PubKey: asset.DeriveBurnKey(prevID),
			},
			witnessData: []asset.Witness{{
				PrevID: &prevID,
			}},
			expectedSkip:  false,
			expectedSpent: true,
		},
		{
			name: "local script key asset",
			output: TransferOutputRow{
				Amount:         100,
				ScriptKeyLocal: true,
			},
			scriptKey: asset.ScriptKey{
				PubKey: test.RandPubKey(t),
			},
			witnessData:   nil,
			expectedSkip:  false,
			expectedSpent: false,
		},
		{
			name: "remote pedersen asset",
			output: TransferOutputRow{
				Amount: 100,
			},
			scriptKey: asset.ScriptKey{
				TweakedScriptKey: &asset.TweakedScriptKey{
					Type: asset.ScriptKeyUniquePedersen,
				},
				PubKey: test.RandPubKey(t),
			},
			witnessData:   nil,
			expectedSkip:  true,
			expectedSpent: false,
		},
		{
			name: "local pedersen asset",
			output: TransferOutputRow{
				Amount:         100,
				ScriptKeyLocal: true,
			},
			scriptKey: asset.ScriptKey{
				TweakedScriptKey: &asset.TweakedScriptKey{
					Type: asset.ScriptKeyUniquePedersen,
				},
				PubKey: test.RandPubKey(t),
			},
			witnessData:   nil,
			expectedSkip:  false,
			expectedSpent: false,
		},
	}

	// Run each test case.
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			skip, spent := shouldSkipAssetCreation(
				tc.output, tc.scriptKey, tc.witnessData,
			)

			require.Equal(t, tc.expectedSkip, skip)
			require.Equal(t, tc.expectedSpent, spent)
		})
	}
}

// createTestProofWithAnchor creates an annotated proof with specific anchor
// index.
func createTestProofWithAnchor(t *testing.T, testAsset *asset.Asset,
	anchorIndex uint32) *proof.AnnotatedProof {

	var blockHash chainhash.Hash
	_, err := rand.Read(blockHash[:])
	require.NoError(t, err)

	anchorTx := wire.NewMsgTx(2)
	anchorTx.AddTxIn(&wire.TxIn{})

	// Add enough outputs to cover the requested index
	for i := uint32(0); i <= anchorIndex; i++ {
		anchorTx.AddTxOut(&wire.TxOut{
			PkScript: bytes.Repeat([]byte{0x01}, 34),
			Value:    10,
		})
	}

	assetRoot, err := commitment.NewAssetCommitment(testAsset)
	require.NoError(t, err)

	commitVersion := test.RandFlip(nil, fn.Ptr(commitment.TapCommitmentV2))
	taprootAssetRoot, err := commitment.NewTapCommitment(
		commitVersion, assetRoot,
	)
	require.NoError(t, err)

	testProof := randProof(t, testAsset)
	proofBlob, err := testProof.Bytes()
	require.NoError(t, err)

	assetID := testAsset.ID()
	anchorPoint := wire.OutPoint{
		Hash:  anchorTx.TxHash(),
		Index: anchorIndex,
	}

	return &proof.AnnotatedProof{
		Locator: proof.Locator{
			AssetID:   &assetID,
			ScriptKey: *testAsset.ScriptKey.PubKey,
		},
		Blob: proofBlob,
		AssetSnapshot: &proof.AssetSnapshot{
			Asset:             testAsset,
			OutPoint:          anchorPoint,
			AnchorBlockHash:   blockHash,
			AnchorBlockHeight: uint32(test.RandIntn(1000) + 1),
			AnchorTxIndex:     test.RandInt[uint32](),
			AnchorTx:          anchorTx,
			OutputIndex:       anchorIndex,
			InternalKey:       test.RandPubKey(t),
			ScriptRoot:        taprootAssetRoot,
		},
	}
}

// TestUpsertAssetsWithSplitCommitments tests that split commitment data is
// properly stored and retrieved during asset upsert operations.
func TestUpsertAssetsWithSplitCommitments(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name           string
		hasSplitCommit bool
		splitValue     uint64
	}{
		{
			name:           "asset with split commitment",
			hasSplitCommit: true,
			splitValue:     12345,
		},
		{
			name:           "asset without split commitment",
			hasSplitCommit: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			dbHandle := NewDbHandle(t)

			testAsset := randAsset(t)

			var expectedHash mssmt.NodeHash
			if tc.hasSplitCommit {
				splitHash := test.RandBytes(32)
				copy(expectedHash[:], splitHash)

				rootNode := mssmt.NewComputedNode(
					expectedHash, tc.splitValue,
				)
				testAsset.SplitCommitmentRoot = rootNode
			}

			annotatedProof := createTestProofWithAnchor(
				t, testAsset, 0,
			)

			vProofs, err := proof.VerifyAnnotatedProofsWithVerifier(
				ctx,
				snapshotVerifier{
					snapshot: annotatedProof.AssetSnapshot,
				},
				proof.MockVerifierCtx, annotatedProof,
			)
			require.NoError(t, err)

			err = dbHandle.AssetStore.ImportVerifiedProofs(
				ctx, false, vProofs...,
			)
			require.NoError(t, err)

			assets, err := dbHandle.AssetStore.FetchAllAssets(
				ctx, false, false, nil,
			)
			require.NoError(t, err)
			require.Len(t, assets, 1)

			dbAsset := assets[0].Asset

			root := dbAsset.SplitCommitmentRoot
			if tc.hasSplitCommit {
				require.NotNil(t, root)
				gotHash := root.NodeHash()
				require.Equal(t, expectedHash, gotHash)
				require.Equal(
					t, tc.splitValue, root.NodeSum(),
				)
			} else {
				require.Nil(
					t, root,
					"Split commitment root should be nil",
				)
			}
		})
	}
}

// TestRestoreGroupWitness verifies that a transferred asset's group witness
// can be recovered from the genesis asset in its proof file.
func TestRestoreGroupWitness(t *testing.T) {
	t.Parallel()

	anchorTx := wire.NewMsgTx(2)
	anchorTx.AddTxOut(&wire.TxOut{Value: 1000})
	anchorTx.AddTxOut(&wire.TxOut{Value: 1000})
	block := wire.MsgBlock{Transactions: []*wire.MsgTx{anchorTx}}
	genesisProof := proof.RandProof(
		t, asset.RandGenesis(t, asset.Normal), test.RandPubKey(t),
		block, 0, 1,
	)
	require.True(t, genesisProof.Asset.HasGenesisWitnessForGroup())
	expectedWitness := genesisProof.Asset.PrevWitnesses[0].TxWitness

	proofFile, err := proof.NewFile(proof.V0, genesisProof)
	require.NoError(t, err)

	var proofBuf bytes.Buffer
	require.NoError(t, proofFile.Encode(&proofBuf))

	transferredAsset := genesisProof.Asset.Copy()
	transferredAsset.GroupKey.Witness = nil
	transferredAsset.PrevWitnesses = []asset.Witness{{}}
	require.False(t, transferredAsset.HasGenesisWitnessForGroup())

	err = restoreGroupWitness(transferredAsset, proofBuf.Bytes())
	require.NoError(t, err)
	require.Equal(t, expectedWitness, transferredAsset.GroupKey.Witness)

	// The genesis proof of a group anchor carries the group key reveal.
	// The raw key, version and roots of the group are taken from it, so
	// the wallet can re-derive the group later.
	internalKey := test.RandPubKey(t)
	customRoot := fn.Some(chainhash.Hash(test.RandBytes(32)))
	reveal, err := asset.NewGroupKeyRevealV1(
		asset.PedersenVersion, *internalKey,
		genesisProof.Asset.Genesis.ID(), customRoot,
	)
	require.NoError(t, err)
	genesisProof.GroupKeyReveal = &reveal

	proofFile, err = proof.NewFile(proof.V0, genesisProof)
	require.NoError(t, err)
	proofBuf.Reset()
	require.NoError(t, proofFile.Encode(&proofBuf))

	transferredAsset = genesisProof.Asset.Copy()
	transferredAsset.GroupKey.Witness = nil
	transferredAsset.PrevWitnesses = []asset.Witness{{}}

	err = restoreGroupWitness(transferredAsset, proofBuf.Bytes())
	require.NoError(t, err)
	require.Equal(t, expectedWitness, transferredAsset.GroupKey.Witness)
	require.True(t, transferredAsset.GroupKey.RawKey.PubKey.IsEqual(
		internalKey,
	))
	require.Equal(t, asset.GroupKeyV1, transferredAsset.GroupKey.Version)
	require.Equal(
		t, customRoot, transferredAsset.GroupKey.CustomTapscriptRoot,
	)
	require.Equal(
		t, reveal.TapscriptRoot(),
		transferredAsset.GroupKey.TapscriptRoot,
	)
}

// TestFetchOrphanUTXOs tests that FetchOrphanUTXOs:
// 1. Filters out UTXOs with missing signing info (KeyFamily=0 AND KeyIndex=0)
// 2. Respects the MaxOrphanUTXOs limit.
func TestFetchOrphanUTXOs(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name           string
		utxosToInsert  [][2]int32
		unknownKeyType bool
		expectedCount  int
		checkFunc      func(t *testing.T,
			orphans []*tapfreighter.ZeroValueInput)
	}{
		{
			name:           "filters missing signing info",
			unknownKeyType: true,
			utxosToInsert: [][2]int32{
				{212, 5}, // Valid signing info.
				{0, 0},   // Missing signing info.
			},
			expectedCount: 1,
			checkFunc: func(t *testing.T,
				orphans []*tapfreighter.ZeroValueInput) {

				require.Equal(
					t, keychain.KeyFamily(212),
					orphans[0].InternalKey.Family,
				)
				require.Equal(
					t, uint32(5),
					orphans[0].InternalKey.Index,
				)
			},
		},
		{
			name: "respects max limit",
			// Insert MaxOrphanUTXOs + 10 UTXOs with valid signing
			// info.
			utxosToInsert: func() [][2]int32 {
				utxos := make([][2]int32, MaxOrphanUTXOs+10)
				for i := range utxos {
					utxos[i] = [2]int32{
						int32(i + 1), int32(i + 1),
					}
				}
				return utxos
			}(),
			expectedCount: MaxOrphanUTXOs,
			checkFunc: func(t *testing.T,
				orphans []*tapfreighter.ZeroValueInput) {

				// Verify all returned UTXOs have valid signing
				// info.
				for _, orphan := range orphans {
					require.NotZero(
						t, orphan.InternalKey.Family,
					)
					require.NotZero(
						t, orphan.InternalKey.Index,
					)
				}
			},
		},
		{
			name: "ignores invalid even if total exceeds limit",
			utxosToInsert: func() [][2]int32 {
				utxos := make([][2]int32, 0, MaxOrphanUTXOs+1)

				// Add MaxOrphanUTXOs entries with missing
				// signing info.
				for range MaxOrphanUTXOs {
					utxos = append(utxos, [2]int32{0, 0})
				}

				// Add a single valid entry that should still
				// be returned.
				utxos = append(utxos, [2]int32{99, 42})

				return utxos
			}(),
			expectedCount: 1,
			checkFunc: func(t *testing.T,
				orphans []*tapfreighter.ZeroValueInput) {

				require.Equal(
					t, keychain.KeyFamily(99),
					orphans[0].InternalKey.Family,
				)
				require.Equal(
					t, uint32(42),
					orphans[0].InternalKey.Index,
				)
			},
		},
		{
			name: "filters invalid before enforcing max limit",
			utxosToInsert: func() [][2]int32 {
				utxos := make([][2]int32, 0, MaxOrphanUTXOs*2+1)

				// Add MaxOrphanUTXOs invalid entries that
				// should be filtered out.
				for range MaxOrphanUTXOs {
					utxos = append(utxos, [2]int32{0, 0})
				}

				// Add MaxOrphanUTXOs+1 valid entries; only
				// MaxOrphanUTXOs should be returned.
				for i := range MaxOrphanUTXOs + 1 {
					val := int32(i) + 1
					utxos = append(
						utxos, [2]int32{val, val},
					)
				}

				return utxos
			}(),
			expectedCount: MaxOrphanUTXOs,
			checkFunc: func(t *testing.T,
				orphans []*tapfreighter.ZeroValueInput) {

				for _, orphan := range orphans {
					require.NotZero(
						t, orphan.InternalKey.Family,
					)
					require.NotZero(
						t, orphan.InternalKey.Index,
					)
				}
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, assetsStore, db := newAssetStore(t)
			ctx := context.Background()

			// Insert all UTXOs for this test case.
			for _, keyInfo := range tc.utxosToInsert {
				insertOrphanUTXO(
					t, ctx, db, assetsStore,
					keyInfo[0], keyInfo[1],
					tc.unknownKeyType,
				)
			}

			// Fetch orphan UTXOs.
			orphans, err := assetsStore.FetchOrphanUTXOs(ctx)
			require.NoError(t, err)

			require.Len(t, orphans, tc.expectedCount)

			if tc.checkFunc != nil {
				tc.checkFunc(t, orphans)
			}
		})
	}
}

// TestFetchOrphanUTXOsSkipsFundedAnchors verifies that funded anchors are
// filtered before their assets are materialized.
func TestFetchOrphanUTXOsSkipsFundedAnchors(t *testing.T) {
	t.Parallel()

	const numAssets = 64

	db := NewTestDB(t)
	_, assetsStore := newAssetStoreFromDB(db.BaseDB)
	assetGen := newAssetGenerator(t, numAssets, 1)
	descs := make([]assetDesc, numAssets)
	for i := range descs {
		descs[i] = assetDesc{
			assetGen:    assetGen.assetGens[i],
			anchorPoint: assetGen.anchorPoints[i],
			amt:         1,
			noGroupKey:  true,
		}
	}
	assetGen.genAssets(t, assetsStore, descs)

	ctx := context.Background()
	_, err := db.ExecContext(ctx, `
		UPDATE internal_keys
		SET key_family = 1, key_index = 1
		WHERE key_id IN (
			SELECT internal_key_id FROM managed_utxos
		)`,
	)
	require.NoError(t, err)

	_, err = db.ExecContext(
		ctx, `
			UPDATE script_keys
			SET tweaked_script_key = $1
			WHERE script_key_id = (
				SELECT MIN(script_key_id) FROM script_keys
			)`,
		make([]byte, 33),
	)
	require.NoError(t, err)

	orphans, err := assetsStore.FetchOrphanUTXOs(ctx)
	require.NoError(t, err)
	require.Empty(t, orphans)
}

// TestFetchOrphanUTXOsRejectsMisclassifiedBurn verifies that a script key's
// burn classification alone cannot make a funded asset eligible for sweeping.
func TestFetchOrphanUTXOsRejectsMisclassifiedBurn(t *testing.T) {
	t.Parallel()

	db := NewTestDB(t)
	_, assetsStore := newAssetStoreFromDB(db.BaseDB)
	assetGen := newAssetGenerator(t, 1, 1)
	assetGen.genAssets(t, assetsStore, []assetDesc{{
		assetGen:    assetGen.assetGens[0],
		anchorPoint: assetGen.anchorPoints[0],
		amt:         1,
		noGroupKey:  true,
	}})

	ctx := context.Background()
	_, err := db.ExecContext(ctx, `
		UPDATE internal_keys
		SET key_family = 1, key_index = 1
		WHERE key_id IN (
			SELECT internal_key_id FROM managed_utxos
		)`,
	)
	require.NoError(t, err)

	_, err = db.ExecContext(
		ctx, `
			UPDATE script_keys
			SET key_type = $1
			WHERE script_key_id IN (
				SELECT script_key_id FROM assets
			)`,
		sqlInt16(asset.ScriptKeyBurn),
	)
	require.NoError(t, err)

	orphans, err := assetsStore.FetchOrphanUTXOs(ctx)
	require.NoError(t, err)
	require.Empty(t, orphans)
}

// TestFetchOrphanUTXOsRejectsMisclassifiedTombstone verifies that a
// tombstone-classified asset must also use the NUMS script key.
func TestFetchOrphanUTXOsRejectsMisclassifiedTombstone(t *testing.T) {
	t.Parallel()

	db := NewTestDB(t)
	_, assetsStore := newAssetStoreFromDB(db.BaseDB)
	ctx := context.Background()
	outpoint := insertOrphanUTXO(
		t, ctx, db, assetsStore, 1, 1, false,
	)
	outpointBytes, err := encodeOutpoint(outpoint)
	require.NoError(t, err)

	_, err = db.ExecContext(
		ctx, `
			UPDATE script_keys
			SET tweaked_script_key = $1
			WHERE script_key_id IN (
				SELECT assets.script_key_id
				FROM assets
				JOIN managed_utxos
					ON assets.anchor_utxo_id =
						managed_utxos.utxo_id
				WHERE managed_utxos.outpoint = $2
			)`,
		test.RandPubKey(t).SerializeCompressed(), outpointBytes,
	)
	require.NoError(t, err)

	orphans, err := assetsStore.FetchOrphanUTXOs(ctx)
	require.NoError(t, err)
	require.Empty(t, orphans)
}

// insertOrphanUTXO inserts a managed UTXO with a tombstone asset and the
// specified KeyFamily and KeyIndex values for the internal key.
func insertOrphanUTXO(t *testing.T, ctx context.Context, db sqlc.Querier,
	assetsStore *AssetStore, keyFamily, keyIndex int32,
	unknownKeyType bool) wire.OutPoint {

	internalKey := test.RandPubKey(t)

	// Insert the internal key with specific KeyFamily and KeyIndex.
	_, err := db.UpsertInternalKey(ctx, sqlc.UpsertInternalKeyParams{
		RawKey:    internalKey.SerializeCompressed(),
		KeyFamily: keyFamily,
		KeyIndex:  keyIndex,
	})
	require.NoError(t, err)

	// Create a chain transaction.
	anchorTx := wire.NewMsgTx(2)
	anchorTx.AddTxIn(&wire.TxIn{
		PreviousOutPoint: test.RandOp(t),
	})
	anchorTx.AddTxOut(&wire.TxOut{
		PkScript: bytes.Repeat([]byte{0x01}, 34),
		Value:    1000,
	})

	txBytes, err := fn.Serialize(anchorTx)
	require.NoError(t, err)

	txHash := anchorTx.TxHash()
	chainTxID, err := db.UpsertChainTx(ctx, sqlc.UpsertChainTxParams{
		Txid:        txHash[:],
		RawTx:       txBytes,
		BlockHeight: sqlInt32(100),
	})
	require.NoError(t, err)

	outpoint := wire.OutPoint{
		Hash:  txHash,
		Index: 0,
	}
	outpointBytes, err := encodeOutpoint(outpoint)
	require.NoError(t, err)

	// Insert the managed UTXO.
	_, err = db.UpsertManagedUTXO(ctx, sqlc.UpsertManagedUTXOParams{
		RawKey:           internalKey.SerializeCompressed(),
		Outpoint:         outpointBytes,
		AmtSats:          1000,
		TaprootAssetRoot: test.RandBytes(32),
		MerkleRoot:       test.RandBytes(32),
		TxnID:            chainTxID,
	})
	require.NoError(t, err)

	// Create and insert a tombstone asset for this UTXO.
	gen := asset.RandGenesis(t, asset.Normal)
	gen.FirstPrevOut = outpoint
	tombstone := asset.NewAssetNoErr(
		t, gen, 0, 0, 0, asset.NUMSScriptKey, nil,
	)

	assetCommitment, err := commitment.NewAssetCommitment(tombstone)
	require.NoError(t, err)

	tapCommitment, err := commitment.NewTapCommitment(nil, assetCommitment)
	require.NoError(t, err)

	txMerkleProof, err := proof.NewTxMerkleProof([]*wire.MsgTx{anchorTx}, 0)
	require.NoError(t, err)

	assetProof := proof.Proof{
		AnchorTx:      *anchorTx,
		BlockHeight:   100,
		TxMerkleProof: *txMerkleProof,
		Asset:         *tombstone,
		InclusionProof: proof.TaprootProof{
			OutputIndex: 0,
			InternalKey: internalKey,
		},
	}

	proofBlob, err := proof.EncodeAsProofFile(&assetProof)
	require.NoError(t, err)

	tombstoneSnapshot := &proof.AssetSnapshot{
		AnchorTx:          anchorTx,
		InternalKey:       internalKey,
		Asset:             tombstone,
		ScriptRoot:        tapCommitment,
		AnchorBlockHeight: 100,
	}
	verified, err := proof.VerifyAnnotatedProofsWithVerifier(
		ctx, snapshotVerifier{snapshot: tombstoneSnapshot},
		proof.MockVerifierCtx,
		&proof.AnnotatedProof{
			AssetSnapshot: tombstoneSnapshot,
			Blob:          proofBlob,
		},
	)
	require.NoError(t, err)

	err = assetsStore.ImportVerifiedProofs(ctx, false, verified...)
	require.NoError(t, err)

	if !unknownKeyType {
		dbKey, err := db.FetchScriptKeyByTweakedKey(
			ctx, asset.NUMSCompressedKey[:],
		)
		require.NoError(t, err)

		_, err = db.UpsertScriptKey(ctx, sqlc.UpsertScriptKeyParams{
			InternalKeyID:    dbKey.ScriptKey.InternalKeyID,
			TweakedScriptKey: asset.NUMSCompressedKey[:],
			KeyType:          sqlInt16(asset.ScriptKeyTombstone),
		})
		require.NoError(t, err)
	}

	return outpoint
}

// TestAssetGroupKeyRepair asserts that a group first stored from a
// reissuance proof, which knows neither the raw key nor the derivation
// parameters of the group, is completed once the group anchor's key reveal
// is stored, and that a V1 reveal keeps its version and custom subtree root.
func TestAssetGroupKeyRepair(t *testing.T) {
	t.Parallel()

	_, _, db := newAssetStore(t)
	ctx := context.Background()

	// The geneses are stored without meta, so their IDs read back the
	// same as they were inserted.
	anchorGen := asset.RandGenesis(t, asset.Normal)
	anchorGen.MetaHash = [asset.MetaHashLen]byte{}
	anchorID := anchorGen.ID()
	internalKey := test.RandPubKey(t)
	customRoot := fn.Some(chainhash.Hash(test.RandBytes(32)))

	reveal, err := asset.NewGroupKeyRevealV1(
		asset.PedersenVersion, *internalKey, anchorID, customRoot,
	)
	require.NoError(t, err)
	groupPubKey, err := reveal.GroupPubKey(anchorID)
	require.NoError(t, err)

	// A reissuance into the group arrives first. Its proof carries the
	// tweaked key and a witness only.
	reissueGen := asset.RandGenesis(t, asset.Normal)
	reissueGen.MetaHash = [asset.MetaHashLen]byte{}
	reissuePointID, err := upsertGenesisPoint(
		ctx, db, reissueGen.FirstPrevOut,
	)
	require.NoError(t, err)
	reissueAssetID, err := upsertGenesis(
		ctx, db, reissuePointID, reissueGen,
	)
	require.NoError(t, err)

	_, err = upsertGroupKey(ctx, &asset.GroupKey{
		GroupPubKey: *groupPubKey,
		Witness:     wire.TxWitness{test.RandBytes(64)},
	}, db, reissuePointID, reissueAssetID)
	require.NoError(t, err)

	// The stored group is incomplete: the tweaked key stands in for the
	// raw key, the version and roots are unknown, and the reissuance
	// passes for the group's genesis.
	stored, err := fetchGroupByGroupKey(ctx, db, groupPubKey)
	require.NoError(t, err)
	require.Equal(t, reissueGen.ID(), stored.Genesis.ID())
	require.True(t, stored.GroupKey.RawKey.PubKey.IsEqual(groupPubKey))
	require.Equal(t, asset.GroupKeyV0, stored.GroupKey.Version)
	require.Empty(t, stored.GroupKey.TapscriptRoot)

	// Now the group anchor's genesis proof is ingested, the way a
	// universe sync does it, with the derivation parameters taken from the
	// key reveal.
	anchorGroupKey := &asset.GroupKey{
		GroupPubKey: *groupPubKey,
		Witness:     wire.TxWitness{test.RandBytes(64)},
	}
	require.NoError(t, applyGroupKeyReveal(anchorGroupKey, &reveal))
	require.Equal(t, asset.GroupKeyV1, anchorGroupKey.Version)
	require.Equal(t, customRoot, anchorGroupKey.CustomTapscriptRoot)
	require.True(t, anchorGroupKey.RawKey.PubKey.IsEqual(internalKey))

	anchorPointID, err := upsertGenesisPoint(
		ctx, db, anchorGen.FirstPrevOut,
	)
	require.NoError(t, err)
	anchorAssetID, err := upsertGenesis(ctx, db, anchorPointID, anchorGen)
	require.NoError(t, err)
	_, err = upsertGroupKey(
		ctx, anchorGroupKey, db, anchorPointID, anchorAssetID,
	)
	require.NoError(t, err)

	// The row was repaired in place and now re-derives the group key. The
	// genesis reported for the group is the anchor's, even though the
	// reissuance's witness was stored first.
	repaired, err := fetchGroupByGroupKey(ctx, db, groupPubKey)
	require.NoError(t, err)
	require.Equal(t, anchorID, repaired.Genesis.ID())
	require.Equal(t, anchorGroupKey.Witness, repaired.GroupKey.Witness)
	require.True(t, repaired.GroupKey.RawKey.PubKey.IsEqual(internalKey))
	require.Equal(t, asset.GroupKeyV1, repaired.GroupKey.Version)
	require.Equal(t, customRoot, repaired.GroupKey.CustomTapscriptRoot)
	require.Equal(
		t, reveal.TapscriptRoot(), repaired.GroupKey.TapscriptRoot,
	)

	rederived, err := asset.NewGroupKeyReveal(*repaired.GroupKey, anchorID)
	require.NoError(t, err)
	rederivedKey, err := rederived.GroupPubKey(anchorID)
	require.NoError(t, err)
	require.True(t, rederivedKey.IsEqual(groupPubKey))

	// A later reissuance without the raw key does not undo the repair.
	_, err = upsertGroupKey(ctx, &asset.GroupKey{
		GroupPubKey: *groupPubKey,
		Witness:     wire.TxWitness{test.RandBytes(64)},
	}, db, reissuePointID, reissueAssetID)
	require.NoError(t, err)

	kept, err := fetchGroupByGroupKey(ctx, db, groupPubKey)
	require.NoError(t, err)
	require.True(t, kept.GroupKey.RawKey.PubKey.IsEqual(internalKey))
	require.Equal(t, asset.GroupKeyV1, kept.GroupKey.Version)
	require.Equal(t, anchorID, kept.Genesis.ID())

	// A V0 reveal leaves the version alone.
	v0Key := &asset.GroupKey{GroupPubKey: *groupPubKey}
	v0Reveal := asset.NewGroupKeyRevealV0(
		asset.ToSerialized(internalKey), test.RandBytes(32),
	)
	require.NoError(t, applyGroupKeyReveal(v0Key, v0Reveal))
	require.Equal(t, asset.GroupKeyV0, v0Key.Version)
	require.True(t, v0Key.CustomTapscriptRoot.IsNone())
	require.Equal(t, v0Reveal.TapscriptRoot(), v0Key.TapscriptRoot)
}
