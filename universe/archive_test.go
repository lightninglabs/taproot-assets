package universe

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btcsuite/btcd/blockchain"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/v2"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/stretchr/testify/require"
)

// mockMultiverse implements MultiverseArchive, returning
// ErrNoUniverseRoot for any unknown universe.
type mockMultiverse struct {
	knownRoots map[IdentifierKey]Root

	// newItems is what UpsertProofLeafBatch reports as newly inserted. If
	// nil, every item handed in is reported as new.
	newItems []*Item

	// leafInserted is what UpsertProofLeaf reports for the single-leaf
	// path, and upsertProof the receipt it hands back.
	leafInserted bool
	upsertProof  *Proof

	// upserted is every item UpsertProofLeafBatch was asked to insert.
	upserted []*Item

	// fetchErr is the error FetchProofLeaf fails with.
	fetchErr error
}

func (m *mockMultiverse) UniverseRootNode(_ context.Context,
	id Identifier) (Root, error) {

	root, ok := m.knownRoots[id.Key()]
	if !ok {
		return Root{}, ErrNoUniverseRoot
	}

	return root, nil
}

func (m *mockMultiverse) RootNodes(context.Context,
	RootNodesQuery) ([]Root, error) {

	return nil, nil
}

func (m *mockMultiverse) UpsertProofLeaf(context.Context,
	Identifier, LeafKey, *Leaf,
	*proof.MetaReveal) (*Proof, bool, error) {

	return m.upsertProof, m.leafInserted, nil
}

func (m *mockMultiverse) UpsertProofLeafBatch(_ context.Context,
	items []*Item) ([]*Item, error) {

	m.upserted = append(m.upserted, items...)

	if m.newItems == nil {
		return items, nil
	}

	// Report back only those configured items that are in this sub-batch,
	// the way the real store reports per call.
	return fn.Filter(m.newItems, func(n *Item) bool {
		return fn.Any(items, func(i *Item) bool {
			return i == n
		})
	}), nil
}

func (m *mockMultiverse) FetchProofLeaf(context.Context,
	Identifier, LeafKey) ([]*Proof, error) {

	return nil, m.fetchErr
}

func (m *mockMultiverse) DeleteUniverse(context.Context,
	Identifier) (string, error) {

	return "", nil
}

func (m *mockMultiverse) DeleteProofLeaf(context.Context,
	Identifier, LeafKey) (string, error) {

	return "", nil
}

func (m *mockMultiverse) UniverseLeafKeys(context.Context,
	UniverseLeafKeysQuery) ([]LeafEntry, error) {

	return nil, nil
}

func (m *mockMultiverse) FetchLeaves(context.Context,
	[]MultiverseLeafDesc, ProofType) ([]MultiverseLeaf, error) {

	return nil, nil
}

func (m *mockMultiverse) MultiverseRootNode(context.Context,
	ProofType) (fn.Option[MultiverseRoot], error) {

	return fn.None[MultiverseRoot](), nil
}

func (m *mockMultiverse) FetchDeltaPage(_ context.Context,
	sinceSeq uint64, _ int32) (*DeltaPage, error) {

	return &DeltaPage{
		Roots:     make(map[IdentifierKey]Root),
		LatestSeq: sinceSeq,
	}, nil
}

// mockStorageBackend implements StorageBackend as a no-op.
type mockStorageBackend struct{}

func (m *mockStorageBackend) RootNode(
	context.Context) (mssmt.Node, string, error) {

	return nil, "", nil
}

func (m *mockStorageBackend) UpsertProofLeaf(context.Context,
	LeafKey, *Leaf, *proof.MetaReveal) (*Proof, error) {

	return nil, nil
}

func (m *mockStorageBackend) FetchProof(context.Context,
	LeafKey) ([]*Proof, error) {

	return nil, nil
}

func (m *mockStorageBackend) FetchKeys(context.Context,
	UniverseLeafKeysQuery) ([]LeafEntry, error) {

	return nil, nil
}

func (m *mockStorageBackend) FetchLeaves(
	context.Context, FetchLeavesQuery) ([]Leaf, error) {

	return nil, nil
}

func (m *mockStorageBackend) DeleteUniverse(
	context.Context) (string, error) {

	return "", nil
}

func (m *mockStorageBackend) DeleteProofLeaf(context.Context,
	LeafKey) (string, error) {

	return "", nil
}

// newTestArchive creates an Archive with a mock multiverse and a
// NewBaseTree that tracks how many times it's been called.
func newTestArchive(
	mv *mockMultiverse) (*Archive, *int) {

	var newTreeCalls int
	a := NewArchive(ArchiveConfig{
		NewBaseTree: func(id Identifier) StorageBackend {
			newTreeCalls++
			return &mockStorageBackend{}
		},
		Multiverse: mv,
	})

	return a, &newTreeCalls
}

// newTestArchiveWithStats creates an Archive wired to the given multiverse and
// telemetry, with the mock verifiers that RandProof-free minted proofs expect.
func newTestArchiveWithStats(mv *mockMultiverse,
	stats Telemetry) *Archive {

	return NewArchive(ArchiveConfig{
		NewBaseTree: func(Identifier) StorageBackend {
			return &mockStorageBackend{}
		},
		Multiverse:           mv,
		UniverseStats:        stats,
		HeaderVerifier:       proof.MockHeaderVerifier,
		MerkleVerifier:       proof.MockMerkleVerifier,
		GroupVerifier:        proof.MockGroupVerifier,
		ChainLookupGenerator: proof.MockChainLookup,
	})
}

func randIdentifier() Identifier {
	var id asset.ID
	//nolint:gosec
	_, _ = rand.Read(id[:])
	return Identifier{
		AssetID:   id,
		ProofType: ProofTypeIssuance,
	}
}

// TestFetchLeavesNonExistentUniverse verifies that FetchLeaves for
// a nonexistent universe returns empty results and does not allocate
// a cached backend.
func TestFetchLeavesNonExistentUniverse(t *testing.T) {
	t.Parallel()

	mv := &mockMultiverse{
		knownRoots: make(map[IdentifierKey]Root),
	}
	archive, newTreeCalls := newTestArchive(mv)

	ctx := context.Background()

	// Request leaves for many random (nonexistent) universes.
	for i := 0; i < 100; i++ {
		leaves, err := archive.FetchLeaves(
			ctx, randIdentifier(), FetchLeavesQuery{},
		)
		require.NoError(t, err)
		require.Nil(t, leaves)
	}

	// NewBaseTree should never have been called.
	require.Equal(t, 0, *newTreeCalls)
}

// TestFetchLeavesExistingUniverse verifies that FetchLeaves for a
// known universe does allocate a cached backend.
func TestFetchLeavesExistingUniverse(t *testing.T) {
	t.Parallel()

	id := randIdentifier()
	mv := &mockMultiverse{
		knownRoots: map[IdentifierKey]Root{
			id.Key(): {ID: id},
		},
	}
	archive, newTreeCalls := newTestArchive(mv)

	ctx := context.Background()

	leaves, err := archive.FetchLeaves(
		ctx, id, FetchLeavesQuery{},
	)
	require.NoError(t, err)
	require.Nil(t, leaves) // mock returns nil

	require.Equal(t, 1, *newTreeCalls)

	// Second call should hit the cache, not allocate again.
	_, err = archive.FetchLeaves(ctx, id, FetchLeavesQuery{})
	require.NoError(t, err)
	require.Equal(t, 1, *newTreeCalls)
}

// mockTelemetry implements Telemetry, recording the universe ids handed to the
// new-proof logging calls.
type mockTelemetry struct {
	mu sync.Mutex

	loggedProofs []Identifier
}

func (m *mockTelemetry) AggregateSyncStats(
	context.Context) (AggregateStats, error) {

	return AggregateStats{}, nil
}

func (m *mockTelemetry) LogSyncEvent(context.Context, Identifier,
	LeafKey) error {

	return nil
}

func (m *mockTelemetry) LogSyncEvents(context.Context, ...Identifier) error {
	return nil
}

func (m *mockTelemetry) LogNewProofEvent(_ context.Context, uniID Identifier,
	_ LeafKey) error {

	m.mu.Lock()
	defer m.mu.Unlock()

	m.loggedProofs = append(m.loggedProofs, uniID)

	return nil
}

func (m *mockTelemetry) LogNewProofEvents(_ context.Context,
	uniIDs ...Identifier) error {

	m.mu.Lock()
	defer m.mu.Unlock()

	m.loggedProofs = append(m.loggedProofs, uniIDs...)

	return nil
}

func (m *mockTelemetry) QuerySyncStats(context.Context,
	SyncStatsQuery) (*AssetSyncStats, error) {

	return nil, nil
}

func (m *mockTelemetry) QueryAssetStatsPerDay(context.Context,
	GroupedStatsQuery) ([]*GroupedStats, error) {

	return nil, nil
}

// logged returns the ids logged so far.
func (m *mockTelemetry) logged() []Identifier {
	m.mu.Lock()
	defer m.mu.Unlock()

	return append([]Identifier(nil), m.loggedProofs...)
}

// mintTestAsset builds a genesis proof that passes full proof verification, so
// that a test can drive the archive's real ingest path rather than stopping at
// the verify step. It returns the universe item the proof belongs in.
func mintTestAsset(t *testing.T, grouped bool) *Item {
	t.Helper()

	genesisPrivKey := test.RandPrivKey()
	genesisScriptKey := test.PubToKeyDesc(genesisPrivKey.PubKey())

	var metaBlob [100]byte
	//nolint:gosec
	_, err := rand.Read(metaBlob[:])
	require.NoError(t, err)
	metaReveal := &proof.MetaReveal{
		Data: metaBlob[:],
	}

	assetGenesis := asset.RandGenesis(t, asset.Collectible)
	assetGenesis.MetaHash = metaReveal.MetaHash()
	assetGenesis.OutputIndex = 0

	// A group anchor carries a group key reveal in its proof, which is what
	// the archive partitions the batch on.
	var groupKey *asset.GroupKey
	if grouped {
		protoAsset := asset.NewAssetNoErr(
			t, assetGenesis, 1, 0, 0,
			asset.NewScriptKeyBip86(genesisScriptKey), nil,
		)
		groupKey = asset.RandGroupKey(t, assetGenesis, protoAsset)
	}

	tapCommitment, mintedAssets, err := commitment.Mint(
		nil, assetGenesis, groupKey, &commitment.AssetDetails{
			Type:      asset.Collectible,
			ScriptKey: genesisScriptKey,
		},
	)
	require.NoError(t, err)
	require.Len(t, mintedAssets, 1)

	internalKey := test.SchnorrPubKey(t, genesisPrivKey)
	tapscriptRoot := tapCommitment.TapscriptRoot(nil)
	taprootKey := txscript.ComputeTaprootOutputKey(
		internalKey, tapscriptRoot[:],
	)

	changeInternalKey := test.RandPrivKey().PubKey()
	changeTaprootKey := txscript.ComputeTaprootKeyNoScript(
		changeInternalKey,
	)

	genesisTx := &wire.MsgTx{
		Version: 2,
		TxIn: []*wire.TxIn{{
			PreviousOutPoint: assetGenesis.FirstPrevOut,
		}},
		TxOut: []*wire.TxOut{{
			PkScript: test.ComputeTaprootScript(t, taprootKey),
			Value:    330,
		}, {
			PkScript: test.ComputeTaprootScript(
				t, changeTaprootKey,
			),
			Value: 333,
		}},
	}

	merkleTree := blockchain.BuildMerkleTreeStore(
		[]*btcutil.Tx{btcutil.NewTx(genesisTx)}, false,
	)
	merkleRoot := merkleTree[len(merkleTree)-1]
	blockHeader := wire.NewBlockHeader(
		0, chaincfg.MainNetParams.GenesisHash, merkleRoot, 0, 0,
	)

	scriptKeyForMeta := asset.NewScriptKeyBip86(genesisScriptKey)
	metaReveals := map[asset.SerializedKey]*proof.MetaReveal{
		asset.ToSerialized(scriptKeyForMeta.PubKey): metaReveal,
	}

	// NewMintingBlobs verifies the proofs it builds, so a proof coming out
	// of here is one the archive will accept.
	proofs, err := proof.NewMintingBlobs(&proof.MintParams{
		BaseProofParams: proof.BaseProofParams{
			Block: &wire.MsgBlock{
				Header:       *blockHeader,
				Transactions: []*wire.MsgTx{genesisTx},
			},
			Tx:               genesisTx,
			TxIndex:          0,
			OutputIndex:      0,
			InternalKey:      internalKey,
			TaprootAssetRoot: tapCommitment,
			ExclusionProofs: []proof.TaprootProof{{
				OutputIndex: 1,
				InternalKey: changeInternalKey,
				TapscriptProof: &proof.TapscriptProof{
					Bip86: true,
				},
			}},
		},
		GenesisPoint: genesisTx.TxIn[0].PreviousOutPoint,
	}, proof.MockVerifierCtx, proof.WithAssetMetaReveals(metaReveals))
	require.NoError(t, err)
	require.Len(t, proofs, 1)

	mintedAsset := mintedAssets[0]
	assetProof, ok := proofs[asset.ToSerialized(
		mintedAsset.ScriptKey.PubKey,
	)]
	require.True(t, ok)

	rawProof, err := assetProof.Bytes()
	require.NoError(t, err)

	scriptKey := asset.NewScriptKey(mintedAsset.ScriptKey.PubKey)

	id := Identifier{
		AssetID:   assetGenesis.ID(),
		ProofType: ProofTypeIssuance,
	}
	if grouped {
		id.GroupKey = &assetProof.Asset.GroupKey.GroupPubKey
	}

	return &Item{
		ID: id,
		Key: BaseLeafKey{
			OutPoint:  assetProof.OutPoint(),
			ScriptKey: &scriptKey,
		},
		Leaf: &Leaf{
			GenesisWithGroup: GenesisWithGroup{
				Genesis:  assetGenesis,
				GroupKey: assetProof.Asset.GroupKey,
			},
			RawProof: rawProof,
			Asset:    &assetProof.Asset,
			Amt:      mintedAsset.Amount,
		},
	}
}

// TestUpsertProofLeafBatchLogsOnlyNewLeaves tests that the archive logs a new
// proof event for exactly the leaves the multiverse reported as new, and none
// of the ones it already held.
func TestUpsertProofLeafBatchLogsOnlyNewLeaves(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	const numItems = 4
	// A mix of group anchors and plain issuances, so the batch is split
	// across both of the archive's sub-batches.
	items := make([]*Item, numItems)
	for idx := range items {
		items[idx] = mintTestAsset(t, idx%2 == 0)
	}

	// The multiverse reports one anchor and one non-anchor item as new,
	// standing in for a peer re-pushing the other two.
	newItems := []*Item{items[0], items[1]}
	mv := &mockMultiverse{
		knownRoots: make(map[IdentifierKey]Root),
		newItems:   newItems,
	}
	stats := &mockTelemetry{}
	archive := newTestArchiveWithStats(mv, stats)

	err := archive.UpsertProofLeafBatch(ctx, items)
	require.NoError(t, err)

	expectedIDs := fn.Map(newItems, func(i *Item) Identifier {
		return i.ID
	})
	require.Eventually(t, func() bool {
		return len(stats.logged()) == len(expectedIDs)
	}, time.Second, 10*time.Millisecond)
	require.ElementsMatch(t, expectedIDs, stats.logged())
}

// TestUpsertProofLeafBatchNoNewLeaves tests that a batch consisting entirely of
// leaves we already hold logs no new proof events at all.
func TestUpsertProofLeafBatchNoNewLeaves(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	items := []*Item{mintTestAsset(t, true), mintTestAsset(t, false)}

	mv := &mockMultiverse{
		knownRoots: make(map[IdentifierKey]Root),
		newItems:   []*Item{},
	}
	stats := &mockTelemetry{}
	archive := newTestArchiveWithStats(mv, stats)

	err := archive.UpsertProofLeafBatch(ctx, items)
	require.NoError(t, err)

	// Nothing was new, so nothing may be logged. Give the async logging
	// goroutine a chance to run before concluding that.
	require.Never(t, func() bool {
		return len(stats.logged()) > 0
	}, 200*time.Millisecond, 20*time.Millisecond)
}

// TestUpsertProofLeafLogsOnlyNewLeaf tests that the single-leaf path takes the
// new/existing answer from the multiverse's write transaction rather than
// re-deriving it, so a leaf the multiverse reports as already held logs no
// event even when the archive's earlier read didn't see it.
func TestUpsertProofLeafLogsOnlyNewLeaf(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	testCases := []struct {
		name        string
		multiverse  bool
		expectEvent bool
	}{{
		name:        "new leaf is logged",
		multiverse:  true,
		expectEvent: true,
	}, {
		// This is the race the read-then-write derivation used to get
		// wrong: our own FetchProofLeaf missed, so we verified and
		// wrote, but a concurrent insert of the same leaf won and ours
		// was a no-op upsert.
		name:        "leaf lost the insert race is not logged",
		multiverse:  false,
		expectEvent: false,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			item := mintTestAsset(t, false)
			mv := &mockMultiverse{
				knownRoots:   make(map[IdentifierKey]Root),
				leafInserted: tc.multiverse,
				upsertProof:  &Proof{Leaf: item.Leaf},
			}
			stats := &mockTelemetry{}
			archive := newTestArchiveWithStats(mv, stats)

			_, err := archive.UpsertProofLeaf(
				ctx, item.ID, item.Key, item.Leaf,
			)
			require.NoError(t, err)

			if tc.expectEvent {
				require.Eventually(t, func() bool {
					return len(stats.logged()) == 1
				}, time.Second, 10*time.Millisecond)
				require.Equal(
					t, []Identifier{item.ID},
					stats.logged(),
				)

				return
			}

			require.Never(t, func() bool {
				return len(stats.logged()) > 0
			}, 200*time.Millisecond, 20*time.Millisecond)
		})
	}
}

type fallbackChainLookup struct {
	err       error
	calls     *atomic.Int32
	proofFile *proof.File
}

func (l *fallbackChainLookup) TxBlockHeight(_ context.Context,
	txID chainhash.Hash) (uint32, error) {

	if l.proofFile != nil {
		for i := l.proofFile.NumProofs(); i > 0; i-- {
			p, err := l.proofFile.ProofAt(uint32(i - 1))
			if err == nil && p.AnchorTx.TxHash() == txID &&
				p.BlockHeight != 0 {

				return p.BlockHeight, nil
			}
		}
	}

	l.calls.Add(1)
	return 0, l.err
}

func (l *fallbackChainLookup) MeanBlockTimestamp(context.Context,
	uint32) (time.Time, error) {

	return time.Time{}, nil
}

func (l *fallbackChainLookup) CurrentHeight(context.Context) (uint32, error) {
	return 0, nil
}

func (l *fallbackChainLookup) GenProofChainLookup(p *proof.Proof) (
	asset.ChainLookup, error) {

	f, err := proof.NewFile(proof.V0, *p)
	if err != nil {
		return nil, err
	}

	return l.GenFileChainLookup(f), nil
}

func (l *fallbackChainLookup) GenFileChainLookup(
	f *proof.File) asset.ChainLookup {

	return &fallbackChainLookup{
		err:       l.err,
		calls:     l.calls,
		proofFile: f,
	}
}

// TestBatchPreviousProofContext verifies that an uncommitted predecessor and
// its height are selected from the correct Universe namespace.
func TestBatchPreviousProofContext(t *testing.T) {
	t.Parallel()

	const prevBlockHeight = 950_239
	amount := uint64(100)
	prevProof, _ := proof.RandGenesisProofWithKey(
		t, asset.Normal, &amount, nil, true, nil, nil, nil, nil,
		asset.V0,
	)
	prevProof.BlockHeight = prevBlockHeight
	prevRawProof, err := prevProof.Bytes()
	require.NoError(t, err)

	prevScriptKey := asset.NewScriptKey(prevProof.Asset.ScriptKey.PubKey)
	prevLeafKey := BaseLeafKey{
		OutPoint:  prevProof.OutPoint(),
		ScriptKey: &prevScriptKey,
	}
	assetID := prevProof.Asset.ID()
	prevItem := &Item{
		ID: Identifier{
			AssetID:   assetID,
			ProofType: ProofTypeIssuance,
		},
		Key: prevLeafKey,
		Leaf: &Leaf{
			RawProof: prevRawProof,
			Asset:    &prevProof.Asset,
		},
	}

	// Include the same leaf key in another Universe to ensure batch context
	// cannot cross asset namespaces.
	distractorProof, _ := proof.RandGenesisProofWithKey(
		t, asset.Normal, &amount, nil, true, nil, nil, nil, nil,
		asset.V0,
	)
	distractorRawProof, err := distractorProof.Bytes()
	require.NoError(t, err)
	distractorItem := &Item{
		ID: Identifier{
			AssetID:   distractorProof.Asset.ID(),
			ProofType: ProofTypeIssuance,
		},
		Key: prevLeafKey,
		Leaf: &Leaf{
			RawProof: distractorRawProof,
			Asset:    &distractorProof.Asset,
		},
	}

	newAsset := prevProof.Asset.Copy()
	newAsset.PrevWitnesses = []asset.Witness{{
		PrevID: &asset.PrevID{
			OutPoint: prevProof.OutPoint(),
			ID:       assetID,
			ScriptKey: asset.ToSerialized(
				prevProof.Asset.ScriptKey.PubKey,
			),
		},
	}}
	transferID := Identifier{
		AssetID:   assetID,
		ProofType: ProofTypeTransfer,
	}

	archive := &Archive{}
	prevSnapshot, err := archive.getPrevAssetSnapshot(
		context.Background(), transferID, newAsset,
		extractBatchDeps([]*Item{prevItem, distractorItem}),
	)
	require.NoError(t, err)
	require.Equal(t, assetID, prevSnapshot.Asset.ID())
	require.Equal(
		t, prevProof.AnchorTx.TxHash(),
		prevSnapshot.OutPoint.Hash,
	)
	require.EqualValues(t, prevBlockHeight, prevSnapshot.AnchorBlockHeight)
}

// newTestAnchor returns a function that confirms each transaction it's given
// in a block of its own, on a chain of blocks 200 apart, and returns that
// block and its height.
func newTestAnchor() func(tx *wire.MsgTx) (*wire.MsgBlock, uint32) {
	nextHeight := uint32(1_000)
	var prevBlockHash chainhash.Hash

	return func(tx *wire.MsgTx) (*wire.MsgBlock, uint32) {
		txs := []*wire.MsgTx{tx}
		merkleTree := blockchain.BuildMerkleTreeStore(
			[]*btcutil.Tx{btcutil.NewTx(tx)}, false,
		)
		merkleRoot := merkleTree[len(merkleTree)-1]
		header := wire.NewBlockHeader(
			0, &prevBlockHash, merkleRoot, nextHeight, 0,
		)
		block := &wire.MsgBlock{
			Header:       *header,
			Transactions: txs,
		}

		height := nextHeight
		nextHeight += 200
		prevBlockHash = header.BlockHash()
		return block, height
	}
}

// proofFileItem returns the batch item of the proof at the given index of a
// proof file of a grouped asset.
func proofFileItem(t *testing.T, proofFile *proof.File, index uint32,
	proofType ProofType) *Item {

	t.Helper()

	assetProof, err := proofFile.ProofAt(index)
	require.NoError(t, err)
	rawProof, err := assetProof.Bytes()
	require.NoError(t, err)

	scriptKey := asset.NewScriptKey(assetProof.Asset.ScriptKey.PubKey)
	groupKey := &assetProof.Asset.GroupKey.GroupPubKey
	return &Item{
		ID: Identifier{
			GroupKey:  groupKey,
			ProofType: proofType,
		},
		Key: BaseLeafKey{
			OutPoint:  assetProof.OutPoint(),
			ScriptKey: &scriptKey,
		},
		Leaf: &Leaf{
			GenesisWithGroup: GenesisWithGroup{
				Genesis:  assetProof.Asset.Genesis,
				GroupKey: assetProof.Asset.GroupKey,
			},
			RawProof: rawProof,
			Asset:    &assetProof.Asset,
			Amt:      assetProof.Asset.Amount,
		},
	}
}

// newMockVerifierArchive returns an archive over the given multiverse that
// verifies proofs with the mock verifiers.
func newMockVerifierArchive(mv *mockMultiverse,
	chainLookup proof.ChainLookupGenerator) *Archive {

	return NewArchive(ArchiveConfig{
		NewBaseTree: func(Identifier) StorageBackend {
			return &mockStorageBackend{}
		},
		Multiverse:           mv,
		UniverseStats:        &mockTelemetry{},
		HeaderVerifier:       proof.MockHeaderVerifier,
		MerkleVerifier:       proof.MockMerkleVerifier,
		GroupVerifier:        proof.MockGroupVerifier,
		ChainLookupGenerator: chainLookup,
	})
}

// TestUpsertProofLeafBatchRelativeLockTime verifies that two uncommitted
// transfer proofs in one batch can validate a relative lock without a local
// asset-store height for the first transfer.
func TestUpsertProofLeafBatchRelativeLockTime(t *testing.T) {
	t.Parallel()

	const relativeLockTime = 144
	anchor := newTestAnchor()

	genesisProof, issuerPrivKey := proof.RandAnchoredGenesisProof(
		t, anchor,
	)
	proofFile := proof.NewEmptyFile(proof.V0)
	require.NoError(t, proofFile.AppendProof(genesisProof))

	_, holderPrivKey, _ := proof.AppendRandTransfer(
		t, proofFile, issuerPrivKey, anchor,
	)
	proof.AppendRandTransferWithRelativeLockTime(
		t, proofFile, holderPrivKey, relativeLockTime, anchor,
	)

	items := []*Item{
		proofFileItem(t, proofFile, 0, ProofTypeIssuance),
		proofFileItem(t, proofFile, 1, ProofTypeTransfer),
		proofFileItem(t, proofFile, 2, ProofTypeTransfer),
	}
	fallback := &fallbackChainLookup{
		err:   errors.New("sql: no rows in result set"),
		calls: &atomic.Int32{},
	}
	archive := newMockVerifierArchive(&mockMultiverse{}, fallback)

	err := archive.UpsertProofLeafBatch(context.Background(), items)
	require.NoError(t, err)
	require.Zero(t, fallback.calls.Load())
}

// TestUpsertVerifiableProofLeafBatch verifies that a batch with an item whose
// predecessor isn't held inserts the rest of the batch, and rejects that item
// as well as the item in the batch that spends it, while the whole-batch
// insert fails. This holds even if the spending item fails differently while
// verified against its predecessor in the batch. A predecessor that can't be
// looked up fails the batch rather than rejecting the item, without passing
// for a batch that was stored.
func TestUpsertVerifiableProofLeafBatch(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	anchor := newTestAnchor()

	genesisProof, issuerPrivKey := proof.RandAnchoredGenesisProof(
		t, anchor,
	)
	proofFile := proof.NewEmptyFile(proof.V0)
	require.NoError(t, proofFile.AppendProof(genesisProof))

	_, holderPrivKey, _ := proof.AppendRandTransfer(
		t, proofFile, issuerPrivKey, anchor,
	)
	proof.AppendRandTransfer(t, proofFile, holderPrivKey, anchor)

	// The batch leaves out the genesis proof, so the first transfer's
	// predecessor isn't held, and the second transfer spends the first.
	// An unrelated issuance verifies on its own.
	newItems := func() []*Item {
		return []*Item{
			proofFileItem(t, proofFile, 1, ProofTypeTransfer),
			proofFileItem(t, proofFile, 2, ProofTypeTransfer),
			mintTestAsset(t, false),
		}
	}
	chainLookup := &fallbackChainLookup{calls: &atomic.Int32{}}

	mv := &mockMultiverse{}
	archive := newMockVerifierArchive(mv, chainLookup)
	items := newItems()
	rejected, err := archive.UpsertVerifiableProofLeafBatch(ctx, items)
	require.NoError(t, err)

	rejectedItems := fn.Map(rejected, func(r RejectedItem) *Item {
		return r.Item
	})
	require.ElementsMatch(t, items[:2], rejectedItems)
	for _, r := range rejected {
		require.ErrorContains(t, r.Err, "no previous proof returned")
	}
	require.Equal(t, items[2:], mv.upserted)

	// The decoded proofs aren't kept alive by the leaves once the batch
	// is done.
	for _, item := range items {
		require.Nil(t, item.Leaf.decodedProof)
	}

	// The whole-batch insert fails on the same batch.
	err = newMockVerifierArchive(&mockMultiverse{}, chainLookup).
		UpsertProofLeafBatch(ctx, newItems())
	require.ErrorContains(t, err, "no previous proof returned")

	// The second transfer fails on its unknown group while verified
	// against the first one in the batch, but that's not acted on, as the
	// first one is rejected: verified without it, the second transfer is
	// rejected too, and the unrelated issuance is inserted.
	mv = &mockMultiverse{}
	archive = newMockVerifierArchive(mv, chainLookup)
	archive.cfg.GroupVerifier = func(*btcec.PublicKey) error {
		return proof.ErrGroupKeyUnknown
	}
	items = newItems()
	rejected, err = archive.UpsertVerifiableProofLeafBatch(ctx, items)
	require.NoError(t, err)
	rejectedItems = fn.Map(rejected, func(r RejectedItem) *Item {
		return r.Item
	})
	require.ElementsMatch(t, items[:2], rejectedItems)
	require.Equal(t, items[2:], mv.upserted)

	// If the predecessor can't be looked up, nothing is known about the
	// item, so the batch fails instead, to be retried.
	errLookup := errors.New("database unavailable")
	mv = &mockMultiverse{fetchErr: errLookup}
	rejected, err = newMockVerifierArchive(mv, chainLookup).
		UpsertVerifiableProofLeafBatch(ctx, newItems())
	require.ErrorContains(t, err, errLookup.Error())
	require.Empty(t, rejected)
	require.Empty(t, mv.upserted)

	// A failed multiverse repair during the lookup fails the batch too,
	// and doesn't pass for a batch that was stored with its multiverse
	// update pending.
	mv = &mockMultiverse{fetchErr: fmt.Errorf("failed multiverse heal: "+
		"%w", ErrMultiversePending)}
	archive = newMockVerifierArchive(mv, chainLookup)
	rejected, err = archive.UpsertVerifiableProofLeafBatch(ctx, newItems())
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrMultiversePending)
	require.Empty(t, rejected)
	require.Empty(t, mv.upserted)

	err = archive.UpsertProofLeafBatch(ctx, newItems())
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrMultiversePending)
	require.Empty(t, mv.upserted)
}

// TestUpsertProofLeafOutPointMismatch tests that a proof is rejected under a
// leaf key whose outpoint differs from the anchor outpoint of the proof, on
// both the single-leaf and batch paths.
func TestUpsertProofLeafOutPointMismatch(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	newItem := func(t *testing.T) *Item {
		item := mintTestAsset(t, false)

		key, ok := item.Key.(BaseLeafKey)
		require.True(t, ok)
		key.OutPoint.Index++
		item.Key = key

		return item
	}

	newArchive := func() *Archive {
		mv := &mockMultiverse{
			knownRoots: make(map[IdentifierKey]Root),
		}

		return newTestArchiveWithStats(mv, &mockTelemetry{})
	}

	t.Run("single", func(t *testing.T) {
		t.Parallel()

		item := newItem(t)
		_, err := newArchive().UpsertProofLeaf(
			ctx, item.ID, item.Key, item.Leaf,
		)
		require.ErrorContains(t, err, "outpoint mismatch")
	})

	t.Run("batch", func(t *testing.T) {
		t.Parallel()

		err := newArchive().UpsertProofLeafBatch(
			ctx, []*Item{newItem(t)},
		)
		require.ErrorContains(t, err, "outpoint mismatch")
	})
}

// TestUpsertProofLeafRejectsUngroupedInGroupUniverse tests that an issuance
// proof for an ungrouped asset is rejected when it's inserted under a group
// key universe ID, since the asset doesn't carry that group key.
func TestUpsertProofLeafRejectsUngroupedInGroupUniverse(t *testing.T) {
	t.Parallel()

	item := mintTestAsset(t, false)
	require.Nil(t, item.Leaf.Asset.GroupKey)

	mv := &mockMultiverse{
		knownRoots:   make(map[IdentifierKey]Root),
		leafInserted: true,
		upsertProof:  &Proof{Leaf: item.Leaf},
	}
	archive := newTestArchiveWithStats(mv, &mockTelemetry{})

	id := item.ID
	id.GroupKey = test.RandPrivKey().PubKey()

	_, err := archive.UpsertProofLeaf(
		context.Background(), id, item.Key, item.Leaf,
	)
	require.ErrorContains(t, err, "group key mismatch")
}

// TestUpsertProofLeafNoScriptKey tests that a proof whose asset has no script
// key is refused on both the single-leaf and batch paths, rather than reaching
// the lookup of its predecessor.
func TestUpsertProofLeafNoScriptKey(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// The asset spends an output the multiverse doesn't hold, so the lookup
	// of its predecessor would fail.
	newItem := func(t *testing.T) (*Item, *Archive) {
		item := mintTestAsset(t, false)

		newAsset := item.Leaf.Asset.Copy()
		newAsset.PrevWitnesses = []asset.Witness{{
			PrevID: &asset.PrevID{
				OutPoint:  test.RandOp(t),
				ID:        newAsset.ID(),
				ScriptKey: asset.RandSerializedKey(t),
			},
		}}
		newAsset.ScriptKey = asset.ScriptKey{}

		archive := NewArchive(ArchiveConfig{
			Multiverse: &storedPredecessorMultiverse{
				stored: &Proof{
					Leaf:    item.Leaf,
					LeafKey: item.Key,
				},
			},
		})

		item.ID.ProofType = ProofTypeTransfer
		item.Leaf.Asset = newAsset

		return item, archive
	}

	t.Run("single", func(t *testing.T) {
		t.Parallel()

		item, archive := newItem(t)
		_, err := archive.UpsertProofLeaf(
			ctx, item.ID, item.Key, item.Leaf,
		)
		require.ErrorContains(t, err, "no script key")
	})

	t.Run("batch", func(t *testing.T) {
		t.Parallel()

		item, archive := newItem(t)
		err := archive.UpsertProofLeafBatch(ctx, []*Item{item})
		require.ErrorContains(t, err, "no script key")
	})
}

// storedPredecessorMultiverse returns the same immutable cached leaf to every
// caller, as the real multiverse proof cache does.
type storedPredecessorMultiverse struct {
	mockMultiverse
	stored *Proof
}

func (m *storedPredecessorMultiverse) FetchProofLeaf(_ context.Context,
	id Identifier, key LeafKey) ([]*Proof, error) {

	if id.ProofType != ProofTypeIssuance ||
		key.UniverseKey() != m.stored.LeafKey.UniverseKey() {

		return nil, ErrNoUniverseProofFound
	}
	return []*Proof{m.stored}, nil
}

// TestStoredPreviousSnapshotConcurrent ensures shared cache leaves are neither
// decoded nor mutated when parallel children request their predecessor.
func TestStoredPreviousSnapshotConcurrent(t *testing.T) {
	t.Parallel()

	item := mintTestAsset(t, false)
	stored := &Proof{
		Leaf:    item.Leaf,
		LeafKey: NewAssetLeafKey(item.Key, item.Leaf.Asset.ID()),
	}
	archive := NewArchive(ArchiveConfig{
		Multiverse: &storedPredecessorMultiverse{stored: stored},
	})
	newAsset := item.Leaf.Asset.Copy()
	newAsset.PrevWitnesses = []asset.Witness{{
		PrevID: &asset.PrevID{
			OutPoint: item.Key.LeafOutPoint(),
			ID:       item.Leaf.Asset.ID(),
			ScriptKey: asset.ToSerialized(
				item.Leaf.Asset.ScriptKey.PubKey,
			),
		},
	}}
	id := item.ID
	id.ProofType = ProofTypeTransfer
	workers := make([]int, 32)
	err := fn.ParSlice(context.Background(), workers,
		func(ctx context.Context, _ int) error {
			snapshot, err := archive.getPrevAssetSnapshot(
				ctx, id, newAsset, nil,
			)
			if err != nil {
				return err
			}
			if snapshot.Asset != item.Leaf.Asset ||
				snapshot.OutPoint != item.Key.LeafOutPoint() ||
				snapshot.AnchorBlockHeight != 0 {

				return errors.New("unexpected stored snapshot")
			}
			return nil
		},
	)
	require.NoError(t, err)
	require.Nil(t, item.Leaf.decodedProof)
}

// TestPredecessorChainLookup tests predecessor lookup and fallback delegation.
func TestPredecessorChainLookup(t *testing.T) {
	t.Parallel()

	fallback := &fallbackChainLookup{
		err:   errors.New("missing transaction"),
		calls: &atomic.Int32{},
	}
	lookup := &predecessorChainLookup{
		ChainLookup: fallback,
		txID:        chainhash.Hash{1},
		height:      123,
	}
	ctx := context.Background()
	height, err := lookup.TxBlockHeight(ctx, lookup.txID)
	require.NoError(t, err)
	require.EqualValues(t, 123, height)
	require.Zero(t, fallback.calls.Load())
	_, err = lookup.TxBlockHeight(ctx, chainhash.Hash{2})
	require.ErrorIs(t, err, fallback.err)
	require.EqualValues(t, 1, fallback.calls.Load())
	_, err = lookup.MeanBlockTimestamp(ctx, 123)
	require.NoError(t, err)
	_, err = lookup.CurrentHeight(ctx)
	require.NoError(t, err)
}
