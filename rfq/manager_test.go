package rfq

import (
	"context"
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/lightninglabs/lndclient"
	"github.com/lightninglabs/neutrino/cache/lru"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/rfqmath"
	"github.com/lightninglabs/taproot-assets/rfqmsg"
	tpchmsg "github.com/lightninglabs/taproot-assets/tapchannelmsg"
	"github.com/lightningnetwork/lnd/lnwallet"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/routing/route"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

var (
	asset1 = asset.Asset{
		ScriptKey: asset.ScriptKey{
			PubKey: asset.NUMSPubKey,
		},
		Genesis: asset.Genesis{
			Tag: "111",
		},
	}
	asset2 = asset.Asset{
		ScriptKey: asset.ScriptKey{
			PubKey: asset.NUMSPubKey,
		},
		Genesis: asset.Genesis{
			Tag: "222",
		},
	}
	asset3 = asset.Asset{
		ScriptKey: asset.ScriptKey{
			PubKey: asset.NUMSPubKey,
		},
		Genesis: asset.Genesis{
			Tag: "333",
		},
	}
	testAssetID1 = asset1.ID()
	testAssetID2 = asset2.ID()
	testAssetID3 = asset3.ID()
	proof1       = proof.Proof{
		Asset: asset1,
	}
	proof2 = proof.Proof{
		Asset: asset2,
	}
	proof3 = proof.Proof{
		Asset: asset3,
	}
	testGroupKey = pubKeyFromUint64(2121)
	peer1        = route.Vertex{88}
	peer2        = route.Vertex{77}
)

type mockPolicyStore struct{}

func (mockPolicyStore) StoreSalePolicy(context.Context,
	rfqmsg.BuyAccept) error {

	return nil
}

func (mockPolicyStore) StorePurchasePolicy(context.Context,
	rfqmsg.SellAccept) error {

	return nil
}

func (mockPolicyStore) FetchAcceptedQuotes(context.Context) (
	[]rfqmsg.BuyAccept, []rfqmsg.SellAccept, []rfqmsg.BuyAccept,
	[]rfqmsg.SellAccept, error) {

	return nil, nil, nil, nil, nil
}

func (mockPolicyStore) StorePeerAcceptedBuyQuote(context.Context,
	rfqmsg.BuyAccept) error {

	return nil
}

func (mockPolicyStore) StorePeerAcceptedSellQuote(context.Context,
	rfqmsg.SellAccept) error {

	return nil
}

func (mockPolicyStore) LookUpScid(_ context.Context,
	_ uint64) (route.Vertex, error) {

	return route.Vertex{}, fmt.Errorf("not found")
}

// lookUpPolicyStore is a mock PolicyStore that supports configurable LookUpScid
// responses for testing the Manager.LookUpScid method.
type lookUpPolicyStore struct {
	mockPolicyStore

	// peers maps SCIDs to peers returned by LookUpScid.
	peers map[uint64]route.Vertex
}

func (l *lookUpPolicyStore) LookUpScid(_ context.Context,
	scid uint64) (route.Vertex, error) {

	peer, ok := l.peers[scid]
	if !ok {
		return route.Vertex{}, fmt.Errorf("not found")
	}

	return peer, nil
}

// TestLookUpScidActiveMap verifies that LookUpScid returns the peer from the
// active in-memory peerBuyQuotes map when a matching entry exists.
func TestLookUpScidActiveMap(t *testing.T) {
	t.Parallel()

	store := &lookUpPolicyStore{peers: make(map[uint64]route.Vertex)}
	cfg := ManagerCfg{
		GroupLookup: &GroupLookupMock{},
		PolicyStore: store,
	}
	manager, err := NewManager(cfg)
	require.NoError(t, err)

	// Manually initialise the orderHandler so we can populate the map.
	manager.orderHandler = &OrderHandler{}

	scid := rfqmsg.SerialisedScid(42)
	manager.orderHandler.peerBuyQuotes.Store(scid, rfqmsg.BuyAccept{
		Peer: peer1,
	})

	got, err := manager.LookUpScid(uint64(scid))
	require.NoError(t, err)
	require.Equal(t, peer1, got)
}

// TestLookUpScidLRUCache verifies that LookUpScid returns the peer from the
// LRU cache when it's not in the active map but has been previously cached.
func TestLookUpScidLRUCache(t *testing.T) {
	t.Parallel()

	store := &lookUpPolicyStore{peers: make(map[uint64]route.Vertex)}
	cfg := ManagerCfg{
		GroupLookup: &GroupLookupMock{},
		PolicyStore: store,
	}
	manager, err := NewManager(cfg)
	require.NoError(t, err)

	manager.orderHandler = &OrderHandler{}

	// Pre-populate the LRU cache directly.
	scid := rfqmsg.SerialisedScid(99)
	_, _ = manager.scidCache.Put(scid, &cachedPeer{peer: peer2})

	got, err := manager.LookUpScid(uint64(scid))
	require.NoError(t, err)
	require.Equal(t, peer2, got)
}

// TestLookUpScidDBFallback verifies that LookUpScid falls back to the DB when
// the SCID is not in the active map or LRU cache, and that the result is
// subsequently cached in the LRU.
func TestLookUpScidDBFallback(t *testing.T) {
	t.Parallel()

	store := &lookUpPolicyStore{
		peers: map[uint64]route.Vertex{
			200: peer1,
		},
	}
	cfg := ManagerCfg{
		GroupLookup: &GroupLookupMock{},
		PolicyStore: store,
	}
	manager, err := NewManager(cfg)
	require.NoError(t, err)

	manager.orderHandler = &OrderHandler{}

	// SCID 200 is only in the mock DB, not in the active map or cache.
	got, err := manager.LookUpScid(200)
	require.NoError(t, err)
	require.Equal(t, peer1, got)

	// Verify the result was cached in the LRU.
	cached, err := manager.scidCache.Get(rfqmsg.SerialisedScid(200))
	require.NoError(t, err)
	require.Equal(t, peer1, cached.peer)
}

// TestLookUpScidNotFound verifies that LookUpScid returns an error when the
// SCID is not found in any tier.
func TestLookUpScidNotFound(t *testing.T) {
	t.Parallel()

	store := &lookUpPolicyStore{peers: make(map[uint64]route.Vertex)}
	cfg := ManagerCfg{
		GroupLookup: &GroupLookupMock{},
		PolicyStore: store,
	}
	manager, err := NewManager(cfg)
	require.NoError(t, err)

	manager.orderHandler = &OrderHandler{}

	_, err = manager.LookUpScid(12345)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no peer found for RFQ SCID")
}

// TestLookUpScidConcurrent exercises LookUpScid from multiple goroutines to
// verify there are no data races between the SyncMap, LRU cache, and DB
// fallback paths.
func TestLookUpScidConcurrent(t *testing.T) {
	t.Parallel()

	const numGoroutines = 50
	const numSCIDs = 20

	// Populate the mock DB with numSCIDs entries.
	peers := make(map[uint64]route.Vertex)
	for i := uint64(0); i < numSCIDs; i++ {
		var v route.Vertex
		v[0] = byte(i)
		peers[i] = v
	}
	store := &lookUpPolicyStore{peers: peers}

	cfg := ManagerCfg{
		GroupLookup: &GroupLookupMock{},
		PolicyStore: store,
	}
	manager, err := NewManager(cfg)
	require.NoError(t, err)

	manager.orderHandler = &OrderHandler{}

	// Also put some entries in the active map to exercise that path.
	for i := uint64(0); i < numSCIDs/2; i++ {
		manager.orderHandler.peerBuyQuotes.Store(
			rfqmsg.SerialisedScid(i),
			rfqmsg.BuyAccept{Peer: peers[i]},
		)
	}

	errCh := make(chan error, numGoroutines*numSCIDs)
	var wg sync.WaitGroup

	for g := 0; g < numGoroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for s := uint64(0); s < numSCIDs; s++ {
				got, err := manager.LookUpScid(s)
				if err != nil {
					errCh <- err
					return
				}
				if got != peers[s] {
					errCh <- fmt.Errorf(
						"SCID %d: got %v, "+
							"want %v",
						s, got, peers[s],
					)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatal(err)
	}
}

// TestLookUpScidLRUEviction verifies that when the LRU cache is full, evicted
// entries can still be resolved via the DB fallback, and the newly fetched
// result is re-cached.
func TestLookUpScidLRUEviction(t *testing.T) {
	t.Parallel()

	// Create a manager with a tiny LRU cache of size 2 for easier testing.
	peers := map[uint64]route.Vertex{
		1: {0x01},
		2: {0x02},
		3: {0x03},
	}
	store := &lookUpPolicyStore{peers: peers}

	cfg := ManagerCfg{
		GroupLookup: &GroupLookupMock{},
		PolicyStore: store,
	}
	manager, err := NewManager(cfg)
	require.NoError(t, err)

	manager.orderHandler = &OrderHandler{}

	// Replace the cache with a tiny one (size 2).
	manager.scidCache = lru.NewCache[
		rfqmsg.SerialisedScid, *cachedPeer,
	](2)

	// Look up SCIDs 1, 2, 3 (all DB fallback). After this, SCID 1
	// should be evicted from the 2-slot LRU.
	for _, scid := range []uint64{1, 2, 3} {
		got, err := manager.LookUpScid(scid)
		require.NoError(t, err)
		require.Equal(t, peers[scid], got)
	}

	// SCID 1 should have been evicted. Verify it's not in cache.
	_, err = manager.scidCache.Get(rfqmsg.SerialisedScid(1))
	require.Error(t, err, "SCID 1 should have been evicted")

	// But looking it up again should succeed via DB fallback.
	got, err := manager.LookUpScid(1)
	require.NoError(t, err)
	require.Equal(t, peers[uint64(1)], got)

	// And now it should be back in the cache.
	cached, err := manager.scidCache.Get(rfqmsg.SerialisedScid(1))
	require.NoError(t, err)
	require.Equal(t, peers[uint64(1)], cached.peer)
}

// failingPolicyStore is a mock that returns an error from
// StorePeerAcceptedBuyQuote while LookUpScid works normally.
type failingPolicyStore struct {
	mockPolicyStore

	peers map[uint64]route.Vertex
}

func (f *failingPolicyStore) StorePeerAcceptedBuyQuote(context.Context,
	rfqmsg.BuyAccept) error {

	return fmt.Errorf("simulated DB write failure")
}

func (f *failingPolicyStore) StorePeerAcceptedSellQuote(context.Context,
	rfqmsg.SellAccept) error {

	return fmt.Errorf("simulated DB write failure")
}

func (f *failingPolicyStore) LookUpScid(_ context.Context,
	scid uint64) (route.Vertex, error) {

	peer, ok := f.peers[scid]
	if !ok {
		return route.Vertex{}, fmt.Errorf("not found")
	}

	return peer, nil
}

// TestLookUpScidPersistenceFailure verifies that when the DB write for
// StorePeerAcceptedBuyQuote fails, the active in-memory map is unaffected and
// LookUpScid still works for entries in the map.
func TestLookUpScidPersistenceFailure(t *testing.T) {
	t.Parallel()

	store := &failingPolicyStore{
		peers: make(map[uint64]route.Vertex),
	}
	cfg := ManagerCfg{
		GroupLookup: &GroupLookupMock{},
		PolicyStore: store,
	}
	manager, err := NewManager(cfg)
	require.NoError(t, err)

	manager.orderHandler = &OrderHandler{}

	// Directly populate the active map to verify that LookUpScid
	// resolves entries from the in-memory tier independently.
	scid := rfqmsg.SerialisedScid(42)
	manager.orderHandler.peerBuyQuotes.Store(scid, rfqmsg.BuyAccept{
		Peer: peer1,
	})

	// LookUpScid should find the entry in the active map even though
	// persistence would have failed.
	got, err := manager.LookUpScid(uint64(scid))
	require.NoError(t, err)
	require.Equal(t, peer1, got)

	// SCID 999 is not in any tier — should fail.
	_, err = manager.LookUpScid(999)
	require.Error(t, err)
}

// GroupLookupMock mocks the GroupLookup interface that is required by the
// rfq manager to check asset IDs against asset specifiers.
type GroupLookupMock struct{}

// QueryAssetGroupByID fetches the group information of an asset, if it belongs
// in a group.
func (g *GroupLookupMock) QueryAssetGroupByID(_ context.Context,
	id asset.ID) (*asset.AssetGroup, error) {

	// We only consider testAssetID1 and testAssetID2 to be in the group.
	if id == testAssetID1 || id == testAssetID2 {
		return &asset.AssetGroup{
			GroupKey: &asset.GroupKey{
				GroupPubKey: *testGroupKey,
			},
		}, nil
	}

	return nil, address.ErrAssetGroupUnknown
}

// testCaseComputeChannelAssetBalance is a test case for computing the channel
// asset balances.
type testCaseComputeChannelAssetBalance struct {
	name               string
	activeChannels     []lndclient.ChannelInfo
	specifier          asset.Specifier
	expectedValidPeers int
	expectedLocalBal   uint64
	expectedRemoteBal  uint64
}

// createChannelWithCustomData creates a dummy channel with only the custom data
// and peer fields populated. The custom data encode the local and remote
// balances of the given asset ID.
func createChannelWithCustomData(t *testing.T, id asset.ID, localBalance,
	remoteBalance uint64, proof proof.Proof,
	peer route.Vertex) lndclient.ChannelInfo {

	customData := tpchmsg.ChannelCustomData{
		LocalCommit: *tpchmsg.NewCommitment(
			[]*tpchmsg.AssetOutput{
				tpchmsg.NewAssetOutput(
					id, localBalance, proof,
				),
			},
			[]*tpchmsg.AssetOutput{
				tpchmsg.NewAssetOutput(
					id, remoteBalance, proof,
				),
			},
			nil, nil, lnwallet.CommitAuxLeaves{},
			false, false, false, tpchmsg.SigHashAll,
		),
		OpenChan: *tpchmsg.NewOpenChannel(
			[]*tpchmsg.AssetOutput{
				tpchmsg.NewAssetOutput(
					id,
					localBalance+remoteBalance, proof,
				),
			}, 0, nil,
		),
	}

	data, err := customData.AsJson()
	require.NoError(t, err)

	return lndclient.ChannelInfo{
		CustomChannelData: data,
		PubKeyBytes:       peer,
	}
}

// assertComputeChannelAssetBalance asserts that the manager can compute the
// correct asset balances for the test case. It also compares the results
// against some expected values.
func assertComputeChannelAssetBalance(t *testing.T,
	tc testCaseComputeChannelAssetBalance) {

	mockGroupLookup := &GroupLookupMock{}
	cfg := ManagerCfg{
		GroupLookup: mockGroupLookup,
		PolicyStore: mockPolicyStore{},
	}
	manager, err := NewManager(cfg)
	require.NoError(t, err)

	ctxt, cancel := context.WithTimeout(
		context.Background(), DefaultTimeout,
	)
	defer cancel()

	chanMap, _, err := manager.ComputeChannelAssetBalance(
		ctxt, tc.activeChannels, tc.specifier,
	)
	require.NoError(t, err)

	// We avoid using require.Len directly on the map here as it will print
	// the whole map on fail.
	require.Equal(t, tc.expectedValidPeers, len(chanMap))

	var totalLocal, totalRemote uint64

	for _, v := range chanMap {
		for _, ch := range v {
			totalLocal += ch.AssetInfo.LocalBalance
			totalRemote += ch.AssetInfo.RemoteBalance
		}
	}

	require.Equal(t, tc.expectedLocalBal, totalLocal)
	require.Equal(t, tc.expectedRemoteBal, totalRemote)
}

// TestComputeChannelAssetBalance tests that the rfq manager can correctly
// filter the channels according to the asset ID of the channel and the provided
// asset specifier.
func TestComputeChannelAssetBlanace(t *testing.T) {
	testCases := []testCaseComputeChannelAssetBalance{
		{
			name: "1 asset 1 channel 1 peer",
			activeChannels: []lndclient.ChannelInfo{
				createChannelWithCustomData(
					t, testAssetID1, 10_000, 15_000, proof1,
					peer1,
				),
			},
			specifier: asset.NewSpecifierFromId(
				testAssetID1,
			),
			expectedValidPeers: 1,
			expectedLocalBal:   10_000,
			expectedRemoteBal:  15_000,
		},
		{
			name: "1 asset 2 channels 1 peer",
			activeChannels: []lndclient.ChannelInfo{
				createChannelWithCustomData(
					t, testAssetID1, 10_000, 15_000, proof1,
					peer1,
				),
				createChannelWithCustomData(
					t, testAssetID1, 10_000, 15_000, proof1,
					peer1,
				),
			},
			specifier: asset.NewSpecifierFromId(
				testAssetID1,
			),
			expectedValidPeers: 1,
			expectedLocalBal:   20_000,
			expectedRemoteBal:  30_000,
		},
		{
			name: "1 asset 2 channels 2 peers",
			activeChannels: []lndclient.ChannelInfo{
				createChannelWithCustomData(
					t, testAssetID1, 10_000, 15_000, proof1,
					peer1,
				),
				createChannelWithCustomData(
					t, testAssetID1, 10_000, 15_000, proof1,
					peer2,
				),
			},
			specifier: asset.NewSpecifierFromId(
				testAssetID1,
			),
			expectedValidPeers: 2,
			expectedLocalBal:   20_000,
			expectedRemoteBal:  30_000,
		},
		{
			name: "2 assets 2 channels 2 peers, asset specifier",
			activeChannels: []lndclient.ChannelInfo{
				createChannelWithCustomData(
					t, testAssetID1, 10_000, 15_000, proof1,
					peer1,
				),
				createChannelWithCustomData(
					t, testAssetID2, 10_000, 15_000, proof2,
					peer2,
				),
			},
			specifier: asset.NewSpecifierFromId(
				testAssetID1,
			),
			expectedValidPeers: 1,
			expectedLocalBal:   10_000,
			expectedRemoteBal:  15_000,
		},
		{
			name: "2 assets 2 channels 2 peers, group specifier",
			activeChannels: []lndclient.ChannelInfo{
				createChannelWithCustomData(
					t, testAssetID1, 10_000, 15_000, proof1,
					peer1,
				),
				createChannelWithCustomData(
					t, testAssetID2, 10_000, 15_000, proof2,
					peer2,
				),
			},
			specifier: asset.NewSpecifierFromGroupKey(
				*testGroupKey,
			),
			expectedValidPeers: 2,
			expectedLocalBal:   20_000,
			expectedRemoteBal:  30_000,
		},
		{
			name: "3 assets 3 channels 2 peers, group specifier",
			activeChannels: []lndclient.ChannelInfo{
				createChannelWithCustomData(
					t, testAssetID1, 10_000, 15_000, proof1,
					peer1,
				),
				createChannelWithCustomData(
					t, testAssetID2, 10_000, 15_000, proof2,
					peer2,
				),
				createChannelWithCustomData(
					t, testAssetID3, 10_000, 15_000, proof3,
					peer2,
				),
			},
			specifier: asset.NewSpecifierFromGroupKey(
				*testGroupKey,
			),
			expectedValidPeers: 2,
			expectedLocalBal:   20_000,
			expectedRemoteBal:  30_000,
		},
		{
			name: "3 assets 6 channels 2 peers, group specifier",
			activeChannels: []lndclient.ChannelInfo{
				createChannelWithCustomData(
					t, testAssetID1, 10_000, 15_000, proof1,
					peer1,
				),
				createChannelWithCustomData(
					t, testAssetID2, 10_000, 15_000, proof2,
					peer1,
				),
				createChannelWithCustomData(
					t, testAssetID3, 10_000, 15_000, proof3,
					peer1,
				),
				createChannelWithCustomData(
					t, testAssetID1, 10_000, 15_000, proof1,
					peer2,
				),
				createChannelWithCustomData(
					t, testAssetID2, 10_000, 15_000, proof2,
					peer2,
				),
				createChannelWithCustomData(
					t, testAssetID3, 10_000, 15_000, proof3,
					peer2,
				),
			},
			specifier: asset.NewSpecifierFromGroupKey(
				*testGroupKey,
			),
			expectedValidPeers: 2,
			expectedLocalBal:   40_000,
			expectedRemoteBal:  60_000,
		},
	}

	for idx := range testCases {
		tc := testCases[idx]

		success := t.Run(tc.name, func(t *testing.T) {
			assertComputeChannelAssetBalance(t, tc)
		})
		if !success {
			break
		}
	}
}

// pubKeyFromUint64 is a helper function that generates a public key from a
// uint64 value.
func pubKeyFromUint64(num uint64) *btcec.PublicKey {
	var (
		buf    = make([]byte, 8)
		scalar = new(secp256k1.ModNScalar)
	)
	binary.BigEndian.PutUint64(buf, num)
	_ = scalar.SetByteSlice(buf)
	return secp256k1.NewPrivateKey(scalar).PubKey()
}

// mockChannelLister is a mock ChannelLister that returns a fixed set of
// channels.
type mockChannelLister struct {
	channels []lndclient.ChannelInfo
}

func (m *mockChannelLister) ListChannels(_ context.Context, _, _ bool,
	_ ...lndclient.ListChannelsOption) ([]lndclient.ChannelInfo, error) {

	return m.channels, nil
}

// aliasReq records the arguments of a single AddLocalAlias call.
type aliasReq struct {
	alias, base lnwire.ShortChannelID
}

// callTrace records an ordered sequence of mock invocations, so that tests can
// assert the order in which subsystems were called.
type callTrace struct {
	calls []string
}

// record appends a call to the trace.
func (c *callTrace) record(name string) {
	c.calls = append(c.calls, name)
}

// mockAliasManager is a mock ScidAliasManager that records AddLocalAlias
// calls and can be configured to fail.
type mockAliasManager struct {
	failAdd bool

	// aliases are the SCIDs the mock reports as already in the local alias
	// store.
	aliases []lnwire.ShortChannelID

	// trace, if set, records each AddLocalAlias call.
	trace *callTrace

	added []aliasReq
}

func (m *mockAliasManager) AddLocalAlias(_ context.Context, alias,
	baseScid lnwire.ShortChannelID) error {

	if m.trace != nil {
		m.trace.record("alias")
	}

	if m.failAdd {
		return fmt.Errorf("add alias failure")
	}

	m.added = append(m.added, aliasReq{alias: alias, base: baseScid})

	return nil
}

func (m *mockAliasManager) DeleteLocalAlias(_ context.Context, _,
	_ lnwire.ShortChannelID) error {

	return nil
}

func (m *mockAliasManager) FetchBaseAlias(_ context.Context,
	_ lnwire.ShortChannelID) (lnwire.ShortChannelID, error) {

	return lnwire.ShortChannelID{}, nil
}

func (m *mockAliasManager) LocalAliases(
	_ context.Context) ([]lnwire.ShortChannelID, error) {

	return m.aliases, nil
}

// newAliasTestManager creates a Manager wired up with the given channels and
// alias manager.
func newAliasTestManager(t *testing.T, channels []lndclient.ChannelInfo,
	aliasMgr ScidAliasManager) *Manager {

	manager, err := NewManager(ManagerCfg{
		GroupLookup:   &GroupLookupMock{},
		PolicyStore:   mockPolicyStore{},
		ChannelLister: &mockChannelLister{channels: channels},
		AliasManager:  aliasMgr,
	})
	require.NoError(t, err)

	return manager
}

// TestAddScidAliasChannelSelection verifies that addScidAlias maps the alias
// onto an alias-capable base channel, skipping channels for which lnd holds
// no alias mapping as well as channels without a real channel ID.
func TestAddScidAliasChannelSelection(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	aliasMgr := &mockAliasManager{}
	manager := newAliasTestManager(t, []lndclient.ChannelInfo{
		{
			ChannelID:   0,
			PubKeyBytes: peer1,
			AliasScids:  []uint64{16_000_000},
		},
		{
			ChannelID:   100,
			PubKeyBytes: peer1,
		},
		{
			ChannelID:   200,
			PubKeyBytes: peer1,
			AliasScids:  []uint64{16_000_001},
		},
		{
			ChannelID:   300,
			PubKeyBytes: peer1,
			AliasScids:  []uint64{16_000_002},
		},
	}, aliasMgr)

	err := manager.addScidAlias(ctx, 42, asset.Specifier{}, peer1)
	require.NoError(t, err)

	require.Len(t, aliasMgr.added, 1)
	require.EqualValues(t, 42, aliasMgr.added[0].alias.ToUint64())
	require.EqualValues(t, 200, aliasMgr.added[0].base.ToUint64())
}

// TestAddScidAliasNoCapableChannel verifies that addScidAlias fails with a
// non-critical error when no channel with the peer supports SCID aliases,
// without attempting to register the alias with lnd. A critical error here
// would shut down the daemon on a per-quote data condition.
func TestAddScidAliasNoCapableChannel(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	aliasMgr := &mockAliasManager{}
	manager := newAliasTestManager(t, []lndclient.ChannelInfo{
		{
			ChannelID:   100,
			PubKeyBytes: peer1,
		},
	}, aliasMgr)

	err := manager.addScidAlias(ctx, 42, asset.Specifier{}, peer1)
	require.ErrorContains(t, err, "no scid-alias-capable channels")
	require.False(t, fn.ErrorAs[*fn.CriticalError](err))
	require.Empty(t, aliasMgr.added)
}

// TestAddScidAliasFailureNotCritical verifies that a failure to register the
// alias with lnd surfaces as a normal error rather than a critical one, so a
// single failed quote cannot shut down the daemon.
func TestAddScidAliasFailureNotCritical(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	aliasMgr := &mockAliasManager{failAdd: true}
	manager := newAliasTestManager(t, []lndclient.ChannelInfo{
		{
			ChannelID:   200,
			PubKeyBytes: peer1,
			AliasScids:  []uint64{16_000_000},
		},
	}, aliasMgr)

	err := manager.addScidAlias(ctx, 42, asset.Specifier{}, peer1)
	require.ErrorContains(t, err, "add alias")
	require.False(t, fn.ErrorAs[*fn.CriticalError](err))
}

// TestAddScidAliasAssetChannelPreferred verifies that a channel matching the
// asset specifier is preferred as the alias base over other channels with the
// same peer.
func TestAddScidAliasAssetChannelPreferred(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	assetChan := createChannelWithCustomData(
		t, testAssetID3, 1_000, 1_000, proof3, peer1,
	)
	assetChan.ChannelID = 100
	assetChan.AliasScids = []uint64{16_000_000}

	btcChan := lndclient.ChannelInfo{
		ChannelID:   200,
		PubKeyBytes: peer1,
		AliasScids:  []uint64{16_000_001},
	}

	aliasMgr := &mockAliasManager{}
	manager := newAliasTestManager(
		t, []lndclient.ChannelInfo{btcChan, assetChan}, aliasMgr,
	)

	spec := asset.NewSpecifierFromId(testAssetID3)
	err := manager.addScidAlias(ctx, 42, spec, peer1)
	require.NoError(t, err)

	require.Len(t, aliasMgr.added, 1)
	require.EqualValues(t, 100, aliasMgr.added[0].base.ToUint64())
}

// TestAddScidAliasAssetChannelNotCapable verifies that when channels matching
// the asset specifier exist but none of them supports SCID aliases, the
// selection fails rather than silently mapping the alias onto an unrelated
// channel with the peer.
func TestAddScidAliasAssetChannelNotCapable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	assetChan := createChannelWithCustomData(
		t, testAssetID3, 1_000, 1_000, proof3, peer1,
	)
	assetChan.ChannelID = 100

	btcChan := lndclient.ChannelInfo{
		ChannelID:   200,
		PubKeyBytes: peer1,
		AliasScids:  []uint64{16_000_001},
	}

	aliasMgr := &mockAliasManager{}
	manager := newAliasTestManager(
		t, []lndclient.ChannelInfo{assetChan, btcChan}, aliasMgr,
	)

	spec := asset.NewSpecifierFromId(testAssetID3)
	err := manager.addScidAlias(ctx, 42, spec, peer1)
	require.ErrorContains(t, err, "no scid-alias-capable channels")
	require.Empty(t, aliasMgr.added)
}

// TestAddScidAliasFallback verifies that when the peer has no channels
// matching the asset specifier at all, the alias is mapped onto any
// alias-capable channel with the peer. This exercises the peer-specific "no
// asset channels found" error from FetchChannel, which must be tolerated for
// the fallback to be reachable.
func TestAddScidAliasFallback(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// The only asset channel lives with another peer, so the specifier
	// pass fails with a peer-specific error and the fallback applies.
	assetChan := createChannelWithCustomData(
		t, testAssetID3, 1_000, 1_000, proof3, peer2,
	)
	assetChan.ChannelID = 100
	assetChan.AliasScids = []uint64{16_000_000}

	btcChan := lndclient.ChannelInfo{
		ChannelID:   200,
		PubKeyBytes: peer1,
		AliasScids:  []uint64{16_000_001},
	}

	aliasMgr := &mockAliasManager{}
	manager := newAliasTestManager(
		t, []lndclient.ChannelInfo{assetChan, btcChan}, aliasMgr,
	)

	spec := asset.NewSpecifierFromId(testAssetID3)
	err := manager.addScidAlias(ctx, 42, spec, peer1)
	require.NoError(t, err)

	require.Len(t, aliasMgr.added, 1)
	require.EqualValues(t, 200, aliasMgr.added[0].base.ToUint64())
}

// traceStore is a PolicyStore mock that records policy registrations in a
// shared call trace, counts persisted peer accepted quotes, and can be
// configured to fail policy registration.
type traceStore struct {
	mockPolicyStore

	trace      *callTrace
	failPolicy bool

	peerQuotes int
}

func (s *traceStore) StoreSalePolicy(context.Context, rfqmsg.BuyAccept) error {
	s.trace.record("policy")

	if s.failPolicy {
		return fmt.Errorf("policy store failure")
	}

	return nil
}

func (s *traceStore) StorePurchasePolicy(context.Context,
	rfqmsg.SellAccept) error {

	s.trace.record("policy")

	if s.failPolicy {
		return fmt.Errorf("policy store failure")
	}

	return nil
}

func (s *traceStore) StorePeerAcceptedBuyQuote(context.Context,
	rfqmsg.BuyAccept) error {

	s.peerQuotes++

	return nil
}

// mockPeerMessenger is a PeerMessenger that records the raw messages sent to
// peers.
type mockPeerMessenger struct {
	sent []lndclient.CustomMessage
}

func (m *mockPeerMessenger) SubscribeCustomMessages(context.Context) (
	<-chan lndclient.CustomMessage, <-chan error, error) {

	return make(chan lndclient.CustomMessage), make(chan error), nil
}

func (m *mockPeerMessenger) SendCustomMessage(_ context.Context,
	msg lndclient.CustomMessage) error {

	m.sent = append(m.sent, msg)

	return nil
}

// aliasCapableChans returns a single channel with peer1 for which lnd holds an
// alias mapping, so that alias registration can proceed.
func aliasCapableChans() []lndclient.ChannelInfo {
	return []lndclient.ChannelInfo{{
		ChannelID:   200,
		PubKeyBytes: peer1,
		AliasScids:  []uint64{16_000_000},
	}}
}

// testQuoteRate returns an asset rate that is valid for the next hour.
func testQuoteRate() rfqmsg.AssetRate {
	return rfqmsg.NewAssetRate(
		rfqmath.NewBigIntFixedPoint(100, 0),
		time.Now().UTC().Add(time.Hour),
	)
}

// testBuyAccept returns a buy accept message for a quote request made by
// peer1, along with the request it responds to. The session ID is generated
// the way it is in production, so that the SCID alias derived from it is a
// valid one.
func testBuyAccept(t *testing.T) (*rfqmsg.BuyAccept, *rfqmsg.BuyRequest) {
	id, err := rfqmsg.NewID()
	require.NoError(t, err)

	request := &rfqmsg.BuyRequest{
		Peer:        peer1,
		ID:          id,
		AssetMaxAmt: 1_000,
	}

	return rfqmsg.NewBuyAcceptFromRequest(
		*request, testQuoteRate(), fn.None[uint64](),
	), request
}

// testSellAccept returns a sell accept message for a quote request made by
// peer1, along with the request it responds to.
func testSellAccept(t *testing.T) (*rfqmsg.SellAccept, *rfqmsg.SellRequest) {
	id, err := rfqmsg.NewID()
	require.NoError(t, err)

	request := &rfqmsg.SellRequest{
		Peer:          peer1,
		ID:            id,
		PaymentMaxAmt: 1_000,
	}

	return rfqmsg.NewSellAcceptFromRequest(
		*request, testQuoteRate(), fn.None[uint64](),
	), request
}

// newOutgoingTestManager creates a Manager with its order handler and stream
// handler wired up to mocks, for exercising handleOutgoingMessage.
func newOutgoingTestManager(t *testing.T, store PolicyStore,
	aliasMgr ScidAliasManager, messenger PeerMessenger) *Manager {

	manager, err := NewManager(ManagerCfg{
		GroupLookup: &GroupLookupMock{},
		PolicyStore: store,
		ChannelLister: &mockChannelLister{
			channels: aliasCapableChans(),
		},
		AliasManager: aliasMgr,
	})
	require.NoError(t, err)

	manager.orderHandler, err = NewOrderHandler(OrderHandlerCfg{
		PolicyStore:  store,
		AliasManager: aliasMgr,
	})
	require.NoError(t, err)

	manager.streamHandler, err = NewStreamHandler(
		context.Background(), StreamHandlerCfg{
			PeerMessenger: messenger,
		},
	)
	require.NoError(t, err)

	return manager
}

// TestHandleOutgoingAccept verifies that an accept message handed to the
// outgoing message path always yields exactly one message to the peer: the
// accept itself once every registration has succeeded, and a reject if any of
// them failed. It also pins the order of the two registrations on the buy
// path, since an alias registered before its sale policy would never be
// cleaned up.
func TestHandleOutgoingAccept(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name       string
		sell       bool
		failPolicy bool
		failAlias  bool
		wantTrace  []string
		wantMsgTyp lnwire.MessageType
		wantReason string
		wantErr    bool
	}{
		{
			name:       "buy accept",
			wantTrace:  []string{"policy", "alias"},
			wantMsgTyp: rfqmsg.MsgTypeAccept,
		},
		{
			name:       "buy accept, policy failure",
			failPolicy: true,
			wantTrace:  []string{"policy"},
			wantMsgTyp: rfqmsg.MsgTypeReject,
			wantReason: "failed to register asset sale policy",
			wantErr:    true,
		},
		{
			name:       "buy accept, alias failure",
			failAlias:  true,
			wantTrace:  []string{"policy", "alias"},
			wantMsgTyp: rfqmsg.MsgTypeReject,
			wantReason: "failed to register SCID alias",
			wantErr:    true,
		},
		{
			name:       "sell accept",
			sell:       true,
			wantTrace:  []string{"policy"},
			wantMsgTyp: rfqmsg.MsgTypeAccept,
		},
		{
			name:       "sell accept, policy failure",
			sell:       true,
			failPolicy: true,
			wantTrace:  []string{"policy"},
			wantMsgTyp: rfqmsg.MsgTypeReject,
			wantReason: "failed to register asset purchase policy",
			wantErr:    true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			trace := &callTrace{}
			store := &traceStore{
				trace:      trace,
				failPolicy: tc.failPolicy,
			}
			aliasMgr := &mockAliasManager{
				trace:   trace,
				failAdd: tc.failAlias,
			}
			messenger := &mockPeerMessenger{}
			manager := newOutgoingTestManager(
				t, store, aliasMgr, messenger,
			)

			// The session lookup used to decode any reject stands
			// in for the peer's view of the session, so it must
			// hold the request that the accept responds to.
			var (
				outgoing rfqmsg.OutgoingMsg
				request  rfqmsg.OutgoingMsg
				quoteID  rfqmsg.ID
			)
			if tc.sell {
				accept, req := testSellAccept(t)
				outgoing, request, quoteID = accept, req,
					accept.ID
			} else {
				accept, req := testBuyAccept(t)
				outgoing, request, quoteID = accept, req,
					accept.ID
			}

			err := manager.handleOutgoingMessage(
				context.Background(), outgoing,
			)
			if tc.wantErr {
				require.Error(t, err)

				// A single unusable quote must never take down
				// the daemon.
				require.False(
					t, fn.ErrorAs[*fn.CriticalError](err),
				)
			} else {
				require.NoError(t, err)
			}

			require.Equal(t, tc.wantTrace, trace.calls)

			// Whatever the outcome, the peer hears back exactly
			// once.
			require.Len(t, messenger.sent, 1)

			sent := messenger.sent[0]
			require.EqualValues(t, tc.wantMsgTyp, sent.MsgType)
			require.Equal(t, peer1, sent.Peer)

			if tc.wantMsgTyp != rfqmsg.MsgTypeReject {
				return
			}

			// The reject must terminate the session the accept
			// belonged to, and say which step failed.
			msgType := lnwire.MessageType(sent.MsgType)
			reject, err := rfqmsg.NewQuoteRejectFromWireMsg(
				rfqmsg.WireMessage{
					Peer:    sent.Peer,
					MsgType: msgType,
					Data:    sent.Data,
				},
				func(_ rfqmsg.ID) (rfqmsg.OutgoingMsg, bool) {
					return request, true
				},
			)
			require.NoError(t, err)
			require.Equal(t, quoteID, reject.ID.Val)
			require.Equal(t, peer1, reject.Peer)
			require.Equal(t, tc.wantReason, reject.Err.Val.Msg)
		})
	}
}

// TestHandleIncomingBuyAcceptAliasFailure verifies that when the SCID alias
// for an incoming buy accept cannot be registered, the quote is failed right
// away: subscribers are notified with a dedicated status so that a waiting
// caller does not block until its own timeout, the unusable quote is neither
// persisted nor cached, and the daemon's error channel is left untouched.
func TestHandleIncomingBuyAcceptAliasFailure(t *testing.T) {
	t.Parallel()

	store := &traceStore{trace: &callTrace{}}
	errChan := make(chan error, 1)

	manager, err := NewManager(ManagerCfg{
		GroupLookup: &GroupLookupMock{},
		PolicyStore: store,
		ChannelLister: &mockChannelLister{
			channels: aliasCapableChans(),
		},
		AliasManager: &mockAliasManager{failAdd: true},
		ErrChan:      errChan,
	})
	require.NoError(t, err)

	manager.orderHandler = &OrderHandler{}
	manager.negotiator, err = NewNegotiator(NegotiatorCfg{
		SkipQuoteAcceptVerify: true,
	})
	require.NoError(t, err)

	receiver := fn.NewEventReceiver[fn.Event](fn.DefaultQueueSize)
	require.NoError(t, manager.RegisterSubscriber(receiver, false, 0))
	defer func() {
		require.NoError(t, manager.RemoveSubscriber(receiver))
	}()

	accept, _ := testBuyAccept(t)

	err = manager.handleIncomingMessage(context.Background(), accept)
	require.NoError(t, err)

	// The caller waiting on the quote is told that it is unusable.
	var event fn.Event
	select {
	case event = <-receiver.NewItemCreated.ChanOut():
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for quote response event")
	}

	invalid, ok := event.(*InvalidQuoteRespEvent)
	require.True(t, ok, "expected invalid quote event, got %T", event)
	require.Equal(t, ScidAliasErrQuoteRespStatus, invalid.Status)
	require.Equal(t, accept.ID, invalid.QuoteResponse.MsgID())

	// The unusable quote is neither persisted nor cached.
	require.Zero(t, store.peerQuotes)

	_, ok = manager.orderHandler.peerBuyQuotes.Load(
		accept.ShortChannelId(),
	)
	require.False(t, ok)

	// A quote that cannot be honoured must not shut down the daemon.
	require.Empty(t, errChan)
}

// TestEstimateAssetUnitsNilOracle checks that EstimateAssetUnits
// returns an error when neither a price oracle nor a portfolio pilot is
// set.
func TestEstimateAssetUnitsNilOracle(t *testing.T) {
	t.Parallel()

	manager, err := NewManager(ManagerCfg{})
	require.NoError(t, err)

	_, err = manager.EstimateAssetUnits(
		context.Background(),
		asset.NewSpecifierFromId(asset.ID{0x01}), 1000,
		fn.None[route.Vertex](), "", IntentPayInvoice,
	)
	require.ErrorContains(t, err, "no price oracle found")
}

// TestEstimateAssetUnitsPortfolioPilot checks that EstimateAssetUnits
// queries a configured portfolio pilot and converts the amount at its rate.
func TestEstimateAssetUnitsPortfolioPilot(t *testing.T) {
	t.Parallel()

	pilot := &mockPortfolioPilot{}
	manager, err := NewManager(ManagerCfg{PortfolioPilot: pilot})
	require.NoError(t, err)

	spec := asset.NewSpecifierFromId(asset.ID{0x01})
	peer := route.Vertex{0x02}
	amtMsat := lnwire.MilliSatoshi(100_000_000_000)

	units, err := manager.EstimateAssetUnits(
		context.Background(), spec, amtMsat, fn.Some(peer), "meta",
		IntentPayInvoice,
	)
	require.NoError(t, err)

	// The mock pilot quotes 1,000 units per BTC, and the amount is one
	// BTC.
	require.EqualValues(t, 1000, units)

	require.Equal(t, []AssetRateQuery{{
		AssetSpecifier: spec,
		Direction:      AssetTransferBuy,
		Intent:         IntentPayInvoice,
		PaymentAmount:  fn.Some(amtMsat),
		PeerID:         fn.Some(peer),
		OracleMetadata: fn.Some("meta"),
	}}, pilot.rateQueries)
}

// TestEstimateAssetUnitsBuiltInPilot checks that EstimateAssetUnits, with
// the built-in portfolio pilot, queries the price oracle's buy price with
// the payment amount as the maximum, the peer and the metadata.
func TestEstimateAssetUnitsBuiltInPilot(t *testing.T) {
	t.Parallel()

	spec := asset.NewSpecifierFromId(asset.ID{0x01})
	peer := route.Vertex{0x02}
	amtMsat := lnwire.MilliSatoshi(100_000_000_000)
	rate := rfqmath.NewBigIntFixedPoint(2000, 0)

	for _, sendPeerID := range []bool{false, true} {
		oracle := &MockPriceOracle{}

		// The built-in pilot forwards the peer only if configured to.
		wantPeer := fn.None[route.Vertex]()
		if sendPeerID {
			wantPeer = fn.Some(peer)
		}

		oracle.On(
			"QueryBuyPrice", mock.Anything, spec,
			fn.None[uint64](), fn.Some(amtMsat),
			fn.None[lnwire.MilliSatoshi](),
			fn.None[rfqmsg.AssetRate](), wantPeer, "meta",
			IntentPayInvoice,
		).Return(&OracleResponse{
			AssetRate: rfqmsg.NewAssetRate(
				rate, time.Now().Add(time.Hour),
			),
		}, nil).Once()

		manager, err := NewManager(ManagerCfg{
			PriceOracle: oracle,
			SendPeerId:  sendPeerID,
		})
		require.NoError(t, err)

		units, err := manager.EstimateAssetUnits(
			context.Background(), spec, amtMsat, fn.Some(peer),
			"meta", IntentPayInvoice,
		)
		require.NoError(t, err)
		require.EqualValues(t, 2000, units)

		oracle.AssertExpectations(t)
	}
}
