package address

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Test error constants used throughout the tests.
var (
	errDatabaseError = errors.New("database error")
	errMetadataError = errors.New("metadata error")
	errKeyFetchError = errors.New("key fetch error")
)

// TestBook_NewAddress tests that we can create a new address with the
// `NewAddress` method of the Book type, while mocking the necessary
// dependencies.
func TestBook_NewAddress(t *testing.T) {
	mockStorage := &MockStorage{}
	mockSyncer := &MockAssetSyncer{}
	mockKeyRing := &MockKeyRing{}

	book := NewBook(BookConfig{
		Store:        mockStorage,
		Syncer:       mockSyncer,
		KeyRing:      mockKeyRing,
		Chain:        TestNet3Tap,
		StoreTimeout: time.Second,
	})

	ctx := context.Background()
	assetID := asset.RandID(t)
	specifier := asset.NewSpecifierFromId(assetID)
	amount := uint64(100)
	proofCourierAddr := url.URL{}

	mockKeyRing.On("DeriveNextTaprootAssetKey", ctx).
		Return(keychain.KeyDescriptor{
			PubKey: test.RandPubKey(t),
		}, nil).
		Twice()
	mockStorage.On("QueryAssetGroupByID", ctx, assetID).
		Return(&asset.AssetGroup{
			Genesis: &asset.Genesis{
				Tag:          "tag",
				FirstPrevOut: test.RandOp(t),
			},
		}, nil)
	mockStorage.On("InsertInternalKey", ctx, mock.Anything).
		Return(nil)
	mockStorage.On("InsertScriptKey", ctx, mock.Anything, mock.Anything).
		Return(nil)
	mockStorage.On("InsertAddrs", ctx, mock.Anything).
		Return(nil)

	addr, err := book.NewAddress(
		ctx, V0, specifier, amount, nil, proofCourierAddr,
	)
	require.NoError(t, err)
	require.NotNil(t, addr)

	mockStorage.AssertExpectations(t)
	mockKeyRing.AssertExpectations(t)
	mockSyncer.AssertExpectations(t)
}

// addrMockHelper provides helper functions for setting up mock expectations.
type addrMockHelper struct {
	ctx     context.Context
	storage *MockStorage
}

// newAddrMockHelper creates a new addrMockHelper instance.
func newAddrMockHelper(ctx context.Context,
	storage *MockStorage) *addrMockHelper {

	return &addrMockHelper{
		ctx:     ctx,
		storage: storage,
	}
}

// expectAssetGroup sets up mock expectation for QueryAssetGroupByID.
func (m *addrMockHelper) expectAssetGroup(assetID asset.ID,
	group *asset.AssetGroup, err error) {

	m.storage.On("QueryAssetGroupByID", m.ctx, assetID).Return(group, err)
}

// expectAssetMeta sets up mock expectation for FetchAssetMetaForAsset.
func (m *addrMockHelper) expectAssetMeta(assetID asset.ID,
	meta *proof.MetaReveal, err error) {

	m.storage.On("FetchAssetMetaForAsset", m.ctx, assetID).Return(meta, err)
}

// expectKeyLocator sets up mock expectation for FetchInternalKeyLocator.
func (m *addrMockHelper) expectKeyLocator(key *btcec.PublicKey,
	locator keychain.KeyLocator, err error) {

	m.storage.On("FetchInternalKeyLocator", m.ctx, key).Return(locator, err)
}

// expectFullDelegationFlow sets up all three mock expectations for a complete
// delegation check.
func (m *addrMockHelper) expectFullDelegationFlow(assetID asset.ID,
	group *asset.AssetGroup, meta *proof.MetaReveal,
	delegationKey *btcec.PublicKey, locator keychain.KeyLocator,
	locatorErr error) {

	m.expectAssetGroup(assetID, group, nil)
	m.expectAssetMeta(assetID, meta, nil)

	if delegationKey != nil {
		m.expectKeyLocator(delegationKey, locator, locatorErr)
	}
}

// TestBookHasDelegationKey tests that the HasDelegationKey method correctly
// checks if we control the delegation key for a given asset.
func TestBookHasDelegationKey(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// We'll start off by creating some test data to use in our tests.
	assetWithDelegation := asset.RandID(t)
	assetWithoutDelegation := asset.RandID(t)
	assetNoGroup := asset.RandID(t)
	assetNoMeta := asset.RandID(t)

	delegationKey, _ := btcec.NewPrivateKey()
	delegationPubKey := delegationKey.PubKey()

	groupKey, _ := btcec.NewPrivateKey()
	groupPubKey := groupKey.PubKey()

	assetGroup := &asset.AssetGroup{
		GroupKey: &asset.GroupKey{
			GroupPubKey: *groupPubKey,
		},
	}

	metaWithDelegation := &proof.MetaReveal{
		DelegationKey: fn.Some(*delegationPubKey),
	}

	metaWithoutDelegation := &proof.MetaReveal{
		DelegationKey: fn.None[btcec.PublicKey](),
	}

	keyLocator := keychain.KeyLocator{
		Family: 1,
		Index:  1,
	}

	tests := []struct {
		name          string
		assetID       asset.ID
		setupMocks    func(*MockStorage)
		expectedHas   bool
		expectedError error
	}{
		// If we can fetch the asset group, the meta, and also the
		// internal key, then we should conclude we made the asset.
		{
			name:    "asset with controlled delegation key",
			assetID: assetWithDelegation,
			setupMocks: func(m *MockStorage) {
				h := newAddrMockHelper(ctx, m)

				h.expectFullDelegationFlow(
					assetWithDelegation, assetGroup,
					metaWithDelegation, delegationPubKey,
					keyLocator, nil,
				)
			},
			expectedHas: true,
		},

		// Test that if we can't find the internal key, that we conclude
		// it isn't our asset.
		{
			name:    "asset with non-controlled delegation key",
			assetID: assetWithDelegation,
			setupMocks: func(m *MockStorage) {
				h := newAddrMockHelper(ctx, m)
				h.expectFullDelegationFlow(
					assetWithDelegation, assetGroup,
					metaWithDelegation, delegationPubKey,
					keychain.KeyLocator{},
					ErrInternalKeyNotFound,
				)
			},
			expectedHas: false,
		},

		// If an asset has no group, then it can't have a delegation
		// key.
		{
			name:    "asset without group",
			assetID: assetNoGroup,
			setupMocks: func(m *MockStorage) {
				h := newAddrMockHelper(ctx, m)
				h.expectAssetGroup(assetNoGroup, nil, nil)
			},
			expectedHas: false,
		},

		// If we can't query for the group, we return an error.
		{
			name:    "asset group query error",
			assetID: assetWithDelegation,
			setupMocks: func(m *MockStorage) {
				h := newAddrMockHelper(ctx, m)
				h.expectAssetGroup(
					assetWithDelegation, nil,
					errDatabaseError,
				)
			},
			expectedHas:   false,
			expectedError: ErrAssetGroupQueryFailed,
		},

		// If an asset has no metadata, then we can't have a delegation
		// key.
		{
			name:    "asset without metadata",
			assetID: assetNoMeta,
			setupMocks: func(m *MockStorage) {
				h := newAddrMockHelper(ctx, m)
				h.expectAssetGroup(assetNoMeta, assetGroup, nil)
				h.expectAssetMeta(assetNoMeta, nil, nil)
			},
			expectedHas: false,
		},

		// If we can't fetch the asset metadata, we return an error.
		{
			name:    "asset metadata fetch error",
			assetID: assetWithDelegation,
			setupMocks: func(m *MockStorage) {
				h := newAddrMockHelper(ctx, m)
				h.expectAssetGroup(
					assetWithDelegation, assetGroup, nil,
				)
				h.expectAssetMeta(
					assetWithDelegation, nil,
					errMetadataError,
				)
			},
			expectedHas:   false,
			expectedError: ErrAssetMetaQueryFailed,
		},

		// If the asset metadata has no delegation key, we conclude we
		// didn't make it.
		{
			name:    "asset with no delegation key in metadata",
			assetID: assetWithoutDelegation,
			setupMocks: func(m *MockStorage) {
				h := newAddrMockHelper(ctx, m)
				h.expectAssetGroup(
					assetWithoutDelegation, assetGroup, nil,
				)
				h.expectAssetMeta(
					assetWithoutDelegation,
					metaWithoutDelegation, nil,
				)
			},
			expectedHas: false,
		},

		// If we can't fetch the delegation key locator, we return an
		// error.
		{
			name:    "key locator fetch error",
			assetID: assetWithDelegation,
			setupMocks: func(m *MockStorage) {
				h := newAddrMockHelper(ctx, m)
				h.expectAssetGroup(
					assetWithDelegation, assetGroup, nil,
				)
				h.expectAssetMeta(
					assetWithDelegation, metaWithDelegation,
					nil,
				)
				h.expectKeyLocator(
					delegationPubKey, keychain.KeyLocator{},
					errKeyFetchError,
				)
			},
			expectedHas:   false,
			expectedError: ErrDelegationKeyQueryFailed,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			mockStorage := &MockStorage{}
			mockKeyRing := &MockKeyRing{}

			// For each test, we'll create a new Book instance,
			// then set up our mock expectations.
			book := NewBook(BookConfig{
				Store:        mockStorage,
				KeyRing:      mockKeyRing,
				Chain:        TestNet3Tap,
				StoreTimeout: time.Second,
			})
			tt.setupMocks(mockStorage)

			// The bulk of the interaction is handled by our mocks,
			// so we'll cal with the args, then assert our
			// expectations.
			hasDelegation, err := book.HasDelegationKey(
				ctx, tt.assetID,
			)
			if tt.expectedError != nil {
				require.Error(t, err)
				require.ErrorIs(t, err, tt.expectedError)
			} else {
				require.NoError(t, err)
			}

			require.Equal(t, tt.expectedHas, hasDelegation)

			// Verify expectations
			mockStorage.AssertExpectations(t)
			mockKeyRing.AssertExpectations(t)
		})
	}
}

// TestBook_QueryAssetInfo tests that we can query asset info, while mocking the
// necessary dependencies.
func TestBook_QueryAssetInfo(t *testing.T) {
	ctx := context.Background()
	assetID := asset.RandID(t)
	groupKey, _ := btcec.NewPrivateKey()
	groupPub := groupKey.PubKey()
	groupKey2, _ := btcec.NewPrivateKey()
	groupPub2 := groupKey2.PubKey()

	assetGroup := &asset.AssetGroup{
		Genesis: &asset.Genesis{
			Tag: "tag",
		},
		GroupKey: &asset.GroupKey{
			GroupPubKey: *groupPub,
		},
	}

	tests := []struct {
		name         string
		specifier    asset.Specifier
		setupMocks   func(*MockStorage, *MockAssetSyncer)
		expectsError bool
	}{{
		name:      "asset found by ID",
		specifier: asset.NewSpecifierFromId(assetID),
		setupMocks: func(ms *MockStorage, msync *MockAssetSyncer) {
			ms.On("QueryAssetGroupByID", ctx, assetID).
				Return(assetGroup, nil).
				Once()
		},
		expectsError: false,
	}, {
		name:      "asset found by group key",
		specifier: asset.NewSpecifierFromGroupKey(*groupPub2),
		setupMocks: func(ms *MockStorage, msync *MockAssetSyncer) {
			ms.On("QueryAssetGroupByGroupKey", ctx, groupPub2).
				Return(assetGroup, nil).
				Once()
		},
		expectsError: false,
	}, {
		name:      "asset not found, syncer returns error",
		specifier: asset.NewSpecifierFromId(assetID),
		setupMocks: func(ms *MockStorage, msync *MockAssetSyncer) {
			errUnknown := ErrAssetGroupUnknown
			ms.On("QueryAssetGroupByID", ctx, assetID).
				Return((*asset.AssetGroup)(nil), errUnknown).
				Once()
			msync.On("SyncAssetInfo", ctx, mock.Anything).
				Return(errUnknown).
				Once()
		},
		expectsError: true,
	}, {
		name: "asset not found, syncer succeeds and asset found " +
			"after sync",
		specifier: asset.NewSpecifierFromId(assetID),
		setupMocks: func(ms *MockStorage, msync *MockAssetSyncer) {
			errUnknown := ErrAssetGroupUnknown
			ms.On("QueryAssetGroupByID", ctx, assetID).
				Return((*asset.AssetGroup)(nil), errUnknown).
				Once()
			msync.On("SyncAssetInfo", ctx, mock.Anything).
				Return(nil).
				Once()
			ms.On("QueryAssetGroupByID", ctx, assetID).
				Return(assetGroup, nil).
				Once()
			msync.On("EnableAssetSync", ctx, assetGroup).
				Return(nil).
				Once()
		},
		expectsError: false,
	}}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mockStorage := &MockStorage{}
			mockSyncer := &MockAssetSyncer{}
			book := NewBook(BookConfig{
				Store:        mockStorage,
				Syncer:       mockSyncer,
				KeyRing:      &MockKeyRing{},
				Chain:        ChainParams{},
				StoreTimeout: time.Second,
			})
			tc.setupMocks(mockStorage, mockSyncer)
			_, err := book.QueryAssetInfo(ctx, tc.specifier)
			if tc.expectsError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			mockStorage.AssertExpectations(t)
			mockSyncer.AssertExpectations(t)
		})
	}
}

// TestBook_DecDisplayForAssetID_NoMeta tests that DecDisplayForAssetID
// returns an error identifiable as ErrAssetMetaNotFound via errors.Is for an
// asset with no meta reveal, guarding against the store error being wrapped
// with %v instead of %w and breaking the errors.Is chain.
func TestBook_DecDisplayForAssetID_NoMeta(t *testing.T) {
	ctx := context.Background()
	assetID := asset.RandID(t)

	mockStorage := &MockStorage{}
	book := NewBook(BookConfig{
		Store:        mockStorage,
		KeyRing:      &MockKeyRing{},
		Chain:        TestNet3Tap,
		StoreTimeout: time.Second,
	})

	// The cache is empty, so it's populated from all known asset meta
	// first; our asset isn't in it either.
	mockStorage.On("FetchAllAssetMeta", ctx).
		Return(map[asset.ID]*proof.MetaReveal{}, nil).
		Once()

	// With no Syncer configured, the per-asset lookup returns
	// ErrAssetMetaNotFound directly.
	mockStorage.On("FetchAssetMetaForAsset", ctx, assetID).
		Return((*proof.MetaReveal)(nil), ErrAssetMetaNotFound).
		Once()

	opt, err := book.DecDisplayForAssetID(ctx, assetID)
	require.ErrorIs(t, err, ErrAssetMetaNotFound)
	require.True(t, opt.IsNone())

	mockStorage.AssertExpectations(t)
}

// TestBook_LocalDecDisplayForAssetID tests that LocalDecDisplayForAssetID never
// triggers a federation sync for an asset with unknown meta, while
// DecDisplayForAssetID does and surfaces the sync failure.
func TestBook_LocalDecDisplayForAssetID(t *testing.T) {
	ctx := context.Background()
	unknownID := asset.RandID(t)
	knownID := asset.RandID(t)

	mockStorage := &MockStorage{}
	mockSyncer := &MockAssetSyncer{}
	book := NewBook(BookConfig{
		Store:        mockStorage,
		Syncer:       mockSyncer,
		KeyRing:      &MockKeyRing{},
		Chain:        TestNet3Tap,
		StoreTimeout: time.Second,
	})

	mockStorage.On("FetchAllAssetMeta", ctx).
		Return(map[asset.ID]*proof.MetaReveal{}, nil)
	mockStorage.On("FetchAssetMetaForAsset", ctx, unknownID).
		Return((*proof.MetaReveal)(nil), ErrAssetMetaNotFound)

	// The store must only be queried once for the known asset, as the
	// second lookup is served from the cache.
	mockStorage.On("FetchAssetMetaForAsset", ctx, knownID).
		Return(&proof.MetaReveal{
			DecimalDisplay: fn.Some(uint32(6)),
		}, nil).
		Once()

	// The local lookup reports the missing meta without using the syncer.
	opt, err := book.LocalDecDisplayForAssetID(ctx, unknownID)
	require.ErrorIs(t, err, ErrAssetMetaNotFound)
	require.True(t, opt.IsNone())
	mockSyncer.AssertNotCalled(t, "SyncAssetInfo", mock.Anything,
		mock.Anything)

	// A locally known meta is returned, then cached.
	for range 2 {
		opt, err = book.LocalDecDisplayForAssetID(ctx, knownID)
		require.NoError(t, err)
		require.Equal(t, fn.Some(uint32(6)), opt)
	}

	// The regular lookup still falls back to the federation. A failed sync
	// isn't reported as ErrAssetMetaNotFound.
	errSync := errors.New("sync failed")
	mockSyncer.On("SyncAssetInfo", ctx, mock.Anything).
		Return(errSync).
		Once()

	_, err = book.DecDisplayForAssetID(ctx, unknownID)
	require.ErrorIs(t, err, errSync)
	require.NotErrorIs(t, err, ErrAssetMetaNotFound)

	mockStorage.AssertExpectations(t)
	mockSyncer.AssertExpectations(t)
}

// MockStorage is a mock implementation of the Storage interface.
type MockStorage struct {
	mock.Mock
}

func (m *MockStorage) FetchAllAssetMeta(
	ctx context.Context) (map[asset.ID]*proof.MetaReveal, error) {

	args := m.Called(ctx)
	return args.Get(0).(map[asset.ID]*proof.MetaReveal), args.Error(1)
}

func (m *MockStorage) LastEventHeightByVersion(ctx context.Context,
	version Version) (uint32, error) {

	args := m.Called(ctx, version)
	return args.Get(0).(uint32), args.Error(1)
}

func (m *MockStorage) AddrByScriptKeyAndVersion(ctx context.Context,
	key *btcec.PublicKey, version Version) (*AddrWithKeyInfo, error) {

	args := m.Called(ctx, key, version)
	return args.Get(0).(*AddrWithKeyInfo), args.Error(1)
}

func (m *MockStorage) GetOrCreateEvent(ctx context.Context, status Status,
	transfer IncomingTransfer) (*Event, error) {

	args := m.Called(ctx, status, transfer)
	return args.Get(0).(*Event), args.Error(1)
}

func (m *MockStorage) SetEventOutputs(ctx context.Context,
	addr *AddrWithKeyInfo, outpoint wire.OutPoint,
	outputs map[asset.ID]AssetOutput) (*Event, error) {

	args := m.Called(ctx, addr, outpoint, outputs)
	return args.Get(0).(*Event), args.Error(1)
}

func (m *MockStorage) QueryAddrEvents(ctx context.Context,
	params EventQueryParams) ([]*Event, error) {

	args := m.Called(ctx, params)
	return args.Get(0).([]*Event), args.Error(1)
}

func (m *MockStorage) QueryEvent(ctx context.Context, addr *AddrWithKeyInfo,
	outpoint wire.OutPoint) (*Event, error) {

	args := m.Called(ctx, addr, outpoint)
	return args.Get(0).(*Event), args.Error(1)
}

func (m *MockStorage) CompleteEvent(ctx context.Context, event *Event,
	status Status, anchorPoint wire.OutPoint) error {

	args := m.Called(ctx, event, status, anchorPoint)
	return args.Error(0)
}

func (m *MockStorage) InsertAddrs(ctx context.Context,
	addrs ...AddrWithKeyInfo) error {

	args := m.Called(ctx, addrs)
	return args.Error(0)
}

func (m *MockStorage) QueryAddrs(ctx context.Context,
	params QueryParams) ([]AddrWithKeyInfo, error) {

	args := m.Called(ctx, params)
	return args.Get(0).([]AddrWithKeyInfo), args.Error(1)
}

func (m *MockStorage) QueryAssetGroup(ctx context.Context,
	specifier asset.Specifier) (*asset.AssetGroup, error) {

	args := m.Called(ctx, specifier)
	return args.Get(0).(*asset.AssetGroup), args.Error(1)
}

func (m *MockStorage) QueryAssetGroupByID(ctx context.Context,
	id asset.ID) (*asset.AssetGroup, error) {

	args := m.Called(ctx, id)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*asset.AssetGroup), args.Error(1)
}

func (m *MockStorage) QueryAssetGroupByGroupKey(ctx context.Context,
	key *btcec.PublicKey) (*asset.AssetGroup, error) {

	args := m.Called(ctx, key)
	return args.Get(0).(*asset.AssetGroup), args.Error(1)
}

func (m *MockStorage) FetchAssetMetaByHash(ctx context.Context,
	metaHash [asset.MetaHashLen]byte) (*proof.MetaReveal, error) {

	args := m.Called(ctx, metaHash)
	return args.Get(0).(*proof.MetaReveal), args.Error(1)
}

func (m *MockStorage) FetchAssetMetaForAsset(ctx context.Context,
	assetID asset.ID) (*proof.MetaReveal, error) {

	args := m.Called(ctx, assetID)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*proof.MetaReveal), args.Error(1)
}

func (m *MockStorage) AddrByTaprootOutput(ctx context.Context,
	key *btcec.PublicKey) (*AddrWithKeyInfo, error) {

	args := m.Called(ctx, key)
	return args.Get(0).(*AddrWithKeyInfo), args.Error(1)
}

func (m *MockStorage) SetAddrManaged(ctx context.Context, addr *AddrWithKeyInfo,
	managedFrom time.Time) error {

	args := m.Called(ctx, addr, managedFrom)
	return args.Error(0)
}

func (m *MockStorage) InsertInternalKey(ctx context.Context,
	keyDesc keychain.KeyDescriptor) error {

	args := m.Called(ctx, keyDesc)
	return args.Error(0)
}

func (m *MockStorage) InsertScriptKey(ctx context.Context,
	scriptKey asset.ScriptKey, keyType asset.ScriptKeyType) error {

	args := m.Called(ctx, scriptKey, keyType)
	return args.Error(0)
}

func (m *MockStorage) FetchInternalKeyLocator(ctx context.Context,
	rawKey *btcec.PublicKey) (keychain.KeyLocator, error) {

	args := m.Called(ctx, rawKey)
	if args.Get(0) == nil {
		return keychain.KeyLocator{}, args.Error(1)
	}
	return args.Get(0).(keychain.KeyLocator), args.Error(1)
}

// MockAssetSyncer is a mock implementation of the AssetSyncer interface.
type MockAssetSyncer struct {
	mock.Mock
}

func (m *MockAssetSyncer) SyncAssetInfo(ctx context.Context,
	specifier asset.Specifier) error {

	args := m.Called(ctx, specifier)
	return args.Error(0)
}

func (m *MockAssetSyncer) EnableAssetSync(ctx context.Context,
	groupInfo *asset.AssetGroup) error {

	args := m.Called(ctx, groupInfo)
	return args.Error(0)
}

// MockKeyRing is a mock implementation of the KeyRing interface.
type MockKeyRing struct {
	mock.Mock
}

func (m *MockKeyRing) DeriveNextTaprootAssetKey(
	ctx context.Context) (keychain.KeyDescriptor, error) {

	args := m.Called(ctx)
	return args.Get(0).(keychain.KeyDescriptor), args.Error(1)
}

func (m *MockKeyRing) DeriveNextKey(ctx context.Context,
	family keychain.KeyFamily) (keychain.KeyDescriptor, error) {

	args := m.Called(ctx, family)
	return args.Get(0).(keychain.KeyDescriptor), args.Error(1)
}

func (m *MockKeyRing) IsLocalKey(ctx context.Context,
	desc keychain.KeyDescriptor) bool {

	args := m.Called(ctx, desc)
	return args.Bool(0)
}
