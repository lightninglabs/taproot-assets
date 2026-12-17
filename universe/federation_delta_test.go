package universe

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lightninglabs/taproot-assets/mssmt"
	"github.com/stretchr/testify/require"
)

// mockFederationDB is a minimal in-memory FederationDB carrying just
// enough state for the envoy's delta sync path: per-server cursors, and
// the sync configs the envoy reads when it syncs on its own.
type mockFederationDB struct {
	mu      sync.Mutex
	cursors map[string]uint64

	globalConfigs []*FedGlobalSyncConfig
	uniConfigs    []*FedUniSyncConfig
}

func newMockFederationDB() *mockFederationDB {
	return &mockFederationDB{
		cursors: make(map[string]uint64),
	}
}

func (m *mockFederationDB) UniverseServers(
	_ context.Context) ([]ServerAddr, error) {

	return nil, nil
}

func (m *mockFederationDB) AddServers(_ context.Context,
	_ ...ServerAddr) error {

	return nil
}

func (m *mockFederationDB) RemoveServers(_ context.Context,
	_ ...ServerAddr) error {

	return nil
}

func (m *mockFederationDB) LogNewSyncs(_ context.Context,
	_ ...ServerAddr) error {

	return nil
}

func (m *mockFederationDB) UpsertSyncCursor(_ context.Context,
	addr ServerAddr, seq uint64) error {

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cursors[addr.HostStr()] = seq
	return nil
}

func (m *mockFederationDB) FetchSyncCursor(_ context.Context,
	addr ServerAddr) (uint64, error) {

	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cursors[addr.HostStr()], nil
}

func (m *mockFederationDB) UpsertFederationProofSyncLog(_ context.Context,
	_ Identifier, _ LeafKey, _ ServerAddr, _ SyncDirection,
	_ ProofSyncStatus, _ bool) (int64, error) {

	return 0, nil
}

func (m *mockFederationDB) QueryFederationProofSyncLog(_ context.Context,
	_ Identifier, _ LeafKey, _ SyncDirection,
	_ ProofSyncStatus) ([]*ProofSyncLogEntry, error) {

	return nil, nil
}

func (m *mockFederationDB) FetchPendingProofsSyncLog(_ context.Context,
	_ *SyncDirection) ([]*ProofSyncLogEntry, error) {

	return nil, nil
}

func (m *mockFederationDB) DeleteProofsSyncLogEntries(_ context.Context,
	_ ...ServerAddr) error {

	return nil
}

func (m *mockFederationDB) QueryFederationSyncConfigs(
	_ context.Context) ([]*FedGlobalSyncConfig, []*FedUniSyncConfig,
	error) {

	m.mu.Lock()
	defer m.mu.Unlock()
	return m.globalConfigs, m.uniConfigs, nil
}

func (m *mockFederationDB) UpsertFederationSyncConfig(_ context.Context,
	_ []*FedGlobalSyncConfig, _ []*FedUniSyncConfig) error {

	return nil
}

var _ FederationDB = (*mockFederationDB)(nil)

// countingDeltaSet wraps a memUniverseSet and counts SyncDelta calls,
// so tests can observe which sync path the envoy chose.
type countingDeltaSet struct {
	*memUniverseSet

	deltaCalls atomic.Int32
}

func (c *countingDeltaSet) SyncDelta(ctx context.Context, sinceSeq uint64,
	pageSize int32) (*DeltaPage, error) {

	c.deltaCalls.Add(1)
	return c.memUniverseSet.SyncDelta(ctx, sinceSeq, pageSize)
}

// errEnumFailed is the failure an enumFailSet reports from the
// enumeration path.
var errEnumFailed = errors.New("enumeration unavailable")

// enumFailSet wraps a memUniverseSet whose delta path still works but
// whose enumeration path fails, modelling a remote that can report a
// journal rewind while the fallback sync cannot complete.
type enumFailSet struct {
	*memUniverseSet
}

func (e *enumFailSet) RootNodes(_ context.Context,
	_ RootNodesQuery) ([]Root, error) {

	return nil, errEnumFailed
}

// newDeltaEnvoy builds a federation envoy whose syncer talks to the
// given remote engine and whose local side is a fresh in-memory set.
func newDeltaEnvoy(fedDB FederationDB, remoteFn func() DiffEngine,
	disableDelta bool) (*FederationEnvoy, *memUniverseSet) {

	local := newMemUniverseSet()
	syncer := newMemSyncer(local, remoteFn, 50)

	envoy := NewFederationEnvoy(FederationConfig{
		FederationDB:     fedDB,
		UniverseSyncer:   syncer,
		LocalRegistrar:   local,
		DisableDeltaSync: disableDelta,
	})

	return envoy, local
}

// seedIDs returns the issuance and transfer universes seedRemote
// populates.
func seedIDs() (Identifier, Identifier) {
	issuanceID := Identifier{ProofType: ProofTypeIssuance}
	issuanceID.AssetID[0] = 1
	transferID := Identifier{ProofType: ProofTypeTransfer}
	transferID.AssetID[0] = 2

	return issuanceID, transferID
}

// seedRemote populates a remote universe set with a couple of
// universes.
func seedRemote(t *testing.T) *memUniverseSet {
	t.Helper()

	remote := newMemUniverseSet()
	issuanceID, transferID := seedIDs()

	for i := 0; i < 3; i++ {
		require.NoError(t, remote.insert(
			issuanceID, randomTestLeafKey(t), randomTestLeaf(t),
		))
		require.NoError(t, remote.insert(
			transferID, randomTestLeafKey(t), randomTestLeaf(t),
		))
	}

	return remote
}

// TestEnvoyDeltaSync pins the envoy's happy path: a delta-capable
// remote is synced via the cursor, which is then persisted, and a
// second pass is an incremental no-op that still advances the cursor
// for newly arrived leaves.
func TestEnvoyDeltaSync(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	remote := seedRemote(t)
	counting := &countingDeltaSet{memUniverseSet: remote}
	fedDB := newMockFederationDB()

	envoy, local := newDeltaEnvoy(
		fedDB, func() DiffEngine { return counting }, false,
	)
	addr := NewServerAddrFromStr("delta-peer:10029")

	err := envoy.syncServerState(ctx, addr, allowAllConfigs())
	require.NoError(t, err)
	require.Positive(t, counting.deltaCalls.Load())

	requireConverged(t, local, remote)

	cursor, err := fedDB.FetchSyncCursor(ctx, addr)
	require.NoError(t, err)
	require.Equal(t, remote.maxSeq(), cursor)

	// New activity on the remote: the next tick picks up exactly the
	// new leaves and advances the cursor.
	newID := Identifier{ProofType: ProofTypeIssuance}
	newID.AssetID[0] = 3
	require.NoError(t, remote.insert(
		newID, randomTestLeafKey(t), randomTestLeaf(t),
	))

	err = envoy.syncServerState(ctx, addr, allowAllConfigs())
	require.NoError(t, err)

	requireConverged(t, local, remote)

	cursor, err = fedDB.FetchSyncCursor(ctx, addr)
	require.NoError(t, err)
	require.Equal(t, remote.maxSeq(), cursor)

	require.NoError(t, envoy.Stop())
}

// TestEnvoyDeltaSyncUnsupported pins the compatibility fallback: a
// remote without delta support is synced via enumeration, converging
// without ever advancing the cursor.
func TestEnvoyDeltaSyncUnsupported(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	remote := seedRemote(t)
	fedDB := newMockFederationDB()

	envoy, local := newDeltaEnvoy(fedDB, func() DiffEngine {
		return &diffOnlyEngine{inner: remote}
	}, false)
	addr := NewServerAddrFromStr("legacy-peer:10029")

	err := envoy.syncServerState(ctx, addr, allowAllConfigs())
	require.NoError(t, err)

	requireConverged(t, local, remote)

	cursor, err := fedDB.FetchSyncCursor(ctx, addr)
	require.NoError(t, err)
	require.Zero(t, cursor)

	require.NoError(t, envoy.Stop())
}

// TestEnvoyDeltaSyncKillSwitch pins the config kill switch: with
// DisableDeltaSync set, the envoy uses enumeration sync even though
// both sides support deltas.
func TestEnvoyDeltaSyncKillSwitch(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	remote := seedRemote(t)
	counting := &countingDeltaSet{memUniverseSet: remote}
	fedDB := newMockFederationDB()

	envoy, local := newDeltaEnvoy(
		fedDB, func() DiffEngine { return counting }, true,
	)
	addr := NewServerAddrFromStr("delta-peer:10029")

	err := envoy.syncServerState(ctx, addr, allowAllConfigs())
	require.NoError(t, err)
	require.Zero(t, counting.deltaCalls.Load())

	requireConverged(t, local, remote)

	require.NoError(t, envoy.Stop())
}

// TestEnvoyDeltaSyncJournalRewind pins the recovery path for a remote
// whose journal has been rewound or replaced: the envoy resets the
// cursor to the remote's tail and reconciles via enumeration sync,
// rather than trusting the stale cursor forever.
func TestEnvoyDeltaSyncJournalRewind(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fedDB := newMockFederationDB()

	target := seedRemote(t)
	envoy, local := newDeltaEnvoy(
		fedDB, func() DiffEngine { return target }, false,
	)
	addr := NewServerAddrFromStr("rewound-peer:10029")

	// First pass: converge on the original remote and persist its
	// high-water mark.
	err := envoy.syncServerState(ctx, addr, allowAllConfigs())
	require.NoError(t, err)
	requireConverged(t, local, target)

	cursor, err := fedDB.FetchSyncCursor(ctx, addr)
	require.NoError(t, err)
	require.Equal(t, target.maxSeq(), cursor)

	// Replace the remote with a rebuilt instance holding a shorter
	// journal and different content, as after a backup restore or a
	// hostname repoint.
	rebuilt := newMemUniverseSet()
	rebuiltID := Identifier{ProofType: ProofTypeIssuance}
	rebuiltID.AssetID[0] = 9
	for i := 0; i < 2; i++ {
		require.NoError(t, rebuilt.insert(
			rebuiltID, randomTestLeafKey(t), randomTestLeaf(t),
		))
	}
	require.Less(t, rebuilt.maxSeq(), cursor)
	target = rebuilt

	// The next tick detects the rewind, resets the cursor to the new
	// tail, and heals through the enumeration fallback.
	err = envoy.syncServerState(ctx, addr, allowAllConfigs())
	require.NoError(t, err)
	requireConverged(t, local, rebuilt)

	cursor, err = fedDB.FetchSyncCursor(ctx, addr)
	require.NoError(t, err)
	require.Equal(t, rebuilt.maxSeq(), cursor)

	// A followup tick is a clean incremental no-op.
	err = envoy.syncServerState(ctx, addr, allowAllConfigs())
	require.NoError(t, err)

	require.NoError(t, envoy.Stop())
}

// TestEnvoyDeltaSyncRewindResetOrdering pins the ordering the cursor
// reset depends on. Resetting to a rewound remote's tail steps over
// journal entries we never consumed, and is only justified by the
// enumeration pass that follows delivering them. So the reset must not
// become durable until that pass succeeds: otherwise a transient
// enumeration failure leaves the cursor above content the delta path
// will never fetch again.
func TestEnvoyDeltaSyncRewindResetOrdering(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fedDB := newMockFederationDB()

	target := seedRemote(t)
	remote := DiffEngine(target)
	envoy, local := newDeltaEnvoy(
		fedDB, func() DiffEngine { return remote }, false,
	)
	addr := NewServerAddrFromStr("flaky-rewound-peer:10029")

	// Converge on the original remote and persist its high-water mark.
	err := envoy.syncServerState(ctx, addr, allowAllConfigs())
	require.NoError(t, err)

	cursor, err := fedDB.FetchSyncCursor(ctx, addr)
	require.NoError(t, err)
	require.Equal(t, target.maxSeq(), cursor)

	// Replace the remote with a rebuilt instance holding a shorter
	// journal and different content, and make its enumeration path
	// fail. The rewind is still detected, but the pass that would
	// deliver the skipped entries cannot run.
	rebuilt := newMemUniverseSet()
	rebuiltID := Identifier{ProofType: ProofTypeIssuance}
	rebuiltID.AssetID[0] = 9
	for i := 0; i < 2; i++ {
		require.NoError(t, rebuilt.insert(
			rebuiltID, randomTestLeafKey(t), randomTestLeaf(t),
		))
	}
	require.Less(t, rebuilt.maxSeq(), cursor)
	remote = &enumFailSet{memUniverseSet: rebuilt}

	err = envoy.syncServerState(ctx, addr, allowAllConfigs())
	require.ErrorIs(t, err, errEnumFailed)

	// The cursor must be untouched: committing the reset here would
	// strand everything at or below the rebuilt tail.
	stalled, err := fedDB.FetchSyncCursor(ctx, addr)
	require.NoError(t, err)
	require.Equal(t, cursor, stalled)

	// Once enumeration recovers, the same round both reconciles and
	// commits the reset.
	remote = rebuilt

	err = envoy.syncServerState(ctx, addr, allowAllConfigs())
	require.NoError(t, err)
	requireConverged(t, local, rebuilt)

	healed, err := fedDB.FetchSyncCursor(ctx, addr)
	require.NoError(t, err)
	require.Equal(t, rebuilt.maxSeq(), healed)

	require.NoError(t, envoy.Stop())
}

// TestEnvoyDeltaSyncAudit pins the periodic enumeration audit: once
// the audit interval elapses for a server, the envoy replaces delta
// sync with a full enumeration sync for that round, then returns to
// the delta path.
func TestEnvoyDeltaSyncAudit(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	remote := seedRemote(t)
	counting := &countingDeltaSet{memUniverseSet: remote}
	fedDB := newMockFederationDB()

	envoy, local := newDeltaEnvoy(
		fedDB, func() DiffEngine { return counting }, false,
	)
	envoy.cfg.SyncAuditInterval = 200 * time.Millisecond
	addr := NewServerAddrFromStr("audited-peer:10029")

	// First pass starts the audit clock and uses the delta path.
	err := envoy.syncServerState(ctx, addr, allowAllConfigs())
	require.NoError(t, err)
	deltaCalls := counting.deltaCalls.Load()
	require.Positive(t, deltaCalls)
	requireConverged(t, local, remote)

	// Once the interval elapses, new remote content is reconciled via
	// enumeration: the delta call counter stays put.
	newID := Identifier{ProofType: ProofTypeTransfer}
	newID.AssetID[0] = 4
	require.NoError(t, remote.insert(
		newID, randomTestLeafKey(t), randomTestLeaf(t),
	))

	time.Sleep(250 * time.Millisecond)

	err = envoy.syncServerState(ctx, addr, allowAllConfigs())
	require.NoError(t, err)
	require.Equal(t, deltaCalls, counting.deltaCalls.Load())
	requireConverged(t, local, remote)

	// The audit resets the clock, so the next round goes back to the
	// delta path.
	err = envoy.syncServerState(ctx, addr, allowAllConfigs())
	require.NoError(t, err)
	require.Greater(t, counting.deltaCalls.Load(), deltaCalls)

	require.NoError(t, envoy.Stop())
}

// requireSyncedOnly asserts that every synced universe converged on the
// remote one, and that no skipped universe exists locally.
func requireSyncedOnly(t *testing.T, local, remote *memUniverseSet,
	synced, skipped []Identifier) {

	t.Helper()

	ctx := context.Background()
	for _, id := range synced {
		localRoot, err := local.RootNode(ctx, id)
		require.NoError(t, err)
		remoteRoot, err := remote.RootNode(ctx, id)
		require.NoError(t, err)
		require.True(
			t, mssmt.IsEqualNode(localRoot.Node, remoteRoot.Node),
			"universe %v diverged", id.String(),
		)
	}

	for _, id := range skipped {
		_, err := local.RootNode(ctx, id)
		require.ErrorIs(t, err, ErrNoUniverseRoot)
	}
}

// TestEnvoyDeltaSyncNeedsGlobalInsert tests that the envoy takes the
// delta path only when the global sync configs allow insert for both
// issuance and transfer proofs, the condition under which a full sync
// inserts the leaves of every universe of the remote. A delta page
// carries every leaf the remote exports, so a node that inserts only
// some universes keeps enumerating, and its cursor stays put.
func TestEnvoyDeltaSyncNeedsGlobalInsert(t *testing.T) {
	t.Parallel()

	issuanceID, transferID := seedIDs()

	globalCfgs := func(insert bool,
		proofTypes ...ProofType) SyncConfigs {

		var cfgs SyncConfigs
		for _, proofType := range proofTypes {
			cfgs.GlobalSyncConfigs = append(
				cfgs.GlobalSyncConfigs, &FedGlobalSyncConfig{
					ProofType:       proofType,
					AllowSyncInsert: insert,
					AllowSyncExport: true,
				},
			)
		}

		return cfgs
	}

	testCases := []struct {
		name      string
		cfg       SyncConfigs
		wantDelta bool
		synced    []Identifier
		skipped   []Identifier
	}{
		{
			name:    "no configs",
			skipped: []Identifier{issuanceID, transferID},
		},
		{
			name: "universe insert only",
			cfg: SyncConfigs{
				UniSyncConfigs: []*FedUniSyncConfig{{
					UniverseID:      issuanceID,
					AllowSyncInsert: true,
				}},
			},
			synced:  []Identifier{issuanceID},
			skipped: []Identifier{transferID},
		},
		{
			name: "global export only",
			cfg: globalCfgs(
				false, ProofTypeIssuance, ProofTypeTransfer,
			),
			skipped: []Identifier{issuanceID, transferID},
		},
		{
			name:    "global issuance insert",
			cfg:     globalCfgs(true, ProofTypeIssuance),
			synced:  []Identifier{issuanceID},
			skipped: []Identifier{transferID},
		},
		{
			name:    "global transfer insert",
			cfg:     globalCfgs(true, ProofTypeTransfer),
			synced:  []Identifier{transferID},
			skipped: []Identifier{issuanceID},
		},
		{
			name: "global insert",
			cfg: globalCfgs(
				true, ProofTypeIssuance, ProofTypeTransfer,
			),
			wantDelta: true,
			synced:    []Identifier{issuanceID, transferID},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			remote := seedRemote(t)
			counting := &countingDeltaSet{memUniverseSet: remote}
			fedDB := newMockFederationDB()

			envoy, local := newDeltaEnvoy(
				fedDB, func() DiffEngine { return counting },
				false,
			)
			addr := NewServerAddrFromStr("delta-peer:10029")

			err := envoy.syncServerState(ctx, addr, tc.cfg)
			require.NoError(t, err)

			cursor, err := fedDB.FetchSyncCursor(ctx, addr)
			require.NoError(t, err)

			if tc.wantDelta {
				require.Positive(t, counting.deltaCalls.Load())
				require.Equal(t, remote.maxSeq(), cursor)
			} else {
				require.Zero(t, counting.deltaCalls.Load())
				require.Zero(t, cursor)
			}

			requireSyncedOnly(
				t, local, remote, tc.synced, tc.skipped,
			)

			require.NoError(t, envoy.Stop())
		})
	}
}

// TestEnvoyStartDeltaNeedsGlobalInsert tests that the syncs the envoy
// runs with the sync configs it stores, against its static members on
// start up and against a server as it is added, take the delta path
// only when the global sync configs allow insert for both issuance and
// transfer proofs.
func TestEnvoyStartDeltaNeedsGlobalInsert(t *testing.T) {
	t.Parallel()

	issuanceID, transferID := seedIDs()

	testCases := []struct {
		name          string
		globalConfigs []*FedGlobalSyncConfig
		uniConfigs    []*FedUniSyncConfig
		wantDelta     bool
		synced        []Identifier
		skipped       []Identifier
	}{
		{
			name: "universe insert only",
			uniConfigs: []*FedUniSyncConfig{{
				UniverseID:      issuanceID,
				AllowSyncInsert: true,
			}},
			synced:  []Identifier{issuanceID},
			skipped: []Identifier{transferID},
		},
		{
			name:          "global insert",
			globalConfigs: allowAllConfigs().GlobalSyncConfigs,
			wantDelta:     true,
			synced:        []Identifier{issuanceID, transferID},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			remote := seedRemote(t)
			counting := &countingDeltaSet{memUniverseSet: remote}
			fedDB := newMockFederationDB()
			fedDB.globalConfigs = tc.globalConfigs
			fedDB.uniConfigs = tc.uniConfigs

			envoy, local := newDeltaEnvoy(
				fedDB, func() DiffEngine { return counting },
				false,
			)
			addr := NewServerAddrFromStr("static-peer:10029")
			envoy.cfg.StaticFederationMembers = []string{
				addr.HostStr(),
			}
			envoy.cfg.ServerChecker = func(ServerAddr) error {
				return nil
			}
			envoy.cfg.SyncInterval = time.Hour

			requirePath := func(deltaCallsBefore int32) {
				t.Helper()

				deltaCalls := counting.deltaCalls.Load()
				cursor, err := fedDB.FetchSyncCursor(ctx, addr)
				require.NoError(t, err)

				if tc.wantDelta {
					require.Greater(
						t, deltaCalls, deltaCallsBefore,
					)
					require.Equal(
						t, remote.maxSeq(), cursor,
					)
				} else {
					require.Zero(t, deltaCalls)
					require.Zero(t, cursor)
				}

				requireSyncedOnly(
					t, local, remote, tc.synced,
					tc.skipped,
				)
			}

			// Start syncs with the static members before it
			// returns.
			require.NoError(t, envoy.Start())
			requirePath(0)

			// Adding a server syncs with it right away.
			require.NoError(t, remote.insert(
				issuanceID, randomTestLeafKey(t),
				randomTestLeaf(t),
			))
			before := counting.deltaCalls.Load()
			require.NoError(t, envoy.AddServer(addr))
			requirePath(before)

			require.NoError(t, envoy.Stop())
		})
	}
}
