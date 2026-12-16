package tapcustody_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/url"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/lightninglabs/lndclient"
	"github.com/lightninglabs/taproot-assets/address"
	"github.com/lightninglabs/taproot-assets/asset"
	"github.com/lightninglabs/taproot-assets/authmailbox"
	"github.com/lightninglabs/taproot-assets/commitment"
	"github.com/lightninglabs/taproot-assets/fn"
	"github.com/lightninglabs/taproot-assets/internal/test"
	"github.com/lightninglabs/taproot-assets/proof"
	"github.com/lightninglabs/taproot-assets/tapcustody"
	"github.com/lightninglabs/taproot-assets/tapdb"
	"github.com/lightninglabs/taproot-assets/tapdb/sqlc"
	"github.com/lightninglabs/taproot-assets/tapnode/tapnodemock"
	"github.com/lightninglabs/taproot-assets/tapreorg"
	"github.com/lightninglabs/taproot-assets/taptls"
	"github.com/lightninglabs/taproot-assets/universe"
	"github.com/lightningnetwork/lnd/clock"
	"github.com/lightningnetwork/lnd/keychain"
	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lntest/wait"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	testPollInterval = 20 * time.Millisecond
	testTimeout      = 1 * time.Second
	defaultTimeout   = time.Second * 30

	// eventTimeout is the maximum time we wait for an address event
	// to reach an expected status. The confirmed-to-completed
	// pipeline (courier fetch, proof import, event mapping) crosses
	// several goroutines and database writes, which can take well
	// over a second under the race detector on a loaded machine.
	eventTimeout = 5 * time.Second
	chainParams  = &address.RegressionNetTap

	txTypeTaproot = lnrpc.OutputScriptType_SCRIPT_TYPE_WITNESS_V1_TAPROOT
)

// newAddrBook creates a new instance of the TapAddressBook book.
func newAddrBookForDB(db *tapdb.BaseDB, keyRing *tapnodemock.KeyRing,
	syncer *tapcustody.MockAssetSyncer) (*address.Book,
	*tapdb.TapAddressBook) {

	txCreator := func(tx *sql.Tx) tapdb.AddrBook {
		return db.WithTx(tx)
	}

	addrTx := tapdb.NewTransactionExecutor(db, txCreator)
	testClock := clock.NewTestClock(time.Now())
	tapdbBook := tapdb.NewTapAddressBook(addrTx, chainParams, testClock)
	book := address.NewBook(address.BookConfig{
		Store:        tapdbBook,
		Syncer:       syncer,
		StoreTimeout: testTimeout,
		Chain:        *chainParams,
		KeyRing:      keyRing,
	})
	return book, tapdbBook
}

type mockVerifier struct {
	t *testing.T
}

func newMockVerifier(t *testing.T) *mockVerifier {
	return &mockVerifier{
		t: t,
	}
}

func (m *mockVerifier) Verify(_ context.Context, r io.Reader,
	_ proof.VerifierCtx, _ ...proof.VerifyOption) (*proof.AssetSnapshot,
	error) {

	f := &proof.File{}
	err := f.Decode(r)
	require.NoError(m.t, err)

	lastProof, err := f.LastProof()
	require.NoError(m.t, err)

	ac, err := commitment.NewAssetCommitment(&lastProof.Asset)
	require.NoError(m.t, err)
	tc, err := commitment.NewTapCommitment(nil, ac)
	require.NoError(m.t, err)

	return &proof.AssetSnapshot{
		Asset:           &lastProof.Asset,
		OutPoint:        lastProof.OutPoint(),
		OutputIndex:     lastProof.InclusionProof.OutputIndex,
		AnchorBlockHash: lastProof.BlockHeader.BlockHash(),
		AnchorTx:        &lastProof.AnchorTx,
		InternalKey:     lastProof.InclusionProof.InternalKey,
		ScriptRoot:      tc,
	}, nil
}

// newProofArchive creates a new instance of the MultiArchiver.
// dbRegistryTx is a RegistryTx over the test database's autocommit
// queries, for the mock registrar's phase-1 writes; effects are
// dropped, as the tests drive no outbox.
type dbRegistryTx struct {
	q *sqlc.Queries
}

func (d *dbRegistryTx) Queries() *sqlc.Queries { return d.q }

func (d *dbRegistryTx) EnqueueEffect(context.Context,
	tapreorg.OutboxEffect) error {

	return nil
}

func newProofArchiveForDB(t *testing.T, db *tapdb.BaseDB) (*proof.MultiArchiver,
	*tapdb.AssetStore, *tapdb.MultiverseStore) {

	txCreator := func(tx *sql.Tx) tapdb.ActiveAssetsStore {
		return db.WithTx(tx)
	}

	metaTxCreator := func(tx *sql.Tx) tapdb.MetaStore {
		return db.WithTx(tx)
	}

	assetDB := tapdb.NewTransactionExecutor(
		db, txCreator,
	)

	metaDB := tapdb.NewTransactionExecutor(
		db, metaTxCreator,
	)

	testClock := clock.NewTestClock(time.Now())
	assetStore := tapdb.NewAssetStore(
		assetDB, metaDB, testClock, db.Backend(),
	)

	proofArchive := proof.NewMultiArchiver(
		tapdb.DefaultStoreTimeout, assetStore,
	)

	multiverseDB := tapdb.NewTransactionExecutor(
		db, func(tx *sql.Tx) tapdb.BaseMultiverseStore {
			return db.WithTx(tx)
		},
	)
	multiverse, err := tapdb.NewMultiverseStore(
		multiverseDB, tapdb.DefaultMultiverseStoreConfig(),
	)
	require.NoError(t, err)

	return proofArchive, assetStore, multiverse
}

type mockSigner struct {
	lndclient.SignerClient
	keyRing *tapnodemock.KeyRing
}

func (m *mockSigner) DeriveSharedKey(ctx context.Context,
	ephemeralPubKey *btcec.PublicKey,
	keyLocator *keychain.KeyLocator) ([32]byte, error) {

	return m.keyRing.DeriveSharedKey(ctx, ephemeralPubKey, keyLocator)
}

func (m *mockSigner) SignMessage(_ context.Context, msg []byte,
	locator keychain.KeyLocator, _ ...lndclient.SignMessageOption) ([]byte,
	error) {

	privKey, ok := m.keyRing.Keys[locator]
	if !ok {
		return nil, fmt.Errorf("no key found for locator %v", locator)
	}

	msgHash := chainhash.HashB(msg)
	sig, err := schnorr.Sign(privKey, msgHash)
	if err != nil {
		return nil, err
	}

	if !sig.Verify(msgHash, privKey.PubKey()) {
		return nil, fmt.Errorf("signature verification failed")
	}

	return sig.Serialize(), nil
}

func (m *mockSigner) VerifyMessage(_ context.Context, msg, sig []byte,
	pubKey [33]byte, _ ...lndclient.VerifyMessageOption) (bool, error) {

	if len(sig) != schnorr.SignatureSize {
		return false, fmt.Errorf("invalid signature length: %d",
			len(sig))
	}

	pubKeyParsed, err := btcec.ParsePubKey(pubKey[:])
	if err != nil {
		return false, fmt.Errorf("failed to parse public key: %w", err)
	}

	msgHash := chainhash.HashB(msg)
	sigObj, err := schnorr.ParseSignature(sig)
	if err != nil {
		return false, fmt.Errorf("failed to parse signature: %w", err)
	}

	return sigObj.Verify(msgHash, pubKeyParsed), nil
}

type custodianHarness struct {
	t            *testing.T
	c            *tapcustody.Custodian
	cfg          *tapcustody.Config
	errChan      chan error
	chainBridge  *tapnodemock.ChainBridge
	walletAnchor *tapnodemock.WalletAnchor
	keyRing      *tapnodemock.KeyRing
	signer       *mockSigner
	tapdbBook    *tapdb.TapAddressBook
	addrBook     *address.Book
	syncer       *tapcustody.MockAssetSyncer
	assetDB      *tapdb.AssetStore
	multiverse   *tapdb.MultiverseStore
	courier      *proof.MockProofCourier
}

// assertStartup makes sure the custodian was started correctly.
func (h *custodianHarness) assertStartup() {
	// Make sure SubscribeTransactions is called on startup.
	_, err := fn.RecvOrTimeout(
		h.walletAnchor.SubscribeTxSignal, testTimeout,
	)
	require.NoError(h.t, err)

	// Make sure we don't have an error on startup.
	select {
	case err := <-h.errChan:
		require.NoError(h.t, err)

	case <-time.After(testPollInterval):
	}

	// Make sure ListTransactions is called on startup.
	_, err = fn.RecvOrTimeout(
		h.walletAnchor.ListTxnsSignal, testTimeout,
	)
	require.NoError(h.t, err)

	// Make sure we don't have an error on startup.
	select {
	case err := <-h.errChan:
		require.NoError(h.t, err)

	case <-time.After(testPollInterval):
	}
}

// eventually is a shortcut for require.Eventually with the timeout and poll
// interval pre-set.
func (h *custodianHarness) eventually(fn func() bool) {
	require.Eventually(h.t, fn, testTimeout, testPollInterval)
}

// assertEventsPresent makes sure that the given number of events is present in
// the address book, then returns those events.
func (h *custodianHarness) assertEventsPresent(numEvents int,
	status address.Status) []*address.Event {

	ctx := context.Background()
	ctxt, cancel := context.WithTimeout(ctx, eventTimeout)
	defer cancel()

	// Only one event should be registered though, as we've only created one
	// transaction.
	var finalEvents []*address.Event
	require.EventuallyWithT(h.t, func(t *assert.CollectT) {
		events, err := h.tapdbBook.QueryAddrEvents(
			ctxt, address.EventQueryParams{},
		)
		require.NoError(t, err)
		require.Len(t, events, numEvents)

		for idx, event := range events {
			require.Equalf(
				t, status, event.Status, "event %d status",
				idx,
			)
		}

		finalEvents = events
	}, eventTimeout, testPollInterval)

	return finalEvents
}

// assertAddrsRegistered makes sure that for each of the given addresses a
// pubkey was imported into the wallet.
func (h *custodianHarness) assertAddrsRegistered(
	addrs ...*address.AddrWithKeyInfo) {

	for _, addr := range addrs {
		pubKey, err := fn.RecvOrTimeout(
			h.walletAnchor.ImportPubKeySignal, testTimeout,
		)
		require.NoError(h.t, err)
		require.Equal(
			h.t, schnorr.SerializePubKey(&addr.TaprootOutputKey),
			schnorr.SerializePubKey(*pubKey),
		)
	}
}

// addProofFileToMultiverse adds the given proof to the multiverse store.
func (h *custodianHarness) addProofFileToMultiverse(p *proof.AnnotatedProof) {
	f := &proof.File{}
	err := f.Decode(bytes.NewReader(p.Blob))
	require.NoError(h.t, err)

	ctx := context.Background()
	ctxt, cancel := context.WithTimeout(ctx, testTimeout)
	defer cancel()

	for i := uint32(0); i < uint32(f.NumProofs()); i++ {
		transition, err := f.ProofAt(i)
		require.NoError(h.t, err)

		rawTransition, err := f.RawProofAt(i)
		require.NoError(h.t, err)

		id := universe.NewUniIDFromAsset(transition.Asset)
		key := universe.BaseLeafKey{
			OutPoint: transition.OutPoint(),
			ScriptKey: fn.Ptr(asset.NewScriptKey(
				transition.Asset.ScriptKey.PubKey,
			)),
		}
		leaf := &universe.Leaf{
			GenesisWithGroup: universe.GenesisWithGroup{
				Genesis:  transition.Asset.Genesis,
				GroupKey: transition.Asset.GroupKey,
			},
			RawProof: rawTransition,
			Asset:    &transition.Asset,
			Amt:      transition.Asset.Amount,
		}
		h.t.Logf("Importing proof with script key %x and outpoint %v "+
			"into multiverse",
			key.ScriptKey.PubKey.SerializeCompressed(),
			key.OutPoint)
		_, _, err = h.multiverse.UpsertProofLeaf(
			ctxt, id, key, leaf, nil,
		)
		require.NoError(h.t, err)
	}
}

func newHarness(t *testing.T,
	initialAddrs []*address.AddrWithKeyInfo) *custodianHarness {

	chainBridge := tapnodemock.NewChainBridge()
	walletAnchor := tapnodemock.NewWalletAnchor()
	keyRing := tapnodemock.NewKeyRing()
	signer := &mockSigner{
		keyRing: keyRing,
	}
	syncer := tapcustody.NewMockAssetSyncer()
	db := tapdb.NewTestDB(t)
	addrBook, tapdbBook := newAddrBookForDB(db.BaseDB, keyRing, syncer)

	_, assetDB, multiverse := newProofArchiveForDB(t, db.BaseDB)
	notifier := proof.NewMultiArchiveNotifier(assetDB, multiverse)

	courier := proof.NewMockProofCourier()
	courierDispatch := &proof.MockProofCourierDispatcher{
		Courier: courier,
	}

	// The registrar runs each stake's phase-1 write, the received
	// proof's import, against the test database: the custodian never
	// holds an asset the watcher does not.
	registrar := tapreorg.NewMockRegistrar()
	registrar.RunPhase1(&dbRegistryTx{q: db.BaseDB.Queries})

	ctxb := context.Background()
	for _, initialAddr := range initialAddrs {
		err := tapdbBook.InsertAddrs(ctxb, *initialAddr)
		require.NoError(t, err)
	}

	// The archive timeout must comfortably exceed eventTimeout: if an
	// import hits the archiver deadline, the custodian only logs the
	// error and never retries, stranding the event short of
	// StatusCompleted.
	archive := proof.NewMultiArchiver(2*eventTimeout, assetDB)

	// The mock auth mailbox server serves plaintext.
	mboxTLS, err := taptls.New(taptls.Config{Mode: taptls.ModePlaintext})
	require.NoError(t, err)

	errChan := make(chan error, 1)
	cfg := &tapcustody.Config{
		ChainParams:            chainParams,
		ChainBridge:            chainBridge,
		WalletAnchor:           walletAnchor,
		AddrBook:               addrBook,
		Signer:                 signer,
		ProofArchive:           archive,
		ProofNotifier:          notifier,
		ProofCourierDispatcher: courierDispatch,
		ProofVerifier:          newMockVerifier(t),
		AnchoringWatcher:       registrar,
		AnchoringLog:           assetDB,
		AnchoringThreshold:     1,
		MboxTLS:                mboxTLS,
		ErrChan:                errChan,
	}
	return &custodianHarness{
		t:            t,
		c:            tapcustody.NewCustodian(cfg),
		cfg:          cfg,
		errChan:      errChan,
		chainBridge:  chainBridge,
		walletAnchor: walletAnchor,
		keyRing:      keyRing,
		signer:       signer,
		tapdbBook:    tapdbBook,
		addrBook:     addrBook,
		syncer:       syncer,
		assetDB:      assetDB,
		multiverse:   multiverse,
		courier:      courier,
	}
}

func randAddrV1(
	h *custodianHarness) (*address.AddrWithKeyInfo, *asset.Genesis) {

	version := test.RandFlip(address.V0, address.V1)
	addr, genesis, group := address.RandAddrWithVersion(
		h.t, &address.RegressionNetTap,
		address.RandProofCourierAddrForVersion(h.t, version), version,
	)

	err := h.tapdbBook.InsertAssetGen(context.Background(), genesis, group)
	require.NoError(h.t, err)

	return addr, genesis
}

func randAddrV2(h *custodianHarness, proofCourier url.URL,
	scriptKey asset.ScriptKey) (*address.AddrWithKeyInfo, *asset.Genesis) {

	addr, genesis, group := address.RandAddrWithVersionAndScriptKey(
		h.t, &address.RegressionNetTap, proofCourier, address.V2,
		scriptKey,
	)

	err := h.tapdbBook.InsertAssetGen(context.Background(), genesis, group)
	require.NoError(h.t, err)

	return addr, genesis
}

func randWalletTx(addr *address.AddrWithKeyInfo) (int, *lndclient.Transaction) {
	tx := &lndclient.Transaction{
		Tx:        wire.NewMsgTx(2),
		Timestamp: time.Now(),
	}
	numInputs := rand.Intn(10) + 1
	numOutputs := rand.Intn(5) + 1
	taprootOutput := rand.Intn(numOutputs)

	for idx := 0; idx < numInputs; idx++ {
		in := &wire.TxIn{
			PreviousOutPoint: wire.OutPoint{
				Hash:  test.RandHash(),
				Index: rand.Uint32(),
			},
		}
		tx.Tx.AddTxIn(in)
		tx.PreviousOutpoints = append(
			tx.PreviousOutpoints, &lnrpc.PreviousOutPoint{
				Outpoint:    in.PreviousOutPoint.String(),
				IsOurOutput: rand.Int31()%2 == 0,
			},
		)
	}
	for idx := 0; idx < numOutputs; idx++ {
		out := &wire.TxOut{
			PkScript: test.RandBytes(34),
			Value:    rand.Int63n(5000000),
		}
		detail := &lnrpc.OutputDetail{
			Amount:       out.Value,
			IsOurAddress: rand.Int31()%2 == 0,
		}

		// We've randomly chosen an index where we place our Taproot
		// output key of the address.
		if addr != nil && idx == taprootOutput {
			out.PkScript, _ = txscript.PayToTaprootScript(
				&addr.TaprootOutputKey,
			)
			detail.OutputType = txTypeTaproot
			detail.IsOurAddress = true
		}

		tx.Tx.AddTxOut(out)
		tx.OutputDetails = append(tx.OutputDetails, detail)
	}

	return taprootOutput, tx
}

func randProof(t *testing.T, outputIndex int, tx *wire.MsgTx,
	genesis *asset.Genesis,
	addr *address.AddrWithKeyInfo) *proof.AnnotatedProof {

	return randProofWithScriptKey(
		t, outputIndex, tx, genesis, addr,
		asset.NewScriptKey(&addr.ScriptKey), addr.Amount, false,
	)
}

// randProofWithScriptKey returns a proof for the asset of the address. If
// anchored, the output of the transaction commits to the asset under the keys
// of the address, as the output of a V2 address receive does.
func randProofWithScriptKey(t *testing.T, outputIndex int, tx *wire.MsgTx,
	genesis *asset.Genesis, addr *address.AddrWithKeyInfo,
	scriptKey asset.ScriptKey, amount uint64,
	anchored bool) *proof.AnnotatedProof {

	a := asset.Asset{
		Version:   asset.V0,
		Genesis:   *genesis,
		Amount:    amount,
		ScriptKey: scriptKey,
		PrevWitnesses: []asset.Witness{
			{
				PrevID: &asset.PrevID{},
			},
		},
	}
	if addr.GroupKey != nil {
		a.GroupKey = &asset.GroupKey{
			GroupPubKey: *addr.GroupKey,
		}
	}

	ac, err := commitment.NewAssetCommitment(&a)
	require.NoError(t, err)
	tc, err := commitment.NewTapCommitment(nil, ac)
	require.NoError(t, err)

	inclusionProof := proof.TaprootProof{
		InternalKey: test.RandPubKey(t),
		OutputIndex: uint32(outputIndex),
	}
	if anchored {
		_, assetProof, err := tc.Proof(
			a.TapCommitmentKey(), a.AssetCommitmentKey(),
		)
		require.NoError(t, err)

		_, siblingHash, err := commitment.MaybeEncodeTapscriptPreimage(
			addr.TapscriptSibling,
		)
		require.NoError(t, err)

		anchorKey := &addr.InternalKey
		root := tc.TapscriptRoot(siblingHash)
		pkScript, err := txscript.PayToTaprootScript(
			txscript.ComputeTaprootOutputKey(anchorKey, root[:]),
		)
		require.NoError(t, err)
		tx.TxOut[outputIndex].PkScript = pkScript

		inclusionProof.InternalKey = anchorKey
		inclusionProof.CommitmentProof = &proof.CommitmentProof{
			Proof: *assetProof,
		}
	}

	// The tip carries block context: a genesis-shaped file has no
	// asset-bearing input to watch, so the receive stakes on the
	// tip's confirmation instead, and a file without it is refused.
	p := &proof.Proof{
		PrevOut: wire.OutPoint{},
		BlockHeader: wire.BlockHeader{
			Timestamp: time.Unix(rand.Int63(), 0),
		},
		BlockHeight:    1,
		AnchorTx:       *tx,
		TxMerkleProof:  proof.TxMerkleProof{},
		Asset:          a,
		InclusionProof: inclusionProof,
	}

	f, err := proof.NewFile(proof.V0, *p)
	require.NoError(t, err)

	var buf bytes.Buffer
	require.NoError(t, f.Encode(&buf))

	op := wire.OutPoint{
		Hash:  tx.TxHash(),
		Index: uint32(outputIndex),
	}

	return &proof.AnnotatedProof{
		Locator: proof.Locator{
			AssetID:   fn.Ptr(genesis.ID()),
			GroupKey:  addr.GroupKey,
			ScriptKey: *scriptKey.PubKey,
			OutPoint:  &op,
		},
		Blob: buf.Bytes(),
		AssetSnapshot: &proof.AssetSnapshot{
			Asset:       &a,
			OutPoint:    op,
			AnchorTx:    tx,
			OutputIndex: uint32(outputIndex),
			InternalKey: test.RandPubKey(t),
			ScriptRoot:  tc,
		},
	}
}

// insertAssetInfo starts a background goroutine that receives asset info that
// was fetched from the asset syncer, and stores it in the address book. This
// simulates asset bootstrapping that would occur during universe sync.
func insertAssetInfo(t *testing.T, ctx context.Context, quit <-chan struct{},
	book *tapdb.TapAddressBook, syncer *tapcustody.MockAssetSyncer) {

	go func() {
		for {
			select {
			case <-ctx.Done():
				return

			case <-quit:
				return

			case newAsset := <-syncer.FetchedAssets:
				err := book.InsertAssetGen(
					ctx, newAsset.Genesis,
					newAsset.GroupKey,
				)
				if err != nil {
					t.Errorf("unable to insert asset "+
						"genesis: %v", err)
				}
			}
		}
	}()
}

// TestCustodianNewAddr makes sure that a new address is imported into the
// wallet and watched on-chain if a new one is added to the address book.
func TestCustodianNewAddr(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	ctx := context.Background()
	addr, _ := randAddrV1(h)
	proofCourierAddr := address.RandProofCourierAddr(t)
	addrVersion := test.RandFlip(address.V0, address.V1)
	dbAddr, err := h.addrBook.NewAddress(
		ctx, addrVersion, asset.NewSpecifierFromId(addr.AssetID),
		addr.Amount, nil, proofCourierAddr,
	)
	require.NoError(t, err)

	h.keyRing.AssertNumberOfCalls(t, "DeriveNextTaprootAssetKey", 2)

	h.assertAddrsRegistered(dbAddr)

	h.eventually(func() bool {
		addrs, err := h.tapdbBook.QueryAddrs(
			ctx, address.QueryParams{},
		)
		require.NoError(t, err)
		require.Len(t, addrs, 1)

		return !addrs[0].ManagedAfter.IsZero()
	})
}

// TestV2AddressHandling tests that the custodian correctly handles incoming
// V2 addresses and mailbox messages.
func TestV2AddressHandling(t *testing.T) {
	t.Parallel()

	ctxb := context.Background()
	h := newHarness(t, nil)

	// Before we start the custodian, we create a V2 address.
	r := newV2Receiver(h)

	// We now start the custodian and make sure it's started up correctly.
	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	// We don't expect the address to be imported into the wallet.
	select {
	case <-h.walletAnchor.ImportPubKeySignal:
		require.Fail(t, "did not expect pubkey to be imported")
	case <-time.After(testTimeout):
	}

	// Now we send a mailbox message that contains a send fragment to the
	// custodian's mailbox subscription.
	fragment, mockProof := r.newTransfer(123)

	msgStore := r.server.MsgStore()
	noMessages := func() bool {
		return msgStore.NumMessages(ctxb) == 0
	}

	r.sendFragment(fragment)

	// We expect one event to be created, and it should be completed.
	h.assertEventsPresent(1, address.StatusCompleted)

	dbProof, err := h.assetDB.FetchProof(ctxb, mockProof.Locator)
	require.NoError(t, err)
	require.EqualValues(t, mockProof.Blob, dbProof)

	// Having received its proofs, the custodian removes the message.
	require.Eventually(t, noMessages, testTimeout, testPollInterval)

	// A second message for the same transfer is skipped, as the transfer
	// was already fully processed, and removed as well.
	r.sendFragment(fragment)
	require.Eventually(t, noMessages, testTimeout, testPollInterval)
	h.assertEventsPresent(1, address.StatusCompleted)
}

// v2Receiver is a V2 address whose send fragments reach the custodian
// through a mock auth mailbox server.
type v2Receiver struct {
	h           *custodianHarness
	server      *authmailbox.MockServer
	receiverKey keychain.KeyDescriptor
	addr        *address.AddrWithKeyInfo
	genesis     *asset.Genesis
}

// newV2Receiver starts a mock auth mailbox server and inserts a V2 address
// that uses it as its proof courier into the address book.
func newV2Receiver(h *custodianHarness) *v2Receiver {
	return newV2ReceiverWhere(h, func(*address.AddrWithKeyInfo) bool {
		return true
	})
}

// newV2ReceiverWhere is newV2Receiver for a random address that satisfies the
// given predicate.
func newV2ReceiverWhere(h *custodianHarness,
	accept func(*address.AddrWithKeyInfo) bool) *v2Receiver {

	t := h.t
	ctxb := context.Background()

	server := authmailbox.NewMockServerWithSigner(t, h.signer)
	t.Cleanup(func() {
		server.Stop(t)
	})

	receiverKey, err := h.keyRing.DeriveNextTaprootAssetKey(ctxb)
	require.NoError(t, err)

	var (
		addr    *address.AddrWithKeyInfo
		genesis *asset.Genesis
	)
	for addr == nil || !accept(addr) {
		addr, genesis = randAddrV2(h, url.URL{
			Scheme: proof.AuthMailboxUniRpcCourierType,
			Host:   server.ListenAddr,
		}, asset.ScriptKey{
			PubKey: receiverKey.PubKey,
			TweakedScriptKey: &asset.TweakedScriptKey{
				RawKey: receiverKey,
				Type:   asset.ScriptKeyBip86,
			},
		})
	}

	err = h.tapdbBook.InsertAddrs(ctxb, *addr)
	require.NoError(t, err)

	return &v2Receiver{
		h:           h,
		server:      server,
		receiverKey: receiverKey,
		addr:        addr,
		genesis:     genesis,
	}
}

// newZeroAmountV2Receiver is newV2Receiver for an address without an amount,
// for which the sender picks the amount of each output. Only an address of a
// normal asset can be without one. The predicate sees each candidate address
// before it is stored, so it clears the amount there.
func newZeroAmountV2Receiver(h *custodianHarness) *v2Receiver {
	return newV2ReceiverWhere(h, func(addr *address.AddrWithKeyInfo) bool {
		addr.Amount = 0

		return addr.AssetType() == asset.Normal
	})
}

// newTransfer is newTransferOf for the address's asset and amount.
func (r *v2Receiver) newTransfer(height uint32) (*proof.SendFragment,
	*proof.AnnotatedProof) {

	return r.newTransferOf(height, r.genesis, r.addr.Amount)
}

// newTransferOf adds a block holding a new transaction to the chain bridge at
// the given height, delivers a proof for the given amount of the given asset
// anchored in that transaction to the courier, and returns the proof and a
// send fragment for the transfer.
func (r *v2Receiver) newTransferOf(height uint32, genesis *asset.Genesis,
	amount uint64) (*proof.SendFragment, *proof.AnnotatedProof) {

	t := r.h.t

	outputIdx, tx := randWalletTx(nil)
	block := &wire.MsgBlock{
		Header: wire.BlockHeader{
			Version:    1,
			PrevBlock:  test.RandHash(),
			MerkleRoot: test.RandHash(),
			Timestamp:  time.Now(),
		},
		Transactions: []*wire.MsgTx{{}, tx.Tx},
	}
	r.h.chainBridge.SetBlock(block.BlockHash(), block)
	r.h.chainBridge.SetBlockHeight(block.BlockHash(), height)

	derivationMethod := asset.ScriptKeyDerivationUniquePedersen
	outScriptKey, err := asset.DeriveUniqueScriptKey(
		r.addr.ScriptKey, genesis.ID(), derivationMethod,
	)
	require.NoError(t, err)

	mockProof := randProofWithScriptKey(
		t, outputIdx, tx.Tx, genesis, r.addr, outScriptKey, amount,
		true,
	)
	err = r.h.courier.DeliverProof(
		context.Background(), proof.Recipient{}, mockProof, nil,
	)
	require.NoError(t, err)

	fragment := &proof.SendFragment{
		Version:     proof.SendFragmentV1,
		BlockHeader: block.Header,
		BlockHeight: height,
		OutPoint: wire.OutPoint{
			Hash:  tx.Tx.TxHash(),
			Index: uint32(outputIdx),
		},
		Outputs: map[asset.ID]proof.SendOutput{
			genesis.ID(): {
				Amount:           amount,
				DerivationMethod: derivationMethod,
			},
		},
		TaprootAssetRoot: mockProof.AssetSnapshot.ScriptRoot.
			TapscriptRoot(nil),
	}

	return fragment, mockProof
}

// storeFragment encrypts the fragment to the receiver key and stores it on
// the mailbox server.
func (r *v2Receiver) storeFragment(
	fragment *proof.SendFragment) *authmailbox.Message {

	t := r.h.t

	payload, err := proof.EncryptSendFragment(
		fragment, r.receiverKey.PubKey,
	)
	require.NoError(t, err)

	msg := &authmailbox.Message{
		ReceiverKey:      *r.receiverKey.PubKey,
		EncryptedPayload: payload,
		ArrivalTimestamp: time.Now(),
		ProofBlockHeight: fragment.BlockHeight,
	}
	msg.ID, err = r.server.MsgStore().StoreMessage(
		context.Background(), *proof.MockTxProof(t), msg,
	)
	require.NoError(t, err)

	return msg
}

// sendFragment stores the fragment on the mailbox server and publishes it to
// the receiver's subscription.
func (r *v2Receiver) sendFragment(fragment *proof.SendFragment) {
	r.server.PublishMessage(r.storeFragment(fragment))
}

// newUndisclosedTransfer is newTransfer for a transfer whose anchor output
// also commits to an asset that no proof discloses. The proof file also holds
// the previous state of the transferred asset, so that the transfer proof can
// be inserted into the universe.
func (r *v2Receiver) newUndisclosedTransfer(
	height uint32) (*proof.SendFragment, *proof.AnnotatedProof) {

	t := r.h.t

	outputIdx, tx := randWalletTx(nil)
	block := &wire.MsgBlock{
		Header: wire.BlockHeader{
			Version:    1,
			PrevBlock:  test.RandHash(),
			MerkleRoot: test.RandHash(),
			Timestamp:  time.Now(),
		},
		Transactions: []*wire.MsgTx{{}, tx.Tx},
	}
	r.h.chainBridge.SetBlock(block.BlockHash(), block)
	r.h.chainBridge.SetBlockHeight(block.BlockHash(), height)

	derivationMethod := asset.ScriptKeyDerivationUniquePedersen
	outScriptKey, err := asset.DeriveUniqueScriptKey(
		r.addr.ScriptKey, r.genesis.ID(), derivationMethod,
	)
	require.NoError(t, err)

	var groupKey *asset.GroupKey
	if r.addr.GroupKey != nil {
		groupKey = &asset.GroupKey{GroupPubKey: *r.addr.GroupKey}
	}

	prevKey := test.RandPubKey(t)
	prevAsset := asset.Asset{
		Version:   asset.V0,
		Genesis:   *r.genesis,
		Amount:    r.addr.Amount,
		ScriptKey: asset.NewScriptKey(prevKey),
		PrevWitnesses: []asset.Witness{{
			PrevID: &asset.PrevID{},
		}},
		GroupKey: groupKey,
	}
	prevTx := wire.NewMsgTx(2)
	prevTx.AddTxIn(&wire.TxIn{PreviousOutPoint: test.RandOp(t)})
	prevTx.AddTxOut(&wire.TxOut{Value: 1000, PkScript: test.RandBytes(34)})
	prevProof := proof.Proof{
		BlockHeader: wire.BlockHeader{
			Timestamp: time.Unix(rand.Int63(), 0),
		},
		BlockHeight: height - 1,
		AnchorTx:    *prevTx,
		Asset:       prevAsset,
		InclusionProof: proof.TaprootProof{
			InternalKey: test.RandPubKey(t),
		},
	}

	// The transfer spends the anchor output of the previous state.
	prevOp := wire.OutPoint{Hash: prevTx.TxHash()}
	tx.Tx.TxIn = append(tx.Tx.TxIn, &wire.TxIn{PreviousOutPoint: prevOp})

	a := asset.Asset{
		Version:   asset.V0,
		Genesis:   *r.genesis,
		Amount:    r.addr.Amount,
		ScriptKey: outScriptKey,
		PrevWitnesses: []asset.Witness{{
			PrevID: &asset.PrevID{
				OutPoint:  prevOp,
				ID:        r.genesis.ID(),
				ScriptKey: asset.ToSerialized(prevKey),
			},
		}},
		GroupKey: groupKey,
	}
	ac, err := commitment.NewAssetCommitment(&a)
	require.NoError(t, err)
	undisclosedAC, err := commitment.NewAssetCommitment(
		asset.RandAsset(t, asset.Normal),
	)
	require.NoError(t, err)
	tc, err := commitment.NewTapCommitment(nil, ac, undisclosedAC)
	require.NoError(t, err)

	_, assetProof, err := tc.Proof(
		a.TapCommitmentKey(), a.AssetCommitmentKey(),
	)
	require.NoError(t, err)
	_, siblingHash, err := commitment.MaybeEncodeTapscriptPreimage(
		r.addr.TapscriptSibling,
	)
	require.NoError(t, err)
	root := tc.TapscriptRoot(siblingHash)
	pkScript, err := txscript.PayToTaprootScript(
		txscript.ComputeTaprootOutputKey(&r.addr.InternalKey, root[:]),
	)
	require.NoError(t, err)
	tx.Tx.TxOut[outputIdx].PkScript = pkScript

	p := proof.Proof{
		PrevOut:     prevOp,
		BlockHeader: block.Header,
		BlockHeight: height,
		AnchorTx:    *tx.Tx,
		Asset:       a,
		InclusionProof: proof.TaprootProof{
			InternalKey: &r.addr.InternalKey,
			OutputIndex: uint32(outputIdx),
			CommitmentProof: &proof.CommitmentProof{
				Proof: *assetProof,
			},
		},
	}
	f, err := proof.NewFile(proof.V0, prevProof, p)
	require.NoError(t, err)
	var buf bytes.Buffer
	require.NoError(t, f.Encode(&buf))

	op := wire.OutPoint{Hash: tx.Tx.TxHash(), Index: uint32(outputIdx)}
	mockProof := &proof.AnnotatedProof{
		Locator: proof.Locator{
			AssetID:   fn.Ptr(r.genesis.ID()),
			GroupKey:  r.addr.GroupKey,
			ScriptKey: *outScriptKey.PubKey,
			OutPoint:  &op,
		},
		Blob: buf.Bytes(),
		AssetSnapshot: &proof.AssetSnapshot{
			Asset:       &a,
			OutPoint:    op,
			AnchorTx:    tx.Tx,
			OutputIndex: uint32(outputIdx),
			InternalKey: &r.addr.InternalKey,
			ScriptRoot:  tc,
		},
	}
	err = r.h.courier.DeliverProof(
		context.Background(), proof.Recipient{}, mockProof, nil,
	)
	require.NoError(t, err)

	fragment := &proof.SendFragment{
		Version:     proof.SendFragmentV1,
		BlockHeader: block.Header,
		BlockHeight: height,
		OutPoint:    op,
		Outputs: map[asset.ID]proof.SendOutput{
			r.genesis.ID(): {
				Amount:           r.addr.Amount,
				DerivationMethod: derivationMethod,
			},
		},
		TaprootAssetRoot: tc.TapscriptRoot(nil),
	}

	return fragment, mockProof
}

// TestBookAssetSyncer makes sure that addresses can be created for assets
// not yet known to the address book.
func TestBookAssetSyncer(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	ctx := context.Background()
	proofCourierAddr := address.RandProofCourierAddr(t)

	// Start a background goroutine to add assets that have been
	// fetched from the asset syncer to the address book, to mimic a
	// universe sync.
	quitAssetWatcher := make(chan struct{})
	insertAssetInfo(
		t, ctx, quitAssetWatcher, h.tapdbBook, h.syncer,
	)

	// Address creation should fail for unknown assets.
	newAsset := asset.RandAsset(t, asset.Type(test.RandInt31n(2)))
	addrVersion := test.RandFlip(address.V0, address.V1)
	_, err := h.addrBook.NewAddress(
		ctx, addrVersion, asset.NewSpecifierFromId(newAsset.ID()), 1,
		nil, proofCourierAddr,
	)
	require.ErrorContains(t, err, "unknown asset")

	// If we add the asset to the asset syncer, address creation should
	// succeed.
	h.syncer.AddAsset(*newAsset)

	// Fetch the asset from the syncer. This should trigger the
	// background goroutine to add the asset to the address book.
	_, err = h.syncer.FetchAsset(newAsset.ID())
	require.NoError(t, err)

	// Eventually, the asset should be registered and we should be able to
	// create a new address for it.
	var newAddr *address.AddrWithKeyInfo
	addrVersion = test.RandFlip(address.V0, address.V1)

	require.Eventually(t, func() bool {
		newAddr, err = h.addrBook.NewAddress(
			ctx, addrVersion,
			asset.NewSpecifierFromId(newAsset.ID()), 1, nil,
			proofCourierAddr,
		)
		if err != nil {
			return false
		}

		return newAddr != nil
	}, defaultTimeout, wait.PollInterval)

	h.keyRing.AssertNumberOfCalls(t, "DeriveNextTaprootAssetKey", 2)

	numAddrs := 1
	validAddrs := fn.MakeSlice(newAddr)

	// TODO(jhb): remove asset from syncer, assert that address creation
	// for the same asset works

	// If the asset syncer returns an error, that should propagate up to
	// the address creator.
	h.syncer.FetchErrs = true

	secondAsset := asset.RandAsset(t, asset.Type(test.RandInt31n(2)))
	addrVersion = test.RandFlip(address.V0, address.V1)
	_, err = h.addrBook.NewAddress(
		ctx, addrVersion, asset.NewSpecifierFromId(secondAsset.ID()), 1,
		nil, proofCourierAddr,
	)
	require.ErrorContains(t, err, "failed to fetch asset info")

	h.assertAddrsRegistered(validAddrs...)

	h.eventually(func() bool {
		addrs, err := h.tapdbBook.QueryAddrs(
			ctx, address.QueryParams{},
		)
		require.NoError(t, err)
		require.Len(t, addrs, numAddrs)

		return !addrs[0].ManagedAfter.IsZero()
	})

	close(quitAssetWatcher)
}

// TestTransactionHandling tests that the custodian correctly handles incoming
// transactions.
func TestTransactionHandling(t *testing.T) {
	h := newHarness(t, nil)

	// Before we start the custodian, we create a few random addresses and a
	// corresponding wallet transaction for the first of them.
	ctx := context.Background()

	const numAddrs = 5
	addrs := make([]*address.AddrWithKeyInfo, numAddrs)
	genesis := make([]*asset.Genesis, numAddrs)
	for i := 0; i < numAddrs; i++ {
		addrs[i], genesis[i] = randAddrV1(h)
		err := h.tapdbBook.InsertAddrs(ctx, *addrs[i])
		require.NoError(t, err)
	}

	outputIdx, tx := randWalletTx(addrs[0])
	tx.Confirmations = 1
	h.walletAnchor.Transactions = append(h.walletAnchor.Transactions, *tx)

	mockProof := randProof(t, outputIdx, tx.Tx, genesis[0], addrs[0])
	recipient := proof.Recipient{}
	err := h.courier.DeliverProof(ctx, recipient, mockProof, nil)
	require.NoError(t, err)

	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	// We expect all addresses to be watched by the wallet now.
	h.assertAddrsRegistered(addrs...)

	// Only one event should be registered though, as we've only created one
	// transaction.
	events := h.assertEventsPresent(1, address.StatusCompleted)
	require.EqualValues(t, outputIdx, events[0].Outpoint.Index)

	dbProof, err := h.assetDB.FetchProof(ctx, mockProof.Locator)
	require.NoError(t, err)
	require.EqualValues(t, mockProof.Blob, dbProof)
}

// TestTransactionConfirmedOnly tests that the custodian only starts the proof
// courier once a transaction has been confirmed. We also test that it correctly
// re-tries fetching proofs using a proof courier after it has been restarted.
func TestTransactionConfirmedOnly(t *testing.T) {
	t.Parallel()

	runTransactionConfirmedOnlyTest(t, false)
	runTransactionConfirmedOnlyTest(t, true)
}

// runTransactionConfirmedOnlyTest runs the transaction confirmed only test,
// optionally restarting the custodian in the middle.
func runTransactionConfirmedOnlyTest(t *testing.T, withRestart bool) {
	h := newHarness(t, nil)

	// Before we start the custodian, we create a few random addresses.
	ctx := context.Background()

	const numAddrs = 5
	addrs := make([]*address.AddrWithKeyInfo, numAddrs)
	genesis := make([]*asset.Genesis, numAddrs)
	for i := 0; i < numAddrs; i++ {
		addrs[i], genesis[i] = randAddrV1(h)
		err := h.tapdbBook.InsertAddrs(ctx, *addrs[i])
		require.NoError(t, err)
	}

	// We start the custodian and make sure it's started up correctly. This
	// should add pending events for each of the addresses.
	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	// We expect all addresses to be watched by the wallet now.
	h.assertAddrsRegistered(addrs...)

	// To make sure the custodian adds address events for each address, we
	// need to signal an unconfirmed transaction for each of them now.
	outputIndexes := make([]int, numAddrs)
	transactions := make([]*lndclient.Transaction, numAddrs)
	recipient := proof.Recipient{}
	for idx := range addrs {
		outputIndex, tx := randWalletTx(addrs[idx])
		outputIndexes[idx] = outputIndex
		transactions[idx] = tx
		h.walletAnchor.SubscribeTx <- *tx

		// We also simulate that the proof courier has all the proofs
		// it needs.
		mockProof := randProof(
			t, outputIndexes[idx], tx.Tx, genesis[idx], addrs[idx],
		)
		_ = h.courier.DeliverProof(ctx, recipient, mockProof, nil)
	}

	// We want events to be created for each address, they should be in the
	// state where they detected a transaction.
	h.assertEventsPresent(numAddrs, address.StatusTransactionDetected)

	// In case we're testing with a restart, we now restart the custodian.
	if withRestart {
		require.NoError(t, h.c.Stop())

		h.c = tapcustody.NewCustodian(h.cfg)
		require.NoError(t, h.c.Start())
		h.assertStartup()
	}

	// Now we confirm the transactions. This should trigger the custodian to
	// fetch the proof for each of the addresses.
	for idx := range transactions {
		tx := transactions[idx]
		tx.Confirmations = 1
		h.walletAnchor.SubscribeTx <- *tx
	}

	h.assertEventsPresent(numAddrs, address.StatusCompleted)
}

func mustMakeAddr(t *testing.T,
	gen asset.Genesis, groupKey *btcec.PublicKey,
	groupWitness wire.TxWitness, scriptKey btcec.PublicKey) *address.Tap {

	var p btcec.PublicKey
	proofCourierAddr := address.RandProofCourierAddr(t)
	addr, err := address.New(address.NewAddressParams{
		Version:          address.V0,
		ChainParams:      &address.TestNet3Tap,
		Amount:           1,
		Genesis:          gen,
		GroupKey:         groupKey,
		GroupWitness:     groupWitness,
		ScriptKey:        scriptKey,
		InternalKey:      p,
		ProofCourierAddr: proofCourierAddr,
	})
	require.NoError(t, err)

	return addr
}

// TestProofInMultiverseOnly tests that the custodian imports a proof correctly
// into the local archive if it's only present in the multiverse.
func TestProofInMultiverseOnly(t *testing.T) {
	h := newHarness(t, nil)

	// Before we start the custodian, we create a random address and a
	// corresponding wallet transaction.
	ctx := context.Background()

	addr, genesis := randAddrV1(h)
	err := h.tapdbBook.InsertAddrs(ctx, *addr)
	require.NoError(t, err)

	// We now start the custodian and make sure it's started up correctly
	// and the pending event is registered.
	require.NoError(t, h.c.Start())
	h.assertStartup()
	h.assertAddrsRegistered(addr)

	// Receiving a TX for it should create a pending event and cause the
	// proof courier to attempt to fetch it. But the courier won't find it.
	outputIdx, tx := randWalletTx(addr)
	h.walletAnchor.SubscribeTx <- *tx
	h.assertEventsPresent(1, address.StatusTransactionDetected)

	// We now stop the custodian again.
	require.NoError(t, h.c.Stop())

	// The proof is only in the multiverse, not in the local archive. And we
	// add the proof to the multiverse before starting the custodian, so the
	// notification for it doesn't trigger.
	mockProof := randProof(t, outputIdx, tx.Tx, genesis, addr)
	h.addProofFileToMultiverse(mockProof)

	// And a new start should import the proof into the local archive.
	h.c = tapcustody.NewCustodian(h.cfg)
	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()
}

// TestAddrMatchesAsset tests that the AddrMatchesAsset function works
// correctly.
func TestAddrMatchesAsset(t *testing.T) {
	t.Parallel()

	randKey1, randKey2 := test.RandPubKey(t), test.RandPubKey(t)
	randScriptKey1, randScriptKey2 := test.RandPubKey(t), test.RandPubKey(t)
	randGen1 := asset.RandGenesis(t, asset.Normal)
	randGen2 := asset.RandGenesis(t, asset.Normal)
	protoAsset1 := asset.RandAssetWithValues(
		t, randGen1, nil, asset.NewScriptKey(randScriptKey1),
	)
	protoAsset2 := asset.RandAssetWithValues(
		t, randGen2, nil, asset.NewScriptKey(randScriptKey2),
	)
	randGroup1 := asset.RandGroupKey(t, randGen1, protoAsset1)
	randGroup2 := asset.RandGroupKey(t, randGen2, protoAsset2)

	var blankKey btcec.PublicKey

	testCases := []struct {
		name   string
		addr   *address.AddrWithKeyInfo
		a      *asset.Asset
		result bool
	}{{
		name: "both group keys nil",
		addr: &address.AddrWithKeyInfo{
			Tap: mustMakeAddr(t, randGen1, nil, nil, blankKey),
		},
		a: &asset.Asset{
			Genesis: randGen1,
			ScriptKey: asset.ScriptKey{
				PubKey: &btcec.PublicKey{},
			},
		},
		result: true,
	}, {
		name: "both group keys nil but id mismatch",
		addr: &address.AddrWithKeyInfo{
			Tap: mustMakeAddr(t, randGen1, nil, nil, blankKey),
		},
		a: &asset.Asset{
			Genesis: randGen2,
			ScriptKey: asset.ScriptKey{
				PubKey: &btcec.PublicKey{},
			},
		},
		result: false,
	}, {
		name: "no group key nil",
		addr: &address.AddrWithKeyInfo{
			Tap: mustMakeAddr(
				t, randGen1, &randGroup1.GroupPubKey,
				randGroup1.Witness, blankKey,
			),
		},
		a: &asset.Asset{
			Genesis:  randGen1,
			GroupKey: randGroup1,
			ScriptKey: asset.ScriptKey{
				PubKey: &btcec.PublicKey{},
			},
		},
		result: true,
	}, {
		name: "no group key nil but mismatch",
		addr: &address.AddrWithKeyInfo{
			Tap: &address.Tap{
				GroupKey: &randGroup1.GroupPubKey,
			},
		},
		a: &asset.Asset{
			GroupKey: randGroup2,
			ScriptKey: asset.ScriptKey{
				PubKey: &btcec.PublicKey{},
			},
		},
		result: false,
	}, {
		name: "one group key nil",
		addr: &address.AddrWithKeyInfo{
			Tap: &address.Tap{},
		},
		a: &asset.Asset{
			GroupKey: randGroup1,
			ScriptKey: asset.ScriptKey{
				PubKey: &btcec.PublicKey{},
			},
		},
		result: false,
	}, {
		name: "id mismatch",
		addr: &address.AddrWithKeyInfo{
			Tap: mustMakeAddr(
				t, randGen1, &randGroup1.GroupPubKey,
				randGroup1.Witness, *randKey1,
			),
		},
		a: &asset.Asset{
			Genesis:  randGen2,
			GroupKey: randGroup1,
			ScriptKey: asset.ScriptKey{
				PubKey: &btcec.PublicKey{},
			},
		},
		result: false,
	}, {
		name: "script key mismatch",
		addr: &address.AddrWithKeyInfo{
			Tap: mustMakeAddr(
				t, randGen1, &randGroup1.GroupPubKey,
				randGroup1.Witness, *randKey1,
			),
		},
		a: &asset.Asset{
			Genesis:  randGen1,
			GroupKey: randGroup1,
			ScriptKey: asset.ScriptKey{
				PubKey: randKey2,
			},
		},
		result: false,
	}, {
		name: "all match",
		addr: &address.AddrWithKeyInfo{
			Tap: mustMakeAddr(
				t, randGen1, &randGroup1.GroupPubKey,
				randGroup1.Witness, *randKey2,
			),
		},
		a: &asset.Asset{
			Genesis:  randGen1,
			GroupKey: randGroup1,
			ScriptKey: asset.ScriptKey{
				PubKey: randKey2,
			},
		},
		result: true,
	}, {
		name: "no script key",
		addr: &address.AddrWithKeyInfo{
			Tap: mustMakeAddr(
				t, randGen1, &randGroup1.GroupPubKey,
				randGroup1.Witness, *randKey2,
			),
		},
		a: &asset.Asset{
			Genesis:  randGen1,
			GroupKey: randGroup1,
		},
		result: false,
	}}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(tt *testing.T) {
			tt.Parallel()

			require.Equal(
				tt, tc.result, tapcustody.AddrMatchesAsset(
					tc.addr, tc.a,
				),
			)
		})
	}
}

// TestCustodianEventSubscriber tests that subscribers receive events when
// assets are received. This validates the publishSubscriberStatusEvent
// mechanism used by both success and error events.
func TestCustodianEventSubscriber(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)

	// Create an address and insert it.
	ctx := context.Background()
	addr, genesis := randAddrV1(h)
	err := h.tapdbBook.InsertAddrs(ctx, *addr)
	require.NoError(t, err)

	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	// Register a subscriber to receive events.
	subscriber := fn.NewEventReceiver[fn.Event](fn.DefaultQueueSize)
	err = h.c.RegisterSubscriber(subscriber, false, time.Time{})
	require.NoError(t, err)
	t.Cleanup(func() {
		err := h.c.RemoveSubscriber(subscriber)
		require.NoError(t, err)
	})

	// Wait for the address to be registered.
	h.assertAddrsRegistered(addr)

	// Create a wallet transaction for the address.
	outputIdx, tx := randWalletTx(addr)
	tx.Confirmations = 1

	// Prepare a proof for the courier to deliver.
	mockProof := randProof(t, outputIdx, tx.Tx, genesis, addr)
	recipient := proof.Recipient{}
	err = h.courier.DeliverProof(
		context.Background(), recipient, mockProof, nil,
	)
	require.NoError(t, err)

	// Send the transaction through the wallet anchor to trigger processing.
	h.walletAnchor.SubscribeTx <- *tx

	// We should receive events on the subscriber channel. The flow is:
	// StatusTransactionConfirmed -> StatusProofReceived -> StatusCompleted.
	// We verify we receive at least one AssetReceiveEvent.
	var receivedEvents []*tapcustody.AssetReceiveEvent
	require.Eventually(t, func() bool {
		select {
		case event := <-subscriber.NewItemCreated.ChanOut():
			receiveEvent, ok :=
				event.(*tapcustody.AssetReceiveEvent)
			if ok {
				receivedEvents = append(
					receivedEvents, receiveEvent,
				)
				// Keep collecting until we get
				// StatusCompleted.
				completed := address.StatusCompleted
				if receiveEvent.Status == completed {
					return true
				}
			}
		default:
		}
		return false
	}, eventTimeout, testPollInterval)

	// Verify we received events and the final one has the correct address.
	require.NotEmpty(t, receivedEvents)
	lastEvent := receivedEvents[len(receivedEvents)-1]
	require.Equal(t, addr.AssetID, lastEvent.Address.AssetID)
	require.Equal(t, address.StatusCompleted, lastEvent.Status)
	require.Nil(t, lastEvent.Error)
}

// TestAssetReceiveErrorEvent tests that AssetReceiveErrorEvent correctly
// captures error information and can be distinguished from success events.
// This validates the error event structure used by error paths in
// inspectWalletTx, mapProofToEvent, and handleMailboxMessages.
func TestAssetReceiveErrorEvent(t *testing.T) {
	t.Parallel()

	// Create a random address for the event.
	proofCourierAddr := address.RandProofCourierAddrForVersion(
		t, address.V1,
	)
	addr, _, _ := address.RandAddrWithVersion(
		t, chainParams, proofCourierAddr, address.V1,
	)

	outpoint := wire.OutPoint{
		Hash:  test.RandHash(),
		Index: 0,
	}
	confHeight := uint32(100)
	status := address.StatusTransactionConfirmed
	testErr := fmt.Errorf("test error: proof fetch failed")

	// Create a success event.
	successEvent := tapcustody.NewAssetReceiveEvent(
		*addr.Tap, outpoint, confHeight, status,
	)

	// Create an error event with the same parameters plus an error.
	errorEvent := tapcustody.NewAssetReceiveErrorEvent(
		testErr, *addr.Tap, outpoint, confHeight, status,
	)

	// Verify success event has no error.
	require.Nil(t, successEvent.Error)
	require.Equal(t, addr.Tap.AssetID, successEvent.Address.AssetID)
	require.Equal(t, outpoint, successEvent.OutPoint)
	require.Equal(t, confHeight, successEvent.ConfirmationHeight)
	require.Equal(t, status, successEvent.Status)

	// Verify error event captures the error and all other fields.
	require.NotNil(t, errorEvent.Error)
	require.Equal(t, testErr, errorEvent.Error)
	require.Equal(t, addr.Tap.AssetID, errorEvent.Address.AssetID)
	require.Equal(t, outpoint, errorEvent.OutPoint)
	require.Equal(t, confHeight, errorEvent.ConfirmationHeight)
	require.Equal(t, status, errorEvent.Status)

	// Verify both events have valid timestamps.
	require.False(t, successEvent.Timestamp().IsZero())
	require.False(t, errorEvent.Timestamp().IsZero())

	// Test error event with zero/default values (as used in early error
	// paths where full context isn't available).
	earlyErrorEvent := tapcustody.NewAssetReceiveErrorEvent(
		testErr, *addr.Tap, wire.OutPoint{},
		0, address.StatusTransactionDetected,
	)
	require.NotNil(t, earlyErrorEvent.Error)
	require.Equal(t, wire.OutPoint{}, earlyErrorEvent.OutPoint)
	require.Equal(t, uint32(0), earlyErrorEvent.ConfirmationHeight)
	require.Equal(
		t, address.StatusTransactionDetected, earlyErrorEvent.Status,
	)
}

// TestV2FragmentBatchSkip tests that the custodian creates no event for a send
// fragment with an unknown script key derivation method, and processes the
// message after it in the same batch.
func TestV2FragmentBatchSkip(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	r := newV2Receiver(h)

	// Both messages are stored before the custodian subscribes, so they
	// arrive in a single batch, in the order they were stored.
	badFragment, _ := r.newTransfer(100)
	badOutput := badFragment.Outputs[r.genesis.ID()]
	badOutput.DerivationMethod = asset.ScriptKeyDerivationMethod(99)
	badFragment.Outputs[r.genesis.ID()] = badOutput
	r.storeFragment(badFragment)

	goodFragment, _ := r.newTransfer(101)
	r.storeFragment(goodFragment)

	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	events := h.assertEventsPresent(1, address.StatusCompleted)
	require.Equal(t, goodFragment.OutPoint, events[0].Outpoint)
}

// TestV2FragmentHeightMismatch tests that the custodian creates no event for a
// send fragment whose block height differs from its block's height, and keeps
// processing the messages after it.
func TestV2FragmentHeightMismatch(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	r := newV2Receiver(h)

	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	badFragment, _ := r.newTransfer(100)
	badFragment.BlockHeight = 1_000_000
	r.sendFragment(badFragment)

	goodFragment, _ := r.newTransfer(101)
	r.sendFragment(goodFragment)

	events := h.assertEventsPresent(1, address.StatusCompleted)
	require.Equal(t, goodFragment.OutPoint, events[0].Outpoint)
}

// TestV2FragmentAssetMismatch tests that the custodian creates no event for a
// send fragment with an output of an asset other than that of an address
// without a group key, and keeps processing the messages after it.
func TestV2FragmentAssetMismatch(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	r := newV2ReceiverWhere(h, func(addr *address.AddrWithKeyInfo) bool {
		return addr.GroupKey == nil
	})

	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	otherGenesis := asset.RandGenesis(t, r.genesis.Type)
	badFragment, _ := r.newTransferOf(100, &otherGenesis, r.addr.Amount)
	r.sendFragment(badFragment)

	goodFragment, _ := r.newTransfer(101)
	r.sendFragment(goodFragment)

	events := h.assertEventsPresent(1, address.StatusCompleted)
	require.Equal(t, goodFragment.OutPoint, events[0].Outpoint)
}

// TestV2FragmentAmountMismatch tests that the custodian creates no event for a
// send fragment whose output amounts don't add up to the address's amount,
// and keeps processing the messages after it.
func TestV2FragmentAmountMismatch(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	r := newV2ReceiverWhere(h, func(addr *address.AddrWithKeyInfo) bool {
		return addr.Amount > 1
	})

	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	badFragment, _ := r.newTransferOf(100, r.genesis, r.addr.Amount-1)
	r.sendFragment(badFragment)

	goodFragment, _ := r.newTransfer(101)
	r.sendFragment(goodFragment)

	events := h.assertEventsPresent(1, address.StatusCompleted)
	require.Equal(t, goodFragment.OutPoint, events[0].Outpoint)
}

// TestV2ProofAmountMismatch tests that the custodian publishes an error event
// for, and doesn't complete, the event of a send fragment whose received asset
// amount differs from the amount of the fragment's output.
func TestV2ProofAmountMismatch(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	r := newV2ReceiverWhere(h, func(addr *address.AddrWithKeyInfo) bool {
		return addr.Amount > 1
	})

	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	subscriber := fn.NewEventReceiver[fn.Event](fn.DefaultQueueSize)
	err := h.c.RegisterSubscriber(subscriber, false, time.Time{})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, h.c.RemoveSubscriber(subscriber))
	})

	fragment, _ := r.newTransferOf(100, r.genesis, r.addr.Amount-1)
	output := fragment.Outputs[r.genesis.ID()]
	output.Amount = r.addr.Amount
	fragment.Outputs[r.genesis.ID()] = output
	r.sendFragment(fragment)

	require.Eventually(t, func() bool {
		select {
		case item := <-subscriber.NewItemCreated.ChanOut():
			event, ok := item.(*tapcustody.AssetReceiveEvent)

			return ok && event.Error != nil &&
				event.OutPoint == fragment.OutPoint

		default:
			return false
		}
	}, eventTimeout, testPollInterval)

	h.assertEventsPresent(1, address.StatusTransactionConfirmed)
}

// TestV2UndisclosedAssetsViaUniverse tests that the custodian neither imports
// nor completes a V2 receive whose anchor output commits to an undisclosed
// asset when its proof reaches the local universe after the proof courier
// path refused it.
func TestV2UndisclosedAssetsViaUniverse(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	r := newV2Receiver(h)

	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	subscriber := fn.NewEventReceiver[fn.Event](fn.DefaultQueueSize)
	err := h.c.RegisterSubscriber(subscriber, false, time.Time{})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, h.c.RemoveSubscriber(subscriber))
	})

	fragment, mockProof := r.newUndisclosedTransfer(100)
	r.sendFragment(fragment)

	require.Eventually(t, func() bool {
		select {
		case item := <-subscriber.NewItemCreated.ChanOut():
			event, ok := item.(*tapcustody.AssetReceiveEvent)
			if !ok || event.OutPoint != fragment.OutPoint {
				return false
			}

			return errors.Is(
				event.Error, tapcustody.ErrUndisclosedAssets,
			)

		default:
			return false
		}
	}, eventTimeout, testPollInterval)

	h.addProofFileToMultiverse(mockProof)

	ctxb := context.Background()
	require.Never(t, func() bool {
		_, err := h.assetDB.FetchProof(ctxb, mockProof.Locator)
		return err == nil
	}, testTimeout, testPollInterval)

	h.assertEventsPresent(1, address.StatusTransactionConfirmed)
}

// TestV2UndisclosedAssetsViaStake tests that the custodian doesn't complete a
// V2 receive whose anchor output commits to an undisclosed asset when its
// proof is staked directly, as the RegisterTransfer and ImportProof RPCs do,
// after the proof courier path refused it.
func TestV2UndisclosedAssetsViaStake(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	r := newV2Receiver(h)

	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	subscriber := fn.NewEventReceiver[fn.Event](fn.DefaultQueueSize)
	err := h.c.RegisterSubscriber(subscriber, false, time.Time{})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, h.c.RemoveSubscriber(subscriber))
	})

	fragment, mockProof := r.newUndisclosedTransfer(100)

	type receiveEvent = tapcustody.AssetReceiveEvent
	waitForUndisclosed := func() {
		require.Eventually(t, func() bool {
			select {
			case item := <-subscriber.NewItemCreated.ChanOut():
				event, ok := item.(*receiveEvent)
				if !ok || event.OutPoint != fragment.OutPoint {
					return false
				}

				return errors.Is(
					event.Error,
					tapcustody.ErrUndisclosedAssets,
				)

			default:
				return false
			}
		}, eventTimeout, testPollInterval)
	}

	r.sendFragment(fragment)
	waitForUndisclosed()

	require.NoError(t, h.c.StakeReceive(context.Background(), mockProof))
	waitForUndisclosed()

	h.assertEventsPresent(1, address.StatusTransactionConfirmed)
}

// TestV2ProofGroupMismatch tests that the custodian publishes an error event
// for, and doesn't complete, the event of a send fragment for an address with
// a group key that has an output for an asset without a group key, for either
// order in which the proofs of the two outputs arrive.
func TestV2ProofGroupMismatch(t *testing.T) {
	t.Parallel()

	for _, otherFirst := range []bool{false, true} {
		name := fmt.Sprintf("other_proof_first=%v", otherFirst)
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			testV2ProofGroupMismatch(t, otherFirst)
		})
	}
}

// testV2ProofGroupMismatch runs TestV2ProofGroupMismatch with the proofs of
// the two outputs arriving in the given order. The test stakes the proofs, one
// after the other, and the proof retrieval delay keeps the courier from being
// queried. Between the two, a fragment whose output amounts don't add up to
// the address's amount passes through the custodian's main loop, which the
// error event for it shows to have finished handling the first proof.
func testV2ProofGroupMismatch(t *testing.T, otherFirst bool) {
	ctxb := context.Background()
	h := newHarness(t, nil)
	h.cfg.ProofRetrievalDelay = time.Hour
	r := newV2ReceiverWhere(h, func(addr *address.AddrWithKeyInfo) bool {
		return addr.GroupKey != nil && addr.Amount > 1
	})

	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	subscriber := fn.NewEventReceiver[fn.Event](fn.DefaultQueueSize)
	err := h.c.RegisterSubscriber(subscriber, false, time.Time{})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, h.c.RemoveSubscriber(subscriber))
	})

	type receiveEvent = tapcustody.AssetReceiveEvent
	waitForEvent := func(match func(*receiveEvent) bool) {
		require.Eventually(t, func() bool {
			select {
			case item := <-subscriber.NewItemCreated.ChanOut():
				event, ok := item.(*receiveEvent)
				return ok && match(event)

			default:
				return false
			}
		}, eventTimeout, testPollInterval)
	}

	fragment, groupProof := r.newTransferOf(
		100, r.genesis, r.addr.Amount-1,
	)

	// The fragment gets a second output, for an asset without a group
	// key, anchored in the same transaction output. The proof for it is
	// built from a copy of the address without the group key.
	groupFile, err := groupProof.Blob.AsFile()
	require.NoError(t, err)
	groupLastProof, err := groupFile.LastProof()
	require.NoError(t, err)

	otherGenesis := asset.RandGenesis(t, asset.Normal)
	derivationMethod := asset.ScriptKeyDerivationUniquePedersen
	otherScriptKey, err := asset.DeriveUniqueScriptKey(
		r.addr.ScriptKey, otherGenesis.ID(), derivationMethod,
	)
	require.NoError(t, err)

	ungroupedTap := *r.addr.Tap
	ungroupedTap.GroupKey = nil
	ungroupedAddr := *r.addr
	ungroupedAddr.Tap = &ungroupedTap

	otherProof := randProofWithScriptKey(
		t, int(fragment.OutPoint.Index), &groupLastProof.AnchorTx,
		&otherGenesis, &ungroupedAddr, otherScriptKey, 1, false,
	)

	fragment.Outputs[otherGenesis.ID()] = proof.SendOutput{
		Amount:           1,
		DerivationMethod: derivationMethod,
	}
	r.sendFragment(fragment)
	h.assertEventsPresent(1, address.StatusTransactionConfirmed)

	firstProof, secondProof := groupProof, otherProof
	if otherFirst {
		firstProof, secondProof = otherProof, groupProof
	}

	require.NoError(t, h.c.StakeReceive(ctxb, firstProof))
	waitForEvent(func(event *receiveEvent) bool {
		return event.OutPoint == fragment.OutPoint &&
			event.Status == address.StatusProofReceived
	})

	barrierFragment, _ := r.newTransferOf(101, r.genesis, 1)
	r.sendFragment(barrierFragment)
	waitForEvent(func(event *receiveEvent) bool {
		return event.OutPoint == barrierFragment.OutPoint &&
			event.Error != nil
	})

	require.NoError(t, h.c.StakeReceive(ctxb, secondProof))
	waitForEvent(func(event *receiveEvent) bool {
		return event.OutPoint == fragment.OutPoint &&
			event.Error != nil
	})

	h.assertEventsPresent(1, address.StatusTransactionConfirmed)
}

// TestV2FragmentRootMismatch tests that the custodian creates neither an event
// nor a managed UTXO for a send fragment whose Taproot Asset root doesn't
// produce the script of its anchor output, and that a fragment for the same
// output with the right root then completes the receive.
func TestV2FragmentRootMismatch(t *testing.T) {
	t.Parallel()

	ctxb := context.Background()
	h := newHarness(t, nil)
	r := newV2Receiver(h)

	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	subscriber := fn.NewEventReceiver[fn.Event](fn.DefaultQueueSize)
	err := h.c.RegisterSubscriber(subscriber, false, time.Time{})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, h.c.RemoveSubscriber(subscriber))
	})

	fragment, _ := r.newTransfer(100)
	forged := *fragment
	forged.TaprootAssetRoot = test.RandHash()
	r.sendFragment(&forged)

	require.Eventually(t, func() bool {
		select {
		case item := <-subscriber.NewItemCreated.ChanOut():
			event, ok := item.(*tapcustody.AssetReceiveEvent)

			return ok && event.Error != nil &&
				event.OutPoint == fragment.OutPoint

		default:
			return false
		}
	}, eventTimeout, testPollInterval)

	h.assertEventsPresent(0, address.StatusTransactionConfirmed)
	_, err = h.assetDB.FetchManagedUTXO(ctxb, fragment.OutPoint)
	require.ErrorIs(t, err, sql.ErrNoRows)

	r.sendFragment(fragment)
	h.assertEventsPresent(1, address.StatusCompleted)

	utxo, err := h.assetDB.FetchManagedUTXO(ctxb, fragment.OutPoint)
	require.NoError(t, err)
	require.Equal(t, fragment.TaprootAssetRoot[:], utxo.TaprootAssetRoot)
}

// TestV2ForgedFragmentAmount tests that a forged send fragment that names
// another amount for the output of a transfer to an address without an amount
// neither changes the amount of the output nor keeps the receive from
// completing, whether it arrives before or after the sender's fragment.
func TestV2ForgedFragmentAmount(t *testing.T) {
	t.Parallel()

	for _, forgedFirst := range []bool{false, true} {
		name := fmt.Sprintf("forged_first=%v", forgedFirst)
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			testV2ForgedFragmentAmount(t, forgedFirst)
		})
	}
}

// testV2ForgedFragmentAmount runs TestV2ForgedFragmentAmount with the forged
// fragment arriving in the given order. Both fragments are stored before the
// custodian subscribes, so they arrive in a single batch, in the order they
// were stored.
func testV2ForgedFragmentAmount(t *testing.T, forgedFirst bool) {
	h := newHarness(t, nil)
	r := newZeroAmountV2Receiver(h)

	const amount = 100
	fragment, _ := r.newTransferOf(100, r.genesis, amount)
	output := fragment.Outputs[r.genesis.ID()]

	forged := *fragment
	forged.Outputs = map[asset.ID]proof.SendOutput{
		r.genesis.ID(): {
			Amount:           amount - 1,
			DerivationMethod: output.DerivationMethod,
		},
	}

	if forgedFirst {
		r.storeFragment(&forged)
		r.storeFragment(fragment)
	} else {
		r.storeFragment(fragment)
		r.storeFragment(&forged)
	}

	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	events := h.assertEventsPresent(1, address.StatusCompleted)
	require.Len(t, events[0].Outputs, 1)
	require.EqualValues(
		t, amount, events[0].Outputs[r.genesis.ID()].Amount,
	)
}

// TestV2ForgedFragmentExtraOutput tests that a forged send fragment that
// arrives first and names, besides the output of a transfer to a group
// address, an output for an asset the transfer doesn't hold, doesn't keep the
// receive from completing with the transfer's output alone.
func TestV2ForgedFragmentExtraOutput(t *testing.T) {
	t.Parallel()

	h := newHarness(t, nil)
	r := newV2ReceiverWhere(h, func(addr *address.AddrWithKeyInfo) bool {
		return addr.GroupKey != nil && addr.Amount > 1
	})

	fragment, _ := r.newTransfer(100)
	output := fragment.Outputs[r.genesis.ID()]

	// The forged fragment splits the address's amount between the asset
	// of the transfer and another one.
	forged := *fragment
	forged.Outputs = map[asset.ID]proof.SendOutput{
		r.genesis.ID(): {
			Amount:           output.Amount - 1,
			DerivationMethod: output.DerivationMethod,
		},
		asset.RandID(t): {
			Amount:           1,
			DerivationMethod: output.DerivationMethod,
		},
	}

	// Both fragments are stored before the custodian subscribes, so they
	// arrive in a single batch, in the order they were stored.
	r.storeFragment(&forged)
	r.storeFragment(fragment)

	require.NoError(t, h.c.Start())
	t.Cleanup(func() {
		require.NoError(t, h.c.Stop())
	})
	h.assertStartup()

	events := h.assertEventsPresent(1, address.StatusCompleted)
	require.Len(t, events[0].Outputs, 1)
	require.Equal(
		t, output.Amount, events[0].Outputs[r.genesis.ID()].Amount,
	)
}
