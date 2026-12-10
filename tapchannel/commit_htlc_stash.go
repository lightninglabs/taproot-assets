package tapchannel

import (
	"container/list"
	"sync"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/lightningnetwork/lnd/channeldb"
	"github.com/lightningnetwork/lnd/input"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/lightningnetwork/lnd/tlv"
)

// DefaultHtlcStashSize is the default maximum number of commitments the
// HTLC stash holds. lnd fetches the aux leaves of a commitment right
// before it asks us to resolve any output of that commitment, so the
// entries relevant to a close are recent when its resolution starts. They
// are pinned from then on, as the resolution may have to wait for the
// server to start and for proofs to be fetched before it reads them.
const DefaultHtlcStashSize = 1024

// HtlcDescriptor describes a single HTLC that was in flight on a
// commitment transaction, as reported by lnd from its channel state. This
// is all the data needed to re-derive the HTLC's output script tree.
type HtlcDescriptor struct {
	// RHash is the payment hash of the HTLC.
	RHash [32]byte

	// Timeout is the absolute CLTV timeout of the HTLC.
	Timeout uint32

	// Index is the HTLC index within the channel.
	Index input.HtlcIndex

	// Incoming is true if we are the receiver of the HTLC.
	Incoming bool
}

// commitHtlcs is the stashed HTLC set of a single commitment transaction.
type commitHtlcs struct {
	// whoseCommit denotes which party's commitment this is.
	whoseCommit lntypes.ChannelParty

	// htlcs are the HTLCs that were in flight on the commitment.
	htlcs []HtlcDescriptor
}

// stashEntry is the stashed HTLC set of the commitment transaction with the
// given hash.
type stashEntry struct {
	commitHtlcs

	// txid is the hash of the commitment transaction.
	txid chainhash.Hash
}

// CommitHtlcStash records the HTLC sets of channel commitments, as
// reported by lnd when it fetches the auxiliary leaves of a commitment.
// Our own commitment blob only records HTLCs that carry assets, so the
// descriptors of plain BTC-only HTLCs would otherwise be unavailable when
// importing a force-closed commitment transaction.
type CommitHtlcStash struct {
	mu sync.Mutex

	// entries maps a commitment transaction hash to its element in order.
	entries map[chainhash.Hash]*list.Element

	// order holds the entries from the least to the most recently
	// stashed one, for eviction.
	order *list.List

	// pinned holds the hashes of the commitment transactions that are
	// being resolved. Their entries are not evicted.
	pinned map[chainhash.Hash]struct{}

	// maxSize is the maximum number of entries held at once, unless more
	// of them are pinned.
	maxSize int
}

// NewCommitHtlcStash creates a new stash that holds at most maxSize
// entries, evicting the least recently stashed ones first. Pinned entries
// are kept beyond that.
func NewCommitHtlcStash(maxSize int) *CommitHtlcStash {
	return &CommitHtlcStash{
		entries: make(map[chainhash.Hash]*list.Element),
		order:   list.New(),
		pinned:  make(map[chainhash.Hash]struct{}),
		maxSize: maxSize,
	}
}

// stash records the HTLC set of a commitment under the given transaction
// hash, as its most recent entry.
func (s *CommitHtlcStash) stash(txid chainhash.Hash, entry commitHtlcs) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if elem, ok := s.entries[txid]; ok {
		s.order.Remove(elem)
	}
	s.entries[txid] = s.order.PushBack(&stashEntry{
		commitHtlcs: entry,
		txid:        txid,
	})

	s.evict()
}

// evict removes the least recently stashed entries that aren't pinned,
// until the stash holds at most maxSize entries or only pinned ones besides
// the most recent one. The caller must hold the mutex.
func (s *CommitHtlcStash) evict() {
	elem := s.order.Front()
	for len(s.entries) > s.maxSize && elem != s.order.Back() {
		next := elem.Next()

		entry := elem.Value.(*stashEntry)
		if _, ok := s.pinned[entry.txid]; !ok {
			s.order.Remove(elem)
			delete(s.entries, entry.txid)
		}

		elem = next
	}
}

// Pin keeps the entry of the commitment transaction with the given hash,
// whether it is already stashed or not, until the commitment is released.
func (s *CommitHtlcStash) Pin(txid chainhash.Hash) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.pinned[txid] = struct{}{}
}

// Release makes the entry of the commitment transaction with the given hash
// subject to eviction again.
func (s *CommitHtlcStash) Release(txid chainhash.Hash) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.pinned, txid)
	s.evict()
}

// Fetch returns the stashed HTLC set of the commitment transaction with
// the given hash, if known.
func (s *CommitHtlcStash) Fetch(
	txid chainhash.Hash) (lntypes.ChannelParty, []HtlcDescriptor, bool) {

	if s == nil {
		return lntypes.Local, nil, false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	elem, ok := s.entries[txid]
	if !ok {
		return lntypes.Local, nil, false
	}

	entry := elem.Value.(*stashEntry)

	return entry.whoseCommit, entry.htlcs, true
}

// StashCommitHtlcs records the HTLC set of the given commitment, as
// reported by lnd from its channel state. A commitment without a custom
// blob carries no assets, so we never resolve it and don't record it.
func StashCommitHtlcs(stash *CommitHtlcStash, com channeldb.ChannelCommitment,
	whoseCommit lntypes.ChannelParty) {

	if com.CommitTx == nil || com.CustomBlob.IsNone() {
		return
	}

	htlcs := make([]HtlcDescriptor, 0, len(com.Htlcs))
	for _, htlc := range com.Htlcs {
		htlcs = append(htlcs, HtlcDescriptor{
			RHash:    htlc.RHash,
			Timeout:  htlc.RefundTimeout,
			Index:    htlc.HtlcIndex,
			Incoming: htlc.Incoming,
		})
	}

	stash.stash(com.CommitTx.TxHash(), commitHtlcs{
		whoseCommit: whoseCommit,
		htlcs:       htlcs,
	})
}

// StashRevokedHtlcs records the HTLC set of the given revoked
// (remote) commitment, as reported by lnd from its channel state. A
// commitment without a custom blob carries no assets, so we never resolve
// it and don't record it.
func StashRevokedHtlcs(stash *CommitHtlcStash,
	revocation *channeldb.RevocationLog) {

	if revocation.CustomBlob.ValOpt().IsNone() {
		return
	}

	htlcs := make([]HtlcDescriptor, 0, len(revocation.HTLCEntries))
	for _, entry := range revocation.HTLCEntries {
		var htlcIndex uint64
		entry.HtlcIndex.ValOpt().WhenSome(
			func(idx tlv.BigSizeT[uint64]) {
				htlcIndex = idx.Int()
			},
		)

		htlcs = append(htlcs, HtlcDescriptor{
			RHash:    [32]byte(entry.RHash.Val),
			Timeout:  entry.RefundTimeout.Val,
			Incoming: entry.Incoming.Val,
			Index:    htlcIndex,
		})
	}

	// A revoked commitment is always a past state of the remote party.
	stash.stash(revocation.CommitTxHash.Val, commitHtlcs{
		whoseCommit: lntypes.Remote,
		htlcs:       htlcs,
	})
}
