# Release Notes
- [Bug Fixes](#bug-fixes)
- [New Features](#new-features)
    - [Functional Enhancements](#functional-enhancements)
    - [RPC Additions](#rpc-additions)
    - [tapcli Additions](#tapcli-additions)
- [Improvements](#improvements)
    - [Functional Updates](#functional-updates)
    - [RPC Updates](#rpc-updates)
    - [tapcli Updates](#tapcli-updates)
    - [Config Changes](#config-changes)
    - [Breaking Changes](#breaking-changes)
    - [Performance Improvements](#performance-improvements)
    - [Deprecations](#deprecations)
- [Technical and Architectural Updates](#technical-and-architectural-updates)
    - [BIP/bLIP Spec Updates](#bipblip-spec-updates)
    - [Testing](#testing)
    - [Database](#database)
    - [Code Health](#code-health)
    - [Tooling and Documentation](#tooling-and-documentation)

# Bug Fixes

- [The authmailbox authentication handshake no longer accepts an `Init`
  message pipelined right after a valid
  `AuthSig`](https://github.com/lightninglabs/taproot-assets-private/pull/58).
  Such a message could previously rebind the stream to a different receiver
  key before the server processed the successful authentication, letting a
  client subscribe to another receiver's messages.

- [Delta sync now bounds how much raw proof data a single run holds in
  memory](https://github.com/lightninglabs/taproot-assets/pull/2412). A
  federation server that keeps serving full pages of valid leaves could
  previously pin gigabytes of proofs in one run before the page cap tripped.
  Once the retention budget is spent the run stops at the page boundary and
  the next round resumes from the persisted cursor.

- [Plain BTC channel requests no longer wait on the aux sweeper's contract
  resolver](https://github.com/lightninglabs/taproot-assets-private/pull/286). The
  `ResolveContract`, `DeriveSweepAddr` and `NotifyBroadcast` hooks now answer
  requests that carry no asset data before handing them to the single
  resolver goroutine. Previously a proof courier that did not answer during
  the force close of one asset channel parked that goroutine, and with it
  every justice transaction and sweep of every other channel of the node,
  plain BTC channels included.

- [Force closes of asset channels with a plain BTC-only HTLC in flight are
  now resolved](https://github.com/lightninglabs/taproot-assets/pull/2401).
  Importing such a commitment transaction previously failed because no
  exclusion proof was created for the plain HTLC output, leaving the channel
  stuck in `waiting_close` with the balance unswept. tapd now records the
  HTLC sets that lnd reports when fetching the aux leaves of a commitment
  and derives exclusion proofs for plain HTLC outputs from them, so
  restarting an affected node with the fixed version resolves the close. A
  related commitment construction bug is also fixed: a BTC-only balance
  exactly at the dust limit previously got no allocation even though lnd
  keeps the output on chain, which failed the link and could push the peer
  into such a force close in the first place. Co-op closes in the legacy
  close flow likewise allocate a BTC-only output exactly at the dust limit.

- [Taproot Assets daemons now disable MPTCP listeners by
  default](https://github.com/lightninglabs/taproot-assets/pull/2370), restoring
  plain TCP as the default transport and mitigating the demonstrated
  CVE-2026-98432 exploit path on vulnerable Linux kernels. Existing binaries
  can apply the same mitigation with `GODEBUG=multipathtcp=0` and a restart;
  upgrading to a patched kernel is still required to fix the underlying
  vulnerability. Operators can explicitly opt in with
  `GODEBUG=multipathtcp=1`.

- [A mailbox send fragment can no longer name an output index beyond the
  transaction it references](https://github.com/lightninglabs/taproot-assets/pull/2389).
  The custodian rejects the fragment with an error instead of panicking.

- [The asset-aware `ListInvoices`, `ListPayments` and the matching subscription
  RPCs no longer trigger a universe federation sync on every
  call](https://github.com/lightninglabs/taproot-assets/pull/2379) for grouped
  assets. The group key placeholder carried by group-key HTLCs was treated as
  an unknown tranche ID and bootstrapped from the federation, which blocked
  the RPC on the slowest federation server and returned an empty `group_key`.
  The placeholder is now resolved from the local database, and the group key
  enrichment of these RPCs never reaches the network anymore: an asset this
  node has never seen is returned without a group key.

- [Asset hold invoices now preserve the requested final CLTV
  delta](https://github.com/lightninglabs/taproot-assets/pull/2360) instead of
  always using LND's default. A zero value still uses the configured default,
  and LND rejects values outside its supported range.

- [Confirm custom-anchor transfers spending external assets](https://github.com/lightninglabs/taproot-assets/pull/2353)
  using their archived proofs, including after restart. External inputs remain
  outside the wallet; only locally controlled outputs are added to its holdings.

- [Confirm transfers whose input proofs come from the local
  universe](https://github.com/lightninglabs/taproot-assets/pull/2386). tapd
  copies an input proof it holds in neither its wallet nor its proof archive
  into the archive before it stores the transfer, so confirmation can extend
  every input proof the pre-broadcast check accepted.

- [Importing an asset wallet
  backup](https://github.com/lightninglabs/taproot-assets/pull/2277) into a
  node whose database was wiped but whose proofs directory survived no longer
  skips every asset as already present. The existence check now consults the
  wallet database only. Backups also record the script key type, so assets
  received on V2 addresses (unique Pedersen script keys) stay visible and
  spendable after a restore instead of being filed as external script path
  keys.

- [Backup entries of grouped assets now record the asset
  group](https://github.com/lightninglabs/taproot-assets/pull/2298) (the
  group anchor's genesis and the group key parameters), and the import makes
  the recorded groups known to the wallet before verifying any proof. Assets
  minted into an existing group carry no group key reveal in their proofs, so
  a restore onto a fresh node previously skipped every such asset with `group
  key not known` while the import still reported success.

* [PR#2190](https://github.com/lightninglabs/taproot-assets/pull/2190)
  fixes a bug that could cause minted assets to commit to the wrong
  address.

* [PR#2203](https://github.com/lightninglabs/taproot-assets/pull/2203)
  fixes a bug that could leave invalid minting batch state on disk after
  failure. A database migration now enforces that at most one minting
  batch is in a pre-broadcast (pending or frozen) state; on upgrade, if
  a legacy database holds several such batches, all but the most
  recently created one are automatically cancelled. A new
  `--repair.cancel-duplicate-batches` startup flag applies the same
  repair on demand.

* [PR#2247](https://github.com/lightninglabs/taproot-assets/pull/2247)
  fixes several latent bugs in asset minting. Note for operators:
  database migration 65 deduplicates the supply-update event log.
  Duplicate rows produced by a now-fixed double-counting bug are
  deleted, and any pending supply-commit transition left empty by that
  cleanup is removed, with its state machine reset to the default
  state. The next supply update for the affected asset group simply
  starts a fresh commitment cycle.

* [PR#2259](https://github.com/lightninglabs/taproot-assets/pull/2259)
  makes supply-commit mint event emission atomic with mint
  confirmation: on a failed augmenter call the batch stays in
  Broadcast and the confirmation is retried, in place and across
  restarts, instead of completing the mint while still owing the
  supply-commit event. A failed delegation-key lookup is likewise an
  error rather than a silent drop of the asset from emission. The
  `event_key` dedup index (migration 64) keeps retries idempotent.
  Note for operators: database migration 66 enforces that a minting
  batch has at most one supply pre-commitment output.

* [PR#2259](https://github.com/lightninglabs/taproot-assets/pull/2259)
  closes several deadlock and race hazards in the minting pipeline: a
  batch cancellation request arriving after the batch's worker has
  already finished no longer hangs the planter until shutdown; a mint
  request arriving while an earlier batch is still in a pre-broadcast
  state -- resumed at startup, or left orphaned on disk -- is refused
  with a clear error before any wallet inputs are leased, instead of
  tripping the batch singleton index with a raw SQL error; wallet
  inputs leased while funding a batch are released again when a later
  funding step fails; and the confirmation path no longer mutates the
  in-memory batch ahead of the corresponding database writes, so a
  concurrent batch snapshot can never observe state that disk does
  not yet hold.

* [PR#2255](https://github.com/lightninglabs/taproot-assets/pull/2255)
  fixes a bug in which registering a proof leaf the universe already
  held was still logged as a new proof, so `num_total_proofs` in the
  universe stats counted insert attempts rather than proofs held, and
  the `universe_events` table grew with sync traffic rather than with
  universe size.

  Database migration 67 redefines the `universe_stats` view to derive
  the proof count from the universe leaves actually held instead of
  from the event log, so a database that already accumulated duplicate
  events reports the correct figure from the upgrade onwards. No event
  rows are deleted, as the per-day statistics still read them. Note
  that the count can now decrease when a proof leaf is deleted, which
  it previously did not.

  This also changes the meaning of `new_proof_events` in `QueryEvents`,
  which is fed by the event rows: it now counts leaves newly acquired
  per day rather than registration attempts per day, so on a
  long-running node the series steps down. The per-day `sync_events`
  series is unchanged and still reflects sync traffic volume.

* [PR#2323](https://github.com/lightninglabs/taproot-assets/pull/2323)
  fixes a bug in which a batch minting the anchor of a version 1 asset
  group, such as one with an external group key, never finished if the
  daemon restarted after the batch was committed but before it
  confirmed. The group key read back from disk lacked its version and
  custom tapscript root, so building the anchor's minting proof failed
  with `group key reveal doesn't match group key` on every retry.

* [PR#2334](https://github.com/lightninglabs/taproot-assets/pull/2334)
  makes the auth mailbox answer a resent message with its original ID even
  after the receiver has removed it. Removing a message deleted its row but
  kept the claim on its outpoint, so a sender retrying after delivery was
  refused with `tx merkle proof already exists`. As the proof courier resends
  its send fragment before every proof upload, such a sender retried forever.
  Removing a message now only discards its payload. Database migration 73
  drops the outpoint claims already left without a message, so senders stuck
  this way succeed on their next retry. Senders now send the fragment once,
  after uploading all the proofs it announces, and receivers also remove a
  message for a transfer they already completed instead of leaving it on the
  server. No operator action is required.

* [PR#2327](https://github.com/lightninglabs/taproot-assets/pull/2327)
  fixes the check of an asset's relative lock time against an input
  whose proof carries no block height. Measured from the resulting zero
  height, a block-based relative lock was satisfied at any height. The
  input's height now comes from the local asset store when its proof
  carries none, and a relative lock on an input of unknown height is
  rejected.

* [PR#2329](https://github.com/lightninglabs/taproot-assets/pull/2329)
  fixes asset channel force-close sweeps that combine pre-signed
  second-level HTLC claims with direct asset sweeps, or that claim
  several HTLCs via pre-signed transactions without a change output.
  The aux sweeper assumed a fixed layout for the sweep transaction lnd
  builds, so the asset proofs it produced failed verification, the
  sweep was never broadcast, and lnd retried it on every block, which
  could let an HTLC claim miss its deadline. Output positions are now
  derived from the final sweep transaction. Fixes
  [#2205](https://github.com/lightninglabs/taproot-assets/issues/2205).

* [PR#2362](https://github.com/lightninglabs/taproot-assets/pull/2362)
  makes asset hold invoices created with pre-existing RFQ route hints
  carry those hints.

- [Universe servers no longer reject supply commitments that carry
  burns](https://github.com/lightninglabs/taproot-assets/pull/2331). A
  burn leaf's proof is a bare state transition, with no provenance for the
  input it consumes, and was verified as if it were self-contained, so
  every such commitment failed with `missing asset input(s)` and the group
  stopped publishing supply commitments. The verifier now checks the burn
  against its input's provenance: a universe server takes it from its own
  universe, and a node syncing supply commitments from the servers it pulls
  from. The issuer publishes that provenance to each server before pushing
  the commitment. A server accepts a commitment burning an output whose
  provenance it doesn't already hold only if it allows proof inserts, via
  `--universe.sync-all-assets` or `tapcli universe federation config`.

* [PR#2355](https://github.com/lightninglabs/taproot-assets/pull/2355)
  fixes Let's Encrypt mode (`--letsencryptdomain`). The REST proxy
  connects to the RPC server with the Let's Encrypt domain as the TLS
  server name. Certificates and the ACME account are stored in
  `--letsencryptdir` (default: `letsencrypt` in the tapd directory),
  and certificates are obtained and renewed with the HTTP challenge on
  `--letsencryptlisten` or, if that fails, the TLS-ALPN challenge on
  port 443 of the same IP address. Data that an earlier release stored in
  certmagic's default directory (`$XDG_DATA_HOME/certmagic`, or
  `~/.local/share/certmagic`) is not read; tapd obtains a new
  certificate on its first start unless the contents of that directory
  are moved into `--letsencryptdir`.

* [PR#2340](https://github.com/lightninglabs/taproot-assets/pull/2340)
  makes a V1 group key reveal decode from its own record only, and
  refuse unknown even types within it. Records that follow the reveal in
  a proof are no longer consumed by it. Asset witnesses also compare by
  the content of their witness stacks, so nil and empty stacks and
  elements compare equal. The proof provenance backfill run during the
  database upgrade logs and skips any stored proof it can't decode.

* [PR#2367](https://github.com/lightninglabs/taproot-assets/pull/2367)
  makes the custodian check that the block a V2 address send fragment
  names is on chain at the fragment's block height, and reject the
  fragment otherwise. The custodian also skips a mailbox message that it
  decrypts but cannot process, and continues with the rest of the batch,
  as it does for a message that it cannot decrypt.

* [PR#2387](https://github.com/lightninglabs/taproot-assets/pull/2387)
  makes `DecodeProof` and `VerifyProof` report the merkle root that the
  anchor output of a split output commits to in
  `chain_anchor.merkle_root`.

* [PR#2388](https://github.com/lightninglabs/taproot-assets/pull/2388)
  makes the offline pre-verification pass of an asset wallet backup
  import skip time lock validation in the proof files of additional
  inputs as well, so it accepts an asset with a time locked input in its
  history.

* [PR#2354](https://github.com/lightninglabs/taproot-assets/pull/2354)
  makes `AddInvoice` return an error for an invoice amount given in
  satoshis when no price oracle is configured.

* [PR#2406](https://github.com/lightninglabs/taproot-assets/pull/2406)
  makes lnd's `ListInvoices`, `LookupInvoice` and `SubscribeInvoices`
  and the asset-aware `ListInvoices` and `SubscribeInvoices` tolerate an
  invoice HTLC with a custom record that uses an asset HTLC record type
  without being a valid asset HTLC record. Any payer can put such a
  record into the onion payload, which made these RPCs fail with an
  `error parsing custom channel data` error for the invoice. The HTLC is
  now returned without custom channel data.

# New Features

## Functional Enhancements

* [PR#2266](https://github.com/lightninglabs/taproot-assets/pull/2266)
  adds the 'watcher': a daemon-wide service that records each
  act of staking local state on a chain outcome as a durable
  "anchoring", senses the chain into per-anchoring evidence, derives
  phases from that evidence, and converges the owning subsystem
  through handlers that run atomically with the registry advance.

* [PR#2287](https://github.com/lightninglabs/taproot-assets/pull/2287)
  moves the transfer, receive, minting, auxiliary-sweep, and
  supply-commit paths onto the watcher: each registers its
  chain-dependent state as an anchoring and converges it from the
  phases the watcher delivers.
  When a shallow re-org removes a transaction, the watcher withdraws
  its confirmation state and refreshes the stored chain and proof
  context when it reconfirms. If a competing transaction reaches the
  configured re-org-safe depth, the watcher abandons the original
  anchoring and compensates the local state tied to the losing
  transaction.

  A received proof is imported and registered with the watcher in one
  transaction, so the receiver never holds an asset the watcher does
  not: a registration that fails rolls the import back with it. The
  receive's triggers are derived from the anchor transaction's own
  inputs, so a verified proof file cannot be refused, and a file that
  cannot be watched at all is rejected rather than imported.

  Irreversible effects now wait until the winning transaction reaches
  `--reorgsafedepth`. These include mint universe publication, mint
  and burn supply-update events, and supply-commit finalization and
  publication. The default is six confirmations, or 120 on testnet
  unless overridden. Operators should therefore expect new issuance
  and supply updates to become externally visible only after that
  threshold; lowering it reduces the corresponding re-org protection.

* [PR#2321](https://github.com/lightninglabs/taproot-assets/pull/2321)
  adds support for lnd's RBF cooperative close flow
  (`option_simple_close`) to asset channels, so they no longer fall
  back to the legacy close negotiation. Both parties can bump the fee
  of the close transaction. The aux closer signs the asset outputs once
  per close, in an order that doesn't depend on the fee, keeps them
  across reconnects and restarts, and finalizes whichever close
  transaction confirms. The flow is used with peers that signal the new
  `rbf-coop-close` tap channel feature bit, other peers keep using the
  legacy negotiation. Requires lnd with
  [lightningnetwork/lnd#11279](https://github.com/lightningnetwork/lnd/pull/11279).

- [`tapd` now keeps an encrypted asset wallet backup
  file](https://github.com/lightninglabs/taproot-assets/pull/2277)
  (`assets.backup`, see [backup-file.md](../backup-file.md)) on disk that is updated
  whenever the wallet state changes, in the same spirit as lnd's
  `channel.backup`. The file holds a compact backup of every confirmed,
  unspent asset and is encrypted with a key derived from the connected lnd
  wallet. `ImportAssetsFromBackup` accepts the encrypted file directly, so a
  fresh `tapd` connected to an lnd restored from the same seed can recover
  its assets with `tapcli assets backup import`.

## RPC Additions

* [PR#2266](https://github.com/lightninglabs/taproot-assets/pull/2266)
  adds a `ListAnchorings` RPC (with REST binding) exposing the
  anchoring watcher's registry: each anchoring's site, sensed and
  delivered phase (stable names that round-trip through the phase
  filter, with evidence renderings in companion detail fields),
  burial threshold, current witness, delivery bookkeeping including
  the last delivery error and terminal timestamp, filterable by
  site, phase and stuckness, and paged (100 anchorings per page by
  default, 1000 at most). A new Prometheus collector exports live
  anchorings by site and phase, plus stuck and lagging deliveries
  counted over live and terminal anchorings alike.

* The `Anchoring` message of `ListAnchorings` gains a `stuck_reason`
  field carrying the last delivery error once the anchoring is
  flagged stuck, so an operator can see why delivery keeps failing
  without reading the daemon's log.

## tapcli Additions

# Improvements

## Functional Updates

- [PR#2278](https://github.com/lightninglabs/taproot-assets/pull/2278)
  derives the initial (height zero) commitment of an asset channel from
  the negotiated local and remote channel configs (dust limit, CSV
  delay), which makes it consistent with the commitment that is
  re-derived on an immediate force close. A new aux channel feature bit,
  `negotiated-chan-cfg`, is advertised as optional. The commitment is
  derived from the negotiated configs whether or not a peer signals the
  feature, as tapd v0.8.9 in litd v0.17.12 does as well, so channels can
  be opened with it.

- [PR#2202](https://github.com/lightninglabs/taproot-assets/pull/2202)
  adds cursor-based delta sync to the universe federation. Each server
  exposes its insertion-ordered leaf journal via the new `SyncDelta`
  RPC; a peer that remembers the last sequence number it applied can
  fetch exactly the leaves it lacks, instead of enumerating every leaf
  key of every divergent universe to compute a set difference. In the
  fully synced steady state this reduces per-tick sync traffic from
  O(universes + leaves) enumeration to a single round trip carrying
  only the new proofs (measured enumeration overhead drops from ~88%
  of transferred bytes at 400 leaves/universe to zero, with the delta
  page's own root and inclusion-proof framing taking its place).
  Convergence is still verified by comparing local and remote universe
  roots after each delta; any mismatch falls back to the existing
  enumeration sync, and servers that don't support the new RPC are
  synced exactly as before. A full enumeration sync also runs against
  each server periodically as an audit, bounding any divergence the
  delta path cannot observe, and a server whose journal has been
  rewound or replaced (e.g. restored from a backup) is detected and
  reconciled by resetting the sync cursor.

* [PR#2354](https://github.com/lightninglabs/taproot-assets/pull/2354)
  makes tapd check a quote that a peer accepts against the constraints of
  the original request, such as its `asset_rate_limit`, before the
  portfolio pilot verifies it. A quote that breaks them is rejected, also
  when `experimental.rfq.skipquoteacceptverify` is set.

## RPC Updates

* [PR#2287](https://github.com/lightninglabs/taproot-assets/pull/2287)
  makes `RegisterTransfer` safe to retry. It previously failed with
  "proof already exists for this transfer" when the proof was already
  in the local archive, which left no way to re-drive a call that had
  imported the proof but failed before registering the transfer with
  the re-org watcher. The RPC now imports the proof and registers the
  transfer in one transaction: a failed call leaves nothing behind, and
  a repeated call finds the proof held, imports nothing twice, and
  attaches to the existing registration. A proof file the watcher
  cannot stake is rejected.

* [PR#2375](https://github.com/lightninglabs/taproot-assets/pull/2375)
  adds a `payment_asset_swap_amount` field to the price oracle's
  `QueryAssetRatesRequest`. It carries the amount that is actually
  intended to be swapped, excluding the routing fee budget that
  `payment_asset_max_amount` still includes, so an oracle can tell the
  invoice amount from the fee limit. The amount is set from the new
  `payment_swap_amt` field of `AddAssetSellOrder` (populated with the
  invoice amount by `SendPayment`), forwarded to the counterparty in
  the RFQ sell request and exposed to external portfolio pilots as
  `payment_swap_amount`. Zero means unset everywhere and the existing
  fields are unchanged.

* [PR#2383](https://github.com/lightninglabs/taproot-assets/pull/2383)
  adds a `sign_anchor_inputs` flag to `PublishAndLogTransfer`. With the
  flag set, tapd signs and finalizes the anchor inputs of the transfer
  that spend anchor outputs it owns, so a caller that funds the anchor
  transaction itself only signs its own inputs. Every other input must
  already be finalized.

* [PR#2386](https://github.com/lightninglabs/taproot-assets/pull/2386)
  adds an `input_proof_files` field to `PublishAndLogTransfer`. A caller
  spending an input whose last transitions tapd never saw supplies the
  input's proof file with the transfer. tapd verifies it with the transfer
  and stores it in its proof archive, replacing any older copy, so the
  transfer confirms without the proof being imported into the wallet or the
  universe.

* [PR#2354](https://github.com/lightninglabs/taproot-assets/pull/2354)
  adds the `rfq_id` of the quote request to the `BuyRequest` and
  `SellRequest` messages of `portfoliopilotrpc`.

* [PR#2354](https://github.com/lightninglabs/taproot-assets/pull/2354)
  corrects the documentation of the `min_timestamp` and `max_timestamp`
  fields of `ForwardingHistory` in `rfqrpc`. They bound the time a forward
  opened.

* [PR#2354](https://github.com/lightninglabs/taproot-assets/pull/2354)
  adds an optional `asset_rate_limit` to `SendPayment` in
  `tapchannelrpc`, a rate ceiling in asset units per BTC. It is
  forwarded as the rate limit of each sell order negotiated to pay an
  invoice. A request that combines it with `rfq_id`, a keysend payment
  or first-hop custom records is rejected.

* [PR#2402](https://github.com/lightninglabs/taproot-assets/pull/2402)
  `AssetKey` gains `asset_id` and `asset_id_str`, and leaf keys in
  responses carry the asset ID. A query whose key omits the asset ID
  names a leaf only if it's the only leaf at the outpoint and script key.
  `InfoResponse`, `AssetLeafKeysRequest` and `SyncDeltaRequest` gain a
  `tree_version` field. Proof query and insert responses name the
  universe that holds the proof. Proof queries, inserts and leaf
  deletions that name an asset's ID universe refuse a key or proof of
  another asset. `DeleteAssetLeaf` resolves a grouped asset's ID universe
  to its group universe, and refuses a key without an asset ID that
  matches several leaves.

* [PR#2403](https://github.com/lightninglabs/taproot-assets/pull/2403)
  makes `PublishAndLogTransfer` safe to retry. Submissions are serialized
  per anchor txid and replays look up the recorded transfer before
  revalidating or re-signing inputs that may already be spent. The chain
  porter now records a durable `broadcast_at` timestamp upon publication,
  periodically retries unbroadcast pending transfers with per-transfer
  exponential backoff without waiting for a restart, and continues to
  republish unconfirmed pending anchors on daemon startup. Replays
  guarantee that live self-published anchors are broadcast, honor the
  original transfer's `skip_anchor_tx_broadcast` setting and metadata, and
  return an error for transfers abandoned or superseded by the re-org
  watcher.

* `AddInvoice`, for an amount given in satoshis, and `DecodeAssetPayReq`
  now convert the amount to asset units at the rate of the portfolio
  pilot's `QueryAssetRates`, instead of querying the price oracle
  directly. With an external pilot both calls now use the pilot's rate,
  and no longer require a price oracle. The `AddInvoice` query carries
  the intent `INTENT_RECV_PAYMENT_HINT`, instead of `INTENT_PAY_INVOICE`,
  and the peer, which the built-in pilot forwards to the oracle only with
  `priceoraclesendpeerid`. External pilots now receive these queries with
  no `expiry_timestamp` or `asset_rate_hint`, where before they only saw
  the negotiator's queries, which set an expiry. A pilot that requires an
  expiry fails both calls.

## tapcli Updates

## Config Changes

- The new [`--backup.filepath`
  flag](https://github.com/lightninglabs/taproot-assets/pull/2277) sets the
  location of the encrypted asset wallet backup file (default: `assets.backup` in the network data
  directory) and `--backup.disable` turns the file off.

- The new `--universe.no-delta-sync` flag forces the federation syncer
  to always use full enumeration sync, serving as a kill switch for
  the cursor-based delta sync mechanism.

- The new `--universe.sync-audit-interval` flag controls how long the
  federation syncer will rely on cursor-based delta sync against a
  server before forcing a full enumeration sync as an audit (default:
  24h).

- The `--disable-anchoring-watcher` flag is removed along with the
  legacy proof watcher it fell back to: every chain-dependent path now
  runs through the anchoring watcher only. A configuration file that
  still carries the flag is refused at startup as an unknown option;
  delete the line before upgrading.

- [PR#2287](https://github.com/lightninglabs/taproot-assets/pull/2287)
  validates `--reorgsafedepth` at startup. It must be at least
  one and at most 144, the chain notifier's maximum confirmation
  depth, since the depth doubles as every anchoring's confirmation
  threshold. A larger value previously passed startup and then failed
  every registration after its transaction had already broadcast.
  Nodes configured above 144 will refuse to start; lower the value
  before upgrading.

- [The new `--universe.tls.*`
  flags](https://github.com/lightninglabs/taproot-assets/pull/2355)
  configure TLS for connections to universe servers, proof couriers and
  auth mailboxes. `--universe.tls.pin=host=path` trusts only the
  certificate at `path` for `host`, `--universe.tls.insecurehost=host`
  disables certificate verification for `host`, and
  `--universe.tls.insecure` disables it for all hosts. Each of the first
  two can be given multiple times.

## Code Health

## Breaking Changes

* [PR#2259](https://github.com/lightninglabs/taproot-assets/pull/2259)
  changes the exported Go API of `tapgarden`; RPC and database
  interfaces are unaffected. The `Planter` interface is removed, and
  configuration structs that previously held a `tapgarden.Planter`
  (the `AssetMinter` fields in `tapconfig` and `monitoring`) now hold
  the concrete `*tapgarden.ChainPlanter`. `FundBatch` returns
  `*VerboseBatch` directly instead of the former `FundBatchResp`
  wrapper, and `PendingAssetGroup`'s embedded `asset.GroupKeyRequest`
  and `asset.GroupVirtualTx` are now the named fields `KeyRequest`
  and `VirtualTx`.

* The `--disable-anchoring-watcher` flag is removed. The supply-commit
  state machine loses its finalize state: rows persisted in that state
  by an earlier release load as the broadcast state, whose resume path
  re-derives what it needs from the durable record, so no migration is
  required.

* The legacy proof watcher is deleted from the exported Go API:
  `proof.Watcher` and `proof.UpdateCallback`, `tapreorg.LegacyWatcher`
  with `LegacyConfig` and `NewLegacyWatcher`, the
  `tapconfig.Config.ReOrgWatcher` field, and `tapgarden.MockProofWatcher`
  are gone.

* [Connections to universe servers, proof couriers and auth
  mailboxes](https://github.com/lightninglabs/taproot-assets/pull/2355)
  verify the server certificate against the system roots by default.
  A server with a self-signed certificate requires a
  `--universe.tls.pin` or `--universe.tls.insecurehost` entry on the
  connecting node. `NewAddr` logs a warning when the host of the
  proof courier has a pin or a verification exception on the node. In
  the exported Go API, `rfq.TLSConfig` is replaced by `taptls.Policy`,
  which the universe, courier, mailbox, price oracle and portfolio
  pilot dial functions take as a parameter. `authmailbox.ClientConfig`
  replaces `Insecure`, `SkipTlsVerify` and `TLSPathServer` with `TLS`,
  and `tapcustody.Config` replaces `MboxInsecure` with `MboxTLS`.

* [Universe leaves are keyed by asset
  ID](https://github.com/lightninglabs/taproot-assets/issues/2381).
  Every issuance and transfer universe keys a leaf by its outpoint, script
  key and asset ID, so grouped assets at one outpoint and script key have
  separate leaves. A grouped asset's proofs are held only by its group
  universe: an insert or query that names the asset's ID universe is
  answered from the group universe. The universe server reports tree
  version 1 in `Info` and refuses `AssetLeafKeys` and `SyncDelta`
  requests that don't set `tree_version` to 1. Nodes only sync with
  universe servers that report tree version 1. Older nodes can still send
  and receive proofs of assets they already hold through a v0.9.0 proof
  courier, but can't sync with a v0.9.0 universe server. In particular,
  they can't look up an asset they haven't seen before, so creating an
  address for it or funding an asset channel with it fails until they
  upgrade.

* `rfq.EstimateAssetUnits` becomes a method of `rfq.Manager` that queries
  the portfolio pilot, and the `tapconfig.Config` fields `PriceOracle`
  and `PriceOracleSendPeerID` are removed. `rfq.NewManager` creates the
  built-in pilot when no external pilot is configured.

## Performance Improvements

## Deprecations

* The price oracle settings `experimental.rfq.priceoracleaddress`,
  `priceoraclemacaroonpath`, `priceoracledisablenodeid`,
  `priceoraclesendpeerid`, `mockoracleassetsperbtc` and
  `mockoraclesatsperasset` are deprecated, and tapd logs a warning at
  startup when a price oracle other than the mock is configured. They
  still work, and the built-in portfolio pilot still needs an oracle, but
  in a future release tapd will price RFQ trades only through a portfolio
  pilot. Operators should consider running one; see the [portfolio pilot
  guide](../portfolio_pilot.md).

# Technical and Architectural Updates

## BIP/bLIP Spec Updates

## Testing

* [PR#2177](https://github.com/lightninglabs/taproot-assets/pull/2177)
  adds an integration test that force closes an asset channel right after
  the funding transaction confirms, before any commitment update, and
  asserts the swept assets remain spendable.

## Database

* [Migrations 74 and
  75](https://github.com/lightninglabs/taproot-assets/issues/2381)
  key universe leaves by asset ID. Migration 74 identifies a universe leaf
  row by its namespace and tree key. Migration 75 rebuilds every issuance
  and transfer universe tree with asset ID leaf keys, merges each grouped
  asset's asset ID universe into its group universe, and rebuilds both
  multiverse trees. It runs once at startup, and takes longer on large
  universe servers.

* [PR#2287](https://github.com/lightninglabs/taproot-assets/pull/2287)
  adds database migration 69, an opaque per-site match key and a
  unique partial index on the anchoring registry. This lets subsystems recover
  their anchorings by transaction identity across every phase without
  scanning the registry history. Existing rows retain a null key and
  remain valid; no backfill or operator action is required.

* [PR#2287](https://github.com/lightninglabs/taproot-assets/pull/2287)
  adds database migration 70, an `abandoned` column on
  `asset_transfers` recording that a transfer was superseded because
  a buried foreign transaction claimed its inputs, as opposed to
  losing a race against a rival local form. Only the latter is
  revivable when the winning transfer is itself abandoned. The two
  were previously indistinguishable, so abandoning one transfer could
  revive a permanently dead sibling that shared an input, which was
  then resumed at startup and rebroadcast an anchor that can never
  confirm. Existing rows default to `false`; no backfill or operator
  action is required.

* [PR#2315](https://github.com/lightninglabs/taproot-assets/pull/2315)
  updates the SQLite driver to v1.59.0, embedding SQLite 3.53.4, which
  fixes the WAL-reset data-corruption bug affecting SQLite versions
  through 3.51.2 when concurrent connections write and checkpoint a
  WAL-mode database, and updates the PostgreSQL driver to v5.11.0,
  bringing in its security hardening and correctness fixes. No migration
  or operator action is required.

* [PR#2403](https://github.com/lightninglabs/taproot-assets/pull/2403)
  adds database migration 76, a nullable `broadcast_at` column on
  `asset_transfers` recording the first time a transfer's anchor
  transaction was published to the network. Existing rows default to
  `NULL`; already-confirmed transfers are never re-broadcast, and any
  pending self-published transfer is idempotently re-broadcast and stamped
  on the next pass. No backfill or operator action is required.

## Code Health

* [PR#2190](https://github.com/lightninglabs/taproot-assets/pull/2190)
  splits out various components of the monolithic tapgarden package
  into their own more focused packages, e.g. tapnode, tapreorg, and
  tapcustody.

* [PR#2247](https://github.com/lightninglabs/taproot-assets/pull/2247)
  simplifies the internals of the minting state machine.

* [PR#2259](https://github.com/lightninglabs/taproot-assets/pull/2259)
  routes supply-commit participation and universe publication
  through new `GenesisTxAugmenter` and `MintProofPublisher`
  interfaces so the two concerns evolve independently of the minting
  state machine. The group-verifier generators similarly move out of
  `tapgarden` into `tapnode`, alongside the rest of the
  proof-verifier code.

* [The new `taptls`
  package](https://github.com/lightninglabs/taproot-assets/pull/2355)
  builds the transport credentials of all outbound gRPC connections to
  universe servers, proof couriers, auth mailboxes, price oracles and
  portfolio pilots. The gosec G402 check is enabled.

* [PR#2387](https://github.com/lightninglabs/taproot-assets/pull/2387)
  moves the validation and commit sequence of `CommitVirtualPsbts` into
  `tapsend`, and the assembly of confirmed proof files into `proof`, so
  that an application embedding these packages seals transfers with the
  code tapd runs. Virtual transaction signers take an
  `asset.SignDescriptor`, and `asset`, `tapscript`, `tapsend` and
  `address` no longer import `lndclient` directly. The new
  `make build-wasm` target and CI job compile the core packages for
  js/wasm.

* [PR#2394](https://github.com/lightninglabs/taproot-assets/pull/2394)
  exports `proof.EncryptSendFragment` and `proof.DecryptSendFragment`,
  so that an application embedding these packages reads and writes the
  auth mailbox messages of V2 address sends with the code tapd runs.
  `DecryptSendFragment` takes the shared key derivation as a function
  and needs no lnd signer. The message format is unchanged.

* [PR#2354](https://github.com/lightninglabs/taproot-assets/pull/2354)
  makes the `rfq` package export `CheckConstraints`, `RejectForStatus`,
  `MarshalPortfolioQuoteRespStatus` and `MarshalPortfolioRejectErr`,
  and the `rpcutils` package export `UnmarshalPortfolioBuyConstraints`
  and `UnmarshalPortfolioSellConstraints`. These derive the limit-order
  constraints of a `portfoliopilotrpc` buy or sell request, run the
  constraint checks of the internal portfolio pilot, and map the
  result to a `portfoliopilotrpc` quote status or reject error.

## Tooling and Documentation

* [PR#2354](https://github.com/lightninglabs/taproot-assets/pull/2354)
  rewrites the portfolio pilot guide as a user guide with a safety
  section. The example portfolio pilot prices a single configured asset
  from a reference price, ignores peer rate hints, rejects requests while
  the reference price is stale, checks peer quotes against the reference
  price, and serves TLS with a persisted certificate and macaroon
  authentication. It degrades trading on a negative trade edge or an
  inventory floor, read from tapd and lnd, and halts it on an exposure
  limit, a price jump, repeated out-of-tolerance peer quotes, a larger
  negative trade edge, or a halt file.

# Contributors (Alphabetical Order)

* George Tsagkarelis
* Vandit Singh
