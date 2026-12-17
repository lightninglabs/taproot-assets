# Release Notes
- [Breaking Changes](#breaking-changes)
- [Deprecations](#deprecations)
- [New Features](#new-features)
    - [Functional Enhancements](#functional-enhancements)
    - [RPC Additions](#rpc-additions)
- [Improvements](#improvements)
    - [Bug Fixes](#bug-fixes)
    - [Functional Updates](#functional-updates)
    - [RPC Updates](#rpc-updates)
    - [Config Changes](#config-changes)
- [Tooling and Documentation](#tooling-and-documentation)

# Breaking Changes

- **(Universe tree version)**:
  [PR#2402](https://github.com/lightninglabs/taproot-assets/pull/2402)
  keys universe leaves by asset ID. Nodes only sync with universe
  servers on the new tree version, so older nodes can't sync with a
  v0.9.0 universe server, and can't create addresses for or fund
  channels with assets they haven't seen until they upgrade. They can
  still use a v0.9.0 proof courier. The universe trees are rebuilt on
  upgrade, which takes longer on large universe servers.

- **(Universe TLS verification)**:
  [PR#2355](https://github.com/lightninglabs/taproot-assets/pull/2355)
  verifies the certificates of universe servers, proof couriers and
  auth mailboxes against the system roots by default. A server with a
  self-signed certificate needs a `--universe.tls.pin` or
  `--universe.tls.insecurehost` entry.

# Deprecations

- The price oracle settings (`experimental.rfq.priceoracleaddress` and
  related) are deprecated, and tapd logs a warning when a price oracle
  is configured. They still work, and the built-in portfolio pilot still
  prices with the oracle, but a future release will price RFQ trades
  only through a portfolio pilot. With an external pilot the oracle is
  unused. See the [portfolio pilot guide](../portfolio_pilot.md).

# New Features

## Functional Enhancements

- [Re-org Watcher](https://github.com/lightninglabs/taproot-assets/pull/2266):
  tapd now follows transfers, receives, mints, sweeps and supply
  commitments through chain re-orgs
  ([PR#2287](https://github.com/lightninglabs/taproot-assets/pull/2287)),
  and rolls back or refreshes local state as needed. Mint universe
  publication and supply updates now wait for `--reorgsafedepth`
  confirmations (six by default, or 120 on testnet).

- [RBF Cooperative Close](https://github.com/lightninglabs/taproot-assets/pull/2321):
  asset channels support lnd's RBF cooperative close flow, so that both
  parties can bump the fee of a close. It's used with peers that signal
  the new `rbf-coop-close` feature bit.

- [Asset Wallet Backup File](https://github.com/lightninglabs/taproot-assets/pull/2277):
  tapd keeps an encrypted asset wallet backup file, `assets.backup`, up
  to date on disk. `tapcli assets backup import` restores its assets on
  a fresh node connected to an lnd restored from the same seed.

- [Universe Delta Sync](https://github.com/lightninglabs/taproot-assets/pull/2202):
  nodes that insert the proofs of all assets, as with
  `--universe.sync-all-assets`, fetch only the proofs a server added
  since their last sync, from servers that support it, and still run a
  full sync periodically. Other nodes sync only the universes they
  track, as before.

## RPC Additions

- [ListAnchorings](https://github.com/lightninglabs/taproot-assets/pull/2266):
  PR#2266 adds the `ListAnchorings` RPC, which lists what the re-org
  watcher tracks, along with a Prometheus collector for it.

# Improvements

## Bug Fixes

* [PR#2401](https://github.com/lightninglabs/taproot-assets/pull/2401)
  fixes a bug in which force closes with Bitcoin-only HTLCs in flight
  could fail to resolve.

* Fixes a bug in which settled HTLCs could be lost when an asset HTLC
  and a Bitcoin-only HTLC of a force closed channel were claimed in the
  same sweep.

* [PR#2329](https://github.com/lightninglabs/taproot-assets/pull/2329)
  fixes a bug in which some asset channel force close sweeps were never
  broadcast, which could let an HTLC claim miss its deadline.

* Fixes a bug in which the sweeps and justice transactions of other
  channels could be held up while an asset channel's force close waited
  on its proofs.

* [PR#2358](https://github.com/lightninglabs/taproot-assets/pull/2358)
  fixes a bug in which commitments with identical outputs were built
  incorrectly.

* Fixes a bug in which asset HTLCs failed on channels whose peers use
  different CSV delays.

* Fixes a bug in which a legacy cooperative close could leave our assets
  without proofs if the peer completed a close transaction from an
  earlier round of the negotiation.

* [PR#2360](https://github.com/lightninglabs/taproot-assets/pull/2360)
  fixes a bug in which asset hold invoices ignored their requested CLTV
  expiry.

* [PR#2362](https://github.com/lightninglabs/taproot-assets/pull/2362)
  fixes a bug in which asset hold invoices dropped supplied route hints.

* [PR#2406](https://github.com/lightninglabs/taproot-assets/pull/2406)
  fixes a bug in which invoice RPCs failed on HTLCs with undecodable
  custom records.

* [PR#2379](https://github.com/lightninglabs/taproot-assets/pull/2379)
  fixes a bug in which listing or subscribing to asset invoices and
  payments could wait on a universe sync for assets unknown to the node.

* [PR#2354](https://github.com/lightninglabs/taproot-assets/pull/2354)
  fixes a bug in which `AddInvoice` accepted an amount in satoshis
  without a configured price oracle.

* Fixes a couple of problems in the auth mailbox server in which
  receivers couldn't fetch large message backlogs, and a client could
  subscribe to another receiver's messages.

* [PR#2334](https://github.com/lightninglabs/taproot-assets/pull/2334)
  fixes a bug in which a sender could retry a V2 address send forever
  after the receiver had removed its message from the auth mailbox.

* [PR#2389](https://github.com/lightninglabs/taproot-assets/pull/2389)
  fixes a bug in which a V2 address send fragment naming a nonexistent
  output could crash the receiver.

* [PR#2367](https://github.com/lightninglabs/taproot-assets/pull/2367)
  fixes bugs in which a V2 address send fragment naming a block not on
  chain was accepted, and a mailbox message that couldn't be processed
  held up the rest of its batch.

* Fixes a number of bugs in which a V2 address receive could be
  completed, or its amounts recorded, based on what the sender's message
  claimed rather than what its proofs show.

* [PR#2353](https://github.com/lightninglabs/taproot-assets/pull/2353)
  fixes a bug in which custom-anchor transfers spending external assets
  couldn't be confirmed.

* Fixes a bug in which signing the anchor inputs of a transfer failed
  for inputs whose PSBT carried an empty final witness.

* [PR#2386](https://github.com/lightninglabs/taproot-assets/pull/2386)
  fixes a bug in which transfers whose input proofs came from the local
  universe couldn't be confirmed.

* [PR#2327](https://github.com/lightninglabs/taproot-assets/pull/2327)
  fixes a bug in which a relative lock time was considered satisfied
  for inputs whose proofs carry no block height.

* [PR#2190](https://github.com/lightninglabs/taproot-assets/pull/2190)
  fixes a bug that could cause minted assets to commit to the wrong
  address.

* [PR#2203](https://github.com/lightninglabs/taproot-assets/pull/2203)
  fixes a bug that could leave invalid minting batch state on disk
  after a failure. On upgrade, all but the most recent pending or
  frozen batch are cancelled.

* [PR#2247](https://github.com/lightninglabs/taproot-assets/pull/2247)
  fixes several bugs in asset minting, including one that counted
  supply updates twice. The duplicates are removed on upgrade.

* [PR#2259](https://github.com/lightninglabs/taproot-assets/pull/2259)
  fixes several deadlocks and races in the minting pipeline, and a bug
  in which a mint could complete without emitting its supply commitment
  event.

* [PR#2323](https://github.com/lightninglabs/taproot-assets/pull/2323)
  fixes a bug in which a batch minting the anchor of a version 1 asset
  group never finished if the daemon restarted before it confirmed.

* [PR#2331](https://github.com/lightninglabs/taproot-assets/pull/2331)
  fixes a bug in which universe servers rejected supply commitments that
  carry burns. A server only accepts a burn of an output whose proofs it
  doesn't hold if it allows proof inserts.

* [PR#2255](https://github.com/lightninglabs/taproot-assets/pull/2255)
  fixes a bug in which universe stats counted proof insert attempts
  rather than the proofs held. The `new_proof_events` series of
  `QueryEvents` now counts newly acquired proofs.

* [PR#2340](https://github.com/lightninglabs/taproot-assets/pull/2340)
  fixes a bug in which decoding a version 1 group key reveal could
  consume the proof records that follow it.

* [PR#2387](https://github.com/lightninglabs/taproot-assets/pull/2387)
  fixes a bug in which `DecodeProof` and `VerifyProof` didn't report the
  merkle root that the anchor output of a split output commits to.

* [PR#2277](https://github.com/lightninglabs/taproot-assets/pull/2277)
  fixes bugs in which importing an asset backup into a node whose
  database was wiped skipped every asset, and assets received on V2
  addresses weren't spendable after a restore.

* [PR#2298](https://github.com/lightninglabs/taproot-assets/pull/2298)
  fixes a bug in which restoring a backup onto a fresh node skipped
  assets minted into an existing group.

* [PR#2388](https://github.com/lightninglabs/taproot-assets/pull/2388)
  fixes a bug in which a backup import rejected assets with a time
  locked input in their history.

* [PR#2355](https://github.com/lightninglabs/taproot-assets/pull/2355)
  fixes Let's Encrypt mode (`--letsencryptdomain`). Certificates are now
  stored in `--letsencryptdir`. Those an earlier release stored elsewhere
  aren't read, so tapd obtains a new certificate on its first start
  unless they're moved there.

* [PR#2315](https://github.com/lightninglabs/taproot-assets/pull/2315)
  updates the SQLite driver, which fixes a SQLite bug that could corrupt
  a database under concurrent writes, and the PostgreSQL driver.

* Fixes a bug in which tapd running inside litd didn't retry transient
  Postgres conflicts.

* Fixes a bug in which calls to tapd running inside litd could fail with
  an internal error while tapd was still starting.

## Functional Updates

- [PR#2278](https://github.com/lightninglabs/taproot-assets/pull/2278)
  derives the initial commitment of an asset channel from the negotiated
  channel configs, as peers running tapd v0.8.9 in litd v0.17.12 do, and
  advertises the new `negotiated-chan-cfg` feature bit.

- [PR#2354](https://github.com/lightninglabs/taproot-assets/pull/2354)
  checks a quote that a peer accepts against the constraints of the
  original request.

- [PR#2370](https://github.com/lightninglabs/taproot-assets/pull/2370)
  disables MPTCP listeners by default in standalone tapd.

- [PR#2398](https://github.com/lightninglabs/taproot-assets/pull/2398)
  adds a number of hardening checks to price oracle rates. The same
  checks now apply to portfolio pilot rates.

- Adds a number of hardening checks against crashes and excessive memory
  use caused by data from channel peers, universe servers, auth mailbox
  clients and V2 address senders.

- [PR#2412](https://github.com/lightninglabs/taproot-assets/pull/2412)
  bounds how much proof data a single universe delta sync run holds in
  memory.

- `AddInvoice` and `DecodeAssetPayReq` now convert amounts in satoshis
  to asset units through the portfolio pilot. With an external pilot
  they use the same rates as RFQ, and no price oracle is needed. The
  `AddInvoice` query carries the intent `INTENT_RECV_PAYMENT_HINT`
  rather than `INTENT_PAY_INVOICE`, and the peer, which the built-in
  pilot forwards to the oracle only with `priceoraclesendpeerid`. These
  queries carry no `expiry_timestamp` or `asset_rate_hint`, so an
  external pilot that requires an expiry fails both calls.

- [PR#2403](https://github.com/lightninglabs/taproot-assets/pull/2403)
  periodically retries the broadcast of pending transfers, rather than
  only on restart.

## RPC Updates

- [PR#2354](https://github.com/lightninglabs/taproot-assets/pull/2354)
  adds an optional `asset_rate_limit` to `SendPayment`.

- An `asset_rate_limit` with a scale above 18 is now refused, since peers
  drop quotes with such rates.

- [PR#2375](https://github.com/lightninglabs/taproot-assets/pull/2375)
  tells price oracles the amount that is actually swapped, apart from
  the routing fee budget, in the new `payment_asset_swap_amount` field.

- [PR#2383](https://github.com/lightninglabs/taproot-assets/pull/2383)
  adds a `sign_anchor_inputs` flag to `PublishAndLogTransfer`, which
  signs the anchor inputs tapd owns.

- [PR#2386](https://github.com/lightninglabs/taproot-assets/pull/2386)
  adds an `input_proof_files` field to `PublishAndLogTransfer`, which
  takes the proof files of inputs tapd hasn't seen.

- [PR#2287](https://github.com/lightninglabs/taproot-assets/pull/2287)
  makes `RegisterTransfer` safe to retry.

- [PR#2403](https://github.com/lightninglabs/taproot-assets/pull/2403)
  makes `PublishAndLogTransfer` safe to retry.

- [PR#2402](https://github.com/lightninglabs/taproot-assets/pull/2402)
  adds the asset ID to universe leaf keys, and a `tree_version` field to
  the universe `Info`, `AssetLeafKeys` and `SyncDelta` RPCs.

- PSBTs and virtual PSBTs passed to RPCs are parsed strictly, following
  btcd's psbt package: bytes after the packet are refused, and the
  base64 `signed_group_virtual_psbts` of `SealBatch` may not contain line
  breaks.

## Config Changes

- [PR#2277](https://github.com/lightninglabs/taproot-assets/pull/2277)
  adds `--backup.filepath`, which sets the location of the asset wallet
  backup file, and `--backup.disable`, which turns it off.

- [PR#2202](https://github.com/lightninglabs/taproot-assets/pull/2202)
  adds `--universe.no-delta-sync`, which turns delta sync off, and
  `--universe.sync-audit-interval`, which sets how often a full sync
  still runs.

- [PR#2355](https://github.com/lightninglabs/taproot-assets/pull/2355)
  adds the `--universe.tls.*` flags, which pin or skip the verification
  of the certificates of universe servers, proof couriers and auth
  mailboxes.

- [PR#2203](https://github.com/lightninglabs/taproot-assets/pull/2203)
  adds `--repair.cancel-duplicate-batches`, which cancels all but the
  most recent pending or frozen minting batch.

# Tooling and Documentation

- tapd builds against `lnd` v0.22 and `btcd` v0.28, with Go 1.27.5.

- [PR#2354](https://github.com/lightninglabs/taproot-assets/pull/2354)
  rewrites the portfolio pilot guide as a user guide with a safety
  section, and hardens the example portfolio pilot.

- [PR#2277](https://github.com/lightninglabs/taproot-assets/pull/2277)
  adds `docs/backup-file.md`, documenting the asset wallet backup file.
