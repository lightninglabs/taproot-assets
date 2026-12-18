# Asset Ignore List Architecture

Taproot Assets keeps an issuer's declaration that a specific asset outpoint is
invalid out of band of the asset's own proof, on the supply commitment chain
anchored in Bitcoin. This document describes the components that produce,
commit, transport, and enforce those declarations: the ignore tuple and its
signature, the delegation key that authorizes it, the ignore sub-tree and the
root supply commitment, the Universe sync path that carries it to other nodes,
and the `proof.IgnoreChecker` that turns it into a verification failure.

It reflects the code at `dd8479bc1`. The document describes how the
mechanism is wired in the daemon: the entry points are
`Manager.IgnoreAssetOutPoint` in `universe/supplycommit/manager.go` and the
`tapcli universe supplycommit` commands in `cmd/commands/universe.go`. For
the generic
supply commitment state machine see
[universe/supplycommit/README.md](../universe/supplycommit/README.md), and for
the verification side
[universe/supplyverifier/README.md](../universe/supplyverifier/README.md).

## Conceptual model

An ignore entry names one asset point (anchor outpoint, asset ID, script key),
its amount, and the block height at which the entry was made. The issuer signs
the entry with the asset group's delegation key. Signed entries are leaves in a
merkle-sum sub-tree; that sub-tree's root is a leaf in the asset group's root
supply tree; the root supply tree's hash is committed into a Taproot output
spent and recreated by every subsequent supply commitment transaction.

Enforcement happens at proof verification: `proof.VerifierCtx.IgnoreChecker`
is consulted with each verified asset point, and a match fails the proof. The
checker's state is local, populated on demand from the node's own supply
sub-tree. A node learns of a new ignore entry when it verifies a newer supply
commitment, either as the issuer (it created the commitment) or as a verifier
(its supply verifier state machine pulled the commitment after observing the
previous commitment output spent on chain).

The ignore sub-tree also has a sum: the sum of all ignored amounts. The
outstanding supply reported by a supply commitment is the mint sub-tree sum
minus the burn sub-tree sum minus the ignore sub-tree sum
(`supplycommit.CalcTotalOutstandingSupply`).

## Components

```mermaid
flowchart TB
    subgraph API["rpcserver (rpcserver.go)"]
        api1["IgnoreAssetOutPoint"]
        api2["UpdateSupplyCommit"]
        api3["FetchSupplyCommit / FetchSupplyLeaves"]
        api4["InsertSupplyCommit"]
    end

    subgraph Issuer["universe/supplycommit"]
        m1["Manager.IgnoreAssetOutPoint"]
        m2["Manager state machines<br/>one per asset group"]
        m3["SupplySite<br/>finalize, push effect"]
        m4["GenesisAugmenter<br/>derives delegation key"]
    end

    subgraph Data["universe + tapdb"]
        d1["universe.IgnoreTuple /<br/>SignedIgnoreTuple"]
        d2["tapdb.addTuplesInternal<br/>ignore sub-tree"]
        d3["applySupplyUpdatesInternal<br/>root supply tree"]
        d4["supply_commitments tables"]
    end

    subgraph Verifier["universe/supplyverifier"]
        v1["Verifier.VerifyCommit"]
        v2["Verifier state machine<br/>WatchOutputs, SyncVerify"]
    end

    subgraph Proof["proof + tapdb"]
        p1["proof.VerifierCtx.IgnoreChecker"]
        p2["tapdb.CachingIgnoreChecker"]
    end

    api1 --> m1
    api2 --> m2
    m1 --> d1
    m1 -- "SendEventSync NewIgnoreEvent" --> m2
    m2 --> d3
    d3 --> d2
    d3 --> m3
    m3 -- "DispatchCommitPush" --> api4
    v1 -- "store verified" --> d3
    v2 --> v1
    v1 --> api3
    p2 --> p1
    p2 -- "FetchSupplyLeavesByType" --> d3
    p2 -- "reads durable trees" --> d3
```

| Package or type | Owns | Does not own |
| --- | --- | --- |
| `supplycommit.Manager.IgnoreAssetOutPoint` | Forming the tuple, resolving the delegation key locator, signing, synchronous enqueue of `NewIgnoreEvent` | Sub-tree update, transaction construction, on-chain publication |
| `supplycommit` state machines | Staging updates per asset group, assembling the new supply root, creating, signing and staking the commit tx | The ignore tuple's signature; the delegation key itself |
| `supplyverifier.Verifier` | Cryptographic validation of a commitment, its leaves and the chain of spends | Accepting an unverified commitment; reading mempool data |
| `tapdb.CachingIgnoreChecker` | Cached positive and negative ignore lookups; the height watermark per group | Durable ignore state; it reads it from `SupplyTreeStore` on a cache miss |
| `proof.VerifierCtx` | Carrying the optional `IgnoreChecker` into every verification helper | Deciding when to check; each verifier entry point calls it explicitly |
| `tapchannel` aux components | Calling proof verification with the checker attached | Ignore policy of its own: no channel component signs or publishes ignores |

## The ignore tuple and its signature

`universe.IgnoreTuple` embeds `asset.PrevID` (outpoint, asset ID, serialized
script key), an `Amount`, and a `BlockHeight`. Its `Digest` is the SHA-256 of
its TLV encoding (`IgnoreTuple.Record`, 8 + 36 + 32 + 33 + 4 bytes).
`SignedIgnoreTuple` carries the tuple as TLV type 0 and the signature as TLV
type 2.

`IgnoreTuple.GenSignedIgnore` asks the configured `lndclient.SignerClient` to
sign the digest with `lndclient.SignSchnorr` under the delegation key locator.
`tapd` holds no secret key material: it stores the key locator (family and
index) and `lnd` derives and signs with the key, the same arrangement as for
script keys and anchor internal keys.

The leaf in the ignore sub-tree is `SignedIgnoreTuple.UniverseLeafNode`: value
bytes are the full signed tuple, sum is `IgnoreTuple.Amount`. Its key is
`IgnoreTuple.Val.Hash()`, that is, the `asset.PrevID` hash, so the leaf identity
is the ignored asset point and the same asset point cannot be ignored twice as
two distinct leaves.

## Who can sign, and where the key comes from

The signing key is the **delegation key**, an ordinary key in the
`TaprootAssetsKeyFamily` (212) of the `lnd` wallet. It is created once, at
minting time, and is bound to the asset group through two artifacts: the
genesis metadata and the pre-commitment output.

```mermaid
sequenceDiagram
    autonumber
    participant M as RPCServer.MintAsset
    participant P as tapgarden ChainPlanter
    participant A as GenesisAugmenter.PrepareSeedling
    participant K as LndRpcKeyRing
    participant DB as tapdb
    M->>P: Seedling with SupplyCommitments
    P->>A: PrepareSeedling
    alt group anchor in same batch
        A->>A: reuse anchor.DelegationKey
    else existing group re-issue
        A->>DB: SupplyPreCommitStore.FetchDelegationKey
    else brand-new group
        A->>K: DeriveNextKey(TaprootAssetsKeyFamily)
        K-->>A: keychain.KeyDescriptor
    end
    A-->>P: req.DelegationKey set
    P->>P: Meta.UniverseCommitments = true,<br/>Meta.DelegationKey = pubkey
    P->>DB: upsertDelegationKey into internal_keys
    P->>DB: genesis tx carries PreCommitTxOut(delegationKey)
```

1. **Selection.** `GenesisAugmenter.PrepareSeedling` reuses the delegation key
   of a batch's group anchor seedling or of the existing group, and derives a
   fresh key with `KeyRing.DeriveNextKey(ctx, asset.TaprootAssetsKeyFamily)`
   for a new group (`universe/supplycommit/genesis_augmenter.go:178`).
   `validateDelegationKey` requires every seedling in the batch to share the
   one key and requires `SupplyCommitments` seedlings to have one.
2. **Metadata binding.** `tapgarden/planter.go:3145` copies the flag and the
   public key into the seedling's `proof.MetaReveal`. `MetaReveal.Validate`
   rejects a reveal with `UniverseCommitments` but no `DelegationKey`
   (`proof/meta.go:259`), and `MetaReveal.MetaHash` commits the TLV encoding
   into the genesis, so the key is authenticated by the asset ID. The TLV types
   are universe commitments 7, canonical universes 9, delegation key 11
   (`proof/records.go`).
3. **Pre-commitment output.** The anchor transaction carries an extra output
   whose script pays to `PreCommitTxOut(delegationKey)`, a key-path-only
   Taproot output for the delegation key with value `DummyAmtSats` (1000 sats,
   `tapsend/send.go:41`). Every later supply commitment spending that output
   proves control of the delegation key.
4. **Locator storage.** `tapdb` records the descriptor in `internal_keys`
   (`upsertDelegationKey`, `tapdb/asset_minting.go:341`) and also in the
   `mint_supply_pre_commits` table. Only the locator and the public key are
   stored; the secret stays in `lnd`.

Who can ignore is therefore fixed by key custody. `Manager.IgnoreAssetOutPoint`
reads the delegation public key from the asset metadata and asks
`AssetLookup.FetchInternalKeyLocator`. A node that does not own the private key
has no locator row and receives the error `delegation key locator not found;
only delegation key owners can ignore asset outpoints for this asset group`
(`universe/supplycommit/manager.go:408`). The integration test asserts the
same refusal from a second node (`itest/supply_commit_test.go:462`).

Verifiers do the matching check without holding the key: `verifyIgnoreLeaf`
recomputes the tuple digest and calls `Lnd.Signer.VerifyMessage` with
`lndclient.VerifySchnorr()` against the delegation public key from metadata,
then checks that the tuple's asset ID belongs to the commitment's asset group
(`universe/supplyverifier/verifier.go:563`).

The delegation key also gates mint and burn events. `GenesisAugmenter.
OnBatchConfirmed` sends mint events only for assets where
`DelegationKeyChecker.HasDelegationKey` is true, and
`ChainPorter.sendBurnSupplyCommitEvents` filters burns the same way.

## API surface

Ignore entries are managed through the Universe RPC service
(`taprpc/universerpc/universe.proto`):

| RPC | Request | Response | Macaroon permission |
| --- | --- | --- | --- |
| `IgnoreAssetOutPoint` | `asset_out_point` (anchor outpoint, asset id, script key), `amount` | `leaf_key`, `leaf` (Merkle sum node) | `universe:write` |
| `UpdateSupplyCommit` | `group_key` | empty | `universe:write` |
| `FetchSupplyCommit` | `group_key` plus one locator: commit outpoint, spent outpoint, `very_first`, `latest` | chain data, three sub-tree roots, leaves, `total_outstanding_supply` | `universe:read` |
| `FetchSupplyLeaves` | `group_key`, height range, optional leaf keys per type | leaves and inclusion proofs | `universe:read` |
| `InsertSupplyCommit` | chain data, spent outpoint, leaves per type | empty | `universe:write` |

The per-RPC permissions are in `taprpc/perms.go:290`. `FetchSupplyCommit` and
`FetchSupplyLeaves` are also whitelisted for public read access and
`InsertSupplyCommit` for public write access when
`--universe.public-access` grants it (`taprpc/perms.go:437`, `448`).
`IgnoreAssetOutPoint` and `UpdateSupplyCommit` are never public.

The CLI mirrors the RPCs under `tapcli universe supplycommit`
(`cmd/commands/universe.go:1567`): `ignore`, `update`, `fetch`, `supplyleaves`.

## Writing an ignore entry

```mermaid
flowchart TB
    req["RPCServer.IgnoreAssetOutPoint"]
    unm["unmarshalIgnoreAssetOutPointRequest"]
    mgr["Manager.IgnoreAssetOutPoint"]
    grp["QueryAssetGroupByID<br/>group key check"]
    sup["CheckSupplyCommitSupport<br/>locallyControlled=true"]
    meta["FetchAssetMetaForAsset<br/>DelegationKey"]
    loc["FetchInternalKeyLocator"]
    sign["IgnoreTuple.GenSignedIgnore"]
    evt["SendEventSync NewIgnoreEvent"]
    chk{"locator found?"}
    crr["error: delegation key locator not found"]
    ok["leaf_key and leaf returned"]

    req --> unm --> mgr --> grp --> sup --> meta --> loc
    loc --> chk
    chk -- "no" --> crr
    chk -- "yes" --> sign --> evt --> ok
```

1. **Decode.** `unmarshalIgnoreAssetOutPointRequest` converts the RPC asset
   outpoint into `asset.AnchorPoint`, which is `asset.PrevID`.
2. **Resolve the group.** `Manager.IgnoreAssetOutPoint` looks up the asset
   group by asset ID, rejects a supplied group key that does not match, and
   rebuilds the specifier from ID plus group key.
3. **Check support.** `CheckSupplyCommitSupport` requires the metadata
   `UniverseCommitments` flag, a delegation key, and, with
   `locallyControlled=true`, a local locator.
4. **Sign.** The current chain height from `Chain.CurrentHeight` is added to
   the tuple, and `GenSignedIgnore` signs it.
5. **Stage.** `SendEventSync` delivers the `NewIgnoreEvent` to the asset
   group's state machine and waits for `SignalDone`. The machine inserts a
   pending update row through `StateLog.InsertPendingUpdate`; an identical
   update hits the dedup index and comes back as `ErrDuplicateUpdate`, which is
   signalled as success. The RPC returns `leaf_key` (the `PrevID` hash) and the
   leaf node with sum equal to `amount`. A machine in a commit state stores
   the event as a dangling update and signals done all the same.

Nothing is on chain yet at this point. The ignore exists only as a pending
supply update; `itest/supply_commit_test.go` asserts that
`FetchSupplyCommit` still fails with `commitment not found` until
`UpdateSupplyCommit` runs.

## Committing an ignore on chain

### State machine

The per-group state machine is the same for mints, burns and ignores; the
ignore list is one update type among `SupplySubTree` values (`MintTreeType`,
`BurnTreeType`, `IgnoreTreeType`). The only trigger that starts a commitment
cycle is an external `CommitTickEvent`: `UpdateSupplyCommit` calls
`Manager.StartSupplyPublishFlow`, and a restart of a machine that stopped with
updates pending sends the same event in `Manager.startAssetSM`. There is no
timer and no automatic publish after `IgnoreAssetOutPoint`.

```mermaid
stateDiagram-v2
    [*] --> DefaultState
    DefaultState --> UpdatesPendingState: NewIgnoreEvent<br/>InsertPendingUpdate
    UpdatesPendingState --> UpdatesPendingState: NewIgnoreEvent<br/>(dedup: ErrDuplicateUpdate)
    UpdatesPendingState --> CommitTreeCreateState: CommitTickEvent<br/>ApplyTreeUpdates, root rebuilt
    CommitTreeCreateState --> CommitTxCreateState: CreateTreeEvent
    CommitTxCreateState --> CommitTxSignState: CreateTxEvent<br/>PSBT built and funded
    CommitTxSignState --> CommitBroadcastState: SignTxEvent<br/>ApplyCommitTxStake
    CommitBroadcastState --> CommitBroadcastState: CommitTickEvent<br/>(not yet buried)
    CommitBroadcastState --> DefaultState: CommitTickEvent<br/>(finalized, nothing dangling)
    CommitBroadcastState --> UpdatesPendingState: CommitTickEvent<br/>(finalized, dangling updates bound)
    UpdatesPendingState --> DefaultState: CommitTickEvent<br/>(no updates to commit)
```

Updates received in the three commit states are stored as dangling updates and
bound to the next transition, so an ignore issued while a commitment is in
flight is not lost. `CommitTickEvent` in `CommitBroadcastState` is a hint:
finalization itself happens out of band in the re-org watcher's delivery
transaction.

### Commitment construction

`CommitTreeCreateState` loads the current sub-trees with
`TreeView.FetchSubTrees`, applies the batch with `ApplyTreeUpdates`, and
rewrites the root supply tree with `UpdateRootSupplyTree`. For ignore updates
`ApplyTreeUpdates` inserts each leaf at `IgnoreTuple.Val.Hash()` with the
signed tuple as value and `Amount` as sum. The root supply tree holds three
leaves, keyed by `SupplySubTree.UniverseKey()` which is `sha256` of the sub-tree
name (`ignore` for the ignore tree). Each leaf's value is the sub-tree root
hash and its sum is that sub-tree's root sum. The root of the root supply tree
is the committed `SupplyRoot`.

`CommitTxCreateState` builds the commitment output with `RootCommitTxOut`. The
output is unspendable by construction: the tapscript leaf is a
`NewNonSpendableScriptLeaf(asset.PedersenVersion, supplyRootHash)` (OP_CHECKSIG
against a NUMS point derived from the root hash), and the taproot output key is
that leaf's root tweaked with the commitment's internal key. The value is
`DummyAmtSats` (1000 sats). Inputs are every unspent pre-commitment for the
group and, when one exists, the previous commitment output; the transaction
therefore chains commitments to the mint transaction. The internal key is
reused from the previous commitment, or derived with
`KeyRing.DeriveNextTaprootAssetKey` for the first one
(`universe/supplycommit/transitions.go:613`).

### Finalization and re-org handling

`CommitTxSignState` signs the PSBT through the wallet and registers the
transition with the re-org watcher: `ApplyCommitTxStake` persists the signed
transaction and the anchoring in one registration transaction
(`universe/supplycommit/transitions.go:961`). The state rests in
`CommitBroadcastState`. `SupplySite.OnBuried` applies the transition at the
`--reorgsafedepth` burial threshold (default 6, 120 on testnet,
`tapcfg/config.go:136`): `ApplyCommitFinalize` writes the sub-tree leaves,
updates the commitment row and root, and enqueues two outbox effects, a
`supplycommit.nudge` tick for the state machine and a `supplycommit.push`.

`CommitBroadcastState` therefore does not finalize the commitment at first
confirmation. A re-organized-out commit returns to unwitnessed without any
durable tree change, and an abandoned commit returns its updates to the
pipeline through `OnAbandoned` (`itest/re-org_test.go` covers this flow).

## Syncing between clients

The ignore sub-tree does not travel through Universe proof sync.
`SimpleSyncer.partitionByProofType` sends `ProofTypeIgnore` roots to the
`Other` bucket and logs that dedicated handling exists
(`universe/syncer.go:288`). The ignore list is distributed as part of the
supply commitment.

```mermaid
sequenceDiagram
    autonumber
    participant Iss as Issuer SupplySite
    participant Push as DispatchCommitPush
    participant Uni as Universe server<br/>RPCServer.InsertSupplyCommit
    participant Ver as Peer supplyverifier Manager
    participant Chain as Bitcoin chain

    Iss->>Push: supplycommit.push effect
    Push->>Push: FetchCommitmentPushData from DB
    Push->>Push: InvalidateCache if ignore updates present
    Push->>Uni: InsertSupplyCommit (canonical + federation servers)
    Uni->>Uni: VerifyCommit (signature, root, chain anchor)
    Uni->>Uni: InsertSupplyCommit (store tree + rows)
    Chain->>Ver: spend of previous commitment output
    Ver->>Uni: FetchSupplyCommit by spent outpoint
    Ver->>Ver: VerifyCommit
    Ver->>Ver: InsertSupplyCommit
```

**Push.** `DispatchCommitPush` rebuilds the commitment, leaves and chain proof
from the database with `FetchCommitmentPushData`, clears the local ignore
checker's negative cache when the batch contains ignore updates, and calls
`SupplySyncer.PushSupplyCommitment` for every canonical universe URL from
metadata plus every federation server. The push log (`supply_syncer_push_log`)
records each successful server, so a retry only targets servers that have not
accepted the commitment yet.

**Server side.** `RPCServer.InsertSupplyCommit` hands the request to
`supplyverifier.Manager.InsertSupplyCommit`. That verifies first: an existing
commitment at the same outpoint is absorbed as a re-push, otherwise
`Verifier.VerifyCommit` must pass before `InsertSupplyCommit` stores the tree
and rows. `verifyIgnoreLeaf` is part of `verifySupplyLeaves`, which runs before
the root comparison in `verifyInitialCommit` or `verifyIncrementalCommit`.

**Pull.** A peer that does not hold the delegation key runs a supply verifier
state machine per asset group. `InitState` loads unspent pre-commitments and
the latest verified commitment; `WatchOutputsState` watches those outputs for
spends. On a spend, `SyncVerifyState` waits `DefaultSpendSyncDelay` (5 s),
pulls `FetchSupplyCommit` from the canonical universes and federation
servers, verifies with `VerifyCommit`, and stores the result. A pull that
misses because the issuer has not published yet retries up to
`DefaultMaxSyncRetries` (12) with the same delay, then re-arms at the next
confirmation of the spending transaction, up to `chainntnfs.MaxNumConfs`.
Commitments are also pushed to the verifier in the `InsertSupplyCommit` role
when the peer itself runs a public universe server.

## Enforcement

The enforcement point is the proof verifier. `proof.IgnoreChecker` has one
method, `IsIgnored(ctx, prevID AssetPoint)`, and `proof.VerifierCtx` carries
it as `lfn.Option[proof.IgnoreChecker]`. Three call sites in the verifier
consult it:

| Call site | Position in flow | Error on ignore |
| --- | --- | --- |
| `Proof.VerifyProofIntegrity` | Before any per-proof check, on the proof's own asset point | `ErrProofInvalid` |
| `filterIgnored` in `File.Verify` | Before header prefetch, to skip already-invalid proofs | filtered from prefetch set |
| `File.Verify` post-proof check | After each proof verifies, on the resulting snapshot's asset point | `ErrProofFileInvalid` |

The asset point checked is `asset.PrevID{OutPoint, ID, ScriptKey}`, the same
triple used as the ignore leaf key. Since every transition proof's output is
checked after verification, an ignored ancestor invalidates any file whose
chain passes through it.

### The caching checker

`tapdb.CachingIgnoreChecker` (`tapdb/supply_ignore_checker.go`) implements the
interface with four pieces of state:

- `ignoredAssetPoints`, an unbounded `fn.Set` of asset points known ignored.
- `nonIgnoredAssetPoints`, a negative LRU cache of asset points known not to
  be ignored, default capacity 10,000 (`DefaultNegativeLookupCacheSize`),
  settable with `--universe.supply-ignore-cache-size`.
- `groupKeyLookup`, asset ID to group key; ungrouped assets are recorded as a
  zero key and never ignored.
- `bestHeightLookup`, the highest ignore leaf block height already fetched per
  group key.

On a miss for a grouped asset, `IsIgnored` calls
`Store.FetchSupplyLeavesByType(ctx, specifier, IgnoreTreeType, bestHeight, 0)`,
adds every returned leaf's asset point to the positive set, advances the
watermark, and answers from the set. A negative answer is then cached in the
LRU until invalidated. The cache is invalidated per group key by
`InvalidateCache`, which is called from `DispatchCommitPush` when the finalized
commitment carried ignore updates. On a verifier node, a newly pulled
commitment updates the durable tree but does not call `InvalidateCache`; the
watermark makes the next lookup for that group fetch the new leaves, while a
negative cache entry for an asset point that just became ignored persists until
evicted from the LRU.

### Where the checker is wired

`tapcfg/server.go:275` constructs one `CachingIgnoreChecker` over
`SupplyTreeStore` and passes `lfn.Some(proof.IgnoreChecker)` to the Universe
archive, the custodian, the planter and cultivator, the asset wallet, the chain
porter, the RPC server's proof verification context, the funding controller,
the channel closer and the channel sweeper. The same instance is passed as
`IgnoreCheckerCache` to the supply commitment manager and push dispatcher.

## Interaction with channels

Asset channels use the same proof verifier, so ignore entries apply to them
wherever a proof is verified, and where they do not, that is a visible gap.

```mermaid
flowchart TB
    pub["Issuer publishes ignore commitment"]
    op1["TxAssetInputProof<br/>p.Verify (aux_funding_controller.go:1886)"]
    op2["validateFundingProofs<br/>VerifyProofSuffix (1984)"]
    op3["verifyFundingInputProvenance<br/>inputFile.Verify (3096)"]
    op4["Custodian.StakeReceive<br/>VerifyAnnotatedProofsWithVerifier"]
    op5["RPCServer.ProofVerifierCtx<br/>VerifyProof, VerifyAssetOwnership" ]
    op6["ChainPorter.verifyVPacketsPreBroadcast<br/>verifyPacketInputProofs"]
    htlcs["AuxTrafficShaper<br/>forwarding: no check"]
    sweep["AuxSweeper / AuxChanCloser<br/>IgnoreChecker field unread"]

    pub --> op1
    pub --> op2
    pub --> op3
    pub --> op4
    pub --> op5
    pub --> op6
    pub -. "not consulted" .-> htlcs
    pub -. "not consulted" .-> sweep
```

**Funding.** `FundingController.proofVerifierCtx` attaches the checker to the
context used for peer-supplied proofs. An input proof received as
`TxAssetInputProof` is verified with `p.Verify`, and an ignored input asset
point fails the ownership check. `validateFundingProofs` verifies the funding
output suffixes with `proof.VerifyProofSuffix`, whose input files are verified
through `File.Verify`; the peer's output proof and each input proof in its
provenance are checked. `verifyFundingInputProvenance` runs `inputFile.Verify`
again on every fetched input file. A channel can therefore not be funded with
an ignored asset.

**Close and sweep.** `AuxChanCloser.FinalizeClose` imports funding output
proofs, and `AuxSweeper` imports commitment output proofs and sweeps them,
both through `importOutputProofs` and `AnchoringRegistrar.StakeReceive`. The
verification that decides those imports is the custodian's
`StakeReceiveWithGroupVerifier`, which calls
`VerifyAnnotatedProofsWithVerifier` with `Custodian.verifierCtx` and its
`IgnoreChecker`, so an ignored output cannot be materialized as a local asset.
`AuxSweeper.signSweepVpackets` signs its sweep packets with
`tapfreighter.SkipInputProofVerify()` (`tapchannel/aux_sweeper.go:403`), so the
sign step itself does not consult the checker; the imported proof's verification
already did.

**Forwarding.** `AuxTrafficShaper` has no `IgnoreChecker` and neither
`ShouldHandleTraffic` nor the HTLC interceptor consults supply state. An asset
HTLC can be forwarded across an asset channel even if the asset point at its
origin was later ignored; enforcement for such a channel rests on the proof
checks at funding and at any later proof import. This is a gap in the
implementation, not a documented policy.

**Declared but unused fields.** `AuxChanCloserCfg.IgnoreChecker`
(`tapchannel/aux_closer.go:81`) and `AuxSweeperCfg.IgnoreChecker`
(`tapchannel/aux_sweeper.go:134`) are declared and wired in `tapcfg` but not
read in their packages; the actual enforcement for both paths is the
custodian's. `tapfreighter.AssetWallet.SignVirtualPacket` does attach the
checker to `VerifyProofIntegrity`, but callers in `tapchannel`, including the
sweeper and the leaf signer, pass `SkipInputProofVerify()`.

## Known gaps

- Forwarding of asset HTLCs is not gated on ignore state; only proof
  verification is.
- `AuxChanCloserCfg.IgnoreChecker` and `AuxSweeperCfg.IgnoreChecker` are not
  consumed in their packages.
- On a verifier node, `CachingIgnoreChecker.InvalidateCache` is not called when
  a pulled commitment adds ignore leaves; negative cache entries expire by LRU
  eviction, not by commit.
- `ProofTypeIgnore` roots are handled by the `Other` bucket of
  `SimpleSyncer` with a warning, since the ignore list is carried by supply
  commitments rather than the proof universe.
- The ignore checker's positive set is unbounded memory per process; only the
  negative cache is bounded by `--universe.supply-ignore-cache-size`.
