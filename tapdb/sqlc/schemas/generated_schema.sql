CREATE INDEX addr_asset_genesis_ids ON addrs (genesis_asset_id);

CREATE INDEX addr_creation_time ON addrs (creation_time);

CREATE TABLE addr_event_outputs (
    id INTEGER PRIMARY KEY,

    -- addr_event_id is the reference to the address event this output belongs
    -- to.
    addr_event_id BIGINT NOT NULL REFERENCES addr_events(id),

    -- amount is the amount of the asset that this output represents. This might
    -- only be part of the total amount of the address that is referenced by the
    -- event.
    amount BIGINT NOT NULL,
    
    -- asset_id is the ID of the asset that this output represents.
    asset_id BLOB NOT NULL CHECK(length(asset_id) = 32),

    -- script_key_id points to the internal key that we created to serve as the
    -- script key to be able to receive this asset.
    script_key_id BIGINT NOT NULL REFERENCES script_keys(script_key_id)
);

CREATE UNIQUE INDEX addr_event_outputs_addr_event_id_asset_id_uk
    ON addr_event_outputs (addr_event_id, asset_id);

CREATE INDEX addr_event_outputs_addr_event_id_idx
    ON addr_event_outputs (addr_event_id);

CREATE TABLE addr_event_proofs (
    id INTEGER PRIMARY KEY,

    -- addr_event_id is the reference to the address event this proof belongs to.
    addr_event_id BIGINT NOT NULL REFERENCES addr_events(id),

    -- asset_proof_id is a reference to the proof associated with this asset
    -- event.
    asset_proof_id BIGINT NOT NULL REFERENCES asset_proofs(proof_id),

    -- asset_id_fk is a reference to the asset once we have taken custody of it.
    -- This will only be set once the proofs were imported successfully and the
    -- event is in the status complete.
    asset_id_fk BIGINT REFERENCES assets(asset_id)
);

CREATE UNIQUE INDEX addr_event_proofs_addr_event_id_asset_proof_id_uk
    ON addr_event_proofs (addr_event_id, asset_proof_id);

CREATE INDEX addr_event_proofs_addr_event_id_idx
    ON addr_event_proofs (addr_event_id);

CREATE TABLE addr_events (
    id INTEGER PRIMARY KEY,

    -- creation_time is the creation time of this event.
    creation_time TIMESTAMP NOT NULL,

    -- addr_id is the reference to the address this event was emitted for.
    addr_id BIGINT NOT NULL REFERENCES addrs(id),

    -- status is the status of the inbound asset.
    status SMALLINT NOT NULL CHECK (status IN (0, 1, 2, 3)),

    -- chain_txn_id is a reference to the chain transaction that has the Taproot
    -- output for this event.
    chain_txn_id BIGINT NOT NULL REFERENCES chain_txns(txn_id),

    -- chain_txn_output_index is the index of the on-chain output (of the
    -- transaction referenced by chain_txn_id) that houses the Taproot Asset
    -- commitment.
    chain_txn_output_index INTEGER NOT NULL,

    -- managed_utxo_id is a reference to the managed UTXO the internal wallet
    -- tracks with on-chain funds that belong to us.
    managed_utxo_id BIGINT NOT NULL REFERENCES managed_utxos(utxo_id),
    
    UNIQUE(addr_id, chain_txn_id, chain_txn_output_index)
);

CREATE INDEX addr_group_keys ON addrs (group_key);

CREATE INDEX addr_managed_from ON addrs (managed_from);

CREATE TABLE addrs (
    id INTEGER PRIMARY KEY,

    -- version is the version of the Taproot Asset address format.
    version SMALLINT NOT NULL,

    -- asset_version is the asset version this address supports.
    asset_version SMALLINT NOT NULL,

    -- genesis_asset_id points to the asset genesis of the asset we want to
    -- send/recv.
    genesis_asset_id BIGINT NOT NULL REFERENCES genesis_assets(gen_asset_id),

    -- group_key is the raw blob of the group key. For assets w/o a group key,
    -- this field will be NULL.
    group_key BLOB,

    -- script_key_id points to the internal key that we created to serve as the
    -- script key to be able to receive this asset.
    script_key_id BIGINT NOT NULL REFERENCES script_keys(script_key_id),

    -- taproot_key_id points to the internal key that we'll use to serve as the
    -- taproot internal key to receive this asset.
    taproot_key_id BIGINT NOT NULL REFERENCES internal_keys(key_id),

    -- tapscript_sibling is the serialized tapscript sibling preimage that
    -- should be committed to in the taproot output alongside the Taproot Asset
    -- commitment. If no sibling is present, this field will be NULL.
    tapscript_sibling BLOB,

    -- taproot_output_key is the tweaked taproot output key that assets must
    -- be sent to on chain to be received, represented as a 32-byte x-only
    -- public key.
    taproot_output_key BLOB NOT NULL UNIQUE CHECK(length(taproot_output_key) = 32),

    -- amount is the amount of asset we want to receive.
    amount BIGINT NOT NULL,  

    -- asset_type is the type of asset we want to receive. 
    asset_type SMALLINT NOT NULL,

    -- creation_time is the creation time of this asset.
    creation_time TIMESTAMP NOT NULL,

    -- managed_from is the timestamp at which the address started to be managed
    -- by the internal wallet.
    managed_from TIMESTAMP,

    -- proof_courier_addr is the address of the proof courier that will be
    -- used in distributing proofs associated with a particular tap address.
    proof_courier_addr BLOB NOT NULL
);

CREATE UNIQUE INDEX addrs_script_key_version_2_uk
    ON addrs (script_key_id, version) WHERE version = 2;

CREATE TABLE "asset_burn_transfers" (
    -- The auto-incrementing integer that identifies this burn transfer.
    burn_id INTEGER PRIMARY KEY,

    -- A reference to the primary key of the transfer that includes this burn.
    transfer_id BIGINT NOT NULL REFERENCES asset_transfers(id),

    -- A note that may contain user defined metadata.
    note TEXT,

    -- The asset id of the burnt asset.
    asset_id BLOB NOT NULL REFERENCES genesis_assets(asset_id),

    -- The group key of the group the burnt asset belonged to.
    group_key BLOB REFERENCES asset_groups(tweaked_group_key),

    -- The amount of the asset that was burned.
    amount BIGINT NOT NULL
);

CREATE TABLE asset_group_witnesses (
    witness_id INTEGER PRIMARY KEY,

    -- The witness stack can contain either a single Schnorr signature for key
    -- spends of the tweaked group key, or a more complex script witness.
    witness_stack BLOB NOT NULL,

    -- TODO(roasbeef): not needed since already in assets row?
    gen_asset_id BIGINT NOT NULL REFERENCES genesis_assets(gen_asset_id) UNIQUE,

    group_key_id BIGINT NOT NULL REFERENCES asset_groups(group_id)
);

CREATE TABLE asset_groups (
    group_id INTEGER PRIMARY KEY,

    tweaked_group_key BLOB UNIQUE NOT NULL CHECK(length(tweaked_group_key) = 33), 

    tapscript_root BLOB,

    -- TODO(roasbeef): also need to mix in output index here? to derive the
    -- genesis key?
    internal_key_id BIGINT NOT NULL REFERENCES internal_keys(key_id),

    genesis_point_id BIGINT NOT NULL REFERENCES genesis_points(genesis_id)
, version INTEGER NOT NULL DEFAULT 0, custom_subtree_root_id INTEGER
REFERENCES tapscript_roots(root_id));

CREATE INDEX asset_ids on genesis_assets(asset_id);

CREATE TABLE asset_minting_batches (
    batch_id INTEGER PRIMARY KEY REFERENCES internal_keys(key_id),

    -- TODO(roasbeef): make into proper enum table or use check to ensure
    -- proper values
    batch_state SMALLINT NOT NULL,

    minting_tx_psbt BLOB,

    change_output_index INTEGER,

    genesis_id BIGINT REFERENCES genesis_points(genesis_id),

    height_hint INTEGER NOT NULL,

    creation_time_unix TIMESTAMP NOT NULL
, tapscript_sibling BLOB, assets_output_index INTEGER, universe_commitments BOOLEAN NOT NULL DEFAULT FALSE);

CREATE UNIQUE INDEX asset_minting_batches_unique_pending_or_frozen
    ON asset_minting_batches ((1))
    WHERE batch_state IN (0, 1);

CREATE TABLE asset_proof_anchors (
    proof_id BIGINT NOT NULL REFERENCES asset_proofs(proof_id)
        ON DELETE CASCADE,
    anchor_txid BLOB NOT NULL CHECK(length(anchor_txid) = 32),

    PRIMARY KEY (proof_id, anchor_txid)
);

CREATE INDEX asset_proof_anchors_txid_idx
    ON asset_proof_anchors(anchor_txid);

CREATE TABLE asset_proofs (
    proof_id INTEGER PRIMARY KEY,

    -- We enforce that this value is unique so we can use an UPSERT to update a
    -- proof file that already exists.
    asset_id BIGINT NOT NULL REFERENCES assets(asset_id) UNIQUE,

    -- TODO(roasbef): store the merkle root separately? then can refer back to
    -- for all other files

    proof_file BLOB NOT NULL
, provenance_indexed BOOLEAN NOT NULL DEFAULT FALSE);

CREATE TABLE asset_seedlings (
    seedling_id INTEGER PRIMARY KEY,

    -- TODO(roasbeef): data redundant w/ genesis_assets?
    -- move into asset details table?
    asset_name TEXT NOT NULL,

    asset_version SMALLINT NOT NULL,

    asset_type SMALLINT NOT NULL,

    asset_supply BIGINT NOT NULL,

    asset_meta_id BIGINT NOT NULL REFERENCES assets_meta(meta_id),

    emission_enabled BOOLEAN NOT NULL,

    batch_id BIGINT NOT NULL REFERENCES asset_minting_batches(batch_id),

    group_genesis_id BIGINT REFERENCES genesis_assets(gen_asset_id),

    group_anchor_id BIGINT REFERENCES asset_seedlings(seedling_id)
, script_key_id BIGINT REFERENCES script_keys(script_key_id), group_internal_key_id BIGINT REFERENCES internal_keys(key_id), group_tapscript_root BLOB, delegation_key_id
BIGINT REFERENCES internal_keys(key_id), universe_commitments BOOLEAN NOT NULL DEFAULT FALSE);

CREATE TABLE asset_transfer_inputs (
    input_id INTEGER PRIMARY KEY,
    
    transfer_id BIGINT NOT NULL REFERENCES asset_transfers(id),
    
    anchor_point BLOB NOT NULL,
    
    asset_id BLOB NOT NULL,
    
    script_key BLOB NOT NULL,
    
    amount BIGINT NOT NULL
);

CREATE TABLE asset_transfer_outputs (
    output_id INTEGER PRIMARY KEY,
    
    transfer_id BIGINT NOT NULL REFERENCES asset_transfers(id),
    
    anchor_utxo BIGINT NOT NULL REFERENCES managed_utxos(utxo_id),
    
    script_key BIGINT NOT NULL REFERENCES script_keys(script_key_id),
    
    script_key_local BOOL NOT NULL,
    
    amount BIGINT NOT NULL,

    asset_version INTEGER NOT NULL,
    
    serialized_witnesses BLOB,
    
    split_commitment_root_hash BLOB,
    
    split_commitment_root_value BIGINT,
    
    proof_suffix BLOB,

    num_passive_assets INTEGER NOT NULL,

    output_type SMALLINT NOT NULL,

    -- proof_courier_addr is the proof courier service address associated with
    -- the output. This value will be NULL for outputs that do not require proof
    -- transfer.
    proof_courier_addr BLOB
, lock_time INTEGER, relative_lock_time INTEGER, proof_delivery_complete BOOL, position INTEGER NOT NULL DEFAULT -1, tap_address VARCHAR);

CREATE UNIQUE INDEX asset_transfer_outputs_transfer_id_position_unique
ON asset_transfer_outputs (
    transfer_id, position
);

CREATE TABLE asset_transfers (
    id INTEGER PRIMARY KEY, 

    height_hint INTEGER NOT NULL,
    
    anchor_txn_id BIGINT NOT NULL REFERENCES chain_txns(txn_id),

    transfer_time_unix TIMESTAMP NOT NULL
, label VARCHAR DEFAULT NULL, skip_anchor_tx_broadcast BOOLEAN NOT NULL DEFAULT FALSE, superseded BOOLEAN NOT NULL DEFAULT FALSE, abandoned BOOLEAN NOT NULL DEFAULT FALSE, broadcast_at BIGINT);

CREATE TABLE asset_witnesses (
    witness_id INTEGER PRIMARY KEY,

    asset_id BIGINT NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,

    prev_out_point BLOB NOT NULL,

    prev_asset_id BLOB NOT NULL,

    prev_script_key BLOB NOT NULL,

    -- The witness stack can be NULL for genesis assets where (for now) they
    -- have no witnesses, but we use this to be able to detect them as such.
    witness_stack BLOB,

    split_commitment_proof BLOB
, witness_index INTEGER NOT NULL DEFAULT -1);

CREATE UNIQUE INDEX asset_witnesses_asset_id_witness_index_unique
    ON asset_witnesses (
                asset_id, witness_index
        );

CREATE TABLE assets (
    asset_id INTEGER PRIMARY KEY,
    
    genesis_id BIGINT NOT NULL REFERENCES genesis_assets(gen_asset_id),

    version INTEGER NOT NULL,

    script_key_id BIGINT NOT NULL REFERENCES script_keys(script_key_id),

    -- TODO(roasbeef): don't need this after all?
    asset_group_witness_id BIGINT REFERENCES asset_group_witnesses(witness_id),

    -- TODO(roasbeef): make into enum?
    script_version INTEGER NOT NULL,

    -- TODO(roasbeef): add constraints?
    amount BIGINT NOT NULL,

    lock_time INTEGER,

    relative_lock_time INTEGER,

    -- TODO(roasbeef): move into new table, then 1:1 in the new table
    split_commitment_root_hash BLOB,

    split_commitment_root_value BIGINT,

    anchor_utxo_id BIGINT REFERENCES managed_utxos(utxo_id),
    
    -- A boolean that indicates that the asset was spent. This is only
    -- set for assets that were transferred in an active manner (as part of an
    -- user initiated transfer). Passive assets that are just re-anchored are
    -- updated in-place.
    spent BOOLEAN NOT NULL DEFAULT FALSE, unknown_odd_types BLOB,
    
    UNIQUE(asset_id, genesis_id, script_key_id)
);

CREATE UNIQUE INDEX assets_genesis_id_script_key_id_anchor_utxo_id_unique
    ON assets (
               genesis_id, script_key_id, anchor_utxo_id
        );

CREATE TABLE assets_meta (
    meta_id INTEGER PRIMARY KEY,

    meta_data_hash BLOB UNIQUE CHECK(length(meta_data_hash) = 32),

    -- TODO(roasbeef): also have other opque blob here for future fields?
    meta_data_blob BLOB,

    meta_data_type SMALLINT
, meta_decimal_display INTEGER, meta_universe_commitments BOOL, meta_canonical_universes BLOB
    CHECK(LENGTH(meta_canonical_universes) <= 4096), meta_delegation_key BLOB
    CHECK(LENGTH(meta_delegation_key) <= 33));

CREATE TABLE authmailbox_messages (
    -- The primary key of the message, which is an auto-incrementing integer.
    id INTEGER PRIMARY KEY,
    
    -- The claimed outpoint that this message is associated with. This must
    -- reference an existing outpoint in the tx_proof_claimed_outpoints table
    -- and must be unique, ensuring that each message is only associated with a
    -- single claimed outpoint.
    claimed_outpoint BLOB NOT NULL REFERENCES
    tx_proof_claimed_outpoints(outpoint) ON DELETE CASCADE,
    
    -- The receiver key is the receiver's public key against which the payload
    -- is encrypted.
    receiver_key BLOB NOT NULL CHECK (length(receiver_key) = 33),
    
    -- The encrypted payload of the message, which contains the sender's
    -- ephemeral public key as part of the additional data (along with the nonce
    -- used for the ECIES-HKDF-SHA256-XCHA20POLY1305 encryption).
    encrypted_payload BLOB NOT NULL,
    
    -- The timestamp when the message was created on the server. This is a unix
    -- timestamp in seconds to allow for easy querying and sorting of messages
    -- based on their arrival time, without time zone complications.
    arrival_timestamp BIGINT NOT NULL
);

CREATE UNIQUE INDEX authmailbox_messages_claimed_outpoint_idx
ON authmailbox_messages (claimed_outpoint);

CREATE TABLE aux_channel_close_info (
    -- chan_point is the funding outpoint of the channel, serialized as
    -- 32 bytes of txid followed by 4 bytes of big-endian output index.
    chan_point BLOB PRIMARY KEY CHECK (length(chan_point) = 36),

    -- info_blob is an opaque encoding of the persistedCloseInfo struct
    -- defined in the tapchannel package. The encoding/decoding lives
    -- with the consumer so that internal field changes don't require a
    -- new migration here.
    info_blob BLOB NOT NULL
);

CREATE INDEX batch_state_lookup on asset_minting_batches (batch_state);

CREATE TABLE chain_txns (
    txn_id INTEGER PRIMARY KEY,

    txid BLOB UNIQUE NOT NULL,

    chain_fees BIGINT NOT NULL,

    raw_tx BLOB NOT NULL,

    block_height INTEGER,

    block_hash BLOB,

    tx_index INTEGER
);

CREATE INDEX creation_time_idx ON addr_events(creation_time);

CREATE TABLE federation_global_sync_config (
    proof_type TEXT NOT NULL PRIMARY KEY REFERENCES proof_types(proof_type),
    allow_sync_insert BOOLEAN NOT NULL,
    allow_sync_export BOOLEAN NOT NULL
);

CREATE TABLE "federation_proof_sync_log" (
    id INTEGER PRIMARY KEY,

    status TEXT NOT NULL CHECK(
        status IN ('pending', 'complete')
    ),

    timestamp TIMESTAMP NOT NULL,

    attempt_counter BIGINT NOT NULL DEFAULT 0,

    sync_direction TEXT NOT NULL CHECK(
        sync_direction IN ('push', 'pull')
    ),

    proof_leaf_id BIGINT NOT NULL
        REFERENCES universe_leaves(id) ON DELETE CASCADE,

    universe_root_id BIGINT NOT NULL
        REFERENCES universe_roots(id) ON DELETE CASCADE,

    servers_id BIGINT NOT NULL
        REFERENCES universe_servers(id)
);

CREATE UNIQUE INDEX federation_proof_sync_log_unique_index_proof_leaf_id_servers_id
ON federation_proof_sync_log (
    sync_direction,
    proof_leaf_id,
    universe_root_id,
    servers_id
);

CREATE TABLE federation_uni_sync_config (
    -- namespace is the string representation of the universe identifier, and
    -- ensures that there are no duplicate configs.
    namespace VARCHAR NOT NULL PRIMARY KEY,

    -- This field contains the byte serialized ID of the asset to which this
    -- configuration is applicable.
    asset_id BLOB CHECK(length(asset_id) = 32) NULL,

    -- This field contains the byte serialized compressed group key public key
    -- of the asset group to which this configuration is applicable.
    group_key BLOB CHECK(LENGTH(group_key) = 33) NULL,

    -- This field is an enum representing the proof type stored in the given
    -- universe.
    allow_sync_insert BOOLEAN NOT NULL,

    -- This field is a boolean that indicates whether or not the given universe
    -- should accept remote proof export via federation sync.
    allow_sync_export BOOLEAN NOT NULL, proof_type TEXT REFERENCES proof_types(proof_type),

    -- Both the asset ID and group key cannot be null at the same time.
    CHECK (
        (asset_id IS NOT NULL AND group_key IS NULL) OR
        (asset_id IS NULL AND group_key IS NOT NULL)
    )
);

CREATE TABLE forwards (
    id INTEGER PRIMARY KEY,

    -- opened_at is the timestamp when the forward was initiated.
    opened_at TIMESTAMP NOT NULL,

    -- settled_at is the timestamp when the forward settled.
    settled_at TIMESTAMP,

    -- failed_at is the timestamp when the forward failed.
    failed_at TIMESTAMP,

    -- rfq_id is the foreign key to the RFQ policy.
    rfq_id BLOB NOT NULL CHECK (length(rfq_id) = 32)
        REFERENCES rfq_policies(rfq_id),

    -- chan_id_in is the short channel ID of the incoming channel.
    chan_id_in BIGINT NOT NULL,

    -- chan_id_out is the short channel ID of the outgoing channel.
    chan_id_out BIGINT NOT NULL,

    -- htlc_id is the HTLC ID on the incoming channel.
    htlc_id BIGINT NOT NULL,

    -- asset_amt is the asset amount involved in this swap.
    asset_amt BIGINT NOT NULL,

    -- amt_in_msat is the actual amount received on the incoming
    -- channel in millisatoshis.
    amt_in_msat BIGINT NOT NULL,

    -- amt_out_msat is the actual amount sent on the outgoing
    -- channel in millisatoshis.
    amt_out_msat BIGINT NOT NULL,

    UNIQUE(chan_id_in, htlc_id)
);

CREATE INDEX forwards_opened_at_idx
    ON forwards(opened_at);

CREATE INDEX forwards_rfq_id_idx
    ON forwards(rfq_id);

CREATE INDEX forwards_settled_at_idx
    ON forwards(settled_at);

CREATE TABLE genesis_assets (
    gen_asset_id INTEGER PRIMARY KEY,

    asset_id BLOB UNIQUE,

    asset_tag TEXT NOT NULL,

    meta_data_id BIGINT REFERENCES assets_meta(meta_id),

    output_index INTEGER NOT NULL,

    -- TODO(roasbeef): make into an enum? also add into asset_id generation?
    -- BIP PR
    asset_type SMALLINT NOT NULL,

    genesis_point_id BIGINT NOT NULL REFERENCES genesis_points(genesis_id)
);

CREATE VIEW genesis_info_view AS
    SELECT
        gen_asset_id, asset_id, asset_tag, assets_meta.meta_data_hash meta_hash,
        output_index, asset_type, genesis_points.prev_out prev_out,
        chain_txns.txid anchor_txid, block_height
    FROM genesis_assets
    -- We do a LEFT JOIN here, as not every asset has a set of
    -- metadata that matches the asset.
    LEFT JOIN assets_meta
        ON genesis_assets.meta_data_id = assets_meta.meta_id
    JOIN genesis_points
        ON genesis_assets.genesis_point_id = genesis_points.genesis_id
    LEFT JOIN chain_txns
        ON genesis_points.anchor_tx_id = chain_txns.txn_id;

CREATE TABLE genesis_points (
    genesis_id INTEGER PRIMARY KEY,

    -- TODO(roasbeef): just need the input index here instead?
    prev_out BLOB UNIQUE NOT NULL,

    anchor_tx_id BIGINT REFERENCES chain_txns(txn_id)
);

CREATE INDEX idx_mssmt_nodes_composite 
ON mssmt_nodes(namespace, key, hash_key, sum);

CREATE INDEX idx_universe_roots_composite ON universe_roots(namespace_root, proof_type, asset_id);

CREATE TABLE internal_keys (
    key_id INTEGER PRIMARY KEY,

    -- We'll always store the full 33-byte key on disk, to make sure we're
    -- retaining full information.
    raw_key BLOB NOT NULL UNIQUE CHECK(length(raw_key) = 33),

    key_family INTEGER NOT NULL,

    key_index INTEGER NOT NULL
);

CREATE VIEW key_group_info_view AS
SELECT
    groups.version, witness_id, gen_asset_id, witness_stack, tapscript_root,
    tweaked_group_key, raw_key, key_index, key_family,
    substr(tweaked_group_key, 2) AS x_only_group_key,
    tapscript_roots.root_hash AS custom_subtree_root
FROM asset_group_witnesses wit
         JOIN asset_groups groups
              ON wit.group_key_id = groups.group_id
         JOIN internal_keys keys
              ON keys.key_id = groups.internal_key_id

         -- Include the tapscript root hash for the custom subtree. Here we use
         -- a LEFT JOIN to allow for the case where a group does not have a
         -- custom subtree in which case the custom_subtree_root will be NULL.
         LEFT JOIN tapscript_roots
                   ON groups.custom_subtree_root_id = tapscript_roots.root_id
WHERE wit.gen_asset_id IN (SELECT gen_asset_id FROM genesis_info_view);

CREATE TABLE macaroons (
    id BLOB PRIMARY KEY,
    root_key BLOB NOT NULL 
);

CREATE TABLE managed_utxos (
    utxo_id INTEGER PRIMARY KEY,

    outpoint BLOB UNIQUE NOT NULL,

    -- TODO(roasbeef): need to make these INT instead then interpolate due to
    -- 64 bit issues?
    amt_sats BIGINT NOT NULL,

    internal_key_id BIGINT NOT NULL REFERENCES internal_keys(key_id),

    -- The Taproot Asset root commitment hash.
    taproot_asset_root BLOB NOT NULL CHECK(length(taproot_asset_root) = 32),

    -- The serialized tapscript sibling preimage. If this is empty then the
    -- Taproot Asset root commitment is equal to the merkle_root below.
    tapscript_sibling BLOB,

    -- The Taproot merkle root hash. If there is no tapscript sibling then this
    -- corresponds to the Taproot Asset root commitment hash.
    --
    -- TODO(roasbeef): can then reconstruct on start up to ensure matches up
    merkle_root BLOB NOT NULL CHECK(length(merkle_root) = 32),

    txn_id BIGINT NOT NULL REFERENCES chain_txns(txn_id),

    -- The identity of the application that currently has a lease on this UTXO.
    -- If NULL, then the UTXO is not currently leased. A lease means that the
    -- UTXO is being reserved/locked to be spent in an upcoming transaction and
    -- that it should not be available for coin selection through any of the
    -- wallet RPCs.
    lease_owner BLOB CHECK(length(lease_owner) = 32),

    -- The absolute expiry of the lease in seconds as a Unix timestamp. If the
    -- expiry is NULL or the timestamp is in the past, then the lease is not
    -- valid and the UTXO is available for coin selection.
    lease_expiry TIMESTAMP
, root_version SMALLINT, swept_txn_id BIGINT REFERENCES chain_txns(txn_id));

CREATE INDEX mint_anchor_uni_commitments_outpoint_idx
    ON mint_supply_pre_commits(outpoint)
    WHERE outpoint IS NOT NULL;

CREATE UNIQUE INDEX mint_anchor_uni_commitments_unique
    ON mint_supply_pre_commits (batch_id, tx_output_index);

CREATE TABLE mint_supply_pre_commits (
    id INTEGER PRIMARY KEY,

    -- The ID of the minting batch this universe commitment relates to.
    batch_id INTEGER NOT NULL REFERENCES asset_minting_batches(batch_id),

    -- The index of the mint batch anchor transaction pre-commitment output.
    tx_output_index INTEGER NOT NULL,

    -- The asset group key for this pre-commitment.
    -- Stored in canonical 32-byte x-only form as defined in BIP340
    -- (schnorr.SerializePubKey).
    group_key BLOB CHECK(length(group_key) = 32),

    -- The Taproot output internal key for the pre-commitment output.
    taproot_internal_key_id BIGINT NOT NULL REFERENCES internal_keys(key_id),

    -- The commitment that spent this pre-commitment output, if any.
    spent_by BIGINT REFERENCES supply_commitments(commit_id),

    -- The outpoint of the pre-commitment output (txid || vout).
    outpoint BLOB
);

CREATE UNIQUE INDEX mint_supply_pre_commits_unique_batch
    ON mint_supply_pre_commits (batch_id);

CREATE TABLE mssmt_nodes (
    -- hash_key is the hash key by which we reference all nodes.
    hash_key BLOB NOT NULL,
 
    -- l_hash_key is the hash key of the left child or NULL. If this is a
    -- branch then either l_hash_key or r_hash_key is not NULL.
    l_hash_key BLOB,
  
    -- r_hash_key is the hash key of the right child or NULL. If this is a
    -- branch then either l_hash_key or r_hash_key is not NULL.
    r_hash_key BLOB,
  
    -- key is the leaf key if this is a compacted leaf node.
    key BLOB,
  
    -- value is the leaf value if this is a leaf node.
    value BLOB,

    -- sum is the sum of the node.
    sum BIGINT NOT NULL,

    -- namespace allows an application to store several distinct MS-SMT nodes
    -- in the same table, partitioning them by the namespace value.
    namespace VARCHAR NOT NULL,

    -- A combination of the hash_key and the namespace comprise our primary
    -- key. Using these two in concert allows us to do things like copy trees
    -- between namespaces.
    PRIMARY KEY (hash_key, namespace)
);

CREATE INDEX mssmt_nodes_l_hash_key_idx ON mssmt_nodes (l_hash_key);

CREATE INDEX mssmt_nodes_r_hash_key_idx ON mssmt_nodes (r_hash_key);

CREATE TABLE mssmt_roots (
    -- namespace allows us to store several root hash pointers for distinct
    -- trees.
    namespace VARCHAR NOT NULL PRIMARY KEY,

    -- root_hash points to the root hash node of the MS-SMT tree.
    root_hash BLOB NOT NULL,

    FOREIGN KEY (namespace, root_hash) REFERENCES mssmt_nodes (namespace, hash_key) ON DELETE CASCADE
);

CREATE TABLE multiverse_leaves (
    id INTEGER PRIMARY KEY,

    multiverse_root_id BIGINT NOT NULL REFERENCES multiverse_roots(id),

    asset_id BLOB CHECK(length(asset_id) = 32),

    -- We use the 32 byte schnorr key here as this is what's used to derive the
    -- top-level Taproot Asset commitment key.
    group_key BLOB CHECK(LENGTH(group_key) = 32),
    
    leaf_node_key BLOB NOT NULL,

    leaf_node_namespace VARCHAR NOT NULL,

    -- Both the asset ID and group key cannot be null at the same time.
    CHECK (
        (asset_id IS NOT NULL AND group_key IS NULL) OR
        (asset_id IS NULL AND group_key IS NOT NULL)
    )
);

CREATE UNIQUE INDEX multiverse_leaves_unique ON multiverse_leaves (
    leaf_node_key, leaf_node_namespace
);

CREATE TABLE multiverse_roots (
    id INTEGER PRIMARY KEY,

    -- For the namespace root, we set the foreign key constraint evaluation to
    -- be deferred until after the database transaction ends. Otherwise, if the
    -- root of the SMT is deleted temporarily before inserting a new root, then
    -- this constraint is violated as there's no longer a root that this
    -- universe tree can point to.
    namespace_root VARCHAR UNIQUE NOT NULL REFERENCES mssmt_roots(namespace) DEFERRABLE INITIALLY DEFERRED,

    -- This field is an enum representing the proof type stored in the given
    -- universe.
    proof_type TEXT NOT NULL CHECK(proof_type IN ('issuance', 'transfer'))
);

CREATE TABLE passive_assets (
    passive_id INTEGER PRIMARY KEY,

    transfer_id BIGINT NOT NULL REFERENCES asset_transfers(id),

    asset_id BIGINT NOT NULL REFERENCES assets(asset_id),
    
    new_anchor_utxo BIGINT NOT NULL REFERENCES managed_utxos(utxo_id),

    script_key BLOB NOT NULL,

    asset_version INTEGER NOT NULL,

    new_witness_stack BLOB,

    new_proof BLOB
);

CREATE INDEX passive_assets_idx
    ON passive_assets (transfer_id);

CREATE INDEX proof_locator_hash_index
ON proof_transfer_log (proof_locator_hash);

CREATE TABLE proof_transfer_log (
    -- The type of proof transfer attempt. The transfer is either a proof
    -- delivery to the transfer counterparty or receiving a proof from the
    -- transfer counterparty. Note that the transfer counterparty is usually
    -- the proof courier service.
    transfer_type TEXT NOT NULL CHECK(transfer_type IN ('send', 'receive')),

    proof_locator_hash BLOB NOT NULL,

    time_unix TIMESTAMP NOT NULL
);

CREATE TABLE proof_types (
    proof_type TEXT PRIMARY KEY
);

CREATE TABLE reorg_anchorings (
    id INTEGER PRIMARY KEY,

    -- The owning site's stable identifier.
    site_id TEXT NOT NULL,

    -- The confirmation depth at which this site considers an outcome
    -- final (act-confirmed) for this anchoring.
    threshold INTEGER NOT NULL CHECK(threshold > 0),

    -- Site-owned opaque predicate input, versioned.
    match_version SMALLINT NOT NULL,
    match_data BLOB NOT NULL,

    -- Site-owned opaque repair/finalize payload, versioned.
    payload_version SMALLINT NOT NULL,
    payload_data BLOB NOT NULL,

    -- Best height at registration time.
    created_height INTEGER NOT NULL,

    -- The sensed phase (code + encoded evidence).
    phase_code SMALLINT NOT NULL,
    phase_evidence BLOB NOT NULL,

    -- The delivered phase (code + encoded evidence).
    delivered_code SMALLINT NOT NULL,
    delivered_evidence BLOB NOT NULL,

    -- The current witness transaction hash, set exactly when the
    -- sensed phase is witnessed or buried; surfaced through the
    -- observability listing.
    witness_txid BLOB
        CHECK(witness_txid IS NULL OR length(witness_txid) = 32),

    -- Delivery bookkeeping. Failed deliveries increment attempts and
    -- back off via next_delivery_at (unix seconds); after enough
    -- failures the anchoring is flagged stuck, which is a delivery
    -- condition, not a phase -- sensing continues regardless.
    stuck BOOLEAN NOT NULL DEFAULT FALSE,
    delivery_attempts INTEGER NOT NULL DEFAULT 0,
    last_delivery_error TEXT,
    next_delivery_at BIGINT NOT NULL DEFAULT 0,

    -- Set (unix seconds) when a terminal phase is delivered. Terminal
    -- rows are retained for observability and post-mortem audit.
    terminal_at BIGINT
, match_key BLOB);

CREATE INDEX reorg_anchorings_phase_idx
    ON reorg_anchorings(phase_code);

CREATE INDEX reorg_anchorings_site_idx
    ON reorg_anchorings(site_id);

CREATE UNIQUE INDEX reorg_anchorings_site_match_key_uk
    ON reorg_anchorings(site_id, match_key)
    WHERE match_key IS NOT NULL;

CREATE INDEX reorg_anchorings_stuck_idx
    ON reorg_anchorings(stuck) WHERE stuck = TRUE;

CREATE TABLE reorg_candidate_spends (
    id INTEGER PRIMARY KEY,

    anchoring_id BIGINT NOT NULL REFERENCES reorg_anchorings(id),

    spender_txid BLOB NOT NULL CHECK(length(spender_txid) = 32),
    raw_tx BLOB NOT NULL,

    verdict SMALLINT,

    on_chain BOOLEAN NOT NULL DEFAULT FALSE,
    block_hash BLOB CHECK(block_hash IS NULL OR length(block_hash) = 32),
    block_height INTEGER,
    tx_index INTEGER,

    -- Set when the chain notifier certified this candidate reaching
    -- the anchoring's threshold depth (a confirmation subscription
    -- registered at that depth fired). Act-tier phase derivation
    -- trusts only this certification, never depth arithmetic over a
    -- possibly-torn view. Sticky: never cleared by later re-orgs.
    act_certified BOOLEAN NOT NULL DEFAULT FALSE,

    -- Witness enrichment, captured from the confirmation event at
    -- sensing time: the header of the including block and the
    -- transaction's merkle inclusion proof. Site handlers rebuild
    -- proofs from these without any network access inside their
    -- transaction.
    block_header BLOB CHECK(
        block_header IS NULL OR length(block_header) = 80
    ),
    merkle_proof BLOB,

    -- The trigger outpoints this candidate spends, encoded as a
    -- concatenation of (txid || big-endian index) tuples.
    spent_outpoints BLOB NOT NULL
);

CREATE INDEX reorg_candidate_spends_spender_idx
    ON reorg_candidate_spends(spender_txid);

CREATE UNIQUE INDEX reorg_candidate_spends_uk
    ON reorg_candidate_spends(anchoring_id, spender_txid);

CREATE TABLE reorg_dependencies (
    id INTEGER PRIMARY KEY,

    child_id BIGINT NOT NULL REFERENCES reorg_anchorings(id),
    parent_id BIGINT NOT NULL REFERENCES reorg_anchorings(id),

    parent_witness_txid BLOB NOT NULL
        CHECK(length(parent_witness_txid) = 32),

    foreclosing_evidence BLOB,
    foreclosing_on_chain BOOLEAN NOT NULL DEFAULT FALSE,

    -- Set when the notifier certified the foreclosing transaction
    -- reaching the child's threshold depth; only a certified
    -- foreclosure abandons the child.
    foreclosing_act_certified BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX reorg_dependencies_parent_idx
    ON reorg_dependencies(parent_id);

CREATE UNIQUE INDEX reorg_dependencies_uk
    ON reorg_dependencies(child_id, parent_id);

CREATE TABLE reorg_outbox (
    id INTEGER PRIMARY KEY,

    -- Optionally ties the effect to the anchoring whose delivery
    -- enqueued it.
    anchoring_id BIGINT REFERENCES reorg_anchorings(id),

    -- Routes the effect to its dispatch handler.
    effect_kind TEXT NOT NULL,

    -- Site-owned opaque effect payload, versioned.
    payload_version SMALLINT NOT NULL,
    payload_data BLOB NOT NULL,

    -- Unix seconds.
    created_at BIGINT NOT NULL,

    -- Dispatch bookkeeping; dispatched_at (unix seconds) is set once
    -- the effect has been handed off successfully.
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    next_attempt_at BIGINT NOT NULL DEFAULT 0,
    dispatched_at BIGINT
);

CREATE INDEX reorg_outbox_pending_idx
    ON reorg_outbox(dispatched_at, next_attempt_at);

CREATE TABLE reorg_trigger_outpoints (
    id INTEGER PRIMARY KEY,

    anchoring_id BIGINT NOT NULL REFERENCES reorg_anchorings(id),

    outpoint_txid BLOB NOT NULL CHECK(length(outpoint_txid) = 32),
    outpoint_index INTEGER NOT NULL,

    pk_script BLOB NOT NULL,
    height_hint INTEGER NOT NULL
);

CREATE INDEX reorg_trigger_outpoints_op_idx
    ON reorg_trigger_outpoints(outpoint_txid, outpoint_index);

CREATE UNIQUE INDEX reorg_trigger_outpoints_uk
    ON reorg_trigger_outpoints(anchoring_id, outpoint_txid,
                               outpoint_index);

CREATE TABLE rfq_policies (
    id INTEGER PRIMARY KEY,

    -- policy_type denotes the type of the policy.
    policy_type TEXT NOT NULL CHECK (
        policy_type IN (
            'RFQ_POLICY_TYPE_SALE',
            'RFQ_POLICY_TYPE_PURCHASE',
            'RFQ_POLICY_TYPE_PEER_ACCEPTED_BUY',
            'RFQ_POLICY_TYPE_PEER_ACCEPTED_SELL'
        )
    ),

    -- scid is the short channel ID associated with the policy.
    scid BIGINT NOT NULL,

    -- rfq_id is the unique identifier for the RFQ session.
    rfq_id BLOB NOT NULL CHECK (length(rfq_id) = 32),

    -- peer is the public key of the peer node.
    peer BLOB NOT NULL CHECK (length(peer) = 33),

    -- asset_id is the optional asset ID.
    asset_id BLOB CHECK (length(asset_id) = 32),

    -- asset_group_key is the optional asset group key.
    asset_group_key BLOB CHECK (length(asset_group_key) = 33),

    -- rate_coefficient is the coefficient of the exchange rate.
    rate_coefficient BLOB NOT NULL,

    -- rate_scale is the scale of the exchange rate.
    rate_scale INTEGER NOT NULL,

    -- expiry is the expiration timestamp of the policy.
    expiry BIGINT NOT NULL,

    -- max_out_asset_amt is the maximum asset amount for sale
    -- policies.
    max_out_asset_amt BIGINT,

    -- payment_max_msat is the maximum payment amount for purchase
    -- policies.
    payment_max_msat BIGINT,

    -- request_asset_max_amt is the requested maximum asset amount.
    request_asset_max_amt BIGINT,

    -- request_payment_max_msat is the requested maximum payment
    -- amount.
    request_payment_max_msat BIGINT,

    -- price_oracle_metadata contains metadata about the price
    -- oracle.
    price_oracle_metadata TEXT,

    -- request_version is the version of the RFQ request.
    request_version INTEGER,

    -- agreed_at is the timestamp when the policy was agreed upon.
    agreed_at BIGINT NOT NULL,

    -- accepted_max_amount is the maximum amount accepted.
    accepted_max_amount BIGINT,

    -- execution_policy is the execution policy type.
    execution_policy INTEGER
);

CREATE UNIQUE INDEX rfq_policies_rfq_id_idx
    ON rfq_policies (rfq_id);

CREATE INDEX rfq_policies_scid_idx
    ON rfq_policies (scid);

CREATE TABLE script_keys (
    script_key_id INTEGER PRIMARY KEY,

    -- The actual internal key here that we hold the private key for. Applying
    -- the tweak to this gives us the tweaked_script_key.
    internal_key_id BIGINT NOT NULL REFERENCES internal_keys(key_id),

    -- The script key after applying the tweak. This is what goes directly in
    -- the asset TLV.
    tweaked_script_key BLOB NOT NULL UNIQUE CHECK(length(tweaked_script_key) = 33),

    -- An optional tweak for the script_key. If NULL, the raw_key may be
    -- tweaked BIP-0086 style.
    tweak BLOB
, key_type SMALLINT);

CREATE INDEX status_idx ON addr_events(status);

CREATE TABLE supply_commit_state_machines (
    -- The asset group key identifying the asset group's state machine.
    -- Stored in canonical 32-byte x-only form as defined in BIP340
    -- (schnorr.SerializePubKey).
    group_key BLOB PRIMARY KEY CHECK(length(group_key) = 32),

    -- The current state of the state machine.
    current_state_id INTEGER NOT NULL REFERENCES supply_commit_states(id),

    -- The latest successfully committed supply state on chain.
    -- Can be NULL if no commitment has been made yet.
    latest_commitment_id BIGINT REFERENCES supply_commitments(commit_id)
);

CREATE TABLE supply_commit_states (
    id INTEGER PRIMARY KEY,
    state_name TEXT UNIQUE NOT NULL
);

CREATE TABLE supply_commit_transitions (
    transition_id INTEGER PRIMARY KEY,

    -- Reference back to the state machine this transition belongs to.
    state_machine_group_key BLOB NOT NULL REFERENCES supply_commit_state_machines(group_key),

    -- The commitment being replaced by this transition.
    -- Can be NULL if this is the first commitment.
    old_commitment_id BIGINT REFERENCES supply_commitments(commit_id),

    -- The new commitment that this transition aims to create.
    -- Can be NULL initially, before the commitment details are created.
    new_commitment_id BIGINT REFERENCES supply_commitments(commit_id),

    -- The chain transaction that, once confirmed, will finalize this transition.
    -- Can be NULL until the transaction is created and signed.
    pending_commit_txn_id BIGINT REFERENCES chain_txns(txn_id),

    -- Indicates if this transition is frozen and should not accept new updates.
    frozen BOOLEAN NOT NULL DEFAULT FALSE,

    -- Indicates if this transition has been successfully completed and committed.
    finalized BOOLEAN NOT NULL DEFAULT FALSE,

    -- Timestamp when this transition was initiated (unix timestamp in seconds).
    creation_time BIGINT NOT NULL
);

CREATE UNIQUE INDEX supply_commit_transitions_single_pending_idx
    ON supply_commit_transitions (state_machine_group_key) WHERE finalized = FALSE;

CREATE INDEX supply_commit_transitions_state_machine_group_key_idx
    ON supply_commit_transitions(state_machine_group_key);

CREATE TABLE supply_commit_update_types (
    id INTEGER PRIMARY KEY,
    update_type_name TEXT UNIQUE NOT NULL
);

CREATE TABLE supply_commitments (
    commit_id INTEGER PRIMARY KEY,

    -- The asset group key identifying the asset group this commitment belongs to.
    -- Stored in canonical 32-byte x-only form as defined in BIP340
    -- (schnorr.SerializePubKey).
    group_key BLOB NOT NULL CHECK(length(group_key) = 32),

    -- The chain transaction that included this commitment.
    chain_txn_id BIGINT NOT NULL REFERENCES chain_txns(txn_id),

    -- The output index within the chain_txn_id transaction for the commitment.
    output_index INTEGER,

    -- The internal key used for the commitment output.
    internal_key_id BIGINT NOT NULL REFERENCES internal_keys(key_id),

    -- The taproot output key used for the commitment output.
    output_key BLOB NOT NULL CHECK(length(output_key) = 33),

    -- The block header of the block mining the commitment transaction.
    block_header BLOB,

    -- The block height at which the commitment transaction was confirmed.
    -- Can be NULL if the transaction is not yet confirmed.
    block_height INTEGER,

    -- The merkle proof demonstrating the commitment's inclusion in the block.
    merkle_proof BLOB,

    -- The root hash of the supply commitment at this snapshot.
    supply_root_hash BLOB,

    -- The root sum of the supply commitment at this snapshot.
    supply_root_sum BIGINT,

    spent_commitment BIGINT REFERENCES supply_commitments(commit_id)
);

CREATE INDEX supply_commitments_chain_txn_id_idx ON supply_commitments(chain_txn_id);

CREATE INDEX supply_commitments_group_key_idx ON supply_commitments(group_key);

CREATE UNIQUE INDEX supply_commitments_outpoint_uk ON supply_commitments(chain_txn_id, output_index);

CREATE INDEX supply_commitments_spent_commitment_idx ON supply_commitments(spent_commitment);

CREATE TABLE supply_pre_commits (
    id INTEGER PRIMARY KEY,

    -- The asset group key for this supply pre-commitment.
    -- Stored in canonical 32-byte x-only form as defined in BIP340
    -- (schnorr.SerializePubKey).
    group_key BLOB NOT NULL CHECK(length(group_key) = 32),

    -- The taproot internal key of the pre-commitment transaction output.
    taproot_internal_key BLOB NOT NULL CHECK(length(taproot_internal_key) = 33),

    -- The pre-commit outpoint from the mint anchor transaction.
    outpoint BLOB NOT NULL CHECK(length(outpoint) > 0),

    -- The chain transaction that included this pre-commitment output.
    chain_txn_db_id BIGINT NOT NULL REFERENCES chain_txns(txn_id),

    -- Reference to supply commitment which spends this pre-commitment.
    spent_by BIGINT REFERENCES supply_commitments(commit_id)
);

CREATE INDEX supply_pre_commits_idx_group_key ON supply_pre_commits(group_key);

CREATE UNIQUE INDEX supply_pre_commits_unique_outpoint ON supply_pre_commits(outpoint);

CREATE TABLE supply_syncer_push_log (
    id INTEGER PRIMARY KEY,

    -- The asset group key identifying the asset group this push log belongs to.
    -- Stored in canonical 32-byte x-only form as defined in BIP340
    -- (schnorr.SerializePubKey).
    group_key BLOB NOT NULL CHECK(length(group_key) = 32),

    -- The highest block height among all supply leaves in this push.
    max_pushed_block_height INTEGER NOT NULL,

    -- The server address (host:port) where the commitment was pushed.
    server_address TEXT NOT NULL,

    -- The transaction ID (hash) of the supply commitment.
    commit_txid BLOB NOT NULL CHECK(length(commit_txid) = 32),

    -- The supply commitment output index within the commitment transaction.
    output_index INTEGER NOT NULL,

    -- The number of leaves included in this specific push (diff count between
    -- last commitment and current commitment).
    num_leaves_pushed INTEGER NOT NULL,

    -- The timestamp when this push log entry was created (unix timestamp in seconds).
    created_at BIGINT NOT NULL
);

CREATE INDEX supply_syncer_push_log_group_key_idx ON supply_syncer_push_log(group_key);

CREATE INDEX supply_syncer_push_log_server_address_idx ON supply_syncer_push_log(server_address);

CREATE TABLE supply_update_events (
    event_id INTEGER PRIMARY KEY,

    -- The group key of the asset group this event belongs to.
    -- This is needed to query for dangling events for a specific group.
    -- Stored in canonical 32-byte x-only form as defined in BIP340
    -- (schnorr.SerializePubKey).
    group_key BLOB NOT NULL CHECK(length(group_key) = 32),

    -- Reference to the state transition this event is part of.
    -- Can be NULL if the event is staged while another transition is active.
    transition_id BIGINT REFERENCES supply_commit_transitions(transition_id) ON DELETE CASCADE,

    -- The type of update (mint, burn, ignore).
    update_type_id INTEGER NOT NULL REFERENCES supply_commit_update_types(id),

    -- Opaque blob containing the serialized data for the specific
    -- SupplyUpdateEvent (NewMintEvent, NewBurnEvent, NewIgnoreEvent).
    event_data BLOB NOT NULL
, event_key BLOB
        CHECK(event_key IS NULL OR length(event_key) = 32));

CREATE UNIQUE INDEX supply_update_events_event_key_idx
    ON supply_update_events(event_key);

CREATE INDEX supply_update_events_transition_id_idx ON supply_update_events(transition_id);

CREATE TABLE tapscript_edges (
        edge_id INTEGER PRIMARY KEY,

        -- The root hash of a tree that includes the referenced tapscript node.
        root_hash_id BIGINT NOT NULL REFERENCES tapscript_roots(root_id),

        -- The index of the referenced node in the tapscript tree, which is
        -- needed to correctly reconstruct the tapscript tree.
        node_index BIGINT NOT NULL,

        -- The tapscript node referenced by this edge.
        raw_node_id BIGINT NOT NULL REFERENCES tapscript_nodes(node_id)
);

CREATE UNIQUE INDEX tapscript_edges_unique ON tapscript_edges (
        root_hash_id, node_index, raw_node_id
);

CREATE TABLE tapscript_nodes (
        node_id INTEGER PRIMARY KEY,

        -- The serialized tapscript node, which may be a tapHash or tapLeaf.
        raw_node BLOB NOT NULL UNIQUE
);

CREATE TABLE tapscript_roots (
        root_id INTEGER PRIMARY KEY,

        -- The root hash of a tapscript tree.
        root_hash BLOB NOT NULL UNIQUE CHECK(length(root_hash) = 32),

        -- A flag to record if a tapscript tree was stored as two tapHashes, or
        -- a set of tapLeafs.
        branch_only BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX transfer_inputs_anchor_point_idx
    ON asset_transfer_inputs (anchor_point);

CREATE INDEX transfer_inputs_idx
    ON asset_transfer_inputs (transfer_id);

CREATE INDEX transfer_outputs_idx
    ON asset_transfer_outputs (transfer_id);

CREATE INDEX transfer_time_idx
    ON asset_transfers (transfer_time_unix);

CREATE INDEX transfer_txn_idx
    ON asset_transfers (anchor_txn_id);

CREATE TABLE tx_proof_claimed_outpoints (
    -- The p2tr outpoint that is being claimed, must be unique so we declare it
    -- as the primary key.
    outpoint BLOB PRIMARY KEY,

    -- The block hash of the block that contains the transaction that has the
    -- outpoint being claimed.
    block_hash BLOB NOT NULL,
    
    -- The block height of the block that contains the transaction that has the
    -- outpoint being claimed.
    block_height INTEGER NOT NULL,
    
    -- The internal key of the p2tr outpoint that is being claimed. 
    internal_key BLOB NOT NULL CHECK (length(internal_key) = 33),
    
    -- The optional merkle root of the p2tr outpoint that is being claimed.
    merkle_root BLOB
);

CREATE TABLE universe_events (
    event_id INTEGER PRIMARY KEY,

    event_type VARCHAR NOT NULL CHECK (event_type IN ('SYNC', 'NEW_PROOF', 'NEW_ROOT')),

    universe_root_id BIGINT NOT NULL REFERENCES universe_roots(id),

    -- TODO(roasbeef): also add which leaf was synced?

    event_time TIMESTAMP NOT NULL
, event_timestamp BIGINT NOT NULL DEFAULT 0);

CREATE INDEX universe_events_event_time_idx ON universe_events(event_time);

CREATE INDEX universe_events_type_idx ON universe_events(event_type);

CREATE TABLE universe_leaf_journal (
    seq BIGINT PRIMARY KEY,

    leaf_id BIGINT NOT NULL UNIQUE REFERENCES universe_leaves(id)
        ON DELETE CASCADE
);

CREATE TABLE universe_leaf_journal_tail (
    id SMALLINT PRIMARY KEY,

    tail BIGINT NOT NULL
);

CREATE TABLE "universe_leaves" (
    id INTEGER PRIMARY KEY,
    asset_genesis_id BIGINT NOT NULL REFERENCES genesis_assets(gen_asset_id),
    minting_point BLOB NOT NULL,
    script_key_bytes BLOB NOT NULL CHECK(LENGTH(script_key_bytes) = 32),
    universe_root_id BIGINT NOT NULL REFERENCES universe_roots(id),
    leaf_node_key BLOB,
    leaf_node_namespace VARCHAR NOT NULL
, block_height INTEGER);

CREATE INDEX universe_leaves_key_idx ON universe_leaves(leaf_node_key);

CREATE INDEX universe_leaves_namespace ON universe_leaves(leaf_node_namespace);

CREATE INDEX universe_leaves_namespace_minting_script
    ON universe_leaves (leaf_node_namespace, minting_point, script_key_bytes);

CREATE UNIQUE INDEX universe_leaves_unique_namespace_key
    ON universe_leaves (leaf_node_namespace, leaf_node_key);

CREATE TABLE universe_roots (
    id INTEGER PRIMARY KEY,

    -- For the namespace root, we set the foreign key constraint evaluation to
    -- be deferred until after the database transaction ends. Otherwise, if the
    -- root of the SMT is deleted temporarily before inserting a new root, then
    -- this constraint is violated as there's no longer a root that this
    -- universe tree can point to.
    namespace_root VARCHAR UNIQUE NOT NULL REFERENCES mssmt_roots(namespace) DEFERRABLE INITIALLY DEFERRED,

    asset_id BLOB,

    -- We use the 32 byte schnorr key here as this is what's used to derive the
    -- top-level Taproot Asset commitment key.
    group_key BLOB CHECK(LENGTH(group_key) = 32),

    -- This field is an enum representing the proof type stored in the given
    -- universe.
    proof_type TEXT REFERENCES proof_types(proof_type));

CREATE INDEX universe_roots_asset_id_idx ON universe_roots(asset_id);

CREATE INDEX universe_roots_group_key_idx ON universe_roots(group_key);

CREATE TABLE universe_servers (
    id INTEGER PRIMARY KEY,

    server_host TEXT UNIQUE NOT NULL,

    -- TODO(roasbeef): do host + port? then unique on that?

    last_sync_time TIMESTAMP NOT NULL

    -- TODO(roasbeef): can also add stuff like filters re which items to sync,
    -- etc? also sync mode, ones that should get everything pushed, etc
, last_sync_seq BIGINT NOT NULL DEFAULT 0);

CREATE INDEX universe_servers_host ON universe_servers(server_host);

CREATE VIEW universe_stats AS
WITH sync_counts AS (
    SELECT universe_root_id, COUNT(*) AS count
    FROM universe_events
    WHERE event_type = 'SYNC'
    GROUP BY universe_root_id
), proof_counts AS (
    SELECT leaves.universe_root_id, COUNT(*) AS count
    FROM universe_leaves leaves
    JOIN universe_roots roots
        ON leaves.universe_root_id = roots.id
    -- The supply commitment sub-trees (burn, ignore and mint_supply) store
    -- their leaves in this table too, but they are not universe proofs and
    -- were never counted here, as they never produced a NEW_PROOF event.
    WHERE roots.proof_type IN ('issuance', 'transfer')
    GROUP BY leaves.universe_root_id
), aggregated AS (
    SELECT COALESCE(SUM(count), 0) as total_asset_syncs,
           0 AS total_asset_proofs,
           universe_root_id
    FROM sync_counts
    GROUP BY universe_root_id
    UNION ALL
    SELECT 0 AS total_asset_syncs,
           COALESCE(SUM(count), 0) as total_asset_proofs,
           universe_root_id
    FROM proof_counts
    GROUP BY universe_root_id
)
SELECT
    SUM(ag.total_asset_syncs) AS total_asset_syncs,
    SUM(ag.total_asset_proofs) AS total_asset_proofs,
    roots.asset_id,
    roots.group_key,
    roots.proof_type
FROM aggregated ag
JOIN universe_roots roots
    ON ag.universe_root_id = roots.id
GROUP BY roots.asset_id, roots.group_key, roots.proof_type
ORDER BY roots.asset_id, roots.group_key, roots.proof_type;

CREATE TABLE universe_supply_leaves (
    id INTEGER PRIMARY KEY,

    -- Reference to the root supply tree this leaf belongs to.
    supply_root_id BIGINT NOT NULL REFERENCES universe_supply_roots(id) ON DELETE CASCADE,

    -- The type of sub-tree this leaf represents (mint_supply, burn, ignore).
    sub_tree_type TEXT NOT NULL REFERENCES proof_types(proof_type),

    -- The key used for this leaf within the root supply tree's MS-SMT.
    -- Typically a hash identifying the subtree type.
    leaf_node_key BLOB NOT NULL,

    -- The namespace within mssmt_nodes where the actual subtree root node resides.
    leaf_node_namespace VARCHAR NOT NULL
);

CREATE UNIQUE INDEX universe_supply_leaves_supply_root_id_type_idx
    ON universe_supply_leaves (supply_root_id, sub_tree_type);

CREATE TABLE universe_supply_roots (
    id INTEGER PRIMARY KEY,

    -- The namespace root of the MS-SMT representing this supply tree.
    -- We set the foreign key constraint evaluation to be deferred until after
    -- the database transaction ends. Otherwise, if the root of the SMT is
    -- deleted temporarily before inserting a new root, then this constraint
    -- is violated.
    namespace_root VARCHAR UNIQUE NOT NULL REFERENCES mssmt_roots(namespace) DEFERRABLE INITIALLY DEFERRED,

    -- The asset group key for this supply pre-commitment.
    -- Stored in canonical 32-byte x-only form as defined in BIP340
    -- (schnorr.SerializePubKey).
    group_key BLOB UNIQUE NOT NULL CHECK(length(group_key) = 32)
);

CREATE INDEX universe_supply_roots_group_key_idx ON universe_supply_roots(group_key);

