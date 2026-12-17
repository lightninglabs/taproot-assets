-- name: FetchUniverseRoot :one
SELECT universe_roots.asset_id, group_key, proof_type,
       mssmt_nodes.hash_key root_hash, mssmt_nodes.sum root_sum,
       genesis_assets.asset_tag asset_name
FROM universe_roots
JOIN mssmt_roots 
    ON universe_roots.namespace_root = mssmt_roots.namespace
JOIN mssmt_nodes 
    ON mssmt_nodes.hash_key = mssmt_roots.root_hash 
       AND mssmt_nodes.namespace = mssmt_roots.namespace
JOIN genesis_assets
    ON genesis_assets.asset_id = universe_roots.asset_id
WHERE mssmt_nodes.namespace = @namespace;

-- name: UpsertUniverseRoot :one
INSERT INTO universe_roots (
    namespace_root, asset_id, group_key, proof_type
) VALUES (
    @namespace_root, @asset_id, @group_key, @proof_type
) ON CONFLICT (namespace_root)
    -- This is a NOP, namespace_root is the unique field that caused the
    -- conflict.
    DO UPDATE SET namespace_root = EXCLUDED.namespace_root
RETURNING id;

-- name: DeleteUniverseEvents :exec
WITH root_id AS (
    SELECT id
    FROM universe_roots
    WHERE namespace_root = @namespace_root
)
DELETE FROM universe_events
WHERE universe_root_id = (SELECT id FROM root_id);

-- name: DeleteUniverseRoot :exec
DELETE FROM universe_roots
WHERE namespace_root = @namespace_root;

-- name: QueryUniverseLeafID :one
SELECT id
FROM universe_leaves
WHERE leaf_node_namespace = @namespace
  AND leaf_node_key = @leaf_node_key;

-- name: UpsertUniverseLeaf :one
INSERT INTO universe_leaves (
    asset_genesis_id, script_key_bytes, universe_root_id, leaf_node_key,
    leaf_node_namespace, minting_point, block_height
) VALUES (
    @asset_genesis_id, @script_key_bytes, @universe_root_id, @leaf_node_key,
    @leaf_node_namespace, @minting_point, @block_height
) ON CONFLICT (leaf_node_namespace, leaf_node_key)
    -- The row describes the proof the tree holds at this key, so every other
    -- column follows the latest write.
    DO UPDATE SET asset_genesis_id = EXCLUDED.asset_genesis_id,
                  script_key_bytes = EXCLUDED.script_key_bytes,
                  universe_root_id = EXCLUDED.universe_root_id,
                  minting_point = EXCLUDED.minting_point,
                  block_height = EXCLUDED.block_height
RETURNING id;

-- name: DeleteUniverseLeaves :exec
DELETE FROM universe_leaves
WHERE leaf_node_namespace = @namespace;

-- name: DeleteUniverseLeaf :exec
DELETE FROM universe_leaves
WHERE leaf_node_namespace = @namespace
  AND leaf_node_key = @leaf_node_key;

-- name: QueryUniverseLeaves :many
SELECT leaves.script_key_bytes, gen.gen_asset_id, nodes.value AS genesis_proof,
       nodes.sum AS sum_amt, gen.asset_id, leaves.minting_point,
       leaves.leaf_node_key
FROM universe_leaves AS leaves
JOIN mssmt_nodes AS nodes
    ON leaves.leaf_node_key = nodes.key
       AND leaves.leaf_node_namespace = nodes.namespace
JOIN genesis_info_view AS gen
    ON leaves.asset_genesis_id = gen.gen_asset_id
WHERE leaves.leaf_node_namespace = @namespace
      AND (leaves.minting_point = sqlc.narg('minting_point_bytes') OR
           sqlc.narg('minting_point_bytes') IS NULL)
      AND (leaves.script_key_bytes = sqlc.narg('script_key_bytes') OR
           sqlc.narg('script_key_bytes') IS NULL)
      AND (gen.asset_id = sqlc.narg('asset_id') OR
           sqlc.narg('asset_id') IS NULL)
ORDER BY
    CASE WHEN sqlc.narg('sort_direction') = 0 THEN leaves.id END ASC,
    CASE WHEN sqlc.narg('sort_direction') = 1 THEN leaves.id END DESC
LIMIT @num_limit OFFSET @num_offset;

-- name: FetchUniverseKeys :many
-- Note on hash construction: mssmt_nodes.hash_key on a compacted leaf
-- commits to the subtree root at that leaf's tree height, which
-- varies with the tree's shape and is therefore NOT canonical across
-- universes with the same leaves. What we want for a cross-universe
-- diff is the leaf's own canonical content hash H(value || sum),
-- computed from mssmt_nodes.value (the leaf's RawProof bytes) and
-- mssmt_nodes.sum. Callers compute the hash from these two columns.
SELECT leaves.minting_point, leaves.script_key_bytes,
       nodes.value AS leaf_value, nodes.sum AS leaf_sum, gen.asset_id
FROM universe_leaves AS leaves
JOIN mssmt_nodes AS nodes
    ON leaves.leaf_node_key = nodes.key
       AND leaves.leaf_node_namespace = nodes.namespace
JOIN genesis_info_view AS gen
    ON leaves.asset_genesis_id = gen.gen_asset_id
WHERE leaves.leaf_node_namespace = @namespace
ORDER BY
    CASE WHEN sqlc.narg('sort_direction') = 0 THEN leaves.id END ASC,
    CASE WHEN sqlc.narg('sort_direction') = 1 THEN leaves.id END DESC
LIMIT @num_limit OFFSET @num_offset;

-- name: UniverseLeaves :many
SELECT * FROM universe_leaves;

-- name: FetchUniverseLeavesSince :many
-- The commit-ordered delta serves federation sync, whose domain is
-- issuance and transfer universes; other proof types flow through
-- dedicated syncers. Sequencing comes from the journal, whose seq
-- assignment guarantees seq order equals commit order, so a reader
-- can never observe a seq while a lower unserved seq is still
-- uncommitted.
SELECT journal.seq, leaves.minting_point, leaves.script_key_bytes,
       leaves.asset_genesis_id, nodes.value AS genesis_proof,
       nodes.sum AS sum_amt, roots.asset_id AS root_asset_id,
       roots.group_key AS root_group_key, roots.proof_type
FROM universe_leaf_journal AS journal
JOIN universe_leaves AS leaves
    ON journal.leaf_id = leaves.id
JOIN universe_roots AS roots
    ON leaves.universe_root_id = roots.id
JOIN mssmt_nodes AS nodes
    ON leaves.leaf_node_key = nodes.key
       AND leaves.leaf_node_namespace = nodes.namespace
WHERE journal.seq > @since_seq
      AND roots.proof_type IN ('issuance', 'transfer')
ORDER BY journal.seq ASC
LIMIT @num_limit;

-- name: BumpUniverseLeafJournalTail :one
-- Reserves a contiguous range of journal seq values ending at the
-- returned tail. The row lock taken here is held until the enclosing
-- transaction commits, serializing journal appends so that seq order
-- equals commit order.
UPDATE universe_leaf_journal_tail
SET tail = tail + @delta
WHERE id = 1
RETURNING tail;

-- name: InsertUniverseLeafJournal :exec
-- A leaf already journaled keeps its original seq: re-upserts and
-- in-place rewrites are not re-delivered by delta sync, and heal via
-- the root comparison on the enumeration path instead.
INSERT INTO universe_leaf_journal (seq, leaf_id)
VALUES (@seq, @leaf_id)
ON CONFLICT (leaf_id) DO NOTHING;

-- name: MaxUniverseLeafJournalSeq :one
SELECT CAST(COALESCE(MAX(seq), 0) AS BIGINT) AS max_seq
FROM universe_leaf_journal;

-- name: UniverseRoots :many
SELECT universe_roots.asset_id, group_key, proof_type,
       mssmt_roots.root_hash AS root_hash, mssmt_nodes.sum AS root_sum,
       genesis_assets.asset_tag AS asset_name
FROM universe_roots
JOIN mssmt_roots
    ON universe_roots.namespace_root = mssmt_roots.namespace
JOIN mssmt_nodes
    ON mssmt_nodes.hash_key = mssmt_roots.root_hash 
       AND mssmt_nodes.namespace = mssmt_roots.namespace
JOIN genesis_assets
    ON genesis_assets.asset_id = universe_roots.asset_id
ORDER BY 
    CASE WHEN sqlc.narg('sort_direction') = 0 THEN universe_roots.id END ASC,
    CASE WHEN sqlc.narg('sort_direction') = 1 THEN universe_roots.id END DESC
LIMIT @num_limit OFFSET @num_offset;

-- name: UniverseRootsAfterID :many
SELECT universe_roots.id, universe_roots.asset_id, group_key, proof_type,
       mssmt_roots.root_hash AS root_hash, mssmt_nodes.sum AS root_sum
FROM universe_roots
JOIN mssmt_roots
    ON universe_roots.namespace_root = mssmt_roots.namespace
JOIN mssmt_nodes
    ON mssmt_nodes.hash_key = mssmt_roots.root_hash
       AND mssmt_nodes.namespace = mssmt_roots.namespace
JOIN genesis_assets
    ON genesis_assets.asset_id = universe_roots.asset_id
WHERE universe_roots.id > @after_id
ORDER BY universe_roots.id ASC
LIMIT @num_limit;

-- name: InsertUniverseServer :exec
INSERT INTO universe_servers(
    server_host, last_sync_time
) VALUES (
    @server_host, @last_sync_time
) ON CONFLICT (server_host) DO NOTHING;

-- name: DeleteUniverseServer :exec
DELETE FROM universe_servers
WHERE server_host = @target_server OR id = @target_id;

-- name: LogServerSync :exec
UPDATE universe_servers
SET last_sync_time = @new_sync_time
WHERE server_host = @target_server;

-- name: UpsertFederationSyncCursor :exec
UPDATE universe_servers
SET last_sync_seq = @last_sync_seq
WHERE server_host = @target_server;

-- name: QueryFederationSyncCursor :one
SELECT last_sync_seq FROM universe_servers
WHERE server_host = @target_server;

-- name: QueryUniverseServers :many
SELECT * FROM universe_servers
WHERE (id = sqlc.narg('id') OR sqlc.narg('id') IS NULL) AND
      (server_host = sqlc.narg('server_host')
           OR sqlc.narg('server_host') IS NULL);

-- name: InsertNewSyncEvent :exec
WITH group_key_root_id AS (
    SELECT id
    FROM universe_roots roots
    WHERE group_key = @group_key_x_only
      AND roots.proof_type = @proof_type
), asset_id_root_id AS (
    SELECT leaves.universe_root_id AS id
    FROM universe_leaves leaves
    JOIN universe_roots roots
        ON leaves.universe_root_id = roots.id
    JOIN genesis_info_view gen
        ON leaves.asset_genesis_id = gen.gen_asset_id
    WHERE gen.asset_id = @asset_id
        AND roots.proof_type = @proof_type
    LIMIT 1
)
INSERT INTO universe_events (
    event_type, universe_root_id, event_time, event_timestamp
) VALUES (
    'SYNC',
        CASE WHEN length(@group_key_x_only) > 0 THEN (
            SELECT id FROM group_key_root_id
        ) ELSE (
            SELECT id FROM asset_id_root_id
        ) END,
    @event_time, @event_timestamp
);

-- name: InsertNewProofEvent :exec
WITH group_key_root_id AS (
    SELECT id
    FROM universe_roots roots
    WHERE group_key = @group_key_x_only
        AND roots.proof_type = @proof_type
), asset_id_root_id AS (
    SELECT leaves.universe_root_id AS id
    FROM universe_leaves leaves
    JOIN universe_roots roots
        ON leaves.universe_root_id = roots.id
    JOIN genesis_info_view gen
        ON leaves.asset_genesis_id = gen.gen_asset_id
    WHERE gen.asset_id = @asset_id
        AND roots.proof_type = @proof_type
    LIMIT 1
)
INSERT INTO universe_events (
    event_type, universe_root_id, event_time, event_timestamp
) VALUES (
    'NEW_PROOF',
        CASE WHEN length(@group_key_x_only) > 0 THEN (
            SELECT id FROM group_key_root_id
        ) ELSE (
            SELECT id FROM asset_id_root_id
        ) END,
    @event_time, @event_timestamp
);

-- name: QueryUniverseStats :one
WITH stats AS (
    SELECT total_asset_syncs, total_asset_proofs
    FROM universe_stats
), group_ids AS (
    SELECT id
    FROM universe_roots
    WHERE group_key IS NOT NULL
), asset_keys AS (
    SELECT hash_key
    FROM mssmt_nodes nodes
    JOIN mssmt_roots roots
      ON nodes.hash_key = roots.root_hash AND
         nodes.namespace = roots.namespace
    JOIN universe_roots uroots
      ON roots.namespace = uroots.namespace_root
), aggregated AS (
    SELECT COALESCE(SUM(stats.total_asset_syncs), 0) AS total_syncs,
           COALESCE(SUM(stats.total_asset_proofs), 0) AS total_proofs,
           0 AS total_num_groups,
           0 AS total_num_assets
    FROM stats
    UNION ALL
    SELECT 0 AS total_syncs,
           0 AS total_proofs,
           COALESCE(COUNT(group_ids.id), 0) AS total_num_groups,
           0 AS total_num_assets
    FROM group_ids
    UNION ALL
    SELECT 0 AS total_syncs,
           0 AS total_proofs,
           0 AS total_num_groups,
           COALESCE(COUNT(asset_keys.hash_key), 0) AS total_num_assets
    FROM asset_keys
)
SELECT SUM(total_syncs) AS total_syncs,
       SUM(total_proofs) AS total_proofs,
       SUM(total_num_groups) AS total_num_groups,
       SUM(total_num_assets) AS total_num_assets
FROM aggregated;

-- TODO(roasbeef): use the universe id instead for the grouping? so namespace
-- root, simplifies queries

-- name: QueryUniverseAssetStats :many
WITH asset_supply AS (
    SELECT SUM(nodes.sum) AS supply, gen.asset_id AS asset_id
    FROM universe_leaves leaves
    JOIN universe_roots roots
        ON leaves.universe_root_id = roots.id
    JOIN mssmt_nodes nodes
        ON leaves.leaf_node_key = nodes.key AND
           leaves.leaf_node_namespace = nodes.namespace
    JOIN genesis_info_view gen
        ON leaves.asset_genesis_id = gen.gen_asset_id
    WHERE roots.proof_type = 'issuance'
    GROUP BY gen.asset_id
), group_supply AS (
    SELECT sum AS num_assets, uroots.group_key AS group_key
    FROM mssmt_nodes nodes
    JOIN mssmt_roots roots
      ON nodes.hash_key = roots.root_hash AND
         nodes.namespace = roots.namespace
    JOIN universe_roots uroots
      ON roots.namespace = uroots.namespace_root
    WHERE uroots.proof_type = 'issuance'
), asset_info AS (
    SELECT asset_supply.supply, group_supply.num_assets AS group_supply,
           gen.asset_id AS asset_id, 
           gen.asset_tag AS asset_name, gen.asset_type AS asset_type,
           gen.block_height AS genesis_height, gen.prev_out AS genesis_prev_out,
           group_info.tweaked_group_key AS group_key,
           gen.output_index AS anchor_index, gen.anchor_txid AS anchor_txid
    FROM genesis_info_view gen
    JOIN asset_supply
        ON asset_supply.asset_id = gen.asset_id
    -- We use a LEFT JOIN here as not every asset has a group key, so this'll
    -- generate rows that have NULL values for the group key fields if an asset
    -- doesn't have a group key.
    LEFT JOIN key_group_info_view group_info
        ON gen.gen_asset_id = group_info.gen_asset_id
    LEFT JOIN group_supply
        ON group_supply.group_key = group_info.x_only_group_key
    WHERE (gen.asset_tag = sqlc.narg('asset_name') OR sqlc.narg('asset_name') IS NULL) AND
          (gen.asset_type = sqlc.narg('asset_type') OR sqlc.narg('asset_type') IS NULL) AND
          (gen.asset_id = sqlc.narg('asset_id') OR sqlc.narg('asset_id') IS NULL)
)
SELECT asset_info.supply AS asset_supply,
    asset_info.group_supply AS group_supply,
    asset_info.asset_name AS asset_name,
    asset_info.asset_type AS asset_type, asset_info.asset_id AS asset_id,
    asset_info.genesis_height AS genesis_height,
    asset_info.genesis_prev_out AS genesis_prev_out,
    asset_info.group_key AS group_key,
    asset_info.anchor_index AS anchor_index,
    asset_info.anchor_txid AS anchor_txid,
    universe_stats.total_asset_syncs AS total_syncs,
    universe_stats.total_asset_proofs AS total_proofs
FROM asset_info
JOIN universe_stats
    ON asset_info.asset_id = universe_stats.asset_id
WHERE universe_stats.proof_type = 'issuance'
ORDER BY
    CASE WHEN sqlc.narg('sort_by') = 'asset_id' AND sqlc.narg('sort_direction') = 0 THEN
             asset_info.asset_id END ASC,
    CASE WHEN sqlc.narg('sort_by') = 'asset_id' AND sqlc.narg('sort_direction') = 1 THEN
             asset_info.asset_id END DESC,
    CASE WHEN sqlc.narg('sort_by') = 'asset_name' AND sqlc.narg('sort_direction') = 0 THEN
             asset_info.asset_name END ASC ,
    CASE WHEN sqlc.narg('sort_by') = 'asset_name' AND sqlc.narg('sort_direction') = 1 THEN
             asset_info.asset_name END DESC ,
    CASE WHEN sqlc.narg('sort_by') = 'asset_type' AND sqlc.narg('sort_direction') = 0 THEN
             asset_info.asset_type END ASC ,
    CASE WHEN sqlc.narg('sort_by') = 'asset_type' AND sqlc.narg('sort_direction') = 1 THEN
             asset_info.asset_type END DESC,
    CASE WHEN sqlc.narg('sort_by') = 'total_syncs' AND sqlc.narg('sort_direction') = 0 THEN
             universe_stats.total_asset_syncs END ASC ,
    CASE WHEN sqlc.narg('sort_by') = 'total_syncs' AND sqlc.narg('sort_direction') = 1 THEN
             universe_stats.total_asset_syncs END DESC,
    CASE WHEN sqlc.narg('sort_by') = 'total_proofs' AND sqlc.narg('sort_direction') = 0 THEN
             universe_stats.total_asset_proofs END ASC ,
    CASE WHEN sqlc.narg('sort_by') = 'total_proofs' AND sqlc.narg('sort_direction') = 1 THEN
             universe_stats.total_asset_proofs END DESC,
    CASE WHEN sqlc.narg('sort_by') = 'genesis_height' AND sqlc.narg('sort_direction') = 0 THEN
             asset_info.genesis_height END ASC ,
    CASE WHEN sqlc.narg('sort_by') = 'genesis_height' AND sqlc.narg('sort_direction') = 1 THEN
             asset_info.genesis_height END DESC,
    CASE WHEN sqlc.narg('sort_by') = 'total_supply' AND sqlc.narg('sort_direction') = 0 THEN
             asset_info.supply END ASC ,
    CASE WHEN sqlc.narg('sort_by') = 'total_supply' AND sqlc.narg('sort_direction') = 1 THEN
             asset_info.supply END DESC,
    asset_info.asset_id ASC
LIMIT @num_limit OFFSET @num_offset;

-- name: QueryAssetStatsPerDaySqlite :many
SELECT
    cast(strftime('%Y-%m-%d', datetime(event_timestamp, 'unixepoch')) as text) AS day,
    SUM(CASE WHEN event_type = 'SYNC' THEN 1 ELSE 0 END) AS sync_events,
    SUM(CASE WHEN event_type = 'NEW_PROOF' THEN 1 ELSE 0 END) AS new_proof_events
FROM universe_events
WHERE event_type IN ('SYNC', 'NEW_PROOF') AND
      event_timestamp >= @start_time AND event_timestamp <= @end_time
GROUP BY day
ORDER BY day;

-- name: QueryAssetStatsPerDayPostgres :many
SELECT
    to_char(to_timestamp(event_timestamp), 'YYYY-MM-DD') AS day,
    SUM(CASE WHEN event_type = 'SYNC' THEN 1 ELSE 0 END) AS sync_events,
    SUM(CASE WHEN event_type = 'NEW_PROOF' THEN 1 ELSE 0 END) AS new_proof_events
FROM universe_events
-- BETWEEN is inclusive for both start and end values.
WHERE event_type IN ('SYNC', 'NEW_PROOF') 
      AND event_timestamp BETWEEN @start_time AND @end_time
GROUP BY day
ORDER BY day;

-- name: UpsertFederationGlobalSyncConfig :exec
INSERT INTO federation_global_sync_config (
    proof_type, allow_sync_insert, allow_sync_export
)
VALUES (@proof_type, @allow_sync_insert, @allow_sync_export)
ON CONFLICT(proof_type)
    DO UPDATE SET
    allow_sync_insert = @allow_sync_insert,
    allow_sync_export = @allow_sync_export;

-- name: QueryFederationGlobalSyncConfigs :many
SELECT proof_type, allow_sync_insert, allow_sync_export
FROM federation_global_sync_config
ORDER BY proof_type;

-- name: UpsertFederationUniSyncConfig :exec
INSERT INTO federation_uni_sync_config  (
    namespace, asset_id, group_key, proof_type, allow_sync_insert, allow_sync_export
)
VALUES(
    @namespace, @asset_id, @group_key, @proof_type, @allow_sync_insert, @allow_sync_export
)
ON CONFLICT(namespace)
    DO UPDATE SET
    allow_sync_insert = @allow_sync_insert,
    allow_sync_export = @allow_sync_export;

-- name: QueryFederationUniSyncConfigs :many
SELECT namespace, asset_id, group_key, proof_type, allow_sync_insert, allow_sync_export
FROM federation_uni_sync_config
ORDER BY group_key NULLS LAST, asset_id NULLS LAST, proof_type;

-- name: UpsertFederationProofSyncLog :one
INSERT INTO federation_proof_sync_log AS log (
    status, timestamp, sync_direction, proof_leaf_id, universe_root_id,
    servers_id
) VALUES (
    @status, @timestamp, @sync_direction,
    (
        -- Select the leaf id from the universe_leaves table.
        SELECT id
        FROM universe_leaves
        WHERE leaf_node_namespace = @leaf_namespace
            AND leaf_node_key = @leaf_node_key
    ),
    (
        -- Select the universe root id from the universe_roots table.
        SELECT id
        FROM universe_roots
        WHERE namespace_root = @universe_id_namespace
        LIMIT 1
    ),
    (
        -- Select the server id from the universe_servers table.
        SELECT id
        FROM universe_servers
        WHERE server_host = @server_host
        LIMIT 1
    )
) ON CONFLICT (sync_direction, proof_leaf_id, universe_root_id, servers_id)
DO UPDATE SET
    status = EXCLUDED.status,
    timestamp = EXCLUDED.timestamp,
    -- Increment the attempt counter.
    attempt_counter = CASE
       WHEN @bump_sync_attempt_counter = TRUE THEN log.attempt_counter + 1
       ELSE log.attempt_counter
    END
RETURNING id;

-- name: QueryFederationProofSyncLog :many
SELECT
    log.id, status, timestamp, sync_direction, attempt_counter,
    -- Select fields from the universe_servers table.
    server.id AS server_id,
    server.server_host,
    -- Select universe leaf related fields.
    leaf.minting_point AS leaf_minting_point_bytes,
    leaf.script_key_bytes AS leaf_script_key_bytes,
    mssmt_node.value AS leaf_genesis_proof,
    genesis.gen_asset_id AS leaf_gen_asset_id,
    genesis.asset_id AS leaf_asset_id,
    -- Select fields from the universe_roots table.
    root.asset_id AS uni_asset_id,
    root.group_key AS uni_group_key,
    root.proof_type AS uni_proof_type
FROM federation_proof_sync_log AS log
JOIN universe_leaves AS leaf
    ON leaf.id = log.proof_leaf_id
-- Join on mssmt_nodes to get leaf related fields.
JOIN mssmt_nodes AS mssmt_node
     ON leaf.leaf_node_key = mssmt_node.key 
        AND leaf.leaf_node_namespace = mssmt_node.namespace
-- Join on genesis_info_view to get leaf related fields.
JOIN genesis_info_view AS genesis
     ON leaf.asset_genesis_id = genesis.gen_asset_id
JOIN universe_servers AS server
    ON server.id = log.servers_id
JOIN universe_roots AS root
    ON root.id = log.universe_root_id
WHERE (log.sync_direction = sqlc.narg('sync_direction') OR sqlc.narg('sync_direction') IS NULL)
      AND (log.status = sqlc.narg('status') OR sqlc.narg('status') IS NULL)
      -- Universe leaves WHERE clauses.
      AND (leaf.leaf_node_namespace = sqlc.narg('leaf_namespace') OR sqlc.narg('leaf_namespace') IS NULL)
      AND (leaf.leaf_node_key = sqlc.narg('leaf_node_key') OR sqlc.narg('leaf_node_key') IS NULL);

-- name: DeleteFederationProofSyncLog :exec
WITH selected_server_id AS (
    -- Select the server ids from the universe_servers table for the specified
    -- hosts.
    SELECT id
    FROM universe_servers
    WHERE
        (server_host = sqlc.narg('server_host')
            OR sqlc.narg('server_host') IS NULL)
)
DELETE FROM federation_proof_sync_log
WHERE
    servers_id IN (SELECT id FROM selected_server_id) AND
    (status = sqlc.narg('status')
        OR sqlc.narg('status') IS NULL) AND
    (timestamp >= sqlc.narg('min_timestamp')
        OR sqlc.narg('min_timestamp') IS NULL) AND
    (attempt_counter >= sqlc.narg('min_attempt_counter')
        OR sqlc.narg('min_attempt_counter') IS NULL);

-- name: UpsertMultiverseRoot :one
INSERT INTO multiverse_roots (namespace_root, proof_type)
VALUES (@namespace_root, @proof_type)
ON CONFLICT (namespace_root)
    -- This is a no-op to allow returning the ID.
    DO UPDATE SET namespace_root = EXCLUDED.namespace_root
RETURNING id;

-- name: FetchMultiverseRoot :one
SELECT proof_type, n.hash_key as multiverse_root_hash, n.sum as multiverse_root_sum
FROM multiverse_roots r
JOIN mssmt_roots m
    ON r.namespace_root = m.namespace
JOIN mssmt_nodes n
    ON m.root_hash = n.hash_key AND
       m.namespace = n.namespace
WHERE namespace_root = @namespace_root;

-- name: UpsertMultiverseLeaf :one
INSERT INTO multiverse_leaves (
    multiverse_root_id, asset_id, group_key, leaf_node_key, leaf_node_namespace
) VALUES (
    @multiverse_root_id, @asset_id, @group_key, @leaf_node_key,
    @leaf_node_namespace
)
ON CONFLICT (leaf_node_key, leaf_node_namespace)
    -- This is a no-op to allow returning the ID.
    DO UPDATE SET leaf_node_key = EXCLUDED.leaf_node_key,
                  leaf_node_namespace = EXCLUDED.leaf_node_namespace
RETURNING id;

-- name: DeleteMultiverseLeaf :exec
DELETE FROM multiverse_leaves
WHERE leaf_node_namespace = @namespace AND leaf_node_key = @leaf_node_key;

-- name: DeleteMultiverseRoot :exec
DELETE FROM multiverse_roots
WHERE namespace_root = @namespace_root
AND NOT EXISTS (
    SELECT 1 FROM multiverse_leaves
    WHERE multiverse_root_id = multiverse_roots.id
);

-- name: QueryMultiverseLeaves :many
SELECT r.namespace_root, r.proof_type, l.asset_id, l.group_key, 
       smt_nodes.value AS universe_root_hash, smt_nodes.sum AS universe_root_sum
FROM multiverse_leaves l
JOIN mssmt_nodes smt_nodes
  ON l.leaf_node_key = smt_nodes.key AND
     l.leaf_node_namespace = smt_nodes.namespace
JOIN multiverse_roots r
  ON l.multiverse_root_id = r.id
WHERE r.proof_type = @proof_type AND
      (l.asset_id = @asset_id OR @asset_id IS NULL) AND
      (l.group_key = @group_key OR @group_key IS NULL);

-- name: QueryMultiverseLeafByKey :many
SELECT smt_nodes.value AS universe_root_hash,
       smt_nodes.sum AS universe_root_sum
FROM multiverse_leaves l
JOIN mssmt_nodes smt_nodes
  ON l.leaf_node_key = smt_nodes.key AND
     l.leaf_node_namespace = smt_nodes.namespace
WHERE l.leaf_node_key = @leaf_node_key AND
      l.leaf_node_namespace = @leaf_node_namespace;
