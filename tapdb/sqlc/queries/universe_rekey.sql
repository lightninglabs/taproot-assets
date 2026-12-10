-- The queries below serve the programmatic migration that keys universe leaves
-- by asset ID. They are kept apart from the live queries so that changes to
-- those can't change what the migration does.

-- name: FetchUniverseRootsToRekey :many
SELECT id, namespace_root, asset_id, group_key, proof_type
FROM universe_roots
WHERE proof_type IN ('issuance', 'transfer')
ORDER BY namespace_root;

-- name: FetchUniverseLeavesToRekey :many
SELECT leaves.id, leaves.minting_point, leaves.script_key_bytes,
       leaves.asset_genesis_id, leaves.block_height,
       gen.asset_id AS genesis_asset_id, nodes.value AS leaf_value,
       nodes.sum AS leaf_sum
FROM universe_leaves AS leaves
JOIN genesis_info_view AS gen
    ON leaves.asset_genesis_id = gen.gen_asset_id
LEFT JOIN mssmt_nodes AS nodes
    ON leaves.leaf_node_key = nodes.key
       AND leaves.leaf_node_namespace = nodes.namespace
WHERE leaves.leaf_node_namespace = @namespace
  AND leaves.id > @after_id
ORDER BY leaves.id
LIMIT @row_limit;

-- name: UpdateRekeyedUniverseLeaf :exec
UPDATE universe_leaves
SET leaf_node_key = @leaf_node_key,
    leaf_node_namespace = @leaf_node_namespace,
    universe_root_id = @universe_root_id,
    asset_genesis_id = @asset_genesis_id
WHERE id = @id;

-- name: DeleteUniverseLeafByID :exec
DELETE FROM universe_leaves
WHERE id = @id;

-- name: RenameTreeNamespace :exec
UPDATE mssmt_nodes
SET namespace = @new_namespace
WHERE namespace = @old_namespace;

-- name: MoveUniverseEvents :exec
UPDATE universe_events
SET universe_root_id = @new_root_id
WHERE universe_root_id = @old_root_id;

-- name: DeleteUniverseSyncConfig :execrows
DELETE FROM federation_uni_sync_config
WHERE namespace = @namespace;

-- name: DeleteMultiverseLeaves :exec
DELETE FROM multiverse_leaves
WHERE leaf_node_namespace = @namespace;
