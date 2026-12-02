-- A universe leaf is identified by its position in the universe tree.
-- Leaves under one outpoint and script key are distinct when their tree keys
-- differ.
DROP INDEX IF EXISTS universe_leaves_unique_minting_script_namespace;

CREATE UNIQUE INDEX IF NOT EXISTS universe_leaves_unique_namespace_key
    ON universe_leaves (leaf_node_namespace, leaf_node_key);

CREATE INDEX IF NOT EXISTS universe_leaves_namespace_minting_script
    ON universe_leaves (leaf_node_namespace, minting_point, script_key_bytes);
