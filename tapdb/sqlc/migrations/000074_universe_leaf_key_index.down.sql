DROP INDEX IF EXISTS universe_leaves_namespace_minting_script;

DROP INDEX IF EXISTS universe_leaves_unique_namespace_key;

CREATE UNIQUE INDEX IF NOT EXISTS
    universe_leaves_unique_minting_script_namespace
    ON universe_leaves (minting_point, script_key_bytes, leaf_node_namespace);
