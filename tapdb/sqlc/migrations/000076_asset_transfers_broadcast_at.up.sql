-- Record when a transfer's anchor transaction was successfully broadcast to
-- the network (unix seconds). NULL means the anchor has not yet been
-- broadcast, or broadcast was skipped because an external system owns
-- publication.
ALTER TABLE asset_transfers
    ADD COLUMN broadcast_at BIGINT;
