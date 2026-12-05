ALTER TABLE managed_inventory_snapshots ADD COLUMN facts_captured_at timestamptz;

CREATE INDEX managed_inventory_current
ON managed_inventory_snapshots
    (project_id, asset, (coalesce(facts_captured_at, captured_at)) DESC, captured_at DESC, id DESC)
WHERE origin_snapshot_id IS NULL;
