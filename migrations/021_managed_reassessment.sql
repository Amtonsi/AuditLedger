ALTER TABLE managed_inventory_snapshots ADD COLUMN origin_snapshot_id uuid;
ALTER TABLE managed_inventory_snapshots ADD UNIQUE (project_id, id);
ALTER TABLE managed_inventory_snapshots ADD FOREIGN KEY (project_id, origin_snapshot_id)
    REFERENCES managed_inventory_snapshots(project_id, id) ON DELETE CASCADE;
CREATE INDEX managed_inventory_reassessments ON managed_inventory_snapshots(project_id, origin_snapshot_id, captured_at DESC)
    WHERE origin_snapshot_id IS NOT NULL;
