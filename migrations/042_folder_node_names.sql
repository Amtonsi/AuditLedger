ALTER TABLE managed_inventory_snapshots ADD COLUMN dns_name text;
ALTER TABLE managed_inventory_snapshots ADD COLUMN netbios_name text;

CREATE INDEX managed_inventory_folder_names
    ON managed_inventory_snapshots(project_id, asset, captured_at DESC, id DESC)
    WHERE transport = 'offline' AND origin_snapshot_id IS NULL;
