ALTER TABLE managed_inventory_snapshots
    ADD COLUMN device_role text CHECK (device_role IN ('workstation', 'server'));
