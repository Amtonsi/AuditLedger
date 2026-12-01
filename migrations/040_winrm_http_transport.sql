ALTER TABLE managed_inventory_snapshots DROP CONSTRAINT managed_inventory_snapshots_transport_check;
ALTER TABLE managed_inventory_snapshots ADD CHECK (transport IN ('ssh', 'winrm', 'rpc', 'winrm-http'));
