ALTER TABLE server_operations DROP CONSTRAINT server_operations_kind_check;
ALTER TABLE server_operations ADD CHECK
    (kind IN ('task', 'snapshot-folder', 'bdu', 'bda', 'cve', 'nvd-cve', 'nvd-cpe', 'nvd-match', 'oval', 'software'));
ALTER TABLE server_operations DROP CONSTRAINT server_operations_check;
ALTER TABLE server_operations DROP CONSTRAINT server_operations_check1;
ALTER TABLE server_operations ADD CHECK (
    (kind = 'task' AND task_id IS NOT NULL AND project_id IS NOT NULL) OR
    (kind = 'snapshot-folder' AND task_id IS NULL AND project_id IS NOT NULL) OR
    (kind NOT IN ('task', 'snapshot-folder') AND task_id IS NULL AND project_id IS NULL)
);
ALTER TABLE server_operations ADD FOREIGN KEY (project_id) REFERENCES projects ON DELETE CASCADE;
ALTER TABLE server_operations ADD CONSTRAINT server_operations_worker_slot_check CHECK
    (worker_slot IS NULL OR (kind IN ('task', 'snapshot-folder') AND worker_slot > 0));

DROP INDEX server_running_project;
CREATE UNIQUE INDEX server_running_project ON server_operations(project_id)
    WHERE kind IN ('task', 'snapshot-folder') AND status = 'running';
DROP INDEX server_active_maintenance;
CREATE UNIQUE INDEX server_active_maintenance ON server_operations(kind, (coalesce(payload->>'profile', '')))
    WHERE project_id IS NULL AND status IN ('queued', 'running');
CREATE UNIQUE INDEX server_active_snapshot_folder ON server_operations(project_id)
    WHERE kind = 'snapshot-folder' AND status IN ('queued', 'running');

ALTER TABLE managed_inventory_snapshots DROP CONSTRAINT managed_inventory_snapshots_transport_check;
ALTER TABLE managed_inventory_snapshots ADD CHECK (transport IN ('ssh', 'winrm', 'rpc', 'winrm-http', 'offline'));
