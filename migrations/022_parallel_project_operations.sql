ALTER TABLE server_operations ADD COLUMN worker_slot smallint
    CHECK (worker_slot IS NULL OR (kind = 'task' AND worker_slot > 0));

CREATE UNIQUE INDEX server_running_project ON server_operations(project_id)
    WHERE kind = 'task' AND status = 'running';
CREATE UNIQUE INDEX server_running_worker_slot ON server_operations(worker_slot)
    WHERE worker_slot IS NOT NULL AND status = 'running';
