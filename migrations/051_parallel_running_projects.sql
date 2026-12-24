DROP INDEX server_running_project;
CREATE INDEX server_running_project ON server_operations(project_id)
    WHERE kind IN ('task', 'snapshot-folder') AND status = 'running';
