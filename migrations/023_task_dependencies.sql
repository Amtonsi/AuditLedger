ALTER TABLE project_tasks ADD COLUMN after_task_id uuid;
ALTER TABLE project_tasks ADD COLUMN exclusive boolean NOT NULL DEFAULT false;
ALTER TABLE project_tasks ADD CHECK (after_task_id IS DISTINCT FROM id);
ALTER TABLE project_tasks ADD FOREIGN KEY (project_id, after_task_id)
    REFERENCES project_tasks(project_id, id) ON DELETE SET NULL (after_task_id);

CREATE FUNCTION audit_task_dependency_ready(project uuid, predecessor text)
RETURNS boolean LANGUAGE SQL STABLE
RETURN predecessor IS NULL OR coalesce((
    SELECT status = 'completed' FROM server_operations
    WHERE project_id = project AND task_id = predecessor::uuid
    ORDER BY created_at DESC, id DESC LIMIT 1
), false);
