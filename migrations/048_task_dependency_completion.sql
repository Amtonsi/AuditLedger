CREATE OR REPLACE FUNCTION audit_task_dependency_ready(project uuid, predecessor text)
RETURNS boolean LANGUAGE SQL STABLE
RETURN predecessor IS NULL OR coalesce((
    SELECT status = 'completed'
           AND NOT coalesce(result @> '{"managed_inventory":{"window_closed":true}}'::jsonb, false)
    FROM server_operations
    WHERE project_id = project AND task_id = predecessor::uuid
    ORDER BY created_at DESC, id DESC LIMIT 1
), false);
