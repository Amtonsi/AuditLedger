CREATE OR REPLACE FUNCTION audit_task_dependency_ready(project uuid, predecessor text)
RETURNS boolean LANGUAGE SQL STABLE
RETURN predecessor IS NULL OR coalesce((
    SELECT status = 'completed' AND NOT coalesce(
        result @> '{"managed_inventory":{"window_closed":true}}'::jsonb
        OR (
            result @> '{"managed_inventory":{"received":0}}'::jsonb
            AND NOT (
                result @> '{"managed_inventory":{"discovery_only":true}}'::jsonb
                OR result @> '{"managed_inventory":{"services":[{"status":"complete"}]}}'::jsonb
                OR result @> '{"managed_inventory":{"services":[{"status":"partial"}]}}'::jsonb
            )
        )
        OR (
            -- An empty network summary is valid. An attempted import with no saved reports is not.
            result @> '{"received":0}'::jsonb
            AND (result @? '$.outcomes[0]' OR result @> '{"stages":{"reports":0}}'::jsonb)
        ), false)
    FROM server_operations
    WHERE project_id = project AND task_id = predecessor::uuid
    ORDER BY created_at DESC, id DESC LIMIT 1
), false);
