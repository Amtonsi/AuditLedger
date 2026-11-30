ALTER TABLE project_tasks DROP CONSTRAINT project_tasks_mode_check;
ALTER TABLE project_tasks ADD CHECK (mode IN ('inventory', 'signed_exports', 'pipeline'));
ALTER TABLE project_tasks ADD COLUMN window_policy jsonb NOT NULL DEFAULT '{"timezone":"UTC","allow":[],"deny":[]}';
ALTER TABLE project_tasks ADD COLUMN parallelism integer NOT NULL DEFAULT 4 CHECK (parallelism BETWEEN 1 AND 4);
ALTER TABLE project_tasks ADD COLUMN scheduled_by uuid REFERENCES users;
UPDATE project_tasks SET scheduled_by = created_by;
ALTER TABLE project_tasks ALTER COLUMN scheduled_by SET NOT NULL;

DROP INDEX server_active_maintenance;
CREATE UNIQUE INDEX server_active_maintenance ON server_operations(kind, (coalesce(payload->>'profile', '')))
    WHERE task_id IS NULL AND status IN ('queued', 'running');

CREATE TABLE project_task_receipts (
    operation_id uuid NOT NULL REFERENCES server_operations ON DELETE CASCADE,
    source_key text NOT NULL,
    outcome jsonb NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (operation_id, source_key)
);

CREATE FUNCTION audit_task_window_open(policy jsonb, instant timestamptz)
RETURNS boolean LANGUAGE SQL STABLE STRICT PARALLEL SAFE
RETURN (
    WITH local_time AS (SELECT timezone(policy->>'timezone', instant) AS t),
    week AS (SELECT (extract(isodow FROM t)::integer - 1) * 1440 +
        extract(hour FROM t)::integer * 60 + extract(minute FROM t)::integer AS m FROM local_time)
    SELECT (jsonb_array_length(policy->'allow') = 0 OR EXISTS (
        SELECT 1 FROM jsonb_array_elements(policy->'allow') AS slot, week
        WHERE m >= (slot->>0)::integer AND m < (slot->>1)::integer
    )) AND NOT EXISTS (
        SELECT 1 FROM jsonb_array_elements(policy->'deny') AS slot, week
        WHERE m >= (slot->>0)::integer AND m < (slot->>1)::integer
    )
);
