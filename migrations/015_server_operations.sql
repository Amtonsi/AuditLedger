ALTER TABLE users ADD COLUMN server_admin boolean NOT NULL DEFAULT false;

CREATE TABLE project_tasks (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    created_by uuid NOT NULL REFERENCES users,
    name text NOT NULL,
    mode text NOT NULL CHECK (mode IN ('inventory', 'signed_exports')),
    scope text NOT NULL DEFAULT '',
    platform text NOT NULL CHECK (platform IN ('any', 'windows', 'linux')),
    interval_minutes integer NOT NULL CHECK (interval_minutes BETWEEN 0 AND 43200),
    next_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id)
);

CREATE TABLE server_operations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL CHECK (kind IN ('task', 'bdu', 'bda', 'cve', 'oval', 'software')),
    project_id uuid,
    task_id uuid,
    requested_by uuid NOT NULL REFERENCES users,
    payload jsonb NOT NULL DEFAULT '{}',
    status text NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    result jsonb,
    error text,
    CHECK ((kind = 'task' AND task_id IS NOT NULL AND project_id IS NOT NULL) OR
           (kind <> 'task' AND task_id IS NULL AND project_id IS NULL)),
    FOREIGN KEY (project_id, task_id) REFERENCES project_tasks(project_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX server_active_task ON server_operations(task_id)
    WHERE task_id IS NOT NULL AND status IN ('queued', 'running');
CREATE UNIQUE INDEX server_active_maintenance ON server_operations(kind)
    WHERE task_id IS NULL AND status IN ('queued', 'running');
CREATE INDEX server_queued_operations ON server_operations(created_at, id) WHERE status = 'queued';
CREATE INDEX server_task_history ON server_operations(project_id, task_id, created_at DESC);
