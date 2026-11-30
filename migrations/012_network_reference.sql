CREATE TABLE network_baselines (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects,
    submitted_by uuid NOT NULL REFERENCES users,
    sha256 text NOT NULL CHECK (length(sha256) = 64),
    inventory jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX network_baselines_project_recent ON network_baselines(project_id, created_at DESC, id DESC);
