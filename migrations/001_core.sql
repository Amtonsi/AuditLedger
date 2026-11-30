CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username text UNIQUE NOT NULL,
    password_hash text NOT NULL
);
CREATE TABLE login_limits (
    fingerprint text PRIMARY KEY,
    window_start timestamptz NOT NULL,
    attempts integer NOT NULL
);
CREATE TABLE sessions (
    token_hash text PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    csrf text NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_expiry ON sessions(expires_at);
CREATE TABLE projects (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
    training boolean NOT NULL DEFAULT false
);
CREATE TABLE memberships (
    project_id uuid NOT NULL REFERENCES projects,
    user_id uuid NOT NULL REFERENCES users,
    role text NOT NULL CHECK (role IN ('administrator', 'operator', 'analyst', 'observer')),
    PRIMARY KEY (project_id, user_id)
);
CREATE INDEX memberships_user ON memberships(user_id);
CREATE TABLE assets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects,
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 120),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id)
);
CREATE TABLE snapshots (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id uuid NOT NULL REFERENCES assets,
    submitter uuid NOT NULL REFERENCES users,
    captured_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    sha256 text NOT NULL CHECK (length(sha256) = 64),
    body jsonb NOT NULL,
    UNIQUE (asset_id, sha256),
    UNIQUE (asset_id, id)
);
CREATE TABLE runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects,
    asset_id uuid NOT NULL,
    snapshot_id uuid NOT NULL,
    submitter uuid NOT NULL REFERENCES users,
    status text NOT NULL DEFAULT 'queued' CHECK (status IN
        ('queued', 'running', 'cancel_requested', 'cancelled', 'completed', 'partial', 'failed')),
    engine_version text NOT NULL,
    rule_pack jsonb NOT NULL,
    rule_sha256 text NOT NULL CHECK (length(rule_sha256) = 64),
    source_revisions jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    FOREIGN KEY (project_id, asset_id) REFERENCES assets(project_id, id),
    FOREIGN KEY (asset_id, snapshot_id) REFERENCES snapshots(asset_id, id)
);
CREATE INDEX runs_project_created ON runs(project_id, created_at DESC, id);
CREATE TABLE tasks (
    run_id uuid PRIMARY KEY REFERENCES runs,
    attempt integer NOT NULL DEFAULT 0,
    worker text,
    lease_until timestamptz,
    CHECK ((worker IS NULL) = (lease_until IS NULL))
);
CREATE INDEX tasks_expiry ON tasks(lease_until) WHERE lease_until IS NOT NULL;
CREATE TABLE attempts (
    run_id uuid NOT NULL REFERENCES tasks,
    fencing_token integer NOT NULL CHECK (fencing_token > 0),
    worker text NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    state text NOT NULL DEFAULT 'running' CHECK (state IN
        ('running', 'completed', 'cancelled', 'expired')),
    result_hash text,
    PRIMARY KEY (run_id, fencing_token)
);
CREATE TABLE results (
    run_id uuid NOT NULL REFERENCES runs,
    rule_id text NOT NULL,
    rule_version text NOT NULL,
    status text NOT NULL CHECK (status IN
        ('detected', 'not_detected', 'not_applicable', 'unknown', 'error', 'skipped')),
    confidence text,
    severity text NOT NULL,
    reason text NOT NULL,
    actual jsonb,
    expected jsonb,
    PRIMARY KEY (run_id, rule_id)
);
CREATE TABLE evidence (
    run_id uuid NOT NULL,
    rule_id text NOT NULL,
    source text NOT NULL,
    method text NOT NULL,
    observed_at timestamptz NOT NULL,
    sha256 text NOT NULL,
    fragment jsonb NOT NULL,
    redacted boolean NOT NULL,
    PRIMARY KEY (run_id, rule_id),
    FOREIGN KEY (run_id, rule_id) REFERENCES results
);
CREATE TABLE audit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id uuid REFERENCES projects,
    user_id uuid REFERENCES users,
    event text NOT NULL,
    object_id uuid,
    created_at timestamptz NOT NULL DEFAULT now()
);
