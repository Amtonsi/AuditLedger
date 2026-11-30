CREATE TABLE network_observations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects,
    submitter uuid NOT NULL REFERENCES users,
    source text NOT NULL CHECK (source IN ('nmap', 'wireshark')),
    sha256 text NOT NULL CHECK (length(sha256) = 64),
    summary jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, source, sha256)
);
CREATE INDEX network_observations_project_created
    ON network_observations(project_id, created_at DESC, id);