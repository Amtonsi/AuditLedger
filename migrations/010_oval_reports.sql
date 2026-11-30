CREATE TABLE oval_reports (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects,
    submitter uuid NOT NULL REFERENCES users,
    asset text NOT NULL,
    platform text NOT NULL CHECK (platform IN ('windows', 'linux')),
    source_key text NOT NULL,
    source_name text NOT NULL,
    input_sha256 text NOT NULL CHECK (length(input_sha256) = 64),
    report jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, asset, platform, source_key, input_sha256)
);
CREATE INDEX oval_reports_project_created ON oval_reports(project_id, created_at DESC, id);
CREATE INDEX oval_reports_asset_created ON oval_reports(project_id, asset, created_at DESC, id);
