CREATE TABLE applicability_reports (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects,
    submitter uuid NOT NULL REFERENCES users,
    asset text NOT NULL,
    input_sha256 text NOT NULL,
    ruleset text NOT NULL,
    inventory jsonb NOT NULL,
    results jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX applicability_reports_project_created ON applicability_reports(project_id, created_at DESC);
CREATE INDEX applicability_reports_asset_created ON applicability_reports(project_id, asset, created_at DESC);
