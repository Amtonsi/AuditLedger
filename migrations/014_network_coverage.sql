CREATE TABLE network_coverage_settings (
    project_id uuid PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    scope text NOT NULL DEFAULT '',
    observation_hours integer NOT NULL CHECK (observation_hours BETWEEN 1 AND 8760),
    inventory_hours integer NOT NULL CHECK (inventory_hours BETWEEN 1 AND 8760),
    audit_hours integer NOT NULL CHECK (audit_hours BETWEEN 1 AND 8760),
    signed_only boolean NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE network_inventory_feeds (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('ad', 'dhcp', 'cmdb')),
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 80),
    sha256 text NOT NULL,
    hosts jsonb NOT NULL,
    skipped integer NOT NULL CHECK (skipped >= 0),
    imported_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, kind, label)
);

CREATE TABLE node_read_outcomes (
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    source_key text NOT NULL,
    asset text NOT NULL,
    source_name text NOT NULL,
    status integer NOT NULL CHECK (status BETWEEN 200 AND 599),
    message text NOT NULL,
    attempted_at timestamptz NOT NULL,
    PRIMARY KEY (project_id, source_key)
);

ALTER TABLE oval_reports ADD COLUMN collector_evidence jsonb;
ALTER TABLE applicability_reports ADD COLUMN collector_evidence jsonb;
CREATE INDEX oval_reports_coverage ON oval_reports(project_id, asset, created_at DESC, id);
CREATE INDEX applicability_reports_coverage ON applicability_reports(project_id, asset, created_at DESC, id);
