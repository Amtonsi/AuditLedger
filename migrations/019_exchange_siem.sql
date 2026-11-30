CREATE TABLE project_exchange_origins (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    origin_project uuid NOT NULL,
    label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 120),
    public_key text NOT NULL CHECK (public_key ~ '^[0-9a-f]{64}$'),
    enabled boolean NOT NULL DEFAULT true,
    PRIMARY KEY (project_id, origin_project)
);

CREATE TABLE project_exchange_reports (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    origin_project uuid NOT NULL,
    origin_run uuid NOT NULL,
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    signer text NOT NULL CHECK (signer ~ '^[0-9a-f]{64}$'),
    title text NOT NULL,
    finished_at timestamptz NOT NULL,
    nodes integer NOT NULL CHECK (nodes BETWEEN 0 AND 128),
    received integer NOT NULL CHECK (received BETWEEN 0 AND nodes),
    findings integer NOT NULL CHECK (findings BETWEEN 0 AND 24000),
    payload_size integer NOT NULL CHECK (payload_size BETWEEN 1 AND 8388608),
    payload jsonb NOT NULL,
    imported_by uuid NOT NULL REFERENCES users,
    imported_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, origin_project, origin_run),
    FOREIGN KEY (project_id, origin_project) REFERENCES project_exchange_origins(project_id, origin_project)
);

CREATE INDEX project_exchange_feed ON project_exchange_reports(project_id, imported_at DESC, id DESC);

CREATE TABLE project_siem_templates (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    selection text NOT NULL CHECK (selection IN ('all', 'confirmed', 'uncertain')),
    titles boolean NOT NULL,
    references_enabled boolean NOT NULL,
    diagnostics boolean NOT NULL,
    policies boolean NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX project_siem_templates_name ON project_siem_templates(project_id, lower(name));
