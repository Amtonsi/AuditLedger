CREATE TABLE catalog_sources (
    name text PRIMARY KEY,
    active_revision uuid,
    last_attempt timestamptz,
    last_success timestamptz,
    last_error text
);
CREATE TABLE catalog_revisions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    source text NOT NULL REFERENCES catalog_sources(name),
    content_sha256 text NOT NULL,
    revision_label text NOT NULL,
    coverage text NOT NULL CHECK (coverage IN ('selection', 'complete')),
    record_count integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source, id),
    UNIQUE (source, content_sha256)
);
ALTER TABLE catalog_sources ADD FOREIGN KEY (name, active_revision) REFERENCES catalog_revisions(source, id);
CREATE TABLE catalog_documents (
    revision_id uuid NOT NULL REFERENCES catalog_revisions,
    original_name text NOT NULL,
    upstream_url text NOT NULL,
    original bytea NOT NULL,
    sha256 text NOT NULL,
    PRIMARY KEY (revision_id, original_name)
);
CREATE TABLE catalog_records (
    revision_id uuid NOT NULL REFERENCES catalog_revisions,
    external_id text NOT NULL,
    kind text NOT NULL,
    normalized jsonb NOT NULL,
    original_name text NOT NULL,
    sha256 text NOT NULL,
    PRIMARY KEY (revision_id, external_id),
    FOREIGN KEY (revision_id, original_name) REFERENCES catalog_documents
);
CREATE INDEX catalog_records_id ON catalog_records(external_id, revision_id);
INSERT INTO catalog_sources(name) VALUES ('bdu'), ('bda'), ('cve'), ('nvd-cve'), ('nvd-cpe'), ('nvd-match');
