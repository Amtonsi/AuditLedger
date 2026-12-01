CREATE TABLE audit_accounts (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
    username text NOT NULL CHECK (length(username) BETWEEN 1 AND 80),
    encrypted_password bytea NOT NULL,
    revision uuid NOT NULL,
    UNIQUE (project_id, label)
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'audit_runtime') THEN
        GRANT SELECT, INSERT, UPDATE ON audit_accounts TO audit_runtime;
    END IF;
END $$;
