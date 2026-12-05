CREATE TABLE snapshot_folder_paths (
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    collection_id text NOT NULL,
    path text NOT NULL CHECK (char_length(path) BETWEEN 1 AND 1024),
    PRIMARY KEY (project_id, collection_id)
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'audit_runtime') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON snapshot_folder_paths TO audit_runtime;
    END IF;
END $$;
