CREATE TABLE endpoint_collectors (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    asset inet NOT NULL,
    hostname text NOT NULL,
    windows_version text NOT NULL CHECK (windows_version IN ('10', '11')),
    credential_sha256 text NOT NULL CHECK (credential_sha256 ~ '^[0-9a-f]{64}$'),
    last_seen timestamptz,
    enabled boolean NOT NULL DEFAULT true,
    UNIQUE (project_id, asset),
    UNIQUE (project_id, id)
);

CREATE TABLE endpoint_collection_requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL,
    collector_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'leased', 'ready', 'consumed', 'expired')),
    snapshot jsonb,
    snapshot_sha256 text,
    UNIQUE (operation_id, collector_id),
    FOREIGN KEY (project_id, collector_id) REFERENCES endpoint_collectors(project_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, operation_id) REFERENCES server_operations(project_id, id) ON DELETE CASCADE
);
CREATE INDEX endpoint_collection_poll ON endpoint_collection_requests (collector_id, status, expires_at);

ALTER TABLE managed_inventory_snapshots DROP CONSTRAINT managed_inventory_snapshots_transport_check;
ALTER TABLE managed_inventory_snapshots ADD CHECK (transport IN ('ssh', 'winrm', 'rpc', 'winrm-http', 'offline', 'agent'));

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'audit_runtime') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON endpoint_collectors, endpoint_collection_requests TO audit_runtime;
    END IF;
END
$$;
