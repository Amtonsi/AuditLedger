ALTER TABLE project_tasks DROP CONSTRAINT project_tasks_mode_check;
ALTER TABLE project_tasks ADD CHECK (mode IN ('inventory', 'signed_exports', 'pipeline', 'managed_inventory'));
ALTER TABLE project_tasks ADD COLUMN inventory_group text;
ALTER TABLE project_tasks ADD CHECK ((mode = 'managed_inventory') = (inventory_group IS NOT NULL));

ALTER TABLE server_operations ADD UNIQUE (project_id, id);

CREATE TABLE managed_inventory_snapshots (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    operation_id uuid NOT NULL,
    asset inet NOT NULL,
    hostname text NOT NULL,
    platform text NOT NULL CHECK (platform IN ('windows', 'linux')),
    transport text NOT NULL CHECK (transport IN ('ssh', 'winrm')),
    identity text NOT NULL,
    report jsonb NOT NULL,
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    captured_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (operation_id, asset),
    FOREIGN KEY (project_id, operation_id) REFERENCES server_operations(project_id, id) ON DELETE CASCADE
);

CREATE INDEX managed_inventory_recent ON managed_inventory_snapshots(project_id, captured_at DESC, id DESC);
CREATE INDEX managed_inventory_nodes ON managed_inventory_snapshots(project_id, asset, captured_at DESC, id DESC);
