CREATE TABLE data_retention_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    reports_days integer NOT NULL DEFAULT 0 CHECK (reports_days BETWEEN 0 AND 36500),
    catalogs_days integer NOT NULL DEFAULT 0 CHECK (catalogs_days BETWEEN 0 AND 36500),
    next_at timestamptz,
    last_at timestamptz,
    last_deleted_at timestamptz,
    last_deleted jsonb NOT NULL DEFAULT '{}',
    last_error boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO data_retention_policy DEFAULT VALUES;

CREATE INDEX retention_observations_date ON network_observations(created_at);
CREATE INDEX retention_segmentation_observation ON segmentation_reports(observation_id);
CREATE INDEX retention_local_origins ON runs(origin_run_id) WHERE origin_run_id IS NOT NULL;
CREATE INDEX retention_rule_snapshots ON runs(snapshot_id);
CREATE INDEX retention_remediation_reports ON remediation_tracking(baseline_report_id);
CREATE INDEX retention_managed_snapshots_date ON managed_inventory_snapshots(captured_at);
CREATE INDEX retention_operations_finished ON server_operations(finished_at)
    WHERE status IN ('completed', 'failed', 'cancelled');
