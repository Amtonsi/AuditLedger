ALTER TABLE applicability_reports ADD UNIQUE (project_id, id);

CREATE TABLE remediation_tracking (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects,
    asset text NOT NULL,
    reference text NOT NULL,
    baseline_report_id uuid NOT NULL,
    due_date date NOT NULL,
    note text NOT NULL CHECK (char_length(note) BETWEEN 1 AND 600),
    updated_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (project_id, baseline_report_id) REFERENCES applicability_reports(project_id, id),
    UNIQUE (project_id, asset, reference)
);

CREATE INDEX remediation_tracking_reference ON remediation_tracking(reference, project_id);
