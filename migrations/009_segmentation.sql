CREATE TABLE segmentation_reports (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects,
    submitter uuid NOT NULL REFERENCES users,
    observation_id uuid NOT NULL REFERENCES network_observations,
    policy_sha256 text NOT NULL CHECK (length(policy_sha256) = 64),
    evidence_sha256 text NOT NULL CHECK (length(evidence_sha256) = 64),
    evaluator_version integer NOT NULL CHECK (evaluator_version > 0),
    policy jsonb NOT NULL,
    results jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, observation_id, policy_sha256, evidence_sha256, evaluator_version)
);
CREATE INDEX segmentation_reports_project_created ON segmentation_reports(project_id, created_at DESC, id);
