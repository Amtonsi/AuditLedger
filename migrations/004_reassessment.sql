ALTER TABLE runs ADD COLUMN operation text NOT NULL DEFAULT 'assessment'
    CHECK (operation IN ('assessment', 'reassessment'));
ALTER TABLE runs ADD COLUMN origin_run_id uuid;
ALTER TABLE runs ADD UNIQUE (project_id, id);
ALTER TABLE runs ADD FOREIGN KEY (project_id, origin_run_id) REFERENCES runs(project_id, id);
ALTER TABLE runs ADD CHECK ((operation = 'reassessment') = (origin_run_id IS NOT NULL));
