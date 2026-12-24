ALTER TABLE project_tasks DROP CONSTRAINT project_tasks_parallelism_check;
ALTER TABLE project_tasks ADD CONSTRAINT project_tasks_parallelism_check CHECK (parallelism > 0);

ALTER TABLE assessment_profiles DROP CONSTRAINT assessment_profiles_parallelism_check;
ALTER TABLE assessment_profiles ADD CONSTRAINT assessment_profiles_parallelism_check CHECK (parallelism > 0);
