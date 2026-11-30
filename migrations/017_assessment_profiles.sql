CREATE TABLE assessment_profiles (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    mode text NOT NULL CHECK (mode IN ('inventory', 'signed_exports', 'pipeline')),
    platform text NOT NULL CHECK (platform IN ('any', 'windows', 'linux')),
    parallelism integer NOT NULL CHECK (parallelism BETWEEN 1 AND 4),
    UNIQUE (project_id, id)
);

CREATE UNIQUE INDEX assessment_profiles_name ON assessment_profiles(project_id, lower(name));
ALTER TABLE project_tasks ADD COLUMN assessment_profile_id uuid;
ALTER TABLE project_tasks ADD FOREIGN KEY (project_id, assessment_profile_id)
    REFERENCES assessment_profiles(project_id, id);
