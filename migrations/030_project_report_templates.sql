CREATE TABLE project_report_templates (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    severities text[] NOT NULL CHECK (severities <@ ARRAY['critical', 'high', 'medium', 'low', 'info', 'unknown']),
    sections text[] NOT NULL CHECK (cardinality(sections) > 0 AND sections <@ ARRAY['nodes', 'findings', 'services', 'catalogs']),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, id)
);

CREATE UNIQUE INDEX project_report_templates_name ON project_report_templates(project_id, lower(name));

ALTER TABLE project_tasks ADD COLUMN report_template_id uuid;
ALTER TABLE project_tasks ADD FOREIGN KEY (project_id, report_template_id)
    REFERENCES project_report_templates(project_id, id) ON DELETE SET NULL (report_template_id);
ALTER TABLE project_tasks ADD CHECK (report_template_id IS NULL OR
    (export_directory IS NOT NULL AND export_format IN ('pdf', 'html')));
