ALTER TABLE project_tasks
    ADD COLUMN scheduled_start timestamptz,
    ADD COLUMN export_directory text,
    ADD COLUMN export_format text NOT NULL DEFAULT 'pdf' CHECK (export_format IN ('pdf', 'html', 'xml'));

CREATE INDEX project_tasks_due ON project_tasks(next_at, id) WHERE next_at IS NOT NULL;
