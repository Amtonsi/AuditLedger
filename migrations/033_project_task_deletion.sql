ALTER TABLE project_tasks ADD COLUMN deleted_at timestamptz;
ALTER TABLE project_tasks ADD CHECK (deleted_at IS NULL OR (next_at IS NULL AND scheduled_start IS NULL));
