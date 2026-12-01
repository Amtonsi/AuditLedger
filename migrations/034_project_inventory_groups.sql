ALTER TABLE projects ADD COLUMN inventory_groups jsonb NOT NULL DEFAULT '[]';
ALTER TABLE projects ADD CHECK (jsonb_typeof(inventory_groups) = 'array');
