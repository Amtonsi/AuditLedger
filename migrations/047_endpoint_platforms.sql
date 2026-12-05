ALTER TABLE endpoint_collectors
    ADD COLUMN platform text NOT NULL DEFAULT 'windows' CHECK (platform IN ('windows', 'linux')),
    ADD COLUMN detected_os text,
    ALTER COLUMN windows_version DROP NOT NULL;

ALTER TABLE endpoint_collectors ADD CHECK (platform = 'windows' OR windows_version IS NULL);
