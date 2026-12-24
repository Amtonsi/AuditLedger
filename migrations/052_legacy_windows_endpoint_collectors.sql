ALTER TABLE endpoint_collectors
    DROP CONSTRAINT endpoint_collectors_windows_version_check,
    ADD CONSTRAINT endpoint_collectors_windows_version_check
        CHECK (windows_version IN ('7', 'XP', '10', '11'));
