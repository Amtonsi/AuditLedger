CREATE TABLE session_idle_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    minutes integer NOT NULL DEFAULT 5 CHECK (minutes BETWEEN 1 AND 480)
);

INSERT INTO session_idle_policy DEFAULT VALUES;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'audit_runtime') THEN
        GRANT SELECT, UPDATE (minutes) ON session_idle_policy TO audit_runtime;
    END IF;
END $$;
