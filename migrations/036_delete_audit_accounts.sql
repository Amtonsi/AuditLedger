DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'audit_runtime') THEN
        GRANT DELETE ON audit_accounts TO audit_runtime;
    END IF;
END $$;
