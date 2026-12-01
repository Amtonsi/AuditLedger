ALTER TABLE server_operations DROP CONSTRAINT server_operations_kind_check;
ALTER TABLE server_operations ADD CONSTRAINT server_operations_kind_check
    CHECK (kind IN ('task', 'bdu', 'bda', 'cve', 'nvd-cve', 'nvd-cpe', 'nvd-match', 'oval', 'software'));
