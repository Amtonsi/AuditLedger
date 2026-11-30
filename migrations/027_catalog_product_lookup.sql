SET LOCAL statement_timeout = '15min';

CREATE FUNCTION catalog_cve_products(record jsonb)
RETURNS text[]
LANGUAGE SQL IMMUTABLE PARALLEL SAFE
RETURN ARRAY(
    SELECT lower(btrim(value #>> '{}'))
    FROM jsonb_path_query(record, '$.containers[*] ? (@.origin == "cna").data.affected[*].product') AS value
    WHERE jsonb_typeof(value) = 'string'
);

CREATE INDEX catalog_records_cve_products ON catalog_records
USING gin (catalog_cve_products(normalized))
WHERE normalized->>'state' = 'PUBLISHED';
