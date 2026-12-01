SET LOCAL statement_timeout = '15min';

-- Preserve the same trimmed, case-insensitive product keys used by the assessment query.
CREATE FUNCTION catalog_bdu_products(record jsonb)
RETURNS text[]
LANGUAGE SQL IMMUTABLE PARALLEL SAFE
RETURN ARRAY(
    SELECT lower(btrim(value #>> '{}'))
    FROM jsonb_path_query(record,
        '$.fields[*] ? (@.name == "vulnerable_software").children[*].children[*] ? (@.name == "name").text'
    ) AS value
);

CREATE INDEX catalog_records_bdu_products ON catalog_records
USING gin (catalog_bdu_products(normalized))
WHERE kind = 'vulnerability';
