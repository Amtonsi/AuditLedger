SET LOCAL statement_timeout = '15min';

CREATE TABLE catalog_cve_product_names (
    revision_id uuid NOT NULL,
    product text NOT NULL,
    external_id text NOT NULL,
    PRIMARY KEY (revision_id, product, external_id),
    FOREIGN KEY (revision_id, external_id)
        REFERENCES catalog_records(revision_id, external_id) ON DELETE CASCADE
);

INSERT INTO catalog_cve_product_names (revision_id, product, external_id)
SELECT revision_id, product, external_id
FROM catalog_records
CROSS JOIN LATERAL unnest(catalog_cve_products(normalized)) AS product
WHERE normalized->>'state' = 'PUBLISHED' AND external_id LIKE 'CVE-%' AND product <> ''
ON CONFLICT DO NOTHING;

CREATE INDEX catalog_cve_product_records ON catalog_cve_product_names (revision_id, external_id);

CREATE FUNCTION catalog_update_cve_product_names()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        DELETE FROM catalog_cve_product_names
        WHERE revision_id = OLD.revision_id AND external_id = OLD.external_id;
    END IF;
    IF NEW.normalized->>'state' = 'PUBLISHED' AND NEW.external_id LIKE 'CVE-%' THEN
        INSERT INTO catalog_cve_product_names (revision_id, product, external_id)
        SELECT NEW.revision_id, product, NEW.external_id
        FROM unnest(catalog_cve_products(NEW.normalized)) AS product
        WHERE product <> ''
        ON CONFLICT DO NOTHING;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER catalog_cve_product_names_sync
AFTER INSERT OR UPDATE OF normalized ON catalog_records
FOR EACH ROW EXECUTE FUNCTION catalog_update_cve_product_names();

DROP INDEX catalog_records_cve_products;
