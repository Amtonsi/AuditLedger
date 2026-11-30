ALTER TABLE catalog_revisions ADD COLUMN manifest jsonb;
ALTER TABLE catalog_revisions ADD COLUMN signer_sha256 text
    CHECK (signer_sha256 IS NULL OR length(signer_sha256) = 64);
