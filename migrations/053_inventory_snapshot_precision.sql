-- timestamptz stores whole microseconds. Writers truncate the instant before
-- binding it and keep the remaining nanoseconds separately. For old reports
-- the stored microsecond is the best available key; never inspect sealed JSON.
ALTER TABLE managed_inventory_snapshots
    ADD COLUMN facts_submicro_ns smallint NOT NULL DEFAULT 0
        CHECK (facts_submicro_ns BETWEEN 0 AND 999 AND
               (facts_captured_at IS NOT NULL OR facts_submicro_ns = 0));

DROP INDEX managed_inventory_current;
CREATE INDEX managed_inventory_current
ON managed_inventory_snapshots
    (project_id, asset, (coalesce(facts_captured_at, captured_at)) DESC,
     facts_submicro_ns DESC, captured_at DESC, id DESC)
WHERE origin_snapshot_id IS NULL;
