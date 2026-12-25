-- Select the latest eligible row per address before reading large JSON reports.
-- The caller supplies a one-row CTE named target(project_id).
SELECT DISTINCT ON (asset) id, asset, created_at, collector_evidence, kind, complete, checked_at
FROM (
    SELECT o.id, o.asset, o.created_at, o.collector_evidence, 'oval' AS kind,
           coalesce((
               (o.report->'counts'->>'true' ~ '^[1-9][0-9]*$'
                OR o.report->'counts'->>'false' ~ '^[1-9][0-9]*$'
                OR o.report->'counts'->>'not applicable' ~ '^[1-9][0-9]*$'
                OR jsonb_array_length(o.policies) > 0)
               AND coalesce(o.report->'counts'->>'unknown', '0') = '0'
               AND coalesce(o.report->'counts'->>'error', '0') = '0'
               AND coalesce(o.report->'counts'->>'not evaluated', '0') = '0'
               AND coalesce(o.report->'counts'->>'unclassified', '0') = '0'
               AND NOT EXISTS (
                   SELECT FROM jsonb_array_elements(o.policies) AS p(value)
                   WHERE coalesce(p.value->>'result', '') NOT IN ('true', 'false', 'not applicable')
               )
           ), false) AS complete,
           CASE WHEN o.report->'evaluation' ? 'facts_sha256' THEN o.report->'evaluation'->>'facts_at'
                ELSE o.report->>'completed_at' END AS checked_at
    FROM (
        SELECT DISTINCT ON (asset) id, asset, created_at, collector_evidence, report,
               CASE WHEN jsonb_typeof(report->'policy_results') = 'array'
                    THEN report->'policy_results' ELSE '[]'::jsonb END AS policies
        FROM oval_reports WHERE project_id = (SELECT project_id FROM target)
        ORDER BY asset, created_at DESC, id DESC
    ) o
    UNION ALL
    SELECT i.id, i.asset, i.created_at, i.collector_evidence, 'inventory' AS kind,
           coalesce(i.inventory->>'completeness' = 'complete'
                    AND i.results <> '[]'::jsonb
                    AND NOT i.results @> '[{"status":"unknown"}]'::jsonb, false) AS complete,
           i.inventory->>'captured_at' AS checked_at
    FROM (
        SELECT DISTINCT asset FROM applicability_reports
        WHERE project_id = (SELECT project_id FROM target)
    ) assets
    CROSS JOIN LATERAL (
        SELECT id, asset, created_at, collector_evidence, inventory, results
        FROM applicability_reports
        WHERE project_id = (SELECT project_id FROM target)
          AND asset = assets.asset AND inventory->>'method' <> 'synthetic'
        ORDER BY created_at DESC, id DESC LIMIT 1
    ) i
) reports
ORDER BY asset, created_at DESC, id DESC
