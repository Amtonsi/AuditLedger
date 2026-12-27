use std::collections::BTreeMap;

use postgres::{Client, GenericClient, Row};
use serde_json::{Map, Value, json};

use crate::auth::AuthError;

pub(crate) const MAX_DAYS: i32 = 36_500;
const BATCH_SIZE: i64 = 200;
const PREVIEW_LIMIT: i64 = 10_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Target {
    pub table: &'static str,
    pub label: &'static str,
    age: &'static str,
    condition: &'static str,
}

pub(crate) const RUNS: Target = Target {
    table: "runs",
    label: "Локальные обследования",
    age: "coalesce(t.completed_at, t.created_at)",
    condition: "t.status IN ('completed', 'partial', 'failed', 'cancelled') AND NOT EXISTS (SELECT FROM runs r WHERE r.origin_run_id = t.id)",
};

fn targets() -> [Target; 12] {
    [
        Target { table: "segmentation_reports", label: "Оценка сегментации", age: "t.created_at", condition: "true" },
        Target { table: "network_observations", label: "Сетевые наблюдения", age: "t.created_at",
            condition: "NOT EXISTS (SELECT FROM segmentation_reports r WHERE r.observation_id = t.id)" },
        Target { table: "network_baselines", label: "История эталонов", age: "t.created_at",
            condition: "t.id <> (SELECT b.id FROM network_baselines b WHERE b.project_id = t.project_id ORDER BY b.created_at DESC, b.id DESC LIMIT 1)" },
        Target { table: "network_inventory_feeds", label: "Импорт AD, DHCP и CMDB", age: "t.imported_at", condition: "true" },
        Target { table: "node_read_outcomes", label: "История чтения источников", age: "t.attempted_at", condition: "true" },
        Target { table: "project_exchange_reports", label: "Консолидированные отчёты", age: "t.imported_at", condition: "true" },
        Target { table: "oval_reports", label: "Отчёты OVAL", age: "t.created_at", condition: "NOT EXISTS (
            SELECT FROM server_operations o WHERE o.project_id = t.project_id
            AND (o.status = 'running' OR o.finished_at >= now() - make_interval(days => $2))
            AND (o.result->'outcomes' @> jsonb_build_array(jsonb_build_object('link',
                '/projects/' || t.project_id::text || '/network/node-reports?report_id=' || t.id::text)) OR EXISTS (
                SELECT FROM project_task_receipts r WHERE r.operation_id = o.id AND r.outcome->>'link' =
                    '/projects/' || t.project_id::text || '/network/node-reports?report_id=' || t.id::text)))" },
        Target { table: "applicability_reports", label: "Оценки применимости", age: "t.created_at",
            condition: "NOT EXISTS (SELECT FROM remediation_tracking r WHERE r.baseline_report_id = t.id) AND NOT EXISTS (
                SELECT FROM server_operations o WHERE o.project_id = t.project_id
                AND (o.status = 'running' OR o.finished_at >= now() - make_interval(days => $2))
                AND (o.result->'outcomes' @> jsonb_build_array(jsonb_build_object('link',
                    '/projects/' || t.project_id::text || '/network/applicability?report_id=' || t.id::text)) OR EXISTS (
                    SELECT FROM project_task_receipts r WHERE r.operation_id = o.id AND r.outcome->>'link' =
                        '/projects/' || t.project_id::text || '/network/applicability?report_id=' || t.id::text)))" },
        Target { table: "managed_inventory_snapshots", label: "Снимки инвентаризации", age: "t.captured_at", condition: "NOT EXISTS (SELECT FROM managed_inventory_snapshots s WHERE s.origin_snapshot_id = t.id)
            AND NOT EXISTS (SELECT FROM server_operations o WHERE o.project_id = t.project_id AND o.id = t.operation_id
                AND (o.status IN ('queued', 'running') OR o.finished_at >= now() - make_interval(days => $2)))
            AND NOT EXISTS (SELECT FROM server_operations o WHERE o.project_id = t.project_id
                AND o.status IN ('queued', 'running') AND o.payload->>'origin_snapshot_id' = t.id::text)" },
        Target { table: "server_operations", label: "История фоновых операций", age: "t.finished_at", condition: "t.status IN ('completed', 'failed', 'cancelled')
            AND NOT EXISTS (SELECT FROM managed_inventory_snapshots s WHERE s.operation_id = t.id)
            AND NOT (t.task_id IS NOT NULL AND (
                EXISTS (SELECT FROM project_tasks p WHERE p.after_task_id = t.task_id AND p.deleted_at IS NULL) OR
                EXISTS (SELECT FROM server_operations q WHERE q.project_id = t.project_id AND q.status IN ('queued', 'running') AND q.payload->>'after_task_id' = t.task_id::text)
            ) AND t.id = (SELECT o.id FROM server_operations o WHERE o.task_id = t.task_id ORDER BY o.created_at DESC, o.id DESC LIMIT 1))" },
        RUNS,
        Target { table: "snapshots", label: "Снимки локальных обследований", age: "t.received_at",
            condition: "NOT EXISTS (SELECT FROM runs r WHERE r.snapshot_id = t.id)" },
    ]
}

pub(crate) const CATALOGS: Target = Target {
    table: "catalog_revisions", label: "Архивные редакции каталогов", age: "t.created_at",
    condition: "NOT EXISTS (SELECT FROM catalog_sources s WHERE s.active_revision = t.id)
        AND NOT EXISTS (SELECT FROM server_operations o WHERE o.status = 'running')
        AND NOT EXISTS (SELECT FROM runs r WHERE r.source_revisions->>t.source = t.id::text)
        AND NOT EXISTS (SELECT FROM server_operations o WHERE o.result #>> ARRAY['catalogs', t.source] = t.id::text
            OR o.result #>> ARRAY['managed_inventory', 'catalogs', t.source, 'id'] = t.id::text)
        AND NOT EXISTS (SELECT FROM applicability_reports a WHERE
            a.results @> jsonb_build_array(jsonb_build_object('catalog', jsonb_build_object('revision', t.id::text))))",
};

pub(crate) fn target_labels() -> Vec<(&'static str, &'static str)> {
    targets()
        .into_iter()
        .chain([CATALOGS])
        .map(|target| (target.table, target.label))
        .collect()
}

fn linked(target: &Target) -> bool {
    matches!(
        target.table,
        "oval_reports" | "applicability_reports" | "managed_inventory_snapshots"
    )
}

fn candidates(target: &Target, days: i32, limit: i64, lock: bool) -> (String, i32, i64) {
    let special = *target == RUNS || *target == CATALOGS;
    let fields = if lock && special {
        "t.id::text"
    } else {
        "t.ctid"
    };
    let order = if lock {
        format!(" ORDER BY {}, t.ctid", target.age)
    } else {
        String::new()
    };
    let locking = if lock {
        " FOR UPDATE OF t SKIP LOCKED"
    } else {
        ""
    };
    let placeholder = if linked(target) { 3 } else { 2 };
    (
        format!(
            "SELECT {fields} FROM {} t WHERE {} < now() - make_interval(days => $1) AND ({}){order} LIMIT ${placeholder}{locking}",
            target.table, target.age, target.condition
        ),
        days,
        limit,
    )
}

fn selected(
    database: &mut impl GenericClient,
    query: &str,
    target: &Target,
    days: i32,
    limit: i64,
) -> Result<Vec<Row>, AuthError> {
    if linked(target) {
        Ok(database.query(query, &[&days, &days, &limit])?)
    } else {
        Ok(database.query(query, &[&days, &limit])?)
    }
}

pub(crate) fn setup(
    database: &mut impl GenericClient,
    reports_days: i32,
    catalogs_days: i32,
    actor: &str,
) -> Result<(), AuthError> {
    if !(0..=MAX_DAYS).contains(&reports_days) || !(0..=MAX_DAYS).contains(&catalogs_days) {
        return Err(AuthError::InvalidInput(
            "Срок хранения должен быть от 0 до 36500 дней.".into(),
        ));
    }
    database.execute("UPDATE data_retention_policy SET reports_days = $1, catalogs_days = $2, updated_at = now(),
        next_at = CASE WHEN $1 > 0 OR $2 > 0 THEN now() END WHERE singleton", &[&reports_days, &catalogs_days])?;
    database.execute("INSERT INTO audit_events(user_id, event) VALUES ($1::text::uuid, 'retention_policy_updated')", &[&actor])?;
    Ok(())
}

pub(crate) fn preview(
    database: &mut impl GenericClient,
    reports_days: i32,
    catalogs_days: i32,
) -> Result<BTreeMap<String, Value>, AuthError> {
    let mut counts = BTreeMap::new();
    for (target, days) in targets()
        .into_iter()
        .map(|target| (target, reports_days))
        .chain([(CATALOGS, catalogs_days)])
    {
        if days == 0 {
            continue;
        }
        let (query, days, limit) = candidates(&target, days, PREVIEW_LIMIT + 1, false);
        let query = format!("SELECT count(*) AS n FROM ({query}) eligible");
        let count = selected(database, &query, &target, days, limit)?
            .pop()
            .ok_or(AuthError::Unavailable)?
            .get::<_, i64>(0);
        counts.insert(
            target.table.into(),
            if count > i64::from(PREVIEW_LIMIT) {
                json!(format!("{PREVIEW_LIMIT}+"))
            } else {
                json!(count)
            },
        );
    }
    Ok(counts)
}

fn remove(database: &mut impl GenericClient, target: &Target, days: i32) -> Result<u64, AuthError> {
    let limit = if *target == CATALOGS { 1 } else { BATCH_SIZE };
    let (query, days, limit) = candidates(target, days, limit, true);
    if *target == RUNS || *target == CATALOGS {
        let ids: Vec<String> = selected(database, &query, target, days, limit)?
            .iter()
            .map(|row| row.get(0))
            .collect();
        if ids.is_empty() {
            return Ok(0);
        }
        let children: &[(&str, &str)] = if *target == RUNS {
            &[
                ("evidence", "run_id"),
                ("results", "run_id"),
                ("attempts", "run_id"),
                ("tasks", "run_id"),
            ]
        } else {
            &[
                ("catalog_records", "revision_id"),
                ("catalog_documents", "revision_id"),
            ]
        };
        for (table, key) in children {
            database.execute(
                &format!("DELETE FROM {table} WHERE {key} = ANY($1::text[]::uuid[])"),
                &[&ids],
            )?;
        }
        return Ok(database.execute(
            &format!(
                "DELETE FROM {} WHERE id = ANY($1::text[]::uuid[])",
                target.table
            ),
            &[&ids],
        )?);
    }
    let query = format!(
        "DELETE FROM {} d USING ({query}) picked WHERE d.ctid = picked.ctid",
        target.table
    );
    if linked(target) {
        Ok(database.execute(&query, &[&days, &days, &limit])?)
    } else {
        Ok(database.execute(&query, &[&days, &limit])?)
    }
}

pub(crate) fn run_due(database: &mut Client) -> Result<Option<BTreeMap<String, Value>>, AuthError> {
    let mut transaction = database.transaction()?;
    let policy = transaction.query_opt(
        "SELECT reports_days, catalogs_days FROM data_retention_policy
        WHERE singleton AND next_at <= now() FOR UPDATE SKIP LOCKED",
        &[],
    )?;
    let Some(policy) = policy else {
        transaction.commit()?;
        return Ok(None);
    };
    let mut counts = BTreeMap::new();
    let mut failed = false;
    let reports_days = policy.get::<_, i32>(0);
    if reports_days > 0 {
        let result = (|| -> Result<(), AuthError> {
            let mut batch = transaction.transaction()?;
            for target in targets() {
                let count = remove(&mut batch, &target, reports_days)?;
                if count > 0 {
                    counts.insert(target.table.into(), json!(count));
                }
            }
            batch.commit()?;
            Ok(())
        })();
        if result.is_err() {
            counts.clear();
            failed = true;
        }
    }
    let catalogs_days = policy.get::<_, i32>(1);
    if catalogs_days > 0 {
        let result = (|| -> Result<(), AuthError> {
            let mut batch = transaction.transaction()?;
            batch.execute("SET LOCAL statement_timeout = '60s'", &[])?;
            let removed = remove(&mut batch, &CATALOGS, catalogs_days)?;
            if removed > 0 {
                counts.insert(CATALOGS.table.into(), json!(removed));
            }
            batch.commit()?;
            Ok(())
        })();
        if result.is_err() {
            failed = true;
        }
    }
    let has_counts = !counts.is_empty();
    let deleted = Value::Object(counts.clone().into_iter().collect::<Map<_, _>>());
    let delay = if failed {
        5
    } else if has_counts {
        1
    } else {
        1440
    };
    transaction.execute(
        "UPDATE data_retention_policy SET last_at = now(),
        last_deleted_at = CASE WHEN $1 THEN now() ELSE last_deleted_at END,
        last_deleted = CASE WHEN $1 THEN $2 ELSE last_deleted END, last_error = $3,
        next_at = now() + make_interval(mins => $4) WHERE singleton",
        &[&has_counts, &deleted, &failed, &delay],
    )?;
    if has_counts {
        transaction.execute(
            "INSERT INTO audit_events(event) VALUES ('retention_cleanup')",
            &[],
        )?;
    }
    transaction.commit()?;
    Ok(Some(counts))
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn preview_and_scheduled_cleanup_preserve_referenced_data() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
                &[],
            )
            .unwrap()
            .get(0);
        let project = crate::projects::add("Rust retention acceptance", "qa_owner", false).unwrap();
        let mut observations = Vec::new();
        for (index, days) in [(0, 90), (1, 90), (2, 1)] {
            let id: String = database.query_one("INSERT INTO network_observations(project_id, submitter, source, sha256, summary, created_at)
                 VALUES ($1::text::uuid, $2::text::uuid, 'nmap', $3, '{\"hosts\":[]}', now() - make_interval(days => $4)) RETURNING id::text",
                &[&project, &account, &index.to_string().repeat(64), &days]).unwrap().get(0);
            observations.push(id);
        }
        database.execute("INSERT INTO segmentation_reports(project_id, submitter, observation_id, policy_sha256, evidence_sha256,
                         evaluator_version, policy, results) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, 1, '{}', '{}')",
            &[&project, &account, &observations[1], &"a".repeat(64), &"b".repeat(64)]).unwrap();
        database
            .execute(
                "INSERT INTO catalog_sources(name) VALUES ('retention-rust-qa')",
                &[],
            )
            .unwrap();
        let mut revisions = Vec::new();
        for index in 0..3 {
            let id: String = database.query_one("INSERT INTO catalog_revisions(source, content_sha256, revision_label, coverage, created_at)
                 VALUES ('retention-rust-qa', $1, 'QA', 'selection', now() - interval '90 days') RETURNING id::text",
                &[&index.to_string().repeat(64)]).unwrap().get(0);
            revisions.push(id);
        }
        database.execute("UPDATE catalog_sources SET active_revision = $1::text::uuid WHERE name = 'retention-rust-qa'", &[&revisions[1]]).unwrap();
        database.execute("INSERT INTO catalog_documents(revision_id, original_name, upstream_url, original, sha256)
             VALUES ($1::text::uuid, 'fixture.xml', 'https://example.invalid/', $2, $3)",
            &[&revisions[0], &b"fixture".as_slice(), &"c".repeat(64)]).unwrap();
        database.execute("INSERT INTO catalog_records(revision_id, external_id, kind, normalized, original_name, sha256)
             VALUES ($1::text::uuid, 'fixture', 'qa', '{}', 'fixture.xml', $2)", &[&revisions[0], &"d".repeat(64)]).unwrap();
        let assessment: String = database.query_one("INSERT INTO applicability_reports(project_id, submitter, asset, input_sha256, ruleset, inventory, results, created_at)
             VALUES ($1::text::uuid, $2::text::uuid, 'retention-host', $3, 'qa', '{}', $4, now() - interval '90 days') RETURNING id::text",
            &[&project, &account, &"e".repeat(64), &serde_json::json!([{"catalog":{"revision":revisions[2]}}])]).unwrap().get(0);
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'Report history', 'signed_exports', 'any', 0) RETURNING id::text",
            &[&project, &account],
        ).unwrap().get(0);
        let link = format!("/projects/{project}/network/applicability?report_id={assessment}");
        database.execute(
            "INSERT INTO server_operations(kind, project_id, task_id, requested_by, status, result, finished_at)
             VALUES ('task', $1::text::uuid, $2::text::uuid, $3::text::uuid, 'completed', $4, now())",
            &[&project, &task, &account, &serde_json::json!({"outcomes":[{"link":link}]})],
        ).unwrap();

        let preview = super::preview(&mut database, 30, 60).unwrap();
        assert_eq!(preview["network_observations"], serde_json::json!(1));
        assert_eq!(preview["catalog_revisions"], serde_json::json!(1));
        let timeout = |db: &mut postgres::Client| -> String {
            db.query_one("SHOW statement_timeout", &[]).unwrap().get(0)
        };
        let initial_timeout = timeout(&mut database);
        assert!(super::run_due(&mut database).unwrap().is_none());
        super::setup(&mut database, 30, 60, &account).unwrap();
        let counts = super::run_due(&mut database).unwrap().unwrap();
        assert_eq!(counts["network_observations"], serde_json::json!(1));
        assert_eq!(counts["catalog_revisions"], serde_json::json!(1));
        assert_eq!(timeout(&mut database), initial_timeout);
        assert!(super::run_due(&mut database).unwrap().is_none());

        let remaining = database
            .query(
                "SELECT id::text FROM network_observations WHERE id = ANY($1::text[]::uuid[])",
                &[&observations],
            )
            .unwrap();
        let mut remaining: Vec<String> = remaining.iter().map(|row| row.get(0)).collect();
        remaining.sort();
        let mut expected = vec![observations[1].clone(), observations[2].clone()];
        expected.sort();
        assert_eq!(remaining, expected);
        let remaining = database
            .query(
                "SELECT id::text FROM catalog_revisions WHERE source = 'retention-rust-qa'",
                &[],
            )
            .unwrap();
        let mut remaining: Vec<String> = remaining.iter().map(|row| row.get(0)).collect();
        remaining.sort();
        let mut expected = vec![revisions[1].clone(), revisions[2].clone()];
        expected.sort();
        assert_eq!(remaining, expected);
        assert_eq!(
            database
                .query_one(
                    "SELECT count(*) FROM catalog_documents WHERE revision_id = $1::text::uuid",
                    &[&revisions[0]]
                )
                .unwrap()
                .get::<_, i64>(0),
            0
        );
        assert_eq!(
            database
                .query_one(
                    "SELECT count(*) FROM audit_events WHERE event = 'retention_cleanup'",
                    &[]
                )
                .unwrap()
                .get::<_, i64>(0),
            1
        );
        database.execute("UPDATE data_retention_policy SET reports_days = 0, catalogs_days = 0, next_at = NULL WHERE singleton", &[]).unwrap();
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn storage_http_routes_and_scheduler_run_due_cleanup() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
                &[],
            )
            .unwrap()
            .get(0);
        let observer: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_observer'",
                &[],
            )
            .unwrap()
            .get(0);
        let project: String = database
            .query_one(
                "SELECT id::text FROM projects WHERE name = 'Контрольный проект'",
                &[],
            )
            .unwrap()
            .get(0);
        database
            .execute(
                "UPDATE users SET server_admin = true WHERE id = $1::text::uuid",
                &[&account],
            )
            .unwrap();
        let token = "s".repeat(43);
        let observer_token = "o".repeat(43);
        for (value, user, csrf) in [
            (&token, &account, "storage-csrf"),
            (&observer_token, &observer, "observer-csrf"),
        ] {
            database
                .execute(
                    "INSERT INTO sessions(token_hash, user_id, csrf, expires_at, mfa_state)
                 VALUES ($1, $2::text::uuid, $3, now() + interval '1 hour', 'verified')",
                    &[&crate::auth::token_hash(value), user, &csrf],
                )
                .unwrap();
        }
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::{Body, to_bytes},
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let app = crate::web_auth::routes();
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49157)));
            let denied = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/settings/storage")
                        .header(header::COOKIE, format!("audit_session={observer_token}"))
                        .extension(address)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            let request = |method: &str, body: Option<String>| {
                let app = app.clone();
                let token = token.clone();
                let method = method.to_owned();
                async move {
                    app.oneshot(
                        Request::builder()
                            .method(method.parse::<axum::http::Method>().unwrap())
                            .uri("/settings/storage")
                            .header(header::COOKIE, format!("audit_session={token}"))
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .extension(address)
                            .body(Body::from(body.unwrap_or_default()))
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                }
            };
            let page = request("GET", None).await;
            assert_eq!(page.status(), StatusCode::OK);
            let body = String::from_utf8(
                to_bytes(page.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(body.contains("Хранение данных"), "{body}");
            let invalid = request(
                "POST",
                Some("csrf=storage-csrf&reports_days=-1&catalogs_days=60&intent=save".into()),
            )
            .await;
            assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let preview = request(
                "POST",
                Some("csrf=storage-csrf&reports_days=30&catalogs_days=60&intent=preview".into()),
            )
            .await;
            assert_eq!(preview.status(), StatusCode::OK);
            let body = String::from_utf8(
                to_bytes(preview.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(body.contains("Предпросмотр очистки"), "{body}");
            let saved = request(
                "POST",
                Some("csrf=storage-csrf&reports_days=30&catalogs_days=60&intent=save".into()),
            )
            .await;
            assert_eq!(saved.status(), StatusCode::SEE_OTHER);
        });
        let scheduled: String = database.query_one("INSERT INTO network_observations(project_id, submitter, source, sha256, summary, created_at)
             VALUES ($1::text::uuid, $2::text::uuid, 'nmap', $3, '{}', now() - interval '90 days') RETURNING id::text",
            &[&project, &account, &"f".repeat(64)]).unwrap().get(0);
        crate::scheduler::tick().unwrap();
        assert_eq!(
            database
                .query_one(
                    "SELECT count(*) FROM network_observations WHERE id = $1::text::uuid",
                    &[&scheduled]
                )
                .unwrap()
                .get::<_, i64>(0),
            0
        );
        database.execute("UPDATE data_retention_policy SET reports_days = 0, catalogs_days = 0, next_at = NULL WHERE singleton", &[]).unwrap();
    }
}
