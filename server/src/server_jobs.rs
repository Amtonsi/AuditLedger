use std::{
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::Arc,
};

use chrono::{DateTime, Utc};
use postgres::{Client, GenericClient, Row, Transaction};
use serde_json::{Map, Value, json};

use crate::{
    auth::AuthError, coverage, db::connect_from_environment, managed_inventory, managed_targeted,
    node_sources, reports, rpc_inventory, task_reports,
};

const PROJECT_QUEUE_LOCK: i64 = 80_477_109;
const PROJECT_CLAIM_LOCK: i64 = 80_477_111;
const WORKER_SLOT_NAMESPACE: i32 = 80_477_112;
const PROJECT_SLOTS: [i32; 2] = [1, 2];
const INTERRUPTED: &str =
    "Сервер остановился во время выполнения. Задание можно запустить повторно.";

#[derive(Debug)]
pub(crate) struct Operation {
    pub id: String,
    pub kind: String,
    pub project_id: Option<String>,
    pub task_id: Option<String>,
    pub requested_by: String,
    pub payload: Value,
    #[cfg(test)]
    pub status: String,
    pub worker_slot: Option<i16>,
}

pub(crate) fn operation(row: Row) -> Operation {
    Operation {
        id: row.get("id"),
        kind: row.get("kind"),
        project_id: row.get("project_id"),
        task_id: row.get("task_id"),
        requested_by: row.get("requested_by"),
        payload: row.get("payload"),
        #[cfg(test)]
        status: row.get("status"),
        worker_slot: row.get("worker_slot"),
    }
}

fn task_payload(row: &Row) -> Value {
    json!({
        "name": row.get::<_, String>(0),
        "scope": row.get::<_, String>(1),
        "window_policy": row.get::<_, Value>(2),
        "exclusive": row.get::<_, bool>(3),
        "after_task_id": row.get::<_, Option<String>>(4),
        "mode": row.get::<_, String>(5),
        "platform": row.get::<_, String>(6),
        "parallelism": row.get::<_, i32>(7),
        "profile_id": row.get::<_, Option<String>>(8),
        "profile_name": row.get::<_, Option<String>>(9),
        "inventory_group": row.get::<_, Option<String>>(10),
        "export_directory": row.get::<_, Option<String>>(11),
        "export_format": row.get::<_, String>(12),
        "report_template": row.get::<_, Option<Value>>(13),
    })
}

pub(crate) fn enqueue(
    database: &mut impl GenericClient,
    kind: &str,
    user_id: &str,
    project_id: Option<&str>,
    task_id: Option<&str>,
    payload: Option<Value>,
) -> Result<Option<String>, AuthError> {
    if kind == "task" && database.query_opt(
        "SELECT 1 FROM project_tasks WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND deleted_at IS NULL FOR SHARE",
        &[&project_id, &task_id],
    )?.is_none() {
        return Ok(None);
    }
    let payload = match payload {
        Some(payload) => payload,
        None if kind == "task" => {
            let row = database.query_one(
                "SELECT t.name, t.scope, t.window_policy, t.exclusive, t.after_task_id::text,
                        coalesce(p.mode, t.mode), coalesce(p.platform, t.platform), coalesce(p.parallelism, t.parallelism),
                        p.id::text, p.name, t.inventory_group, t.export_directory, t.export_format,
                        CASE WHEN rt.id IS NOT NULL THEN jsonb_build_object('id', rt.id, 'name', rt.name,
                            'severities', rt.severities, 'sections', rt.sections) END
                 FROM project_tasks t LEFT JOIN assessment_profiles p ON p.id = t.assessment_profile_id
                 LEFT JOIN project_report_templates rt ON rt.project_id = t.project_id AND rt.id = t.report_template_id
                 WHERE t.project_id = $1::text::uuid AND t.id = $2::text::uuid",
                &[&project_id, &task_id],
            )?;
            let mut payload = task_payload(&row);
            if payload["mode"] == "managed_inventory" {
                let group_id = payload["inventory_group"].as_str().unwrap_or("");
                let fingerprint = if group_id == "registered-agents" {
                    project_id
                        .map(managed_targeted::registered_agent_fingerprint)
                        .transpose()?
                } else {
                    let configured = project_id.and_then(|project| {
                        managed_targeted::configured_groups()
                            .ok()
                            .and_then(|groups| {
                                groups.into_iter().find(|group| {
                                    group.project_id == project && group.id == group_id
                                })
                            })
                            .and_then(|group| group.fingerprint().ok())
                    });
                    match (configured, project_id) {
                        (Some(fingerprint), _) => Some(fingerprint),
                        (None, Some(project)) => {
                            managed_targeted::saved_fingerprint(database, project, group_id)?
                        }
                        _ => None,
                    }
                };
                payload["inventory_group_sha256"] =
                    fingerprint.map(Value::String).unwrap_or(Value::Null);
                payload["agent_only"] =
                    json!(payload["inventory_group"].as_str() == Some("registered-agents"));
            }
            payload
        }
        None => json!({}),
    };
    let inserted = database.query_opt(
        "INSERT INTO server_operations(kind, project_id, task_id, requested_by, payload)
         VALUES ($1, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5)
         ON CONFLICT DO NOTHING RETURNING id::text",
        &[&kind, &project_id, &task_id, &user_id, &payload],
    )?;
    Ok(inserted.map(|row| row.get(0)))
}

pub(crate) fn queue_due(database: &mut impl GenericClient) -> Result<usize, AuthError> {
    let due = database.query(
        "SELECT t.id::text, t.project_id::text, t.scheduled_by::text, t.interval_minutes, t.scheduled_start,
                coalesce(m.role = 'administrator' AND u.disabled_at IS NULL AND NOT u.must_change_password, false) AS allowed
         FROM project_tasks t
         JOIN users u ON u.id = t.scheduled_by
         LEFT JOIN memberships m ON m.project_id = t.project_id AND m.user_id = t.scheduled_by
         WHERE t.next_at <= now() AND t.deleted_at IS NULL
           AND ((t.interval_minutes > 0 AND t.scheduled_start IS NULL) OR NOT EXISTS (
               SELECT 1 FROM server_operations o WHERE o.task_id = t.id AND o.status IN ('queued', 'running')
           ))
         ORDER BY t.next_at, t.id LIMIT 40 FOR UPDATE OF t SKIP LOCKED",
        &[],
    )?;
    let mut queued = 0;
    for task in due {
        let id = task.get::<_, String>(0);
        let project = task.get::<_, String>(1);
        let user = task.get::<_, String>(2);
        let interval = task.get::<_, i32>(3);
        let first = task.get::<_, Option<DateTime<Utc>>>(4);
        let allowed = task.get::<_, bool>(5);
        if allowed {
            let inserted = enqueue(database, "task", &user, Some(&project), Some(&id), None)?;
            if inserted.is_some() {
                queued += 1;
            }
            if inserted.is_none() && (interval == 0 || first.is_some()) {
                continue;
            }
        }
        let minutes = if allowed && interval > 0 {
            Some(interval)
        } else {
            None
        };
        database.execute(
            "UPDATE project_tasks SET scheduled_start = CASE WHEN $1 THEN NULL ELSE scheduled_start END,
                                      next_at = now() + make_interval(mins => $2) WHERE id = $3::text::uuid",
            &[&allowed, &minutes, &id],
        )?;
    }
    Ok(queued)
}

enum ProjectClaim {
    Claimed(Operation),
    Empty,
    Busy,
}

impl ProjectClaim {
    fn operation(self) -> Option<Operation> {
        match self {
            Self::Claimed(operation) => Some(operation),
            Self::Empty | Self::Busy => None,
        }
    }
}

#[cfg(test)]
pub(crate) fn claim_project(database: &mut Client) -> Result<Option<Operation>, AuthError> {
    Ok(try_claim_project(database)?.operation())
}

fn try_claim_project(database: &mut Client) -> Result<ProjectClaim, AuthError> {
    // A blocked queue or occupied slots tell us nothing about pending work.
    // Reserve Empty for a completed search with no eligible job.
    if !database
        .query_one(
            "SELECT pg_try_advisory_lock_shared($1)",
            &[&PROJECT_QUEUE_LOCK],
        )?
        .get::<_, bool>(0)
    {
        return Ok(ProjectClaim::Busy);
    }
    let mut acquired = None;
    for slot in PROJECT_SLOTS {
        if database
            .query_one(
                "SELECT pg_try_advisory_lock($1, $2)",
                &[&WORKER_SLOT_NAMESPACE, &slot],
            )?
            .get::<_, bool>(0)
        {
            acquired = Some(slot);
            break;
        }
    }
    let Some(slot) = acquired else {
        return Ok(ProjectClaim::Busy);
    };
    // A concurrent claim is brief. Avoid sending a worker through the full idle
    // sleep when the other slot is accepting a job. Never sleep inside a transaction.
    let mut retries = 0;
    let mut transaction = loop {
        let mut tx = database.transaction()?;
        if tx
            .query_one(
                "SELECT pg_try_advisory_xact_lock($1)",
                &[&PROJECT_CLAIM_LOCK],
            )?
            .get::<_, bool>(0)
        {
            break tx;
        }
        tx.rollback()?;
        if retries >= 3 {
            return Ok(ProjectClaim::Busy);
        }
        std::thread::sleep(std::time::Duration::from_millis(10 << retries));
        retries += 1;
    };
    recover_interrupted(&mut transaction)?;
    queue_due(&mut transaction)?;
    let selected = claim_ready(&mut transaction, slot as i16)?;
    transaction.commit()?;
    Ok(match selected {
        Some(job) => ProjectClaim::Claimed(job),
        None => ProjectClaim::Empty,
    })
}

fn recover_interrupted(transaction: &mut Transaction<'_>) -> Result<(), AuthError> {
    transaction.execute(
        "UPDATE server_operations SET status = CASE WHEN kind = 'task' AND payload->>'mode' = 'managed_inventory'
                AND worker_slot IS NOT NULL THEN 'queued' ELSE 'failed' END,
             finished_at = CASE WHEN kind = 'task' AND payload->>'mode' = 'managed_inventory'
                AND worker_slot IS NOT NULL THEN NULL ELSE GREATEST(started_at, clock_timestamp()) END,
             error = CASE WHEN kind = 'task' AND payload->>'mode' = 'managed_inventory'
                AND worker_slot IS NOT NULL THEN NULL ELSE $1 END,
             worker_slot = NULL
         WHERE kind IN ('task', 'snapshot-folder') AND status = 'running' AND (
             (worker_slot IS NOT NULL AND pg_try_advisory_xact_lock($2, worker_slot::integer))
             OR (worker_slot IS NULL AND NOT (
                 kind = 'task' AND payload->>'mode' = 'managed_inventory'
                 AND (payload->>'agent_only' = 'true' OR payload->>'platform' = 'linux')
             ))
         )",
        &[&INTERRUPTED, &WORKER_SLOT_NAMESPACE],
    )?;
    Ok(())
}

// Both a fresh claim and a handoff use the same admission rules. Allow a later
// ordinary job past a blocked exclusive, but once a newer job is running, drain
// for that exclusive instead of letting an endless stream of jobs pass it.
fn claim_ready(
    transaction: &mut Transaction<'_>,
    slot: i16,
) -> Result<Option<Operation>, AuthError> {
    let selected = transaction.query_opt(
        "WITH draining AS (
             SELECT q.created_at, q.id
             FROM server_operations q LEFT JOIN project_tasks t ON t.id = q.task_id
             WHERE q.kind IN ('task', 'snapshot-folder') AND q.status = 'queued'
               AND q.payload->>'exclusive' = 'true'
               AND (q.kind = 'snapshot-folder' OR (
                   audit_task_window_open(coalesce(q.payload->'window_policy', t.window_policy), clock_timestamp())
                   AND audit_task_dependency_ready(q.project_id, q.payload->>'after_task_id')))
               AND EXISTS (
                   SELECT FROM server_operations active
                   WHERE active.status = 'running' AND active.worker_slot IS NOT NULL
                     AND (active.created_at, active.id) > (q.created_at, q.id)
               )
             ORDER BY q.created_at, q.id LIMIT 1 FOR UPDATE OF q SKIP LOCKED
         ), next_job AS (
             SELECT q.id, coalesce(q.payload->>'exclusive' = 'true', false) AS exclusive
             FROM server_operations q LEFT JOIN project_tasks t ON t.id = q.task_id
             WHERE q.kind IN ('task', 'snapshot-folder') AND q.status = 'queued'
               AND (q.kind = 'snapshot-folder' OR (
                   audit_task_window_open(coalesce(q.payload->'window_policy', t.window_policy), clock_timestamp())
                   AND audit_task_dependency_ready(q.project_id, q.payload->>'after_task_id')))
               AND NOT EXISTS (
                   SELECT FROM draining d WHERE (d.created_at, d.id) < (q.created_at, q.id)
               )
               AND NOT EXISTS (
                   SELECT FROM server_operations active
                   WHERE active.kind IN ('task', 'snapshot-folder') AND active.status = 'running'
                     AND active.payload->>'exclusive' = 'true'
               )
               AND (
                   NOT coalesce(q.payload->>'exclusive' = 'true', false)
                   OR NOT EXISTS (
                       SELECT FROM server_operations active
                       WHERE active.kind IN ('task', 'snapshot-folder') AND active.status = 'running'
                   )
               )
             ORDER BY q.created_at, q.id LIMIT 1 FOR UPDATE OF q SKIP LOCKED
         )
         UPDATE server_operations AS q SET status = 'running', started_at = clock_timestamp(), worker_slot = $1
         FROM next_job
         WHERE q.id = next_job.id AND (NOT next_job.exclusive OR NOT EXISTS (
             SELECT FROM server_operations active WHERE active.kind IN ('task', 'snapshot-folder') AND active.status = 'running'
         ))
         RETURNING q.id::text AS id, q.kind, q.project_id::text, q.task_id::text, q.requested_by::text,
                   q.payload, q.status, q.worker_slot",
        &[&slot],
    )?;
    Ok(selected.map(operation))
}

fn operation_error(error: &AuthError) -> String {
    match error {
        AuthError::InvalidInput(message) => message.clone(),
        AuthError::NotFound(message)
        | AuthError::Forbidden(message)
        | AuthError::Conflict(message) => (*message).into(),
        AuthError::ConflictOwned(message) => message.clone(),
        AuthError::ExportUnavailable(message) => (*message).into(),
        _ => "Внутренняя ошибка. Подробности в журнале сервера.".into(),
    }
}

fn authorize_project(database: &mut Client, operation: &Operation) -> Result<bool, AuthError> {
    let project = operation
        .project_id
        .as_deref()
        .ok_or(AuthError::Unavailable)?;
    let actor = database.query_opt(
        "SELECT id::text FROM users WHERE id = $1::text::uuid AND disabled_at IS NULL AND NOT must_change_password",
        &[&operation.requested_by],
    )?.ok_or_else(|| AuthError::InvalidInput("Учётная запись недоступна.".into()))?;
    database.query_opt(
        "SELECT role FROM memberships WHERE project_id = $1::text::uuid AND user_id = $2::text::uuid AND role = 'administrator'",
        &[&project, &actor.get::<_, String>(0)],
    )?.ok_or(AuthError::Forbidden("Недостаточно прав"))?;
    Ok(database
        .query_one(
            "SELECT training FROM projects WHERE id = $1::text::uuid",
            &[&project],
        )?
        .get(0))
}

pub(crate) fn pipeline_stages(outcomes: &[Value], expected: usize) -> Value {
    let received = outcomes
        .iter()
        .filter(|item| item["link"].as_str().is_some_and(|link| !link.is_empty()))
        .count();
    json!({
        "expected": expected, "processed": outcomes.len(),
        "imported": outcomes.iter().filter(|item| item["imported"].as_bool() == Some(true)).count(),
        "evaluated": outcomes.iter().filter(|item| item["evaluated"].as_bool() == Some(true)).count(),
        "accepted_from_collector": outcomes.iter().filter(|item| item["origin"] == "oval-results" && !item["link"].as_str().unwrap_or("").is_empty()).count(),
        "reports": received, "failed": outcomes.len() - received
    })
}

fn pin_catalog_revisions(
    database: &mut Client,
    operation: &str,
    expected: usize,
) -> Result<Value, AuthError> {
    let revisions: Value = database.query_one(
        "SELECT coalesce(jsonb_object_agg(name, active_revision::text), '{}'::jsonb) FROM catalog_sources
         WHERE name IN ('bdu', 'bda', 'cve') AND active_revision IS NOT NULL", &[],
    )?.get(0);
    let updated = database.execute(
        "UPDATE server_operations SET result = $1 WHERE id = $2::text::uuid AND status = 'running'",
        &[
            &json!({"expected":expected, "catalogs":revisions}),
            &operation,
        ],
    )?;
    if updated == 0 {
        return Err(AuthError::InvalidInput("Этот запуск уже завершён.".into()));
    }
    Ok(revisions)
}

fn project_result(
    database: &mut Client,
    operation: &Operation,
) -> Result<Option<Value>, AuthError> {
    let project = operation
        .project_id
        .as_deref()
        .ok_or(AuthError::Unavailable)?;
    operation.task_id.as_deref().ok_or(AuthError::Unavailable)?;
    let training = authorize_project(database, operation)?;
    let task = &operation.payload;
    let mode = task.get("mode").and_then(Value::as_str).unwrap_or("");
    if mode == "managed_reassessment" {
        if training {
            return Err(AuthError::InvalidInput(
                "Для пересчёта выберите рабочий проект.".into(),
            ));
        }
        let snapshot = task
            .get("origin_snapshot_id")
            .and_then(Value::as_str)
            .ok_or_else(|| AuthError::InvalidInput("Исходный снимок не найден.".into()))?;
        let task_id = operation.task_id.as_deref().ok_or(AuthError::Unavailable)?;
        return managed_inventory::reassessment_result(
            database,
            &operation.id,
            project,
            task_id,
            snapshot,
        )
        .map(Some);
    }
    if mode == "managed_inventory" {
        if training {
            return Err(AuthError::InvalidInput(
                "Для сетевой инвентаризации выберите рабочий проект.".into(),
            ));
        }
        if task.get("agent_only").and_then(Value::as_bool) == Some(true)
            || task.get("platform").and_then(Value::as_str) == Some("linux")
        {
            let mut transaction = database.transaction()?;
            managed_inventory::settle_agent_deadlines(&mut transaction)?;
            managed_inventory::drive_agent_only(&mut transaction)?;
            managed_inventory::consume_ready_agents(&mut transaction)?;
            transaction.commit()?;
        } else if rpc_inventory::drive_locked(database, &operation.id)? == 0 {
            return Err(AuthError::InvalidInput(
                "Задание сетевой инвентаризации больше недоступно.".into(),
            ));
        }
        return Ok(None);
    }
    if !matches!(mode, "inventory" | "signed_exports" | "pipeline") {
        return Err(AuthError::InvalidInput(
            "Неподдерживаемый режим задания.".into(),
        ));
    }
    let (mut sources, warnings) = match node_sources::discover(database, project) {
        Ok(discovered) => discovered,
        Err(AuthError::InvalidInput(message)) if mode == "inventory" => (Vec::new(), vec![message]),
        Err(error) => return Err(error),
    };
    let mut outcomes = Vec::new();
    let mut revisions = None;
    let mut expected = 0;
    if mode != "inventory" {
        if training {
            return Err(AuthError::InvalidInput(
                "Для приёма выгрузок выберите рабочий проект.".into(),
            ));
        }
        let scope = task
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if !scope.is_empty() {
            sources = node_sources::select_sources(sources, scope)?;
        }
        let platform = task
            .get("platform")
            .and_then(Value::as_str)
            .unwrap_or("any");
        sources
            .retain(|source| source.signed() && (platform == "any" || source.platform == platform));
        if sources.is_empty() {
            return Err(AuthError::InvalidInput(
                "В выбранной области нет настроенных источников с ключами проверки подписи.".into(),
            ));
        }
        if sources.len() > 128 {
            return Err(AuthError::InvalidInput(
                "В задании больше 128 источников. Уточните диапазон.".into(),
            ));
        }
        if mode == "signed_exports" {
            sources.retain(|source| source.format != "windows-snapshot");
            if sources.is_empty() {
                return Err(AuthError::InvalidInput(
                    "Для оценки снимков Windows выберите «Оценка подписанных выгрузок».".into(),
                ));
            }
        }
        expected = sources.len();
        let tracked = mode == "pipeline";
        if tracked {
            revisions = Some(pin_catalog_revisions(database, &operation.id, expected)?);
        }
        outcomes = reports::collect_operation(
            database,
            &operation.id,
            project,
            &operation.requested_by,
            &sources,
            task.get("parallelism").and_then(Value::as_i64).unwrap_or(4) as i32,
            tracked,
            revisions.as_ref(),
        )?;
    }
    let mut effective = coverage::settings(database, project)?;
    effective["scope"] = task.get("scope").cloned().unwrap_or_else(|| json!(""));
    let evaluated = coverage::evaluate(database, project, &effective)?;
    let samples: Vec<Value> = evaluated
        .rows
        .iter()
        .take(100)
        .map(|row| {
            json!({
                "asset": row["asset"], "status": row["status"]
            })
        })
        .collect();
    let node_states: Map<String, Value> = evaluated
        .rows
        .iter()
        .take(20_000)
        .filter_map(|row| Some((row["asset"].as_str()?.to_owned(), row["status"].clone())))
        .collect();
    let counts: BTreeMap<String, usize> = evaluated.counts;
    let received = outcomes
        .iter()
        .filter(|item| !item["link"].as_str().unwrap_or("").is_empty())
        .count();
    let mut result = json!({
        "known": evaluated.rows.len(), "counts": counts, "range_size": evaluated.range_size,
        "samples": samples, "node_states": node_states, "outcomes": outcomes, "warnings": warnings,
        "received": received
    });
    if mode == "pipeline" {
        result["stages"] =
            pipeline_stages(result["outcomes"].as_array().expect("outcomes"), expected);
        result["catalogs"] = revisions.unwrap_or_else(|| json!({}));
    }
    Ok(Some(result))
}

fn execute(database: &mut Client, operation: &Operation) -> Result<Option<Value>, AuthError> {
    if operation.kind == "task" {
        return project_result(database, operation);
    }
    if operation.kind == "snapshot-folder" {
        if authorize_project(database, operation)? {
            return Err(AuthError::InvalidInput(
                "Для приёма выгрузок выберите рабочий проект.".into(),
            ));
        }
        let project = operation
            .project_id
            .as_deref()
            .ok_or(AuthError::Unavailable)?;
        let folder = operation
            .payload
            .get("folder")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AuthError::InvalidInput("Не выбрана папка подписанных снимков.".into())
            })?;
        let selected = operation.payload.get("source").and_then(Value::as_str);
        let sources = node_sources::signed_snapshots(database, project, folder, selected)?;
        if sources.is_empty() {
            return Err(AuthError::InvalidInput(
                "В папке нет подходящих снимков.".into(),
            ));
        }
        let expected = sources.len();
        let catalogs = pin_catalog_revisions(database, &operation.id, expected)?;
        let outcomes = reports::collect_operation(
            database,
            &operation.id,
            project,
            &operation.requested_by,
            &sources,
            4,
            true,
            Some(&catalogs),
        )?;
        let stages = pipeline_stages(&outcomes, expected);
        return Ok(Some(
            json!({"outcomes":outcomes, "warnings":[], "stages":stages, "catalogs":catalogs}),
        ));
    }
    Err(AuthError::InvalidInput(
        "Неподдерживаемый тип операции сервера.".into(),
    ))
}

pub(crate) fn process_next_maintenance() -> Result<bool, AuthError> {
    crate::maintenance::process_next()
}

fn running_delegated(database: &mut Client) -> Result<Option<Operation>, AuthError> {
    let selected = database.query_opt(
        "SELECT id::text AS id, kind, project_id::text, task_id::text, requested_by::text,
                payload, status, worker_slot
         FROM server_operations
         WHERE kind = 'task' AND status = 'running' AND worker_slot IS NULL
           AND payload->>'mode' = 'managed_inventory'
           AND (payload->>'agent_only' = 'true' OR payload->>'platform' = 'linux')
         ORDER BY created_at, id LIMIT 1",
        &[],
    )?;
    Ok(selected.map(operation))
}

// Keep only a clean worker session. The normal path owns just the gate and
// slot, and changes GUCs with SET LOCAL. A due schedule, an advisory waiter or
// leftover session state requires a normal release (DISCARD ALL) and fresh
// claim. Match lock identities directly, before taking the transaction lock.
// Driver-prepared statements are protocol objects, not SQL PREPARE statements.
fn can_handoff(database: &mut Client) -> Result<bool, AuthError> {
    Ok(database
        .query_one(
            "WITH held AS (
                 SELECT database, classid, objid, objsubid FROM pg_locks
                 WHERE pid = pg_backend_pid() AND locktype = 'advisory' AND granted
             )
             SELECT current_user = session_user
               AND (SELECT count(*) FROM held) = 2
               AND NOT EXISTS (
                   SELECT FROM pg_locks w JOIN held USING (database, classid, objid, objsubid)
                   WHERE w.locktype = 'advisory' AND NOT w.granted
               )
               AND NOT EXISTS (SELECT FROM project_tasks WHERE deleted_at IS NULL AND next_at <= now())
               AND NOT EXISTS (SELECT FROM pg_settings WHERE source = 'session' AND setting IS DISTINCT FROM reset_val)
               AND NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = pg_my_temp_schema() AND relpersistence = 't')
               AND NOT EXISTS (SELECT FROM pg_prepared_statements WHERE from_sql)
               AND NOT EXISTS (SELECT FROM pg_cursors WHERE is_holdable)
               AND NOT EXISTS (SELECT FROM pg_listening_channels())",
            &[],
        )?
        .get(0))
}

fn reserve_successor(
    transaction: &mut Transaction<'_>,
    slot: i16,
) -> Result<Option<Operation>, AuthError> {
    recover_interrupted(transaction)?;
    claim_ready(transaction, slot)
}

struct Completion<'a> {
    operation: &'a Operation,
    status: &'static str,
    result: Option<Value>,
    error: Option<String>,
}

impl Completion<'_> {
    fn save(&self, database: &mut impl GenericClient) -> Result<bool, AuthError> {
        let changed = database.execute(
            "UPDATE server_operations SET status = $1, finished_at = GREATEST(started_at, clock_timestamp()),
                    result = coalesce($2, result), error = $3, worker_slot = NULL
             WHERE id = $4::text::uuid AND status = 'running' AND worker_slot IS NOT DISTINCT FROM $5",
            &[&self.status, &self.result, &self.error, &self.operation.id, &self.operation.worker_slot],
        )?;
        Ok(changed == 1)
    }

    // Never hold the claim lock while executing a job, writing an export or
    // building scheduled payloads. Acquire it before any row lock. Finishing
    // and starting are distinct SQL statements with independent real clocks.
    fn handoff(
        &self,
        database: &mut Client,
        slot: i16,
        reserve: impl FnOnce(&mut Transaction<'_>, i16) -> Result<Option<Operation>, AuthError>,
    ) -> Result<Option<Operation>, AuthError> {
        if !can_handoff(database).unwrap_or(false) {
            self.save(database)?;
            return Ok(None);
        }
        let mut tx = database.transaction()?;
        tx.batch_execute("SET LOCAL lock_timeout = '250ms'")?;
        if tx
            .query_one("SELECT pg_advisory_xact_lock($1)", &[&PROJECT_CLAIM_LOCK])
            .is_err()
        {
            // A blocked scheduler must not prevent publication of a finished
            // result. Retry only the write, and only after a confirmed rollback.
            tx.rollback()?;
            self.save(database)?;
            return Ok(None);
        }
        match self.save(&mut tx) {
            Ok(true) => {}
            Ok(false) => {
                tx.commit()?;
                return Ok(None);
            }
            Err(_) => {
                tx.rollback()?;
                self.save(database)?;
                return Ok(None);
            }
        }

        // The successor can see this completion (including dependency results).
        // A failed reservation must not roll back the completed operation.
        let mut attempt = tx.transaction()?;
        let next = match catch_unwind(AssertUnwindSafe(|| reserve(&mut attempt, slot))) {
            Ok(Ok(next)) => {
                attempt.commit()?;
                next
            }
            Ok(Err(_)) => {
                attempt.rollback()?;
                eprintln!("Project handoff failed, returning to normal claim");
                None
            }
            Err(panic) => {
                attempt.rollback()?;
                tx.commit()?;
                resume_unwind(panic);
            }
        };
        tx.commit()?;
        Ok(next)
    }
}

/// One private session per worker. A failed or panicking job drops its
/// connection, so no session-scoped worker slot can survive a failed reset.
#[derive(Default)]
pub(crate) struct ProjectWorker {
    connection: Option<Client>,
    claim_busy: bool,
    stop: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

impl ProjectWorker {
    pub(crate) fn with_stop(stop: Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
        Self {
            stop: Some(stop),
            ..Self::default()
        }
    }

    pub(crate) fn claim_busy(&self) -> bool {
        self.claim_busy
    }

    pub(crate) fn run_next(&mut self) -> Result<bool, AuthError> {
        self.claim_busy = false;
        if self.stop.as_ref().is_some_and(|stop| stop()) {
            return Ok(false);
        }
        let mut database = match self.connection.take() {
            Some(client) if !client.is_closed() => client,
            _ => connect_from_environment()?,
        };
        let claim = try_claim_project(&mut database)?;
        let busy = matches!(claim, ProjectClaim::Busy);
        let mut current = claim.operation();
        let stopping = || self.stop.as_ref().is_some_and(|stop| stop());
        // Never return a reserved job to the caller or move it to another
        // session. If shutdown races a commit, finish the already claimed job.
        let processed = loop {
            let (processed, next) = process_one(&mut database, current, &stopping)?;
            if next.is_none() {
                break processed;
            }
            current = next;
        };
        // No job now depends on this session's gate and slot.
        database.batch_execute("DISCARD ALL")?;
        self.connection = Some(database);
        self.claim_busy = busy && !processed;
        Ok(processed)
    }
}

#[cfg(test)]
pub(crate) fn process_next() -> Result<bool, AuthError> {
    let mut database = connect_from_environment()?;
    let claimed = claim_project(&mut database)?;
    process_next_with(&mut database, claimed)
}

#[cfg(test)]
fn process_next_with(database: &mut Client, claimed: Option<Operation>) -> Result<bool, AuthError> {
    // The CLI and one-shot callers must never leave a claimed successor behind.
    process_one(database, claimed, &|| true).map(|(processed, _)| processed)
}

fn process_one(
    database: &mut Client,
    claimed: Option<Operation>,
    stopping: &dyn Fn() -> bool,
) -> Result<(bool, Option<Operation>), AuthError> {
    let operation = match claimed {
        Some(operation) => operation,
        None => {
            let Some(operation) = running_delegated(database)? else {
                return Ok((false, None));
            };
            operation
        }
    };
    let processed = execute(database, &operation);
    let (status, mut result, error) = match processed {
        Ok(Some(result)) => ("completed", Some(result), None),
        Ok(None) => return Ok((true, None)),
        Err(error) => {
            let message = operation_error(&error);
            (
                "failed",
                None,
                Some(message.chars().take(1000).collect::<String>()),
            )
        }
    };
    if let Some(result) = result.as_mut() {
        if let Some(directory) = operation
            .payload
            .get("export_directory")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            let format = operation
                .payload
                .get("export_format")
                .and_then(Value::as_str)
                .unwrap_or("pdf");
            // The report describes the result available now. The operation
            // itself finishes only after the export attempt below.
            let Some(row) = database.query_opt(
                "SELECT GREATEST(started_at, clock_timestamp()) FROM server_operations
                 WHERE id = $1::text::uuid AND status = 'running'",
                &[&operation.id],
            )?
            else {
                return Ok((true, None));
            };
            result["report_export"] = match task_reports::save(
                database,
                &operation,
                result,
                directory,
                format,
                row.get(0),
            ) {
                Ok(saved) => saved,
                Err(error) => json!({"status":"failed", "message":operation_error(&error)}),
            };
        }
    }
    let completion = Completion {
        operation: &operation,
        status,
        result,
        error,
    };
    let next = if let Some(slot) = operation.worker_slot.filter(|_| !stopping()) {
        completion.handoff(database, slot, |tx, slot| {
            if stopping() {
                return Ok(None);
            }
            reserve_successor(tx, slot)
        })?
    } else {
        completion.save(database)?;
        None
    };
    Ok((true, next))
}

#[cfg(test)]
mod handoff_tests;

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn project_worker_reuses_its_session_and_releases_advisory_locks() {
        let mut worker = super::ProjectWorker::default();
        let session_pid = |worker: &mut super::ProjectWorker| -> i32 {
            worker
                .connection
                .as_mut()
                .unwrap()
                .query_one("SELECT pg_backend_pid()", &[])
                .unwrap()
                .get(0)
        };
        worker.run_next().unwrap();
        let pid = session_pid(&mut worker);
        let mut observer = crate::db::connect_from_environment().unwrap();
        fn locks(observer: &mut impl postgres::GenericClient, pid: i32) -> i64 {
            observer
                .query_one(
                    "SELECT count(*) FROM pg_locks WHERE pid=$1 AND locktype='advisory'",
                    &[&pid],
                )
                .unwrap()
                .get(0)
        }
        assert_eq!(locks(&mut observer, pid), 0);
        for (reason, key) in [
            ("queue gate", Some(super::PROJECT_QUEUE_LOCK)),
            ("worker slots", None),
            ("claim lock", Some(super::PROJECT_CLAIM_LOCK)),
        ] {
            let mut holder = observer.transaction().unwrap();
            if let Some(key) = key {
                let acquired: bool = holder
                    .query_one("SELECT pg_try_advisory_xact_lock($1)", &[&key])
                    .unwrap()
                    .get(0);
                assert!(acquired, "failed to hold {reason}");
            } else {
                for slot in super::PROJECT_SLOTS {
                    let acquired: bool = holder
                        .query_one(
                            "SELECT pg_try_advisory_xact_lock($1, $2)",
                            &[&super::WORKER_SLOT_NAMESPACE, &slot],
                        )
                        .unwrap()
                        .get(0);
                    assert!(acquired, "failed to hold worker slot {slot}");
                }
            }
            assert!(!worker.run_next().unwrap(), "{reason}");
            assert!(worker.claim_busy(), "{reason}");
            assert_eq!(session_pid(&mut worker), pid);
            // Check the worker PID while the blocking transaction is still live.
            assert_eq!(locks(&mut holder, pid), 0, "{reason}");
            holder.rollback().unwrap();
            worker.run_next().unwrap();
            assert!(!worker.claim_busy(), "stale busy state after {reason}");
            assert_eq!(session_pid(&mut worker), pid);
            assert_eq!(locks(&mut observer, pid), 0, "after {reason}");
        }
        // Simulate a broken session without terminating any other backend.
        let broken = worker.connection.as_mut().unwrap();
        assert!(broken.batch_execute("BEGIN; SELECT 1 / 0").is_err());
        assert!(worker.run_next().is_err());
        assert!(worker.connection.is_none());
        worker.run_next().unwrap();
        assert_ne!(session_pid(&mut worker), pid);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn enqueue_queue_due_claim_and_recovery_preserve_task_contract() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, next_at, scheduled_start)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA recurring', 'inventory', 'any', 60, now() - interval '1 minute', now())
             RETURNING id::text", &[&project, &account]).unwrap().get(0);

        super::queue_due(&mut database).unwrap();
        let operation: String = database.query_one(
            "SELECT id::text FROM server_operations WHERE task_id = $1::text::uuid AND status = 'queued'",
            &[&task]).unwrap().get(0);
        assert_eq!(
            super::enqueue(
                &mut database,
                "task",
                &account,
                Some(&project),
                Some(&task),
                None
            )
            .unwrap(),
            None
        );
        let saved = database.query_one(
            "SELECT t.next_at > now(), t.scheduled_start IS NULL, o.payload FROM project_tasks t
             JOIN server_operations o ON o.task_id = t.id WHERE t.id = $1::text::uuid", &[&task]).unwrap();
        assert!(saved.get::<_, bool>(0));
        assert!(saved.get::<_, bool>(1));
        let payload = saved.get::<_, Value>(2);
        assert_eq!(payload["name"], "QA recurring");
        assert_eq!(payload["mode"], "inventory");
        assert!(payload.get("password").is_none());
        assert_eq!(payload["window_policy"]["timezone"], "UTC");

        database.execute("UPDATE server_operations SET status = 'cancelled', finished_at = now() WHERE id = $1::text::uuid", &[&operation]).unwrap();
        let closed_task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA closed window', 'inventory', 'any', 0) RETURNING id::text",
            &[&project, &account]).unwrap().get(0);
        let closed = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&closed_task),
            Some(json!({
                "name": "QA closed window", "mode": "inventory", "window_policy": {
                    "timezone": "UTC", "allow": [], "deny": [[0, 10080]]
                }
            })),
        )
        .unwrap()
        .unwrap();
        let mut claimant = crate::db::connect_from_environment().unwrap();
        assert!(super::claim_project(&mut claimant).unwrap().is_none());
        drop(claimant);
        assert_eq!(
            database
                .query_one(
                    "SELECT status FROM server_operations WHERE id = $1::text::uuid",
                    &[&closed]
                )
                .unwrap()
                .get::<_, String>(0),
            "queued"
        );

        database.execute("UPDATE server_operations SET payload = jsonb_set(payload, '{window_policy}', '{\"timezone\":\"UTC\",\"allow\":[],\"deny\":[]}') WHERE id = $1::text::uuid", &[&closed]).unwrap();
        let mut claimant = crate::db::connect_from_environment().unwrap();
        let claimed = super::claim_project(&mut claimant)
            .unwrap()
            .expect("open queued operation");
        assert_eq!(claimed.id, closed);
        assert_eq!(claimed.status, "running");
        assert_eq!(claimed.worker_slot, Some(1));
        database
            .execute(
                "UPDATE server_operations SET started_at = clock_timestamp() + interval '1 hour'
                 WHERE id = $1::text::uuid",
                &[&closed],
            )
            .unwrap();
        drop(claimant);

        let mut recovery = crate::db::connect_from_environment().unwrap();
        assert!(super::claim_project(&mut recovery).unwrap().is_none());
        let interrupted = database
            .query_one(
                "SELECT status, error, worker_slot IS NULL, finished_at = started_at
                 FROM server_operations WHERE id = $1::text::uuid",
                &[&closed],
            )
            .unwrap();
        assert_eq!(interrupted.get::<_, String>(0), "failed");
        assert!(
            interrupted
                .get::<_, String>(1)
                .contains("Сервер остановился")
        );
        assert!(interrupted.get::<_, bool>(2));
        assert!(interrupted.get::<_, bool>(3));
        drop(recovery);

        let mut independent = Vec::new();
        for name in ["QA parallel first", "QA parallel second"] {
            let task_id: String = database
                .query_one(
                    "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, inventory_group)
                     VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, $3, 'managed_inventory', 'any', 0, 'registered-agents')
                     RETURNING id::text",
                    &[&project, &account, &name],
                )
                .unwrap()
                .get(0);
            let operation = super::enqueue(
                &mut database,
                "task",
                &account,
                Some(&project),
                Some(&task_id),
                Some(json!({
                    "name": name,
                    "mode": "managed_inventory",
                    "exclusive": false,
                    "window_policy": {"timezone":"UTC", "allow":[], "deny":[]}
                })),
            )
            .unwrap()
            .unwrap();
            independent.push(operation);
        }

        let mut first_client = crate::db::connect_from_environment().unwrap();
        let first = super::claim_project(&mut first_client)
            .unwrap()
            .expect("first independent operation");
        assert_eq!(first.id, independent[0]);
        assert_eq!(first.worker_slot, Some(1));

        let mut second_client = crate::db::connect_from_environment().unwrap();
        let second = super::claim_project(&mut second_client)
            .unwrap()
            .expect("second independent operation in the same project");
        assert_eq!(second.id, independent[1]);
        assert_eq!(second.worker_slot, Some(2));
        assert_eq!(
            database
                .query_one(
                    "SELECT count(*) FROM server_operations
                     WHERE id IN ($1::text::uuid, $2::text::uuid) AND status = 'running'",
                    &[&independent[0], &independent[1]],
                )
                .unwrap()
                .get::<_, i64>(0),
            2
        );

        let exclusive_task: String = database
            .query_one(
                "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, exclusive, inventory_group)
                 VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA exclusive', 'managed_inventory', 'any', 0, true, 'registered-agents')
                 RETURNING id::text",
                &[&project, &account],
            )
            .unwrap()
            .get(0);
        let exclusive = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&exclusive_task),
            Some(json!({
                "name": "QA exclusive",
                "mode": "managed_inventory",
                "exclusive": true,
                "window_policy": {"timezone":"UTC", "allow":[], "deny":[]}
            })),
        )
        .unwrap()
        .unwrap();
        database
            .execute(
                "UPDATE server_operations SET status = 'completed', finished_at = now(), worker_slot = NULL
                 WHERE id = $1::text::uuid",
                &[&independent[0]],
            )
            .unwrap();
        drop(first_client);
        let mut exclusive_waiter = crate::db::connect_from_environment().unwrap();
        assert!(
            super::claim_project(&mut exclusive_waiter)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            database
                .query_one(
                    "SELECT status FROM server_operations WHERE id = $1::text::uuid",
                    &[&exclusive],
                )
                .unwrap()
                .get::<_, String>(0),
            "queued"
        );
        drop(exclusive_waiter);

        database
            .execute(
                "UPDATE server_operations SET status = 'completed', finished_at = now(), worker_slot = NULL
                 WHERE id = $1::text::uuid",
                &[&independent[1]],
            )
            .unwrap();
        drop(second_client);
        let mut exclusive_client = crate::db::connect_from_environment().unwrap();
        let claimed_exclusive = super::claim_project(&mut exclusive_client)
            .unwrap()
            .expect("exclusive operation without active operations");
        assert_eq!(claimed_exclusive.id, exclusive);
        assert_eq!(claimed_exclusive.worker_slot, Some(1));

        let ordinary_task: String = database
            .query_one(
                "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, inventory_group)
                 VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA blocked by exclusive', 'managed_inventory', 'any', 0, 'registered-agents')
                 RETURNING id::text",
                &[&project, &account],
            )
            .unwrap()
            .get(0);
        let ordinary = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&ordinary_task),
            Some(json!({
                "name": "QA blocked by exclusive",
                "mode": "managed_inventory",
                "exclusive": false,
                "window_policy": {"timezone":"UTC", "allow":[], "deny":[]}
            })),
        )
        .unwrap()
        .unwrap();
        let mut ordinary_waiter = crate::db::connect_from_environment().unwrap();
        assert!(
            super::claim_project(&mut ordinary_waiter)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            database
                .query_one(
                    "SELECT status, worker_slot IS NULL FROM server_operations WHERE id = $1::text::uuid",
                    &[&ordinary],
                )
                .unwrap()
                .get::<_, String>(0),
            "queued"
        );
        drop(exclusive_client);
        drop(ordinary_waiter);
        let cleanup = vec![exclusive, ordinary];
        database.execute(
            "UPDATE server_operations SET status = 'completed', finished_at = now(), worker_slot = NULL
             WHERE id = ANY($1::text[]::uuid[]) AND status IN ('queued', 'running')",
            &[&cleanup],
        ).unwrap();
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn parallel_claims_accept_one_project_and_busy_claim_is_not_an_error() {
        use std::{
            sync::{Arc, Barrier},
            thread,
            time::{Duration, Instant},
        };

        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let mut queued = Vec::new();
        for name in ["QA concurrent claim first", "QA concurrent claim second"] {
            let task: String = database
                .query_one(
                    "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
                     VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, $3, 'inventory', 'any', 0)
                     RETURNING id::text",
                    &[&project, &account, &name],
                )
                .unwrap()
                .get(0);
            queued.push(
                super::enqueue(
                    &mut database,
                    "task",
                    &account,
                    Some(&project),
                    Some(&task),
                    Some(json!({
                        "name": name,
                        "mode": "inventory",
                        "exclusive": false,
                        "window_policy": {"timezone":"UTC", "allow":[], "deny":[]}
                    })),
                )
                .unwrap()
                .unwrap(),
            );
        }

        // Оба планировщика начинают захват одновременно и удерживают session-lock до проверки аренд.
        let barrier = Arc::new(Barrier::new(3));
        let mut threads = Vec::new();
        for _ in 0..2 {
            let barrier = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                let mut client = crate::db::connect_from_environment().unwrap();
                barrier.wait();
                let mut claimed = super::claim_project(&mut client);
                for _ in 0..40 {
                    if !matches!(&claimed, Ok(None)) {
                        break;
                    }
                    // Release session locks before testing another claim.
                    client.batch_execute("DISCARD ALL").unwrap();
                    thread::sleep(Duration::from_millis(25));
                    claimed = super::claim_project(&mut client);
                }
                (client, claimed)
            }));
        }
        barrier.wait();
        let mut clients = Vec::new();
        let mut claimed = Vec::new();
        for thread in threads {
            let (client, result) = thread.join().unwrap();
            clients.push(client);
            claimed.push(
                result
                    .expect("parallel claim must not return a database error")
                    .expect("each scheduler must claim an operation"),
            );
        }
        assert_eq!(claimed.len(), 2);
        assert_ne!(claimed[0].id, claimed[1].id);
        assert!(
            claimed
                .iter()
                .all(|operation| queued.contains(&operation.id))
        );
        let mut slots = claimed
            .iter()
            .map(|operation| operation.worker_slot)
            .collect::<Vec<_>>();
        slots.sort();
        assert_eq!(slots, [Some(1), Some(2)]);
        assert_eq!(
            database
                .query_one(
                    "SELECT count(*) FROM server_operations
                     WHERE id = ANY($1::text[]::uuid[]) AND project_id = $2::text::uuid AND status = 'running'",
                    &[&queued, &project],
                )
                .unwrap()
                .get::<_, i64>(0),
            2
        );

        // Снятие ограничения по проекту не должно ослаблять уникальность рабочей аренды.
        let duplicate_task: String = database
            .query_one(
                "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
                 VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA duplicate concurrent slot', 'inventory', 'any', 0)
                 RETURNING id::text",
                &[&project, &account],
            )
            .unwrap()
            .get(0);
        let duplicate = database
            .execute(
                "INSERT INTO server_operations(kind, project_id, task_id, requested_by, status, worker_slot)
                 VALUES ('task', $1::text::uuid, $2::text::uuid, $3::text::uuid, 'running', 1)",
                &[&project, &duplicate_task, &account],
            )
            .unwrap_err();
        assert_eq!(
            duplicate.code(),
            Some(&postgres::error::SqlState::UNIQUE_VIOLATION)
        );
        assert!(format!("{duplicate:?}").contains("server_running_worker_slot"));

        database
            .execute(
                "UPDATE server_operations SET status = 'completed', finished_at = now(), worker_slot = NULL
                 WHERE id = ANY($1::text[]::uuid[]) AND status = 'running'",
                &[&queued],
            )
            .unwrap();
        drop(clients);
        assert_eq!(
            database
                .query_one(
                    "SELECT count(*) FROM server_operations
                     WHERE id = ANY($1::text[]::uuid[]) AND worker_slot IS NOT NULL",
                    &[&queued],
                )
                .unwrap()
                .get::<_, i64>(0),
            0
        );

        // Занятая блокировка означает временный пропуск цикла, а не внутреннюю ошибку планировщика.
        let mut holder = crate::db::connect_from_environment().unwrap();
        let mut transaction = holder.transaction().unwrap();
        transaction
            .execute(
                "SELECT pg_advisory_xact_lock($1)",
                &[&super::PROJECT_CLAIM_LOCK],
            )
            .unwrap();
        let started = Instant::now();
        let mut waiter = crate::db::connect_from_environment().unwrap();
        assert!(
            super::claim_project(&mut waiter)
                .expect("busy claim lock must not surface as an internal error")
                .is_none()
        );
        assert!(started.elapsed() < Duration::from_secs(4));
        transaction.rollback().unwrap();
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn async_claim_preserves_running_managed_inventory_without_worker_slot() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid,
                     'QA delegated managed inventory', 'managed_inventory', 'windows', 0, 'registered-agents')
             RETURNING id::text",
            &[&project, &account],
        ).unwrap().get(0);
        let operation = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            Some(json!({
                "name": "QA delegated managed inventory",
                "mode": "managed_inventory",
                "agent_only": true,
                "platform": "windows",
                "exclusive": false,
                "window_policy": {"timezone":"UTC", "allow":[], "deny":[]}
            })),
        )
        .unwrap()
        .unwrap();
        database.execute(
            "UPDATE server_operations SET status = 'running', started_at = now(), worker_slot = NULL
             WHERE id = $1::text::uuid",
            &[&operation],
        ).unwrap();

        let mut claimant = crate::db::connect_from_environment().unwrap();
        assert!(
            super::claim_project(&mut claimant).unwrap().is_none(),
            "delegated managed inventory must not be recovered and claimed again"
        );
        let saved = database.query_one(
            "SELECT status, started_at IS NOT NULL, finished_at IS NULL, error, worker_slot IS NULL
             FROM server_operations WHERE id = $1::text::uuid",
            &[&operation],
        ).unwrap();
        assert_eq!(saved.get::<_, String>(0), "running");
        assert!(saved.get::<_, bool>(1));
        assert!(saved.get::<_, bool>(2));
        assert_eq!(saved.get::<_, Option<String>>(3), None);
        assert!(saved.get::<_, bool>(4));
        drop(claimant);

        let ordinary_task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid,
                     'QA ordinary running without slot', 'inventory', 'any', 0) RETURNING id::text",
            &[&project, &account],
        ).unwrap().get(0);
        let ordinary: String = database.query_one(
            "INSERT INTO server_operations(kind, project_id, task_id, requested_by, status, started_at, payload)
             VALUES ('task', $1::text::uuid, $2::text::uuid, $3::text::uuid, 'running', now(),
                     '{\"mode\":\"inventory\",\"window_policy\":{\"timezone\":\"UTC\",\"allow\":[],\"deny\":[]}}')
             RETURNING id::text",
            &[&project, &ordinary_task, &account],
        ).unwrap().get(0);
        let orphan_task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid,
                     'QA managed orphan with released slot', 'managed_inventory', 'windows', 0, 'registered-agents')
             RETURNING id::text",
            &[&project, &account],
        ).unwrap().get(0);
        let orphan: String = database.query_one(
            "INSERT INTO server_operations(kind, project_id, task_id, requested_by, status, started_at, worker_slot, payload)
             VALUES ('task', $1::text::uuid, $2::text::uuid, $3::text::uuid, 'running', now(), 1,
                     '{\"mode\":\"managed_inventory\",\"agent_only\":true,\"platform\":\"windows\",
                       \"window_policy\":{\"timezone\":\"UTC\",\"allow\":[],\"deny\":[[0,10080]]}}')
             RETURNING id::text",
            &[&project, &orphan_task, &account],
        ).unwrap().get(0);

        let mut recovery = crate::db::connect_from_environment().unwrap();
        assert!(super::claim_project(&mut recovery).unwrap().is_none());
        let ordinary_saved = database
            .query_one(
                "SELECT status, error, finished_at IS NOT NULL, worker_slot IS NULL
             FROM server_operations WHERE id = $1::text::uuid",
                &[&ordinary],
            )
            .unwrap();
        assert_eq!(ordinary_saved.get::<_, String>(0), "failed");
        assert!(
            ordinary_saved
                .get::<_, String>(1)
                .contains("Сервер остановился")
        );
        assert!(ordinary_saved.get::<_, bool>(2));
        assert!(ordinary_saved.get::<_, bool>(3));
        let orphan_saved = database
            .query_one(
                "SELECT status, error, finished_at IS NULL, worker_slot IS NULL
             FROM server_operations WHERE id = $1::text::uuid",
                &[&orphan],
            )
            .unwrap();
        assert_eq!(orphan_saved.get::<_, String>(0), "queued");
        assert_eq!(orphan_saved.get::<_, Option<String>>(1), None);
        assert!(orphan_saved.get::<_, bool>(2));
        assert!(orphan_saved.get::<_, bool>(3));
        assert_eq!(
            database
                .query_one(
                    "SELECT status FROM server_operations WHERE id = $1::text::uuid",
                    &[&operation],
                )
                .unwrap()
                .get::<_, String>(0),
            "running"
        );
        drop(recovery);
        let cleanup = vec![operation, orphan];
        database.execute(
            "UPDATE server_operations SET status = 'completed', finished_at = now(), worker_slot = NULL
             WHERE id = ANY($1::text[]::uuid[]) AND status IN ('queued', 'running')",
            &[&cleanup],
        ).unwrap();
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn async_queued_exclusive_does_not_block_a_later_ordinary_claim() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let active_task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid,
                     'QA active ordinary before exclusive', 'inventory', 'any', 0)
             RETURNING id::text",
            &[&project, &account],
        ).unwrap().get(0);
        let active = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&active_task),
            Some(json!({
                "name": "QA active ordinary before exclusive", "mode": "inventory",
                "exclusive": false,
                "window_policy": {"timezone":"UTC", "allow":[], "deny":[]}
            })),
        )
        .unwrap()
        .unwrap();
        let mut active_client = crate::db::connect_from_environment().unwrap();
        let claimed_active = super::claim_project(&mut active_client)
            .unwrap()
            .expect("active ordinary operation");
        assert_eq!(claimed_active.id, active);

        let exclusive_task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, exclusive)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid,
                     'QA waiting exclusive', 'inventory', 'any', 0, true)
             RETURNING id::text",
            &[&project, &account],
        ).unwrap().get(0);
        let exclusive = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&exclusive_task),
            Some(json!({
                "name": "QA waiting exclusive", "mode": "inventory", "exclusive": true,
                "window_policy": {"timezone":"UTC", "allow":[], "deny":[]}
            })),
        )
        .unwrap()
        .unwrap();
        let ordinary_task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid,
                     'QA later ordinary after exclusive', 'inventory', 'any', 0)
             RETURNING id::text",
            &[&project, &account],
        ).unwrap().get(0);
        let ordinary = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&ordinary_task),
            Some(json!({
                "name": "QA later ordinary after exclusive", "mode": "inventory",
                "exclusive": false,
                "window_policy": {"timezone":"UTC", "allow":[], "deny":[]}
            })),
        )
        .unwrap()
        .unwrap();

        let mut ordinary_client = crate::db::connect_from_environment().unwrap();
        let claimed = super::claim_project(&mut ordinary_client)
            .unwrap()
            .expect("later ordinary operation must not wait behind a blocked exclusive");
        assert_eq!(claimed.id, ordinary);
        assert_eq!(claimed.worker_slot, Some(2));
        assert_eq!(
            database
                .query_one(
                    "SELECT status FROM server_operations WHERE id = $1::text::uuid",
                    &[&exclusive],
                )
                .unwrap()
                .get::<_, String>(0),
            "queued"
        );
        drop(active_client);
        drop(ordinary_client);
        let cleanup = vec![active, exclusive, ordinary];
        database.execute(
            "UPDATE server_operations SET status = 'completed', finished_at = now(), worker_slot = NULL
             WHERE id = ANY($1::text[]::uuid[]) AND status IN ('queued', 'running')",
            &[&cleanup],
        ).unwrap();
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn process_inventory_saves_coverage_and_rechecks_requester_access() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope, interval_minutes)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA inventory execution', 'inventory', 'any', '192.0.2.1-192.0.2.8', 0)
             RETURNING id::text", &[&project, &account]).unwrap().get(0);
        let operation = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            None,
        )
        .unwrap()
        .unwrap();

        assert!(super::process_next().unwrap());
        let saved = database
            .query_one(
                "SELECT status, result, finished_at IS NOT NULL, error, worker_slot IS NULL
             FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap();
        assert_eq!(saved.get::<_, String>(0), "completed");
        let result = saved.get::<_, Value>(1);
        assert_eq!(result["range_size"], 8);
        assert_eq!(result["known"], 0);
        assert_eq!(result["received"], 0);
        assert!(result["samples"].as_array().unwrap().is_empty());
        assert!(result["node_states"].as_object().unwrap().is_empty());
        assert!(saved.get::<_, bool>(2));
        assert_eq!(saved.get::<_, Option<String>>(3), None);
        assert!(saved.get::<_, bool>(4));
        assert!(!super::process_next().unwrap());

        // A clock adjustment must not give a task a negative duration.
        let shifted = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            None,
        )
        .unwrap()
        .unwrap();
        let mut worker = crate::db::connect_from_environment().unwrap();
        let claimed = super::claim_project(&mut worker).unwrap().unwrap();
        assert_eq!(claimed.id, shifted);
        database
            .execute(
                "UPDATE server_operations SET started_at = clock_timestamp() + interval '1 hour'
                 WHERE id = $1::text::uuid",
                &[&shifted],
            )
            .unwrap();
        assert!(super::process_next_with(&mut worker, Some(claimed)).unwrap());
        drop(worker);
        let shifted_result = database
            .query_one(
                "SELECT status, finished_at = started_at, worker_slot IS NULL
                 FROM server_operations WHERE id = $1::text::uuid",
                &[&shifted],
            )
            .unwrap();
        assert_eq!(shifted_result.get::<_, String>(0), "completed");
        assert!(shifted_result.get::<_, bool>(1));
        assert!(shifted_result.get::<_, bool>(2));

        let requester: String = database.query_one(
            "INSERT INTO users(username, password_hash)
             SELECT 'qa_revoked_requester', password_hash FROM users WHERE id = $1::text::uuid RETURNING id::text",
            &[&account]).unwrap().get(0);
        database.execute("INSERT INTO memberships(project_id, user_id, role) VALUES ($1::text::uuid, $2::text::uuid, 'administrator')",
            &[&project, &requester]).unwrap();
        let revoked_task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA revoked execution', 'inventory', 'any', 0) RETURNING id::text",
            &[&project, &requester]).unwrap().get(0);
        let revoked = super::enqueue(
            &mut database,
            "task",
            &requester,
            Some(&project),
            Some(&revoked_task),
            None,
        )
        .unwrap()
        .unwrap();
        database
            .execute(
                "UPDATE users SET disabled_at = now() WHERE id = $1::text::uuid",
                &[&requester],
            )
            .unwrap();
        assert!(super::process_next().unwrap());
        let denied = database.query_one("SELECT status, error, result, worker_slot IS NULL FROM server_operations WHERE id = $1::text::uuid", &[&revoked]).unwrap();
        assert_eq!(denied.get::<_, String>(0), "failed");
        assert_eq!(
            denied.get::<_, Option<String>>(1).as_deref(),
            Some("Учётная запись недоступна.")
        );
        assert!(denied.get::<_, Option<Value>>(2).is_none());
        assert!(denied.get::<_, bool>(3));
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn process_delegates_agent_collection_without_losing_worker_slot() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA agent execution', 'managed_inventory', 'any', 0, 'registered-agents')
             RETURNING id::text", &[&project, &account]).unwrap().get(0);
        let operation = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            None,
        )
        .unwrap()
        .unwrap();
        let payload: Value = database
            .query_one(
                "SELECT payload FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap()
            .get(0);
        assert_eq!(payload["agent_only"], true);
        let expected_group = crate::canonical::digest(&json!({
            "id":"registered-agents", "project_id":project, "name":"Зарегистрированные агенты",
            "networks":["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
            "windows":null, "linux":null, "vmware_leases":null, "agent_only":true
        }));
        assert_eq!(payload["inventory_group_sha256"], json!(expected_group));

        assert!(super::process_next().unwrap());
        let saved = database.query_one(
            "SELECT status, result, error, worker_slot IS NULL FROM server_operations WHERE id = $1::text::uuid",
            &[&operation]).unwrap();
        assert_eq!(saved.get::<_, String>(0), "completed");
        let result = saved.get::<_, Value>(1);
        assert_eq!(result["managed_inventory"]["phase"], "done");
        assert_eq!(result["managed_inventory"]["received"], 0);
        assert_eq!(
            result["managed_inventory"]["group"],
            "Зарегистрированные агенты"
        );
        assert_eq!(saved.get::<_, Option<String>>(2), None);
        assert!(saved.get::<_, bool>(3));
        assert!(!super::process_next().unwrap());
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn process_skips_locked_delegated_operation_without_stale_slot_cleanup() {
        crate::db::migrate(false).unwrap();
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database.query_one(
            "INSERT INTO users(username, password_hash) VALUES ('qa_parallel_delegated_owner', 'unused') RETURNING id::text",
            &[],
        ).unwrap().get(0);
        let project = crate::projects::add(
            "QA parallel delegated operations",
            "qa_parallel_delegated_owner",
            false,
        )
        .unwrap();
        let mut operations = Vec::new();
        for (name, age_minutes, worker_slot) in [
            ("QA locked delegated A", 2, None),
            ("QA delegated B", 1, Some(2_i16)),
        ] {
            let task: String = database.query_one(
                "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, inventory_group)
                 VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, $3, 'managed_inventory', 'windows', 0, 'registered-agents')
                 RETURNING id::text",
                &[&project, &account, &name],
            ).unwrap().get(0);
            let operation: String = database.query_one(
                "INSERT INTO server_operations(kind, project_id, task_id, requested_by, status, started_at, created_at, worker_slot, payload)
                 VALUES ('task', $1::text::uuid, $2::text::uuid, $3::text::uuid, 'running', now(),
                         now() - make_interval(mins => $4), $6, $5) RETURNING id::text",
                &[&project, &task, &account, &age_minutes, &json!({
                    "name": name,
                    "mode": "managed_inventory",
                    "agent_only": true,
                    "platform": "windows",
                    "exclusive": false,
                    "window_policy": {"timezone":"UTC", "allow":[], "deny":[]}
                }), &worker_slot],
            ).unwrap().get(0);
            operations.push(operation);
        }
        database.execute(
            "INSERT INTO endpoint_collectors(project_id, asset, hostname, platform, windows_version, credential_sha256, last_seen)
             VALUES ($1::text::uuid, '192.0.2.77', 'PARALLEL-QA', 'windows', '10', repeat('d', 64), now())",
            &[&project],
        ).unwrap();

        let mut blocker = crate::db::connect_from_environment().unwrap();
        blocker
            .query_one(
                "SELECT pg_advisory_lock($1, $2)",
                &[&super::WORKER_SLOT_NAMESPACE, &2_i32],
            )
            .unwrap();
        let mut held = blocker.transaction().unwrap();
        held.query_one(
            "SELECT id::text FROM server_operations WHERE id = $1::text::uuid FOR UPDATE",
            &[&operations[0]],
        )
        .unwrap();

        let processed = super::process_next();
        drop(held);
        drop(blocker);
        assert!(
            processed.expect("locked A must not prevent processing B or cleaning A"),
            "B should be driven while A is locked"
        );
        let saved = database.query_one(
            "SELECT o.status, o.worker_slot, count(r.id) AS requests
             FROM server_operations o LEFT JOIN endpoint_collection_requests r ON r.operation_id = o.id
             WHERE o.id = $1::text::uuid GROUP BY o.id",
            &[&operations[1]],
        ).unwrap();
        assert_eq!(saved.get::<_, String>(0), "running");
        assert_eq!(saved.get::<_, Option<i16>>(1), None);
        assert_eq!(saved.get::<_, i64>(2), 1);

        database
            .execute(
                "DELETE FROM memberships WHERE project_id = $1::text::uuid",
                &[&project],
            )
            .unwrap();
        database
            .execute(
                "DELETE FROM projects WHERE id = $1::text::uuid",
                &[&project],
            )
            .unwrap();
        database
            .execute("DELETE FROM users WHERE id = $1::text::uuid", &[&account])
            .unwrap();
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn process_custom_linux_group_schedules_and_consumes_agent_collection() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
                &[],
            )
            .unwrap()
            .get(0);
        let project = crate::projects::add("Custom Linux agent QA", "qa_owner", false).unwrap();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!("custom-linux-agent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let manifest_path = root.join("managed.json");
        std::fs::write(&manifest_path, serde_json::to_vec(&json!({"groups":[{
            "id":"custom-linux", "project_id":project, "name":"Custom Linux", "networks":["192.0.2.0/24"],
            "windows":null,
            "linux":{"username":"audit", "dns_suffixes":["example.test"], "transport":"ssh",
                     "identity_file":"C:\\Audit\\id", "known_hosts":"C:\\Audit\\known_hosts"},
            "linux_oval":[]
        }]})).unwrap()).unwrap();
        let mut environment = crate::test_env::EnvRestore::new();
        environment.set("AUDIT_MANAGED_INVENTORY_FILE", &manifest_path);
        let task: String = database
            .query_one(
                "INSERT INTO project_tasks(project_id,created_by,scheduled_by,name,mode,platform,scope,interval_minutes,inventory_group)
                 VALUES ($1::text::uuid,$2::text::uuid,$2::text::uuid,'Custom Linux agent','managed_inventory','linux','192.0.2.0/24',0,'custom-linux') RETURNING id::text",
                &[&project, &account],
            )
            .unwrap()
            .get(0);
        let operation = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            None,
        )
        .unwrap()
        .unwrap();
        let payload: Value = database
            .query_one(
                "SELECT payload FROM server_operations WHERE id=$1::text::uuid",
                &[&operation],
            )
            .unwrap()
            .get(0);
        assert_eq!(payload["agent_only"], false);
        let agent: String = database
            .query_one(
                "INSERT INTO endpoint_collectors(project_id,asset,hostname,platform,credential_sha256,last_seen)
                 VALUES ($1::text::uuid,$2::inet,'linux.example','linux',repeat('d',64),now()) RETURNING id::text",
                &[&project, &"192.0.2.60".parse::<std::net::IpAddr>().unwrap()],
            )
            .unwrap()
            .get(0);
        assert!(super::process_next().unwrap());
        let pending = database
            .query_one(
                "SELECT status FROM endpoint_collection_requests WHERE operation_id=$1::text::uuid AND collector_id=$2::text::uuid",
                &[&operation, &agent],
            )
            .unwrap();
        assert_eq!(pending.get::<_, String>(0), "pending");
        let report = json!({"host":"linux.example", "os":"Linux", "release":"1.8", "architecture":"amd64", "manager":"dpkg", "software":[], "warnings":[]});
        let digest = crate::canonical::digest(&report);
        let stored =
            crate::snapshot_storage::seal(&report, &project, &operation, "192.0.2.60", &digest)
                .unwrap();
        database
            .execute(
                "UPDATE endpoint_collection_requests SET status='ready', snapshot=$1, snapshot_sha256=$2 WHERE operation_id=$3::text::uuid AND collector_id=$4::text::uuid",
                &[&stored, &digest, &operation, &agent],
            )
            .unwrap();
        assert!(super::process_next().unwrap());
        assert_eq!(
            database
                .query_one(
                    "SELECT status FROM server_operations WHERE id=$1::text::uuid",
                    &[&operation]
                )
                .unwrap()
                .get::<_, String>(0),
            "running"
        );
        assert!(super::process_next().unwrap());
        let saved = database
            .query_one(
                "SELECT status,result,error FROM server_operations WHERE id=$1::text::uuid",
                &[&operation],
            )
            .unwrap();
        assert_eq!(
            saved.get::<_, String>(0),
            "completed",
            "{:?}",
            saved.get::<_, Option<String>>(2)
        );
        let result = saved.get::<_, Value>(1);
        assert_eq!(result["managed_inventory"]["group"], "Custom Linux");
        assert_eq!(result["managed_inventory"]["received"], 1);
        assert_eq!(
            result["managed_inventory"]["outcomes"][0]["status"],
            "complete"
        );
        assert_eq!(
            result["managed_inventory"]["outcomes"][0]["platform"],
            "linux"
        );
        let snapshot = database.query_one(
            "SELECT count(*) FROM managed_inventory_snapshots WHERE operation_id=$1::text::uuid",
            &[&operation],
        ).unwrap();
        assert_eq!(snapshot.get::<_, i64>(0), 1);
        assert!(!super::process_next().unwrap());
        database
            .execute(
                "DELETE FROM memberships WHERE project_id=$1::text::uuid",
                &[&project],
            )
            .unwrap();
        database
            .execute("DELETE FROM projects WHERE id=$1::text::uuid", &[&project])
            .unwrap();
        drop(environment);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn process_marks_never_seen_agents_offline_without_panicking() {
        crate::db::migrate(false).unwrap();
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database.query_one(
            "INSERT INTO users(username, password_hash) VALUES ('qa_never_seen_owner', 'unused') RETURNING id::text",
            &[],
        ).unwrap().get(0);
        let project =
            crate::projects::add("QA never-seen agent", "qa_never_seen_owner", false).unwrap();
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope, interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA never-seen agent execution', 'managed_inventory', 'windows', '192.0.2.31/32', 0, 'registered-agents')
             RETURNING id::text", &[&project, &account]).unwrap().get(0);
        let operation = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            None,
        )
        .unwrap()
        .unwrap();
        database.execute(
            "INSERT INTO endpoint_collectors(project_id, asset, hostname, platform, windows_version, credential_sha256, last_seen)
             VALUES ($1::text::uuid, '192.0.2.31', 'NEVER-SEEN-QA', 'windows', '11', repeat('c', 64), NULL)",
            &[&project],
        ).unwrap();

        assert!(super::process_next().unwrap());
        let saved = database
            .query_one(
                "SELECT status, result, error FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap();
        assert_eq!(
            saved.get::<_, String>(0),
            "completed",
            "{:?}",
            saved.get::<_, Option<String>>(2)
        );
        let result = saved.get::<_, Value>(1);
        assert_eq!(result["managed_inventory"]["scheduled"], 0);
        assert_eq!(
            result["managed_inventory"]["outcomes"][0]["agent_status"],
            "offline"
        );
        assert_eq!(saved.get::<_, Option<String>>(2), None);
        assert_eq!(database.query_one(
            "SELECT count(*) FROM endpoint_collection_requests WHERE operation_id = $1::text::uuid",
            &[&operation],
        ).unwrap().get::<_, i64>(0), 0);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn process_resumes_agent_collection_until_receipt_is_consumed() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA asynchronous agent execution', 'managed_inventory', 'windows', 0, 'registered-agents')
             RETURNING id::text", &[&project, &account]).unwrap().get(0);
        let operation = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            None,
        )
        .unwrap()
        .unwrap();
        let _agent: String = database.query_one(
            "INSERT INTO endpoint_collectors(project_id, asset, hostname, platform, windows_version, credential_sha256, last_seen)
             VALUES ($1::text::uuid, '192.0.2.30', 'ASYNC-QA', 'windows', '10', repeat('b', 64), now()) RETURNING id::text",
            &[&project]).unwrap().get(0);

        assert!(super::process_next().unwrap());
        let pending = database.query_one(
            "SELECT o.status, r.id::text FROM server_operations o JOIN endpoint_collection_requests r ON r.operation_id = o.id
             WHERE o.id = $1::text::uuid AND r.status = 'pending'", &[&operation]).unwrap();
        assert_eq!(pending.get::<_, String>(0), "running");
        let request = pending.get::<_, String>(1);
        let report = serde_json::json!({"platform":"windows","host":"ASYNC-QA","release":"10.0.19045","build":"19045","revision":4000,
            "architecture":"64-bit","role":"workstation","product_type":1,"os":"Microsoft Windows 10 Pro",
            "facts_captured_at":"2026-12-01T08:00:00Z","software":[],"software_coverage":{},"updates":[],"warnings":[],
            "audit":{"sections":{},"findings":[],"ports":[]},"agent_channel":"tls"});
        let digest = crate::canonical::digest(&report);
        let stored =
            crate::snapshot_storage::seal(&report, &project, &operation, "192.0.2.30", &digest)
                .unwrap();
        database.execute("UPDATE endpoint_collection_requests SET status = 'ready', snapshot = $1, snapshot_sha256 = $2
            WHERE id = $3::text::uuid", &[&stored, &digest, &request]).unwrap();

        assert!(super::process_next().unwrap());
        assert_eq!(
            database
                .query_one(
                    "SELECT status FROM server_operations WHERE id = $1::text::uuid",
                    &[&operation]
                )
                .unwrap()
                .get::<_, String>(0),
            "running"
        );
        assert!(super::process_next().unwrap());
        let completed = database
            .query_one(
                "SELECT status, result FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap();
        assert_eq!(completed.get::<_, String>(0), "completed");
        assert_eq!(
            completed.get::<_, Value>(1)["managed_inventory"]["received"],
            1
        );
        assert_eq!(
            database
                .query_one(
                    "SELECT status FROM endpoint_collection_requests WHERE id = $1::text::uuid",
                    &[&request]
                )
                .unwrap()
                .get::<_, String>(0),
            "consumed"
        );
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn enqueue_pins_the_resolved_rpc_group_and_account_revision() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let audit = database.query_one(
            "INSERT INTO audit_accounts(id, project_id, label, username, encrypted_password, revision)
             VALUES (gen_random_uuid(), $1::text::uuid, 'QA enqueue RPC', 'LocalAudit', decode('00', 'hex'), gen_random_uuid())
             RETURNING id::text, revision::text", &[&project]).unwrap();
        let audit_id = audit.get::<_, String>(0);
        let revision = audit.get::<_, String>(1);
        let group = json!({"id":"qa-enqueue-rpc", "name":"QA enqueue RPC", "option":"web-rpc",
            "account":audit_id, "rpc_username":"LocalAudit"});
        database.execute("UPDATE projects SET inventory_groups = inventory_groups || $1::jsonb WHERE id = $2::text::uuid",
            &[&json!([group]), &project]).unwrap();
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope, interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA enqueue RPC task', 'managed_inventory', 'windows',
                     '10.42.0.12', 0, 'qa-enqueue-rpc') RETURNING id::text", &[&project, &account]).unwrap().get(0);

        let operation = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            None,
        )
        .unwrap()
        .unwrap();
        let payload: Value = database
            .query_one(
                "SELECT payload FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap()
            .get(0);
        let expected = crate::canonical::digest(&json!({
            "id":"qa-enqueue-rpc", "project_id":project, "name":"QA enqueue RPC",
            "networks":["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
            "windows":{"username":"LocalAudit", "dns_suffixes":[], "transport":"rpc",
                "identity_file":null, "known_hosts":null, "password_file":null,
                "file_roots":[], "all_local_disks":false},
            "linux":null, "vmware_leases":null, "agent_only":false,
            "audit_account":[project, audit_id, revision]
        }));
        assert_eq!(payload["inventory_group_sha256"], json!(expected));
        assert_eq!(payload["agent_only"], false);
        database.execute("UPDATE server_operations SET status = 'cancelled', finished_at = now() WHERE id = $1::text::uuid",
            &[&operation]).unwrap();
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn enqueue_pins_web_winrm_network_and_account_revision() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let audit = database.query_one(
            "INSERT INTO audit_accounts(id, project_id, label, username, encrypted_password, revision)
             VALUES (gen_random_uuid(), $1::text::uuid, 'QA enqueue WinRM', 'CORP\\AuditReader', decode('00', 'hex'), gen_random_uuid())
             RETURNING id::text, revision::text", &[&project]).unwrap();
        let audit_id = audit.get::<_, String>(0);
        let revision = audit.get::<_, String>(1);
        let group = json!({"id":"qa-enqueue-winrm", "name":"QA enqueue WinRM", "option":"web-winrm",
            "account":audit_id, "winrm":{"network":"10.43.0.0/24", "suffix":"corp.example",
                "username":"CORP\\AuditReader", "allow_http":false}});
        database.execute("UPDATE projects SET inventory_groups = inventory_groups || $1::jsonb WHERE id = $2::text::uuid",
            &[&json!([group]), &project]).unwrap();
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope, interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA enqueue WinRM task', 'managed_inventory', 'windows',
                     '10.43.0.12', 0, 'qa-enqueue-winrm') RETURNING id::text", &[&project, &account]).unwrap().get(0);

        let operation = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            None,
        )
        .unwrap()
        .unwrap();
        let payload: Value = database
            .query_one(
                "SELECT payload FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap()
            .get(0);
        let expected = crate::canonical::digest(&json!({
            "id":"qa-enqueue-winrm", "project_id":project, "name":"QA enqueue WinRM", "networks":["10.43.0.0/24"],
            "windows":{"username":"CORP\\AuditReader", "dns_suffixes":["corp.example"], "transport":"winrm",
                "identity_file":null, "known_hosts":null, "password_file":null, "file_roots":[], "all_local_disks":false},
            "linux":null, "vmware_leases":null, "agent_only":false,
            "audit_account":[project, audit_id, revision]
        }));
        assert_eq!(payload["inventory_group_sha256"], json!(expected));
        database.execute("UPDATE server_operations SET status = 'cancelled', finished_at = now() WHERE id = $1::text::uuid",
            &[&operation]).unwrap();
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn enqueue_pins_combined_rpc_registries_and_member_revisions() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let mut expected_members = serde_json::Map::new();
        let mut expected_targets = serde_json::Map::new();
        let mut saved_groups = Vec::new();
        let mut account_ids = Vec::new();
        for (member, username, address, computer) in [
            ("qa-rpc-a", "FirstAudit", "10.42.0.12", "first"),
            ("qa-rpc-b", "SecondAudit", "10.42.0.13", "second"),
        ] {
            let audit = database.query_one(
                "INSERT INTO audit_accounts(id, project_id, label, username, encrypted_password, revision)
                 VALUES (gen_random_uuid(), $1::text::uuid, $2, $3, decode('00', 'hex'), gen_random_uuid()) RETURNING id::text, revision::text",
                &[&project, &member, &username]).unwrap();
            let audit_id = audit.get::<_, String>(0);
            let revision = audit.get::<_, String>(1);
            account_ids.push(audit_id.clone());
            let hosts = json!({address: [{"hostname": format!("{computer}.example.test")}]});
            let digest = crate::canonical::digest(&hosts);
            let registry: String = database.query_one(
                "INSERT INTO network_inventory_feeds(project_id, kind, label, sha256, hosts, skipped)
                 VALUES ($1::text::uuid, 'cmdb', $2, $3, $4, 0) RETURNING id::text",
                &[&project, &member, &digest, &hosts]).unwrap().get(0);
            saved_groups.push(
                json!({"id":member, "name":member, "option":"web-rpc", "account":audit_id,
                "rpc_username":username, "rpc_registry":{"id":registry, "sha256":digest}}),
            );
            expected_targets.insert(address.into(), json!(computer));
            expected_members.insert(member.into(), json!(crate::canonical::digest(&json!({
                "id":member, "project_id":project, "name":member,
                "networks":["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
                "windows":{"username":username, "dns_suffixes":[], "transport":"rpc", "identity_file":null,
                    "known_hosts":null, "password_file":null, "file_roots":[], "all_local_disks":false},
                "linux":null, "vmware_leases":null, "agent_only":false,
                "audit_account":[project, audit_id, revision], "rpc_targets":{address:computer}
            }))));
        }
        saved_groups.push(
            json!({"id":"qa-rpc-combined", "name":"QA combined RPC", "option":"web-rpc-combined",
            "rpc_groups":["qa-rpc-b", "qa-rpc-a"]}),
        );
        database.execute("UPDATE projects SET inventory_groups = inventory_groups || $1::jsonb WHERE id = $2::text::uuid",
            &[&json!(saved_groups), &project]).unwrap();
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope, interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA combined RPC task', 'managed_inventory', 'windows',
                     '10.42.0.12-10.42.0.13', 0, 'qa-rpc-combined') RETURNING id::text", &[&project, &account]).unwrap().get(0);

        let operation = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            None,
        )
        .unwrap()
        .unwrap();
        let payload: Value = database
            .query_one(
                "SELECT payload FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap()
            .get(0);
        let expected = crate::canonical::digest(&json!({
            "id":"qa-rpc-combined", "project_id":project, "name":"QA combined RPC",
            "networks":["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
            "windows":{"username":"FirstAudit", "dns_suffixes":[], "transport":"rpc", "identity_file":null,
                "known_hosts":null, "password_file":null, "file_roots":[], "all_local_disks":false},
            "linux":null, "vmware_leases":null, "agent_only":false,
            "rpc_targets":expected_targets, "rpc_groups":expected_members
        }));
        database.execute("UPDATE server_operations SET status = 'cancelled', finished_at = now() WHERE id = $1::text::uuid",
            &[&operation]).unwrap();
        assert_eq!(payload["inventory_group_sha256"], json!(expected));

        use aes_gcm::{
            Aes256Gcm, KeyInit,
            aead::{Aead, Payload as AeadPayload},
        };
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let temporary =
            std::env::temp_dir().join(format!("auditledger-combined-rpc-{}", std::process::id()));
        std::fs::create_dir_all(&temporary).unwrap();
        let key_file = temporary.join("inventory.key");
        let key = [42u8; 32];
        std::fs::write(&key_file, key).unwrap();
        for (index, (account_id, password)) in account_ids
            .iter()
            .zip(["first-secret", "second-secret"])
            .enumerate()
        {
            let mut hmac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
            hmac.update(b"auditledger-audit-account-v1");
            let derived = hmac.finalize().into_bytes();
            let cipher = Aes256Gcm::new_from_slice(&derived).unwrap();
            let nonce = [index as u8 + 1; 12];
            let encrypted = cipher
                .encrypt(
                    aes_gcm::Nonce::from_slice(&nonce),
                    AeadPayload {
                        msg: password.as_bytes(),
                        aad: format!("auditledger-audit-account-v1:{project}:{account_id}")
                            .as_bytes(),
                    },
                )
                .unwrap();
            let mut stored = nonce.to_vec();
            stored.extend(encrypted);
            database
                .execute(
                    "UPDATE audit_accounts SET encrypted_password = $1 WHERE id = $2::text::uuid",
                    &[&stored, &account_id],
                )
                .unwrap();
        }
        let log = temporary.join("requests.log");
        let script = temporary.join("fake-rpc.ps1");
        std::fs::write(&script, r#"
$inputData = [Console]::In.ReadToEnd() | ConvertFrom-Json
Add-Content -LiteralPath $env:AUDIT_RPC_TEST_LOG -Value ($inputData.username + ':' + $inputData.secret + ':' + $inputData.address) -Encoding UTF8
$response = @{
    protocol = 'auditledger-inventory/1'; request_id = $inputData.request_id; address = $inputData.address
    platform = 'windows'; host = $inputData.computer; os = 'Windows 10'; release = '10.0.19045'; build = '19045'
    revision = 4000; architecture = '64-bit'; role = 'workstation'; product_type = 1
    facts_captured_at = '2026-12-01T08:00:00Z'; software = @(); software_coverage = @{}; updates = @(); warnings = @()
    rpc_sections = @{ defender = @{ status = 'unavailable' }; services = @{ status = 'unavailable'; reason = 'provider_unavailable' } }
    windows_directory = 'C:\Windows'
}
[Console]::Write(($response | ConvertTo-Json -Depth 8 -Compress))
"#).unwrap();
        // Интеграционные тесты PostgreSQL выполняются последовательно; ни один другой тест не использует эти переопределения сборщиков параллельно.
        let mut env_restore = crate::test_env::EnvRestore::new();
        env_restore.set("AUDIT_INVENTORY_ENCRYPTION_KEY_FILE", &key_file);
        env_restore.set("AUDIT_WINDOWS_RPC_SCRIPT", &script);
        env_restore.set("AUDIT_RPC_TEST_LOG", &log);
        database.execute("UPDATE server_operations SET status = 'running', finished_at = NULL WHERE id = $1::text::uuid",
            &[&operation]).unwrap();
        assert_eq!(
            crate::rpc_inventory::drive_locked(&mut database, &operation).unwrap(),
            1
        );
        let saved = database
            .query_one(
                "SELECT status, result, error FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap();
        let status = saved.get::<_, String>(0);
        let result = saved
            .get::<_, Option<Value>>(1)
            .unwrap_or_else(|| json!({}));
        let error = saved.get::<_, Option<String>>(2);
        let identities = database.query(
            "SELECT identity FROM managed_inventory_snapshots WHERE operation_id = $1::text::uuid ORDER BY asset",
            &[&operation]).unwrap().into_iter().map(|row| row.get::<_, String>(0)).collect::<Vec<_>>();
        let requests = std::fs::read_to_string(&log).unwrap_or_default();
        drop(env_restore);
        let _ = std::fs::remove_dir_all(temporary);
        assert_eq!(status, "completed", "{error:?}");
        assert_eq!(result["managed_inventory"]["received"], 2);
        assert_eq!(identities, ["FirstAudit", "SecondAudit"]);
        assert!(
            requests.contains("FirstAudit:first-secret:10.42.0.12"),
            "{requests}"
        );
        assert!(
            requests.contains("SecondAudit:second-secret:10.42.0.13"),
            "{requests}"
        );
        assert!(!result.to_string().contains("first-secret"));
        assert!(!result.to_string().contains("second-secret"));
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn enqueue_pins_a_saved_configuration_profile_and_account_revision() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let manifest = std::env::temp_dir().join(format!(
            "auditledger-saved-profile-{}.json",
            std::process::id()
        ));
        std::fs::write(&manifest, serde_json::to_vec(&json!({"groups":[{
            "id":"source-winrm", "project_id":project, "name":"Source WinRM", "networks":["10.44.0.0/24"],
            "windows":{"username":"CORP\\AuditReader", "dns_suffixes":["corp.example"], "transport":"winrm",
                "password_file":"C:\\Audit\\winrm.secret"}
        }]})).unwrap()).unwrap();
        // Интеграционные тесты PostgreSQL выполняются последовательно; ни один другой поток не читает этот манифест параллельно.
        unsafe { std::env::set_var("AUDIT_MANAGED_INVENTORY_FILE", &manifest) };
        let audit = database.query_one(
            "INSERT INTO audit_accounts(id, project_id, label, username, encrypted_password, revision)
             VALUES (gen_random_uuid(), $1::text::uuid, 'QA saved profile', 'CORP\\AuditReader', decode('00', 'hex'), gen_random_uuid())
             RETURNING id::text, revision::text", &[&project]).unwrap();
        let audit_id = audit.get::<_, String>(0);
        let revision = audit.get::<_, String>(1);
        let group = json!({"id":"qa-saved-profile", "name":"QA saved profile", "option":"source-winrm|10.44.0.0/24",
            "account":audit_id});
        database.execute("UPDATE projects SET inventory_groups = inventory_groups || $1::jsonb WHERE id = $2::text::uuid",
            &[&json!([group]), &project]).unwrap();
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope, interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA saved profile task', 'managed_inventory', 'windows',
                     '10.44.0.12', 0, 'qa-saved-profile') RETURNING id::text", &[&project, &account]).unwrap().get(0);
        let operation = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            None,
        )
        .unwrap()
        .unwrap();
        let payload: Value = database
            .query_one(
                "SELECT payload FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap()
            .get(0);
        database.execute("UPDATE server_operations SET status = 'cancelled', finished_at = now() WHERE id = $1::text::uuid",
            &[&operation]).unwrap();
        unsafe { std::env::remove_var("AUDIT_MANAGED_INVENTORY_FILE") };
        let _ = std::fs::remove_file(manifest);
        let expected = crate::canonical::digest(&json!({
            "id":"qa-saved-profile", "project_id":project, "name":"QA saved profile", "networks":["10.44.0.0/24"],
            "windows":{"username":"CORP\\AuditReader", "dns_suffixes":["corp.example"], "transport":"winrm",
                "identity_file":null, "known_hosts":null, "password_file":"C:\\Audit\\winrm.secret",
                "file_roots":[], "all_local_disks":false},
            "linux":null, "vmware_leases":null, "agent_only":false,
            "audit_account":[project, audit_id, revision]
        }));
        assert_eq!(payload["inventory_group_sha256"], json!(expected));
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn process_managed_reassessment_preserves_origin_and_rebuilds_catalog_results() {
        let no_fstec = std::env::temp_dir().join(format!(
            "auditledger-reassessment-empty-fstec-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&no_fstec).unwrap();
        let mut environment = crate::test_env::EnvRestore::new();
        environment.set("AUDIT_UPDATE_ROOT", &no_fstec);
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA managed reassessment', 'managed_inventory', 'windows', 0, 'registered-agents')
             RETURNING id::text", &[&project, &account]).unwrap().get(0);
        let original_operation = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            None,
        )
        .unwrap()
        .unwrap();
        database.execute("UPDATE server_operations SET status = 'completed', finished_at = now() WHERE id = $1::text::uuid", &[&original_operation]).unwrap();
        let report = json!({
            "platform":"windows", "host":"REASSESS-QA", "release":"10.0.19045", "build":"19045", "revision":4000,
            "architecture":"64-bit", "role":"workstation", "product_type":1, "os":"Microsoft Windows 10 Pro",
            "software":[{"name":"ExampleServer","version":"2.4.4","vendor":"Example Labs","kind":"application",
                "evidence":[{"source":"registry","reference":"ExampleServer"}]}],
            "software_coverage":{}, "updates":[], "facts_captured_at":Value::Null,
            "warnings":["windows_cve_unavailable", "windows_bdu_unavailable"],
            "audit":{
                "sections":{"system_files":{"status":"unavailable"}}, "findings":[{"id":"kept-finding"}], "ports":[],
                "topology":{"observations":[{"asset":"192.0.2.31","source":"rpc"}]},
                "vulnerability_matches":[{"id":"stale"}], "catalog_status":"unavailable"
            }
        });
        let original_digest = crate::canonical::digest(&report);
        let original_stored = crate::snapshot_storage::seal(
            &report,
            &project,
            &original_operation,
            "192.0.2.31",
            &original_digest,
        )
        .unwrap();
        let original: String = database.query_one(
            "INSERT INTO managed_inventory_snapshots(project_id, operation_id, asset, hostname, platform, transport, identity,
                report, sha256, captured_at) VALUES ($1::text::uuid, $2::text::uuid, '192.0.2.31', 'REASSESS-QA', 'windows',
                'rpc', 'LocalAudit', $3, $4, '2026-12-02T03:04:05+00:00') RETURNING id::text",
            &[&project, &original_operation, &original_stored, &original_digest]).unwrap().get(0);
        let token = "r".repeat(43);
        database
            .execute(
                "INSERT INTO sessions(token_hash, user_id, csrf, expires_at, mfa_state)
             VALUES ($1, $2::text::uuid, 'http-csrf', now() + interval '1 hour', 'verified')",
                &[&crate::auth::token_hash(&token), &account],
            )
            .unwrap();
        let reassessment = tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{body::{Body, to_bytes}, extract::ConnectInfo, http::{Request, StatusCode, header}};
            use tower::ServiceExt;
            let app = crate::web_auth::routes();
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49154)));
            let page = app.clone().oneshot(Request::builder()
                .uri(format!("/projects/{project}/network/managed-inventory?report={original}"))
                .header(header::COOKIE, format!("audit_session={token}"))
                .extension(address).body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(page.status(), StatusCode::OK);
            let page = String::from_utf8(to_bytes(page.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert!(page.contains("REASSESS-QA"), "{page}");
            assert!(page.contains("Скачать JSON"), "{page}");
            assert!(page.contains("Пересчитать по текущим базам"), "{page}");
            let downloaded = app.clone().oneshot(Request::builder()
                .uri(format!("/projects/{project}/network/managed-inventory/{original}/download?format=json"))
                .header(header::HOST, "localhost")
                .header(header::COOKIE, format!("audit_session={token}"))
                .extension(address).body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(downloaded.status(), StatusCode::OK);
            let downloaded: Value = serde_json::from_slice(&to_bytes(downloaded.into_body(), usize::MAX).await.unwrap()).unwrap();
            assert_eq!(downloaded["report"]["host"], "REASSESS-QA");
            assert_eq!(downloaded["sha256"], original_digest);
            let response = app.oneshot(Request::builder().method("POST")
                .uri(format!("/projects/{project}/network/managed-inventory/{original}/reassess"))
                .header(header::COOKIE, format!("audit_session={token}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .extension(address).body(Body::from("csrf=http-csrf")).unwrap()).await.unwrap();
            let status = response.status();
            let location = response.headers().get(header::LOCATION).and_then(|value| value.to_str().ok()).map(str::to_owned);
            let body = String::from_utf8(to_bytes(response.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
            location.and_then(|location| location.split("operation=").nth(1).map(|value| value.split('#').next().unwrap_or(value).to_owned()))
                .expect("reassessment operation")
        });

        assert!(super::process_next().unwrap());
        let saved = database
            .query_one(
                "SELECT status, result, error FROM server_operations WHERE id = $1::text::uuid",
                &[&reassessment],
            )
            .unwrap();
        assert_eq!(
            saved.get::<_, String>(0),
            "completed",
            "{:?}",
            saved.get::<_, Option<String>>(2)
        );
        let result = saved.get::<_, Value>(1);
        assert_eq!(
            result["managed_inventory"]["origin_snapshot_id"],
            json!(original)
        );
        assert_eq!(result["managed_inventory"]["received"], 1);
        assert_eq!(
            result["managed_inventory"]["outcomes"][0]["status"],
            "complete"
        );
        let snapshot = database.query_one(
            "SELECT report, sha256, origin_snapshot_id::text, identity FROM managed_inventory_snapshots WHERE operation_id = $1::text::uuid",
            &[&reassessment]).unwrap();
        assert_eq!(
            snapshot.get::<_, Option<String>>(2).as_deref(),
            Some(original.as_str())
        );
        assert_eq!(snapshot.get::<_, &str>(3), "LocalAudit");
        let assessed = crate::snapshot_storage::open(
            &snapshot.get::<_, Value>(0),
            &project,
            &reassessment,
            "192.0.2.31",
            &snapshot.get::<_, String>(1),
        )
        .unwrap();
        assert_eq!(
            assessed["reassessment"],
            json!({"origin_snapshot_id":original, "sha256":original_digest})
        );
        assert_eq!(assessed["facts_captured_at"], "2026-12-02T03:04:05+00:00");
        assert_eq!(assessed["warnings"], json!([]));
        assert_eq!(
            assessed["audit"]["findings"],
            json!([{"id":"kept-finding"}])
        );
        assert_eq!(
            assessed["audit"]["topology"]["observations"][0]["asset"],
            "192.0.2.31"
        );
        assert_eq!(
            assessed["audit"]["vulnerability_matches"][0]["id"],
            "CVE-2099-0003"
        );
        assert_ne!(assessed["audit"]["vulnerability_matches"][0]["id"], "stale");
        assert_eq!(database.query_one("SELECT count(*) FROM managed_inventory_snapshots WHERE id = $1::text::uuid AND sha256 = $2",
            &[&original, &original_digest]).unwrap().get::<_, i64>(0), 1);
        let saved_operation = database.query_one(
            "SELECT id::text AS id, kind, project_id::text, task_id::text, requested_by::text, payload, status, worker_slot
             FROM server_operations WHERE id = $1::text::uuid", &[&reassessment]).unwrap();
        let mut saved_operation = super::operation(saved_operation);
        for format in ["xml", "html", "pdf"] {
            let content = crate::task_reports::render(
                &mut database,
                &saved_operation,
                &result,
                format,
                chrono::Utc::now(),
            )
            .unwrap();
            if format == "pdf" {
                assert!(content.starts_with(b"%PDF-"));
            } else {
                let content = String::from_utf8(content).unwrap();
                assert!(content.contains("REASSESS-QA"), "{format}: {content}");
                assert!(content.contains("CVE-2099-0003"), "{format}: {content}");
            }
        }
        saved_operation.payload["report_template"] = json!({
            "id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "name":"Только критические находки",
            "severities":["low"], "sections":["findings"]
        });
        let filtered = String::from_utf8(
            crate::task_reports::render(
                &mut database,
                &saved_operation,
                &result,
                "html",
                chrono::Utc::now(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(filtered.contains("Подробные находки"), "{filtered}");
        assert!(!filtered.contains("Результаты по узлам"), "{filtered}");
        assert!(!filtered.contains("CVE-2099-0003"), "{filtered}");
        let unfiltered_xml = String::from_utf8(
            crate::task_reports::render(
                &mut database,
                &saved_operation,
                &result,
                "xml",
                chrono::Utc::now(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(unfiltered_xml.contains("CVE-2099-0003"), "{unfiltered_xml}");

        let template: String = database.query_one(
            "INSERT INTO project_report_templates(project_id, name, severities, sections)
             VALUES ($1::text::uuid, 'QA HTTP filtered report', ARRAY['low'], ARRAY['findings']) RETURNING id::text",
            &[&project],
        ).unwrap().get(0);
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{body::{Body, to_bytes}, extract::ConnectInfo, http::{Request, StatusCode, header}};
            use tower::ServiceExt;
            let response = crate::web_auth::routes().oneshot(Request::builder()
                .uri(format!("/projects/{project}/tasks/reports/{reassessment}?format=html&template={template}"))
                .header(header::HOST, "localhost")
                .header(header::COOKIE, format!("audit_session={token}"))
                .extension(ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49154))))
                .body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let content = String::from_utf8(to_bytes(response.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert!(content.contains("Подробные находки"), "{content}");
            assert!(!content.contains("Результаты по узлам"), "{content}");
            assert!(!content.contains("CVE-2099-0003"), "{content}");
        });
        drop(environment);
        let _ = std::fs::remove_dir_all(no_fstec);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn completed_task_exports_xml_atomically_to_the_configured_directory() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let root =
            std::env::temp_dir().join(format!("auditledger-task-export-{}", std::process::id()));
        let destination = root.join("scheduled");
        std::fs::create_dir_all(&destination).unwrap();
        // Интеграционные тесты PostgreSQL выполняются последовательно; ни один другой тест не читает этот корневой каталог экспорта параллельно.
        unsafe { std::env::set_var("AUDIT_REPORT_EXPORT_ROOT", &root) };
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes,
                export_directory, export_format)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA automatic export', 'inventory', 'any', 0,
                     'scheduled', 'xml') RETURNING id::text", &[&project, &account]).unwrap().get(0);
        let operation = super::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            None,
        )
        .unwrap()
        .unwrap();
        assert!(super::process_next().unwrap());
        let token = "e".repeat(43);
        database
            .execute(
                "INSERT INTO sessions(token_hash, user_id, csrf, expires_at, mfa_state)
            VALUES ($1, $2::text::uuid, 'export-csrf', now() + interval '1 hour', 'verified')",
                &[&crate::auth::token_hash(&token), &account],
            )
            .unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::{Body, to_bytes},
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let response = crate::web_auth::routes()
                .oneshot(
                    Request::builder()
                        .uri(format!(
                            "/projects/{project}/tasks/reports/{operation}?format=xml"
                        ))
                        .header(header::HOST, "localhost")
                        .header(header::COOKIE, format!("audit_session={token}"))
                        .extension(ConnectInfo(std::net::SocketAddr::from((
                            [127, 0, 0, 1],
                            49155,
                        ))))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let body = String::from_utf8(
                to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert_eq!(status, StatusCode::OK, "{body}");
            assert!(body.contains("auditledger_task_report"), "{body}");
        });
        let saved = database
            .query_one(
                "SELECT status, result, started_at, finished_at
                 FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap();
        let status = saved.get::<_, String>(0);
        let result = saved.get::<_, Value>(1);
        let expected = destination.join(format!("auditledger-task-{operation}.xml"));
        let exported = std::fs::read_to_string(&expected).unwrap_or_default();
        unsafe { std::env::remove_var("AUDIT_REPORT_EXPORT_ROOT") };
        let _ = std::fs::remove_dir_all(root);
        assert_eq!(status, "completed");
        assert_eq!(
            result["report_export"],
            json!({"status":"saved", "directory":"scheduled",
            "file":format!("auditledger-task-{operation}.xml")})
        );
        assert!(exported.contains("<auditledger_task_report"), "{exported}");
        assert!(exported.contains("QA automatic export"), "{exported}");
        let started: chrono::DateTime<chrono::Utc> = saved.get(2);
        let finished: chrono::DateTime<chrono::Utc> = saved.get(3);
        let reported = exported
            .split_once("<field name=\"Завершён\">")
            .unwrap()
            .1
            .split_once("</field>")
            .unwrap()
            .0;
        let reported = chrono::DateTime::parse_from_rfc3339(reported).unwrap();
        // XML exposes whole seconds, but operation duration uses full precision.
        assert!(started <= finished);
        assert!((started.timestamp()..=finished.timestamp()).contains(&reported.timestamp()));
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn process_snapshot_folder_preserves_diagnostics_and_releases_slot() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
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
        let operation = super::enqueue(
            &mut database,
            "snapshot-folder",
            &account,
            Some(&project),
            None,
            Some(json!({"folder": "missing", "source": Value::Null})),
        )
        .unwrap()
        .unwrap();

        assert!(super::process_next().unwrap());
        let saved = database.query_one(
            "SELECT status, error, worker_slot IS NULL FROM server_operations WHERE id = $1::text::uuid",
            &[&operation]).unwrap();
        assert_eq!(saved.get::<_, String>(0), "failed");
        assert_eq!(
            saved.get::<_, Option<String>>(1).as_deref(),
            Some("В папке нет подходящих снимков.")
        );
        assert!(saved.get::<_, bool>(2));
        assert!(!super::process_next().unwrap());
    }
}
