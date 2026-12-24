use std::collections::BTreeMap;

use postgres::{Row, Transaction, error::SqlState};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    auth::AuthError, canonical, db::connect_from_environment, projects, sessions::Session,
};

const LEASE_SECONDS: i32 = 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkerCall {
    pub protocol: u8,
    pub engine_version: String,
    pub worker: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LeaseCall {
    pub protocol: u8,
    pub engine_version: String,
    pub worker: String,
    pub fencing_token: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Completion {
    pub protocol: u8,
    pub engine_version: String,
    pub worker: String,
    pub fencing_token: i32,
    pub results: Vec<Evaluation>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Evaluation {
    rule_id: String,
    status: String,
    reason: String,
}

fn validate(protocol: u8, engine: &str, worker: &str, token: i32) -> Result<(), AuthError> {
    if protocol != audit_worker::PROTOCOL
        || engine != audit_worker::ENGINE
        || token <= 0
        || !(1..=48).contains(&worker.len())
        || !worker
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(AuthError::InvalidInput(
            "Входные данные не соответствуют контракту исполнителя.".into(),
        ));
    }
    Ok(())
}

pub(crate) fn lease(call: WorkerCall) -> Result<Value, AuthError> {
    validate(call.protocol, &call.engine_version, &call.worker, 1)?;
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let row = transaction.query_opt(
        "SELECT r.id::text, r.rule_pack, s.body FROM runs r
         JOIN tasks t ON t.run_id = r.id JOIN snapshots s ON s.id = r.snapshot_id
         WHERE r.status = 'queued' AND r.engine_version = $1
         ORDER BY r.created_at, r.id LIMIT 1 FOR UPDATE OF r, t SKIP LOCKED",
        &[&audit_worker::ENGINE],
    )?;
    let job = if let Some(row) = row {
        let id: &str = row.get(0);
        let pack: Value = row.get(1);
        let snapshot: Value = row.get(2);
        let token: i32 = transaction
            .query_one(
                "UPDATE tasks SET attempt = attempt + 1, worker = $1,
                  lease_until = clock_timestamp() + make_interval(secs => $2::integer)
             WHERE run_id = $3::text::uuid RETURNING attempt",
                &[&call.worker, &LEASE_SECONDS, &id],
            )?
            .get(0);
        transaction.execute(
            "INSERT INTO attempts(run_id, fencing_token, worker) VALUES ($1::text::uuid, $2, $3)",
            &[&id, &token, &call.worker],
        )?;
        transaction.execute(
            "UPDATE runs SET status = 'running' WHERE id = $1::text::uuid",
            &[&id],
        )?;
        json!({
            "protocol": audit_worker::PROTOCOL, "engine_version": audit_worker::ENGINE,
            "run_id": id, "fencing_token": token, "rules": pack["rules"], "disabled": pack["disabled"], "snapshot": snapshot,
        })
    } else {
        Value::Null
    };
    transaction.commit()?;
    Ok(json!({"job": job}))
}

pub(crate) fn heartbeat(id: &str, call: LeaseCall) -> Result<Value, AuthError> {
    validate(
        call.protocol,
        &call.engine_version,
        &call.worker,
        call.fencing_token,
    )?;
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let row = locked_run(&mut transaction, id, &call.worker, call.fencing_token)?;
    let cancelling = active(&row)?;
    transaction.execute(
        "UPDATE tasks SET lease_until = clock_timestamp() + make_interval(secs => $1::integer)
         WHERE run_id = $2::text::uuid",
        &[&LEASE_SECONDS, &id],
    )?;
    transaction.commit()?;
    Ok(json!({"cancel": cancelling}))
}

pub(crate) fn complete(id: &str, mut call: Completion) -> Result<Value, AuthError> {
    validate(
        call.protocol,
        &call.engine_version,
        &call.worker,
        call.fencing_token,
    )?;
    if call.results.len() > 200
        || call
            .results
            .iter()
            .any(|result| result.rule_id.chars().count() > 80)
    {
        return Err(invalid_results());
    }
    call.results
        .sort_by(|left, right| left.rule_id.cmp(&right.rule_id));
    let digest = canonical::digest(
        &serde_json::to_value(&call.results).map_err(|_| AuthError::Unavailable)?,
    );
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let row = locked_run(&mut transaction, id, &call.worker, call.fencing_token)?;
    if matches!(
        row.get::<_, Option<&str>>(5),
        Some("completed" | "cancelled")
    ) && row.get::<_, Option<&str>>(6) == Some(digest.as_str())
    {
        let status: &str = row.get(0);
        transaction.commit()?;
        return Ok(json!({"status": status}));
    }
    let cancelling = active(&row)?;
    let pack: Value = row.get(1);
    let snapshot: Value = row.get(2);
    let rules: BTreeMap<&str, &Value> = pack["rules"]
        .as_array()
        .ok_or(AuthError::Unavailable)?
        .iter()
        .map(|rule| Ok((rule["id"].as_str().ok_or(AuthError::Unavailable)?, rule)))
        .collect::<Result<_, AuthError>>()?;
    let input: audit_worker::Input = serde_json::from_value(json!({
        "snapshot": snapshot, "rules": pack["rules"], "disabled": pack["disabled"],
    }))
    .map_err(|_| AuthError::Unavailable)?;
    let expected =
        serde_json::to_value(audit_worker::evaluate(&input).map_err(|_| AuthError::Unavailable)?)
            .map_err(|_| AuthError::Unavailable)?;
    let expected = expected.as_array().ok_or(AuthError::Unavailable)?;
    if (!cancelling && expected.len() != call.results.len())
        || call
            .results
            .windows(2)
            .any(|pair| pair[0].rule_id == pair[1].rule_id)
    {
        return Err(invalid_results());
    }

    for evaluation in &call.results {
        let Some(expected) = expected
            .iter()
            .find(|rule| rule["rule_id"] == evaluation.rule_id.as_str())
        else {
            return Err(invalid_results());
        };
        if expected["status"] != evaluation.status.as_str()
            || expected["reason"] != evaluation.reason.as_str()
        {
            return Err(AuthError::InvalidInput(
                "Результат исполнителя расходится с сохранёнными фактами или правилом.".into(),
            ));
        }
        let rule = rules
            .get(evaluation.rule_id.as_str())
            .ok_or(AuthError::Unavailable)?;
        let fact_key = rule["fact"].as_str().ok_or(AuthError::Unavailable)?;
        let evidenced = matches!(evaluation.status.as_str(), "detected" | "not_detected");
        let actual = if evidenced {
            &snapshot["facts"][fact_key]["value"]
        } else {
            &Value::Null
        };
        let collector = snapshot["collector"]
            .as_str()
            .ok_or(AuthError::Unavailable)?;
        let confidence = evidenced.then_some(if collector == "synthetic-test/1" {
            "synthetic"
        } else {
            "observed"
        });
        let version = rule["version"].as_str().ok_or(AuthError::Unavailable)?;
        let severity = rule["severity"].as_str().ok_or(AuthError::Unavailable)?;
        transaction.execute(
            "INSERT INTO results VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7, $8, $9)",
            &[
                &id,
                &evaluation.rule_id,
                &version,
                &evaluation.status,
                &confidence,
                &severity,
                &evaluation.reason,
                &actual,
                &rule["expected"],
            ],
        )?;
        if evidenced {
            let fragment = json!({"fact": fact_key, "value": actual});
            let captured = snapshot["captured_at"]
                .as_str()
                .ok_or(AuthError::Unavailable)?;
            transaction.execute(
                "INSERT INTO evidence VALUES ($1::text::uuid, $2, $3, 'local_snapshot',
                          $4::text::timestamptz, $5, $6, false)",
                &[
                    &id,
                    &evaluation.rule_id,
                    &collector,
                    &captured,
                    &canonical::digest(&fragment),
                    &fragment,
                ],
            )?;
        }
    }
    let status = if cancelling {
        "cancelled"
    } else if call
        .results
        .iter()
        .any(|result| matches!(result.status.as_str(), "unknown" | "error"))
    {
        "partial"
    } else {
        "completed"
    };
    finish(
        &mut transaction,
        id,
        Some(call.fencing_token),
        status,
        if cancelling { "cancelled" } else { "completed" },
        Some(&digest),
    )?;
    transaction.commit()?;
    Ok(json!({"status": status}))
}

fn invalid_results() -> AuthError {
    AuthError::InvalidInput("Неполный или недопустимый набор результатов".into())
}

fn locked_run(
    transaction: &mut Transaction<'_>,
    id: &str,
    worker: &str,
    token: i32,
) -> Result<Row, AuthError> {
    let row = transaction
        .query_opt(
            "SELECT r.status, r.rule_pack, s.body, t.attempt,
            coalesce(t.lease_until > clock_timestamp(), false), a.state, a.result_hash, a.worker
         FROM runs r JOIN tasks t ON t.run_id = r.id JOIN snapshots s ON s.id = r.snapshot_id
         LEFT JOIN attempts a ON a.run_id = t.run_id AND a.fencing_token = t.attempt
         WHERE r.id = $1::text::uuid FOR UPDATE OF r, t",
            &[&id],
        )
        .map_err(id_error)?;
    row.filter(|row| row.get::<_, i32>(3) == token && row.get::<_, Option<&str>>(7) == Some(worker))
        .ok_or(AuthError::Conflict("Устаревшая аренда задания"))
}

fn id_error(error: postgres::Error) -> AuthError {
    if error.code() == Some(&SqlState::INVALID_TEXT_REPRESENTATION) {
        AuthError::InvalidInput("Некорректный идентификатор обследования.".into())
    } else {
        error.into()
    }
}

fn active(row: &Row) -> Result<bool, AuthError> {
    let status: &str = row.get(0);
    if !row.get::<_, bool>(4) || !matches!(status, "running" | "cancel_requested") {
        return Err(AuthError::Conflict(
            "Истёкшая или завершённая аренда задания",
        ));
    }
    Ok(status == "cancel_requested")
}

pub(crate) fn finish(
    transaction: &mut Transaction<'_>,
    id: &str,
    token: Option<i32>,
    status: &str,
    state: &str,
    hash: Option<&str>,
) -> Result<(), AuthError> {
    transaction.execute(
        "UPDATE runs SET status = $1, completed_at = CASE WHEN $1 = 'queued' THEN NULL ELSE now() END
         WHERE id = $2::text::uuid",
        &[&status, &id],
    )?;
    transaction.execute(
        "UPDATE tasks SET worker = NULL, lease_until = NULL WHERE run_id = $1::text::uuid",
        &[&id],
    )?;
    if let Some(token) = token {
        transaction.execute(
            "UPDATE attempts SET state = $1, completed_at = now(), result_hash = $2
             WHERE run_id = $3::text::uuid AND fencing_token = $4",
            &[&state, &hash, &id, &token],
        )?;
    }
    Ok(())
}

pub(crate) fn cancel(user: &Session, project: &str, id: &str) -> Result<Value, AuthError> {
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    projects::access(
        &mut transaction,
        user,
        project,
        &["administrator", "operator"],
    )?;
    let row = transaction.query_opt(
        "SELECT status FROM runs WHERE id = $1::text::uuid AND project_id = $2::text::uuid FOR UPDATE",
        &[&id, &project],
    ).map_err(id_error)?.ok_or(AuthError::NotFound("Обследование не найдено"))?;
    let status: &str = row.get(0);
    let changed = match status {
        "queued" => {
            finish(&mut transaction, id, None, "cancelled", "cancelled", None)?;
            "cancelled"
        }
        "running" => {
            transaction.execute(
                "UPDATE runs SET status = 'cancel_requested' WHERE id = $1::text::uuid",
                &[&id],
            )?;
            "cancel_requested"
        }
        other => other,
    };
    if changed != status {
        transaction.execute(
            "INSERT INTO audit_events(project_id, user_id, event, object_id)
             VALUES ($1::text::uuid, $2::text::uuid, 'run_cancel', $3::text::uuid)",
            &[&project, &user.id, &id],
        )?;
    }
    transaction.commit()?;
    Ok(json!({"status": changed}))
}
