use std::{collections::BTreeSet, sync::OnceLock};

use postgres::{Transaction, error::SqlState};
use serde_json::{Value, json};

use crate::{
    auth::AuthError, canonical, db::connect_from_environment, projects, sessions::Session,
    snapshots::RunInput,
};

const ENGINE_VERSION: &str = "0.1.0";
const RULES_JSON: &str = include_str!("../../checks/core.json");
const TERMINAL: [&str; 4] = ["completed", "partial", "failed", "cancelled"];
static PACK: OnceLock<Result<Value, serde_json::Error>> = OnceLock::new();

fn rule_pack() -> Result<&'static Value, AuthError> {
    PACK.get_or_init(|| serde_json::from_str(RULES_JSON))
        .as_ref()
        .map_err(|_| AuthError::Unavailable)
}

fn rule_ids(pack: &Value) -> Result<BTreeSet<&str>, AuthError> {
    pack.get("rules")
        .and_then(Value::as_array)
        .ok_or(AuthError::Unavailable)?
        .iter()
        .map(|rule| rule["id"].as_str().ok_or(AuthError::Unavailable))
        .collect()
}

pub(crate) fn add(user: &Session, project: &str, mut input: RunInput) -> Result<Value, AuthError> {
    input.snapshot.validate()?;
    let pack = rule_pack()?;
    let ids = rule_ids(pack)?;
    let disabled: BTreeSet<_> = input.disabled.iter().collect();
    if input.disabled.len() > 20 || disabled.iter().any(|id| !ids.contains(id.as_str())) {
        return Err(AuthError::InvalidInput(
            "Неизвестное правило в списке исключений".into(),
        ));
    }
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    projects::access(
        &mut transaction,
        user,
        project,
        &["administrator", "operator"],
    )?;
    let training = lock_asset(&mut transaction, project, &input.asset_id)?;
    if training != input.snapshot.synthetic() {
        return Err(AuthError::InvalidInput(
            "Снимки для учебных и рабочих проектов загружаются отдельно".into(),
        ));
    }
    let document = serde_json::to_value(&input.snapshot).map_err(|_| AuthError::Unavailable)?;
    let snapshot_hash = canonical::digest(&document);
    let snapshot = transaction.query_opt(
        "SELECT id::text FROM snapshots WHERE asset_id = $1::text::uuid AND sha256 = $2 FOR KEY SHARE",
        &[&input.asset_id, &snapshot_hash],
    )?;
    let snapshot_id: String = if let Some(snapshot) = snapshot {
        snapshot.get(0)
    } else {
        transaction
            .query_one(
                "INSERT INTO snapshots(asset_id, submitter, captured_at, sha256, body)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::timestamptz, $4, $5)
             RETURNING id::text",
                &[
                    &input.asset_id,
                    &user.id,
                    &input.snapshot.captured_at(),
                    &snapshot_hash,
                    &document,
                ],
            )?
            .get(0)
    };
    let mut pack = pack.clone();
    pack["disabled"] = json!(disabled);
    let run = enqueue(
        &mut transaction,
        project,
        &user.id,
        &input.asset_id,
        &snapshot_id,
        &pack,
        None,
    )?;
    transaction.commit()?;
    Ok(run)
}

pub(crate) fn reassess(user: &Session, project: &str, run: &str) -> Result<Value, AuthError> {
    let pack = rule_pack()?;
    let ids = rule_ids(pack)?;
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    projects::access(
        &mut transaction,
        user,
        project,
        &["administrator", "operator"],
    )?;
    let original = transaction
        .query_opt(
            "SELECT asset_id::text, snapshot_id::text, status, rule_pack->'disabled'
         FROM runs WHERE project_id = $1::text::uuid AND id = $2::text::uuid FOR KEY SHARE",
            &[&project, &run],
        )
        .map_err(|error| {
            if error.code() == Some(&postgres::error::SqlState::INVALID_TEXT_REPRESENTATION) {
                AuthError::InvalidInput("Некорректный идентификатор обследования.".into())
            } else {
                error.into()
            }
        })?
        .ok_or(AuthError::NotFound("Обследование не найдено"))?;
    let status: &str = original.get(2);
    if !TERMINAL.contains(&status) {
        return Err(AuthError::Conflict(
            "Дождитесь завершения исходного запуска",
        ));
    }
    let asset: String = original.get(0);
    let snapshot: String = original.get(1);
    lock_asset(&mut transaction, project, &asset)?;
    let previous: Value = original.get(3);
    let disabled: BTreeSet<String> = previous
        .as_array()
        .ok_or(AuthError::Unavailable)?
        .iter()
        .filter_map(Value::as_str)
        .filter(|id| ids.contains(id))
        .map(str::to_owned)
        .collect();
    let mut pack = pack.clone();
    pack["disabled"] = json!(disabled);
    let run = enqueue(
        &mut transaction,
        project,
        &user.id,
        &asset,
        &snapshot,
        &pack,
        Some(run),
    )?;
    transaction.commit()?;
    Ok(run)
}

fn lock_asset(
    transaction: &mut Transaction<'_>,
    project: &str,
    asset: &str,
) -> Result<bool, AuthError> {
    let row = transaction
        .query_opt(
            "SELECT p.training FROM assets a JOIN projects p ON p.id = a.project_id
         WHERE a.project_id = $1::text::uuid AND a.id = $2::text::uuid FOR UPDATE OF a",
            &[&project, &asset],
        )
        .map_err(|error| {
            if error.code() == Some(&SqlState::INVALID_TEXT_REPRESENTATION) {
                AuthError::InvalidInput("Некорректный идентификатор актива.".into())
            } else {
                error.into()
            }
        })?
        .ok_or(AuthError::NotFound("Актив не найден"))?;
    let queued: i64 = transaction
        .query_one(
            "SELECT count(*) FROM runs WHERE asset_id = $1::text::uuid
         AND status IN ('queued', 'running', 'cancel_requested')",
            &[&asset],
        )?
        .get(0);
    if queued >= 10 {
        return Err(AuthError::QueueFull);
    }
    Ok(row.get(0))
}

fn enqueue(
    transaction: &mut Transaction<'_>,
    project: &str,
    user: &str,
    asset: &str,
    snapshot: &str,
    pack: &Value,
    origin: Option<&str>,
) -> Result<Value, AuthError> {
    let revisions: Value = transaction.query_one(
        "SELECT coalesce(jsonb_object_agg(name, active_revision::text), '{}'::jsonb) FROM catalog_sources",
        &[],
    )?.get(0);
    let digest = canonical::digest(pack);
    let operation = if origin.is_some() {
        "reassessment"
    } else {
        "assessment"
    };
    let run = transaction.query_one(
        "INSERT INTO runs(project_id, asset_id, snapshot_id, submitter, engine_version,
                          rule_pack, rule_sha256, source_revisions, operation, origin_run_id)
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8, $9,
                 $10::text::uuid)
         RETURNING id::text, status, operation",
        &[
            &project,
            &asset,
            &snapshot,
            &user,
            &ENGINE_VERSION,
            &pack,
            &digest,
            &revisions,
            &operation,
            &origin,
        ],
    )?;
    let id: &str = run.get(0);
    transaction.execute("INSERT INTO tasks(run_id) VALUES ($1::text::uuid)", &[&id])?;
    transaction.execute(
        "INSERT INTO audit_events(project_id, user_id, event, object_id)
         VALUES ($1::text::uuid, $2::text::uuid, $3, $4::text::uuid)",
        &[&project, &user, &format!("{operation}_created"), &id],
    )?;
    Ok(json!({"id": id, "status": run.get::<_, &str>(1), "operation": run.get::<_, &str>(2)}))
}
