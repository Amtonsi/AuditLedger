use chrono::{DateTime, Utc};
use minijinja::context;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    auth::AuthError, consolidation, db::connect_from_environment, projects, sessions::Session,
    views,
};

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct ConsolidationQuery {
    pub report: Option<String>,
    pub before: Option<String>,
    pub origin: Option<String>,
    pub segment: String,
    pub imported: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct OriginForm {
    pub csrf: String,
    pub origin_project: String,
    pub label: String,
    pub public_key: String,
    pub enabled: bool,
}

fn counts(payload: &Value) -> Value {
    let nodes = payload
        .get("nodes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let received = nodes
        .iter()
        .filter(|node| !node.get("report_id").is_none_or(Value::is_null))
        .count();
    let findings = nodes
        .iter()
        .map(|node| {
            node.get("findings")
                .and_then(Value::as_array)
                .map_or(0, Vec::len)
        })
        .sum::<usize>();
    json!({"nodes":nodes.len(), "received":received, "failed":nodes.len() - received, "findings":findings})
}

pub(crate) fn page(
    user: &Session,
    project: &str,
    query: &ConsolidationQuery,
) -> Result<minijinja::Value, AuthError> {
    if !query.segment.is_empty() && !consolidation::valid_uuid(&query.segment) {
        return Err(invalid("Укажите UUID сегмента."));
    }
    let mut database = connect_from_environment()?;
    let role = projects::access(
        &mut database,
        user,
        project,
        &["administrator", "operator", "analyst", "observer"],
    )?;
    let project_row = database.query_one(
        "SELECT name, training FROM projects WHERE id = $1::text::uuid",
        &[&project],
    )?;
    if project_row.get::<_, bool>(1) {
        return Err(invalid("Для обмена отчётами выберите рабочий проект."));
    }
    let origins = database.query("SELECT o.origin_project::text, o.label, o.public_key, o.enabled, count(r.id)
        FROM project_exchange_origins o LEFT JOIN project_exchange_reports r USING (project_id, origin_project)
        WHERE o.project_id = $1::text::uuid GROUP BY o.origin_project, o.label, o.public_key, o.enabled
        ORDER BY lower(o.label), o.origin_project", &[&project])?.into_iter().map(|row| json!({
            "origin_project":row.get::<_, String>(0), "label":row.get::<_, String>(1),
            "public_key":row.get::<_, String>(2), "enabled":row.get::<_, bool>(3), "reports":row.get::<_, i64>(4),
        })).collect::<Vec<_>>();
    let edit = if let Some(origin) = &query.origin {
        if role != "administrator" {
            return Err(AuthError::Forbidden("Недостаточно прав"));
        }
        origins
            .iter()
            .find(|entry| entry["origin_project"] == *origin)
            .cloned()
            .ok_or(AuthError::NotFound("Сегмент не найден."))?
    } else {
        Value::Null
    };
    let segment = (!query.segment.is_empty()).then_some(query.segment.as_str());
    let before = query.before.as_deref();
    let mut rows = database.query("SELECT r.id::text, r.title, r.finished_at, r.imported_at, r.nodes, r.received, r.findings, o.label
        FROM project_exchange_reports r JOIN project_exchange_origins o USING (project_id, origin_project)
        WHERE r.project_id = $1::text::uuid AND ($2::text::uuid IS NULL OR r.origin_project = $2::text::uuid)
          AND ($3::text::uuid IS NULL OR (r.imported_at, r.id) < (
            SELECT imported_at, id FROM project_exchange_reports WHERE project_id = $1::text::uuid AND id = $3::text::uuid))
        ORDER BY r.imported_at DESC, r.id DESC LIMIT 51", &[&project, &segment, &before])?
        .into_iter().map(|row| json!({"id":row.get::<_, String>(0), "title":row.get::<_, String>(1),
            "finished_at":row.get::<_, DateTime<Utc>>(2), "imported_at":row.get::<_, DateTime<Utc>>(3),
            "nodes":row.get::<_, i32>(4), "received":row.get::<_, i32>(5), "findings":row.get::<_, i32>(6),
            "label":row.get::<_, String>(7)})).collect::<Vec<_>>();
    let more = (rows.len() > 50).then(|| rows[49]["id"].clone());
    rows.truncate(50);
    let selected = if let Some(report) = &query.report {
        let row = database.query_opt("SELECT r.id::text, r.payload, r.signer, r.digest, r.imported_at, o.label
            FROM project_exchange_reports r JOIN project_exchange_origins o USING (project_id, origin_project)
            WHERE r.project_id = $1::text::uuid AND r.id = $2::text::uuid", &[&project, &report])?
            .ok_or(AuthError::NotFound("Импортированный отчёт не найден."))?;
        let mut payload = row.get::<_, Value>(1);
        payload["counts"] = counts(&payload);
        json!({"id":row.get::<_, String>(0), "report":payload, "signer":row.get::<_, String>(2),
            "digest":row.get::<_, String>(3), "imported_at":row.get::<_, DateTime<Utc>>(4), "label":row.get::<_, String>(5)})
    } else {
        Value::Null
    };
    let profiles = database.query("SELECT id::text, name, selection FROM project_siem_templates
        WHERE project_id = $1::text::uuid ORDER BY lower(name), id", &[&project])?.into_iter()
        .map(|row| json!({"id":row.get::<_, String>(0), "name":row.get::<_, String>(1), "selection":row.get::<_, String>(2)}))
        .collect::<Vec<_>>();
    Ok(
        context!(request => views::request(&format!("/projects/{project}/network/consolidation")), user => user,
        project => json!({"id":project, "name":project_row.get::<_, String>(0), "training":false}),
        role => role, origins => origins, edit => edit, selected => selected, rows => rows, more => more,
        profiles => profiles, error => Value::Null, imported => query.imported, max_batch => 20, segment => query.segment),
    )
}

pub(crate) fn save_origin(
    user: &Session,
    project: &str,
    form: &OriginForm,
) -> Result<(), AuthError> {
    let label = form.label.trim();
    if label.is_empty()
        || label.chars().count() > 120
        || label.chars().any(|character| character.is_control())
    {
        return Err(invalid("Укажите название сегмента."));
    }
    if !consolidation::valid_uuid(&form.origin_project)
        || form.public_key.len() != 64
        || !form
            .public_key
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("Проверьте UUID проекта и открытый ключ Ed25519."));
    }
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    projects::access(&mut transaction, user, project, &["administrator"])?;
    if transaction
        .query_one(
            "SELECT training FROM projects WHERE id = $1::text::uuid",
            &[&project],
        )?
        .get::<_, bool>(0)
    {
        return Err(invalid("Для обмена отчётами выберите рабочий проект."));
    }
    transaction.execute("INSERT INTO project_exchange_origins(project_id, origin_project, label, public_key, enabled)
        VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5) ON CONFLICT (project_id, origin_project) DO UPDATE
        SET label = EXCLUDED.label, public_key = EXCLUDED.public_key, enabled = EXCLUDED.enabled",
        &[&project, &form.origin_project, &label, &form.public_key, &form.enabled])?;
    transaction.execute(
        "INSERT INTO audit_events(project_id, user_id, event, object_id)
        VALUES ($1::text::uuid, $2::text::uuid, 'consolidation_origin_saved', $3::text::uuid)",
        &[&project, &user.id, &form.origin_project],
    )?;
    transaction.commit()?;
    Ok(())
}
