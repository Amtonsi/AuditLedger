use chrono::{DateTime, Utc};
use minijinja::context;
use postgres::Row;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{auth::AuthError, db::connect_from_environment, retention, sessions::Session, views};

#[derive(Debug, Deserialize)]
pub(crate) struct StorageForm {
    pub csrf: String,
    pub reports_days: i32,
    pub catalogs_days: i32,
    pub intent: String,
}

fn require_admin(user: &Session) -> Result<(), AuthError> {
    if !user.server_admin {
        return Err(AuthError::Forbidden("Требуется администратор сервера."));
    }
    Ok(())
}

pub(crate) fn validate(form: &StorageForm) -> Result<(), AuthError> {
    if !(0..=retention::MAX_DAYS).contains(&form.reports_days)
        || !(0..=retention::MAX_DAYS).contains(&form.catalogs_days)
        || !matches!(form.intent.as_str(), "preview" | "save")
    {
        return Err(AuthError::InvalidInput(
            "Укажите сроки хранения от 0 до 36500 дней.".into(),
        ));
    }
    Ok(())
}

fn timestamp(row: &Row, index: usize) -> Option<String> {
    row.get::<_, Option<DateTime<Utc>>>(index)
        .map(|value| value.to_rfc3339())
}

pub(crate) fn page(
    user: &Session,
    draft: Option<&StorageForm>,
    preview: Option<serde_json::Map<String, Value>>,
    saved: bool,
) -> Result<minijinja::Value, AuthError> {
    require_admin(user)?;
    let mut database = connect_from_environment()?;
    let policy = database.query_one(
        "SELECT reports_days, catalogs_days, next_at, last_at, last_deleted_at,
        last_deleted, last_error, pg_size_pretty(pg_database_size(current_database()))
        FROM data_retention_policy WHERE singleton",
        &[],
    )?;
    let policy = json!({
        "reports_days": policy.get::<_, i32>(0), "catalogs_days": policy.get::<_, i32>(1),
        "next_at": timestamp(&policy, 2), "last_at": timestamp(&policy, 3), "last_deleted_at": timestamp(&policy, 4),
        "last_deleted": policy.get::<_, Value>(5), "last_error": policy.get::<_, bool>(6),
        "database_size": policy.get::<_, String>(7),
    });
    let draft = draft
        .map(|form| json!({"reports_days":form.reports_days, "catalogs_days":form.catalogs_days}))
        .unwrap_or_else(|| policy.clone());
    let targets: Vec<Value> = retention::target_labels()
        .into_iter()
        .map(|(table, label)| json!({"table":table, "label":label}))
        .collect();
    Ok(
        context!(request => views::request("/settings/storage"), user => user,
        policy => policy, draft => draft, targets => targets, preview => preview,
        saved => saved, max_days => retention::MAX_DAYS),
    )
}

pub(crate) fn save(user: &Session, form: &StorageForm) -> Result<(), AuthError> {
    require_admin(user)?;
    validate(form)?;
    let mut database = connect_from_environment()?;
    retention::setup(
        &mut database,
        form.reports_days,
        form.catalogs_days,
        &user.id,
    )
}
