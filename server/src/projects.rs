use postgres::{GenericClient, Transaction, error::SqlState};
use serde_json::{Value, json};

use crate::{auth::AuthError, db::connect_from_environment, sessions::Session};

pub(crate) fn shared() -> bool {
    std::env::var("AUDIT_SHARED_PROJECTS").as_deref() == Ok("1")
}

pub(crate) fn visible(
    db: &mut impl GenericClient,
    user: &Session,
) -> Result<Vec<Value>, AuthError> {
    Ok(db.query(
        "SELECT p.id::text, p.name, p.training, coalesce(m.role, 'observer')
         FROM projects p LEFT JOIN memberships m ON m.project_id = p.id AND m.user_id = $1::text::uuid
         WHERE m.user_id IS NOT NULL OR $2 ORDER BY p.name, p.id LIMIT 100",
        &[&user.id, &shared()],
    )?.into_iter().map(|row| json!({
        "id": row.get::<_, &str>(0), "name": row.get::<_, &str>(1),
        "training": row.get::<_, bool>(2), "role": row.get::<_, &str>(3),
    })).collect())
}

pub(crate) fn access(
    db: &mut impl GenericClient,
    user: &Session,
    project: &str,
    allowed: &[&str],
) -> Result<String, AuthError> {
    let row = db.query_opt(
        "SELECT coalesce(m.role, 'observer') FROM users u JOIN projects p ON p.id = $1::text::uuid
         LEFT JOIN memberships m ON m.project_id = p.id AND m.user_id = u.id
         WHERE u.id = $2::text::uuid AND u.disabled_at IS NULL AND NOT u.must_change_password
           AND (m.user_id IS NOT NULL OR $3)",
        &[&project, &user.id, &shared()],
    ).map_err(|error| {
        if error.code() == Some(&SqlState::INVALID_TEXT_REPRESENTATION) {
            AuthError::InvalidInput("Некорректный идентификатор проекта.".into())
        } else {
            error.into()
        }
    })?.ok_or(AuthError::NotFound("Проект не найден"))?;
    let role: String = row.get(0);
    if !allowed.contains(&role.as_str()) {
        return Err(AuthError::Forbidden("Недостаточно прав"));
    }
    Ok(role)
}

pub(crate) fn add_asset(user: &Session, project: &str, label: &str) -> Result<Value, AuthError> {
    let trimmed = label.trim();
    if trimmed.is_empty() || label.chars().count() > 120 || trimmed.contains('\0') {
        return Err(AuthError::InvalidInput("Введите название актива".into()));
    }
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    access(
        &mut transaction,
        user,
        project,
        &["administrator", "operator"],
    )?;
    let asset = transaction.query_one(
        "INSERT INTO assets(project_id, label) VALUES ($1::text::uuid, $2) RETURNING id::text, label",
        &[&project, &trimmed],
    )?;
    let asset_id: &str = asset.get(0);
    transaction.execute(
        "INSERT INTO audit_events(project_id, user_id, event, object_id)
         VALUES ($1::text::uuid, $2::text::uuid, 'asset_created', $3::text::uuid)",
        &[&project, &user.id, &asset_id],
    )?;
    transaction.commit()?;
    Ok(json!({"id": asset_id, "label": asset.get::<_, &str>(1)}))
}

pub(crate) fn add(name: &str, administrator: &str, training: bool) -> Result<String, String> {
    if !(1..=120).contains(&name.chars().count()) || name.contains('\0') {
        return Err("Project name must contain 1–120 characters".into());
    }
    let mut db = connect_from_environment()?;
    let mut transaction = db
        .transaction()
        .map_err(|_| "Could not start project creation")?;
    let owner = account_id(&mut transaction, administrator)?
        .ok_or("Administrator account does not exist")?;
    let project = create(&mut transaction, name, &owner, training)
        .map_err(|_| "Could not create project and assign the administrator")?;
    transaction
        .commit()
        .map_err(|_| "Could not commit project creation")?;
    Ok(project)
}

pub(crate) fn create(
    transaction: &mut Transaction<'_>,
    name: &str,
    owner: &str,
    training: bool,
) -> Result<String, postgres::Error> {
    let project = transaction
        .query_one(
            "INSERT INTO projects(name, training) VALUES ($1, $2) RETURNING id::text",
            &[&name, &training],
        )?
        .get::<_, String>(0);
    transaction.execute(
        "INSERT INTO memberships(project_id, user_id, role)
             VALUES ($1::text::uuid, $2::text::uuid, 'administrator')",
        &[&project, &owner],
    )?;
    Ok(project)
}

pub(crate) fn grant(project: &str, username: &str, role: &str) -> Result<(), String> {
    let event = match role {
        "administrator" => "role_assigned:administrator",
        "operator" => "role_assigned:operator",
        "analyst" => "role_assigned:analyst",
        "observer" => "role_assigned:observer",
        _ => return Err("Unknown AuditLedger role".into()),
    };
    let mut db = connect_from_environment()?;
    let mut transaction = db
        .transaction()
        .map_err(|_| "Could not start role assignment")?;
    let account = account_id(&mut transaction, username)?.ok_or("Account does not exist")?;
    transaction
        .execute(
            "INSERT INTO memberships(project_id, user_id, role)
             VALUES ($1::text::uuid, $2::text::uuid, $3)
             ON CONFLICT (project_id, user_id) DO UPDATE SET role = EXCLUDED.role",
            &[&project, &account, &role],
        )
        .map_err(|_| "Could not assign role. Check the project ID.")?;
    transaction
        .execute(
            "INSERT INTO audit_events(project_id, event, object_id)
             VALUES ($1::text::uuid, $2, $3::text::uuid)",
            &[&project, &event, &account],
        )
        .map_err(|_| "Could not record role assignment")?;
    transaction
        .commit()
        .map_err(|_| "Could not commit role assignment".into())
}

fn account_id(transaction: &mut Transaction<'_>, username: &str) -> Result<Option<String>, String> {
    transaction
        .query_opt(
            "SELECT id::text FROM users WHERE username = $1",
            &[&username],
        )
        .map(|row| row.map(|account| account.get(0)))
        .map_err(|_| "Could not look up account".into())
}
