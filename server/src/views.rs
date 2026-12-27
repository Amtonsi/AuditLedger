use minijinja::{Value, context};
use serde_json::{Value as Json, json};

use crate::{
    auth::AuthError,
    db::connect_from_environment,
    mfa, projects,
    sessions::{self, Session},
};

const ACCOUNT_EVENTS: &[(&str, &str)] = &[
    ("login", "Вход в систему"),
    ("login_failed", "Неудачная попытка входа"),
    ("logout", "Выход из системы"),
    ("sessions_revoked", "Все сеансы завершены"),
    (
        "session_idle_timeout_changed",
        "Изменено время автоматического выхода",
    ),
    ("password_changed", "Пароль изменён"),
    ("account_disabled", "Учётная запись заблокирована"),
    ("account_enabled", "Учётная запись разблокирована"),
    (
        "snapshot_folder_path_changed",
        "Изменена папка подписанных снимков",
    ),
    (
        "account_created",
        "Создана учётная запись с временным паролем",
    ),
    ("account_updated", "Обновлены параметры учётной записи"),
    (
        "server_admin_granted",
        "Назначена роль администратора сервера",
    ),
    (
        "server_admin_revoked",
        "Роль администратора сервера отозвана",
    ),
    ("mfa_prepared", "Подготовлено подключение второго фактора"),
    ("mfa_activated", "Подключён второй фактор"),
    ("mfa_failed", "Второй фактор не подтверждён"),
    ("mfa_recovery", "Использован резервный код"),
    ("mfa_disabled", "Отключён второй фактор учётной записи"),
    (
        "mfa_policy_required",
        "Включена обязательная MFA для администраторов",
    ),
    (
        "mfa_policy_optional",
        "MFA для администраторов сделана необязательной",
    ),
];

pub(crate) fn account(user: &Session, message: Option<&str>) -> Result<Value, AuthError> {
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let minutes = sessions::idle_minutes(&mut transaction)?;
    let mfa_required = user.administrator && mfa::required(&mut transaction)?;
    let active: i64 = transaction
        .query_one(
            "SELECT count(*) FROM sessions WHERE user_id = $1::text::uuid AND expires_at > now()
         AND last_seen_at > now() - make_interval(mins => $2)",
            &[&user.id, &minutes],
        )?
        .get(0);
    let names: Vec<&str> = ACCOUNT_EVENTS.iter().map(|(event, _)| *event).collect();
    let events: Vec<Json> = transaction
        .query(
            "SELECT event, to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
         FROM audit_events WHERE user_id = $1::text::uuid AND project_id IS NULL AND event = ANY($2)
         ORDER BY created_at DESC, id DESC LIMIT 30",
            &[&user.id, &names],
        )?
        .into_iter()
        .map(|row| {
            json!({
                "event": row.get::<_, &str>(0), "created_at": row.get::<_, &str>(1),
            })
        })
        .collect();
    transaction.commit()?;
    let labels: std::collections::BTreeMap<_, _> = ACCOUNT_EVENTS.iter().copied().collect();
    Ok(
        context!(request => request("/account"), user => user, sessions => active, events => events,
        event_labels => labels, message => message, mfa_required => mfa_required),
    )
}

pub(crate) fn home(
    user: &Session,
    assembly: bool,
    error: Option<&str>,
) -> Result<Value, AuthError> {
    let mut db = connect_from_environment()?;
    let shared = projects::shared();
    let projects = projects::visible(&mut db, user)?;
    let runs: Vec<Json> = db.query(
        "SELECT r.id::text, r.project_id::text, r.status,
                to_char(r.created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'), a.label, p.name
         FROM runs r LEFT JOIN memberships m ON m.project_id = r.project_id AND m.user_id = $1::text::uuid
         JOIN projects p ON p.id = r.project_id JOIN assets a ON a.id = r.asset_id
         WHERE m.user_id IS NOT NULL OR $2 ORDER BY r.created_at DESC, r.id LIMIT 6",
        &[&user.id, &shared],
    )?.into_iter().map(|row| json!({
        "id": row.get::<_, &str>(0), "project_id": row.get::<_, &str>(1),
        "status": row.get::<_, &str>(2), "created_at": row.get::<_, &str>(3),
        "label": row.get::<_, &str>(4), "project_name": row.get::<_, &str>(5),
    })).collect();
    Ok(
        context!(request => request(if assembly { "/welcome" } else { "/" }),
        user => user, projects => projects, runs => runs, assembly => assembly,
        project_error => error, labels => json!({
            "queued": "В очереди", "running": "Выполняется", "cancel_requested": "Отменяется",
            "cancelled": "Отменено", "completed": "Завершено", "partial": "Неполное", "failed": "Сбой"
        })),
    )
}

pub(crate) fn create_project(user: &Session, name: &str, kind: &str) -> Result<String, AuthError> {
    if !user.server_admin || user.must_change_password {
        return Err(AuthError::Forbidden("Требуется администратор сервера."));
    }
    let name = name.trim();
    if !(1..=120).contains(&name.chars().count())
        || name
            .chars()
            .any(|character| character <= '\u{001f}' || character == '\u{007f}')
        || !matches!(kind, "work" | "training")
    {
        return Err(AuthError::InvalidInput("Введите название проекта.".into()));
    }
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    transaction.query_one("SELECT pg_advisory_xact_lock(80477114)", &[])?;
    let allowed = transaction
        .query_opt(
            "SELECT 1 FROM users WHERE id = $1::text::uuid AND server_admin
         AND disabled_at IS NULL AND NOT must_change_password FOR UPDATE",
            &[&user.id],
        )?
        .is_some();
    if !allowed {
        return Err(AuthError::Forbidden("Требуется администратор сервера."));
    }
    let project = projects::create(&mut transaction, name, &user.id, kind == "training")?;
    transaction.commit()?;
    Ok(project)
}

pub(crate) fn request(path: &str) -> Json {
    json!({"url": {"path": path}})
}

#[derive(serde::Serialize)]
pub(crate) struct WorkspaceProject<'a> {
    id: &'a str,
    name: String,
    pub(crate) training: bool,
}

/// Read the navigation fields after the caller has checked project access.
pub(crate) fn workspace_project<'a>(
    db: &mut impl postgres::GenericClient,
    project: &'a str,
) -> Result<WorkspaceProject<'a>, AuthError> {
    let row = db
        .query_opt(
            "SELECT name, training FROM projects WHERE id = $1::text::uuid",
            &[&project],
        )?
        .ok_or(AuthError::NotFound("Проект не найден"))?;
    Ok(WorkspaceProject {
        id: project,
        name: row.get(0),
        training: row.get(1),
    })
}

pub(crate) const NETWORK_SOURCES: &str = r#"{
    "nmap": "Nmap", "wireshark": "Wireshark · сводка захвата",
    "wireshark-ipv4": "Wireshark · IPv4", "wireshark-ipv6": "Wireshark · IPv6",
    "zeek-conn": "Zeek conn.log", "osquery": "osquery · инвентарь",
    "managed-inventory": "Сетевая инвентаризация", "inventory-registry": "Реестры узлов",
    "audit-discovery": "Обнаружение в задании «Аудит»", "audit-connection": "Подключение сервера AuditLedger",
    "folder-snapshot": "Подписанный снимок Windows",
    "node-reports": "Отчёты узлов",
    "network-summary": "Настроенные источники из сводки сети"
}"#;

pub(crate) const DEVICE_LABELS: &str = r#"{
    "workstation": "ПК", "server": "Сервер", "switch": "Коммутатор",
    "firewall": "Межсетевой экран", "unknown": "Не определён"
}"#;

pub(crate) const CATALOG_NAMES: &str = r#"{
    "bdu": "БДУ ФСТЭК", "bda": "БДА АСУ ТП", "cve": "CVE Program",
    "nvd-cve": "NVD CVE", "nvd-cpe": "NVD CPE", "nvd-match": "NVD CPE Match"
}"#;

pub(crate) fn project(
    user: &Session,
    project_id: &str,
    message: Option<&str>,
) -> Result<Value, AuthError> {
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let role = projects::access(&mut transaction, user, project_id, &crate::reports::READERS)?;
    let project = transaction
        .query_opt(
            "SELECT id::text, name, training FROM projects WHERE id = $1::text::uuid",
            &[&project_id],
        )?
        .ok_or(AuthError::NotFound("Проект не найден"))?;
    let training: bool = project.get(2);
    let assets: Vec<Json> = transaction
        .query(
            "SELECT id::text, label FROM assets WHERE project_id = $1::text::uuid
         ORDER BY created_at DESC LIMIT 100",
            &[&project_id],
        )?
        .into_iter()
        .map(|row| json!({"id": row.get::<_, &str>(0), "label": row.get::<_, &str>(1)}))
        .collect();
    let runs: Vec<Json> = transaction.query(
        "SELECT r.id::text, r.status, to_char(r.created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'), a.label
         FROM runs r JOIN assets a ON a.id = r.asset_id
         WHERE r.project_id = $1::text::uuid ORDER BY r.created_at DESC, r.id LIMIT 50",
        &[&project_id],
    )?.into_iter().map(|row| json!({
        "id": row.get::<_, &str>(0), "status": row.get::<_, &str>(1),
        "created_at": row.get::<_, &str>(2), "label": row.get::<_, &str>(3),
    })).collect();
    let sources: Vec<Json> = transaction.query(
        "SELECT s.name, r.record_count, r.coverage,
            to_char(s.last_success, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'), s.last_error
         FROM catalog_sources s LEFT JOIN catalog_revisions r ON r.id = s.active_revision ORDER BY s.name",
        &[],
    )?.into_iter().map(|row| json!({
        "name": row.get::<_, &str>(0), "record_count": row.get::<_, Option<i32>>(1),
        "coverage": row.get::<_, Option<&str>>(2),
        "last_success": row.get::<_, Option<&str>>(3), "last_error": row.get::<_, Option<&str>>(4),
    })).collect();
    // Топология сети строится по тем же наблюдениям, что и сетевая рабочая область.
    let graph = if training {
        Json::Null
    } else {
        crate::topology::project_graph(&mut transaction, project_id, None)?.0
    };
    let counters = if training {
        Json::Null
    } else {
        let row = transaction.query_one(
            "SELECT
                (SELECT count(*) FROM server_operations
                    WHERE project_id = $1::text::uuid AND status IN ('queued', 'running')) AS active,
                (SELECT count(*) FROM remediation_tracking WHERE project_id = $1::text::uuid) AS deadlines,
                (SELECT count(*) FROM project_exchange_reports WHERE project_id = $1::text::uuid) AS imported",
            &[&project_id],
        )?;
        json!({"active": row.get::<_, i64>(0), "deadlines": row.get::<_, i64>(1), "imported": row.get::<_, i64>(2)})
    };
    transaction.commit()?;
    Ok(context!(
        request => request(&format!("/projects/{project_id}")),
        project => json!({"id": project.get::<_, &str>(0), "name": project.get::<_, String>(1), "training": training}),
        assets => assets, runs => runs, sources => sources, graph => graph,
        source_labels => serde_json::from_str::<Json>(NETWORK_SOURCES).map_err(|_| AuthError::Unavailable)?,
        device_labels => serde_json::from_str::<Json>(DEVICE_LABELS).map_err(|_| AuthError::Unavailable)?,
        role => role, can_write => matches!(role.as_str(), "administrator" | "operator"),
        user => user, message => message, counters => counters,
        catalog_names => serde_json::from_str::<Json>(CATALOG_NAMES).map_err(|_| AuthError::Unavailable)?,
    ))
}

pub(crate) fn run_page(user: &Session, project_id: &str, run_id: &str) -> Result<Value, AuthError> {
    let mut db = connect_from_environment()?;
    let role = projects::access(&mut db, user, project_id, &crate::reports::READERS)?;
    let project = db
        .query_opt(
            "SELECT name, training FROM projects WHERE id = $1::text::uuid",
            &[&project_id],
        )?
        .ok_or(AuthError::NotFound("Проект не найден"))?;
    let run = crate::reports::detail(user, project_id, run_id)?;
    Ok(context!(
        request => request(&format!("/projects/{project_id}/runs/{run_id}")),
        project => json!({"id": project_id, "name": project.get::<_, &str>(0), "training": project.get::<_, bool>(1)}),
        user => user, run => run,
        can_write => matches!(role.as_str(), "administrator" | "operator"),
    ))
}
