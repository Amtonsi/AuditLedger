use postgres::GenericClient;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    audit_accounts, auth::AuthError, db::connect_from_environment, managed_targeted, projects,
    rpc_inventory, sessions::Session,
};

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct AuditAccountForm {
    pub csrf: String,
    pub account: Option<String>,
    pub name: String,
    pub username: String,
    pub password: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct InventoryGroupForm {
    pub csrf: String,
    pub group_id: String,
    pub name: String,
    pub option: String,
    pub account: String,
    pub winrm_network: String,
    pub winrm_suffix: String,
    pub winrm_allow_http: bool,
    pub rpc_registry: String,
    pub rpc_groups: Vec<String>,
}

pub(crate) fn save_subnets(user: &Session, project: &str, input: &str) -> Result<(), AuthError> {
    if input.len() > 4096 {
        return Err(invalid(
            "Укажите до 32 подсетей в формате CIDR, по одной в строке.",
        ));
    }
    let mut networks = Vec::new();
    for line in input.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let network = line
            .parse::<ipnet::IpNet>()
            .map_err(|_| invalid("Укажите до 32 подсетей в формате CIDR, по одной в строке."))?
            .to_string();
        if !networks.contains(&network) {
            networks.push(network);
        }
    }
    if networks.len() > 32 {
        return Err(invalid(
            "Укажите до 32 подсетей в формате CIDR, по одной в строке.",
        ));
    }
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    projects::access(&mut transaction, user, project, &["administrator"])?;
    transaction.execute(
        "UPDATE projects SET subnet_presets = $1 WHERE id = $2::text::uuid",
        &[&networks, &project],
    )?;
    transaction.commit()?;
    Ok(())
}

pub(crate) fn save_account(
    user: &Session,
    project: &str,
    form: &AuditAccountForm,
    secure_setup: bool,
) -> Result<(), AuthError> {
    if !secure_setup {
        return Err(AuthError::Forbidden(
            "Для настройки учётной записи откройте AuditLedger по HTTPS или напрямую на сервере."
                .into(),
        ));
    }
    let password = zeroize::Zeroizing::new(form.password.clone());
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    projects::access(&mut transaction, user, project, &["administrator"])?;
    let training: bool = transaction
        .query_one(
            "SELECT training FROM projects WHERE id = $1::text::uuid FOR UPDATE",
            &[&project],
        )?
        .get(0);
    if training {
        return Err(invalid("Выберите рабочий проект."));
    }
    audit_accounts::save(
        &mut transaction,
        project,
        form.account.as_deref().filter(|id| !id.is_empty()),
        form.name.trim(),
        form.username.trim(),
        &password,
    )?;
    transaction.execute("INSERT INTO audit_events(project_id, user_id, event) VALUES ($1::text::uuid, $2::text::uuid, 'audit_account_saved')",
        &[&project, &user.id])?;
    transaction.commit()?;
    Ok(())
}

pub(crate) fn delete_account(
    user: &Session,
    project: &str,
    account: &str,
) -> Result<(), AuthError> {
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    projects::access(&mut transaction, user, project, &["administrator"])?;
    transaction.execute(
        "SELECT id FROM projects WHERE id = $1::text::uuid FOR UPDATE",
        &[&project],
    )?;
    if transaction.execute(
        "DELETE FROM audit_accounts WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
        &[&project, &account],
    )? == 0
    {
        return Err(AuthError::NotFound("Учётная запись аудита не найдена."));
    }
    transaction.execute(
        "INSERT INTO audit_events(project_id, user_id, event, object_id)
        VALUES ($1::text::uuid, $2::text::uuid, 'audit_account_deleted', $3::text::uuid)",
        &[&project, &user.id, &account],
    )?;
    transaction.commit()?;
    Ok(())
}

fn account_username(
    database: &mut impl GenericClient,
    project: &str,
    account: &str,
) -> Result<String, AuthError> {
    database.query_opt("SELECT username FROM audit_accounts WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
        &[&project, &account])?.map(|row| row.get(0)).ok_or_else(|| invalid("Эта учётная запись недоступна. Выберите другую."))
}

pub(crate) fn save_group(
    user: &Session,
    project: &str,
    form: &InventoryGroupForm,
    secure_setup: bool,
) -> Result<(), AuthError> {
    let web = matches!(
        form.option.as_str(),
        "web-winrm" | "web-rpc" | "web-rpc-combined"
    );
    if web && (!user.server_admin || !secure_setup) {
        return Err(AuthError::Forbidden("Откройте AuditLedger по HTTPS или напрямую на сервере с правами администратора сервера.".into()));
    }
    if web && rpc_inventory::powershell().is_err() {
        return Err(invalid(
            "Для подключения Windows этим способом нужен сервер AuditLedger на Windows.",
        ));
    }
    let name = form.name.trim();
    if name.is_empty()
        || name.chars().count() > 100
        || name
            .chars()
            .any(|character| character.is_control() || character == '\x7f')
    {
        return Err(invalid("Укажите название группы."));
    }
    if form.option.len() > 128
        || form.group_id.len() > 48
        || form.account.len() > 36
        || form.rpc_groups.len() > 31
    {
        return Err(invalid("Проверьте параметры группы."));
    }
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    projects::access(&mut transaction, user, project, &["administrator"])?;
    let row = transaction.query_one(
        "SELECT training, inventory_groups FROM projects WHERE id = $1::text::uuid FOR UPDATE",
        &[&project],
    )?;
    if row.get::<_, bool>(0) {
        return Err(invalid("Выберите рабочий проект."));
    }
    let mut saved = row.get::<_, Value>(1);
    let id = if form.group_id.is_empty() {
        transaction
            .query_one(
                "SELECT 'local-' || replace(gen_random_uuid()::text, '-', '')",
                &[],
            )?
            .get(0)
    } else {
        form.group_id.clone()
    };
    let mut group = json!({"id":id, "name":name, "option":form.option, "account":form.account});
    match form.option.as_str() {
        "web-rpc-combined" => {
            group["rpc_groups"] = json!(form.rpc_groups);
            group["account"] = json!("");
            if form.rpc_groups.iter().any(|member| member == &id) {
                return Err(invalid("Группа не может включать саму себя."));
            }
            rpc_inventory::validate_saved_group(&mut transaction, project, &group, &saved)?;
        }
        "web-rpc" => {
            let username = account_username(&mut transaction, project, &form.account)?;
            group["rpc_username"] = json!(username);
            if !form.rpc_registry.is_empty() {
                let registry = transaction
                    .query_opt(
                        "SELECT sha256 FROM network_inventory_feeds
                    WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND kind = 'cmdb'",
                        &[&project, &form.rpc_registry],
                    )?
                    .ok_or_else(|| invalid("Выберите реестр из этого проекта."))?;
                group["rpc_registry"] =
                    json!({"id":form.rpc_registry, "sha256":registry.get::<_, String>(0)});
            }
            rpc_inventory::validate_saved_group(&mut transaction, project, &group, &saved)?;
        }
        "web-winrm" => {
            let username = account_username(&mut transaction, project, &form.account)?;
            group["winrm"] = json!({"network":form.winrm_network.trim(), "suffix":form.winrm_suffix.trim(),
                "allow_http":form.winrm_allow_http, "username":username});
            managed_targeted::saved_web_group(&mut transaction, project, &id, &group)?;
        }
        "" => {}
        _ => {
            let configured = managed_targeted::configured_groups()?;
            managed_targeted::saved_configuration_group(&mut transaction, project, &id, &group, &configured)
                .map_err(|_| invalid("Выберите доступную область профиля и подходящую учётную запись или оставьте профиль на потом."))?;
        }
    }
    let items = saved.as_array_mut().ok_or(AuthError::Unavailable)?;
    if form.group_id.is_empty() {
        if items.len() >= 32 {
            return Err(invalid("В проекте можно сохранить до 32 групп."));
        }
        items.push(group);
    } else {
        let current = items
            .iter_mut()
            .find(|current| {
                current.get("id").and_then(Value::as_str) == Some(form.group_id.as_str())
            })
            .ok_or(AuthError::NotFound("Группа не найдена"))?;
        *current = group;
    }
    transaction.execute(
        "UPDATE projects SET inventory_groups = $1 WHERE id = $2::text::uuid",
        &[&saved, &project],
    )?;
    transaction.execute("INSERT INTO audit_events(project_id, user_id, event) VALUES ($1::text::uuid, $2::text::uuid, 'inventory_group_saved')",
        &[&project, &user.id])?;
    transaction.commit()?;
    Ok(())
}

pub(crate) fn delete_group(user: &Session, project: &str, group: &str) -> Result<(), AuthError> {
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    projects::access(&mut transaction, user, project, &["administrator"])?;
    let mut saved: Value = transaction
        .query_one(
            "SELECT inventory_groups FROM projects WHERE id = $1::text::uuid FOR UPDATE",
            &[&project],
        )?
        .get(0);
    let items = saved.as_array_mut().ok_or(AuthError::Unavailable)?;
    let previous = items.len();
    items.retain(|item| item.get("id").and_then(Value::as_str) != Some(group));
    if items.len() == previous {
        return Err(AuthError::NotFound("Группа не найдена"));
    }
    if let Some(row) = transaction.query_opt("SELECT name FROM project_tasks
        WHERE project_id = $1::text::uuid AND inventory_group = $2 AND deleted_at IS NULL ORDER BY name, id LIMIT 1",
        &[&project, &group])?
    {
        return Err(AuthError::ConflictOwned(format!("Группа используется в задании «{}». Сначала выберите в задании другую группу.", row.get::<_, String>(0))));
    }
    if transaction
        .query_opt(
            "SELECT 1 FROM server_operations WHERE project_id = $1::text::uuid AND kind = 'task'
        AND status IN ('queued', 'running') AND payload->>'inventory_group' = $2 LIMIT 1",
            &[&project, &group],
        )?
        .is_some()
    {
        return Err(AuthError::Conflict(
            "Сначала дождитесь завершения запуска этой группы или снимите его с очереди.".into(),
        ));
    }
    transaction.execute(
        "UPDATE projects SET inventory_groups = $1 WHERE id = $2::text::uuid",
        &[&saved, &project],
    )?;
    let object = group.strip_prefix("local-").unwrap_or(group);
    transaction.execute(
        "INSERT INTO audit_events(project_id, user_id, event, object_id)
        VALUES ($1::text::uuid, $2::text::uuid, 'inventory_group_deleted', $3::text::uuid)",
        &[&project, &user.id, &object],
    )?;
    transaction.commit()?;
    Ok(())
}
