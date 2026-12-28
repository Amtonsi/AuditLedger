use chrono::{DateTime, NaiveDateTime, Utc};
use minijinja::context;
use postgres::Row;
use serde::{Deserialize, Deserializer, de};
use serde_json::{Value, json};

use crate::{
    auth::AuthError, coverage, db::connect_from_environment, managed_targeted, projects,
    rpc_inventory, server_jobs, sessions::Session, task_windows, views,
};

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub(crate) struct TaskForm {
    pub name: String,
    pub mode: String,
    pub scope: String,
    pub scope_preset: String,
    pub platform: String,
    #[serde(deserialize_with = "form_number")]
    pub interval: i32,
    pub timezone: String,
    pub allow_text: String,
    pub deny_text: String,
    #[serde(deserialize_with = "form_number")]
    pub parallelism: i32,
    pub assessment_profile_id: String,
    pub inventory_group: String,
    pub after_task_id: String,
    pub exclusive: bool,
    pub start_at: String,
    pub export_directory: String,
    pub export_format: String,
    pub report_template_id: String,
}

impl Default for TaskForm {
    fn default() -> Self {
        Self {
            name: String::new(),
            mode: "inventory".into(),
            scope: String::new(),
            scope_preset: String::new(),
            platform: "any".into(),
            interval: 0,
            timezone: "UTC".into(),
            allow_text: String::new(),
            deny_text: String::new(),
            parallelism: 4,
            assessment_profile_id: String::new(),
            inventory_group: String::new(),
            after_task_id: String::new(),
            exclusive: false,
            start_at: String::new(),
            export_directory: String::new(),
            export_format: "pdf".into(),
            report_template_id: String::new(),
        }
    }
}

fn query_flag<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    match String::deserialize(deserializer)?.as_str() {
        "1" | "true" => Ok(true),
        "0" | "false" | "" => Ok(false),
        _ => Err(de::Error::custom("Ожидается признак 0 или 1.")),
    }
}

#[derive(Default, Deserialize)]
pub(crate) struct TaskQuery {
    pub operation: Option<String>,
    pub edit: Option<String>,
    #[serde(default, deserialize_with = "query_flag")]
    pub deleted: bool,
    #[serde(default, deserialize_with = "query_flag")]
    pub account_deleted: bool,
    #[serde(default, deserialize_with = "query_flag")]
    pub group_saved: bool,
    #[serde(default, deserialize_with = "query_flag")]
    pub group_deleted: bool,
    #[serde(default, deserialize_with = "query_flag")]
    pub saved: bool,
    #[serde(default, deserialize_with = "query_flag")]
    pub groups: bool,
}

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn form_number<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i32, D::Error> {
    String::deserialize(deserializer)?
        .parse()
        .map_err(de::Error::custom)
}

fn export_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value != "."
        && value != ".."
        && !value.contains(['/', '\\', '\0'])
        && !value.chars().any(char::is_control)
}

pub(crate) fn save(
    user: &Session,
    project: &str,
    task_id: Option<&str>,
    form: &TaskForm,
) -> Result<String, AuthError> {
    let name = form.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(invalid("Введите название задания."));
    }
    if form.scope.len() > 128
        || form.timezone.len() > 64
        || form.allow_text.len() > 480
        || form.deny_text.len() > 480
        || !(0..=43_200).contains(&form.interval)
        || form.parallelism <= 0
        || !matches!(
            form.mode.as_str(),
            "inventory" | "signed_exports" | "pipeline" | "managed_inventory"
        )
        || !matches!(form.platform.as_str(), "any" | "windows" | "linux")
        || !matches!(form.export_format.as_str(), "pdf" | "html" | "xml")
    {
        return Err(invalid("Проверьте параметры задания."));
    }
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    projects::access(&mut transaction, user, project, &["administrator"])?;
    let project_row = transaction.query_one(
        "SELECT training, inventory_groups, subnet_presets FROM projects WHERE id = $1::text::uuid FOR NO KEY UPDATE",
        &[&project],
    )?;
    let training = project_row.get::<_, bool>(0);
    let saved_groups = project_row.get::<_, Value>(1);
    let subnets = project_row.get::<_, Vec<String>>(2);
    let current = if let Some(task_id) = task_id {
        Some(transaction.query_opt(
            "SELECT scheduled_start, scheduled_start AT TIME ZONE (window_policy->>'timezone'),
                    window_policy->>'timezone', interval_minutes,
                    scheduled_start IS NOT NULL AND next_at IS NOT NULL
             FROM project_tasks WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND deleted_at IS NULL FOR UPDATE",
            &[&project, &task_id],
        )?.ok_or(AuthError::NotFound("Задание не найдено"))?)
    } else {
        None
    };

    let configured = managed_targeted::configured_groups()?;
    let mut scope = form.scope.trim().to_owned();
    if !form.scope_preset.is_empty() {
        let mut allowed = subnets.clone();
        allowed.extend(
            configured
                .iter()
                .filter(|group| group.project_id == project)
                .flat_map(|group| group.networks.iter().cloned()),
        );
        allowed.extend(
            saved_groups
                .as_array()
                .into_iter()
                .flatten()
                .filter(|group| group.get("id").is_some())
                .flat_map(|group| {
                    group
                        .get("winrm")
                        .and_then(|value| value.get("network"))
                        .and_then(Value::as_str)
                        .into_iter()
                        .map(str::to_owned)
                }),
        );
        if !allowed.contains(&form.scope_preset) {
            return Err(invalid(
                "Выбранная подсеть больше не доступна для этого проекта.",
            ));
        }
        scope = form.scope_preset.clone();
    }
    if !scope.is_empty() {
        coverage::range_bounds(&scope)?;
    }
    if form.mode != "inventory" && training {
        return Err(invalid("Для работы с узлами выберите рабочий проект."));
    }

    let mut mode = form.mode.clone();
    let mut platform = form.platform.clone();
    let mut parallelism = form.parallelism;
    let mut selected_profile = None;
    if mode == "managed_inventory" && !form.assessment_profile_id.is_empty() {
        return Err(invalid(
            "Для сетевой инвентаризации выберите индивидуальные параметры задания.",
        ));
    }
    if !form.assessment_profile_id.is_empty() {
        let profile = transaction
            .query_opt(
                "SELECT id::text, mode, platform, parallelism FROM assessment_profiles
             WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
                &[&project, &form.assessment_profile_id],
            )?
            .ok_or_else(|| invalid("Профиль оценки не найден в этом проекте."))?;
        selected_profile = Some(profile.get::<_, String>(0));
        mode = profile.get(1);
        platform = profile.get(2);
        parallelism = profile.get(3);
    }
    if mode == "inventory" {
        platform = "any".into();
    }
    let mut inventory_group = form.inventory_group.clone();
    let mut audit_draft = false;
    if mode == "managed_inventory" {
        let mut available = configured
            .iter()
            .filter(|group| group.project_id == project)
            .collect::<Vec<_>>();
        if inventory_group.is_empty() && available.len() == 1 {
            inventory_group = available[0].id.clone();
        }
        let registered = (inventory_group == "registered-agents" && transaction.query_opt(
            "SELECT 1 FROM endpoint_collectors WHERE project_id = $1::text::uuid AND enabled LIMIT 1", &[&project],
        )?.is_some()).then(|| managed_targeted::registered_agent_group(project));
        if let Some(group) = available
            .drain(..)
            .find(|group| group.id == inventory_group)
            .or(registered.as_ref())
        {
            if scope.is_empty() && group.networks.len() == 1 {
                scope = group.networks[0].clone();
            }
            if !scope.is_empty() {
                let (first, last) = coverage::range_bounds(&scope)?;
                let covered = group
                    .networks
                    .iter()
                    .filter_map(|network| network.parse::<ipnet::IpNet>().ok())
                    .any(|network| network.contains(&first) && network.contains(&last));
                if !covered {
                    return Err(invalid(
                        "Область задания выходит за разрешённые сети группы.",
                    ));
                }
            }
        } else if inventory_group == "registered-agents" {
            return Err(invalid("Сначала зарегистрируйте агент в этом проекте."));
        } else if saved_groups
            .as_array()
            .into_iter()
            .flatten()
            .any(|group| group.get("id").and_then(Value::as_str) == Some(inventory_group.as_str()))
        {
            audit_draft = true;
        } else {
            return Err(invalid(
                "Для режима «Аудит» выберите группу в этом проекте.",
            ));
        }
    }

    let window = task_windows::policy(
        &mut transaction,
        form.timezone.trim(),
        form.allow_text.trim(),
        form.deny_text.trim(),
    )?;
    let current_start = current
        .as_ref()
        .map(|row| row.get::<_, Option<NaiveDateTime>>(1));
    let current_start = current_start
        .as_ref()
        .and_then(Option::as_ref)
        .map(|local| local.format("%Y-%m-%dT%H:%M").to_string())
        .unwrap_or_default();
    let same_start = current.as_ref().is_some_and(|row| {
        form.start_at == current_start
            && (current_start.is_empty() || form.timezone == row.get::<_, String>(2))
    });
    let keep_next = same_start
        && current
            .as_ref()
            .is_some_and(|row| form.interval == row.get::<_, i32>(3) || row.get::<_, bool>(4));
    let start = if same_start {
        current
            .as_ref()
            .and_then(|row| row.get::<_, Option<DateTime<Utc>>>(0))
    } else {
        task_windows::scheduled_start(&mut transaction, &form.start_at, form.timezone.trim())?
    };
    let export_directory = form.export_directory.trim();
    if !export_directory.is_empty() && !export_name(export_directory) {
        return Err(invalid(
            "Укажите безопасное имя подпапки для автоматической выгрузки.",
        ));
    }
    let mut selected_template = None;
    if !form.report_template_id.is_empty() {
        if export_directory.is_empty() || form.export_format == "xml" {
            return Err(invalid(
                "Шаблон применяется к автовыгрузке PDF или HTML. Укажите подпапку и формат.",
            ));
        }
        selected_template = transaction.query_opt(
            "SELECT id::text FROM project_report_templates WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
            &[&project, &form.report_template_id],
        )?.map(|row| row.get::<_, String>(0));
        if selected_template.is_none() {
            return Err(invalid("Выберите сохранённый шаблон отчёта этого проекта."));
        }
    }

    let dependency = if form.after_task_id.is_empty() {
        None
    } else {
        Some(form.after_task_id.as_str())
    };
    if let Some(dependency) = dependency {
        let chain = transaction.query(
            "WITH RECURSIVE predecessors AS (
                 SELECT id::text, after_task_id::text FROM project_tasks
                 WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND deleted_at IS NULL
                 UNION
                 SELECT t.id::text, t.after_task_id::text FROM project_tasks t
                 JOIN predecessors p ON t.id = p.after_task_id::uuid WHERE t.project_id = $1::text::uuid
             ) SELECT id FROM predecessors",
            &[&project, &dependency],
        )?;
        if chain.is_empty()
            || chain
                .iter()
                .any(|row| Some(row.get::<_, String>(0)) == task_id.map(str::to_owned))
        {
            return Err(invalid(
                "Выберите предварительное задание этого проекта без циклической зависимости.",
            ));
        }
    }
    if let Some(task_id) = task_id {
        if transaction.query_opt(
            "SELECT 1 FROM project_tasks t JOIN server_operations o ON o.task_id = t.id
             WHERE t.project_id = $1::text::uuid AND t.id = $2::text::uuid AND o.status IN ('queued', 'running')
               AND t.after_task_id IS DISTINCT FROM $3::text::uuid",
            &[&project, &task_id, &dependency],
        )?.is_some() {
            return Err(invalid("Чтобы изменить зависимость, завершите активный запуск или снимите его с очереди."));
        }
    }
    let window = serde_json::to_value(window).map_err(|_| AuthError::Unavailable)?;
    let inventory_group = (mode == "managed_inventory").then_some(inventory_group);
    let export_directory = (!export_directory.is_empty()).then_some(export_directory);
    let saved = if let Some(task_id) = task_id {
        transaction.query_one(
            "UPDATE project_tasks SET name = $1, mode = $2, scope = $3, platform = $4,
                interval_minutes = $5, window_policy = $6, parallelism = $7, assessment_profile_id = $8::text::uuid,
                inventory_group = $9, after_task_id = $10::text::uuid, exclusive = $11,
                scheduled_start = $12, export_directory = $13, export_format = $14, report_template_id = $15::text::uuid,
                next_at = CASE WHEN $16 THEN NULL WHEN $17 THEN next_at
                               WHEN NOT $18 AND $12::timestamptz IS NOT NULL THEN $12
                               WHEN interval_minutes = 0 OR next_at IS NOT NULL
                               THEN now() + make_interval(mins => NULLIF($5, 0)) END
             WHERE id = $19::text::uuid AND project_id = $20::text::uuid RETURNING id::text",
            &[&name, &mode, &scope, &platform, &form.interval, &window, &parallelism, &selected_profile,
              &inventory_group, &dependency, &form.exclusive, &start, &export_directory, &form.export_format,
              &selected_template, &audit_draft, &keep_next, &same_start, &task_id, &project],
        )?
    } else {
        transaction.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, scope, platform,
                interval_minutes, window_policy, parallelism, assessment_profile_id, inventory_group,
                after_task_id, exclusive, scheduled_start, export_directory, export_format, report_template_id, next_at)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, $3, $4, $5, $6, $7, $8, $9, $10::text::uuid,
                     $11, $12::text::uuid, $13, $14, $15, $16, $17::text::uuid,
                     CASE WHEN NOT $18 THEN coalesce($14, now() + make_interval(mins => NULLIF($7, 0))) END)
             RETURNING id::text",
            &[&project, &user.id, &name, &mode, &scope, &platform, &form.interval, &window, &parallelism,
              &selected_profile, &inventory_group, &dependency, &form.exclusive, &start, &export_directory,
              &form.export_format, &selected_template, &audit_draft],
        )?
    };
    transaction.commit()?;
    Ok(saved.get(0))
}

pub(crate) fn action(
    user: &Session,
    project: &str,
    task_id: &str,
    action: &str,
    confirmed: bool,
    operation_id: Option<&str>,
) -> Result<String, AuthError> {
    if !matches!(action, "start" | "pause" | "resume" | "cancel" | "delete") {
        return Err(AuthError::InvalidInput(
            "Неизвестное действие задания.".into(),
        ));
    }
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    projects::access(&mut transaction, user, project, &["administrator"])?;
    if action == "delete" {
        transaction.execute(
            "SELECT id FROM projects WHERE id = $1::text::uuid FOR NO KEY UPDATE",
            &[&project],
        )?;
    }
    let task = transaction.query_opt(
        "SELECT mode, interval_minutes, scheduled_start, scope, platform, inventory_group FROM project_tasks
         WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND deleted_at IS NULL FOR UPDATE",
        &[&project, &task_id],
    )?.ok_or(AuthError::NotFound("Задание не найдено"))?;
    if matches!(action, "start" | "resume") && task.get::<_, String>(0) == "managed_inventory" {
        let saved: Value = transaction
            .query_one(
                "SELECT inventory_groups FROM projects WHERE id = $1::text::uuid",
                &[&project],
            )?
            .get(0);
        let configured = managed_targeted::configured_groups()?;
        let (groups, _, _) = available_groups(&mut transaction, project, &saved, &configured)?;
        let candidate = json!({
            "inventory_group": task.get::<_, Option<String>>(5), "scope": task.get::<_, String>(3),
            "effective_platform": task.get::<_, String>(4),
        });
        if let Some(message) = audit_setup_error(&candidate, &groups) {
            return Err(AuthError::ConflictOwned(message));
        }
    }
    let mut url = format!("/projects/{project}/tasks");
    match action {
        "delete" => {
            if !confirmed {
                return Err(AuthError::InvalidInput(
                    "Подтвердите удаление задания.".into(),
                ));
            }
            if transaction.query_opt(
                "SELECT 1 FROM server_operations WHERE project_id = $1::text::uuid AND task_id = $2::text::uuid
                 AND status IN ('queued', 'running') FOR UPDATE", &[&project, &task_id],
            )?.is_some() {
                return Err(AuthError::Conflict("Снимите задание с очереди или дождитесь завершения запуска."));
            }
            if transaction.query_opt(
                "SELECT 1 FROM project_tasks WHERE project_id = $1::text::uuid AND after_task_id = $2::text::uuid AND deleted_at IS NULL",
                &[&project, &task_id],
            )?.is_some() {
                return Err(AuthError::Conflict("Уберите зависимость от этого задания в настройках других заданий."));
            }
            transaction.execute(
                "UPDATE project_tasks SET deleted_at = now(), next_at = NULL, scheduled_start = NULL
                 WHERE project_id = $1::text::uuid AND id = $2::text::uuid", &[&project, &task_id],
            )?;
            transaction.execute(
                "INSERT INTO audit_events(project_id, user_id, event, object_id)
                 VALUES ($1::text::uuid, $2::text::uuid, 'task_deleted', $3::text::uuid)",
                &[&project, &user.id, &task_id],
            )?;
            url.push_str("?deleted=1");
        }
        "start" => {
            if let Some(operation) = server_jobs::enqueue(
                &mut transaction,
                "task",
                &user.id,
                Some(project),
                Some(task_id),
                None,
            )? {
                url.push_str(&format!("?operation={operation}"));
            }
        }
        "cancel" => {
            let operation = operation_id.ok_or(AuthError::Conflict(
                "Обновите страницу заданий и повторите отмену нужного запуска.",
            ))?;
            if transaction.execute(
                "UPDATE server_operations SET status = 'cancelled', finished_at = now()
                 WHERE id = $1::text::uuid AND project_id = $2::text::uuid AND task_id = $3::text::uuid AND status = 'queued'",
                &[&operation, &project, &task_id],
            )? == 0 {
                return Err(AuthError::Conflict("Запуск больше не находится в очереди. Проверьте актуальный статус."));
            }
        }
        "pause" | "resume" => {
            let resume = action == "resume";
            if resume
                && task.get::<_, i32>(1) == 0
                && task.get::<_, Option<DateTime<Utc>>>(2).is_none()
            {
                return Err(AuthError::InvalidInput(
                    "Это задание запускается вручную.".into(),
                ));
            }
            let user_id = resume.then_some(&user.id);
            transaction.execute(
                "UPDATE project_tasks SET next_at = CASE WHEN $1 THEN
                    CASE WHEN scheduled_start IS NOT NULL THEN greatest(scheduled_start, now())
                         ELSE now() + make_interval(mins => interval_minutes) END END,
                    scheduled_by = coalesce($2::text::uuid, scheduled_by) WHERE id = $3::text::uuid",
                &[&resume, &user_id, &task_id],
            )?;
        }
        _ => unreachable!(),
    }
    transaction.commit()?;
    Ok(url)
}

fn task_value(row: Row) -> Value {
    json!({
        "id": row.get::<_, String>("id"), "name": row.get::<_, String>("name"),
        "scope": row.get::<_, String>("scope"), "mode": row.get::<_, String>("mode"),
        "platform": row.get::<_, String>("platform"), "interval_minutes": row.get::<_, i32>("interval_minutes"),
        "window_policy": row.get::<_, Value>("window_policy"),
        "next_at": row.get::<_, Option<DateTime<Utc>>>("next_at"),
        "next_local": row.get::<_, Option<NaiveDateTime>>("next_local"),
        "scheduled_start": row.get::<_, Option<DateTime<Utc>>>("scheduled_start"),
        "export_directory": row.get::<_, Option<String>>("export_directory"),
        "export_format": row.get::<_, String>("export_format"),
        "after_task_id": row.get::<_, Option<String>>("after_task_id"),
        "exclusive": row.get::<_, bool>("exclusive"),
        "inventory_group": row.get::<_, Option<String>>("inventory_group"),
        "assessment_profile_id": row.get::<_, Option<String>>("assessment_profile_id"),
        "report_template_id": row.get::<_, Option<String>>("report_template_id"),
        "profile_name": row.get::<_, Option<String>>("profile_name"),
        "report_template_name": row.get::<_, Option<String>>("report_template_name"),
        "predecessor_name": row.get::<_, Option<String>>("predecessor_name"),
        "effective_mode": row.get::<_, String>("effective_mode"),
        "effective_platform": row.get::<_, String>("effective_platform"),
        "effective_parallelism": row.get::<_, i32>("effective_parallelism"),
        "status": row.get::<_, Option<String>>("status"), "last_id": row.get::<_, Option<String>>("last_id"),
        "waiting_window": row.get::<_, Option<bool>>("waiting_window"),
        "waiting_dependency": row.get::<_, Option<bool>>("waiting_dependency"),
        "waiting_exclusive": row.get::<_, Option<bool>>("waiting_exclusive"),
        "empty_collection": row.get::<_, Option<bool>>("empty_collection"),
        "audit_setup_error": Value::Null,
    })
}

fn available_groups(
    database: &mut impl postgres::GenericClient,
    project: &str,
    saved: &Value,
    configured: &[managed_targeted::Group],
) -> Result<
    (
        serde_json::Map<String, Value>,
        serde_json::Map<String, Value>,
        serde_json::Map<String, Value>,
    ),
    AuthError,
> {
    let mut groups = serde_json::Map::new();
    for group in configured
        .iter()
        .filter(|group| group.project_id == project)
    {
        groups.insert(
            group.id.clone(),
            serde_json::to_value(group).map_err(|_| AuthError::Unavailable)?,
        );
    }
    for item in saved.as_array().into_iter().flatten() {
        let option = item.get("option").and_then(Value::as_str).unwrap_or("");
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            continue;
        };
        if groups.contains_key(id) || matches!(option, "web-rpc" | "web-rpc-combined") {
            continue;
        }
        let group = if option == "web-winrm" {
            managed_targeted::saved_web_group(database, project, id, item)
        } else {
            managed_targeted::saved_configuration_group(database, project, id, item, configured)
        };
        if let Ok(group) = group {
            groups.insert(
                id.into(),
                serde_json::to_value(group).map_err(|_| AuthError::Unavailable)?,
            );
        }
    }
    let (registries, rpc_groups, members) = rpc_inventory::page_groups(database, project, saved)?;
    for (id, group) in rpc_groups {
        if !groups.contains_key(&id) {
            groups.insert(id, group);
        }
    }
    if database.query_opt("SELECT 1 FROM endpoint_collectors WHERE project_id = $1::text::uuid AND enabled LIMIT 1",
        &[&project])?.is_some()
    {
        let group = managed_targeted::registered_agent_group(project);
        groups.insert(group.id.clone(), serde_json::to_value(group).map_err(|_| AuthError::Unavailable)?);
    }
    Ok((groups, registries, members))
}

fn audit_setup_error(task: &Value, groups: &serde_json::Map<String, Value>) -> Option<String> {
    let Some(group) = task
        .get("inventory_group")
        .and_then(Value::as_str)
        .and_then(|id| groups.get(id))
    else {
        return Some(
            "Подключите профиль доступа в настройках группы, чтобы запустить аудит.".into(),
        );
    };
    let platform = task
        .get("effective_platform")
        .and_then(Value::as_str)
        .unwrap_or("any");
    let agent_only = group
        .get("agent_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let windows = group.get("windows").filter(|profile| !profile.is_null());
    let linux = group.get("linux").filter(|profile| !profile.is_null());
    let services = group
        .get("services")
        .and_then(Value::as_array)
        .is_some_and(|services| !services.is_empty());
    let has_profile = match platform {
        "windows" => windows.is_some(),
        "linux" => linux.is_some(),
        _ => windows.is_some() || linux.is_some() || services,
    };
    if !agent_only && !has_profile {
        return Some("Для выбранной платформы в группе требуется учётная запись.".into());
    }
    if windows
        .and_then(|profile| profile.get("transport"))
        .and_then(Value::as_str)
        == Some("rpc")
    {
        return rpc_inventory::registry_scope_error(
            group,
            task.get("scope").and_then(Value::as_str).unwrap_or(""),
        );
    }
    let scope = task.get("scope").and_then(Value::as_str).unwrap_or("");
    if scope.is_empty() {
        return Some("Для сетевой инвентаризации укажите IP, подсеть или диапазон.".into());
    }
    let Ok((first, last)) = coverage::range_bounds(scope) else {
        return Some("Укажите корректный IP-адрес, подсеть или диапазон.".into());
    };
    let covered = group
        .get("networks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|network| network.parse::<ipnet::IpNet>().ok())
        .any(|network| network.contains(&first) && network.contains(&last));
    if !covered {
        return Some(
            "Диапазон должен входить в одну из сетей, разрешённых для выбранной группы.".into(),
        );
    }
    let size = match (first, last) {
        (std::net::IpAddr::V4(first), std::net::IpAddr::V4(last)) => {
            u128::from(u32::from(last) - u32::from(first)) + 1
        }
        (std::net::IpAddr::V6(first), std::net::IpAddr::V6(last)) => {
            u128::from(last) - u128::from(first) + 1
        }
        _ => 0,
    };
    if size > 1024 {
        return Some("Один запуск охватывает до 1024 адресов. Разделите диапазон на части.".into());
    }
    if group
        .get("vmware_leases")
        .is_some_and(|leases| !leases.is_null())
        && first.is_ipv4() == false
    {
        return Some("Для DHCP VMware укажите диапазон IPv4.".into());
    }
    None
}

#[cfg(test)]
pub(crate) fn page(
    user: &Session,
    project: &str,
    query: &TaskQuery,
) -> Result<minijinja::Value, AuthError> {
    page_with_security(user, project, query, false)
}

pub(crate) fn page_with_security(
    user: &Session,
    project: &str,
    query: &TaskQuery,
    secure_setup: bool,
) -> Result<minijinja::Value, AuthError> {
    let mut database = connect_from_environment()?;
    let role = projects::access(
        &mut database,
        user,
        project,
        &["administrator", "operator", "analyst", "observer"],
    )?;
    let project_row = database.query_one(
        "SELECT name, training, subnet_presets, inventory_groups FROM projects WHERE id = $1::text::uuid",
        &[&project],
    )?;
    let project_value = json!({
        "id": project, "name": project_row.get::<_, String>(0), "training": project_row.get::<_, bool>(1),
        "subnet_presets": project_row.get::<_, Vec<String>>(2),
        "inventory_groups": project_row.get::<_, Value>(3),
    });
    let rows = database.query(
        "SELECT t.id::text AS id, t.name, t.scope, t.mode, t.platform, t.interval_minutes, t.window_policy,
                t.next_at, t.next_at AT TIME ZONE (t.window_policy->>'timezone') AS next_local, t.scheduled_start,
                t.export_directory, t.export_format, t.after_task_id::text, t.exclusive, t.inventory_group,
                t.assessment_profile_id::text, t.report_template_id::text,
                p.name AS profile_name, rt.name AS report_template_name, predecessor.name AS predecessor_name,
                coalesce(p.mode, t.mode) AS effective_mode, coalesce(p.platform, t.platform) AS effective_platform,
                coalesce(p.parallelism, t.parallelism) AS effective_parallelism,
                last.status, last.id AS last_id, last.waiting_window, last.waiting_dependency,
                last.waiting_exclusive, last.empty_collection
         FROM project_tasks t LEFT JOIN assessment_profiles p ON p.id = t.assessment_profile_id
         LEFT JOIN project_report_templates rt ON rt.project_id = t.project_id AND rt.id = t.report_template_id
         LEFT JOIN project_tasks predecessor ON predecessor.id = t.after_task_id
         LEFT JOIN LATERAL (
             SELECT q.id::text AS id, q.status,
                 q.result @> '{\"managed_inventory\":{\"received\":0}}'::jsonb
                 AND NOT q.result @> '{\"managed_inventory\":{\"discovery_only\":true}}'::jsonb AS empty_collection,
                 NOT audit_task_dependency_ready(t.project_id, q.payload->>'after_task_id') AS waiting_dependency,
                 EXISTS (SELECT FROM server_operations active
                     WHERE active.kind IN ('task', 'snapshot-folder') AND active.status = 'running'
                       AND (q.payload->>'exclusive' = 'true' OR active.payload->>'exclusive' = 'true')
                 ) AS waiting_exclusive,
                 NOT audit_task_window_open(coalesce(q.payload->'window_policy', t.window_policy), now()) AS waiting_window
             FROM server_operations q WHERE task_id = t.id ORDER BY created_at DESC, id DESC LIMIT 1
         ) last ON true WHERE t.project_id = $1::text::uuid AND t.deleted_at IS NULL
         ORDER BY t.created_at DESC, t.id",
        &[&project],
    )?;
    let mut tasks = rows.into_iter().map(task_value).collect::<Vec<_>>();
    let runs = database.query(
        "SELECT o.id::text, o.status, o.created_at, o.finished_at, coalesce(o.payload->>'name', t.name) AS name,
                o.result @> '{\"managed_inventory\":{\"received\":0}}'::jsonb
                AND NOT o.result @> '{\"managed_inventory\":{\"discovery_only\":true}}'::jsonb AS empty_collection
         FROM server_operations o JOIN project_tasks t ON t.id = o.task_id
         WHERE o.project_id = $1::text::uuid ORDER BY o.created_at DESC, o.id DESC LIMIT 30",
        &[&project],
    )?.into_iter().map(|row| json!({
        "id": row.get::<_, String>(0), "status": row.get::<_, String>(1),
        "created_at": row.get::<_, DateTime<Utc>>(2), "finished_at": row.get::<_, Option<DateTime<Utc>>>(3),
        "name": row.get::<_, String>(4), "empty_collection": row.get::<_, Option<bool>>(5),
    })).collect::<Vec<_>>();
    let selected = if let Some(operation) = &query.operation {
        let row = database.query_opt(
            "SELECT id::text, task_id::text, payload, result, status, error, created_at, started_at, finished_at
             FROM server_operations WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
            &[&project, &operation],
        )?.ok_or(AuthError::NotFound("Запуск задания не найден"))?;
        json!({
            "id": row.get::<_, String>(0), "task_id": row.get::<_, Option<String>>(1),
            "payload": row.get::<_, Value>(2), "result": row.get::<_, Option<Value>>(3),
            "status": row.get::<_, String>(4), "error": row.get::<_, Option<String>>(5),
            "created_at": row.get::<_, DateTime<Utc>>(6), "started_at": row.get::<_, Option<DateTime<Utc>>>(7),
            "finished_at": row.get::<_, Option<DateTime<Utc>>>(8),
        })
    } else {
        Value::Null
    };
    let siem_templates = if !project_row.get::<_, bool>(1)
        && selected.get("status").and_then(Value::as_str) == Some("completed")
        && selected
            .get("result")
            .and_then(|result| result.get("stages"))
            .is_some()
    {
        database
            .query(
                "SELECT id::text, name, selection FROM project_siem_templates
            WHERE project_id = $1::text::uuid ORDER BY lower(name), id",
                &[&project],
            )?
            .into_iter()
            .map(|row| {
                json!({"id":row.get::<_, String>(0), "name":row.get::<_, String>(1),
                "selection":row.get::<_, String>(2)})
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let profiles = database.query(
        "SELECT p.id::text, p.name, p.mode, p.platform, p.parallelism,
                (SELECT count(*) FROM project_tasks t
                 WHERE t.assessment_profile_id = p.id AND t.deleted_at IS NULL) AS task_count
         FROM assessment_profiles p WHERE p.project_id = $1::text::uuid ORDER BY lower(p.name), p.id",
        &[&project],
    )?.into_iter().map(|row| json!({
        "id": row.get::<_, String>(0), "name": row.get::<_, String>(1),
        "mode": row.get::<_, String>(2), "platform": row.get::<_, String>(3),
        "parallelism": row.get::<_, i32>(4), "task_count": row.get::<_, i64>(5),
    })).collect::<Vec<_>>();
    let pdf_html_templates = database.query(
        "SELECT id::text, name, severities, sections FROM project_report_templates
         WHERE project_id = $1::text::uuid ORDER BY lower(name), id",
        &[&project],
    )?.into_iter().map(|row| json!({
        "id": row.get::<_, String>(0), "name": row.get::<_, String>(1),
        "severities": row.get::<_, Vec<String>>(2), "sections": row.get::<_, Vec<String>>(3),
    })).collect::<Vec<_>>();
    let mut audit_accounts = serde_json::Map::new();
    if !project_row.get::<_, bool>(1) && role == "administrator" {
        for row in database.query(
            "SELECT id::text, label, username, revision::text FROM audit_accounts
             WHERE project_id = $1::text::uuid ORDER BY label, id",
            &[&project],
        )? {
            audit_accounts.insert(
                row.get::<_, String>(0),
                json!({
                    "id": row.get::<_, String>(0), "label": row.get::<_, String>(1),
                    "username": row.get::<_, String>(2), "revision": row.get::<_, String>(3),
                }),
            );
        }
    }
    let mut draft = json!({});
    if let Some(edit) = &query.edit {
        if role != "administrator" {
            return Err(AuthError::Forbidden("Недостаточно прав"));
        }
        let task = tasks
            .iter()
            .find(|task| task["id"] == *edit)
            .ok_or(AuthError::NotFound("Задание не найдено"))?
            .clone();
        draft = task.clone();
        draft["interval"] = task["interval_minutes"].clone();
        draft["mode"] = task["effective_mode"].clone();
        draft["platform"] = task["effective_platform"].clone();
        draft["parallelism"] = task["effective_parallelism"].clone();
        for key in ["timezone", "allow_text", "deny_text"] {
            draft[key] = task["window_policy"][key].clone();
        }
        if let Some(start) = task["scheduled_start"].as_str() {
            let local = database
                .query_one(
                    "SELECT $1::timestamptz AT TIME ZONE $2",
                    &[&start, &task["window_policy"]["timezone"].as_str()],
                )?
                .get::<_, NaiveDateTime>(0);
            draft["start_at"] = json!(local.format("%Y-%m-%dT%H:%M").to_string());
        } else {
            draft["start_at"] = json!("");
        }
    }
    let configured = match managed_targeted::configured_groups() {
        Ok(groups) => groups,
        Err(_) => Vec::new(),
    };
    let mut inventory_options = serde_json::Map::new();
    for group in configured
        .iter()
        .filter(|group| group.project_id == project)
    {
        for scope in &group.networks {
            let network = scope.parse::<ipnet::IpNet>().ok();
            let has_service = network.is_some_and(|network| {
                group.services.iter().any(|service| {
                    service
                        .get("asset")
                        .and_then(Value::as_str)
                        .and_then(|asset| asset.parse::<std::net::IpAddr>().ok())
                        .is_some_and(|asset| network.contains(&asset))
                })
            });
            if group.windows.is_some() || group.linux.is_some() || has_service {
                inventory_options.insert(format!("{}|{scope}", group.id), json!([group, scope]));
            }
        }
    }
    let mut inventory_groups = serde_json::Map::new();
    let mut rpc_registries = serde_json::Map::new();
    let mut rpc_member_groups = serde_json::Map::new();
    let mut inventory_error = Value::Null;
    if !project_row.get::<_, bool>(1) && role == "administrator" {
        match available_groups(
            &mut database,
            project,
            &project_row.get::<_, Value>(3),
            &configured,
        ) {
            Ok((groups, registries, members)) => {
                inventory_groups = groups;
                rpc_registries = registries;
                rpc_member_groups = members;
            }
            Err(AuthError::InvalidInput(message)) => inventory_error = json!(message),
            Err(_) => {
                inventory_error = json!("Настройки сетевой инвентаризации недоступны или неверны.")
            }
        }
        for task in &mut tasks {
            if task.get("effective_mode").and_then(Value::as_str) == Some("managed_inventory") {
                task["audit_setup_error"] =
                    audit_setup_error(task, &inventory_groups).map_or(Value::Null, Value::String);
            }
        }
    }
    let modes = json!({"inventory":"Сводка сети", "signed_exports":"Приём подписанных выгрузок",
        "pipeline":"Оценка подписанных выгрузок", "managed_inventory":"Аудит", "managed_reassessment":"Пересчёт"});
    let labels = json!({"queued":"В очереди", "running":"Выполняется", "completed":"Завершено",
        "failed":"Ошибка", "cancelled":"Отменено"});
    let coverage_status = json!({"denied":"Доступ запрещён", "error":"Ошибка чтения", "partial":"Проверка неполная",
        "unsigned":"Требуется подпись", "undated":"Нет времени проверки", "stale":"Данные устарели",
        "ready":"Выгрузка найдена", "configured":"Источник настроен", "seen":"Узел замечен",
        "listed":"Узел в инвентаре", "checked":"Проверка выполнена"});
    Ok(context!(
        request => views::request(&format!("/projects/{project}/tasks")), user => user, project => project_value,
        can_manage => role == "administrator", tasks => tasks, runs => runs, selected => selected,
        modes => modes, operation_labels => labels, coverage_status => coverage_status,
        form_error => Value::Null, draft => draft, edit => query.edit, profiles => profiles,
        task_deleted => query.deleted, task_action_error => Value::Null, task_saved => query.saved,
        can_export_package => matches!(role.as_str(), "administrator" | "operator"), siem_templates => siem_templates,
        inventory_groups => Value::Object(inventory_groups), inventory_options => Value::Object(inventory_options), inventory_error => inventory_error,
        audit_accounts => Value::Object(audit_accounts), account_deleted => query.account_deleted,
        group_error => Value::Null, group_draft => Value::Null, group_saved => query.group_saved,
        subnet_draft => Value::Null, subnet_error => Value::Null, group_deleted => query.group_deleted,
        open_groups => query.groups, web_winrm => secure_setup && user.server_admin && rpc_inventory::powershell().is_ok(), rpc_registries => Value::Object(rpc_registries), rpc_member_groups => Value::Object(rpc_member_groups),
        inventory_labels => json!({"complete":"Собрано", "partial":"Собрано частично", "unavailable":"Служба недоступна",
            "denied":"Доступ отклонён", "untrusted":"Подлинность узла не подтверждена", "timeout":"Истекло время сбора", "failed":"Ошибка сбора"}),
        inventory_service_labels => json!({"snmpv1":"SNMPv1", "snmpv2c":"SNMPv2c", "snmpv3":"SNMPv3"}),
        agent_states => json!({"absent":"Агент не зарегистрирован. Выполнена попытка сбора по настроенным протоколам.",
            "offline":"Агент недоступен. Выполнена попытка сбора по настроенным протоколам.",
            "timeout":"Агент не передал снимок вовремя. Выполнена попытка сбора по настроенным протоколам.",
            "partial_timeout":"Срок сбора истёк. Сохранены данные, полученные от агента до истечения срока.",
            "received":"Снимок получен от агента по HTTPS."}),
        pdf_html_templates => pdf_html_templates,
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn task_actions_reject_stale_cancel_and_preserve_history_on_delete() {
        let user = crate::sessions::load("invalid", "/welcome", false, false, false, None);
        assert!(user.is_err());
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
        let session = crate::sessions::Session {
            id: account.clone(),
            username: "qa_owner".into(),
            must_change_password: false,
            server_admin: false,
            csrf: "qa-csrf".into(),
            mfa_state: "verified".into(),
            administrator: true,
            session_seconds_left: 3600.0,
        };
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA actions', 'inventory', 'any', 60) RETURNING id::text",
            &[&project, &account]).unwrap().get(0);
        let first_url = super::action(&session, &project, &task, "start", false, None).unwrap();
        let first = first_url.split("operation=").nth(1).unwrap().to_owned();
        assert_eq!(
            super::action(&session, &project, &task, "start", false, None).unwrap(),
            format!("/projects/{project}/tasks")
        );
        assert!(super::action(&session, &project, &task, "cancel", false, None).is_err());
        assert!(super::action(&session, &project, &task, "cancel", false, Some(&first)).is_ok());
        let second_url = super::action(&session, &project, &task, "start", false, None).unwrap();
        let second = second_url.split("operation=").nth(1).unwrap().to_owned();
        assert!(super::action(&session, &project, &task, "cancel", false, Some(&first)).is_err());
        assert_eq!(
            database
                .query_one(
                    "SELECT status FROM server_operations WHERE id = $1::text::uuid",
                    &[&second]
                )
                .unwrap()
                .get::<_, String>(0),
            "queued"
        );
        assert!(super::action(&session, &project, &task, "delete", true, None).is_err());
        assert!(super::action(&session, &project, &task, "pause", false, None).is_ok());
        assert_eq!(
            database
                .query_one(
                    "SELECT next_at IS NULL FROM project_tasks WHERE id = $1::text::uuid",
                    &[&task]
                )
                .unwrap()
                .get::<_, bool>(0),
            true
        );
        assert!(super::action(&session, &project, &task, "resume", false, None).is_ok());
        assert!(
            database
                .query_one(
                    "SELECT next_at > now() FROM project_tasks WHERE id = $1::text::uuid",
                    &[&task]
                )
                .unwrap()
                .get::<_, bool>(0)
        );
        super::action(&session, &project, &task, "cancel", false, Some(&second)).unwrap();
        super::action(&session, &project, &task, "delete", true, None).unwrap();
        let deleted = database.query_one("SELECT deleted_at IS NOT NULL, next_at IS NULL, scheduled_start IS NULL FROM project_tasks WHERE id = $1::text::uuid", &[&task]).unwrap();
        assert!(
            deleted.get::<_, bool>(0) && deleted.get::<_, bool>(1) && deleted.get::<_, bool>(2)
        );
        assert_eq!(
            database
                .query_one(
                    "SELECT count(*) FROM server_operations WHERE task_id = $1::text::uuid",
                    &[&task]
                )
                .unwrap()
                .get::<_, i64>(0),
            2
        );
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn create_edit_validate_dependencies_and_render_task_page() {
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
        let session = crate::sessions::Session {
            id: account,
            username: "qa_owner".into(),
            must_change_password: false,
            server_admin: false,
            csrf: "qa-csrf".into(),
            mfa_state: "verified".into(),
            administrator: true,
            session_seconds_left: 3600.0,
        };
        let mut form = super::TaskForm {
            name: "Офисный сегмент".into(),
            scope: "192.0.2.1-192.0.2.8".into(),
            interval: 60,
            timezone: "Asia/Irkutsk".into(),
            allow_text: "1-5 22:00-06:00".into(),
            parallelism: 2,
            ..Default::default()
        };
        let first = super::save(&session, &project, None, &form).unwrap();
        form.name = "Второе задание".into();
        form.after_task_id = first.clone();
        form.allow_text.clear();
        let second = super::save(&session, &project, None, &form).unwrap();
        form.name = "Циклическая зависимость".into();
        form.after_task_id = second.clone();
        assert!(super::save(&session, &project, Some(&first), &form).is_err());
        form.scope = "not-a-network".into();
        form.after_task_id.clear();
        assert!(super::save(&session, &project, Some(&second), &form).is_err());
        let mut denied = form.clone();
        denied.scope.clear();
        denied.name = "Запрещённое задание".into();
        let observer_session = crate::sessions::Session {
            id: observer,
            username: "qa_observer".into(),
            must_change_password: false,
            server_admin: false,
            csrf: "observer-csrf".into(),
            mfa_state: "verified".into(),
            administrator: false,
            session_seconds_left: 3600.0,
        };
        assert!(matches!(
            super::save(&observer_session, &project, None, &denied),
            Err(crate::auth::AuthError::Forbidden(_))
        ));
        let started = super::action(&session, &project, &second, "start", false, None).unwrap();
        let operation = started.split("operation=").nth(1).unwrap();
        let query = super::TaskQuery {
            operation: Some(operation.into()),
            ..Default::default()
        };
        let context = super::page(&session, &project, &query).unwrap();
        let html = crate::templates::render("tasks.html", context).unwrap();
        for expected in [
            "Задания",
            "Второе задание",
            "Офисный сегмент",
            "В очереди",
            "192.0.2.1-192.0.2.8",
            "Ждёт предварительное задание",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }
        let token = "t".repeat(43);
        database
            .execute(
                "INSERT INTO sessions(token_hash, user_id, csrf, expires_at, mfa_state)
             VALUES ($1, $2::text::uuid, 'http-csrf', now() + interval '1 hour', 'verified')",
                &[&crate::auth::token_hash(&token), &session.id],
            )
            .unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{body::{Body, to_bytes}, extract::ConnectInfo, http::{Request, StatusCode, header}};
            use tower::ServiceExt;
            let app = crate::web_auth::routes();
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49153)));
            let page = app.clone().oneshot(Request::builder().uri(format!("/projects/{project}/tasks"))
                .header(header::COOKIE, format!("audit_session={token}"))
                .extension(address).body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(page.status(), StatusCode::OK);
            assert!(String::from_utf8(to_bytes(page.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap().contains("Офисный сегмент"));
            let inventory = app.clone().oneshot(Request::builder().uri(format!("/projects/{project}/network/managed-inventory"))
                .header(header::COOKIE, format!("audit_session={token}"))
                .extension(address).body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(inventory.status(), StatusCode::OK);
            assert!(String::from_utf8(to_bytes(inventory.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap().contains("Инвентаризация узлов"));
            let created = app.clone().oneshot(Request::builder().method("POST").uri(format!("/projects/{project}/tasks"))
                .header(header::COOKIE, format!("audit_session={token}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .extension(address).body(Body::from("csrf=http-csrf&name=HTTP+task&mode=inventory&platform=any&interval=0&timezone=UTC&parallelism=4&export_format=pdf")).unwrap()).await.unwrap();
            let created_status = created.status();
            let saved_location = created.headers()[header::LOCATION].to_str().unwrap().to_owned();
            let created_body = String::from_utf8(to_bytes(created.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert_eq!(created_status, StatusCode::SEE_OTHER, "{created_body}");
            let saved = app.oneshot(Request::builder().uri(saved_location.split('#').next().unwrap())
                .header(header::COOKIE, format!("audit_session={token}"))
                .extension(address).body(Body::empty()).unwrap()).await.unwrap();
            let saved_status = saved.status();
            let saved_body = String::from_utf8(to_bytes(saved.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert_eq!(saved_status, StatusCode::OK, "{saved_body}");
            assert!(saved_body.contains("HTTP task"));
        });
        let http_task: String = database
            .query_one(
                "SELECT id::text FROM project_tasks WHERE name = 'HTTP task'",
                &[],
            )
            .unwrap()
            .get(0);
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::Body,
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49153)));
            let started = crate::web_auth::routes()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/projects/{project}/tasks/{http_task}/start"))
                        .header(header::COOKIE, format!("audit_session={token}"))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(address)
                        .body(Body::from("csrf=http-csrf"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(started.status(), StatusCode::SEE_OTHER);
            assert!(
                started.headers()[header::LOCATION]
                    .to_str()
                    .unwrap()
                    .contains("operation=")
            );
        });
        let delete_task: String = database
            .query_one(
                "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
                 VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA rendered delete button', 'inventory', 'any', 0)
                 RETURNING id::text",
                &[&project, &session.id],
            )
            .unwrap()
            .get(0);
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::{Body, to_bytes},
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let app = crate::web_auth::routes();
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49153)));
            let page = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/projects/{project}/tasks"))
                        .header(header::COOKIE, format!("audit_session={token}"))
                        .extension(address)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(page.status(), StatusCode::OK);
            let html = String::from_utf8(
                to_bytes(page.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            let task_offset = html
                .find("QA rendered delete button")
                .unwrap_or_else(|| panic!("deletion task was not rendered: {html}"));
            let task_start = html[..task_offset].rfind("<li").unwrap();
            let task_end = task_start + html[task_start..].find("</li>").unwrap();
            let task_html = &html[task_start..task_end];
            let action_offset = task_html
                .rfind("delete")
                .unwrap_or_else(|| panic!("deletion action was not rendered: {task_html}"));
            let form_start = task_html[..action_offset].rfind("<form").unwrap();
            let form_end = form_start + task_html[form_start..].find("</form>").unwrap();
            let form = &task_html[form_start..form_end];
            fn attribute<'a>(tag: &'a str, name: &str) -> &'a str {
                let value_start = tag.find(&format!(r#"{name}=""#)).unwrap() + name.len() + 2;
                let value_end = value_start + tag[value_start..].find('"').unwrap();
                &tag[value_start..value_end]
            }
            let form_tag = &form[..form.find('>').unwrap()];
            let action = attribute(form_tag, "action").replace("&#x2f;", "/");
            assert_eq!(
                action,
                format!("/projects/{project}/tasks/{delete_task}/delete")
            );
            assert_eq!(attribute(form_tag, "method"), "post");
            let csrf_offset = form.find(r#"name="csrf""#).unwrap();
            let csrf_start = form[..csrf_offset].rfind("<input").unwrap();
            let csrf_end = csrf_start + form[csrf_start..].find('>').unwrap();
            let csrf = attribute(&form[csrf_start..csrf_end], "value");
            let button_start = form.find("<button").unwrap();
            let button_end = button_start + form[button_start..].find('>').unwrap();
            let button = &form[button_start..button_end];
            assert_eq!(attribute(button, "name"), "confirmed");
            let confirmed = attribute(button, "value");
            let deleted = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(action)
                        .header(header::COOKIE, format!("audit_session={token}"))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(address)
                        .body(Body::from(format!("csrf={csrf}&confirmed={confirmed}")))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = deleted.status();
            let body = String::from_utf8(
                to_bytes(deleted.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
        });
        assert!(
            database
                .query_one(
                    "SELECT deleted_at IS NOT NULL FROM project_tasks WHERE id = $1::text::uuid",
                    &[&delete_task],
                )
                .unwrap()
                .get::<_, bool>(0)
        );
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn task_page_loads_profiles_report_templates_and_audit_accounts() {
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
        let profile: String = database.query_one(
            "INSERT INTO assessment_profiles(project_id, name, mode, platform, parallelism)
             VALUES ($1::text::uuid, 'QA visible assessment profile', 'inventory', 'windows', 2) RETURNING id::text",
            &[&project],
        ).unwrap().get(0);
        let template: String = database.query_one(
            "INSERT INTO project_report_templates(project_id, name, severities, sections)
             VALUES ($1::text::uuid, 'QA visible report template', ARRAY['high'], ARRAY['nodes', 'findings']) RETURNING id::text",
            &[&project],
        ).unwrap().get(0);
        database.execute(
            "INSERT INTO audit_accounts(id, project_id, label, username, encrypted_password, revision)
             VALUES (gen_random_uuid(), $1::text::uuid, 'QA visible audit account', 'VisibleAudit', decode('00', 'hex'), gen_random_uuid())",
            &[&project],
        ).unwrap();
        let session = crate::sessions::Session {
            id: account,
            username: "qa_owner".into(),
            must_change_password: false,
            server_admin: false,
            csrf: "qa-csrf".into(),
            mfa_state: "verified".into(),
            administrator: true,
            session_seconds_left: 3600.0,
        };
        let context = super::page(&session, &project, &super::TaskQuery::default()).unwrap();
        let html = crate::templates::render("tasks.html", context).unwrap();
        for expected in [
            "QA visible assessment profile",
            "QA visible report template",
            "QA visible audit account",
            "VisibleAudit",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes,
                                       assessment_profile_id, export_directory, export_format, report_template_id)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA edit selections', 'inventory', 'any', 0,
                     $3::text::uuid, 'reports', 'pdf', $4::text::uuid) RETURNING id::text",
            &[&project, &session.id, &profile, &template],
        ).unwrap().get(0);
        let context = super::page(
            &session,
            &project,
            &super::TaskQuery {
                edit: Some(task),
                ..Default::default()
            },
        )
        .unwrap();
        let html = crate::templates::render("tasks.html", context).unwrap();
        assert!(html.contains(&format!(
            r#"<option value="{profile}" data-mode="inventory" data-platform="windows" data-parallelism="2" selected>"#
        )), "assessment profile selection was not preserved");
        assert!(
            html.contains(&format!(r#"<option value="{template}" selected>"#)),
            "report template selection was not preserved"
        );

        // This page used to depend on a group left behind by the server_jobs suite.
        // Create a separate, inert profile for this UI assertion.
        let profile_account: String = database.query_one(
            "INSERT INTO audit_accounts(id, project_id, label, username, encrypted_password, revision)
             VALUES (gen_random_uuid(), $1::text::uuid, 'QA page account', 'CORP\\AuditReader',
                     decode('00', 'hex'), gen_random_uuid()) RETURNING id::text",
            &[&project],
        ).unwrap().get(0);
        let saved = serde_json::json!([{
            "id": "qa-page-profile", "name": "QA saved profile",
            "option": "source-winrm|10.44.0.0/24", "account": profile_account,
        }]);
        database
            .execute(
                "UPDATE projects SET inventory_groups = inventory_groups || $1::jsonb
                 WHERE id = $2::text::uuid",
                &[&saved, &project],
            )
            .unwrap();
        let manifest = std::env::temp_dir().join(format!(
            "auditledger-task-options-{}.json",
            std::process::id()
        ));
        std::fs::write(&manifest, serde_json::to_vec(&serde_json::json!({"groups":[{
            "id":"qa-task-source", "project_id":project, "name":"QA source group", "networks":["10.44.0.0/24"],
            "windows":{"username":"CORP\\AuditReader", "dns_suffixes":["corp.example"], "transport":"winrm",
                "password_file":"C:\\Audit\\winrm.secret"}
        }, {
            "id":"source-winrm", "project_id":project, "name":"Source WinRM", "networks":["10.44.0.0/24"],
            "windows":{"username":"CORP\\AuditReader", "dns_suffixes":["corp.example"], "transport":"winrm",
                "password_file":"C:\\Audit\\winrm.secret"}
        }]})).unwrap()).unwrap();
        // Интеграционные тесты PostgreSQL выполняются последовательно; ни один другой поток не читает этот манифест параллельно.
        unsafe { std::env::set_var("AUDIT_MANAGED_INVENTORY_FILE", &manifest) };
        let context = super::page(&session, &project, &super::TaskQuery::default()).unwrap();
        unsafe { std::env::remove_var("AUDIT_MANAGED_INVENTORY_FILE") };
        let _ = std::fs::remove_file(manifest);
        database
            .execute(
                "UPDATE projects SET inventory_groups = (
                    SELECT COALESCE(jsonb_agg(item ORDER BY sequence), '[]'::jsonb)
                    FROM jsonb_array_elements(inventory_groups) WITH ORDINALITY AS g(item, sequence)
                    WHERE item->>'id' IS DISTINCT FROM 'qa-page-profile'
                 ) WHERE id = $1::text::uuid",
                &[&project],
            )
            .unwrap();
        database
            .execute(
                "DELETE FROM audit_accounts WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
                &[&project, &profile_account],
            )
            .unwrap();
        let html = crate::templates::render("tasks.html", context).unwrap();
        assert!(
            html.contains("QA source group · 10.44.0.0&#x2f;24"),
            "configured inventory scope is not available in the group form"
        );
        assert!(html.contains(r#"<option value="qa-page-profile" data-scope="10.44.0.0&#x2f;24">QA saved profile · Windows CORP\AuditReader</option>"#),
            "saved configuration profile is still shown as a draft");
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn registered_agent_group_can_be_saved_and_started() {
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
        database.execute("INSERT INTO endpoint_collectors(project_id, asset, hostname, platform, credential_sha256)
             VALUES ($1::text::uuid, '10.47.0.20', 'REGISTERED-AGENT', 'windows', repeat('e', 64))", &[&project]).unwrap();
        let session = crate::sessions::Session {
            id: account,
            username: "qa_owner".into(),
            must_change_password: false,
            server_admin: false,
            csrf: "qa-csrf".into(),
            mfa_state: "verified".into(),
            administrator: true,
            session_seconds_left: 3600.0,
        };
        let form = super::TaskForm {
            name: "QA registered agent collection".into(),
            mode: "managed_inventory".into(),
            scope: "10.47.0.20/32".into(),
            platform: "windows".into(),
            inventory_group: "registered-agents".into(),
            ..Default::default()
        };
        let task = super::save(&session, &project, None, &form).unwrap();
        let location = super::action(&session, &project, &task, "start", false, None).unwrap();
        let operation = location
            .split("operation=")
            .nth(1)
            .expect("operation identifier");
        let saved = database
            .query_one(
                "SELECT payload FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap();
        let payload: serde_json::Value = saved.get(0);
        assert_eq!(payload["agent_only"], true);
        assert_eq!(payload["scope"], "10.47.0.20/32");
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn task_page_resolves_rpc_agents_and_scope_errors() {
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
        let mut saved = Vec::new();
        for (id, username, address, computer) in [
            (
                "qa-page-rpc-a",
                "FirstPageAudit",
                "10.46.0.12",
                "page-first",
            ),
            (
                "qa-page-rpc-b",
                "SecondPageAudit",
                "10.46.0.13",
                "page-second",
            ),
        ] {
            let audit: String = database.query_one(
                "INSERT INTO audit_accounts(id, project_id, label, username, encrypted_password, revision)
                 VALUES (gen_random_uuid(), $1::text::uuid, $2, $3, decode('00', 'hex'), gen_random_uuid()) RETURNING id::text",
                &[&project, &id, &username]).unwrap().get(0);
            let hosts =
                serde_json::json!({address: [{"hostname": format!("{computer}.example.test")}]});
            let digest = crate::canonical::digest(&hosts);
            let registry: String = database.query_one(
                "INSERT INTO network_inventory_feeds(project_id, kind, label, sha256, hosts, skipped)
                 VALUES ($1::text::uuid, 'cmdb', $2, $3, $4, 0) RETURNING id::text",
                &[&project, &id, &digest, &hosts]).unwrap().get(0);
            saved.push(
                serde_json::json!({"id":id, "name":id, "option":"web-rpc", "account":audit,
                "rpc_username":username, "rpc_registry":{"id":registry, "sha256":digest}}),
            );
        }
        saved.push(
            serde_json::json!({"id":"qa-page-combined", "name":"QA page combined",
            "option":"web-rpc-combined", "rpc_groups":["qa-page-rpc-b", "qa-page-rpc-a"]}),
        );
        database.execute("UPDATE projects SET inventory_groups = inventory_groups || $1::jsonb WHERE id = $2::text::uuid",
            &[&serde_json::json!(saved), &project]).unwrap();
        database.execute("INSERT INTO endpoint_collectors(project_id, asset, hostname, platform, credential_sha256)
             VALUES ($1::text::uuid, '10.46.0.20', 'PAGE-AGENT', 'windows', repeat('c', 64))", &[&project]).unwrap();
        database.execute("INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope,
                                                      interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA page invalid RPC scope', 'managed_inventory',
                     'windows', '10.46.0.99', 0, 'qa-page-combined') RETURNING id::text", &[&project, &account]).unwrap();
        let invalid_task: String = database
            .query_one(
                "SELECT id::text FROM project_tasks WHERE name = 'QA page invalid RPC scope'",
                &[],
            )
            .unwrap()
            .get(0);
        let session = crate::sessions::Session {
            id: account,
            username: "qa_owner".into(),
            must_change_password: false,
            server_admin: false,
            csrf: "qa-csrf".into(),
            mfa_state: "verified".into(),
            administrator: true,
            session_seconds_left: 3600.0,
        };
        let error =
            super::action(&session, &project, &invalid_task, "start", false, None).unwrap_err();
        assert!(
            matches!(error, crate::auth::AuthError::ConflictOwned(message) if message.contains("утверждённого реестра RPC"))
        );
        let html = crate::templates::render(
            "tasks.html",
            super::page(&session, &project, &super::TaskQuery::default()).unwrap(),
        )
        .unwrap();
        for expected in [
            "QA page combined · Windows RPC FirstPageAudit",
            "Зарегистрированные агенты",
            "В этой области нет адресов из утверждённого реестра RPC.",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn task_management_http_routes_save_credentials_groups_and_subnets() {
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
        database
            .execute(
                "UPDATE users SET server_admin = true WHERE id = $1::text::uuid",
                &[&account],
            )
            .unwrap();
        let token = "m".repeat(43);
        let key_file = std::env::temp_dir().join(format!(
            "auditledger-http-management-{}.key",
            std::process::id()
        ));
        std::fs::write(&key_file, [51u8; 32]).unwrap();
        let mut env_restore = crate::test_env::EnvRestore::new();
        env_restore.set("AUDIT_INVENTORY_ENCRYPTION_KEY_FILE", &key_file);
        database
            .execute(
                "INSERT INTO sessions(token_hash, user_id, csrf, expires_at, mfa_state)
             VALUES ($1, $2::text::uuid, 'management-csrf', now() + interval '1 hour', 'verified')",
                &[&crate::auth::token_hash(&token), &account],
            )
            .unwrap();
        let hosts = serde_json::json!({"10.50.0.10": [{"hostname": "http-rpc.example.test"}]});
        let digest = crate::canonical::digest(&hosts);
        let registry: String = database.query_one("INSERT INTO network_inventory_feeds(project_id, kind, label, sha256, hosts, skipped)
             VALUES ($1::text::uuid, 'cmdb', 'HTTP CMDB', $2, $3, 0) RETURNING id::text",
            &[&project, &digest, &hosts]).unwrap().get(0);
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{body::{Body, to_bytes}, extract::ConnectInfo, http::{Request, StatusCode, header}};
            use tower::ServiceExt;
            let app = crate::web_auth::routes();
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49154)));
            let post = |app: axum::Router, uri: String, body: String| {
                let token = token.clone();
                async move {
                    app.oneshot(Request::builder().method("POST").uri(uri)
                        .header(header::HOST, "localhost")
                        .header(header::COOKIE, format!("audit_session={token}"))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(address).body(Body::from(body)).unwrap()).await.unwrap()
                }
            };
            let subnets = post(app.clone(), format!("/projects/{project}/tasks/subnets"),
                "csrf=management-csrf&subnets=10.50.0.0%2F24%0A10.50.0.0%2F24%0A172.16.1.0%2F24".into()).await;
            assert_eq!(subnets.status(), StatusCode::SEE_OTHER);
            let saved: Vec<String> = tokio::task::block_in_place(||
                database.query_one("SELECT subnet_presets FROM projects WHERE id = $1::text::uuid", &[&project]).unwrap().get(0));
            assert_eq!(saved, ["10.50.0.0/24", "172.16.1.0/24"]);

            let created = post(app.clone(), format!("/projects/{project}/tasks/audit-accounts"),
                "csrf=management-csrf&name=HTTP+RPC+account&username=RpcHttpAudit&password=correct-horse".into()).await;
            let status = created.status();
            let body = String::from_utf8(to_bytes(created.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
            let before = tokio::task::block_in_place(|| database.query_one("SELECT id::text, revision::text, encrypted_password FROM audit_accounts
                 WHERE project_id = $1::text::uuid AND label = 'HTTP RPC account'", &[&project]).unwrap());
            let audit: String = before.get(0);
            let updated = post(app.clone(), format!("/projects/{project}/tasks/audit-accounts"),
                format!("csrf=management-csrf&account={audit}&name=HTTP+RPC+account&username=RpcHttpChanged&password=")).await;
            assert_eq!(updated.status(), StatusCode::SEE_OTHER);
            let after = tokio::task::block_in_place(|| database.query_one("SELECT username, revision::text, encrypted_password FROM audit_accounts
                 WHERE id = $1::text::uuid", &[&audit]).unwrap());
            assert_eq!(after.get::<_, String>(0), "RpcHttpChanged");
            assert_ne!(after.get::<_, String>(1), before.get::<_, String>(1));
            assert_eq!(after.get::<_, Vec<u8>>(2), before.get::<_, Vec<u8>>(2));

            let group = post(app.clone(), format!("/projects/{project}/tasks/inventory-groups"),
                format!("csrf=management-csrf&group_id=&name=HTTP+RPC+group&option=web-rpc&account={audit}&rpc_registry={registry}")).await;
            let status = group.status();
            let body = String::from_utf8(to_bytes(group.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
            let groups: serde_json::Value = tokio::task::block_in_place(||
                database.query_one("SELECT inventory_groups FROM projects WHERE id = $1::text::uuid", &[&project]).unwrap().get(0));
            let saved = groups.as_array().unwrap().iter().find(|group| group["name"] == "HTTP RPC group").unwrap();
            assert_eq!(saved["rpc_username"], "RpcHttpChanged");
            assert_eq!(saved["account"], serde_json::json!(audit));
            let first_id = saved["id"].as_str().unwrap().to_owned();

            let second = post(app.clone(), format!("/projects/{project}/tasks/inventory-groups"),
                format!("csrf=management-csrf&group_id=&name=HTTP+RPC+second&option=web-rpc&account={audit}&rpc_registry={registry}")).await;
            assert_eq!(second.status(), StatusCode::SEE_OTHER);
            let groups: serde_json::Value = tokio::task::block_in_place(||
                database.query_one("SELECT inventory_groups FROM projects WHERE id = $1::text::uuid", &[&project]).unwrap().get(0));
            let second_id = groups.as_array().unwrap().iter().find(|group| group["name"] == "HTTP RPC second")
                .unwrap()["id"].as_str().unwrap().to_owned();
            let combined = post(app.clone(), format!("/projects/{project}/tasks/inventory-groups"),
                format!("csrf=management-csrf&group_id=&name=HTTP+RPC+combined&option=web-rpc-combined&account=&rpc_groups={first_id}&rpc_groups={second_id}")).await;
            let status = combined.status();
            let body = String::from_utf8(to_bytes(combined.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
            let groups: serde_json::Value = tokio::task::block_in_place(||
                database.query_one("SELECT inventory_groups FROM projects WHERE id = $1::text::uuid", &[&project]).unwrap().get(0));
            let saved = groups.as_array().unwrap().iter().find(|group| group["name"] == "HTTP RPC combined").unwrap();
            assert_eq!(saved["rpc_groups"], serde_json::json!([first_id, second_id]));
        });
        drop(env_restore);
        let _ = std::fs::remove_file(key_file);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn profile_and_report_template_http_routes() {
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
        let token = "P".repeat(43);
        database
            .execute(
                "INSERT INTO sessions(token_hash, user_id, csrf, expires_at, mfa_state)
             VALUES ($1, $2::text::uuid, 'profiles-csrf', now() + interval '1 hour', 'verified')",
                &[&crate::auth::token_hash(&token), &account],
            )
            .unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{body::{Body, to_bytes}, extract::ConnectInfo, http::{Request, StatusCode, header}};
            use tower::ServiceExt;
            let app = crate::web_auth::routes();
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49155)));
            let request = |method: &str, uri: String, body: Option<String>| {
                let app = app.clone();
                let token = token.clone();
                let method = method.to_owned();
                async move {
                    app.oneshot(Request::builder().method(method.parse::<axum::http::Method>().unwrap()).uri(uri)
                        .header(header::COOKIE, format!("audit_session={token}"))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(address).body(Body::from(body.unwrap_or_default())).unwrap()).await.unwrap()
                }
            };
            let profile = request("POST", format!("/projects/{project}/tasks/profiles"),
                Some("csrf=profiles-csrf&name=HTTP+assessment+profile&mode=pipeline&platform=windows&parallelism=3".into())).await;
            assert_eq!(profile.status(), StatusCode::SEE_OTHER);
            let invalid = request("POST", format!("/projects/{project}/tasks/profiles"),
                Some("csrf=profiles-csrf&name=Invalid+managed+profile&mode=managed_inventory&platform=windows&parallelism=3".into())).await;
            assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let page = request("GET", format!("/projects/{project}/tasks/profiles"), None).await;
            let body = String::from_utf8(to_bytes(page.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert!(body.contains("HTTP assessment profile"), "{body}");
            assert!(body.contains(r#"max="2147483647""#));
            assert!(body.contains("form-validation.js"));

            let template = request("POST", format!("/projects/{project}/tasks/report-templates"),
                Some("csrf=profiles-csrf&name=HTTP+report+template&sections=findings&sections=catalogs&severities=high&severities=low".into())).await;
            let status = template.status();
            let body = String::from_utf8(to_bytes(template.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
            let page = request("GET", format!("/projects/{project}/tasks/report-templates"), None).await;
            let body = String::from_utf8(to_bytes(page.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert!(body.contains("HTTP report template"), "{body}");

            for (name, parallelism) in [
                ("HTTP-parallelism-1000", "1000"),
                ("HTTP-parallelism-max", "2147483647"),
            ] {
                let response = request("POST", format!("/projects/{project}/tasks"), Some(format!(
                    "csrf=profiles-csrf&name={name}&mode=inventory&platform=any&interval=0&timezone=UTC&parallelism={parallelism}&export_format=pdf"
                ))).await;
                let status = response.status();
                let body = String::from_utf8(to_bytes(response.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
                assert_eq!(status, StatusCode::SEE_OTHER, "{name}: {status}: {body}");
            }
            for (index, parallelism) in ["0", "-1", "2147483648", "invalid"].into_iter().enumerate() {
                let response = request("POST", format!("/projects/{project}/tasks"), Some(format!(
                    "csrf=profiles-csrf&name=HTTP-parallelism-invalid-{index}&mode=inventory&platform=any&interval=0&timezone=UTC&parallelism={parallelism}&export_format=pdf"
                ))).await;
                assert!(response.status().is_client_error(), "{parallelism} не отклонено");
                let response = request("POST", format!("/projects/{project}/tasks/profiles"), Some(format!(
                    "csrf=profiles-csrf&name=HTTP-profile-invalid-{index}&mode=pipeline&platform=windows&parallelism={parallelism}"
                ))).await;
                assert!(response.status().is_client_error(), "profile accepted {parallelism}");
            }
        });
        for (name, expected) in [
            ("HTTP-parallelism-1000", 1000),
            ("HTTP-parallelism-max", i32::MAX),
        ] {
            let actual = database.query_one(
                "SELECT parallelism FROM project_tasks WHERE name = $1", &[&name]).unwrap();
            assert_eq!(actual.get::<_, i32>(0), expected);
        }
        let rejected = database.query_one(
            "SELECT count(*) FROM project_tasks WHERE name LIKE 'HTTP-parallelism-invalid-%'", &[])
            .unwrap().get::<_, i64>(0);
        assert_eq!(rejected, 0);
        let template = database
            .query_one(
                "SELECT severities, sections FROM project_report_templates
             WHERE project_id = $1::text::uuid AND name = 'HTTP report template'",
                &[&project],
            )
            .unwrap();
        assert_eq!(
            template.get::<_, Vec<String>>(0),
            vec!["high".to_owned(), "low".to_owned()]
        );
        assert_eq!(template.get::<_, Vec<String>>(1), ["findings", "catalogs"]);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn consolidation_local_report_reads_inventory_and_encrypted_windows_snapshot() {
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
        let operation: String = database.query_one("INSERT INTO server_operations(kind, project_id, requested_by, status, payload, result, started_at, finished_at)
             VALUES ('snapshot-folder', $1::text::uuid, $2::text::uuid, 'completed', $3, $4, now(), now()) RETURNING id::text",
            &[&project, &account, &serde_json::json!({"name":"Mixed evidence", "scope":"lab"}),
              &serde_json::json!({"stages":{}, "catalogs":{}, "outcomes":[]})]).unwrap().get(0);
        let inventory: String = database.query_one("INSERT INTO applicability_reports(project_id, submitter, asset, input_sha256, ruleset, inventory, results)
             VALUES ($1::text::uuid, $2::text::uuid, '192.0.2.70', repeat('b', 64), '1', $3, $4) RETURNING id::text",
            &[&project, &account, &serde_json::json!({"import_source":{"platform":"linux"}}),
              &serde_json::json!([{"reference":"CVE-2099-0070", "status":"affected", "reason":"version matched"}])]).unwrap().get(0);

        let key_file = std::env::temp_dir().join(format!(
            "auditledger-consolidation-storage-{}.key",
            std::process::id()
        ));
        std::fs::write(&key_file, [73u8; 32]).unwrap();
        let mut env_restore = crate::test_env::EnvRestore::new();
        env_restore.set("AUDIT_INVENTORY_ENCRYPTION_KEY_FILE", &key_file);
        let snapshot_body = serde_json::json!({"audit":{
            "vulnerability_matches":[{"id":"BDU:2099-00070", "title":"Windows vulnerability", "version":"10.0",
                "primary_bdu":{"id":"BDU:2099-00070"}, "applicability":{"status":"confirmed", "reason":"installed"}}],
            "bdu_only":[], "applicability_review":[]
        }});
        let digest = crate::canonical::digest(&snapshot_body);
        let stored = crate::snapshot_storage::seal(
            &snapshot_body,
            &project,
            &operation,
            "192.0.2.71",
            &digest,
        )
        .unwrap();
        assert_eq!(stored["_at_rest"], "aes-256-gcm-v1");
        let snapshot: String = database.query_one("INSERT INTO managed_inventory_snapshots(project_id, operation_id, asset, hostname, platform, transport, identity, report, sha256)
             VALUES ($1::text::uuid, $2::text::uuid, '192.0.2.71', 'MIXED-WINDOWS', 'windows', 'agent', 'QA agent', $3, $4) RETURNING id::text",
            &[&project, &operation, &stored, &digest]).unwrap().get(0);
        database.execute("UPDATE server_operations SET result = $1 WHERE id = $2::text::uuid",
            &[&serde_json::json!({"stages":{}, "catalogs":{}, "outcomes":[{
                "asset":"192.0.2.70", "source":"Applicability", "source_key":"mixed-inventory", "origin":"inventory",
                "status":200, "imported":true, "evaluated":true, "message":"",
                "link":format!("/projects/{project}/network/applicability?report_id={inventory}")
            }, {
                "asset":"192.0.2.71", "source":"Agent", "source_key":"mixed-windows", "origin":"windows-snapshot",
                "status":200, "imported":true, "evaluated":true, "message":"",
                "link":format!("/projects/{project}/network/managed-inventory?report={snapshot}")
            }]}), &operation]).unwrap();

        let report =
            crate::consolidation::local_report(&mut database, &project, &operation).unwrap();
        drop(env_restore);
        let _ = std::fs::remove_file(key_file);
        assert_eq!(report.counts()["nodes"], 2);
        assert_eq!(report.counts()["findings"], 2);
        assert_eq!(report.nodes[0].platform.as_deref(), Some("linux"));
        assert_eq!(report.nodes[0].findings[0].identifier, "CVE-2099-0070");
        assert_eq!(report.nodes[0].findings[0].kind, "applicability");
        assert_eq!(report.nodes[1].platform.as_deref(), Some("windows"));
        assert_eq!(report.nodes[1].kind, "inventory");
        assert_eq!(
            report.nodes[1].input_sha256.as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(report.nodes[1].findings[0].status, "affected");
        assert_eq!(report.nodes[1].findings[0].title, "Windows vulnerability");
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn consolidation_accepts_python_signed_package_with_offset_datetimes() {
        let data = include_bytes!("../tests/fixtures/python-consolidation-offset.json");
        let envelope = crate::consolidation::decode(data).unwrap();
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
                &[],
            )
            .unwrap()
            .get(0);
        let project =
            crate::projects::add("Python consolidation interop", "qa_owner", false).unwrap();
        database.execute("INSERT INTO project_exchange_origins(project_id, origin_project, label, public_key)
            VALUES ($1::text::uuid, $2::text::uuid, 'Python compatibility', $3)",
            &[&project, &envelope.report.origin_project, &envelope.public_key]).unwrap();
        let (_, duplicate) =
            crate::consolidation::accept(&mut database, &project, &account, &envelope, data.len())
                .unwrap();
        assert!(!duplicate);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn consolidation_http_routes_export_signed_package_and_siem() {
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
        let center = crate::projects::add("HTTP центральный проект", "qa_owner", false).unwrap();
        let task: String = database.query_one("INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'HTTP exchange', 'pipeline', 'windows', 0) RETURNING id::text",
            &[&project, &account]).unwrap().get(0);
        let oval: String = database.query_one("INSERT INTO oval_reports(project_id, submitter, asset, platform, source_key, source_name, input_sha256, report)
             VALUES ($1::text::uuid, $2::text::uuid, '192.0.2.60', 'windows', 'http-exchange', 'HTTP exchange', $3, $4) RETURNING id::text",
            &[&project, &account, &"a".repeat(64), &serde_json::json!({
                "results":[{"id":"oval:example:def:2", "result":"true", "class":"vulnerability",
                    "title":"Confirmed <finding>", "references":["CVE-2099-0002"], "version":1, "instance":0}],
                "policy_results":[{"id":"oval:example:def:3", "result":"true", "class":"compliance",
                    "title":"Policy", "references":[], "version":1, "instance":0}]
            })]).unwrap().get(0);
        let operation: String = database.query_one("INSERT INTO server_operations(kind, project_id, task_id, requested_by, status, payload, result, started_at, finished_at)
             VALUES ('task', $1::text::uuid, $2::text::uuid, $3::text::uuid, 'completed', $4, $5, now(), now()) RETURNING id::text",
            &[&project, &task, &account, &serde_json::json!({"name":"HTTP exchange", "scope":"192.0.2.60"}),
              &serde_json::json!({"stages":{"received":1}, "catalogs":{}, "outcomes":[{
                  "asset":"192.0.2.60", "source":"HTTP exchange", "source_key":"http-exchange", "origin":"oval-results",
                  "status":200, "imported":true, "evaluated":true, "message":"",
                  "link":format!("/projects/{project}/network/node-reports?report_id={oval}")
              }]})]).unwrap().get(0);
        let token = "x".repeat(43);
        database
            .execute(
                "INSERT INTO sessions(token_hash, user_id, csrf, expires_at, mfa_state)
             VALUES ($1, $2::text::uuid, 'exchange-csrf', now() + interval '1 hour', 'verified')",
                &[&crate::auth::token_hash(&token), &account],
            )
            .unwrap();
        let secret = std::env::temp_dir().join(format!(
            "auditledger-http-exchange-{}.pem",
            std::process::id()
        ));
        use ed25519_dalek::pkcs8::EncodePrivateKey as _;
        let signing = ed25519_dalek::SigningKey::from_bytes(&[61u8; 32]);
        let der = signing.to_pkcs8_der().unwrap();
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(der.as_bytes());
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            encoded
                .as_bytes()
                .chunks(64)
                .map(|line| std::str::from_utf8(line).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        );
        std::fs::write(&secret, pem).unwrap();
        unsafe { std::env::set_var("AUDIT_CONSOLIDATION_SIGNING_KEY", &secret) };
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{body::{Body, to_bytes}, extract::ConnectInfo, http::{Request, StatusCode, header}};
            use tower::ServiceExt;
            let app = crate::web_auth::routes();
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49156)));
            let request = |method: &str, uri: String, body: Option<String>| {
                let app = app.clone(); let token = token.clone(); let method = method.to_owned();
                async move {
                    app.oneshot(Request::builder().method(method.parse::<axum::http::Method>().unwrap()).uri(uri)
                        .header(header::COOKIE, format!("audit_session={token}"))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(address).body(Body::from(body.unwrap_or_default())).unwrap()).await.unwrap()
                }
            };
            let settings = format!("/projects/{project}/network/siem-templates");
            let saved = request("POST", settings.clone(), Some("csrf=exchange-csrf&name=HTTP+SIEM&selection=confirmed&titles=true&references_enabled=true&diagnostics=true&policies=true".into())).await;
            assert_eq!(saved.status(), StatusCode::SEE_OTHER);
            let page = request("GET", settings, None).await;
            let page = String::from_utf8(to_bytes(page.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert!(page.contains("HTTP SIEM"), "{page}");
            let template: String = tokio::task::block_in_place(|| database.query_one(
                "SELECT id::text FROM project_siem_templates WHERE project_id = $1::text::uuid AND name = 'HTTP SIEM'",
                &[&project]).unwrap().get(0));
            let tasks = request("GET", format!("/projects/{project}/tasks?operation={operation}"), None).await;
            let tasks = String::from_utf8(to_bytes(tasks.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert!(tasks.contains("HTTP SIEM"), "{tasks}");
            let exported = request("GET", format!("/projects/{project}/tasks/reports/{operation}/siem?template={template}"), None).await;
            assert_eq!(exported.status(), StatusCode::OK);
            let xml = String::from_utf8(to_bytes(exported.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert!(xml.contains("auditledger_siem"), "{xml}");
            assert!(xml.contains("oval:example:def:2"), "{xml}");
            assert!(!xml.contains("oval:example:def:3"), "{xml}");
            assert!(xml.contains("Confirmed &lt;finding&gt;"), "{xml}");

            let package = request("GET", format!("/projects/{project}/tasks/reports/{operation}/package"), None).await;
            assert_eq!(package.status(), StatusCode::OK);
            let package_data = to_bytes(package.into_body(), usize::MAX).await.unwrap();
            if let Ok(capture) = std::env::var("AUDIT_TEST_PACKAGE_CAPTURE") {
                std::fs::write(capture, &package_data).unwrap();
            }
            let envelope: serde_json::Value = serde_json::from_slice(&package_data).unwrap();
            assert_eq!(envelope["version"], "auditledger-consolidation-v1");
            assert_eq!(envelope["report"]["origin_project"], serde_json::json!(project));
            assert_eq!(envelope["report"]["nodes"][0]["findings"].as_array().unwrap().len(), 2);
            let body = crate::canonical::encode(&serde_json::json!({"version":envelope["version"], "report":envelope["report"]}));
            let decode = |value: &str| value.as_bytes().chunks_exact(2).map(|pair|
                u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect::<Vec<_>>();
            let public = ed25519_dalek::VerifyingKey::from_bytes(&decode(envelope["public_key"].as_str().unwrap()).try_into().unwrap()).unwrap();
            let signature = ed25519_dalek::Signature::from_slice(&decode(envelope["signature"].as_str().unwrap())).unwrap();
            use ed25519_dalek::Verifier as _;
            public.verify(&body, &signature).unwrap();

            let origins = format!("/projects/{center}/network/consolidation/origins");
            let trusted = request("POST", origins, Some(format!("csrf=exchange-csrf&origin_project={project}&label=HTTP+segment&public_key={}&enabled=true",
                envelope["public_key"].as_str().unwrap()))).await;
            assert_eq!(trusted.status(), StatusCode::SEE_OTHER);
            let boundary = "auditledger-http-exchange";
            let mut multipart = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\nexchange-csrf\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"package\"; filename=\"segment.json\"\r\nContent-Type: application/json\r\n\r\n").into_bytes();
            multipart.extend_from_slice(&package_data);
            multipart.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
            let imported = app.clone().oneshot(Request::builder().method("POST")
                .uri(format!("/projects/{center}/network/consolidation/import"))
                .header(header::COOKIE, format!("audit_session={token}"))
                .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
                .extension(address).body(Body::from(multipart.clone())).unwrap()).await.unwrap();
            let status = imported.status();
            let location = imported.headers().get(header::LOCATION).and_then(|value| value.to_str().ok()).unwrap_or("").to_owned();
            let error = String::from_utf8(to_bytes(imported.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert_eq!(status, StatusCode::SEE_OTHER, "{error}");
            let imported_id = location.split("report=").nth(1).and_then(|value| value.split('&').next()).unwrap().to_owned();
            assert!(location.contains("imported=added"), "{location}");

            let duplicate = app.clone().oneshot(Request::builder().method("POST")
                .uri(format!("/projects/{center}/network/consolidation/import"))
                .header(header::COOKIE, format!("audit_session={token}"))
                .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
                .extension(address).body(Body::from(multipart)).unwrap()).await.unwrap();
            assert_eq!(duplicate.status(), StatusCode::SEE_OTHER);
            assert!(duplicate.headers()[header::LOCATION].to_str().unwrap().contains("imported=duplicate"));
            let stored = tokio::task::block_in_place(|| database.query_one(
                "SELECT count(*) FROM project_exchange_reports WHERE project_id = $1::text::uuid AND origin_project = $2::text::uuid AND origin_run = $3::text::uuid",
                &[&center, &project, &operation]).unwrap().get::<_, i64>(0));
            assert_eq!(stored, 1, "repeated import must not create another row");

            let mut altered = envelope.clone();
            altered["report"]["title"] = serde_json::json!("Изменённый файл");
            let altered = serde_json::to_vec(&altered).unwrap();
            let altered = crate::consolidation::decode(&altered).unwrap();
            let error = tokio::task::block_in_place(||
                crate::consolidation::accept(&mut database, &center, &account, &altered, 1024)).unwrap_err();
            assert!(matches!(error, crate::auth::AuthError::InvalidInput(message) if message.contains("Подпись пакета")));

            tokio::task::block_in_place(|| database.execute(
                "UPDATE project_exchange_origins SET enabled = false WHERE project_id = $1::text::uuid AND origin_project = $2::text::uuid",
                &[&center, &project]).unwrap());
            let original = crate::consolidation::decode(&package_data).unwrap();
            let error = tokio::task::block_in_place(||
                crate::consolidation::accept(&mut database, &center, &account, &original, package_data.len())).unwrap_err();
            assert!(matches!(error, crate::auth::AuthError::InvalidInput(message) if message.contains("доверенный ключ")));

            tokio::task::block_in_place(|| database.execute(
                "UPDATE project_exchange_origins SET enabled = true WHERE project_id = $1::text::uuid AND origin_project = $2::text::uuid",
                &[&center, &project]).unwrap());
            let mut revised = crate::consolidation::decode(&package_data).unwrap();
            revised.report.title = "Другая редакция".into();
            let revised = crate::consolidation::encode(&revised.report, &secret).unwrap();
            let revised = crate::consolidation::decode(&revised).unwrap();
            let error = tokio::task::block_in_place(||
                crate::consolidation::accept(&mut database, &center, &account, &revised, 1024)).unwrap_err();
            assert!(matches!(error, crate::auth::AuthError::Conflict(_)));

            let page = request("GET", format!("/projects/{center}/network/consolidation?report={imported_id}"), None).await;
            let page = String::from_utf8(to_bytes(page.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert!(page.contains("HTTP exchange"), "{page}");
            assert!(page.contains("oval:example:def:2"), "{page}");
            let central_template = request("POST", format!("/projects/{center}/network/siem-templates"),
                Some("csrf=exchange-csrf&name=Central+SIEM&selection=confirmed&titles=true&references_enabled=true&policies=true".into())).await;
            assert_eq!(central_template.status(), StatusCode::SEE_OTHER);
            let central_template: String = tokio::task::block_in_place(|| database.query_one(
                "SELECT id::text FROM project_siem_templates WHERE project_id = $1::text::uuid AND name = 'Central SIEM'",
                &[&center]).unwrap().get(0));
            let xml = request("GET", format!("/projects/{center}/network/consolidation/siem?template={central_template}&bundle={imported_id}"), None).await;
            assert_eq!(xml.status(), StatusCode::OK);
            let xml = String::from_utf8(to_bytes(xml.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
            assert!(xml.contains("oval:example:def:2"), "{xml}");
            assert!(!xml.contains("oval:example:def:3"), "{xml}");
            tokio::task::block_in_place(|| database.execute("UPDATE oval_reports SET asset = '192.0.2.61' WHERE id = $1::text::uuid", &[&oval])).unwrap();
            let mismatch = request("GET", format!("/projects/{project}/tasks/reports/{operation}/siem?template={template}"), None).await;
            assert_eq!(mismatch.status(), StatusCode::UNPROCESSABLE_ENTITY);
        });
        unsafe { std::env::remove_var("AUDIT_CONSOLIDATION_SIGNING_KEY") };
        let _ = std::fs::remove_file(secret);
    }
}
