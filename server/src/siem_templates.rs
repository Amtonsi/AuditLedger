use minijinja::context;
use postgres::{Row, error::SqlState};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{auth::AuthError, db::connect_from_environment, projects, sessions::Session, views};

pub(crate) const SELECTIONS: &[(&str, &str)] = &[
    ("all", "Все результаты"),
    ("confirmed", "Подтверждённые уязвимости"),
    ("uncertain", "Недостаточно данных и ошибки"),
];

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct SiemTemplateForm {
    pub csrf: String,
    pub name: String,
    pub selection: String,
    pub titles: bool,
    pub references_enabled: bool,
    pub diagnostics: bool,
    pub policies: bool,
}

fn project_value(row: &Row, project: &str) -> Value {
    json!({"id":project, "name":row.get::<_, String>(0), "training":row.get::<_, bool>(1)})
}

pub(crate) fn page(
    user: &Session,
    project: &str,
    edit: Option<&str>,
    draft: Option<Value>,
    error: Option<String>,
) -> Result<minijinja::Value, AuthError> {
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
    if edit.is_some() && role != "administrator" {
        return Err(AuthError::Forbidden("Недостаточно прав"));
    }
    let profiles = database
        .query(
            "SELECT id::text, name, selection, titles, references_enabled, diagnostics, policies
        FROM project_siem_templates WHERE project_id = $1::text::uuid ORDER BY lower(name), id",
            &[&project],
        )?
        .into_iter()
        .map(|row| {
            json!({"id":row.get::<_, String>(0), "name":row.get::<_, String>(1),
            "selection":row.get::<_, String>(2), "titles":row.get::<_, bool>(3),
            "references_enabled":row.get::<_, bool>(4), "diagnostics":row.get::<_, bool>(5),
            "policies":row.get::<_, bool>(6)})
        })
        .collect::<Vec<_>>();
    let selected = edit
        .map(|id| {
            profiles
                .iter()
                .find(|profile| profile["id"] == id)
                .cloned()
                .ok_or(AuthError::NotFound("Шаблон SIEM не найден."))
        })
        .transpose()?;
    let selections = SELECTIONS
        .iter()
        .map(|(key, label)| ((*key).to_owned(), json!(label)))
        .collect::<serde_json::Map<_, _>>();
    Ok(
        context!(request => views::request(&format!("/projects/{project}/network/siem-templates")), user => user,
        project => project_value(&project_row, project), role => role, edit => edit, profiles => profiles,
        draft => draft.or(selected).unwrap_or_else(|| json!({"selection":"all", "titles":true, "references_enabled":true})),
        error => error, selections => selections),
    )
}

pub(crate) fn save(
    user: &Session,
    project: &str,
    template: Option<&str>,
    form: &SiemTemplateForm,
) -> Result<(), AuthError> {
    let name = form.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(invalid("Введите название шаблона."));
    }
    if !SELECTIONS
        .iter()
        .any(|(selection, _)| selection == &form.selection)
    {
        return Err(invalid("Выберите поддерживаемый набор результатов SIEM."));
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
    let saved = if let Some(template) = template {
        transaction.query_opt(
            "UPDATE project_siem_templates SET name = $1, selection = $2, titles = $3,
            references_enabled = $4, diagnostics = $5, policies = $6, updated_at = now()
            WHERE project_id = $7::text::uuid AND id = $8::text::uuid RETURNING id::text",
            &[
                &name,
                &form.selection,
                &form.titles,
                &form.references_enabled,
                &form.diagnostics,
                &form.policies,
                &project,
                &template,
            ],
        )
    } else {
        transaction.query_opt("INSERT INTO project_siem_templates(project_id, name, selection, titles, references_enabled, diagnostics, policies)
            VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7) RETURNING id::text",
            &[&project, &name, &form.selection, &form.titles, &form.references_enabled, &form.diagnostics, &form.policies])
    };
    let saved = saved.map_err(|error| {
        if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
            invalid("Название шаблона уже занято.")
        } else {
            error.into()
        }
    })?;
    let id = saved.ok_or_else(|| {
        if template.is_some() {
            AuthError::NotFound("Шаблон SIEM не найден.")
        } else {
            invalid("Название шаблона уже занято.")
        }
    })?;
    let id = id.get::<_, String>(0);
    transaction.execute(
        "INSERT INTO audit_events(project_id, user_id, event, object_id)
        VALUES ($1::text::uuid, $2::text::uuid, 'siem_template_saved', $3::text::uuid)",
        &[&project, &user.id, &id],
    )?;
    transaction.commit()?;
    Ok(())
}
