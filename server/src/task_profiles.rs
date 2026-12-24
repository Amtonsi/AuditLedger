use minijinja::context;
use postgres::{Row, error::SqlState};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{auth::AuthError, db::connect_from_environment, projects, sessions::Session, views};

const MODES: &[(&str, &str)] = &[
    ("inventory", "Сводка сети"),
    ("signed_exports", "Приём подписанных выгрузок"),
    ("pipeline", "Оценка подписанных выгрузок"),
];
const SECTIONS: &[(&str, &str)] = &[
    ("nodes", "Результаты по узлам"),
    ("findings", "Подробные находки"),
    ("services", "Метаданные сервисов"),
    ("catalogs", "Редакции источников"),
];
const SEVERITIES: &[(&str, &str)] = &[
    ("critical", "Критический"),
    ("high", "Высокий"),
    ("medium", "Средний"),
    ("low", "Низкий"),
    ("info", "Информация"),
    ("unknown", "Без уровня"),
];

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn parse_parallelism(value: &str) -> Result<i32, AuthError> {
    value
        .parse::<i32>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| invalid("Проверьте параметры профиля."))
}

fn labels(values: &[(&str, &str)]) -> Value {
    values
        .iter()
        .map(|(key, label)| ((*key).to_owned(), json!(label)))
        .collect()
}

#[derive(Default, Deserialize)]
pub(crate) struct ProfileQuery {
    pub edit: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct ProfileForm {
    pub csrf: String,
    pub name: String,
    pub mode: String,
    pub platform: String,
    pub parallelism: String,
}

#[derive(Default)]
pub(crate) struct ReportTemplateForm {
    pub name: String,
    pub severities: Vec<String>,
    pub sections: Vec<String>,
}

fn project_value(row: &Row, project: &str) -> Value {
    json!({"id":project, "name":row.get::<_, String>(0), "training":row.get::<_, bool>(1)})
}

fn duplicate(error: postgres::Error, message: &str) -> AuthError {
    if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
        invalid(message)
    } else {
        error.into()
    }
}

pub(crate) fn profile_page(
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
    if edit.is_some() && role != "administrator" {
        return Err(AuthError::Forbidden("Недостаточно прав"));
    }
    let project_row = database.query_one(
        "SELECT name, training FROM projects WHERE id = $1::text::uuid",
        &[&project],
    )?;
    let profiles = database.query("SELECT p.id::text, p.name, p.mode, p.platform, p.parallelism,
        (SELECT count(*) FROM project_tasks t WHERE t.assessment_profile_id = p.id AND t.deleted_at IS NULL) AS task_count
        FROM assessment_profiles p WHERE p.project_id = $1::text::uuid ORDER BY lower(p.name), p.id", &[&project])?
        .into_iter().map(|row| json!({"id":row.get::<_, String>(0), "name":row.get::<_, String>(1),
            "mode":row.get::<_, String>(2), "platform":row.get::<_, String>(3),
            "parallelism":row.get::<_, i32>(4), "task_count":row.get::<_, i64>(5)})).collect::<Vec<_>>();
    let selected = edit
        .map(|id| {
            profiles
                .iter()
                .find(|profile| profile["id"] == id)
                .cloned()
                .ok_or(AuthError::NotFound("Профиль оценки не найден."))
        })
        .transpose()?;
    Ok(
        context!(request => views::request(&format!("/projects/{project}/tasks/profiles")), user => user,
        project => project_value(&project_row, project), profiles => profiles, edit => edit,
        draft => draft.or(selected).unwrap_or_else(|| json!({})), can_manage => role == "administrator",
        modes => labels(MODES), form_error => error),
    )
}

pub(crate) fn save_profile(
    user: &Session,
    project: &str,
    profile: Option<&str>,
    form: &ProfileForm,
) -> Result<(), AuthError> {
    let name = form.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(invalid("Введите название профиля."));
    }
    let parallelism = parse_parallelism(&form.parallelism)?;
    if !MODES.iter().any(|(mode, _)| mode == &form.mode)
        || !matches!(form.platform.as_str(), "any" | "windows" | "linux")
    {
        return Err(invalid("Проверьте параметры профиля."));
    }
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    projects::access(&mut transaction, user, project, &["administrator"])?;
    let training: bool = transaction
        .query_one(
            "SELECT training FROM projects WHERE id = $1::text::uuid",
            &[&project],
        )?
        .get(0);
    if training && form.mode != "inventory" {
        return Err(invalid("Для приёма выгрузок выберите рабочий проект."));
    }
    let platform = if form.mode == "inventory" {
        "any"
    } else {
        &form.platform
    };
    let result = if let Some(profile) = profile {
        let changed = transaction.execute(
            "UPDATE assessment_profiles SET name = $1, mode = $2, platform = $3, parallelism = $4
            WHERE project_id = $5::text::uuid AND id = $6::text::uuid",
            &[
                &name,
                &form.mode,
                &platform,
                &parallelism,
                &project,
                &profile,
            ],
        );
        match changed {
            Ok(0) => return Err(AuthError::NotFound("Профиль оценки не найден.")),
            Ok(_) => Ok(()),
            Err(error) => Err(error),
        }
    } else {
        transaction
            .execute(
                "INSERT INTO assessment_profiles(project_id, name, mode, platform, parallelism)
            VALUES ($1::text::uuid, $2, $3, $4, $5)",
                &[&project, &name, &form.mode, &platform, &parallelism],
            )
            .map(|_| ())
    };
    result.map_err(|error| duplicate(error, "В проекте уже есть профиль с таким названием."))?;
    transaction.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_parallelism_accepts_one_thousand_and_rejects_invalid_values() {
        assert_eq!(parse_parallelism("1000").unwrap(), 1000);
        assert_eq!(parse_parallelism(&i32::MAX.to_string()).unwrap(), i32::MAX);
        for value in ["", "0", "-1", "abc", "1.5", "2147483648"] {
            assert!(parse_parallelism(value).is_err(), "принято значение {value:?}");
        }
    }
}

pub(crate) fn report_template_page(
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
    if edit.is_some() && role != "administrator" {
        return Err(AuthError::Forbidden("Недостаточно прав"));
    }
    let project_row = database.query_one(
        "SELECT name, training FROM projects WHERE id = $1::text::uuid",
        &[&project],
    )?;
    let profiles = database
        .query(
            "SELECT id::text, name, severities, sections FROM project_report_templates
        WHERE project_id = $1::text::uuid ORDER BY lower(name), id",
            &[&project],
        )?
        .into_iter()
        .map(|row| {
            json!({"id":row.get::<_, String>(0), "name":row.get::<_, String>(1),
            "severities":row.get::<_, Vec<String>>(2), "sections":row.get::<_, Vec<String>>(3)})
        })
        .collect::<Vec<_>>();
    let selected = edit
        .map(|id| {
            profiles
                .iter()
                .find(|profile| profile["id"] == id)
                .cloned()
                .ok_or(AuthError::NotFound("Шаблон отчёта не найден."))
        })
        .transpose()?;
    Ok(
        context!(request => views::request(&format!("/projects/{project}/tasks/report-templates")), user => user,
        project => project_value(&project_row, project), profiles => profiles, edit => edit,
        can_manage => role == "administrator", error => error,
        draft => draft.or(selected).unwrap_or_else(|| json!({"sections":["nodes", "catalogs"]})),
        sections => labels(SECTIONS), severities => labels(SEVERITIES)),
    )
}

pub(crate) fn save_report_template(
    user: &Session,
    project: &str,
    template: Option<&str>,
    form: &ReportTemplateForm,
) -> Result<(), AuthError> {
    let name = form.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(invalid("Введите название шаблона длиной до 120 символов."));
    }
    if form.sections.is_empty()
        || form
            .severities
            .iter()
            .any(|level| !SEVERITIES.iter().any(|(key, _)| key == level))
        || form
            .sections
            .iter()
            .any(|section| !SECTIONS.iter().any(|(key, _)| key == section))
    {
        return Err(invalid(
            "Проверьте фильтр опасности и выберите хотя бы один раздел отчёта.",
        ));
    }
    let severities = SEVERITIES
        .iter()
        .filter(|(key, _)| form.severities.contains(&(*key).to_owned()))
        .map(|(key, _)| *key)
        .collect::<Vec<_>>();
    let sections = SECTIONS
        .iter()
        .filter(|(key, _)| form.sections.contains(&(*key).to_owned()))
        .map(|(key, _)| *key)
        .collect::<Vec<_>>();
    let mut database = connect_from_environment()?;
    let mut transaction = database.transaction()?;
    projects::access(&mut transaction, user, project, &["administrator"])?;
    let saved = if let Some(template) = template {
        match transaction.query_opt("UPDATE project_report_templates SET name = $1, severities = $2, sections = $3, updated_at = now()
            WHERE project_id = $4::text::uuid AND id = $5::text::uuid RETURNING id::text",
            &[&name, &severities, &sections, &project, &template]) {
            Ok(Some(row)) => Ok(row),
            Ok(None) => return Err(AuthError::NotFound("Шаблон отчёта не найден.")),
            Err(error) => Err(error),
        }
    } else {
        transaction.query_one(
            "INSERT INTO project_report_templates(project_id, name, severities, sections)
            VALUES ($1::text::uuid, $2, $3, $4) RETURNING id::text",
            &[&project, &name, &severities, &sections],
        )
    };
    let saved =
        saved.map_err(|error| duplicate(error, "В проекте уже есть шаблон с таким названием."))?;
    let id: String = saved.get(0);
    transaction.execute(
        "INSERT INTO audit_events(project_id, user_id, event, object_id)
        VALUES ($1::text::uuid, $2::text::uuid, 'report_template_saved', $3::text::uuid)",
        &[&project, &user.id, &id],
    )?;
    transaction.commit()?;
    Ok(())
}
