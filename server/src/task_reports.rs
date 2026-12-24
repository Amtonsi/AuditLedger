use std::{
    fmt::Write as _,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
};

use chrono::{DateTime, SecondsFormat, Utc};
use postgres::Client;
use serde_json::{Value, json};

use crate::{auth::AuthError, server_jobs::Operation};

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn clean_xml(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            '\u{0}'..='\u{8}'
            | '\u{b}'
            | '\u{c}'
            | '\u{e}'..='\u{1f}'
            | '\u{fffe}'
            | '\u{ffff}' => '\u{fffd}',
            other => other,
        })
        .collect()
}

fn escaped(value: &str) -> String {
    clean_xml(value)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn element(output: &mut String, name: &str, value: &str) {
    let _ = write!(output, "<{name}>{}</{name}>", escaped(value));
}

fn text(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Number(value) => value.to_string(),
        Value::Bool(value) => value.to_string(),
        _ => String::new(),
    }
}

fn pipeline_xml(operation: &Operation, result: &Value, finished: DateTime<Utc>) -> Vec<u8> {
    let payload = &operation.payload;
    let title = format!(
        "Сводный отчёт · {}",
        payload
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Снимки из папки")
    );
    let scope = payload
        .get("scope")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            payload
                .get("folder")
                .and_then(Value::as_str)
                .map(|folder| format!("Папка «{folder}»"))
        })
        .unwrap_or_else(|| "Весь проект".into());
    let mut output = format!(
        "<?xml version='1.0' encoding='utf-8'?>\n<auditledger_task_report version=\"1\" id=\"{}\">",
        escaped(&operation.id)
    );
    element(&mut output, "title", &title);
    for (name, value) in [
        ("Запуск", operation.id.clone()),
        (
            "Завершён",
            finished.to_rfc3339_opts(SecondsFormat::Secs, true),
        ),
        ("Область", scope),
    ] {
        let _ = write!(
            output,
            "<field name=\"{}\">{}</field>",
            escaped(name),
            escaped(&value)
        );
    }
    if let Some(catalogs) = result.get("catalogs").and_then(Value::as_object) {
        for (name, revision) in catalogs {
            let _ = write!(
                output,
                "<field name=\"{}\">{}</field>",
                escaped(&format!("Редакция {}", name.to_uppercase())),
                escaped(revision.as_str().unwrap_or(""))
            );
        }
    }
    if let Some(stages) = result.get("stages").and_then(Value::as_object) {
        for (name, count) in stages {
            let _ = write!(
                output,
                "<count stage=\"{}\">{}</count>",
                escaped(name),
                escaped(&text(count))
            );
        }
    } else if let Some(counts) = result.get("counts").and_then(Value::as_object) {
        for (name, count) in counts {
            let _ = write!(
                output,
                "<count stage=\"{}\">{}</count>",
                escaped(name),
                escaped(&text(count))
            );
        }
    }
    for warning in result
        .get("warnings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        element(&mut output, "warning", warning);
    }
    let outcomes = result
        .get("outcomes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for row in outcomes {
        let _ = write!(
            output,
            "<node asset=\"{}\" source=\"{}\" status=\"{}\"",
            escaped(row["asset"].as_str().unwrap_or("")),
            escaped(row["source"].as_str().unwrap_or("")),
            escaped(&text(&row["status"]))
        );
        for key in ["imported", "evaluated"] {
            if let Some(value) = row.get(key).and_then(Value::as_bool) {
                let _ = write!(output, " {key}=\"{value}\"");
            }
        }
        if let Some(origin) = row.get("origin").and_then(Value::as_str) {
            let _ = write!(output, " origin=\"{}\"", escaped(origin));
        }
        output.push('>');
        if let Some(link) = row
            .get("link")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            element(&mut output, "report_link", link);
        }
        if let Some(message) = row
            .get("message")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            element(&mut output, "message", message);
        }
        output.push_str("</node>");
    }
    if let Some(states) = result
        .get("node_states")
        .and_then(Value::as_object)
        .filter(|_| outcomes_empty(result))
    {
        for (asset, status) in states {
            let _ = write!(
                output,
                "<node asset=\"{}\" status=\"{}\"/>",
                escaped(asset),
                escaped(&text(status))
            );
        }
    }
    output.push_str("</auditledger_task_report>\n");
    output.into_bytes()
}

fn outcomes_empty(result: &Value) -> bool {
    result
        .get("outcomes")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty)
}

pub(crate) fn html_document(
    title: &str,
    fields: &[(String, String)],
    warnings: &[String],
    tables: &[(&str, &[&str], Vec<Vec<String>>)],
) -> Vec<u8> {
    let mut output = format!(
        "<!doctype html><html lang=\"ru\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{}</title>",
        escaped(title)
    );
    output.push_str("<style>*{box-sizing:border-box}body{margin:0;color:#25272a;background:#f5f3ed;font:16px/1.5 system-ui,sans-serif}main{max-width:76rem;margin:auto;padding:1.5rem 1rem}h1{margin-top:0;padding:1.1rem;background:#292c30;color:#fff;border-bottom:4px solid #f4cb35;font-size:clamp(1.5rem,4vw,2.5rem);overflow-wrap:anywhere}dl{display:grid;grid-template-columns:minmax(9rem,1fr) minmax(0,3fr);gap:.3rem 1rem;padding:1rem;border:1px solid #d5d1c7;background:#fff}dt{color:#62666b}dd{margin:0;overflow-wrap:anywhere}table{width:100%;border-collapse:collapse;table-layout:fixed;background:#fff}th,td{text-align:left;vertical-align:top;padding:.65rem;overflow-wrap:anywhere}thead{background:#292c30;color:#fff}tbody tr:nth-child(even){background:#efede6}@media(max-width:32rem){dl{grid-template-columns:1fr}dd{margin-bottom:.4rem}table{display:block;overflow-x:auto}}</style>");
    let _ = write!(output, "<main><h1>{}</h1><dl>", escaped(title));
    for (name, value) in fields {
        let _ = write!(
            output,
            "<dt>{}</dt><dd>{}</dd>",
            escaped(name),
            escaped(value)
        );
    }
    output.push_str("</dl>");
    if !warnings.is_empty() {
        output.push_str("<h2>Предупреждения</h2><ul>");
        for warning in warnings {
            let _ = write!(output, "<li>{}</li>", escaped(warning));
        }
        output.push_str("</ul>");
    }
    for (heading, headers, rows) in tables {
        let _ = write!(output, "<h2>{}</h2>", escaped(heading));
        if rows.is_empty() {
            output.push_str("<p>Нет данных для выбранного отчёта.</p>");
            continue;
        }
        output.push_str("<table><thead><tr>");
        for header in *headers {
            let _ = write!(output, "<th scope=\"col\">{}</th>", escaped(header));
        }
        output.push_str("</tr></thead><tbody>");
        for row in rows {
            output.push_str("<tr>");
            for value in row {
                let _ = write!(output, "<td>{}</td>", escaped(value));
            }
            output.push_str("</tr>");
        }
        output.push_str("</tbody></table>");
    }
    output.push_str("</main></html>");
    output.into_bytes()
}

fn pipeline_parts(
    operation: &Operation,
    result: &Value,
    finished: DateTime<Utc>,
) -> (String, Vec<(String, String)>, Vec<String>, Vec<Vec<String>>) {
    let payload = &operation.payload;
    let title = format!(
        "Сводный отчёт · {}",
        payload
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Снимки из папки")
    );
    let scope = payload
        .get("scope")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            payload
                .get("folder")
                .and_then(Value::as_str)
                .map(|folder| format!("Папка «{folder}»"))
        })
        .unwrap_or_else(|| "Весь проект".into());
    let mut fields = vec![
        ("Запуск".into(), operation.id.clone()),
        (
            "Завершён".into(),
            finished.to_rfc3339_opts(SecondsFormat::Secs, true),
        ),
        ("Область".into(), scope),
    ];
    if let Some(catalogs) = result.get("catalogs").and_then(Value::as_object) {
        fields.extend(
            catalogs.iter().map(|(name, revision)| {
                (format!("Редакция {}", name.to_uppercase()), text(revision))
            }),
        );
    }
    if let Some(stages) = result.get("stages").and_then(Value::as_object) {
        fields.extend(
            stages
                .iter()
                .map(|(name, count)| (name.clone(), text(count))),
        );
    } else if let Some(counts) = result.get("counts").and_then(Value::as_object) {
        fields.extend(
            counts
                .iter()
                .map(|(name, count)| (name.clone(), text(count))),
        );
    }
    let warnings = result
        .get("warnings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let mut rows = result
        .get("outcomes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|row| {
            vec![
                row["asset"].as_str().unwrap_or("").into(),
                row["source"].as_str().unwrap_or("").into(),
                if row.get("evaluated").and_then(Value::as_bool) == Some(true) {
                    "Оценено сервером".into()
                } else if row
                    .get("link")
                    .and_then(Value::as_str)
                    .is_some_and(|link| !link.is_empty())
                {
                    "Отчёт принят".into()
                } else {
                    "Отчёт не получен".into()
                },
                row["message"].as_str().unwrap_or("").into(),
            ]
        })
        .collect::<Vec<_>>();
    if rows.is_empty() {
        rows = result
            .get("node_states")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(asset, status)| vec![asset.clone(), String::new(), text(status), String::new()])
            .collect();
    }
    (title, fields, warnings, rows)
}

fn pipeline_html(operation: &Operation, result: &Value, finished: DateTime<Utc>) -> Vec<u8> {
    let (title, fields, warnings, rows) = pipeline_parts(operation, result, finished);
    html_document(
        &title,
        &fields,
        &warnings,
        &[(
            "Результаты по узлам",
            &["Узел", "Источник", "Результат", "Подробности"],
            rows,
        )],
    )
}

fn pipeline_pdf(
    operation: &Operation,
    result: &Value,
    finished: DateTime<Utc>,
) -> Result<Vec<u8>, AuthError> {
    let (title, fields, warnings, rows) = pipeline_parts(operation, result, finished);
    let mut lines = fields
        .into_iter()
        .map(|(name, value)| format!("{name} · {value}"))
        .collect::<Vec<_>>();
    if !warnings.is_empty() {
        lines.push("Предупреждения".into());
        lines.extend(warnings);
    }
    lines.push("Результаты по узлам".into());
    lines.extend(rows.into_iter().map(|row| {
        row.into_iter()
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>()
            .join(" · ")
    }));
    crate::oval_export::render_text_pdf(&title, &lines)
}

pub(crate) fn render(
    database: &mut Client,
    operation: &Operation,
    result: &Value,
    format: &str,
    finished: DateTime<Utc>,
) -> Result<Vec<u8>, AuthError> {
    if result.get("managed_inventory").is_some() {
        return crate::managed_run_report::render(database, operation, result, format, finished);
    }
    match format {
        "xml" => Ok(pipeline_xml(operation, result, finished)),
        "html" => Ok(pipeline_html(operation, result, finished)),
        "pdf" => pipeline_pdf(operation, result, finished),
        _ => Err(invalid("Выберите формат PDF, HTML или XML.")),
    }
}

#[cfg(windows)]
fn reparse_point(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .map(|metadata| metadata.file_attributes() & 0x400 != 0)
        .unwrap_or(true)
}

#[cfg(not(windows))]
fn reparse_point(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(true)
}

pub(crate) fn export_destination(name: &str) -> Result<PathBuf, AuthError> {
    if name.is_empty()
        || name.chars().count() > 80
        || name.ends_with(['.', ' '])
        || !name.chars().all(|character| {
            character.is_alphanumeric() || matches!(character, '_' | '-' | ' ' | '.')
        })
        || !name
            .chars()
            .next()
            .is_some_and(|character| character.is_alphanumeric() || matches!(character, '_' | '-'))
    {
        return Err(invalid(
            "Укажите имя существующей подпапки каталога отчётов.",
        ));
    }
    let root = std::env::var_os("AUDIT_REPORT_EXPORT_ROOT")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute() && path.is_dir())
        .ok_or_else(|| {
            invalid("Администратор сервера должен настроить AUDIT_REPORT_EXPORT_ROOT.")
        })?;
    let target = root.join(name);
    if reparse_point(&target) || !target.is_dir() {
        return Err(invalid(
            "Подпапка отчётов должна быть обычным каталогом в настроенном корне.",
        ));
    }
    let resolved = target
        .canonicalize()
        .map_err(|_| invalid("Каталог отчётов недоступен."))?;
    let root = root
        .canonicalize()
        .map_err(|_| invalid("Каталог отчётов недоступен."))?;
    if resolved.parent() != Some(root.as_path()) {
        return Err(invalid(
            "Подпапка отчётов должна быть обычным каталогом в настроенном корне.",
        ));
    }
    Ok(resolved)
}

pub(crate) fn save(
    database: &mut Client,
    operation: &Operation,
    result: &Value,
    directory: &str,
    format: &str,
    finished: DateTime<Utc>,
) -> Result<Value, AuthError> {
    let data = render(database, operation, result, format, finished)?;
    let name = format!("auditledger-task-{}.{format}", operation.id);
    let exported = crate::protected_files::prepare_export(
        data,
        match format {
            "xml" => "application/xml",
            "html" => "text/html",
            _ => "application/pdf",
        },
        &name,
        false,
    )?;
    let data = exported.data;
    let name = exported.name;
    let destination = export_destination(directory)?;
    let final_path = destination.join(&name);
    let mut temporary = None;
    for attempt in 0..32 {
        let candidate = destination.join(format!(".report-{}-{attempt}.tmp", operation.id));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                temporary = Some((candidate, file));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(invalid("Каталог отчётов недоступен.")),
        }
    }
    let (temporary, mut file) = temporary.ok_or_else(|| invalid("Каталог отчётов недоступен."))?;
    let written: Result<(), AuthError> = (|| {
        file.write_all(&data)
            .and_then(|()| file.sync_all())
            .map_err(|_| invalid("Каталог отчётов недоступен."))?;
        drop(file);
        #[cfg(windows)]
        std::fs::rename(&temporary, &final_path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists || final_path.exists() {
                invalid("Файл этого запуска уже существует в каталоге отчётов.")
            } else {
                invalid("Каталог отчётов недоступен.")
            }
        })?;
        #[cfg(not(windows))]
        std::fs::hard_link(&temporary, &final_path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                invalid("Файл этого запуска уже существует в каталоге отчётов.")
            } else {
                invalid("Каталог отчётов недоступен.")
            }
        })?;
        Ok(())
    })();
    let _ = std::fs::remove_file(&temporary);
    written?;
    let mut saved = json!({"status":"saved", "directory":directory, "file":name});
    if let Some(template) = operation
        .payload
        .get("report_template")
        .and_then(|template| template.get("name"))
    {
        saved["template"] = template.clone();
    }
    Ok(saved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn automatic_export_encrypts_the_report_before_atomic_publication() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let operation = Operation {
            id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaae".into(),
            kind: "task".into(),
            project_id: Some("11111111-1111-1111-1111-111111111111".into()),
            task_id: None,
            requested_by: "22222222-2222-2222-2222-222222222222".into(),
            payload: json!({"name":"Encrypted QA"}),
            status: "completed".into(),
            worker_slot: None,
        };
        let root = std::env::temp_dir().join(format!(
            "auditledger-encrypted-export-{}",
            std::process::id()
        ));
        let destination = root.join("scheduled");
        std::fs::create_dir_all(&destination).unwrap();
        let recipients = root.join("recipients.txt");
        std::fs::write(&recipients, format!("age1{}\n", "q".repeat(58))).unwrap();
        let age = root.join("age.cmd");
        std::fs::write(&age, "@echo off\r\npowershell -NoProfile -NonInteractive -Command \"$value=[Console]::In.ReadToEnd();[Console]::Out.Write('age-encryption.org/v1'+[char]10+$value)\"\r\n").unwrap();
        // Интеграционные тесты PostgreSQL выполняются последовательно; восстанавливаем конфигурацию до проверок, которые могут завершиться ошибкой.
        unsafe {
            std::env::set_var("AUDIT_REPORT_EXPORT_ROOT", &root);
            std::env::set_var("AUDIT_EXPORT_RECIPIENTS_FILE", &recipients);
            std::env::set_var("AUDIT_AGE_BINARY", &age);
        }
        let saved = save(
            &mut database,
            &operation,
            &json!({"counts":{}}),
            "scheduled",
            "xml",
            Utc::now(),
        );
        unsafe {
            std::env::remove_var("AUDIT_REPORT_EXPORT_ROOT");
            std::env::remove_var("AUDIT_EXPORT_RECIPIENTS_FILE");
            std::env::remove_var("AUDIT_AGE_BINARY");
        }
        let saved = saved.unwrap();
        let name = format!("auditledger-task-{}.xml.age", operation.id);
        assert_eq!(saved["file"], json!(name));
        let content = std::fs::read(destination.join(name)).unwrap();
        assert!(content.starts_with(b"age-encryption.org/v1\n"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn pipeline_reports_render_escaped_html_xml_and_unicode_pdf() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let operation = Operation {
            id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".into(),
            kind: "task".into(),
            project_id: Some("11111111-1111-1111-1111-111111111111".into()),
            task_id: None,
            requested_by: "22222222-2222-2222-2222-222222222222".into(),
            payload: json!({"name":"Отчёт <script>alert(1)</script>", "scope":"192.0.2.0/24"}),
            status: "completed".into(),
            worker_slot: None,
        };
        let result = json!({"counts":{"ready":1}, "outcomes":[{"asset":"192.0.2.8", "source":"fixture",
            "status":200, "message":"<b>не HTML</b>", "link":""}], "warnings":["Предупреждение"]});
        let html = String::from_utf8(
            render(&mut database, &operation, &result, "html", Utc::now()).unwrap(),
        )
        .unwrap();
        assert!(
            html.contains("Отчёт &lt;script&gt;alert(1)&lt;/script&gt;"),
            "{html}"
        );
        assert!(html.contains("&lt;b&gt;не HTML&lt;/b&gt;"), "{html}");
        assert!(!html.contains("<script>alert(1)</script>"), "{html}");
        let xml = String::from_utf8(
            render(&mut database, &operation, &result, "xml", Utc::now()).unwrap(),
        )
        .unwrap();
        assert!(xml.contains("auditledger_task_report"), "{xml}");
        assert!(xml.contains("192.0.2.8"), "{xml}");
        let pdf = render(&mut database, &operation, &result, "pdf", Utc::now()).unwrap();
        assert!(pdf.starts_with(b"%PDF-"));
        assert!(pdf.len() > 500);
    }
}
