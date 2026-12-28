use std::sync::OnceLock;

use minijinja::{
    Environment, Error, ErrorKind, context,
    value::{Kwargs, Value, from_args},
};

static TEMPLATES: OnceLock<Result<Environment<'static>, String>> = OnceLock::new();

pub(crate) fn smoke() -> Result<usize, String> {
    let environment =
        environment().map_err(|error| format!("Template validation failed: {error}"))?;
    let names = environment
        .templates()
        .map(|(name, _)| name.to_owned())
        .collect::<Vec<_>>();
    for name in &names {
        environment
            .get_template(name)
            .map_err(|error| format!("Template {name} failed: {error}"))?;
    }
    Ok(names.len())
}

fn environment() -> Result<Environment<'static>, Error> {
    let mut env = Environment::new();
    env.add_function("url_for", static_url);
    env.add_function("url", template_url);
    env.add_function("node_html", node_html);
    env.add_function("source_url", crate::managed_audit_report::source_url);
    env.add_function("source_codes", crate::managed_audit_report::source_codes);
    env.add_function("source_counts", crate::managed_audit_report::source_counts);
    env.add_function(
        "assignment_label",
        crate::managed_audit_report::assignment_label,
    );
    env.add_function(
        "process_labels",
        crate::managed_audit_report::process_labels,
    );
    env.add_function("card_heading", crate::managed_audit_report::card_heading);
    env.add_function(
        "report_remediation",
        crate::managed_audit_report::report_remediation,
    );
    env.add_function(
        "affected_range_labels",
        crate::managed_audit_report::affected_range_labels,
    );
    env.add_function(
        "version_evidence_labels",
        crate::managed_audit_report::version_evidence_labels,
    );
    env.add_function(
        "review_criteria",
        crate::managed_audit_report::review_criteria,
    );
    env.add_function("anchor", crate::managed_audit_report::anchor);
    env.add_function(
        "assessment_for",
        crate::managed_audit_report::assessment_for,
    );
    env.add_function("source_for", |reference: &str| {
        if reference.starts_with("CVE-") {
            "cve".to_owned()
        } else {
            reference.get(..3).unwrap_or(reference).to_lowercase()
        }
    });
    env.add_function(
        "report_encryption_required",
        crate::protected_files::required,
    );
    env.add_function(
        "report_encryption_available",
        crate::protected_files::available,
    );
    env.add_filter("truncate", truncate_text);
    env.add_filter("tojson", template_tojson);
    env.add_filter("urlencode", |value: &str| percent_encode(value));
    env.set_unknown_method_callback(|_, value, name, args| {
        if name == "get" {
            let (key, default): (Value, Option<Value>) = from_args(args)?;
            let found = value.get_item(&key)?;
            return Ok(if found.is_undefined() {
                default.unwrap_or_else(|| Value::from(()))
            } else {
                found
            });
        }
        if matches!(name, "items" | "values") {
            let (): () = from_args(args)?;
            let mut entries = Vec::new();
            for key in value.try_iter()? {
                if name == "items" {
                    entries.push(Value::from_iter([key.clone(), value.get_item(&key)?]));
                } else {
                    entries.push(value.get_item(&key)?);
                }
            }
            return Ok(Value::from_iter(entries));
        }
        if let Some(value) = value.as_str() {
            match name {
                "startswith" => {
                    let (prefix,): (&str,) = from_args(args)?;
                    return Ok(Value::from(value.starts_with(prefix)));
                }
                "split" => {
                    let (separator,): (&str,) = from_args(args)?;
                    if separator.is_empty() {
                        return Err(Error::new(
                            ErrorKind::InvalidOperation,
                            "Разделитель строки не может быть пустым",
                        ));
                    }
                    return Ok(Value::from_iter(value.split(separator).map(Value::from)));
                }
                "isoformat" => {
                    let seconds = if args.is_empty() {
                        false
                    } else {
                        let (kwargs,): (Kwargs,) = from_args(args)?;
                        let timespec: &str = kwargs.get("timespec")?;
                        kwargs.assert_all_used()?;
                        timespec == "seconds"
                    };
                    return Ok(Value::from(isoformat(value, seconds)));
                }
                "strftime" => {
                    let (format,): (&str,) = from_args(args)?;
                    if format == "%d.%m.%Y" {
                        if let (Some(year), Some(month), Some(day)) =
                            (value.get(..4), value.get(5..7), value.get(8..10))
                        {
                            return Ok(Value::from(format!("{day}.{month}.{year}")));
                        }
                    }
                    if format == "%d.%m.%Y %H:%M" {
                        if let (Some(year), Some(month), Some(day), Some(time)) = (
                            value.get(..4),
                            value.get(5..7),
                            value.get(8..10),
                            value.get(11..16),
                        ) {
                            return Ok(Value::from(format!("{day}.{month}.{year} {time}")));
                        }
                    }
                    if matches!(
                        format,
                        "%d.%m.%Y %H:%M %Z"
                            | "%d.%m.%Y %H:%M %z"
                            | "%d.%m.%Y %H:%M:%S"
                            | "%d.%m.%Y %H:%M:%S %Z"
                    ) {
                        let iso = isoformat(value, true);
                        let with_seconds = format.contains("%S");
                        let end = if with_seconds { 19 } else { 16 };
                        if let (Some(year), Some(month), Some(day), Some(time)) =
                            (iso.get(..4), iso.get(5..7), iso.get(8..10), iso.get(11..end))
                        {
                            let offset = iso.get(19..).unwrap_or_default();
                            let zone = match (format.ends_with("%Z"), format.ends_with("%z"), offset) {
                                (_, _, "") | (false, false, _) => String::new(),
                                (true, _, "Z" | "+00:00") => " UTC".into(),
                                (true, _, _) => format!(" UTC{offset}"),
                                (_, true, "Z") => " +0000".into(),
                                (_, true, _) => format!(" {}", offset.replace(':', "")),
                            };
                            return Ok(Value::from(format!(
                                "{day}.{month}.{year} {time}{zone}"
                            )));
                        }
                    }
                }
                _ => {}
            }
        }
        Err(Error::from(ErrorKind::UnknownMethod))
    });
    env.add_template(
        "base.html",
        include_str!("../../auditledger/templates/base.html"),
    )?;
    env.add_template(
        "login.html",
        include_str!("../../auditledger/templates/login.html"),
    )?;
    env.add_template(
        "_supernova.html",
        include_str!("../../auditledger/templates/_supernova.html"),
    )?;
    env.add_template(
        "_sentinel.html",
        include_str!("../../auditledger/templates/_sentinel.html"),
    )?;
    env.add_template(
        "_topology_diagram.html",
        include_str!("../../auditledger/templates/_topology_diagram.html"),
    )?;
    env.add_template(
        "workspace.html",
        include_str!("../../auditledger/templates/workspace.html"),
    )?;
    env.add_template(
        "home.html",
        include_str!("../../auditledger/templates/home.html"),
    )?;
    env.add_template(
        "account.html",
        include_str!("../../auditledger/templates/account.html"),
    )?;
    env.add_template(
        "mfa.html",
        include_str!("../../auditledger/templates/mfa.html"),
    )?;
    env.add_template(
        "project.html",
        include_str!("../../auditledger/templates/project.html"),
    )?;
    env.add_template(
        "run.html",
        include_str!("../../auditledger/templates/run.html"),
    )?;
    env.add_template(
        "tasks.html",
        include_str!("../../auditledger/templates/tasks.html"),
    )?;
    env.add_template(
        "_answer_quality.html",
        include_str!("../../auditledger/templates/_answer_quality.html"),
    )?;
    env.add_template(
        "task_compare.html",
        include_str!("../../auditledger/templates/task_compare.html"),
    )?;
    env.add_template(
        "task_compare_export.html",
        include_str!("../../auditledger/templates/task_compare_export.html"),
    )?;
    env.add_template(
        "assessment_profiles.html",
        include_str!("../../auditledger/templates/assessment_profiles.html"),
    )?;
    env.add_template(
        "report_templates.html",
        include_str!("../../auditledger/templates/report_templates.html"),
    )?;
    env.add_template(
        "siem_templates.html",
        include_str!("../../auditledger/templates/siem_templates.html"),
    )?;
    env.add_template(
        "consolidation.html",
        include_str!("../../auditledger/templates/consolidation.html"),
    )?;
    env.add_template(
        "settings.html",
        include_str!("../../auditledger/templates/settings.html"),
    )?;
    env.add_template(
        "storage.html",
        include_str!("../../auditledger/templates/storage.html"),
    )?;
    env.add_template(
        "server_users.html",
        include_str!("../../auditledger/templates/server_users.html"),
    )?;
    env.add_template(
        "server_security.html",
        include_str!("../../auditledger/templates/server_security.html"),
    )?;
    env.add_template(
        "catalog_base.html",
        include_str!("../../auditledger/templates/catalog_base.html"),
    )?;
    env.add_template(
        "catalog.html",
        include_str!("../../auditledger/templates/catalog.html"),
    )?;
    env.add_template(
        "catalog_record.html",
        include_str!("../../auditledger/templates/catalog_record.html"),
    )?;
    env.add_template(
        "catalog_compare.html",
        include_str!("../../auditledger/templates/catalog_compare.html"),
    )?;
    env.add_template(
        "remediation.html",
        include_str!("../../auditledger/templates/remediation.html"),
    )?;
    env.add_template(
        "network.html",
        include_str!("../../auditledger/templates/network.html"),
    )?;
    env.add_template(
        "network_monitor.html",
        include_str!("../../auditledger/templates/network_monitor.html"),
    )?;
    env.add_template(
        "topology.html",
        include_str!("../../auditledger/templates/topology.html"),
    )?;
    env.add_template(
        "network_analysis.html",
        include_str!("../../auditledger/templates/network_analysis.html"),
    )?;
    env.add_template(
        "segmentation.html",
        include_str!("../../auditledger/templates/segmentation.html"),
    )?;
    env.add_template(
        "network_coverage.html",
        include_str!("../../auditledger/templates/network_coverage.html"),
    )?;
    env.add_template(
        "_oval_test_evidence.html",
        include_str!("../../auditledger/templates/_oval_test_evidence.html"),
    )?;
    env.add_template(
        "node_reports.html",
        include_str!("../../auditledger/templates/node_reports.html"),
    )?;
    env.add_template(
        "node_reports_compare.html",
        include_str!("../../auditledger/templates/node_reports_compare.html"),
    )?;
    env.add_template(
        "applicability.html",
        include_str!("../../auditledger/templates/applicability.html"),
    )?;
    env.add_template(
        "collector_evidence.html",
        include_str!("../../auditledger/templates/collector_evidence.html"),
    )?;
    env.add_template(
        "_report_theme.html",
        include_str!("../../auditledger/templates/_report_theme.html"),
    )?;
    env.add_template(
        "_snapshot_oval.html",
        include_str!("../../auditledger/templates/_snapshot_oval.html"),
    )?;
    env.add_template(
        "managed_audit_export.html",
        include_str!("../../auditledger/templates/managed_audit_export.html"),
    )?;
    env.add_template(
        "managed_run_export.html",
        include_str!("../../auditledger/templates/managed_run_export.html"),
    )?;
    env.add_template(
        "node_report_export.html",
        include_str!("../../auditledger/templates/node_report_export.html"),
    )?;
    env.add_template(
        "endpoint_agents.html",
        include_str!("../../auditledger/templates/endpoint_agents.html"),
    )?;
    env.add_template(
        "managed_inventory.html",
        include_str!("../../auditledger/templates/managed_inventory.html"),
    )?;
    env.add_template(
        "snapshot_folder.html",
        include_str!("../../auditledger/templates/snapshot_folder.html"),
    )?;
    env.add_global("labels", Value::from_serialize(serde_json::json!({
        "queued": "В очереди", "running": "Выполняется", "cancel_requested": "Отменяется",
        "cancelled": "Отменено", "completed": "Завершено", "partial": "Неполное", "failed": "Сбой",
        "detected": "Обнаружено", "not_detected": "Не обнаружено", "not_applicable": "Неприменимо",
        "unknown": "Нет данных", "error": "Ошибка", "skipped": "Пропущено",
        "condition_met": "Условие найдено", "condition_not_met": "Условие отсутствует",
        "platform_mismatch": "Другая платформа", "missing_fact": "Факт отсутствует в снимке",
        "fact_unavailable": "Источник факта недоступен", "fact_denied": "Отказ в доступе",
        "collection_error": "Ошибка сбора", "rule_disabled": "Правило отключено",
    })));
    Ok(env)
}

pub(crate) fn isoformat(value: &str, seconds: bool) -> String {
    let value = value.replacen(' ', "T", 1);
    let offset_at = value
        .char_indices()
        .skip(11)
        .find_map(|(index, character)| matches!(character, '+' | '-' | 'Z').then_some(index));
    let (mut local, offset) = match offset_at {
        Some(index) => (&value[..index], &value[index..]),
        None => (value.as_str(), ""),
    };
    if seconds {
        local = local.split('.').next().unwrap_or(local);
    }
    let offset = match offset.as_bytes() {
        [b'+' | b'-', b'0'..=b'9', b'0'..=b'9'] => format!("{offset}:00"),
        [b'+' | b'-', b'0'..=b'9', b'0'..=b'9', b'0'..=b'9', b'0'..=b'9'] => {
            format!("{}:{}", &offset[..3], &offset[3..])
        }
        _ => offset.to_owned(),
    };
    format!("{local}{offset}")
}

fn node_html(snapshot: Value) -> Result<String, Error> {
    let snapshot = serde_json::to_value(snapshot).map_err(|error| {
        Error::new(ErrorKind::InvalidOperation, "Некорректный снимок узла").with_source(error)
    })?;
    let html = crate::managed_audit_report::render_html(&snapshot).map_err(|_| {
        Error::new(
            ErrorKind::InvalidOperation,
            "Не удалось отрисовать отчёт узла",
        )
    })?;
    String::from_utf8(html).map_err(|error| {
        Error::new(ErrorKind::InvalidOperation, "Отчёт узла не является UTF-8").with_source(error)
    })
}

fn template_tojson(value: &Value, kwargs: Kwargs) -> Result<String, Error> {
    let indent: Option<usize> = kwargs.get("indent")?;
    kwargs.assert_all_used()?;
    if indent.is_some() {
        serde_json::to_string_pretty(value)
    } else {
        serde_json::to_string(value)
    }
    .map_err(|error| {
        Error::new(ErrorKind::InvalidOperation, "Не удалось сериализовать JSON").with_source(error)
    })
}

fn truncate_text(value: &str, length: usize, killwords: Option<bool>, end: Option<&str>) -> String {
    if value.chars().count() <= length {
        return value.to_owned();
    }
    let end = end.unwrap_or("...");
    let keep = length.saturating_sub(end.chars().count());
    let mut cut = value.chars().take(keep).collect::<String>();
    if !killwords.unwrap_or(false) {
        if let Some(space) = cut.rfind(char::is_whitespace) {
            cut.truncate(space);
        }
    }
    format!("{cut}{end}")
}

fn template_url(path: &str, kwargs: Kwargs) -> Result<String, Error> {
    if !path.starts_with('/') || path.contains(['\r', '\n', '\0']) {
        return Err(Error::new(
            ErrorKind::InvalidOperation,
            "Invalid template URL",
        ));
    }
    let mut query = Vec::new();
    for key in kwargs.args() {
        let value: Value = kwargs.peek(key)?;
        if value.is_none() || value.is_undefined() {
            continue;
        }
        let value = value.to_string();
        if value.is_empty() {
            continue;
        }
        query.push(format!(
            "{}={}",
            percent_encode(key),
            percent_encode(&value)
        ));
    }
    Ok(if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", query.join("&"))
    })
}

pub(crate) fn percent_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn static_url(endpoint: &str, kwargs: Kwargs) -> Result<String, Error> {
    let path: &str = kwargs.get("path")?;
    kwargs.assert_all_used()?;
    if endpoint != "static"
        || !path.starts_with('/')
        || !path[1..].split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
    {
        return Err(Error::new(
            ErrorKind::InvalidOperation,
            "Invalid static template URL",
        ));
    }
    Ok(format!("/static{path}"))
}

pub(crate) fn login(message: Option<&str>) -> Result<String, String> {
    render(
        "login.html",
        context!(message => message, user => false, assembly => false),
    )
}

pub(crate) fn render(page: &str, fields: Value) -> Result<String, String> {
    let env = TEMPLATES
        .get_or_init(|| environment().map_err(|error| error.to_string()))
        .as_ref()
        .map_err(Clone::clone)?;
    env.get_template(page)
        .map_err(|error| error.to_string())?
        .render(fields)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_snapshot_oval_coverage_and_missing_facts_warning_without_raw_registry_data() {
        let summary = serde_json::json!({
            "available":47, "incomplete":4, "missing":2, "diagnostics":{
                "confirmed_absent":28, "not_applicable":1, "error":3, "not_collected":1,
                "partial":0, "mentions_absence":2, "mentions_error":1, "gaps":{"registry":4, "file":2}
            }
        });
        let selected = serde_json::json!({
            "id": "s1", "platform": "windows", "transport":"agent", "address":"192.0.2.33",
            "hostname":"example", "captured_at":"2026-01-01T00:00:00Z", "report": {
                "platform":"windows", "os":"Windows", "facts_captured_at":"2025-12-01T00:00:00Z",
                "registry_facts_inherited":true, "registry_facts_at":"2025-11-30T00:00:00Z",
                "registry_facts":{"EXAMPLE":["DO_NOT_RENDER_RAW_REGISTRY_VALUES"]},
                "warnings":["windows_oval_incomplete", "windows_oval_unavailable"],
                "windows_oval":{"counts":{"true":3, "unknown":5, "not evaluated":1, "non_vulnerability":3},
                    "total":12, "policy_results":[{"class":"patch", "result":"true"}],
                    "evaluation":{"mode":"windows-recorded","evaluated_at":"2026-01-01T00:00:00Z",
                        "registry_views":[{"windows_view":"64_bit","present":12,"absent":31,"unavailable":6},
                                          {"windows_view":"32_bit","present":7,"absent":36,"unavailable":0}],
                        "parts":[{"profile":"fixture-profile","rules_sha256":"e".repeat(64),"reassigned_instances":22,
                                  "coverage":summary}]}}
            }});
        let mut export = crate::managed_audit_report::rich_snapshot();
        for field in ["registry_facts", "registry_facts_inherited", "registry_facts_at", "warnings", "windows_oval"] {
            export["report"][field] = selected["report"][field].clone();
        }
        let downloaded = String::from_utf8(crate::managed_audit_report::render_html(&export).unwrap()).unwrap();
        let page = render("managed_inventory.html", context!(
            request => serde_json::json!({"url":{"path":"/projects/p/network/managed-inventory"}}),
            project => serde_json::json!({"id":"p"}), user => false, rows => Vec::<Value>::new(),
            selected => selected, can_reassess => false, can_manage_agents => false,
            reassessments => Vec::<Value>::new(),
            snapshot_filter_error => Value::from(()), snapshot_query => "", snapshot_subnet => "",
            snapshot_sort => "recent", snapshot_filters => "", snapshot_history => false,
            snapshot_view_filters => "history=1", next_page => Value::from(()),
            audit_coverage_rows => Vec::<Value>::new()
        )).unwrap();
        assert!(page.contains("download?format=json") && page.contains("Скачать JSON"));
        assert!(page.contains("download?format=html") && page.contains("Скачать HTML"));
        assert!(page.contains("download?format=pdf") && page.contains("Скачать PDF"));
        for label in ["Windows OVAL · данные снимка", "Другие классы OVAL · 3",
                      "исправления и конфигурация · 1", "fixture-profile", "Доступно 47", "неполных 4", "нет в снимке 2",
                      "расчёт Windows OVAL", "недостаточно данных", "2025-11-30T00:00:00Z",
                      "Реестр · 4", "Файлы · 2", "Подтверждено отсутствие 28",
                      "на отсутствующий объект · 2", "на другой объект с ошибкой · 1",
                      "Ошибки сбора 3", "не собрано 1", "частичные данные 0",
                      "64 бита", "32 бита", "найдено 12", "подтверждено отсутствие 36",
                      "недоступно или противоречиво 6", "с новым номером · 22", &"e".repeat(64)] {
            assert!(page.contains(label), "missing {label} in inventory");
            assert!(downloaded.contains(label), "missing {label} in HTML export");
        }
        assert!(!page.contains("DO_NOT_RENDER_RAW_REGISTRY_VALUES"));
        assert!(!downloaded.contains("DO_NOT_RENDER_RAW_REGISTRY_VALUES"));
    }

    #[test]
    fn renders_node_report_and_comparison_templates() {
        let selected = serde_json::json!({"id":"r1", "asset":"192.0.2.10", "platform":"windows", "source_name":"QA",
            "source_key":"upload", "input_sha256":"a", "created_at":"2026-12-13T00:00:00+00:00", "collector_evidence":null,
            "report":{"os":"Windows 11", "results":[], "policy_results":[], "counts":{"unknown":1,"true":1}, "total":2}});
        let rendered = render("node_reports.html", context!(request => serde_json::json!({"url":{"path":"/projects/p/network/node-reports"}}),
            project => Value::from(()), project_id => "p", user => false, asset => "", scope => "", can_write => false,
            sources => Vec::<Value>::new(), source_warnings => Vec::<String>::new(), reports => Vec::<Value>::new(),
            managed_reports => serde_json::json!([{"id":"current","address":"192.0.2.11","platform":"windows",
                "captured_at":"2026-12-13T00:00:00+00:00","facts_at_iso":"2026-12-12T23:59:59.999999999Z"}]),
            rows => serde_json::json!([
                {"id":"oval:fixture:def:1","version":"3","result":"true","instance":"2",
                 "source_profile":"alpha","source_instance":"7","references":[],"tests":[
                    {"id":"oval:fixture:tst:1","result":"true","reason":"comparison",
                     "items":{"existing":1,"absent":1,"check":"all","check_existence":"at_least_one_exists"}},
                    {"id":"oval:fixture:tst:2","result":"false","reason":"collection"}
                ]},
                {"id":"oval:fixture:def:2","version":"1","result":"unknown","instance":"1","references":[],"tests":[
                    {"id":"oval:fixture:tst:3","result":"unknown","reason":"comparison"},
                    {"id":"oval:fixture:tst:4","result":"unknown","reason":"object_missing"}
                ]}
            ]), pages => 0, page_number => 1,
            selected => selected, baselines => Vec::<Value>::new(), message => "", batch => Vec::<Value>::new(),
            coverage_preview => Value::from(()), targeted_groups => Vec::<Value>::new(),
            result_labels => crate::reports::result_labels(), evaluation_reasons => crate::reports::evaluation_reasons())).unwrap();
        assert!(rendered.contains("Почему данных может не хватить"));
        assert!(rendered.contains("Версия 3 · текущий экземпляр 2"));
        assert!(rendered.contains("Профиль alpha · исходный экземпляр 7"));
        assert!(rendered.contains("12.12.2026 23:59:59.999999999 UTC"));
        assert!(rendered.contains("Отсутствие объекта на узле не подтверждено."));
        assert_eq!(rendered.matches("Для сравнения не хватило данных.").count(), 1);
        assert!(rendered.contains("OVAL Results для 192.0.2.10"));
        assert_eq!(rendered.matches("Найдено 1, отсутствует 1").count(), 1);
        assert!(rendered.contains("Состояние проверено только для найденных элементов."));
    }

    #[test]
    fn snapshot_dates_do_not_present_receipt_or_reassessment_as_a_new_observation() {
        for history in [false, true] {
            let page = render("managed_inventory.html", context!(
                request => serde_json::json!({"url":{"path":"/projects/p/network/managed-inventory"}}),
                project => serde_json::json!({"id":"p"}), user => false,
                rows => serde_json::json!([
                    {"id":"1","hostname":"alpha","asset":"192.0.2.1","platform":"windows",
                     "captured_at":"2026-12-13T00:01:02+00:00","facts_at_iso":"2026-12-12T23:19:00.000000100Z"},
                    {"id":"2","hostname":"beta","asset":"192.0.2.2","platform":"linux",
                     "captured_at":"2026-12-13T03:04:05+00:00","facts_at_iso":null}
                ]),
                selected => Value::from(()), can_reassess => false, can_manage_agents => false,
                reassessments => Vec::<Value>::new(), snapshot_filter_error => "",
                snapshot_query => "", snapshot_subnet => "", snapshot_sort => "recent", snapshot_filters => "",
                snapshot_history => history, snapshot_view_filters => "", next_page => Value::from(()),
                audit_coverage_rows => Vec::<Value>::new()
            )).unwrap();
            assert!(page.contains("12.12.2026 23:19:00.000000100 UTC"));
            assert!(page.contains("13.12.2026 00:01:02"));
            assert!(page.contains("Не указано"));
            assert_eq!(
                page.contains("По времени сохранения, сначала новые"),
                history
            );
            assert_eq!(page.contains("По времени сбора, сначала новые"), !history);
        }
    }

    #[test]
    fn invalid_snapshot_subnet_keeps_the_history_view_and_editable_filters() {
        let page = render("managed_inventory.html", context!(
            request => serde_json::json!({"url":{"path":"/projects/p/network/managed-inventory"}}),
            project => serde_json::json!({"id":"p"}), user => false, rows => Vec::<Value>::new(),
            selected => Value::from(()), can_reassess => false, can_manage_agents => false,
            reassessments => Vec::<Value>::new(),
            snapshot_filter_error => "Укажите подсеть в формате CIDR.",
            snapshot_query => "Тест & QA", snapshot_subnet => "192.0.2.0/99",
            snapshot_sort => "subnet_asc", snapshot_filters => "history=1", snapshot_history => true,
            snapshot_view_filters => "", next_page => Value::from(()),
            audit_coverage_rows => Vec::<Value>::new()
        )).unwrap();
        for fragment in [
            "История снимков", "Тест &amp; QA", "192.0.2.0", "Укажите подсеть в формате CIDR.",
            r#"aria-invalid="true" aria-describedby="snapshot-filter-error""#,
            r#"id="snapshot-filter-error" role="alert""#,
            r#"name="history" value="1""#, r#"value="subnet_asc" selected"#,
        ] {
            assert!(page.contains(fragment), "missing {fragment}");
        }
        assert!(!page.contains("По заданным фильтрам снимков нет."));
        assert!(!page.contains(r#"rel="next""#));
    }

    #[test]
    fn renders_snapshot_folder_history_for_project_reader() {
        let user = crate::sessions::Session {
            id: "reader".into(),
            username: "reader".into(),
            must_change_password: false,
            server_admin: false,
            csrf: "reader-csrf".into(),
            mfa_state: "verified".into(),
            administrator: false,
            session_seconds_left: 3600.0,
        };
        let project_id = "11111111-1111-1111-1111-111111111111";
        let history = serde_json::json!([{
            "id": "22222222-2222-2222-2222-222222222222",
            "payload": {}, "error": null, "status": "running",
            "created_at": "2026-12-20T07:00:00+00:00",
            "result": {
                "stages": {"expected": 2, "reports": 1},
                "outcomes": [{
                    "asset": "192.0.2.44", "origin": "windows-snapshot",
                    "link": format!("/projects/{project_id}/network/managed-inventory?report=33333333-3333-3333-3333-333333333333")
                }]
            }
        }]);
        let rendered = render(
            "snapshot_folder.html",
            context!(
                request => serde_json::json!({"url":{"path":format!("/projects/{project_id}/network/snapshot-folder")}}),
                project => serde_json::json!({"id":project_id, "name":"QA", "training":false}),
                project_id => project_id, user => user, history => history
            ),
        )
        .unwrap();
        assert!(rendered.contains("Архив импорта снимков"));
        assert!(rendered.contains("managed-inventory\" aria-current=\"page\""));
        assert!(rendered.contains("Отчётов 1/2"));
        assert!(rendered.contains("192.0.2.44"));
        assert!(rendered.contains("Снимок Windows"));
    }

    #[test]
    fn timestamps_preserve_zone_across_fractional_seconds_and_format_only_requested_fields() {
        let mut env = environment().unwrap();
        env.add_template(
            "time.html",
            r#"{{ t.strftime("%d.%m.%Y %H:%M:%S %Z") }}|{{ t.strftime("%d.%m.%Y %H:%M %z") }}|{{ t.strftime("%d.%m.%Y %H:%M:%S") }}"#,
        )
        .unwrap();
        for (suffix, expected_iso, named, numeric) in [
            ("Z", "Z", " UTC", " +0000"),
            (".458Z", "Z", " UTC", " +0000"),
            ("+00:00", "+00:00", " UTC", " +0000"),
            (".728+04", "+04:00", " UTC+04:00", " +0400"),
            ("-03:30", "-03:30", " UTC-03:30", " -0330"),
            ("+0530", "+05:30", " UTC+05:30", " +0530"),
            ("", "", "", ""),
        ] {
            let t = format!("2026-12-27T22:08:41{suffix}");
            assert_eq!(isoformat(&t, true), format!("2026-12-27T22:08:41{expected_iso}"));
            let rendered = env
                .get_template("time.html")
                .unwrap()
                .render(context!(t => t))
                .unwrap();
            assert_eq!(
                rendered,
                format!(
                    "27.12.2026 22:08:41{named}|27.12.2026 22:08{numeric}|27.12.2026 22:08:41"
                )
            );
        }
    }

    #[test]
    fn preserves_unicode_and_python_dictionary_get() {
        let mut env = environment().unwrap();
        env.add_template(
            "unicode.html",
            "{{ value }}|{{ mapping.get(key, '—') }}|{{ mapping.get(missing, '—') }}",
        )
        .unwrap();
        let rendered = env
            .get_template("unicode.html")
            .unwrap()
            .render(context!(
                value => "QA Rust очередь",
                mapping => serde_json::json!({"complete": "Полный снимок"}),
                key => "complete",
                missing => Value::from(()),
            ))
            .unwrap();
        assert_eq!(rendered, "QA Rust очередь|Полный снимок|—");
    }
}
