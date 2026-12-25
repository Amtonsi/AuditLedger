use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

use chrono::{DateTime, SecondsFormat, Utc};
use postgres::Client;
use serde_json::{Value, json};

use crate::{auth::AuthError, server_jobs::Operation, snapshot_storage};

#[derive(Default)]
struct Summary {
    title: String,
    fields: Vec<(String, String)>,
    metrics: Vec<(String, String)>,
    coverage: String,
    catalogs: Vec<(String, String)>,
    nodes: Vec<Value>,
    findings: Vec<Value>,
    services: Vec<Value>,
    sections: BTreeSet<String>,
    window_closed: bool,
    template_note: String,
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Number(value) => value.to_string(),
        Value::Bool(value) => value.to_string(),
        _ => String::new(),
    }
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

fn identifiers(item: &Value) -> String {
    let mut values = BTreeSet::new();
    if let Some(value) = item.pointer("/primary_bdu/id").and_then(Value::as_str) {
        values.insert(value.to_owned());
    }
    if let Some(value) = item.get("id").and_then(Value::as_str) {
        values.insert(value.to_owned());
    }
    values.extend(
        item.get("references")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned),
    );
    values.into_iter().collect::<Vec<_>>().join(", ")
}

fn severity_level(item: &Value) -> &str {
    match item.get("severity").and_then(Value::as_str).map(str::trim) {
        Some(value) if value.eq_ignore_ascii_case("critical") || value == "Критический" => {
            "critical"
        }
        Some(value) if value.eq_ignore_ascii_case("high") || value == "Высокий" => "high",
        Some(value) if value.eq_ignore_ascii_case("medium") || value == "Средний" => {
            "medium"
        }
        Some(value) if value.eq_ignore_ascii_case("low") || value == "Низкий" => "low",
        Some(value) if value.eq_ignore_ascii_case("info") || value == "Информация" => {
            "info"
        }
        _ => "unknown",
    }
}

fn template_note(template: Option<&Value>) -> String {
    let Some(template) = template else {
        return String::new();
    };
    let labels = [
        ("critical", "Критический"),
        ("high", "Высокий"),
        ("medium", "Средний"),
        ("low", "Низкий"),
        ("info", "Информация"),
        ("unknown", "Без уровня"),
    ];
    let levels = template
        .get("severities")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|level| {
            labels
                .iter()
                .find_map(|(key, label)| (*key == level).then_some(*label))
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "Шаблон «{}» · {}",
        template.get("name").and_then(Value::as_str).unwrap_or(""),
        if levels.is_empty() {
            "все уровни".into()
        } else {
            levels
        }
    )
}

fn collection_label(status: &str) -> &str {
    match status {
        "complete" => "Собрано",
        "partial" => "Собрано частично",
        "unavailable" => "Служба недоступна",
        "denied" => "Доступ отклонён",
        "untrusted" => "Подлинность узла не подтверждена",
        "timeout" => "Истекло время сбора",
        "failed" => "Ошибка сбора",
        _ => "Сбор не начат",
    }
}

fn selected_level(item: &Value, template: Option<&Value>) -> bool {
    let levels = template
        .and_then(|template| template.get("severities"))
        .and_then(Value::as_array);
    levels.is_none_or(|levels| {
        levels.is_empty()
            || levels
                .iter()
                .filter_map(Value::as_str)
                .any(|level| level == severity_level(item))
    })
}

fn summarize(
    database: &mut Client,
    operation: &Operation,
    result: &Value,
    finished: DateTime<Utc>,
    template: Option<&Value>,
) -> Result<Summary, AuthError> {
    let project = operation
        .project_id
        .as_deref()
        .ok_or(AuthError::Unavailable)?;
    let run = result
        .get("managed_inventory")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let rows = database.query(
        "SELECT id::text, operation_id::text, host(asset), hostname, platform, transport, identity,
                captured_at, report, sha256 FROM managed_inventory_snapshots
         WHERE project_id = $1::text::uuid AND operation_id = $2::text::uuid ORDER BY asset, id",
        &[&project, &operation.id],
    )?;
    let mut snapshots = BTreeMap::new();
    for row in rows {
        let id = row.get::<_, String>(0);
        let original_operation = row.get::<_, String>(1);
        let asset = row.get::<_, String>(2);
        let digest = row.get::<_, String>(9);
        let report = snapshot_storage::open(
            &row.get::<_, Value>(8),
            project,
            &original_operation,
            &asset,
            &digest,
        )?;
        snapshots.insert(asset.clone(), json!({
            "id":id, "operation_id":original_operation, "asset":asset, "hostname":row.get::<_, String>(3),
            "platform":row.get::<_, String>(4), "transport":row.get::<_, String>(5), "identity":row.get::<_, String>(6),
            "captured_at":row.get::<_, DateTime<Utc>>(7).to_rfc3339_opts(SecondsFormat::AutoSi, false),
            "sha256":digest, "report":report,
        }));
    }
    let mut outcomes = BTreeMap::<String, Value>::new();
    for item in run
        .get("outcomes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(asset) = item.get("asset").and_then(Value::as_str) {
            outcomes.insert(asset.into(), item.clone());
        }
    }
    for item in run
        .get("hosts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(asset) = item.get("asset").and_then(Value::as_str) {
            outcomes.entry(asset.into()).or_insert_with(
                || json!({"asset":asset, "hostname":item["hostname"], "status":"not_processed"}),
            );
        }
    }
    let mut summary = Summary::default();
    summary.template_note = template_note(template);
    summary.sections = template
        .and_then(|template| template.get("sections"))
        .and_then(Value::as_array)
        .map(|sections| {
            sections
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_else(|| {
            ["nodes", "findings", "services", "catalogs"]
                .into_iter()
                .map(str::to_owned)
                .collect()
        });
    summary.window_closed = run
        .get("window_closed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let reassessed = run
        .get("origin_snapshot_id")
        .and_then(Value::as_str)
        .is_some();
    let name = operation
        .payload
        .get("name")
        .and_then(Value::as_str)
        .or_else(|| run.get("group").and_then(Value::as_str))
        .unwrap_or("Сетевой аудит");
    summary.title = format!(
        "{}{name}",
        if reassessed {
            "Повторная оценка · "
        } else {
            "Сетевой аудит · "
        }
    );
    summary.fields = vec![
        (
            "Область".into(),
            operation
                .payload
                .get("scope")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .unwrap_or("—")
                .into(),
        ),
        (
            "Группа".into(),
            run.get("group")
                .and_then(Value::as_str)
                .unwrap_or("")
                .into(),
        ),
        (
            if reassessed {
                "Исходный снимок".into()
            } else {
                "Обнаружение".into()
            },
            if reassessed {
                run["origin_snapshot_id"].as_str().unwrap_or("").into()
            } else {
                run.get("discovery")
                    .and_then(Value::as_str)
                    .unwrap_or("DNS")
                    .into()
            },
        ),
        (
            "Завершён".into(),
            finished.to_rfc3339_opts(SecondsFormat::Secs, true),
        ),
    ];
    summary.coverage = if reassessed {
        format!(
            "Факты собраны · {}",
            run["facts_captured_at"].as_str().unwrap_or("—")
        )
    } else {
        format!(
            "Адресов проверено · {} из {}",
            run["checked"].as_u64().unwrap_or(0),
            run["scheduled"].as_u64().unwrap_or(0)
        )
    };
    let mut evaluated = 0;
    let mut total_findings = 0;
    for (asset, node) in outcomes {
        let snapshot = snapshots.get(&asset).cloned();
        let report = snapshot
            .as_ref()
            .map(|snapshot| snapshot["report"].clone())
            .unwrap_or_else(|| json!({}));
        let audit = report.get("audit").cloned().unwrap_or_else(|| json!({}));
        let linux_oval = report.get("linux_oval");
        let linux_cpe = report
            .get("linux_cpe")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let mut grouped = audit
            .get("vulnerability_matches")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        grouped.extend(
            audit
                .get("bdu_only")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        );
        let selected = grouped
            .iter()
            .filter(|item| selected_level(item, template))
            .cloned()
            .collect::<Vec<_>>();
        let linux_findings = linux_oval
            .and_then(|oval| oval.get("results"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|item| {
                crate::oval::is_vulnerability(item)
                    && item.get("result").and_then(Value::as_str) == Some("true")
                    && selected_level(item, template)
            })
            .cloned()
            .collect::<Vec<_>>();
        let probable = linux_cpe
            .get("findings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|item| selected_level(item, template))
            .cloned()
            .collect::<Vec<_>>();
        if summary.sections.contains("findings") {
            for item in selected
                .iter()
                .chain(linux_findings.iter())
                .chain(probable.iter())
            {
                summary.findings.push(json!({"asset":asset, "identifiers":identifiers(item),
                    "title":item.get("title").or_else(|| item.get("product")).and_then(Value::as_str)
                        .or_else(|| item.get("id").and_then(Value::as_str)).unwrap_or(""),
                    "version":item.get("version").and_then(Value::as_str).unwrap_or("—"),
                    "severity":severity_level(item),
                    "applicability":item.get("applicability").and_then(|value| value.get("status")).and_then(Value::as_str)
                        .or_else(|| item.get("status").and_then(Value::as_str)).unwrap_or("")}));
            }
        }
        let versions_evaluated =
            audit.get("catalog_status").and_then(Value::as_str) == Some("evaluated");
        let cpe_evaluated = linux_cpe.get("status").and_then(Value::as_str) == Some("evaluated");
        let count = if linux_oval.is_some() {
            linux_findings.len()
        } else if cpe_evaluated {
            probable.len()
        } else if versions_evaluated || !grouped.is_empty() {
            selected.len()
        } else {
            0
        };
        let has_evaluation =
            linux_oval.is_some() || versions_evaluated || cpe_evaluated || !grouped.is_empty();
        if snapshot.is_some() && has_evaluation {
            evaluated += 1;
        }
        if snapshot.is_some() && has_evaluation {
            total_findings += count;
        }
        let critical = selected
            .iter()
            .filter(|item| severity_level(item) == "critical")
            .count();
        let high = selected
            .iter()
            .filter(|item| severity_level(item) == "high")
            .count();
        let status = node
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("not_processed");
        let evaluation = if let Some(oval) = linux_oval {
            format!("OVAL · {}", oval["profile"].as_str().unwrap_or(""))
        } else if cpe_evaluated {
            format!("Сопоставление CPE · вероятных {}", probable.len())
        } else if versions_evaluated {
            "Сопоставление версий".into()
        } else if !grouped.is_empty() {
            "Частичная оценка".into()
        } else {
            "Без оценки".into()
        };
        let nested = snapshot.as_ref().filter(|_| template.is_none());
        summary.nodes.push(json!({
            "asset":asset, "hostname":node.get("hostname").and_then(Value::as_str).or_else(|| report.get("host").and_then(Value::as_str)).unwrap_or(""),
            "os":report.get("os").and_then(Value::as_str).or_else(|| node.get("platform").and_then(Value::as_str)).unwrap_or("—"),
            "status":status, "collection":status, "detail":node.get("detail").and_then(Value::as_str).unwrap_or(""),
            "software":snapshot.as_ref().map(|_| report.get("software").and_then(Value::as_array).map_or(0, Vec::len)),
            "evaluation":if snapshot.is_some(){evaluation}else{"—".into()}, "findings":snapshot.as_ref().filter(|_|has_evaluation).map(|_|count),
            "critical":critical, "high":high,
            "link":snapshot.as_ref().map(|saved|format!("/projects/{project}/network/managed-inventory?report={}", saved["id"].as_str().unwrap_or(""))),
            "anchor":nested.map(|saved|format!("snapshot-{}", saved["id"].as_str().unwrap_or(""))),
            "snapshot":nested,
        }));
    }
    summary.metrics = vec![
        (
            if reassessed {
                "Исходных снимков".into()
            } else {
                "Обнаружено узлов".into()
            },
            if reassessed {
                "1".into()
            } else {
                run["discovered"].as_u64().unwrap_or(0).to_string()
            },
        ),
        (
            if reassessed {
                "Снимков оценено".into()
            } else {
                "Снимков получено".into()
            },
            snapshots.len().to_string(),
        ),
        ("Оценено узлов".into(), evaluated.to_string()),
        ("Находок по узлам".into(), total_findings.to_string()),
    ];
    summary.catalogs = if summary.sections.contains("catalogs") {
        run.get("catalogs")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(name, row)| {
                let revision = row
                    .get("revision_label")
                    .or_else(|| row.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                (name.to_uppercase(), revision.into())
            })
            .collect()
    } else {
        Vec::new()
    };
    summary.services = if summary.sections.contains("services") {
        run.get("services")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|row| {
                let mut row = row.clone();
                let kind = row.get("kind").and_then(Value::as_str).unwrap_or("");
                row["kind_label"] = json!(match kind {
                    "snmpv1" => "SNMPv1".into(),
                    "snmpv2c" => "SNMPv2c".into(),
                    "snmpv3" => "SNMPv3".into(),
                    _ => kind.to_uppercase(),
                });
                row["status_label"] = json!(
                    row.get("status")
                        .and_then(Value::as_str)
                        .map(|status| match status {
                            "complete" | "partial" | "unavailable" | "denied" | "untrusted"
                            | "timeout" | "failed" => collection_label(status),
                            other => other,
                        })
                        .unwrap_or("")
                );
                row["fact_rows"] = Value::Array(
                    row.get("facts")
                        .and_then(Value::as_object)
                        .into_iter()
                        .flatten()
                        .map(|(key, value)| {
                            json!([
                                key,
                                match key.as_str() {
                                    "description" => "Описание",
                                    "object_id" => "OID объекта",
                                    "uptime" => "Время работы",
                                    "name" => "Имя устройства",
                                    _ => key,
                                },
                                scalar(value),
                            ])
                        })
                        .collect(),
                );
                row
            })
            .collect()
    } else {
        Vec::new()
    };
    summary.findings.sort_by_key(|item| {
        (
            item["asset"].as_str().unwrap_or("").to_owned(),
            item["identifiers"].as_str().unwrap_or("").to_owned(),
        )
    });
    Ok(summary)
}

fn xml(operation: &Operation, summary: &Summary) -> Vec<u8> {
    let mut output = format!(
        "<?xml version='1.0' encoding='utf-8'?>\n<auditledger_managed_report version=\"1\" id=\"{}\" demo=\"false\" window_closed=\"{}\">",
        escaped(&operation.id),
        summary.window_closed
    );
    for (tag, value) in [
        ("title", summary.title.as_str()),
        ("coverage", summary.coverage.as_str()),
    ] {
        let _ = write!(output, "<{tag}>{}</{tag}>", escaped(value));
    }
    for (name, value) in summary.fields.iter().chain(summary.metrics.iter()) {
        let _ = write!(
            output,
            "<field name=\"{}\">{}</field>",
            escaped(name),
            escaped(value)
        );
    }
    for (source, revision) in &summary.catalogs {
        let _ = write!(
            output,
            "<catalog source=\"{}\">{}</catalog>",
            escaped(source),
            escaped(revision)
        );
    }
    for row in &summary.nodes {
        let _ = write!(
            output,
            "<node asset=\"{}\" status=\"{}\">",
            escaped(row["asset"].as_str().unwrap_or("")),
            escaped(row["status"].as_str().unwrap_or(""))
        );
        for field in [
            "hostname",
            "os",
            "collection",
            "detail",
            "software",
            "evaluation",
            "findings",
            "link",
        ] {
            if !row[field].is_null() {
                let _ = write!(
                    output,
                    "<{field}>{}</{field}>",
                    escaped(&scalar(&row[field]))
                );
            }
        }
        let _ = write!(
            output,
            "<severity critical=\"{}\" high=\"{}\"/>",
            row["critical"].as_u64().unwrap_or(0),
            row["high"].as_u64().unwrap_or(0)
        );
        if let Some(snapshot) = row.get("snapshot").filter(|value| !value.is_null()) {
            let _ = write!(
                output,
                "<snapshot id=\"{}\" encoding=\"json\"",
                escaped(snapshot["id"].as_str().unwrap_or(""))
            );
            for name in ["sha256", "platform", "transport", "identity", "captured_at"] {
                let _ = write!(
                    output,
                    " {name}=\"{}\"",
                    escaped(snapshot[name].as_str().unwrap_or(""))
                );
            }
            output.push('>');
            output.push_str(
                &String::from_utf8(crate::canonical::encode(&snapshot["report"]))
                    .unwrap_or_default(),
            );
            output.push_str("</snapshot>");
        }
        output.push_str("</node>");
    }
    for row in &summary.services {
        let _ = write!(
            output,
            "<service asset=\"{}\" kind=\"{}\" status=\"{}\">",
            escaped(row["asset"].as_str().unwrap_or("")),
            escaped(row["kind"].as_str().unwrap_or("")),
            escaped(row["status"].as_str().unwrap_or(""))
        );
        for field in ["port", "product", "version", "banner"] {
            if !row[field].is_null() {
                let _ = write!(
                    output,
                    "<{field}>{}</{field}>",
                    escaped(&scalar(&row[field]))
                );
            }
        }
        output.push_str("</service>");
    }
    output.push_str("</auditledger_managed_report>\n");
    output.into_bytes()
}

fn html(summary: &Summary) -> Result<Vec<u8>, AuthError> {
    let nodes = summary
        .nodes
        .iter()
        .map(|row| {
            let mut row = row.clone();
            if let Some(status) = row.get("status").and_then(Value::as_str) {
                row["collection"] = json!(collection_label(status));
            }
            row
        })
        .collect::<Vec<_>>();
    let inventory = nodes
        .iter()
        .filter(|row| !row["software"].is_null())
        .count();
    let complete = nodes
        .iter()
        .filter(|row| !row["software"].is_null() && row["status"].as_str() == Some("complete"))
        .count();
    let context = json!({
        "title": summary.title,
        "demo": false,
        "fields": summary.fields,
        "metrics": summary.metrics,
        "coverage": summary.coverage,
        "collection_chart": [
            ["Полный сбор", "#F4CB35", complete],
            ["Частичный сбор", "#5B5D60", inventory - complete],
            ["Без снимка", "#BBB8AC", nodes.len() - inventory],
        ],
        "window_closed": summary.window_closed,
        "nodes": nodes,
        "sections": summary.sections,
        "template_note": summary.template_note,
        "findings": summary.findings,
        "severity_labels": {
            "critical": "Критический", "high": "Высокий", "medium": "Средний",
            "low": "Низкий", "info": "Информация", "unknown": "Без уровня",
        },
        "services": summary.services,
        "catalogs": summary.catalogs,
    });
    crate::templates::render(
        "managed_run_export.html",
        minijinja::Value::from_serialize(&context),
    )
    .map(String::into_bytes)
    .map_err(|error| {
        eprintln!("Managed run HTML export failed: {error}");
        AuthError::Unavailable
    })
}

pub(crate) fn render(
    database: &mut Client,
    operation: &Operation,
    result: &Value,
    format: &str,
    finished: DateTime<Utc>,
) -> Result<Vec<u8>, AuthError> {
    let template = (format != "xml")
        .then(|| operation.payload.get("report_template"))
        .flatten()
        .filter(|value| value.is_object());
    let summary = summarize(database, operation, result, finished, template)?;
    match format {
        "xml" => Ok(xml(operation, &summary)),
        "html" => html(&summary),
        "pdf" => {
            let mut lines = summary
                .fields
                .iter()
                .chain(summary.metrics.iter())
                .map(|(name, value)| format!("{name} · {value}"))
                .collect::<Vec<_>>();
            lines.push(summary.coverage.clone());
            if summary.sections.contains("nodes") {
                lines.push("Результаты по узлам".into());
                for row in &summary.nodes {
                    lines.push(format!(
                        "{} · {} · {} · {} · ПО {} · {} · находок {} · крит. {} · выс. {}",
                        row["hostname"].as_str().unwrap_or(""),
                        row["asset"].as_str().unwrap_or(""),
                        row["os"].as_str().unwrap_or(""),
                        row["collection"].as_str().unwrap_or(""),
                        scalar(&row["software"]),
                        row["evaluation"].as_str().unwrap_or(""),
                        scalar(&row["findings"]),
                        row["critical"].as_u64().unwrap_or(0),
                        row["high"].as_u64().unwrap_or(0)
                    ));
                }
            }
            if summary.sections.contains("findings") {
                lines.push("Подробные находки".into());
                for row in &summary.findings {
                    lines.push(format!(
                        "{} · {} · {} · {} · {} · {}",
                        row["asset"].as_str().unwrap_or(""),
                        row["identifiers"].as_str().unwrap_or(""),
                        row["title"].as_str().unwrap_or(""),
                        row["version"].as_str().unwrap_or(""),
                        row["severity"].as_str().unwrap_or(""),
                        row["applicability"].as_str().unwrap_or("")
                    ));
                }
            }
            if !summary.catalogs.is_empty() {
                lines.push("Редакции каталогов".into());
            }
            lines.extend(
                summary
                    .catalogs
                    .iter()
                    .map(|(name, revision)| format!("{name} · {revision}")),
            );
            crate::oval_export::render_text_pdf(&summary.title, &lines)
        }
        _ => Err(AuthError::InvalidInput(
            "Выберите формат PDF, HTML или XML.".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded_srcdocs(document: &str) -> Vec<String> {
        document
            .split("srcdoc=\"")
            .skip(1)
            .map(|tail| {
                tail.split('"')
                    .next()
                    .unwrap()
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&quot;", "\"")
                    .replace("&#x27;", "'")
                    .replace("&#39;", "'")
                    .replace("&#x2f;", "/")
                    .replace("&amp;", "&")
            })
            .collect()
    }

    #[test]
    fn html_composes_catalogs_managed_windows_and_linux_node_reports() {
        let mut windows = crate::managed_audit_report::rich_snapshot();
        windows["report"]["audit"]["vulnerability_matches"][0]["scope"] = json!("os");
        let linux = json!({
            "id": "snapshot-2", "asset": "192.0.2.9", "hostname": "linux-9",
            "platform": "linux", "captured_at": "2026-12-01T11:00:00+00:00",
            "report": {"linux_oval": {
                "results_sha256": "abc", "results": [], "policy_results": [],
                "counts": {}, "total": 0
            }}
        });
        let node = |snapshot: Value, hostname: &str| {
            json!({
                "asset": snapshot["asset"], "hostname": hostname,
                "os": snapshot["report"]["os"].as_str().unwrap_or("Linux"),
                "status": "complete", "collection": "Собрано", "detail": "",
                "software": 1, "evaluation": "Без оценки", "findings": Value::Null,
                "critical": 0, "high": 0, "link": Value::Null,
                "anchor": format!("snapshot-{}", snapshot["id"].as_str().unwrap()),
                "snapshot": snapshot,
            })
        };
        let summary = Summary {
            title: "Сетевой аудит · QA".into(),
            fields: vec![("Группа".into(), "QA".into())],
            metrics: vec![("Обнаружено узлов".into(), "2".into())],
            coverage: "Адресов проверено · 2 из 2".into(),
            catalogs: vec![("CVE".into(), "2026-12-01".into())],
            nodes: vec![node(windows, "win.lab.example"), node(linux, "linux-9")],
            findings: Vec::new(),
            services: vec![json!({
                "asset": "192.0.2.5", "kind": "snmpv3", "status": "partial",
                "kind_label": "SNMPv3", "status_label": "Собрано частично",
                "port": 161, "fact_rows": [["name", "Имя устройства", "UPS <lab> & warehouse"]]
            })],
            sections: ["nodes", "findings", "services", "catalogs"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            window_closed: false,
            template_note: String::new(),
        };

        let html = String::from_utf8(html(&summary).unwrap()).unwrap();
        assert!(html.contains("<details id=\"services\" open>"));
        assert!(html.contains("<details id=\"catalogs\" open>"));
        assert!(html.contains("<summary>Редакции каталогов</summary>"));
        assert!(html.contains("CVE</dt><dd>2026-12-01"));
        assert!(html.contains("srcdoc=\"&lt;!doctype html&gt;"));
        assert!(html.contains("UPS &lt;lab&gt; &amp; warehouse"));

        let srcdocs = decoded_srcdocs(&html);
        assert_eq!(srcdocs.len(), 2);
        let windows = &srcdocs[0];
        for section in [
            "Точность присвоения",
            "Приложения и компоненты",
            "Топология сети и порты",
            "Процессы",
            "Конфигурация и парольная политика",
            "Учётные записи и службы",
            "Контроль файлов",
            "Полная инвентаризация ПО",
        ] {
            assert!(windows.contains(section), "Windows srcdoc misses {section}");
        }
        assert!(windows.contains("href=\"#finding-1\""));
        assert!(windows.contains("id=\"finding-1\""));
        assert!(windows.contains("Предварительное совпадение"));
        assert!(windows.contains("SSH · Собрано частично"));
        assert!(!windows.contains("Отчёт OVAL"));

        let linux = &srcdocs[1];
        assert!(linux.contains("Отчёт OVAL · 192.0.2.9"));
        assert!(!linux.contains("Точность присвоения"));
    }
}
