use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

use crate::{auth::AuthError, oval_export::TextPdfItem, task_compare::SavedRun};

fn export_source(evidence: &Value, label: &str) -> Value {
    let mut item = evidence.clone();
    item["source_side"] = json!(label);
    let time_label = match evidence["time_kind"].as_str() {
        Some("observed") => Some("Время сбора"),
        Some("received") => Some("Снимок принят"),
        Some("recorded") | None => Some("Время в отчёте"),
        _ => None,
    };
    let text = match (time_label, evidence["captured_at"].as_str()) {
        (None, _) => "Время сбора не подтверждено".to_string(),
        (Some(name), Some(stamp)) if !stamp.is_empty() => format!("{name} · {stamp}"),
        _ => String::new(),
    };
    item["time_text"] = json!(text);
    item
}

fn context(delta: &Value, older: &SavedRun, newer: &SavedRun) -> Result<Value, AuthError> {
    let coverage_labels = serde_json::from_str::<Value>(crate::coverage::STATUSES)
        .map_err(|_| AuthError::Unavailable)?
        .as_object()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|(key, value)| (key, value[1].clone()))
        .collect::<Map<_, _>>();
    let coverage_labels = if delta["managed"] == true {
        let mut labels = coverage_labels;
        for (key, value) in [
            ("complete", "Собрано"),
            ("partial", "Собрано частично"),
            ("unavailable", "Служба недоступна"),
            ("denied", "Доступ отклонён"),
            ("untrusted", "Подлинность узла не подтверждена"),
            ("timeout", "Истекло время сбора"),
            ("failed", "Ошибка сбора"),
        ] {
            labels.insert(key.into(), json!(value));
        }
        labels
    } else {
        coverage_labels
    };
    // Preserve the first occurrence in the comparison, not UUID sort order.
    let mut positions = BTreeMap::<&str, usize>::new();
    let mut sources: Vec<Value> = Vec::new();
    for row in delta["findings"].as_array().into_iter().flatten() {
        for (side, label) in [("before", "Ранний запуск"), ("after", "Поздний запуск")]
        {
            let evidence = &row[format!("{side}_provenance")];
            let Some(id) = evidence["id"].as_str().filter(|id| !id.is_empty()) else {
                continue;
            };
            if let Some(&i) = positions.get(id) {
                if sources[i]["source_side"] != label {
                    sources[i]["source_side"] = json!("Оба запуска");
                }
            } else {
                positions.insert(id, sources.len());
                sources.push(export_source(evidence, label));
            }
        }
    }
    Ok(json!({
        "delta":delta, "older":older, "newer":newer,
        "sources":sources,
        "statuses":crate::reports::comparison_labels(), "coverage_labels":coverage_labels,
        "empty_findings":if delta["windows_audit_incomplete"].is_object() {
            "Вывод об отсутствии изменений сделать нельзя."
        } else if delta["paired"].as_u64().unwrap_or(0) > 0 {
            "В сопоставленных данных изменений находок не обнаружено."
        } else {
            "В сохранённых данных нет сопоставимых пар снимков или отчётов."
        },
    }))
}

pub(crate) fn render(
    delta: &Value,
    older: &SavedRun,
    newer: &SavedRun,
    format: &str,
) -> Result<(Vec<u8>, &'static str), AuthError> {
    let context = context(delta, older, newer)?;
    match format {
        "html" => Ok((
            crate::templates::render(
                "task_compare_export.html",
                minijinja::Value::from_serialize(context),
            )?
            .into_bytes(),
            "text/html",
        )),
        "pdf" => Ok((render_pdf(&context)?, "application/pdf")),
        _ => Err(AuthError::InvalidInput(
            "Выберите формат PDF или HTML.".into(),
        )),
    }
}

fn coverage_label(context: &Value, value: &Value) -> String {
    let status = value.as_str().unwrap_or("");
    if status.is_empty() {
        "Нет данных".into()
    } else {
        context["coverage_labels"][status]
            .as_str()
            .unwrap_or(status)
            .to_string()
    }
}

fn dash(value: &Value) -> &str {
    value
        .as_str()
        .filter(|value| !value.is_empty())
        .unwrap_or("—")
}

fn timestamp_seconds(value: &Value) -> String {
    let value = value.as_str().unwrap_or("");
    chrono::DateTime::parse_from_rfc3339(value)
        .map(|timestamp| timestamp.format("%Y-%m-%dT%H:%M:%S%:z").to_string())
        .unwrap_or_else(|_| crate::templates::isoformat(value, true))
}

fn quality_items(items: &mut Vec<TextPdfItem>, quality: &Value) {
    let Some(matched) = quality["matched"].as_u64() else {
        return;
    };
    items.push(TextPdfItem::Section("Как изменились ответы".into()));
    if matched > 0 {
        let detail = if quality["to_unknown"].as_u64().unwrap_or_default() > 0
            && quality["unknown_after_true"].is_u64()
        {
            format!(
                " Переходов в unknown из true — {}, из false — {}.",
                quality["unknown_after_true"], quality["unknown_after_false"]
            )
        } else {
            String::new()
        };
        items.push(TextPdfItem::Text(format!(
            "Совпало {} из {matched} пар. Одинаковые true или false — {}. В обоих запусках unknown — {}. Противоположных ответов — {}. После true или false стало unknown — {}, not evaluated — {}.{detail}",
            quality["equal"], quality["boolean_equal"], quality["same_unknown"], quality["opposite"],
            quality["to_unknown"], quality["to_not_evaluated"],
        )));
        let summary = &quality["true_answers"];
        if ["before", "after"]
            .iter()
            .any(|k| summary[*k].as_u64().unwrap_or_default() > 0)
        {
            let destinations = summary["destinations"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|d| format!("{} — {}", dash(&d["state"]), d["count"]))
                .collect::<Vec<_>>()
                .join(", ");
            let suffix = if destinations.is_empty() {
                String::new()
            } else {
                format!(" ({destinations})")
            };
            items.push(TextPdfItem::Text(format!(
                "Ответы true в сопоставленных парах. В раннем запуске — {}, в позднем — {}. Сохранили true — {}, перешли в true — {}. Переходов из true — {}{suffix}.",
                summary["before"],summary["after"],summary["kept"],summary["gained"],summary["changed"]
            )));
        }
        items.push(TextPdfItem::Text(
            "Число пар по всем профилям. Строка — ранний запуск, столбец — поздний.".into(),
        ));
        let mut columns = vec!["Ранее / позже".to_string()];
        columns.extend(
            quality["columns"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|s| dash(s).to_owned()),
        );
        let rows = quality["matrix"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|row| {
                let mut fields = vec![dash(&row["state"]).to_string()];
                fields.extend(
                    row["cells"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(Value::to_string),
                );
                fields
            })
            .collect();
        items.push(TextPdfItem::Table {
            columns,
            rows,
            widths: vec![84.0, 43.0, 48.0, 72.0, 51.0, 98.0, 100.0],
        });
        if let Some(timing) = quality["timing"].as_array().filter(|rows| !rows.is_empty()) {
            items.push(TextPdfItem::Section("Когда собраны данные".into()));
            items.push(TextPdfItem::Text(
                concat!(
                    "Сравниваем время сбора из снимков. Время загрузки отчёта не учитываем. ",
                    "Повторную оценку одного снимка учитываем отдельно. ",
                    "Разные даты сами по себе не подтверждают независимый сбор."
                )
                .into(),
            ));
            items.push(TextPdfItem::Table {
                columns: vec![
                    "Исходные данные".into(),
                    "Пар ответов".into(),
                    "Из них изменилось".into(),
                ],
                rows: timing
                    .iter()
                    .map(|row| {
                        vec![
                            dash(&row["label"]).to_string(),
                            row["matched"].to_string(),
                            row["changed"].to_string(),
                        ]
                    })
                    .collect(),
                widths: vec![276.0, 100.0, 120.0],
            });
        }
    } else {
        items.push(TextPdfItem::Text(
            "Нет сопоставимых ответов Windows OVAL. Оценить изменения нельзя.".into(),
        ));
    }
    if let Some(excluded) = quality["excluded"]
        .as_array()
        .filter(|rows| !rows.is_empty())
    {
        items.push(TextPdfItem::Section(
            "Почему строки остались без пары".into(),
        ));
        items.push(TextPdfItem::Table {
            columns: vec![
                "Причина".into(),
                "Ранний запуск".into(),
                "Поздний запуск".into(),
            ],
            rows: excluded
                .iter()
                .map(|row| {
                    vec![
                        dash(&row["label"]).to_string(),
                        row["before"].to_string(),
                        row["after"].to_string(),
                    ]
                })
                .collect(),
            widths: vec![296.0, 100.0, 100.0],
        });
    }
    items.push(TextPdfItem::Section("По узлам и профилям".into()));
}

fn pdf_items(context: &Value) -> Vec<TextPdfItem> {
    let delta = &context["delta"];
    let older = &context["older"];
    let newer = &context["newer"];
    let mut items = Vec::new();
    for (label, run) in [("Ранний запуск", older), ("Поздний запуск", newer)]
    {
        let created_at = timestamp_seconds(&run["created_at"]);
        items.push(TextPdfItem::Text(format!(
            "{label} · {}\n{} · {}",
            run["name"].as_str().unwrap_or(""),
            created_at,
            run["id"].as_str().unwrap_or("")
        )));
    }
    if delta["paired"].as_u64().unwrap_or(0) > 0
        || !delta["findings"].as_array().is_none_or(Vec::is_empty)
    {
        items.push(TextPdfItem::Text(
            ["introduced", "resolved", "inconclusive", "persistent"]
                .into_iter()
                .map(|status| {
                    format!(
                        "{} {}",
                        context["statuses"][status][1].as_str().unwrap_or(status),
                        delta["oval"][status].as_u64().unwrap_or(0)
                    )
                })
                .collect::<Vec<_>>()
                .join(" · "),
        ));
    }
    if delta["same_scope"] != true {
        items.push(TextPdfItem::Text(
            "Области или параметры запусков различаются.".into(),
        ));
    }
    if delta["complete"] != true {
        items.push(TextPdfItem::Text(
            "Один из запусков содержит неполные данные об области проверки.".into(),
        ));
    }
    if let Some(skipped) = delta["skipped"].as_u64().filter(|skipped| *skipped > 0) {
        items.push(TextPdfItem::Text(format!(
            "Пар с отсутствующими или несопоставимыми данными · {skipped}"
        )));
    }
    let nodes = delta["nodes"].as_array().cloned().unwrap_or_default();
    if !nodes.is_empty() {
        items.push(TextPdfItem::Section("Изменения покрытия".into()));
        items.push(TextPdfItem::Table {
            columns: ["Узел", "Ранний запуск", "Поздний запуск"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            rows: nodes
                .iter()
                .map(|row| {
                    vec![
                        row["asset"].as_str().unwrap_or("").to_string(),
                        coverage_label(context, &row["before"]),
                        coverage_label(context, &row["after"]),
                    ]
                })
                .collect(),
            widths: vec![118.0, 189.0, 189.0],
        });
    }
    items.push(TextPdfItem::Section("Изменения находок".into()));
    let damaged = &delta["windows_audit_incomplete"];
    if damaged.is_object() {
        items.push(TextPdfItem::Text(format!(
            "Часть сведений о находках повреждена. Число затронутых снимков. Ранний запуск — {}, поздний — {}. Показаны только доступные сведения.",
            damaged["before"], damaged["after"]
        )));
    }
    let findings = delta["findings"].as_array().cloned().unwrap_or_default();
    if findings.is_empty() {
        items.push(TextPdfItem::Text(
            context["empty_findings"].as_str().unwrap_or("").to_string(),
        ));
    } else {
        let rows = findings
            .iter()
            .map(|row| {
                let references = row["references"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                let id = row["id"].as_str().unwrap_or("");
                let title = row["title"].as_str().unwrap_or(id);
                let identification = if references.is_empty() {
                    id
                } else {
                    references.as_str()
                };
                let versions = format!(
                    "{} → {}",
                    dash(&row["before_version"]),
                    dash(&row["after_version"])
                );
                let mut finding = format!("{identification}\n{title}\n{versions}");
                if let Some(profile) = row["source_profile"].as_str().filter(|s| !s.is_empty()) {
                    if identification != id && title != id {
                        finding.push_str(&format!("\n{id}"));
                    }
                    finding.push_str(&format!("\nПрофиль {profile}"));
                    if let Some(instance) = ["source_instance", "instance"]
                        .iter()
                        .filter_map(|key| row[*key].as_str())
                        .find(|s| !s.is_empty())
                    {
                        finding.push_str(&format!("\nИсходный экземпляр {instance}"));
                    }
                }
                let result = format!(
                    "{}\n{}",
                    context["statuses"][row["status"].as_str().unwrap_or("")][1]
                        .as_str()
                        .unwrap_or(""),
                    row["reason"].as_str().unwrap_or("")
                );
                let ids = ["before", "after"]
                    .into_iter()
                    .map(|side| {
                        row[format!("{side}_provenance")]["id"]
                            .as_str()
                            .unwrap_or("—")
                    })
                    .collect::<Vec<_>>()
                    .join(" → ");
                vec![
                    row["asset"].as_str().unwrap_or("").to_string(),
                    finding,
                    result,
                    ids,
                ]
            })
            .collect();
        items.push(TextPdfItem::Table {
            columns: [
                "Узел",
                "Находка и версии",
                "Результат и основание",
                "Идентификаторы источников",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            rows,
            widths: vec![70.0, 116.0, 134.0, 176.0],
        });
    }
    if delta["finding_count"].as_u64().unwrap_or(0) > findings.len() as u64 {
        items.push(TextPdfItem::Text(format!(
            "Показано {} из {} изменений.",
            findings.len(),
            delta["finding_count"].as_u64().unwrap_or(0)
        )));
    }
    let comparisons = delta["windows_oval_comparison"]
        .as_array()
        .filter(|rows| !rows.is_empty());
    let incomplete = delta["windows_oval_incomplete"]
        .as_array()
        .filter(|rows| !rows.is_empty());
    if comparisons.is_some() || incomplete.is_some() {
        items.push(TextPdfItem::Section(
            "Сверка сохранённых ответов Windows OVAL".into(),
        ));
    }
    for issue in incomplete.into_iter().flatten() {
        let side = if issue["side"] == "before" {
            "ранний запуск"
        } else {
            "поздний запуск"
        };
        if issue["invalid_section"] == true {
            items.push(TextPdfItem::Text(format!(
                "Повреждён раздел Windows OVAL. {} · {side}. Число ответов установить нельзя.",
                dash(&issue["asset"]),
            )));
            continue;
        }
        let declared = issue["declared"]
            .as_u64()
            .map(|n| format!("Заявлено строк — {n}"))
            .unwrap_or_else(|| "Заявленное число строк неизвестно".to_string());
        let detail = if issue["invalid_rows"] == true {
            " Повреждён список ответов."
        } else {
            ""
        };
        items.push(TextPdfItem::Text(format!(
            "Неполный отчёт Windows OVAL. {} · {side}. {declared}, доступно — {}.{detail}",
            dash(&issue["asset"]),
            issue["observed"]
        )));
    }
    if let Some(comparisons) = comparisons {
        quality_items(&mut items, &delta["windows_oval_quality"]);
        items.push(TextPdfItem::Text(
            "Стрелка → показывает число ответов в раннем и позднем запусках. Ответы Windows OVAL учитываются отдельно от БДУ и CVE. Изменение ответа само по себе не подтверждает появление или устранение уязвимости.".into(),
        ));
        items.push(TextPdfItem::Table {
            columns: [
                "Узел и профиль",
                "Ответы",
                "Сопоставлено",
                "Изменилось",
                "Без пары",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            rows: comparisons
                .iter()
                .map(|row| {
                    let profile = row["profile"]
                        .as_str()
                        .filter(|name| !name.is_empty())
                        .unwrap_or("Профиль не указан");
                    vec![
                        format!("{}\n{profile}", dash(&row["asset"])),
                        format!("{} → {}", row["before"], row["after"]),
                        format!("{}\nИной ответ · {}", row["matched"], row["unresolved"]),
                        format!("{}\ntrue ↔ false · {}", row["changed"], row["opposite"]),
                        format!("{} → {}", row["unpaired_before"], row["unpaired_after"]),
                    ]
                })
                .collect(),
            widths: vec![124.0, 82.0, 104.0, 104.0, 82.0],
        });
        items.push(TextPdfItem::Text(
            "«Иной ответ» означает, что хотя бы один результат в паре отличается от true и false. Такие пары тоже могут измениться. Без пары остаются в том числе несовместимые и неоднозначные записи.".into(),
        ));
    }
    if let Some(sources) = context["sources"]
        .as_array()
        .filter(|rows| !rows.is_empty())
    {
        items.push(TextPdfItem::Section("Происхождение данных".into()));
        for item in sources {
            let mut lines = vec![format!(
                "{} · {}",
                item["source_side"].as_str().unwrap_or(""),
                item["id"].as_str().unwrap_or("")
            )];
            if let Some(text) = item["time_text"].as_str().filter(|s| !s.is_empty()) {
                lines.push(text.to_string());
            }
            for (key, name) in [("sha256", "SHA-256"), ("origin_id", "Исходный снимок")]
            {
                if let Some(value) = item[key].as_str().filter(|s| !s.is_empty()) {
                    lines.push(format!("{name} · {value}"));
                }
            }
            for (name, revision) in item["revisions"]
                .as_object()
                .into_iter()
                .flat_map(|map| map.iter())
            {
                if let Some(value) = revision.as_str().filter(|s| !s.is_empty()) {
                    lines.push(format!("{} · {value}", name.to_uppercase()));
                }
            }
            items.push(TextPdfItem::Text(lines.join("\n")));
        }
    }
    items
}

fn render_pdf(context: &Value) -> Result<Vec<u8>, AuthError> {
    crate::oval_export::render_text_pdf_blocks("Сравнение запусков AuditLedger", pdf_items(context))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(id: &str, name: &str) -> SavedRun {
        SavedRun {
            id: id.into(),
            task_id: "task".into(),
            created_at: chrono::DateTime::parse_from_rfc3339("2026-12-17T03:04:05.123456Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
            name: name.into(),
            payload: json!({}),
            result: json!({}),
        }
    }

    #[test]
    fn directions_are_never_netted_in_the_export() {
        let mut stats = crate::oval_compare::AnswerQuality::default();
        let mut rows = Vec::new();
        for (i, (a, b)) in [
            ("true", "true"),
            ("true", "unknown"),
            ("true", "not evaluated"),
            ("true", "false"),
            ("false", "true"),
            ("false", "unknown"),
            ("false", "unknown"),
        ]
        .into_iter()
        .enumerate()
        {
            let make = |answer: &str| {
                json!({
                    "evaluation":{"parts":[{"profile":"alpha", "rules_sha256":"a".repeat(64)}]},
                    "results":[{"source_profile":"alpha","id":"oval:fixture:def:1","source_instance":"1",
                                "version":"1","result":answer}]
                })
            };
            rows.extend(crate::oval_compare::recorded_summary(
                &format!("host-{i}"),
                &make(a),
                &make(b),
                true,
                &mut stats,
            ));
        }
        let old = run("old", "Ранний");
        let new = run("new", "Поздний");
        let mut delta = json!({
            "managed":true,"same_scope":true,"complete":true,"paired":7,"skipped":0,"nodes":[],
            "findings":[],"oval":{},"windows_oval_comparison":rows,"windows_oval_quality":stats.summary()
        });
        let html = String::from_utf8(render(&delta, &old, &new, "html").unwrap().0).unwrap();
        let items = pdf_items(&context(&delta, &old, &new).unwrap());
        let text = items
            .iter()
            .filter_map(|v| match v {
                TextPdfItem::Text(s) => Some(s.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" ");
        for view in [&html, &text] {
            assert!(view.contains("Переходов в unknown из true — 1, из false — 2"));
            assert!(view.contains("В раннем запуске — 4, в позднем — 2"));
            assert!(view.contains("Сохранили true — 1, перешли в true — 1"));
            assert!(view.contains("Переходов из true — 3"));
            assert!(view.contains("(false — 1, unknown — 1, not evaluated — 1)"));
        }
        for k in [
            "timing",
            "true_answers",
            "unknown_after_true",
            "unknown_after_false",
        ] {
            delta["windows_oval_quality"]
                .as_object_mut()
                .unwrap()
                .remove(k);
        }
        let legacy = String::from_utf8(render(&delta, &old, &new, "html").unwrap().0).unwrap();
        assert!(!legacy.contains("Переходов в unknown из true"));
        assert!(!legacy.contains("Переходов из true"));
        assert!(
            render(&delta, &old, &new, "pdf")
                .unwrap()
                .0
                .starts_with(b"%PDF-")
        );
    }

    #[test]
    fn quality_in_html_and_pdf_uses_the_same_aggregate_as_the_comparison() {
        let make = |status: &str| {
            json!({
                "evaluation":{"parts":[{"profile":"alpha", "rules_sha256":"a".repeat(64)}]},
                "results":[{"source_profile":"alpha","id":"oval:fixture:def:1","source_instance":"1",
                            "version":"1","result":status,"title":"private title"}]
            })
        };
        let mut quality = crate::oval_compare::AnswerQuality::default();
        let mut rows = crate::oval_compare::recorded_summary(
            "host",
            &make("false"),
            &make("unknown"),
            true,
            &mut quality,
        );
        quality.record_timing(true, None, None, &rows);
        rows.extend(crate::oval_compare::recorded_summary(
            "other",
            &make("true"),
            &Value::Null,
            false,
            &mut quality,
        ));
        let delta = json!({
            "managed":true,"same_scope":true,"complete":true,"paired":1,"skipped":1,"nodes":[],
            "findings":[],"oval":{},"windows_oval_comparison":rows,"windows_oval_quality":quality.summary()
        });
        let early = run("old", "Ранний");
        let late = run("new", "Поздний");
        let html = String::from_utf8(render(&delta, &early, &late, "html").unwrap().0).unwrap();
        let data = context(&delta, &early, &late).unwrap();
        let items = pdf_items(&data);
        assert!(items.iter().any(
            |item| matches!(item, TextPdfItem::Table { columns, rows, .. }
            if columns[0] == "Исходные данные" && rows[0] == ["Один и тот же исходный снимок", "1", "1"])
        ));
        assert!(html.contains("Один и тот же исходный снимок"));
        assert!(items.iter().any(
            |item| matches!(item, TextPdfItem::Table { columns, rows, .. }
            if columns.len() == 7 && rows.len() == 6 && rows[1][3] == "1")
        ));
        let text = items
            .iter()
            .filter_map(|v| match v {
                TextPdfItem::Section(s) | TextPdfItem::Text(s) => Some(s.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" ");
        for view in [&text, &html] {
            assert!(view.contains("Как изменились ответы"));
            assert!(view.contains("Когда собраны данные"));
            assert!(view.contains("не подтверждают независимый сбор"));
            assert!(view.contains("Почему строки остались без пары"));
            assert!(!view.contains("private title"));
        }
        assert!(
            render(&delta, &early, &late, "pdf")
                .unwrap()
                .0
                .starts_with(b"%PDF-")
        );
    }

    #[test]
    fn invalid_sections_cannot_be_mistaken_for_unchanged_results() {
        let old = run("old", "Ранний");
        let new = run("new", "Поздний");
        let delta = json!({
            "managed":true, "same_scope":true, "paired":1, "skipped":0, "complete":true, "nodes":[],
            "findings":[],"oval":{}, "windows_oval_comparison":[],
            "windows_audit_incomplete":{"before":2,"after":1},
            "windows_oval_incomplete":[{"asset":"192.0.2.15","side":"before","declared":null,
                                        "observed":0,"invalid_rows":true,"invalid_section":true}]
        });
        let html = String::from_utf8(render(&delta, &old, &new, "html").unwrap().0).unwrap();
        let items = pdf_items(&context(&delta, &old, &new).unwrap());
        let text = items
            .iter()
            .filter_map(|v| match v {
                TextPdfItem::Section(s) | TextPdfItem::Text(s) => Some(s.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" ");
        for view in [&text, &html] {
            assert!(view.contains("Часть сведений о находках повреждена"));
            assert!(view.contains("Ранний запуск — 2, поздний — 1"));
            assert!(view.contains("Повреждён раздел Windows OVAL"));
            assert!(!view.contains("изменений находок не обнаружено"));
            assert!(!view.contains("Как изменились ответы"));
        }
    }

    #[test]
    fn recorded_incomplete_only_exports_diagnostics_without_inventing_profile_rows() {
        let old = run("old", "Ранний");
        let new = run("new", "Поздний");
        let delta = json!({
            "managed":true, "same_scope":true, "complete":true, "paired":0, "skipped":1,
            "finding_count":0, "oval":{}, "nodes":[], "findings":[], "windows_oval_comparison":[],
            "windows_oval_incomplete":[
                {"asset":"192.0.2.100", "side":"before","declared":3,"observed":0,"invalid_rows":false},
                {"asset":"192.0.2.100", "side":"after","declared":null,"observed":0,"invalid_rows":true}
            ]
        });
        let html = String::from_utf8(render(&delta, &old, &new, "html").unwrap().0).unwrap();
        assert!(html.contains("href=\"#windows-oval-title\""));
        let data = context(&delta, &old, &new).unwrap();
        let items = pdf_items(&data);
        let pdf = items
            .iter()
            .filter_map(|item| match item {
                TextPdfItem::Text(text) | TextPdfItem::Section(text) => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        for text in [&html, &pdf] {
            assert_eq!(
                text.matches("Сверка сохранённых ответов Windows OVAL")
                    .count(),
                1
            );
            assert!(text.contains("192.0.2.100"));
            assert!(text.contains("ранний запуск"));
            assert!(text.contains("поздний запуск"));
            assert!(text.contains("Заявлено строк — 3, доступно — 0"));
            assert!(text.contains("Заявленное число строк неизвестно"));
            assert!(text.contains("Повреждён список ответов"));
            assert!(!text.contains("Профиль не указан"));
            assert!(!text.contains("true ↔ false"));
        }
        assert!(render_pdf(&data).unwrap().starts_with(b"%PDF-"));
    }

    #[test]
    fn saved_oval_origins_and_windows_answers_are_distinct_from_findings() {
        let old = run("old", "Ранний");
        let new = run("new", "Поздний");
        let profile = "w".repeat(63);
        let delta = json!({
            "managed":true, "same_scope":true, "complete":true, "paired":1, "skipped":0,
            "finding_count":2, "oval":{"introduced":1, "inconclusive":1}, "nodes":[],
            "findings":[
                {"asset":"192.0.2.10", "id":"oval:fixture:def:1", "references":["CVE-2099-0001"], "title":"Пример",
                 "status":"introduced", "source_profile":"alpha", "instance":"1"},
                {"asset":"192.0.2.10", "id":"oval:fixture:def:2", "references":[],
                 "status":"inconclusive", "source_profile":"<beta>", "instance":"73", "source_instance":"7"}
            ],
            "windows_oval_comparison":[
                {"asset":"192.0.2.10", "profile":profile, "before":103, "after":105, "matched":90,
                 "changed":17, "opposite":4, "unresolved":36, "unpaired_before":13, "unpaired_after":15},
                {"asset":"192.0.2.11", "profile":"", "before":0, "after":1, "matched":0,
                 "changed":0, "opposite":0, "unresolved":0, "unpaired_before":0, "unpaired_after":1}
            ]
        });
        let html = String::from_utf8(render(&delta, &old, &new, "html").unwrap().0).unwrap();
        assert!(html.contains("Профиль alpha · исходный экземпляр 1"));
        assert!(html.contains("oval:fixture:def:1"));
        assert!(html.contains("Профиль &lt;beta&gt; · исходный экземпляр 7"));
        assert!(html.contains("Сверка сохранённых ответов Windows OVAL"));
        assert!(html.contains("true ↔ false · 4"));
        assert!(!html.contains("экземпляр 73"));
        let data = context(&delta, &old, &new).unwrap();
        let items = pdf_items(&data);
        let tables = items
            .iter()
            .filter_map(|item| match item {
                TextPdfItem::Table { rows, .. } => Some(rows),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(tables.len(), 2);
        assert!(tables[0][0][1].contains("oval:fixture:def:1"));
        assert!(tables[0][0][1].contains("Профиль alpha\nИсходный экземпляр 1"));
        assert!(tables[0][1][1].contains("Профиль <beta>\nИсходный экземпляр 7"));
        assert!(!tables[0][1][1].contains("экземпляр 73"));
        assert_eq!(
            tables[1][0][0].replace('\n', ""),
            format!("192.0.2.10{profile}")
        );
        assert_eq!(tables[1][0][1], "103 → 105");
        assert_eq!(tables[1][0][2], "90\nИной ответ · 36");
        assert_eq!(tables[1][0][3], "17\ntrue ↔ false · 4");
        assert_eq!(tables[1][0][4], "13 → 15");
        assert_eq!(tables[1][1][0], "192.0.2.11\nПрофиль не указан");
        assert!(render_pdf(&data).unwrap().starts_with(b"%PDF-"));
    }

    #[test]
    fn source_order_and_receipt_times_are_labelled_without_changing_the_input() {
        let older = run("old", "Ранний");
        let newer = run("new", "Поздний");
        let early =
            json!({"id":"z-first", "captured_at":"2026-12-01T09:00:00Z", "time_kind":"received"});
        let late =
            json!({"id":"a-last", "captured_at":"2026-12-02T09:00:00Z", "time_kind":"observed"});
        let shared =
            json!({"id":"shared", "captured_at":"private-value", "time_kind":"unverified"});
        let delta = json!({
            "managed":true, "same_scope":true, "complete":true, "paired":2, "skipped":0,
            "finding_count":2, "oval":{"resolved":2}, "nodes":[],
            "findings":[
                {"before_provenance":early,"after_provenance":late, "status":"resolved","asset":"example","id":"1"},
                {"before_provenance":shared,"after_provenance":shared, "status":"resolved","asset":"example","id":"2"}
            ]
        });
        let data = context(&delta, &older, &newer).unwrap();
        assert!(
            data["delta"]["findings"][0]["before_provenance"]
                .get("source_side")
                .is_none()
        );
        assert_eq!(data["sources"].as_array().unwrap().len(), 3);
        assert_eq!(data["sources"][0]["id"], "z-first");
        assert_eq!(data["sources"][1]["id"], "a-last");
        let pdf = pdf_items(&data)
            .into_iter()
            .filter_map(|item| {
                if let TextPdfItem::Text(value) = item {
                    Some(value)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let html = String::from_utf8(render(&delta, &older, &newer, "html").unwrap().0).unwrap();
        for view in [&html, &pdf] {
            assert!(view.contains("Снимок принят"));
            assert!(view.contains("Время сбора"));
            assert!(view.contains("Время сбора не подтверждено"));
            assert_eq!(view.matches("Оба запуска").count(), 1);
            assert!(!view.contains("private-value"));
        }
    }

    #[test]
    fn pdf_uses_seconds_tables_unknown_statuses_and_provenance() {
        let older = run("old", "Ранний");
        let newer = run("new", "Поздний");
        let delta = json!({
            "managed":true, "same_scope":true, "complete":true, "paired":1, "skipped":0,
            "finding_count":1, "oval":{"resolved":1},
            "nodes":[{"asset":"192.0.2.10", "before":"mystery", "after":null}],
            "findings":[{
                "asset":"192.0.2.10", "id":"CVE-2099-0050", "references":["CVE-2099-0050"],
                "title":"Эталон", "status":"resolved", "reason":"Записана исправленная версия",
                "before_version":"1.1", "after_version":"1.2",
                "before_provenance":{"id":"snapshot-old", "sha256":"a".repeat(64), "captured_at":"2026-12-01T00:00:00Z", "revisions":{"cve":"one"}},
                "after_provenance":{"id":"snapshot-new", "sha256":"b".repeat(64), "captured_at":"2026-12-02T00:00:00Z", "revisions":{"cve":"two"}}
            }]
        });
        let context = context(&delta, &older, &newer).unwrap();
        let items = pdf_items(&context);
        let first_text = match &items[0] {
            TextPdfItem::Text(value) => value,
            _ => panic!("run metadata must be text"),
        };
        assert!(
            first_text.contains("2026-12-17T03:04:05+00:00"),
            "{first_text}"
        );
        assert!(!first_text.contains("123456"), "{first_text}");
        assert!(first_text.contains("\n2026-12-17T03:04:05+00:00 · old"));
        let html = String::from_utf8(render(&delta, &older, &newer, "html").unwrap().0).unwrap();
        assert!(html.contains("2026-12-17T03:04:05Z"));
        let tables = items
            .iter()
            .filter_map(|item| match item {
                TextPdfItem::Table { columns, rows, .. } => Some((columns, rows)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(tables.len(), 2);
        assert_eq!(tables[0].0, &["Узел", "Ранний запуск", "Поздний запуск"]);
        assert_eq!(tables[0].1[0][1], "mystery");
        assert_eq!(tables[0].1[0][2], "Нет данных");
        assert_eq!(
            tables[1].0,
            &[
                "Узел",
                "Находка и версии",
                "Результат и основание",
                "Идентификаторы источников"
            ]
        );
        assert!(tables[1].1[0][1].contains("1.1 → 1.2"));
        assert!(!tables[1].1[0][1].contains("Профиль"));
        assert!(tables[1].1[0][2].contains("Записана исправленная версия"));
        assert_eq!(tables[1].1[0][3], "snapshot-old → snapshot-new");
        let pdf = render_pdf(&context).unwrap();
        assert!(pdf.starts_with(b"%PDF-"));
    }
}
