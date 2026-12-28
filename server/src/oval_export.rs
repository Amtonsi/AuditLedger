use std::{fmt::Write as _, path::PathBuf};

use printpdf::{Color, Line, Mm, PdfDocument, PdfLayerIndex, PdfPageIndex, Point, Rgb};
use serde_json::{Value, json};

use crate::auth::AuthError;

mod pdf_layout;
mod pdf_unicode;
use pdf_layout::Metrics;

const RESULT_ORDER: [&str; 6] = [
    "true",
    "false",
    "unknown",
    "error",
    "not evaluated",
    "not applicable",
];

fn text(value: &Value) -> Option<String> {
    match value {
        Value::Null | Value::Bool(false) => None,
        Value::String(value) if value.is_empty() => None,
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn metadata_row(rows: &mut Vec<Value>, key: &str, label: &str, value: Option<String>) {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        rows.push(json!([key, label, value]));
    }
}

pub(crate) fn report_context(saved: &Value) -> Result<Value, AuthError> {
    let report = saved["report"].clone();
    if !report.is_object() {
        return Err(AuthError::Unavailable);
    }
    let evaluation = report
        .get("evaluation")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let signature = evaluation
        .get("signature")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let targeted = evaluation
        .get("targeted")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let collector = saved["collector_evidence"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    let mut metadata = Vec::new();
    let platform = match saved["platform"].as_str() {
        Some("windows") => Some("Windows".into()),
        Some("linux") => Some("Linux".into()),
        _ => None,
    };
    metadata_row(&mut metadata, "asset", "Узел", text(&saved["asset"]));
    metadata_row(&mut metadata, "platform", "Платформа", platform);
    metadata_row(
        &mut metadata,
        "os",
        "Операционная система",
        text(&report["os"]),
    );
    metadata_row(&mut metadata, "host", "Имя в отчёте", text(&report["host"]));
    metadata_row(
        &mut metadata,
        "addresses",
        "Адреса из отчёта",
        report["addresses"]
            .as_array()
            .map(|rows| rows.iter().filter_map(text).collect::<Vec<_>>().join(", ")),
    );
    metadata_row(
        &mut metadata,
        "source",
        "Источник",
        text(&saved["source_name"]),
    );
    metadata_row(
        &mut metadata,
        "engine",
        "Средство проверки",
        text(&report["engine"]),
    );
    metadata_row(
        &mut metadata,
        "schema",
        "Версия OVAL",
        text(&report["schema"]),
    );
    metadata_row(
        &mut metadata,
        "completed_at",
        "Время по отчёту",
        text(&report["completed_at"]),
    );
    metadata_row(
        &mut metadata,
        "created_at",
        "Сохранён в проекте",
        text(&saved["created_at"]),
    );
    metadata_row(
        &mut metadata,
        "input_sha256",
        "SHA-256 отчёта OVAL",
        text(&saved["input_sha256"]),
    );
    let mode = evaluation.get("mode").and_then(Value::as_str).unwrap_or("");
    let mode_label = match mode {
        "altex-recorded" => "ALTEX по сохранённым характеристикам",
        "windows-recorded" => "Windows OVAL по сохранённым характеристикам",
        "windows-targeted" => "Точечная оценка Windows OVAL",
        "imported-with-definitions" => {
            "Импорт готового результата с метаданными подписанных определений"
        }
        other => other,
    };
    metadata_row(
        &mut metadata,
        "mode",
        "Режим обработки",
        Some(mode_label.into()),
    );
    for (key, label, value) in [
        ("facts_at", "Время сбора фактов", evaluation.get("facts_at")),
        (
            "facts_sha256",
            "SHA-256 характеристик",
            evaluation.get("facts_sha256"),
        ),
        (
            "definitions_sha256",
            "SHA-256 определений",
            evaluation.get("definitions_sha256"),
        ),
        (
            "origin_report_id",
            "Исходный отчёт",
            targeted.get("origin_report_id"),
        ),
        (
            "supplemental_at",
            "Время точечного сбора",
            targeted.get("collected_at"),
        ),
        (
            "signature_algorithm",
            "Алгоритм проверенной подписи",
            signature.get("algorithm"),
        ),
        (
            "signature_key_bits",
            "Размер ключа подписи, бит",
            signature.get("key_bits"),
        ),
        (
            "spki_sha256",
            "SHA-256 открытого ключа",
            signature.get("spki_sha256"),
        ),
        (
            "oval_profile",
            "Профиль правил OVAL",
            signature.get("profile"),
        ),
        (
            "oval_signer",
            "SHA-256 ключа профиля",
            signature.get("sha256"),
        ),
        (
            "oval_source_sha256",
            "SHA-256 исходного ZIP ФСТЭК",
            signature.get("source_sha256"),
        ),
        (
            "oval_verification",
            "Проверка происхождения OVAL",
            signature.get("verification"),
        ),
        (
            "collector_name",
            "Сборщик с проверенной подписью",
            collector.get("name"),
        ),
        (
            "collector_signed_at",
            "Время подписи сборщика",
            collector.get("signed_at"),
        ),
        (
            "collector_public_key_sha256",
            "SHA-256 ключа сборщика",
            collector.get("fingerprint"),
        ),
        (
            "collector_input_sha256",
            "SHA-256 подписанного файла",
            collector.get("sha256"),
        ),
    ] {
        metadata_row(&mut metadata, key, label, value.and_then(text));
    }
    if !targeted.is_empty() {
        let supplemental_sha256 = targeted
            .get("evidence")
            .filter(|value| !value.is_null())
            .and_then(|_| targeted.get("evidence_sha256"))
            .and_then(text);
        metadata_row(
            &mut metadata,
            "supplemental_sha256",
            "SHA-256 дополнительных фактов",
            supplemental_sha256,
        );
        metadata_row(
            &mut metadata,
            "supplemental_facts",
            "Собрано дополнительных фактов",
            Some(format!(
                "{} из {}",
                targeted["collected"].as_u64().unwrap_or(0),
                targeted["requested"].as_u64().unwrap_or(0)
            )),
        );
    }
    if let Some(coverage) = evaluation.get("coverage") {
        metadata_row(
            &mut metadata,
            "coverage",
            "Покрытие объектов OVAL",
            Some(format!(
                "{} доступны · {} неполны · {} без записи в снимке",
                coverage["available"].as_u64().unwrap_or(0),
                coverage["incomplete"].as_u64().unwrap_or(0),
                coverage["missing"].as_u64().unwrap_or(0)
            )),
        );
        if let Some(d) = coverage.get("diagnostics").and_then(Value::as_object) {
            let count = |key: &str| d.get(key).and_then(Value::as_u64).unwrap_or(0);
            metadata_row(
                &mut metadata,
                "object_statuses",
                "Результаты сбора",
                Some(format!(
                    "Подтверждено отсутствие {} · неприменимо {} · ошибки сбора {} · не собрано {} · частичные данные {}",
                    count("confirmed_absent"), count("not_applicable"), count("error"),
                    count("not_collected"), count("partial")
                )),
            );
            if count("mentions_absence") > 0 || count("mentions_error") > 0 {
                metadata_row(
                    &mut metadata,
                    "object_links",
                    "Ссылки в сообщениях об ошибках",
                    Some(format!(
                        "На отсутствующий объект {} · на другой объект с ошибкой {}",
                        count("mentions_absence"), count("mentions_error")
                    )),
                );
            }
        }
    }

    let labels_value = crate::reports::result_labels();
    let mut labels = serde_json::Map::new();
    let mut counts = Vec::new();
    let count_labels = RESULT_ORDER
        .into_iter()
        .map(str::to_owned)
        .chain(["unclassified".into(), "non_vulnerability".into()]);
    for key in count_labels {
        let label = labels_value
            .get(&key)
            .and_then(|value| value.get(1))
            .and_then(Value::as_str)
            .unwrap_or(if key == "unclassified" {
                "Без класса"
            } else {
                "Другой класс"
            });
        labels.insert(key.clone(), json!(label));
        let count = report["counts"]
            .get(&key)
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if count > 0 {
            counts.push(json!([key, label, count]));
        }
    }
    let (mut results, supporting): (Vec<_>, Vec<_>) = report["results"]
        .as_array()
        .into_iter()
        .flatten()
        .cloned()
        .partition(crate::oval::is_vulnerability);
    results.sort_by_key(|row| row["result"].as_str() != Some("true"));
    Ok(json!({
        "id": saved["id"], "title": format!("Отчёт OVAL · {}", saved["asset"].as_str().unwrap_or("")),
        "metadata": metadata, "total": report["total"], "counts": counts, "results": results,
        "supporting_results": supporting,
        "policy_results": report["policy_results"].as_array().cloned().unwrap_or_default(),
        "packages": report["packages"].as_array().cloned().unwrap_or_default(),
        "labels": Value::Object(labels), "reasons": crate::reports::evaluation_reasons(),
    }))
}

fn clean_xml(value: &str) -> String {
    value
        .chars()
        .filter_map(|character| match character {
            '\u{0}'..='\u{8}'
            | '\u{b}'
            | '\u{c}'
            | '\u{e}'..='\u{1f}'
            | '\u{fffe}'
            | '\u{ffff}' => Some('\u{fffd}'),
            other => Some(other),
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

pub(crate) fn render_xml(report: &Value) -> Result<Vec<u8>, AuthError> {
    let mut output = format!(
        "<?xml version='1.0' encoding='utf-8'?>\n<auditledger_node_report version=\"1\" id=\"{}\">",
        escaped(report["id"].as_str().unwrap_or(""))
    );
    output.push_str("<metadata>");
    for row in report["metadata"].as_array().into_iter().flatten() {
        if let (Some(key), Some(value)) = (
            row.get(0).and_then(Value::as_str),
            row.get(2).and_then(Value::as_str),
        ) {
            element(&mut output, key, value);
        }
    }
    output.push_str("</metadata>");
    let _ = write!(
        output,
        "<counts total=\"{}\">",
        report["total"].as_u64().unwrap_or(0)
    );
    for row in report["counts"].as_array().into_iter().flatten() {
        let _ = write!(
            output,
            "<count status=\"{}\">{}</count>",
            escaped(row[0].as_str().unwrap_or("")),
            row[2].as_u64().unwrap_or(0)
        );
    }
    output.push_str("</counts>");
    for group in ["results", "supporting_results"] {
        let rows = report[group].as_array().map(Vec::as_slice).unwrap_or_default();
        if group == "supporting_results" && rows.is_empty() {
            continue;
        }
        let _ = write!(output, "<{group}>");
        for row in rows {
            let class = if crate::oval::is_vulnerability(row) {
                String::new()
            } else {
                format!(" class=\"{}\"", escaped(row["class"].as_str().unwrap_or("unclassified")))
            };
            let _ = write!(
                output,
                "<result id=\"{}\" version=\"{}\" instance=\"{}\" status=\"{}\"{}>",
                escaped(row["id"].as_str().unwrap_or("")),
                escaped(row["version"].as_str().unwrap_or("")),
                escaped(row["instance"].as_str().unwrap_or("")),
                escaped(row["result"].as_str().unwrap_or("")),
                class
            );
            for field in ["title", "description", "remediation", "severity", "cvss"] {
                if let Some(value) = row[field].as_str().filter(|value| !value.is_empty()) {
                    element(&mut output, field, value);
                }
            }
            for reference in row["references"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                let _ = write!(output, "<reference id=\"{}\"/>", escaped(reference));
            }
            for product in row["products"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                element(&mut output, "product", product);
            }
            for test in row["tests"].as_array().into_iter().flatten() {
                let _ = write!(
                    output,
                    "<criterion id=\"{}\" status=\"{}\"",
                    escaped(test["id"].as_str().unwrap_or("")),
                    escaped(test["result"].as_str().unwrap_or(""))
                );
                if let Some(reason) = test["reason"].as_str().filter(|value| !value.is_empty()) {
                    let _ = write!(output, " reason=\"{}\"", escaped(reason));
                }
                output.push_str("/>");
            }
            output.push_str("</result>");
        }
        let _ = write!(output, "</{group}>");
    }
    let policies = report["policy_results"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if !policies.is_empty() {
        output.push_str("<policy_results>");
        for row in policies {
            let _ = write!(
                output,
                "<result id=\"{}\" version=\"{}\" instance=\"{}\" status=\"{}\" class=\"{}\">",
                escaped(row["id"].as_str().unwrap_or("")),
                escaped(row["version"].as_str().unwrap_or("")),
                escaped(row["instance"].as_str().unwrap_or("")),
                escaped(row["result"].as_str().unwrap_or("")),
                escaped(row["class"].as_str().unwrap_or(""))
            );
            element(&mut output, "title", row["title"].as_str().unwrap_or(""));
            for reference in row["references"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                let _ = write!(output, "<reference id=\"{}\"/>", escaped(reference));
            }
            output.push_str("</result>");
        }
        output.push_str("</policy_results>");
    }
    output.push_str("</auditledger_node_report>\n");
    Ok(output.into_bytes())
}

pub(crate) fn render_html(report: &Value) -> Result<Vec<u8>, AuthError> {
    crate::templates::render(
        "node_report_export.html",
        minijinja::Value::from_serialize(report),
    )
    .map(String::into_bytes)
    .map_err(|error| {
        eprintln!("OVAL HTML export failed: {error}");
        AuthError::Unavailable
    })
}

#[derive(Clone, Copy)]
enum PdfStyle {
    Title,
    Section,
    Finding,
    Body,
    Detail,
}

pub(crate) enum TextPdfItem {
    Text(String),
    Section(String),
    Table {
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
        widths: Vec<f32>,
    },
}

enum PdfBlock {
    Text(PdfStyle, String),
    Table {
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
        widths: Vec<f32>,
    },
}

fn pdf_story(report: &Value) -> Vec<(PdfStyle, String)> {
    let mut story = vec![(
        PdfStyle::Title,
        report["title"].as_str().unwrap_or("Отчёт OVAL").into(),
    )];
    for row in report["metadata"].as_array().into_iter().flatten() {
        story.push((
            PdfStyle::Body,
            format!(
                "{} · {}",
                row[1].as_str().unwrap_or(""),
                row[2].as_str().unwrap_or("")
            ),
        ));
    }
    story.push((
        PdfStyle::Section,
        format!(
            "Результатов OVAL · {}",
            report["total"].as_u64().unwrap_or(0)
        ),
    ));
    for row in report["counts"].as_array().into_iter().flatten() {
        story.push((
            PdfStyle::Body,
            format!(
                "{} · {}",
                row[1].as_str().unwrap_or(""),
                row[2].as_u64().unwrap_or(0)
            ),
        ));
    }
    story.push((PdfStyle::Section, "Проверки уязвимостей".into()));
    let results = report["results"].as_array().cloned().unwrap_or_default();
    if results.is_empty() {
        story.push((
            PdfStyle::Body,
            "В отчёте нет результатов класса «уязвимость».".into(),
        ));
    }
    for row in results {
        let id = row["id"].as_str().unwrap_or("");
        let title = row["title"].as_str().unwrap_or("");
        story.push((
            PdfStyle::Finding,
            if title.is_empty() {
                id.into()
            } else {
                title.into()
            },
        ));
        let prefix = if title.is_empty() {
            String::new()
        } else {
            format!("{id} · ")
        };
        let outcome = report["labels"][row["result"].as_str().unwrap_or("")]
            .as_str()
            .unwrap_or(row["result"].as_str().unwrap_or(""));
        story.push((
            PdfStyle::Body,
            format!(
                "{prefix}версия {} · экземпляр {} · {outcome}",
                row["version"].as_str().unwrap_or(""),
                row["instance"].as_str().unwrap_or("")
            ),
        ));
        let references = row["references"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        if !references.is_empty() {
            story.push((PdfStyle::Detail, references));
        }
        for (field, label) in [
            ("severity", "Уровень"),
            ("cvss", "CVSS"),
            ("description", "Описание"),
            ("remediation", "Устранение"),
        ] {
            if let Some(value) = row[field].as_str().filter(|value| !value.is_empty()) {
                story.push((PdfStyle::Detail, format!("{label} · {value}")));
            }
        }
        for test in row["tests"].as_array().into_iter().flatten() {
            let reason = test["reason"].as_str().unwrap_or("");
            let plain = report["reasons"][reason].as_str().unwrap_or("");
            let explanation = if test["result"] == "unknown" {
                report["reasons"][format!("unknown.{reason}")].as_str().unwrap_or(plain)
            } else {
                plain
            };
            story.push((
                PdfStyle::Detail,
                format!(
                    "{} · {}{}",
                    test["id"].as_str().unwrap_or(""),
                    test["result"].as_str().unwrap_or(""),
                    if explanation.is_empty() {
                        "".into()
                    } else {
                        format!(" · {explanation}")
                    }
                ),
            ));
        }
    }
    if let Some(rows) = report["supporting_results"].as_array().filter(|rows| !rows.is_empty()) {
        story.push((PdfStyle::Section, "Вспомогательные определения OVAL".into()));
        for row in rows {
            let value = |key: &str| row[key].as_str().unwrap_or("");
            story.push((
                PdfStyle::Body,
                format!(
                    "{} · версия {} · экземпляр {} · {} · {}",
                    value("id"), value("version"), value("instance"), value("class"), value("result")
                ),
            ));
        }
    }
    let policies = report["policy_results"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if !policies.is_empty() {
        story.push((PdfStyle::Section, "Исправления и конфигурация".into()));
        for row in policies {
            story.push((
                PdfStyle::Finding,
                row["title"]
                    .as_str()
                    .filter(|value| !value.is_empty())
                    .unwrap_or(row["id"].as_str().unwrap_or(""))
                    .into(),
            ));
            story.push((
                PdfStyle::Body,
                format!(
                    "{} · {}",
                    row["class_label"].as_str().unwrap_or(""),
                    row["label"].as_str().unwrap_or("")
                ),
            ));
        }
    }
    story
}

fn pdf_font_path() -> Option<PathBuf> {
    let windows = std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:/Windows"));
    [
        windows.join("Fonts/arial.ttf"),
        PathBuf::from("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        PathBuf::from("/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf"),
        PathBuf::from("/usr/share/fonts/dejavu/DejaVuSans.ttf"),
        PathBuf::from("/System/Library/Fonts/Supplemental/Arial.ttf"),
    ]
    .into_iter()
    .find(|path| path.is_file())
}

fn ink(red: u8, green: u8, blue: u8) -> Color {
    Color::Rgb(Rgb::new(
        f32::from(red) / 255.0,
        f32::from(green) / 255.0,
        f32::from(blue) / 255.0,
        None,
    ))
}

fn divider(layer: &printpdf::PdfLayerReference, y: f32) {
    layer.set_outline_color(ink(156, 181, 193));
    layer.set_outline_thickness(0.5);
    layer.add_line(Line {
        points: vec![
            (Point::new(Mm(16.0), Mm(y)), false),
            (Point::new(Mm(194.0), Mm(y)), false),
        ],
        is_closed: false,
    });
}

fn pdf_footer(
    doc: &printpdf::PdfDocumentReference,
    page: PdfPageIndex,
    layer: PdfLayerIndex,
    font: &printpdf::IndirectFontRef,
    number: usize,
) {
    let layer = doc.get_page(page).get_layer(layer);
    divider(&layer, 15.5);
    layer.set_fill_color(ink(60, 84, 99));
    layer.use_text(
        format!("AuditLedger · Страница {number}"),
        8.0,
        Mm(16.0),
        Mm(10.0),
        font,
    );
}

const BODY_MM: f32 = 177.0;
const BODY_SIZE: f32 = 10.0;
const BODY_LEADING: f32 = 4.8;
const CELL_SIZE: f32 = 8.0;
const CELL_LEADING: f32 = 4.2;
const CELL_SPACE: f32 = 1.5;

fn table_widths(widths: &[f32]) -> Option<Vec<f32>> {
    let total = widths.iter().sum::<f32>();
    if !total.is_finite() || total <= 0.0 || widths.iter().any(|width| *width <= 0.0) {
        return None;
    }
    Some(widths.iter().map(|width| width / total * 178.0).collect())
}

fn pdf_table_cells(cells: &[String], widths: &[f32], metrics: &Metrics<'_>) -> Vec<Vec<String>> {
    cells
        .iter()
        .zip(widths)
        .map(|(value, width)| metrics.lines(value, (width - 2.0).max(1.0), CELL_SIZE))
        .collect()
}

fn row_lines(cells: &[Vec<String>]) -> usize {
    cells.iter().map(Vec::len).max().unwrap_or(1)
}

// Look only as far as a short section. Longer tables may continue on the next
// page, but their caption and first row must stay together when possible.
fn section_space(blocks: &[PdfBlock], metrics: &Metrics<'_>) -> f32 {
    const SHORT: f32 = 105.;
    let mut span = 0.0f32;
    let mut minimum = 10.0f32;
    for block in blocks {
        match block {
            PdfBlock::Text(PdfStyle::Body, value) => {
                if value.len() > 8192 {
                    return minimum;
                }
                span += metrics.lines(value, BODY_MM, BODY_SIZE).len() as f32 * BODY_LEADING;
            }
            PdfBlock::Table {
                columns,
                rows,
                widths,
            } => {
                let Some(widths) = table_widths(widths) else {
                    return minimum;
                };
                for (i, row) in std::iter::once(columns).chain(rows).enumerate() {
                    if row.iter().any(|v| v.len() > 8192) {
                        return minimum;
                    }
                    let cells = pdf_table_cells(row, &widths, metrics);
                    span += row_lines(&cells) as f32 * CELL_LEADING + CELL_SPACE;
                    if i == 1 {
                        minimum = span.clamp(10., 55.);
                    }
                    if span > SHORT {
                        return minimum;
                    }
                }
            }
            _ => break,
        }
        if span > SHORT {
            return minimum;
        }
    }
    span.max(minimum)
}

fn draw_pdf_table_line(
    doc: &printpdf::PdfDocumentReference,
    page: PdfPageIndex,
    layer: PdfLayerIndex,
    font: &printpdf::IndirectFontRef,
    cells: &[Vec<String>],
    widths: &[f32],
    line: usize,
    y: f32,
) {
    let mut x = 16.0;
    for (cell, width) in cells.iter().zip(widths) {
        if let Some(value) = cell.get(line) {
            doc.get_page(page)
                .get_layer(layer)
                .use_text(value, CELL_SIZE, Mm(x), Mm(y), font);
        }
        x += width;
    }
}

#[allow(clippy::too_many_arguments)]
fn render_pdf_table(
    doc: &printpdf::PdfDocumentReference,
    mut page: PdfPageIndex,
    mut layer: PdfLayerIndex,
    font: &printpdf::IndirectFontRef,
    metrics: &Metrics<'_>,
    page_number: &mut usize,
    y: &mut f32,
    columns: Vec<String>,
    rows: Vec<Vec<String>>,
    widths: Vec<f32>,
) -> Result<(PdfPageIndex, PdfLayerIndex), AuthError> {
    if columns.is_empty()
        || columns.len() != widths.len()
        || rows.iter().any(|row| row.len() != columns.len())
    {
        return Err(AuthError::Unavailable);
    }
    let widths = table_widths(&widths).ok_or(AuthError::Unavailable)?;
    let header = pdf_table_cells(&columns, &widths, metrics);
    let header_height = row_lines(&header) as f32 * CELL_LEADING + CELL_SPACE;
    let page_capacity = 280.0 - 20.0 - header_height;
    if page_capacity < 0.0 {
        return Err(AuthError::Unavailable);
    }
    let draw_header = |page, layer, y: &mut f32| {
        let band = doc.get_page(page).get_layer(layer);
        band.set_fill_color(ink(13, 82, 103));
        for line in 0..row_lines(&header) {
            draw_pdf_table_line(doc, page, layer, font, &header, &widths, line, *y);
            *y -= CELL_LEADING;
        }
        divider(&band, *y + 2.6);
        band.set_fill_color(ink(26, 39, 48));
        *y -= CELL_SPACE;
    };
    let new_page = |page, layer, page_number: &mut usize, y: &mut f32| {
        pdf_footer(doc, page, layer, font, *page_number);
        *page_number += 1;
        *y = 280.0;
        doc.add_page(Mm(210.0), Mm(297.0), "Report")
    };
    if rows.is_empty() {
        if *y < 20.0 + header_height {
            (page, layer) = new_page(page, layer, page_number, y);
        }
        draw_header(page, layer, y);
        return Ok((page, layer));
    }
    let mut first = true;
    for row in rows {
        let cells = pdf_table_cells(&row, &widths, metrics);
        let lines = row_lines(&cells);
        let span = (lines.saturating_sub(1)) as f32 * CELL_LEADING;
        // Keep ordinary rows together. Exceptionally tall rows can span pages.
        let minimum = if span <= page_capacity { span } else { 0.0 };
        let needed = minimum + if first { header_height } else { 0.0 };
        if *y < 20.0 + needed {
            (page, layer) = new_page(page, layer, page_number, y);
            first = true;
        }
        if first {
            draw_header(page, layer, y);
            first = false;
        }
        for line in 0..lines {
            if *y < 20.0 {
                (page, layer) = new_page(page, layer, page_number, y);
                draw_header(page, layer, y);
            }
            draw_pdf_table_line(doc, page, layer, font, &cells, &widths, line, *y);
            *y -= CELL_LEADING;
        }
        *y -= CELL_SPACE;
    }
    Ok((page, layer))
}

fn render_pdf_blocks(title: &str, blocks: Vec<PdfBlock>) -> Result<Vec<u8>, AuthError> {
    let font_path = pdf_font_path().ok_or(AuthError::Unavailable)?;
    let bytes = std::fs::read(font_path).map_err(|_| AuthError::Unavailable)?;
    let metrics = Metrics::new(&bytes).ok_or(AuthError::Unavailable)?;
    let (doc, mut page, mut layer) = PdfDocument::new(title, Mm(210.0), Mm(297.0), "Report");
    let font = doc
        .add_external_font(bytes.as_slice())
        .map_err(|_| AuthError::Unavailable)?;
    let mut y = 280.0;
    let mut page_number = 1;
    let mut blocks = blocks.into_iter();
    while let Some(block) = blocks.next() {
        match block {
            PdfBlock::Text(style, value) => {
                let (size, indent, leading) = match style {
                    PdfStyle::Title => (20.0, 16.0, 9.0),
                    PdfStyle::Section => (13.0, 16.0, 7.0),
                    PdfStyle::Finding => (11.0, 16.0, 5.5),
                    PdfStyle::Body => (BODY_SIZE, 16.0, BODY_LEADING),
                    PdfStyle::Detail => (9.0, 20.0, 4.5),
                };
                let lines = metrics.lines(&value, BODY_MM - (indent - 16.0), size);
                let reserve = match style {
                    PdfStyle::Section => {
                        lines.len() as f32 * leading + section_space(blocks.as_slice(), &metrics)
                    }
                    PdfStyle::Title => lines.len() as f32 * leading + 10.,
                    PdfStyle::Body if lines.len() <= 6 => {
                        (lines.len().saturating_sub(1)) as f32 * leading
                    }
                    _ => 0.,
                }
                .min(260.);
                if matches!(style, PdfStyle::Section) && y < 280.0 {
                    y -= 3.0;
                }
                for (i, line) in lines.iter().enumerate() {
                    let reserve = if i == 0 { reserve } else { 0. };
                    if y < 20.0 + reserve && y < 280.0 {
                        pdf_footer(&doc, page, layer, &font, page_number);
                        (page, layer) = doc.add_page(Mm(210.0), Mm(297.0), "Report");
                        page_number += 1;
                        y = 280.0;
                    }
                    let current = doc.get_page(page).get_layer(layer);
                    current.set_fill_color(match style {
                        PdfStyle::Title => ink(21, 48, 68),
                        PdfStyle::Section => ink(13, 82, 103),
                        _ => ink(26, 39, 48),
                    });
                    current.use_text(line.as_str(), size, Mm(indent), Mm(y), &font);
                    y -= leading;
                }
                if matches!(style, PdfStyle::Title) {
                    y -= 1.5;
                }
            }
            PdfBlock::Table {
                columns,
                rows,
                widths,
            } => {
                (page, layer) = render_pdf_table(
                    &doc,
                    page,
                    layer,
                    &font,
                    &metrics,
                    &mut page_number,
                    &mut y,
                    columns,
                    rows,
                    widths,
                )?;
            }
        }
    }
    pdf_footer(&doc, page, layer, &font, page_number);
    let output = doc.save_to_bytes().map_err(|_| AuthError::Unavailable)?;
    pdf_with_title(output, title)
}

fn pdf_with_title(mut bytes: Vec<u8>, title: &str) -> Result<Vec<u8>, AuthError> {
    use printpdf::lopdf::{Document, Object, StringFormat};

    // printpdf 0.7 writes raw UTF-8 into the Info dictionary. PDF 1.3
    // readers treat a text string without a BOM as PDFDocEncoding.
    // Edit only our own newly rendered document. Let the PDF writer rebuild
    // object offsets so that embedded fonts and page streams stay intact.
    let mut doc = Document::load_mem(&bytes).map_err(|_| AuthError::Unavailable)?;
    let changed = pdf_unicode::fix_font_maps(&mut doc)?;
    if title.is_ascii() && !changed {
        return Ok(bytes);
    }
    let info = doc
        .trailer
        .get(b"Info")
        .and_then(Object::as_reference)
        .map_err(|_| AuthError::Unavailable)?;
    let metadata = doc
        .get_object_mut(info)
        .and_then(Object::as_dict_mut)
        .map_err(|_| AuthError::Unavailable)?;
    let encoded = std::iter::once(0xfeffu16)
        .chain(title.encode_utf16())
        .flat_map(u16::to_be_bytes)
        .collect();
    metadata.set("Title", Object::String(encoded, StringFormat::Hexadecimal));
    bytes.clear();
    doc.save_to(&mut bytes)
        .map_err(|_| AuthError::Unavailable)?;
    Ok(bytes)
}

fn render_pdf_story(title: &str, story: Vec<(PdfStyle, String)>) -> Result<Vec<u8>, AuthError> {
    render_pdf_blocks(
        title,
        story
            .into_iter()
            .map(|(style, value)| PdfBlock::Text(style, value))
            .collect(),
    )
}

pub(crate) fn render_text_pdf_blocks(
    title: &str,
    items: Vec<TextPdfItem>,
) -> Result<Vec<u8>, AuthError> {
    let blocks = std::iter::once(PdfBlock::Text(PdfStyle::Title, title.to_owned()))
        .chain(items.into_iter().map(|item| match item {
            TextPdfItem::Text(value) => PdfBlock::Text(PdfStyle::Body, value),
            TextPdfItem::Section(value) => PdfBlock::Text(PdfStyle::Section, value),
            TextPdfItem::Table {
                columns,
                rows,
                widths,
            } => PdfBlock::Table {
                columns,
                rows,
                widths,
            },
        }))
        .collect();
    render_pdf_blocks(title, blocks)
}

pub(crate) fn render_pdf(report: &Value) -> Result<Vec<u8>, AuthError> {
    render_pdf_story(
        report["title"].as_str().unwrap_or("Отчёт OVAL"),
        pdf_story(report),
    )
}

pub(crate) fn render_text_pdf(title: &str, lines: &[String]) -> Result<Vec<u8>, AuthError> {
    let story = std::iter::once((PdfStyle::Title, title.to_owned()))
        .chain(lines.iter().cloned().map(|line| (PdfStyle::Body, line)))
        .collect();
    render_pdf_story(title, story)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdf_line_breaks_respect_utf8_whitespace_boundaries() {
        let wrap_pdf = |value: &str, limit| pdf_layout::wrap(value, limit, |_| 1);
        for separator in [' ', '\t', '\u{a0}', '\u{202f}', '\u{3000}'] {
            assert_eq!(wrap_pdf(&format!("А{separator}Б"), 3), ["А", "Б"]);
            assert_eq!(
                wrap_pdf(&format!("Привет{separator}мир"), 7),
                ["Привет", "мир"]
            );
        }
        assert_eq!(wrap_pdf("док\nтекст", 8), ["док", "текст"]);
        assert_eq!(wrap_pdf("1234", 2), ["12", "34"]);
    }

    fn saved() -> Value {
        json!({"id":"report-1", "asset":"192.0.2.25", "platform":"windows", "source_name":"QA",
            "created_at":"2026-12-13T00:00:00+00:00", "input_sha256":"abc", "collector_evidence":null,
            "report":{"total":1, "counts":{"true":1}, "host":"LAB", "results":[{
                "id":"oval:test:def:1", "version":"1", "instance":"1", "result":"true", "title":"A < B",
                "references":["CVE-2099-0001"], "tests":[{"id":"oval:test:tst:1", "result":"true", "reason":"comparison"}]
            }], "policy_results":[]}})
    }

    #[test]
    fn exporting_context_preserves_class_and_instance_without_claiming_a_vulnerability() {
        let mut saved = saved();
        let row = &mut saved["report"]["results"][0];
        row["class"] = json!("inventory");
        row["instance"] = json!("560");
        saved["report"]["counts"] = json!({"non_vulnerability":1});
        let report = report_context(&saved).unwrap();
        assert_eq!(report["results"], json!([]));
        assert_eq!(report["supporting_results"][0]["class"], "inventory");
        let xml = String::from_utf8(render_xml(&report).unwrap()).unwrap();
        assert!(xml.contains("<results></results><supporting_results><result "));
        assert!(xml.contains("instance=\"560\" status=\"true\" class=\"inventory\""));
        let html = String::from_utf8(render_html(&report).unwrap()).unwrap();
        assert!(html.contains("Вспомогательные определения OVAL"));
        assert!(!html.contains("Условие уязвимости выполнено"));
        let story = pdf_story(&report);
        assert!(story.iter().any(|(_, line)| line.contains("560 · inventory · true")));
        assert!(!story.iter().any(|(_, line)| line.contains("Условие уязвимости выполнено")));
    }

    #[test]
    fn unresolved_tests_explain_missing_data_without_rewriting_the_result() {
        let mut saved = saved();
        saved["report"]["counts"] = json!({"unknown":1});
        let row = &mut saved["report"]["results"][0];
        row["result"] = json!("unknown");
        row["tests"] = json!([
            {"id":"oval:test:tst:1", "result":"unknown", "reason":"comparison"},
            {"id":"oval:test:tst:2", "result":"unknown", "reason":"object_missing"},
            {"id":"oval:test:tst:3", "result":"unknown", "reason":"collection"},
            {"id":"oval:test:tst:4", "result":"false", "reason":"comparison"}
        ]);
        let report = report_context(&saved).unwrap();
        let html = String::from_utf8(render_html(&report).unwrap()).unwrap();
        let lines = pdf_story(&report);
        for phrase in [
            "Для сравнения не хватило данных.", "Отсутствие объекта на узле не подтверждено.",
            "Статус сбора не позволяет сделать вывод.", "Сравнение со значением из снимка",
        ] {
            assert_eq!(html.matches(phrase).count(), 1);
            assert_eq!(lines.iter().filter(|(_, text)| text.contains(phrase)).count(), 1);
        }
        let xml = String::from_utf8(render_xml(&report).unwrap()).unwrap();
        assert!(xml.contains(r#"reason="comparison""#));
        assert!(!xml.contains("unknown.comparison"));
    }

    #[test]
    fn html_export_handles_missing_and_empty_packages() {
        for packages in [None, Some(json!([]))] {
            let mut saved = saved();
            if let Some(packages) = packages {
                saved["report"]["packages"] = packages;
            }
            let context = report_context(&saved).unwrap();
            assert_eq!(context["packages"], json!([]));
            let html = String::from_utf8(render_html(&context).unwrap()).unwrap();
            assert!(!html.contains("Инвентаризация пакетов"));
        }
    }

    #[test]
    fn html_export_includes_nonempty_packages_with_escaped_values() {
        let mut saved = saved();
        saved["report"]["packages"] = json!([{
            "name": "QA <package> & Co",
            "version": "1.0\"><script>alert(1)</script>",
            "architecture": "x86_64 & <qa>"
        }]);
        let context = report_context(&saved).unwrap();
        assert_eq!(context["packages"], saved["report"]["packages"]);
        let html = String::from_utf8(render_html(&context).unwrap()).unwrap();
        assert!(html.contains("Инвентаризация пакетов · 1"));
        assert!(html.contains("QA &lt;package&gt; &amp; Co"));
        assert!(html.contains("1.0&quot;&gt;"));
        assert!(html.contains("&lt;script&gt;alert(1)"));
        assert!(html.contains("x86_64 &amp; &lt;qa&gt;"));
        assert!(!html.contains("QA <package> & Co"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("x86_64 & <qa>"));
    }

    #[test]
    fn coverage_export_keeps_counts_without_collector_messages() {
        let mut snapshot = saved();
        snapshot["report"]["evaluation"] = json!({"coverage":{
            "available":4,"incomplete":3,"missing":2,
            "examples":[{"id":"DO_NOT_EXPORT_RAW_MESSAGE"}],
            "diagnostics":{"confirmed_absent":4,"not_applicable":0,"error":2,
                           "not_collected":1,"partial":0,"mentions_absence":1,"mentions_error":1}
        }});
        let context = report_context(&snapshot).unwrap();
        for bytes in [render_html(&context).unwrap(), render_xml(&context).unwrap()] {
            let text = String::from_utf8(bytes).unwrap();
            assert!(text.contains("Подтверждено отсутствие 4"));
            assert!(text.contains("ошибки сбора 2"));
            assert!(text.contains("На отсутствующий объект 1"));
            assert!(text.contains("на другой объект с ошибкой 1"));
            assert!(text.contains("2 без записи в снимке"));
            assert!(!text.contains("DO_NOT_EXPORT_RAW_MESSAGE"));
        }
    }

    fn title_from_reader(bytes: &[u8]) -> String {
        let doc = printpdf::lopdf::Document::load_mem(bytes).unwrap();
        let info = doc.trailer.get(b"Info").unwrap().as_reference().unwrap();
        let title = doc
            .get_object(info)
            .unwrap()
            .as_dict()
            .unwrap()
            .get(b"Title")
            .unwrap()
            .as_str()
            .unwrap();
        if let Some(bytes) = title.strip_prefix(&[0xfe, 0xff]) {
            assert_eq!(bytes.len() % 2, 0);
            let units = bytes
                .chunks_exact(2)
                .map(|unit| u16::from_be_bytes([unit[0], unit[1]]))
                .collect::<Vec<_>>();
            String::from_utf16(&units).unwrap()
        } else {
            assert!(title.is_ascii(), "non-ASCII title is missing UTF-16BE BOM");
            String::from_utf8(title.to_owned()).unwrap()
        }
    }

    #[test]
    fn pdf_document_title_round_trips_in_readers_independently_of_page_fonts() {
        for title in [
            "Аудит защищённости узла",
            "Проверка (№ 1) · 𐐀",
            "AuditLedger (test)",
        ] {
            let bytes = render_text_pdf(title, &["Fixture".into()]).unwrap();
            assert_eq!(title_from_reader(&bytes), title);
        }
        let bytes =
            crate::managed_audit_report::render_pdf(&crate::managed_audit_report::rich_snapshot())
                .unwrap();
        assert_eq!(title_from_reader(&bytes), "Аудит защищённости узла");
    }

    #[test]
    fn exports_normalized_html_xml_and_unicode_pdf() {
        let context = report_context(&saved()).unwrap();
        assert_eq!(context["metadata"][0][2], "192.0.2.25");
        let xml = String::from_utf8(render_xml(&context).unwrap()).unwrap();
        assert!(xml.contains("<title>A &lt; B</title>"));
        assert!(xml.contains("<reference id=\"CVE-2099-0001\"/>"));
        let html = String::from_utf8(render_html(&context).unwrap()).unwrap();
        assert!(html.contains("Отчёт OVAL"));
        assert!(html.contains("A &lt; B"));
        let pdf = render_pdf(&context).unwrap();
        assert!(pdf.starts_with(b"%PDF-"));
        assert!(pdf.len() > 10_000);
        assert_eq!(title_from_reader(&pdf), context["title"].as_str().unwrap());
    }
}
