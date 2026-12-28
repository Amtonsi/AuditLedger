//! Printed version of a saved inventory. Never serialize arbitrary JSON into a cell:
//! credentials, raw observations and collector diagnostics stay out of the PDF.
use super::*;
use crate::oval_export::{TextPdfItem, render_text_pdf_blocks};

const TITLE: &str = "Аудит защищённости узла";
const MISSING: &str = "—";

pub(super) fn render(snapshot: &Value) -> Result<Vec<u8>, AuthError> {
    render_text_pdf_blocks(TITLE, document(snapshot)?)
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

// Zero and false are observations. Missing and structured values are not.
fn display(value: &Value) -> String {
    match value {
        Value::String(s) if !s.trim().is_empty() => s.to_owned(),
        Value::Number(n) => n.to_string(),
        Value::Bool(true) => "Да".into(),
        Value::Bool(false) => "Нет".into(),
        _ => MISSING.into(),
    }
}

fn parts<const N: usize>(fields: [&str; N]) -> String {
    fields
        .into_iter()
        .filter(|v| !v.trim().is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

fn names(values: &Value) -> String {
    list(values)
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn level(row: &Value) -> &'static str {
    SEVERITIES
        .iter()
        .find(|(key, _)| *key == string(row, "severity"))
        .map(|(_, label)| *label)
        .unwrap_or("Без уровня")
}

fn assessment(row: &Value) -> String {
    let cves = names(&row["ids"]);
    let bdu = names(&row["bdu_ids"]);
    if cves.is_empty() && bdu.is_empty() {
        application_state(string(row, "status")).into()
    } else {
        parts([&bdu, &cves])
    }
}

// The shared renderer wraps on ASCII spaces. Normalize non-breaking spaces,
// tabs and input line breaks before handing over any saved text.
fn clean(value: &str) -> String {
    let mut text = value.split_whitespace().collect::<Vec<_>>().join(" ");
    text.retain(|c| {
        !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    });
    if text.is_empty() {
        MISSING.to_owned()
    } else {
        text
    }
}

// The shared renderer counts characters, so a long name made up of wide
// glyphs can reach the next column. Estimate advances in tenths of an em,
// leaving room between columns. Preserve words unless one cannot fit.
fn wrapped(value: &str, width_mm: f32, size_pt: f32) -> String {
    fn advance(c: char) -> usize {
        match c {
            ' ' | '.' | ',' | ':' | 'i' | 'l' => 3,
            'W' | 'M' | 'Ш' | 'Щ' | 'Ж' | 'Ю' | 'Ы' | 'Ф' | 'Д' | 'ш' | 'щ' | 'ж' | 'ю' | 'ы'
            | 'ф' | 'm' | 'w' | '—' => 10,
            '0'..='9' | 'a'..='z' | 'а'..='я' | 'ё' => 6,
            'A'..='Z' | 'А'..='Я' | 'Ё' => 8,
            _ => 10,
        }
    }
    let limit = (width_mm * 72.0 / (25.4 * size_pt) * 9.0) as usize;
    let text = clean(value);
    if text.len() * 10 <= limit {
        return text;
    }
    let mut out = String::with_capacity(text.len());
    let mut used = 0;
    for word in text.split(' ') {
        if used != 0 {
            if used + advance(' ') + word.chars().map(advance).sum::<usize>() > limit {
                out.push('\n');
                used = 0;
            } else {
                out.push(' ');
                used += advance(' ');
            }
        }
        for c in word.chars() {
            if used + advance(c) > limit {
                out.push('\n');
                used = 0;
            }
            out.push(c);
            used += advance(c);
        }
    }
    out
}

#[derive(Default)]
struct Story(Vec<TextPdfItem>);

impl Story {
    fn section(&mut self, label: &str) {
        self.0.push(TextPdfItem::Section(clean(label)));
    }

    fn text(&mut self, value: impl AsRef<str>) {
        self.0
            .push(TextPdfItem::Text(wrapped(value.as_ref(), 178., 10.)));
    }

    fn note(&mut self, label: &str, value: &str) {
        if !value.trim().is_empty() {
            self.text(format!("{label} · {value}"));
        }
    }

    // The row and column counts agree at compile time. Tables remain one
    // block so that the shared renderer repeats their headers on each page.
    fn table<const N: usize>(
        &mut self,
        columns: [&str; N],
        widths: [f32; N],
        rows: impl IntoIterator<Item = [String; N]>,
    ) {
        let total: f32 = widths.iter().sum();
        let cell = |value: &str, width: f32| wrapped(value, width * 178. / total, 8.);
        let rows: Vec<Vec<String>> = rows
            .into_iter()
            .map(|row| {
                row.iter()
                    .zip(widths)
                    .map(|(s, width)| cell(s, width))
                    .collect()
            })
            .collect();
        if rows.is_empty() {
            self.text("В снимке нет записей для этого раздела.");
        } else {
            self.0.push(TextPdfItem::Table {
                columns: columns
                    .into_iter()
                    .zip(widths)
                    .map(|(s, width)| cell(s, width))
                    .collect(),
                rows,
                widths: widths.into(),
            });
        }
    }

    fn properties(&mut self, values: Vec<(&str, String)>) {
        self.table(
            ["Параметр", "Значение"],
            [52., 126.],
            values
                .into_iter()
                .map(|(label, value)| [label.into(), value]),
        );
    }
}

fn metadata(out: &mut Story, snapshot: &Value) {
    let report = &snapshot["report"];
    let build = section_value(&report["audit"]["sections"], "build");
    let mut fields = vec![
        (
            "Узел",
            [
                string(snapshot, "hostname"),
                string(report, "hostname"),
                string(report, "host"),
            ]
            .into_iter()
            .find(|name| !name.trim().is_empty())
            .unwrap_or(MISSING)
            .into(),
        ),
        (
            "Адрес",
            if string(snapshot, "asset").trim().is_empty() {
                display(&snapshot["address"])
            } else {
                display(&snapshot["asset"])
            },
        ),
        ("Операционная система", display(&report["os"])),
        ("Снимок", display(&snapshot["id"])),
        ("Сохранён", display(&snapshot["captured_at"])),
        ("Факты собраны", display(&report["facts_captured_at"])),
    ];
    let transport = string(snapshot, "transport");
    if matches!(
        transport,
        "rpc" | "winrm" | "winrm-http" | "ssh" | "offline" | "smb" | "agent"
    ) {
        fields.push(("Источник", transport_label(transport).into()));
    }
    if !build["build"].is_null() && !build["revision"].is_null() {
        fields.push((
            "Рабочая сборка",
            format!(
                "{}.{}",
                display(&build["build"]),
                display(&build["revision"])
            ),
        ));
    } else if !report["release"].is_null() {
        fields.push(("Версия ОС", display(&report["release"])));
    }
    for (label, field) in [
        ("SHA-256 снимка", &snapshot["sha256"]),
        ("Имя DNS", &report["node_identity"]["dns_name"]),
        ("NetBIOS", &report["node_identity"]["netbios_name"]),
        (
            "Исходный снимок",
            report["reassessment"]
                .get("origin_snapshot_id")
                .unwrap_or(&snapshot["origin_snapshot_id"]),
        ),
    ] {
        if field.is_string() {
            fields.push((label, display(field)));
        }
    }
    let signature = &report["input_signature"];
    if signature.is_object() {
        fields.extend([
            ("Издатель снимка", display(&signature["name"])),
            ("Время подписи", display(&signature["signed_at"])),
            ("SHA-256 входного файла", display(&signature["sha256"])),
        ]);
        if signature["encoding"] == "gzip" {
            fields.push((
                "Сжатый снимок gzip",
                format!(
                    "{} байт при передаче, {} байт после распаковки",
                    display(&signature["file_bytes"]),
                    display(&signature["payload_bytes"])
                ),
            ));
        }
    }
    out.properties(fields);
}

fn document(snapshot: &Value) -> Result<Vec<TextPdfItem>, AuthError> {
    let report = &snapshot["report"];
    if !report.is_object() {
        return Err(AuthError::Unavailable);
    }
    let mut out = Story::default();
    metadata(&mut out, snapshot);
    if oval_section(report, "linux_oval").is_some_and(Value::is_object) {
        linux_oval(&mut out, snapshot)?;
        return Ok(out.0);
    }
    let audit = &report["audit"];
    // Only normalized records can be annotated by the existing presentation
    // helpers. Never discard malformed records and then claim full coverage.
    for field in [
        &report["software"],
        &audit["vulnerability_matches"],
        &audit["bdu_only"],
        &audit["process_assessment"],
        &audit["sections"]["system_files"]["value"]["files"],
        &audit["sections"]["services"]["value"]["entries"],
    ] {
        if !field.is_null()
            && !field
                .as_array()
                .is_some_and(|v| v.iter().all(Value::is_object))
        {
            return Err(AuthError::Unavailable);
        }
    }
    let order = FindingOrder::new(audit);
    let tables = audit_tables(report, audit, &order, &InventoryAssessment::new(audit));
    overview(&mut out, audit, &order.matches);
    windows_oval(&mut out, report);
    configuration(&mut out, snapshot, &tables);
    accounts_and_services(&mut out, &tables);
    network_and_processes(&mut out, snapshot, &tables);
    files(&mut out, report, &tables);
    findings(&mut out, report, &order.matches, &tables);
    inventory(&mut out, report, &tables);
    Ok(out.0)
}

fn linux_oval(out: &mut Story, snapshot: &Value) -> Result<(), AuthError> {
    let report = &snapshot["report"];
    let oval = &report["linux_oval"];
    let context = linux_context(snapshot, oval)?;
    out.section("Linux OVAL · данные снимка");
    out.note("Результатов OVAL", &display(&oval["total"]));
    out.note("SHA-256 результатов", string(oval, "results_sha256"));
    for row in list(&context["counts"]) {
        out.note(row[1].as_str().unwrap_or("Результат"), &display(&row[2]));
    }
    for (key, title) in [
        ("results", "Проверки уязвимостей"),
        ("supporting_results", "Другие классы OVAL"),
        ("policy_results", "Исправления и конфигурация"),
    ] {
        let results = list(&context[key]);
        if results.is_empty() && key != "results" {
            continue;
        }
        out.section(title);
        out.table(
            ["Определение", "Версия / экземпляр", "Название", "Результат"],
            [47., 30., 63., 38.],
            results.iter().map(|row| {
                [
                    display(&row["id"]),
                    format!(
                        "{} / {}",
                        display(&row["version"]),
                        display(&row["instance"])
                    ),
                    parts([string(row, "title"), &names(&row["references"])]),
                    display(&context["labels"][string(row, "result")]),
                ]
            }),
        );
    }
    out.section("Полная инвентаризация ПО");
    out.table(
        ["Пакет", "Версия", "Архитектура"],
        [81., 64., 33.],
        list(&context["packages"]).iter().map(|row| {
            [
                display(&row["name"]),
                display(&row["version"]),
                display(&row["architecture"]),
            ]
        }),
    );
    Ok(())
}

fn overview(out: &mut Story, audit: &Value, matches: &[Value]) {
    out.section("Сводка рисков по версиям ПО и ОС");
    if audit["catalog_status"] == "unavailable" {
        out.text("Для этого снимка редакция CVE недоступна.");
    } else if audit["catalog_status"] != "evaluated" {
        out.text("Оценка по каталогу CVE не подтверждена. Доступные результаты инвентаризации приведены ниже.");
    }
    if matches.is_empty() {
        out.text("В снимке нет записей о совпадениях по версиям.");
    } else {
        out.text(format!(
            "Сохранено совпадений · {}. {}",
            matches.len(),
            SEVERITIES
                .iter()
                .map(|(key, label)| {
                    let count = matches
                        .iter()
                        .filter(|entry| string(entry, "severity") == *key)
                        .count();
                    format!("{label} · {count}")
                })
                .collect::<Vec<_>>()
                .join(", ")
        ));
        out.text("Продукты с наивысшим риском · до пяти позиций");
        out.table(
            ["Продукт", "Версия", "Макс. риск", "Записей"],
            [75., 38., 38., 27.],
            product_risks(matches).iter().take(5).map(|group| {
                [
                    display(&group[0][0]),
                    display(&group[0][1]),
                    level(&group[1][0]).into(),
                    list(&group[1]).len().to_string(),
                ]
            }),
        );
    }
    if !matches.is_empty() {
        out.text("Проверьте настройки узла. От них может зависеть применимость предварительных совпадений по версии.");
    }
    let counts = &audit["applicability_counts"];
    if counts.is_object() {
        for (status, label) in [
            ("confirmed", "Подтверждено"),
            ("probable", "Вероятно"),
            ("insufficient", "Недостаточно данных"),
            ("not_applicable", "Неприменимо"),
        ] {
            if let Some(count) = counts[status].as_u64() {
                out.note(label, &count.to_string());
            }
        }
    }
    if let Some(sources) = audit["catalogs"].as_object().filter(|s| !s.is_empty()) {
        out.table(
            ["Каталог", "Редакция", "Охват", "Записей"],
            [38., 78., 36., 26.],
            sources.iter().map(|(name, source)| {
                [
                    name.to_uppercase(),
                    display(&source["revision_label"]),
                    match string(source, "coverage") {
                        "complete" => "Полный",
                        "selection" => "Выборка",
                        _ => MISSING,
                    }
                    .into(),
                    display(&source["record_count"]),
                ]
            }),
        );
    }
}

fn windows_oval(out: &mut Story, report: &Value) {
    let oval = oval_section(report, "windows_oval").unwrap_or(&Value::Null);
    let warnings = list(&report["warnings"]);
    let unavailable = warnings.iter().any(|w| w == "windows_oval_unavailable");
    let incomplete = warnings.iter().any(|w| w == "windows_oval_incomplete");
    let facts = match &report["registry_facts"] {
        Value::Array(rows) => rows.len(),
        Value::Object(entries) => entries.len(),
        _ => 0,
    };
    if !oval.is_object() && facts == 0 && !unavailable && !incomplete {
        return;
    }
    out.section("Windows OVAL · данные снимка");
    if unavailable {
        out.text("Не удалось выполнить расчёт Windows OVAL.");
    }
    if incomplete {
        out.text("Для части объектов или правил Windows OVAL недостаточно данных.");
    }
    if facts == 0 {
        out.text("Отдельные наблюдения реестра отсутствуют. Подтвердить отсутствие ключей или значений нельзя.");
    } else {
        out.text(format!("Записей реестра с результатом сбора · {facts}"));
        if report["registry_facts_inherited"] == true {
            out.note(
                "Перенесены из предыдущего этапа обхода. Время сбора",
                &display(&report["registry_facts_at"]),
            );
        }
    }
    let evaluation = &oval["evaluation"];
    out.note("Время расчёта", string(evaluation, "evaluated_at"));
    if !evaluation["reused_from_snapshot"].is_null() && evaluation["reused_from_snapshot"] != false
    {
        out.text("Использован расчёт предыдущего снимка с теми же фактами и правилами.");
    }
    let views = list(&evaluation["registry_views"]);
    if !views.is_empty() {
        out.table(
            [
                "Реестр Windows",
                "Найдено",
                "Отсутствие подтверждено",
                "Недоступно или противоречиво",
            ],
            [37., 29., 53., 59.],
            views.iter().map(|view| {
                [
                    match string(view, "windows_view") {
                        "64_bit" => "64 бита",
                        "32_bit" => "32 бита",
                        _ => MISSING,
                    }
                    .into(),
                    display(&view["present"]),
                    display(&view["absent"]),
                    display(&view["unavailable"]),
                ]
            }),
        );
    }
    let counts = &oval["counts"];
    if counts.as_object().is_some_and(|v| !v.is_empty()) {
        out.table(
            ["Правила класса «Уязвимость»", "Количество"],
            [111., 67.],
            [
                ("true", "Условие выполнено"),
                ("false", "Условие не выполнено"),
                ("unknown", "Неизвестно"),
                ("error", "Ошибка"),
                ("not evaluated", "Не вычислено"),
                ("not applicable", "Неприменимо"),
            ]
            .map(|(key, label)| {
                [
                    label.into(),
                    counts.get(key).map(display).unwrap_or_else(|| "0".into()),
                ]
            }),
        );
        let policies = list(&oval["policy_results"]).len();
        out.text(format!("Другие классы OVAL · {}{}. Без класса · {}. Эти результаты не входят в число уязвимостей.",
            counts["non_vulnerability"].as_u64().unwrap_or(0),
            if policies > 0 { format!(", из них исправления и конфигурация · {policies}") } else { String::new() },
            counts["unclassified"].as_u64().unwrap_or(0)));
    }
    for part in list(&evaluation["parts"]) {
        let coverage = &part["coverage"];
        out.note("Профиль OVAL", &display(&part["profile"]));
        out.note("SHA-256 правил", string(part, "rules_sha256"));
        if let Some(reassigned) = part["reassigned_instances"].as_u64().filter(|&n| n > 0) {
            out.text(format!("Повторяющихся определений с новым номером · {reassigned}. Исходные номера сохранены."));
        }
        if coverage.is_object() {
            out.text(format!(
                "Доступно {} · неполных {} · нет в снимке {}",
                display(&coverage["available"]),
                display(&coverage["incomplete"]),
                display(&coverage["missing"])
            ));
            let d = &coverage["diagnostics"];
            if d.is_object() {
                out.text(format!("Подтверждено отсутствие {} · неприменимо {}. Ошибки сбора {} · не собрано {} · частичные данные {}",
                    display(&d["confirmed_absent"]), display(&d["not_applicable"]), display(&d["error"]),
                    display(&d["not_collected"]), display(&d["partial"])));
                if d["mentions_absence"].as_u64().unwrap_or(0) > 0
                    || d["mentions_error"].as_u64().unwrap_or(0) > 0
                {
                    out.text(format!("Ссылки в ошибках сбора на отсутствующий объект · {}, на другой объект с ошибкой · {}.",
                        display(&d["mentions_absence"]), display(&d["mentions_error"])));
                }
                let gaps = [
                    ("registry", "Реестр"),
                    ("file", "Файлы"),
                    ("service", "Службы"),
                    ("variable", "Переменные"),
                    ("text", "Текст"),
                    ("xml", "XML"),
                    ("cmdlet", "Командлеты"),
                    ("environment", "Среда"),
                    ("appx", "AppX"),
                    ("wmi", "WMI"),
                    ("other", "Прочее"),
                ]
                .into_iter()
                .filter_map(|(key, label)| {
                    d["gaps"][key]
                        .as_u64()
                        .map(|count| format!("{label} · {count}"))
                })
                .collect::<Vec<_>>();
                out.note("Нет данных или сбор неполный", &gaps.join(", "));
            }
        }
    }
    if !list(&evaluation["parts"]).is_empty() {
        out.text("Пробелы в данных не подтверждают отсутствие уязвимости.");
    }
}

fn configuration(out: &mut Story, snapshot: &Value, tables: &AuditTables) {
    out.section("Конфигурация и парольная политика");
    let report = &snapshot["report"];
    let coverage = snapshot_coverage(snapshot);
    if !coverage.is_empty() {
        out.text("Покрытие аудита по источникам");
        let supplement = &report["collection"]["supplement"];
        if !list(&supplement["adopted"]).is_empty() {
            out.note(
                "Разделы дополнены подписанным снимком от",
                &display(&supplement["captured_at"]),
            );
        }
        out.table(
            ["Раздел", "Источники и статусы", "Результат"],
            [45., 65., 68.],
            coverage.iter().map(|row| {
                [
                    display(&row["label"]),
                    strings(row.get("observations")).join(" / "),
                    parts([
                        string(row, "status"),
                        if row["adopted"] == true {
                            "из снимка"
                        } else {
                            ""
                        },
                        string(row, "note"),
                    ]),
                ]
            }),
        );
    }
    if !tables.findings.is_empty() {
        out.table(
            ["Риск", "Наблюдение", "Основание и рекомендации"],
            [32., 57., 89.],
            tables.findings.iter().map(|row| {
                [
                    level(row).into(),
                    display(&row["title"]),
                    parts([string(row, "evidence"), string(row, "remediation")]),
                ]
            }),
        );
    }
    let sections = &report["audit"]["sections"];
    let values = &tables.values["password_policy"]["values"];
    let fields = password_fields();
    if matches!(
        sections["password_policy"]["status"].as_str(),
        Some("collected" | "partial")
    ) && fields
        .as_object()
        .is_some_and(|f| f.keys().any(|k| display(&values[k]) != MISSING))
    {
        out.table(
            ["Параметр политики", "Обозначение", "Значение"],
            [83., 65., 30.],
            fields
                .as_object()
                .into_iter()
                .flatten()
                .map(|(key, label)| [display(label), key.clone(), display(&values[key])]),
        );
        if values["LockoutBadCount"].as_u64() == Some(0) {
            out.text("Блокировка отключена. При нулевом пороге длительность блокировки и окно сброса не действуют.");
        }
    } else {
        out.text("Значения парольной политики в снимке недоступны.");
    }
    let msi = &report["software_coverage"]["msi"];
    if matches!(msi["status"].as_str(), Some("unavailable" | "partial")) {
        out.note(
            "Windows Installer (MSI)",
            status_label(string(msi, "status")),
        );
        for (key, label) in [
            ("records", "Записей"),
            ("errors", "Ошибок"),
            ("hresult", "HRESULT"),
            ("native_status", "Код Windows"),
        ] {
            if let Some(code) = msi[key].as_i64().filter(|n| match key {
                "records" => *n >= 0 && msi["status"] == "partial",
                "errors" => *n > 0,
                "native_status" => (1..=u32::MAX as i64).contains(n),
                _ => (i32::MIN as i64..=u32::MAX as i64).contains(n),
            }) {
                out.note(label, &code.to_string());
            }
        }
    }
    let packages = section_value(sections, "servicing");
    if !list(&packages["packages"]).is_empty() {
        out.table(
            ["Пакет обслуживания CBS", "Тип", "Состояние"],
            [111., 32., 35.],
            list(&packages["packages"]).iter().map(|row| {
                [
                    display(&row["name"]),
                    display(&row["type"]),
                    display(&row["state"]),
                ]
            }),
        );
    }
}

fn accounts_and_services(out: &mut Story, tables: &AuditTables) {
    out.section("Учётные записи и службы");
    out.text("Локальные учётные записи");
    out.table(
        [
            "Имя",
            "Включена",
            "Блокировка",
            "Администратор",
            "Пароль обязателен",
        ],
        [51., 27., 30., 37., 33.],
        tables.accounts.iter().map(|row| {
            [
                display(&row["name"]),
                display(&row["enabled"]),
                display(&row["locked"]),
                display(&row["admin_group"]),
                display(&row["password_required"]),
            ]
        }),
    );
    let groups = list(&tables.values["local_accounts"]["groups"]);
    if !groups.is_empty() {
        out.table(
            ["Локальная группа", "Участников", "Состояние"],
            [83., 40., 55.],
            groups.iter().map(|row| {
                [
                    display(&row["name"]),
                    row["members"]
                        .as_u64()
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| MISSING.into()),
                    status_label(string(row, "status")).into(),
                ]
            }),
        );
    }
    out.text("Установленные службы");
    out.table(
        ["Служба и состояние", "Запуск", "Версия", "Находки"],
        [58., 28., 31., 61.],
        tables.services.iter().map(|row| {
            [
                parts([string(row, "name"), string(row, "state")]),
                display(&row["startup"]),
                display(&row["version"]),
                parts([
                    &assessment(&row["assessment"]),
                    if row["path_risk"] == true {
                        "Путь запуска требует проверки"
                    } else {
                        ""
                    },
                ]),
            ]
        }),
    );
}

fn network_and_processes(out: &mut Story, snapshot: &Value, tables: &AuditTables) {
    out.section("Топология сети и порты");
    let topology = &snapshot["report"]["audit"]["topology"];
    if snapshot["transport"] == "offline" {
        out.text(
            "Снимок загружен из папки. Доступность портов с сервера в этом запуске не проверялась.",
        );
    }
    if topology.is_object() {
        out.text(format!(
            "Область · {}. Метод · {}. Обнаружено узлов · {}.",
            display(&topology["scope"]),
            display(&topology["method"]),
            display(&topology["discovered"])
        ));
        let hosts = list(&topology["hosts"]);
        if !hosts.is_empty() {
            out.table(
                ["Найденный адрес", "Имя узла"],
                [57., 121.],
                hosts
                    .iter()
                    .map(|host| [display(&host["address"]), display(&host["hostname"])]),
            );
            if topology["discovered"]
                .as_u64()
                .is_some_and(|n| n > hosts.len() as u64)
            {
                out.text(format!("В снимке сохранено адресов · {}", hosts.len()));
            }
        }
    }
    out.table(
        ["Сокет", "Процесс и службы", "Доступ", "Риск и обоснование"],
        [38., 43., 42., 55.],
        tables.ports.iter().map(|row| {
            [
                format!(
                    "{} {} · {}",
                    display(&row["protocol"]),
                    display(&row["port"]),
                    display(&row["ip"])
                ),
                parts([
                    string(row, "process"),
                    string(row, "service"),
                    &names(&row["services"]),
                ]),
                match string(row, "reachability") {
                    "reachable" => "Доступен с сервера",
                    "refused" => "Соединение отклонено",
                    "unconfirmed" => "Доступ не подтверждён",
                    "unverified" => "Локальное наблюдение",
                    "local" => "Только loopback",
                    _ => MISSING,
                }
                .into(),
                parts([level(row), string(row, "explanation")]),
            ]
        }),
    );
    out.section("Процессы");
    let total = snapshot["report"]["audit"]["sections"]["processes"]["value"]["total"].as_u64();
    if let Some(total) = total.filter(|&n| n > tables.processes.len() as u64) {
        out.text(format!(
            "В отчёте показано {} из {total} процессов.",
            tables.processes.len()
        ));
    }
    out.table(
        ["PID и процесс", "Продукт и версия", "Применимость"],
        [70., 46., 62.],
        tables.processes.iter().map(|row| {
            [
                parts([
                    &display(&row["pid"]),
                    string(row, "name"),
                    string(row, "path"),
                ]),
                parts([string(row, "product"), string(row, "version")]),
                process_labels_value(row),
            ]
        }),
    );
}

fn evidence(row: &Value) -> String {
    list(&row["evidence"])
        .iter()
        .map(|item| {
            let mut observed = parts([
                string(item, "reference"),
                string(item, "observed_at"),
                if item["previous_pass"] == true {
                    "предыдущий проход"
                } else {
                    ""
                },
            ]);
            if item["source"] == "files" {
                for (key, label) in [
                    ("file_version", "Версия файла"),
                    ("product_version", "Версия продукта"),
                ] {
                    if !string(item, key).is_empty() {
                        observed = parts([&observed, &format!("{label} {}", string(item, key))]);
                    }
                }
            }
            observed
        })
        .collect::<Vec<_>>()
        .join(" / ")
}

fn files(out: &mut Story, report: &Value, tables: &AuditTables) {
    out.section("Контроль файлов");
    let scope = &report["software_coverage"]["files"];
    let roots = names(&scope["roots"]);
    if scope["all_local_disks"] == true {
        out.note("Фиксированные диски", &roots);
        out.note("Состояние обхода", status_label(string(scope, "status")));
        out.text(format!("Файлов {} · каталогов {} · ошибок чтения {} · отказов в доступе {} · пропущено точек перенаправления {}",
            display(&scope["files_seen"]), display(&scope["directories_seen"]), display(&scope["errors"]),
            display(&scope["access_denied"]), display(&scope["reparse_skipped"])));
        if scope["passes"].is_number() {
            out.text(format!(
                "Проходов {} · с {} по {}",
                display(&scope["passes"]),
                display(&scope["started_at"]),
                display(&scope["observed_at"])
            ));
        }
        if scope["continuation_pending"] == true {
            out.text("Обход не завершён. В отчёте приведены уже собранные данные.");
        }
    } else if scope["scope"] == "wmi_directories" {
        out.text("Метаданные отдельных системных каталогов WMI.");
        out.table(
            ["Каталог", "Состояние", "Записей"],
            [96., 49., 33.],
            list(&scope["directories"]).iter().map(|row| {
                [
                    display(&row["path"]),
                    status_label(string(row, "status")).into(),
                    display(&row["records"]),
                ]
            }),
        );
    } else if !roots.is_empty() {
        out.note(
            if scope["scope"] == "drive_roots" {
                "Проверены только корни дисков"
            } else {
                "Область файлового сбора"
            },
            &roots,
        );
    } else {
        out.text("В снимке отсутствует подтверждение обхода фиксированных дисков.");
    }
    let smb = &report["smb_file_search"];
    if smb.is_object() {
        out.note(
            "Поиск файлов через SMB",
            status_label(string(smb, "status")),
        );
        out.table(
            ["Общий ресурс", "Каталог", "Получено путей", "Состояние"],
            [42., 61., 31., 44.],
            list(&smb["folders"]).iter().map(|row| {
                [
                    display(&row["share"]),
                    display(&row["path"]),
                    row["files"]
                        .as_array()
                        .map(|v| v.len().to_string())
                        .unwrap_or_else(|| MISSING.into()),
                    status_label(string(row, "status")).into(),
                ]
            }),
        );
    }
    let matched = tables.files.iter().filter(|row| {
        let status = &row["_assessment"];
        !list(&status["ids"]).is_empty() || !list(&status["bdu_ids"]).is_empty()
    });
    if !tables.files.is_empty() {
        out.text("Совпадения по найденным файлам");
        out.table(
            ["Продукт", "Версия", "Путь обнаружения", "БДУ / CVE"],
            [44., 28., 65., 41.],
            matched.map(|row| {
                [
                    display(&row["name"]),
                    display(&row["version"]),
                    evidence(row),
                    assessment(&row["_assessment"]),
                ]
            }),
        );
    }
    if !tables.control_files.is_empty() {
        let labels = file_collection_states();
        out.text("Контрольные системные файлы");
        out.table(
            ["Файл", "Версия и подпись", "SHA-256", "БДУ / CVE"],
            [49., 40., 53., 36.],
            tables.control_files.iter().map(|row| {
                [
                    display(&row["path"]),
                    parts([
                        string(row, "version"),
                        string(row, "signature"),
                        string(&labels, string(row, "status")),
                    ]),
                    display(&row["sha256"]),
                    list(&row["findings"])
                        .iter()
                        .map(card_heading_value)
                        .collect::<Vec<_>>()
                        .join(", "),
                ]
            }),
        );
    }
}

fn findings(out: &mut Story, report: &Value, matches: &[Value], tables: &AuditTables) {
    let audit = &report["audit"];
    out.section("Приложения и компоненты");
    out.table(
        ["Продукт и издатель", "Версия", "CVE и БДУ"],
        [76., 35., 67.],
        tables.applications.iter().map(|row| {
            [
                parts([string(row, "name"), string(row, "vendor")]),
                display(&row["version"]),
                assessment(row),
            ]
        }),
    );
    let cpe = &report["linux_cpe"];
    if cpe.is_object() {
        out.section("Сопоставление Linux по CPE");
        out.note("CPE", string(cpe, "cpe"));
        let revision = string(cpe, "revision");
        if revision.is_empty() {
            out.text("Каталог NVD недоступен.");
        } else {
            out.note("NVD CVE", revision);
        }
        let findings = list(&cpe["findings"]);
        if cpe["status"] != "evaluated" {
            out.text("Нет сохранённой оценки по CPE.");
        } else if findings.is_empty() {
            out.text("В проверенной редакции точных совпадений CPE нет.");
        } else {
            out.table(
                ["Вероятное совпадение", "Основание"],
                [63., 115.],
                findings
                    .iter()
                    .map(|row| [display(&row["id"]), display(&row["reason"])]),
            );
        }
    }
    if matches.is_empty() && audit["catalog_status"] != "evaluated" {
        out.section("Карточки уязвимостей по версиям ПО и ОС · нет подтверждённой оценки CVE");
    } else {
        out.section(&format!(
            "Карточки уязвимостей по версиям ПО и ОС · {}",
            matches.len()
        ));
    }
    if oval_section(report, "windows_oval").is_some_and(Value::is_object) {
        out.text("Результаты Windows OVAL показаны отдельно и в число карточек не входят.");
    }
    out.note("Системные совпадения", string(audit, "os_catalog_note"));
    for item in matches {
        let primary = &item["primary_bdu"];
        let preferred = |key| {
            let first = string(primary, key);
            if first.is_empty() {
                string(item, key)
            } else {
                first
            }
        };
        out.text(parts([
            &card_heading_value(item),
            level(item),
            preferred("title"),
        ]));
        out.note(
            "Продукт",
            &parts([string(item, "product"), string(item, "version")]),
        );
        if item["score"].is_number() {
            out.note("CVSS", &display(&item["score"]));
        }
        out.note("Описание", preferred("description"));
        if item["range"].as_object().is_some_and(|v| !v.is_empty()) {
            out.note(
                "Диапазон версий",
                &affected_range_labels_value(&item["range"]).join(" · "),
            );
        }
        out.note("Основание", string(item, "evidence"));
        out.note("Определение OVAL", string(item, "oval_id"));
        out.note(
            "Критерии БДУ",
            &parts([
                string(primary, "version_criterion"),
                string(primary, "platform_criterion"),
            ]),
        );
        out.note("Точность присвоения", &assignment_label_value(item));
        for source in version_evidence_labels_value(item) {
            out.note("Источник версии", &source);
        }
        out.note("Устранение", &report_remediation_value(item));
        out.note("Временная мера поставщика", string(item, "workaround"));
        out.note("Связанные записи БДУ", &names(&item["bdu_ids"]));
        out.note(
            "Ссылки из карточки БДУ без присвоения",
            &names(&item["referenced_cves"]),
        );
    }
    let review = list(&audit["applicability_review"]);
    if !review.is_empty() {
        out.section("Уточнение применимости");
        out.table(
            ["Запись", "Продукт и версия", "Решение и условие"],
            [42., 51., 85.],
            review.iter().map(|row| {
                [
                    display(&row["id"]),
                    parts([string(row, "product"), string(row, "version")]),
                    parts([
                        match string(row, "status") {
                            "confirmed" => "Подтверждено",
                            "probable" => "Вероятно",
                            "insufficient" => "Недостаточно данных",
                            "not_applicable" => "Неприменимо",
                            _ => MISSING,
                        },
                        string(row, "reason"),
                        &review_criteria_value(row).join(" · "),
                    ]),
                ]
            }),
        );
    }
    let exclusions = list(&audit["platform_exclusions"]);
    if !exclusions.is_empty() {
        out.section("Исключено после проверки платформы");
        out.table(
            ["Идентификатор", "Решение"],
            [46., 132.],
            exclusions
                .iter()
                .map(|row| [display(&row["id"]), display(&row["reason"])]),
        );
    }
}

fn inventory(out: &mut Story, report: &Value, tables: &AuditTables) {
    let conflicts = list(&report["audit"]["version_disagreements"]);
    if !conflicts.is_empty() {
        out.section("Расхождения версий ПО");
        out.table(
            ["Продукт и издатель", "Источники версий"],
            [64., 114.],
            conflicts.iter().map(|row| {
                [
                    parts([string(row, "product"), string(row, "vendor")]),
                    version_observations(&row["observations"]).join(" / "),
                ]
            }),
        );
    }
    out.section("Полная инвентаризация ПО");
    out.text(format!(
        "Сохранено позиций · {}. Строк с учётом отдельных источников · {}.",
        list(&report["software"]).len(),
        tables.software.len()
    ));
    out.table(
        [
            "Название и издатель",
            "Версия",
            "Доказательство",
            "CVE и БДУ",
        ],
        [49., 25., 57., 47.],
        tables.software.iter().map(|row| {
            [
                parts([string(row, "name"), string(row, "vendor")]),
                display(&row["version"]),
                evidence(row),
                assessment(&row["_assessment"]),
            ]
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use printpdf::lopdf::Document;

    fn story_text(snapshot: &Value) -> String {
        let mut text = Vec::new();
        for block in document(snapshot).unwrap() {
            match block {
                TextPdfItem::Text(s) | TextPdfItem::Section(s) => text.push(clean(&s)),
                TextPdfItem::Table {
                    columns,
                    rows,
                    widths,
                } => {
                    assert_eq!(columns.len(), widths.len());
                    assert!(widths.iter().all(|w| w.is_finite() && *w > 0.));
                    for row in rows {
                        assert_eq!(columns.len(), row.len());
                        text.push(clean(&row.join(" | ")));
                    }
                }
            }
        }
        text.join("\n")
    }

    #[test]
    fn wide_names_wrap_inside_the_column_without_losing_characters() {
        let name = "WШЩ".repeat(50);
        let mut story = Story::default();
        story.table(
            ["Продукт", "Версия"],
            [40., 138.],
            [[name.clone(), "1.0".into()]],
        );
        let TextPdfItem::Table { rows, .. } = &story.0[0] else {
            panic!("missing table")
        };
        let cell = &rows[0][0];
        assert!(cell.lines().count() > 1);
        assert!(cell.lines().all(|line| line.chars().count() <= 13));
        assert_eq!(cell.replace('\n', ""), name);
        assert_eq!(rows[0][1], "1.0");
        assert_eq!(wrapped("Узел\u{a0}номер 11", 70., 8.), "Узел номер 11");
    }

    #[test]
    fn printed_inventory_keeps_evidence_and_rejects_private_fields() {
        let mut snapshot = rich_snapshot();
        snapshot["identity"] = json!("PRIVATE_ACCOUNT");
        snapshot["report"]["credentials"] = json!({"password":"PRIVATE_FIELD"});
        let report = &mut snapshot["report"];
        report["input_signature"] =
            json!({"name": "Учебная лаборатория", "sha256": "abc123", "key": "PRIVATE_KEY"});
        report["reassessment"] = json!({"origin_snapshot_id":"original-fixture"});
        report["registry_facts"] = json!({"PRIVATE_REGISTRY_PATH":["PRIVATE_REGISTRY_VALUE"]});
        report["windows_oval"] = json!({
            "counts":{"true":2, "unknown":5, "non_vulnerability":7},
            "results":[{"tests":[{"details":"PRIVATE_FACT"}]}],
            "policy_results":[{"class":"patch"}],
            "evaluation":{"parts":[{"profile":"пример","reassigned_instances":2,
                "coverage":{"available":3,"incomplete":1,"missing":4,
                    "diagnostics":{"confirmed_absent":2,"gaps":{"registry":2,"PRIVATE_TYPE":1}}}}]}
        });
        report["software_coverage"]["msi"] =
            json!({"status":"partial","records":4,"raw":"PRIVATE_MSI"});
        report["audit"]["sections"]["local_accounts"]["value"]["accounts"] = json!([{"name":"Гость","enabled":false,"password_required":false,"sid":"PRIVATE_SID","hash":"PRIVATE_HASH"}]);
        report["audit"]["sections"]["services"]["value"]["entries"] = json!([{"name":"Учебная служба","identity":"PRIVATE_ACCOUNT","command_line":"PRIVATE_ARGUMENT"}]);
        let text = story_text(&snapshot);
        for expected in [
            "Сводка рисков",
            "Точность присвоения",
            "Карточки уязвимостей по версиям ПО и ОС · 1",
            "Приложения и компоненты",
            "Топология сети и порты",
            "Процессы",
            "Конфигурация и парольная политика",
            "Учётные записи и службы",
            "Контроль файлов",
            "Полная инвентаризация ПО",
            "Покрытие аудита по источникам",
            "SSH · Собрано частично",
            "Гость | Нет",
            "Учебная служба",
            "Windows Installer (MSI)",
            "Учебная лаборатория",
            "abc123",
            "original-fixture",
            "Записей реестра с результатом сбора · 1",
            "Неизвестно | 5",
            "Другие классы OVAL · 7",
            "Доступно 3 · неполных 1 · нет в снимке 4",
            "Подтверждено отсутствие 2",
            "исправления и конфигурация · 1",
            "Реестр · 2",
            "с новым номером · 2",
            "CVE-2026-10001",
            "QA <Product> & Co",
            r"D:\Portable\tool.exe",
            "MinimumPasswordLength | 0",
        ] {
            assert!(text.contains(expected), "missing {expected}");
        }
        assert!(!text.contains("PRIVATE_"));
    }

    #[test]
    fn empty_oval_objects_keep_the_inventory_and_do_not_claim_results() {
        for key in ["linux_oval", "windows_oval"] {
            let mut snapshot = rich_snapshot();
            snapshot["platform"] = json!("windows");
            snapshot["report"][key] = json!({});
            let html = String::from_utf8(render_html(&snapshot).unwrap()).unwrap();
            for text in [html, story_text(&snapshot)] {
                assert!(
                    text.contains("MinimumPasswordLength"),
                    "lost policy with {key}"
                );
                assert!(text.contains("Полная инвентаризация ПО"));
                assert!(!text.contains("Linux OVAL · данные снимка"));
                assert!(!text.contains("Windows OVAL · данные снимка"));
                assert!(!text.contains("Результаты Windows OVAL показаны отдельно"));
            }
        }
    }

    #[test]
    fn empty_oval_null_section_behaves_like_an_omitted_section() {
        let base = rich_snapshot();
        let baseline = render_html(&base).unwrap();
        let page = story_text(&base);
        for key in ["linux_oval", "windows_oval"] {
            let mut snapshot = base.clone();
            snapshot["report"][key] = Value::Null;
            assert!(render_html(&snapshot).unwrap() == baseline, "{key}");
            assert_eq!(story_text(&snapshot), page, "{key}");
        }
    }

    #[test]
    fn empty_oval_preserves_windows_warnings_without_claiming_results() {
        for (warning, expected) in [
            (
                "windows_oval_unavailable",
                "Не удалось выполнить расчёт Windows OVAL",
            ),
            (
                "windows_oval_incomplete",
                "Для части объектов или правил Windows OVAL недостаточно данных",
            ),
        ] {
            let snapshot = json!({"platform":"windows","report":{
                "windows_oval":{}, "warnings":[warning], "audit":{}
            }});
            let html = String::from_utf8(render_html(&snapshot).unwrap()).unwrap();
            for text in [html, story_text(&snapshot)] {
                assert!(text.contains("Windows OVAL · данные снимка"));
                assert!(text.contains(expected));
                assert!(!text.contains("Результаты Windows OVAL показаны отдельно"));
            }
        }
    }

    #[test]
    fn empty_oval_is_distinct_from_a_recorded_zero_count() {
        let windows = json!({"platform":"windows","report":{
            "windows_oval":{"counts":{"true":0}}, "audit":{}
        }});
        let html = String::from_utf8(render_html(&windows).unwrap()).unwrap();
        let pdf = story_text(&windows);
        assert!(html.contains("условие выполнено <strong>0</strong>"));
        assert!(pdf.contains("Условие выполнено | 0"));
        for text in [html, pdf] {
            assert!(text.contains("Результаты Windows OVAL показаны отдельно"));
        }
        let linux = json!({"platform":"linux","asset":"192.0.2.1","report":{
            "linux_oval":{"total":0, "counts":{}, "results":[]}
        }});
        let html = String::from_utf8(render_html(&linux).unwrap()).unwrap();
        for text in [html, story_text(&linux)] {
            assert!(text.contains("Результатов OVAL · 0"));
        }
    }

    #[test]
    fn linux_cpe_labels_saved_nvd_results_and_distinguishes_empty_from_unavailable() {
        let mut snapshot = json!({"platform":"linux","report":{
            "os":"Linux", "linux_cpe":{
                "source":"nvd-cve","cpe":"cpe:2.3:o:example:fixture:1:*:*:*:*:*:*:*",
                "revision":"fixture-r1","status":"evaluated","findings":[]
            }
        }});
        let no_matches = "В проверенной редакции точных совпадений CPE нет.";
        let empty = story_text(&snapshot);
        assert!(empty.contains("NVD CVE · fixture-r1"));
        assert!(empty.contains(no_matches));

        snapshot["report"]["linux_cpe"]["findings"] =
            json!([{"id":"CVE-2099-9004","status":"probable","reason":"Учебная запись."}]);
        let found = story_text(&snapshot);
        assert!(found.contains("CVE-2099-9004"));
        assert!(found.contains("Учебная запись."));
        assert!(!found.contains(no_matches));

        snapshot["report"]["linux_cpe"] =
            json!({"source":"nvd-cve", "status":"unavailable", "findings":[]});
        let unavailable = story_text(&snapshot);
        assert!(unavailable.contains("Каталог NVD недоступен"));
        assert!(!unavailable.contains(no_matches));
    }

    #[test]
    fn pdf_does_not_present_an_unconfirmed_catalog_as_zero_cards() {
        for (audit, notice) in [
            (json!({}), "Оценка по каталогу CVE не подтверждена."),
            (
                json!({"catalog_status":"unavailable"}),
                "Для этого снимка редакция CVE недоступна.",
            ),
        ] {
            let text = story_text(&json!({"report":{"audit":audit}}));
            assert!(text.contains(notice));
            assert!(!text.contains("Карточки уязвимостей по версиям ПО и ОС · 0"));
        }
    }

    #[test]
    fn zero_version_matches_do_not_cancel_a_positive_oval_result() {
        let snapshot = json!({"platform":"windows","report":{
            "windows_oval":{"counts":{"true":1,"unknown":1}},
            "audit":{"catalog_status":"evaluated","vulnerability_matches":[],"bdu_only":[]}
        }});
        let text = story_text(&snapshot);
        assert!(text.contains("Условие выполнено | 1"));
        assert!(text.contains("Неизвестно | 1"));
        assert!(text.contains("Карточки уязвимостей по версиям ПО и ОС · 0"));
        assert!(text.contains("Результаты Windows OVAL показаны отдельно"));
        assert!(!text.contains("Карточки уязвимостей · 0"));
    }

    #[test]
    fn minimal_snapshot_still_identifies_the_host_and_os() {
        let snapshot = json!({
            "asset":"192.0.2.11", "hostname":"Узел-11", "platform":"windows",
            "report":{"os":"Windows 11 Pro","audit":{}}
        });
        let text = story_text(&snapshot);
        for expected in [
            "Узел | Узел-11",
            "Адрес | 192.0.2.11",
            "Операционная система | Windows 11 Pro",
        ] {
            assert!(text.contains(expected), "missing {expected}");
        }
    }

    #[test]
    fn one_product_with_many_observations_preserves_each_file_exactly_once() {
        let observations = (0..512)
            .map(|index| {
                json!({
                    "source":"files", "reference":format!("sample-{index:04}.exe"),
                    "previous_pass":index == 0, "observed_at":"2026-01-01"
                })
            })
            .collect::<Vec<_>>();
        let snapshot = json!({"address":"192.0.2.12", "report":{
            "registry_facts":[{"value":"PRIVATE_VALUE"}],
            "software":[{"name":"Учебный файл","version":"1.0","kind":"file","evidence":observations}]
        }});
        let text = story_text(&snapshot);
        assert!(text.contains("Адрес | 192.0.2.12"));
        assert!(text.contains("Записей реестра с результатом сбора · 1"));
        assert!(text.contains("Сохранено позиций · 1. Строк с учётом отдельных источников · 512."));
        assert!(text.contains("sample-0000.exe · 2026-01-01 · предыдущий проход"));
        assert_eq!(text.matches("sample-").count(), 512);
        assert_eq!(text.matches("sample-0511.exe").count(), 1);
        assert!(!text.contains("PRIVATE_VALUE"));
        assert_eq!(
            list(&snapshot["report"]["software"][0]["evidence"]).len(),
            512
        );
    }

    #[test]
    fn missing_sections_and_partial_file_results_are_not_reported_as_absent() {
        let empty = story_text(&json!({"report":{}}));
        assert!(empty.contains("Оценка по каталогу CVE не подтверждена"));
        assert!(empty.contains("Значения парольной политики в снимке недоступны"));
        assert!(!empty.contains("Блокировка отключена"));
        assert!(document(&json!({"report":null})).is_err());
        assert!(document(&json!({"report":{"software":["invalid"]}})).is_err());

        let mut snapshot = rich_snapshot();
        let sections = &mut snapshot["report"]["audit"]["sections"];
        sections["system_files"]["value"]["files"] = json!([
            {"path":"file-one","status":"absent"}, {"path":"file-two","status":"unreported"},
            {"path":"file-three","status":"no_version"}
        ]);
        sections["password_policy"]["value"]["values"]["LockoutBadCount"] = json!(0);
        let text = story_text(&snapshot);
        for expected in [
            "Файл не найден",
            "Нет результата запроса",
            "Файл без версии",
            "Блокировка отключена",
        ] {
            assert!(text.contains(expected), "missing {expected}");
        }
        for key in ["system_files", "password_policy"] {
            snapshot["report"]["audit"]["sections"][key]["status"] = json!("unavailable");
            snapshot["report"]["collection"]["sections"][key] = json!("unavailable");
        }
        let text = story_text(&snapshot);
        assert!(text.contains("SSH · Недоступно"));
        assert!(!text.contains("file-one") && !text.contains("LockoutBadCount"));
    }

    #[test]
    fn linux_results_retain_distinct_classes_and_packages() {
        let text = story_text(&json!({
            "platform": "linux", "asset":"192.0.2.2", "report":{
                "linux_oval":{"total":3, "counts":{"unknown":1, "non_vulnerability":2},
                    "results":[
                        {"id":"test-a","class":"vulnerability","result":"unknown","instance":"1","version":"3"},
                        {"id":"test-b","class":"inventory","result":"true","instance":"2","version":"3"}],
                    "policy_results":[{"id":"test-c","class":"patch","result":"false","instance":"1","version":"4"}]},
                "software":[{"name":"Учебный пакет","version":"1.0","architecture":"x86_64"}],
            }
        }));
        assert!(text.contains("Проверки уязвимостей\ntest-a | 3 / 1"));
        assert!(text.contains("Другие классы OVAL\ntest-b | 3 / 2"));
        assert!(text.contains("Исправления и конфигурация\ntest-c | 4 / 1"));
        assert!(text.contains("Учебный пакет | 1.0 | x86_64"));
        assert!(!text.contains("Парольная политика"));
    }

    // The renderer embeds a single external font. Read its ToUnicode map to
    // check the actual page content instead of just checking the PDF marker.
    fn pages(bytes: &[u8]) -> Vec<String> {
        let document = Document::load_mem(bytes).unwrap();
        let mut glyphs = BTreeMap::new();
        for stream in document
            .objects
            .values()
            .filter_map(|obj| obj.as_stream().ok())
        {
            let bytes = stream
                .decompressed_content()
                .unwrap_or_else(|_| stream.content.clone());
            let Ok(cmap) = std::str::from_utf8(&bytes) else {
                continue;
            };
            if !cmap.contains("beginbfchar") {
                continue;
            }
            for line in cmap.lines() {
                let Some((key, value)) = line.split_once("> <") else {
                    continue;
                };
                let Ok(id) = u16::from_str_radix(key.trim_start_matches('<'), 16) else {
                    continue;
                };
                let Ok(code) = u32::from_str_radix(value.trim_end_matches('>'), 16) else {
                    continue;
                };
                if let Some(character) = char::from_u32(code) {
                    glyphs.insert(id, character);
                }
            }
        }
        document
            .get_pages()
            .into_values()
            .map(|page| {
                let mut lines = Vec::new();
                for op in document
                    .get_and_decode_page_content(page)
                    .unwrap()
                    .operations
                {
                    if op.operator == "Tj" {
                        let line: String = op.operands[0]
                            .as_str()
                            .unwrap()
                            .chunks_exact(2)
                            .map(|id| {
                                glyphs
                                    .get(&u16::from_be_bytes([id[0], id[1]]))
                                    .copied()
                                    .unwrap_or('?')
                            })
                            .collect();
                        lines.push(clean(&line));
                    }
                }
                lines.join("\n")
            })
            .collect()
    }

    #[test]
    fn printed_table_keeps_the_heading_with_its_first_record() {
        for with_section in [false, true] {
            let mut story: Vec<_> = (0..51)
                .map(|_| TextPdfItem::Text("Строка перед таблицей".into()))
                .collect();
            if with_section {
                story.push(TextPdfItem::Section("Список программ".into()));
            }
            story.push(TextPdfItem::Table {
                columns: vec!["Пакет".into(), "Версия".into()],
                widths: vec![110., 68.],
                rows: vec![vec!["Контрольная запись".into(), "1.2".into()]],
            });
            let pages = pages(&render_text_pdf_blocks(TITLE, story).unwrap());
            assert_eq!(pages.len(), 2);
            assert!(!pages[0].contains("Версия"));
            assert!(!pages[0].contains("Список программ"));
            assert!(pages[1].contains("Версия"));
            assert!(pages[1].contains("Контрольная запись"));
            assert_eq!(pages[1].contains("Список программ"), with_section);
        }
    }

    #[test]
    fn native_pdf_repeats_inventory_headers_and_preserves_cyrillic_through_last_page() {
        let mut snapshot = rich_snapshot();
        snapshot["report"]["software"] = Value::Array(
            (0..160)
                .map(|i| {
                    json!({
                        "name":format!("Пакет\u{202f}{i:03}"),"version":"1.0","kind":"application",
                        "evidence":[{"reference":format!("{} конец-{i:03}", "пример ".repeat(12))}],
                        "private":"PRIVATE_DETAIL"
                    })
                })
                .collect(),
        );
        let bytes = render_pdf(&snapshot).unwrap();
        assert!(bytes.starts_with(b"%PDF-"));
        let pages = pages(&bytes);
        assert!(pages.len() > 2);
        assert!(pages[0].contains(TITLE));
        assert!(pages.last().unwrap().contains("конец-159"));
        assert!(
            pages
                .iter()
                .filter(|page| page.contains("Название и издатель"))
                .count()
                >= 2
        );
        for (index, page) in pages.iter().enumerate() {
            assert!(page.contains(&format!("Страница {}", index + 1)));
            assert!(!page.contains("PRIVATE_DETAIL"));
        }
        let text = pages.join("\n");
        for i in 0..160 {
            assert_eq!(text.matches(&format!("Пакет {i:03}")).count(), 1);
        }
    }
}
