use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

use fancy_regex::Regex;
use minijinja::{Error as TemplateError, ErrorKind as TemplateErrorKind, Value as TemplateValue};
use serde_json::{Map, Value, json};

use crate::{auth::AuthError, windows_catalog};

mod pdf;

pub(crate) fn render_pdf(snapshot: &Value) -> Result<Vec<u8>, AuthError> {
    pdf::render(snapshot)
}

const WINDOWS_PRODUCT: &str = "Windows 10 Version 22H2";
const SEVERITIES: [(&str, &str); 5] = [
    ("critical", "Критический"),
    ("high", "Высокий"),
    ("medium", "Средний"),
    ("low", "Низкий"),
    ("info", "Информация"),
];

fn string<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn rows(value: Option<&Value>) -> Vec<Value> {
    value.and_then(Value::as_array).cloned().unwrap_or_default()
}

fn template_error() -> TemplateError {
    TemplateError::new(
        TemplateErrorKind::InvalidOperation,
        "Некорректные данные отчёта узла",
    )
}

fn template_json(value: &TemplateValue) -> Result<Value, TemplateError> {
    serde_json::to_value(value).map_err(|error| template_error().with_source(error))
}

#[derive(Clone, Copy)]
struct Risk {
    rank: usize,
    score: f64,
}

fn risk(item: &Value) -> Risk {
    Risk {
        rank: SEVERITIES
            .iter()
            .position(|(level, _)| Some(*level) == item.get("severity").and_then(Value::as_str))
            .unwrap_or(SEVERITIES.len()),
        score: -item.get("score").and_then(Value::as_f64).unwrap_or(0.0),
    }
}

fn risk_compare(left: Risk, right: Risk) -> Ordering {
    left.rank
        .cmp(&right.rank)
        .then_with(|| left.score.total_cmp(&right.score))
}

struct FindingOrder {
    matches: Vec<Value>,
    ranks: BTreeMap<String, Risk>,
}

impl FindingOrder {
    fn new(audit: &Value) -> Self {
        let mut matches = rows(audit.get("vulnerability_matches"));
        matches.extend(rows(audit.get("bdu_only")));
        matches.sort_by(|left, right| {
            risk_compare(risk(left), risk(right))
                .then_with(|| {
                    string(left, "product")
                        .to_lowercase()
                        .cmp(&string(right, "product").to_lowercase())
                })
                .then_with(|| string(left, "version").cmp(string(right, "version")))
                .then_with(|| string(left, "id").cmp(string(right, "id")))
        });
        let mut ranks = BTreeMap::new();
        for (index, item) in matches.iter_mut().enumerate() {
            let finding_risk = risk(item);
            for code in
                std::iter::once(string(item, "id").to_owned()).chain(strings(item.get("bdu_ids")))
            {
                if !code.is_empty() {
                    ranks.entry(code).or_insert(finding_risk);
                }
            }
            item["_anchor"] = json!(format!("finding-{}", index + 1));
        }
        Self { matches, ranks }
    }

    fn codes_key(&self, codes: &[String]) -> (bool, Risk) {
        let best = codes
            .iter()
            .filter_map(|code| self.ranks.get(code).copied())
            .min_by(|left, right| risk_compare(*left, *right))
            .unwrap_or(Risk {
                rank: SEVERITIES.len(),
                score: 0.0,
            });
        (codes.is_empty(), best)
    }

    fn compare_code_lists(&self, left: &[String], right: &[String]) -> Ordering {
        let left = self.codes_key(left);
        let right = self.codes_key(right);
        left.0
            .cmp(&right.0)
            .then_with(|| risk_compare(left.1, right.1))
    }

    fn assignment_codes(item: &Value) -> Vec<String> {
        strings(item.get("ids"))
            .into_iter()
            .chain(strings(item.get("bdu_ids")))
            .collect()
    }

    fn compare_assignments(&self, left: &Value, right: &Value) -> Ordering {
        self.compare_code_lists(
            &Self::assignment_codes(left),
            &Self::assignment_codes(right),
        )
    }
}

type Identity = (String, String, Option<[u64; 4]>);

fn application_identity(item: &Value) -> Identity {
    (
        windows_catalog::product_key(string(item, "name")),
        windows_catalog::publisher(string(item, "vendor")),
        windows_catalog::product_version(string(item, "version")),
    )
}

fn norm_path(path: &str) -> String {
    let normalized = path.replace('/', "\\");
    let mut output = Vec::new();
    for part in normalized.split('\\') {
        match part {
            "" if !output.is_empty() => {}
            "." => {}
            ".." => {
                output.pop();
            }
            _ => output.push(part),
        }
    }
    output.join("\\").to_lowercase()
}

fn base_name(path: &str) -> String {
    norm_path(path).rsplit('\\').next().unwrap_or("").to_owned()
}

fn cached_binary(path: &str) -> bool {
    let folders: Vec<_> = norm_path(path).split('\\').map(str::to_owned).collect();
    folders.iter().any(|part| {
        matches!(
            part.as_str(),
            "windows.old" | "softwaredistribution" | "package cache"
        )
    }) || folders.windows(2).any(|parts| {
        matches!(parts, [first, second] if first == "windows" && matches!(second.as_str(), "winsxs" | "installer" | "servicing"))
    })
}

fn catalog_file_evidence(product: &str, entry: &Value) -> bool {
    let path = string(entry, "reference");
    if cached_binary(path) {
        return false;
    }
    let filename = base_name(path);
    match product {
        "microsoft edge" => filename == "msedge.exe",
        "microsoft sql server" => filename == "sqlservr.exe",
        "sqlite" => filename != "winsqlite3.dll",
        _ => true,
    }
}

fn evidence_architecture(entry: &Value) -> Option<String> {
    if let Some(architecture) = entry
        .get("architecture")
        .and_then(Value::as_str)
        .filter(|value| matches!(*value, "x86" | "x64" | "arm64"))
    {
        return Some(architecture.into());
    }
    if string(entry, "source") == "appx" {
        let parts: Vec<_> = string(entry, "reference").split('_').collect();
        if parts.len() == 5
            && windows_catalog::product_version(parts[1])
                .is_some_and(|version| version.iter().any(|part| *part != 0))
        {
            return match parts[2].to_lowercase().as_str() {
                "x86" => Some("x86".into()),
                "x64" => Some("x64".into()),
                "arm64" => Some("arm64".into()),
                _ => None,
            };
        }
    }
    None
}

fn application_architectures(item: &Value) -> BTreeSet<String> {
    rows(item.get("evidence"))
        .iter()
        .filter_map(evidence_architecture)
        .collect()
}

struct InventoryAssessment {
    by_identity: BTreeMap<Identity, Value>,
    restrictions: BTreeMap<Identity, BTreeMap<String, BTreeSet<String>>>,
    linked_cves: BTreeMap<Identity, BTreeMap<String, BTreeSet<String>>>,
}

impl InventoryAssessment {
    fn new(audit: &Value) -> Self {
        let mut by_identity = BTreeMap::new();
        for item in rows(audit.get("application_assessment")) {
            by_identity.insert(application_identity(&item), item);
        }
        let mut restrictions = BTreeMap::<Identity, BTreeMap<String, BTreeSet<String>>>::new();
        let mut linked_cves = BTreeMap::<Identity, BTreeMap<String, BTreeSet<String>>>::new();
        let mut findings = rows(audit.get("vulnerability_matches"));
        findings.extend(rows(audit.get("bdu_only")));
        for item in findings {
            if string(&item, "scope") != "application" {
                continue;
            }
            let mut named = item.clone();
            named["name"] = named["product"].clone();
            let identity = application_identity(&named);
            let allowed: BTreeSet<String> = strings(item.pointer("/range/architectures"))
                .into_iter()
                .collect();
            let mut codes = BTreeMap::<String, BTreeSet<String>>::new();
            codes.insert(string(&item, "id").into(), allowed.clone());
            for code in strings(item.get("bdu_ids")) {
                let architectures = item
                    .get("bdu_architectures")
                    .and_then(|values| values.get(&code))
                    .map(|_| strings(item.pointer(&format!("/bdu_architectures/{code}"))))
                    .unwrap_or_else(|| strings(item.pointer("/range/architectures")));
                codes.insert(code.clone(), architectures.into_iter().collect());
                let referenced = strings(item.get("referenced_cves"));
                linked_cves
                    .entry(identity.clone())
                    .or_default()
                    .entry(code)
                    .or_default()
                    .extend(if referenced.is_empty() {
                        vec![string(&item, "id").into()]
                    } else {
                        referenced
                    });
            }
            for (code, criterion) in codes {
                let prior = restrictions
                    .entry(identity.clone())
                    .or_default()
                    .entry(code)
                    .or_default();
                *prior = if !prior.is_empty() && !criterion.is_empty() {
                    prior.union(&criterion).cloned().collect()
                } else {
                    BTreeSet::new()
                };
            }
        }
        Self {
            by_identity,
            restrictions,
            linked_cves,
        }
    }

    fn for_row(&self, row: &Value) -> Value {
        let identity = application_identity(row);
        let evidence = rows(row.get("evidence"));
        let invalid_file = string(row, "kind") == "file"
            && !evidence.is_empty()
            && !evidence
                .iter()
                .any(|entry| catalog_file_evidence(&identity.0, entry));
        if string(row, "kind") == "service" || invalid_file {
            return json!({"ids": [], "bdu_ids": [], "status": "unverified"});
        }
        let item = self
            .by_identity
            .get(&identity)
            .cloned()
            .unwrap_or_else(|| json!({"ids": [], "bdu_ids": [], "status": "unverified"}));
        let empty = BTreeMap::new();
        let criteria = self.restrictions.get(&identity).unwrap_or(&empty);
        let empty_links = BTreeMap::new();
        let linked = self.linked_cves.get(&identity).unwrap_or(&empty_links);
        let architectures = application_architectures(row);
        let allowed = |code: &String, identifiers: &[String]| {
            criteria.get(code).is_none_or(|criterion| {
                criterion.is_empty() || !criterion.is_disjoint(&architectures)
            }) && windows_catalog::component_evidence(row, identifiers).is_some()
        };
        let ids: Vec<String> = strings(item.get("ids"))
            .into_iter()
            .filter(|code| allowed(code, std::slice::from_ref(code)))
            .collect();
        let bdu_ids: Vec<String> = strings(item.get("bdu_ids"))
            .into_iter()
            .filter(|code| {
                let linked = linked
                    .get(code)
                    .map(|codes| codes.iter().cloned().collect::<Vec<_>>())
                    .unwrap_or_default();
                allowed(code, &linked)
            })
            .collect();
        if ids == strings(item.get("ids")) && bdu_ids == strings(item.get("bdu_ids")) {
            return item;
        }
        let mut result = item;
        result["ids"] = json!(ids);
        result["bdu_ids"] = json!(bdu_ids);
        result["status"] = json!(if !ids.is_empty() || !bdu_ids.is_empty() {
            "matched"
        } else {
            "unverified"
        });
        result
    }
}

pub(crate) fn password_fields() -> Value {
    json!({
        "MinimumPasswordLength":"Минимальная длина, символов",
        "PasswordHistorySize":"История паролей, записей",
        "PasswordComplexity":"Требование сложности (1 = включено)",
        "ClearTextPassword":"Обратимое шифрование (1 = включено)",
        "MaximumPasswordAge":"Максимальный возраст, дней",
        "MinimumPasswordAge":"Минимальный возраст, дней",
        "LockoutBadCount":"Порог блокировки, попыток",
        "LockoutDuration":"Длительность блокировки, минут",
        "ResetLockoutCount":"Сброс счётчика, минут"
    })
}

pub(crate) fn file_collection_states() -> Value {
    json!({
        "collected":"Версия получена", "partial":"Частично", "unavailable":"Ошибка чтения",
        "skipped":"Истекло время сбора", "absent":"Файл не найден",
        "no_version":"Файл без версии", "unreported":"Нет результата запроса"
    })
}

fn section_value(sections: &Value, name: &str) -> Value {
    if matches!(sections[name]["status"].as_str(), Some("unavailable" | "not_applicable")) {
        return json!({});
    }
    crate::windows_audit::section_value(sections, name)
        .cloned()
        .map(Value::Object)
        .unwrap_or_else(|| json!({}))
}

struct AuditTables {
    values: Value,
    accounts: Vec<Value>,
    services: Vec<Value>,
    software: Vec<Value>,
    files: Vec<Value>,
    control_files: Vec<Value>,
    applications: Vec<Value>,
    processes: Vec<Value>,
    ports: Vec<Value>,
    findings: Vec<Value>,
}

fn audit_tables(
    report: &Value,
    audit: &Value,
    order: &FindingOrder,
    assessment: &InventoryAssessment,
) -> AuditTables {
    let mut entries = Vec::new();
    for mut row in rows(report.get("software")) {
        if string(&row, "kind") == "file" {
            // Split one product into its observed files without copying the
            // entire evidence list for each printed row.
            let observations = row.get_mut("evidence").and_then(Value::as_array_mut);
            if let Some(items) = observations.filter(|items| !items.is_empty()) {
                for evidence in std::mem::take(items) {
                    let mut expanded = row.clone();
                    expanded["evidence"] = Value::Array(vec![evidence]);
                    entries.push(expanded);
                }
                continue;
            }
        }
        entries.push(row);
    }
    let mut software: Vec<Value> = entries
        .into_iter()
        .map(|mut row| {
            row["_assessment"] = assessment.for_row(&row);
            row
        })
        .collect();
    software.sort_by(|left, right| {
        order
            .compare_assignments(&left["_assessment"], &right["_assessment"])
            .then_with(|| {
                string(left, "name")
                    .to_lowercase()
                    .cmp(&string(right, "name").to_lowercase())
            })
            .then_with(|| string(left, "version").cmp(string(right, "version")))
            .then_with(|| string(left, "kind").cmp(string(right, "kind")))
    });
    let mut service_products = BTreeMap::new();
    for row in &software {
        if string(row, "kind") == "service" {
            if let Some(reference) = row
                .get("evidence")
                .and_then(|rows| rows.get(0))
                .map(|entry| string(entry, "reference").to_lowercase())
            {
                service_products.insert(reference, row.clone());
            }
        }
    }
    let sections = audit.get("sections").cloned().unwrap_or_else(|| json!({}));
    let mut values = json!({
        "local_accounts": section_value(&sections, "local_accounts"),
        "system_files": section_value(&sections, "system_files"),
        "password_policy": section_value(&sections, "password_policy"),
        "services": section_value(&sections, "services"),
    });
    for (section, key) in [
        ("local_accounts", "accounts"),
        ("local_accounts", "groups"),
        ("system_files", "files"),
        ("services", "entries"),
    ] {
        if !values[section][key].is_array() {
            values[section][key] = json!([]);
        }
    }
    if !values["password_policy"]["values"].is_object() {
        values["password_policy"]["values"] = json!({});
    }
    let mut file_findings = BTreeMap::<String, Vec<Value>>::new();
    for finding in &order.matches {
        for entry in rows(finding.get("version_evidence")) {
            if string(&entry, "source") == "files" && !string(&entry, "reference").is_empty() {
                file_findings
                    .entry(norm_path(string(&entry, "reference")))
                    .or_default()
                    .push(finding.clone());
            }
        }
    }
    let mut control_files = Vec::new();
    for mut row in rows(values["system_files"].get("files")) {
        row["findings"] = json!(
            file_findings
                .get(&norm_path(string(&row, "path")))
                .cloned()
                .unwrap_or_default()
        );
        control_files.push(row);
    }
    control_files.sort_by(|left, right| {
        let left_findings = rows(left.get("findings"));
        let right_findings = rows(right.get("findings"));
        left_findings
            .is_empty()
            .cmp(&right_findings.is_empty())
            .then_with(|| {
                risk_compare(
                    left_findings.first().map(risk).unwrap_or(Risk {
                        rank: SEVERITIES.len(),
                        score: 0.0,
                    }),
                    right_findings.first().map(risk).unwrap_or(Risk {
                        rank: SEVERITIES.len(),
                        score: 0.0,
                    }),
                )
            })
            .then_with(|| {
                string(left, "path")
                    .to_lowercase()
                    .cmp(&string(right, "path").to_lowercase())
            })
    });
    let mut services = Vec::new();
    for row in rows(values["services"].get("entries")) {
        let product = service_products.get(&string(&row, "name").to_lowercase());
        let mut service = row.clone();
        service["assessment"] = product
            .map(|row| row["_assessment"].clone())
            .unwrap_or_else(|| json!({"ids": [], "bdu_ids": [], "status": "unverified"}));
        service["version"] = product
            .map(|row| row["version"].clone())
            .unwrap_or(Value::Null);
        service["path_risk"] = json!(
            row.get("unquoted_path")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                && string(&row, "startup") == "Auto"
        );
        services.push(service);
    }
    services.sort_by(|left, right| {
        order
            .compare_assignments(&left["assessment"], &right["assessment"])
            .then_with(|| {
                right["path_risk"]
                    .as_bool()
                    .unwrap_or(false)
                    .cmp(&left["path_risk"].as_bool().unwrap_or(false))
            })
            .then_with(|| {
                string(left, "name")
                    .to_lowercase()
                    .cmp(&string(right, "name").to_lowercase())
            })
    });
    let mut accounts = rows(values["local_accounts"].get("accounts"));
    accounts.sort_by(|left, right| {
        let priority = |row: &Value| {
            !(row.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                && (row.get("builtin_rid").and_then(Value::as_u64) == Some(501)
                    || (row
                        .get("admin_group")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                        && row.get("password_required").and_then(Value::as_bool) == Some(false))))
        };
        priority(left).cmp(&priority(right)).then_with(|| {
            string(left, "name")
                .to_lowercase()
                .cmp(&string(right, "name").to_lowercase())
        })
    });
    let mut processes = Vec::new();
    for row in rows(audit.get("process_assessment")) {
        let observed = json!({
            "name": row["product"], "vendor": row["vendor"], "version": row["version"],
            "kind": "file", "evidence": [{"source": "files", "reference": string(&row, "path"),
                "architecture": row["architecture"]}]
        });
        let assessed = assessment.for_row(&observed);
        let bdu_ids: BTreeSet<String> = strings(row.get("bdu_ids"))
            .into_iter()
            .chain(strings(assessed.get("bdu_ids")))
            .collect();
        let mut process = row.clone();
        process["bdu_ids"] = json!(bdu_ids.into_iter().collect::<Vec<_>>());
        processes.push(process);
    }
    processes.sort_by(|left, right| {
        let left_codes = strings(left.get("cve_ids"))
            .into_iter()
            .chain(strings(left.get("bdu_ids")))
            .collect::<Vec<_>>();
        let right_codes = strings(right.get("cve_ids"))
            .into_iter()
            .chain(strings(right.get("bdu_ids")))
            .collect::<Vec<_>>();
        order
            .compare_code_lists(&left_codes, &right_codes)
            .then_with(|| {
                left.get("pid")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .cmp(&right.get("pid").and_then(Value::as_u64).unwrap_or(0))
            })
    });
    let mut applications = rows(audit.get("application_assessment"));
    applications.sort_by(|left, right| {
        order
            .compare_assignments(left, right)
            .then_with(|| {
                string(left, "name")
                    .to_lowercase()
                    .cmp(&string(right, "name").to_lowercase())
            })
            .then_with(|| string(left, "version").cmp(string(right, "version")))
    });
    let mut ports = rows(audit.get("ports"));
    ports.sort_by(|left, right| {
        risk_compare(risk(left), risk(right))
            .then_with(|| {
                (string(left, "reachability") != "reachable")
                    .cmp(&(string(right, "reachability") != "reachable"))
            })
            .then_with(|| string(left, "protocol").cmp(string(right, "protocol")))
            .then_with(|| {
                left.get("port")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .cmp(&right.get("port").and_then(Value::as_u64).unwrap_or(0))
            })
    });
    let mut findings = rows(audit.get("findings"));
    findings.sort_by(|left, right| risk_compare(risk(left), risk(right)));
    let files = software
        .iter()
        .filter(|row| string(row, "kind") == "file")
        .cloned()
        .collect();
    AuditTables {
        values,
        accounts,
        services,
        software,
        files,
        control_files,
        applications,
        processes,
        ports,
        findings,
    }
}

fn source_codes_value(item: &Value) -> Vec<String> {
    let mut result = Vec::new();
    if let Some(primary) = item
        .get("primary_bdu")
        .and_then(|primary| primary.get("id"))
        .and_then(Value::as_str)
        .filter(|code| !code.is_empty())
    {
        result.push(primary.to_owned());
    }
    let identifier = string(item, "id");
    if !identifier.is_empty() && !result.iter().any(|code| code == identifier) {
        result.push(identifier.into());
    }
    result
}

fn affected_range_labels_value(bound: &Value) -> Vec<String> {
    let variants = bound
        .get("variants")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_else(|| vec![bound.clone()]);
    let mut labels = Vec::new();
    for variant in variants {
        let mut text = if !string(&variant, "raw").is_empty() {
            string(&variant, "raw").to_owned()
        } else if variant.get("exact").is_some_and(|value| {
            value.as_str().is_some_and(|value| !value.is_empty())
                || value.as_bool().unwrap_or(false)
        }) {
            format!("точная версия {}", string(&variant, "from"))
        } else {
            format!(
                "{} ≤ версия {} {}",
                string(&variant, "from"),
                if variant
                    .get("inclusive")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    "≤"
                } else {
                    "<"
                },
                string(&variant, "until")
            )
        };
        let architectures = strings(variant.get("architectures"));
        if !architectures.is_empty() {
            text += &format!(" ({})", architectures.join(", "));
        }
        labels.push(text);
    }
    labels
}

fn assignment_label_value(item: &Value) -> String {
    if let Some(applicability) = item.get("applicability").filter(|value| value.is_object()) {
        let status = string(applicability, "status");
        let label = match status {
            "confirmed" => "Подтверждено",
            "probable" => "Вероятно",
            "insufficient" => "Недостаточно данных",
            "not_applicable" => "Неприменимо",
            other => other,
        };
        return format!("{label}. {}", string(applicability, "reason"));
    }
    let details = item.get("assignment").cloned().unwrap_or_else(|| json!({}));
    let basis = string(&details, "basis");
    let label = match basis {
        "windows_build" => "Сборка и архитектура Windows",
        "installed_package" => "Зарегистрированный пакет",
        "registered_appx_binary" => "Версия файла зарегистрированного AppX",
        "system_file" => "Версия контрольного системного файла",
        "observed_file" => "Метаданные найденного файла",
        _ => return "Доказательность в снимке не указана.".into(),
    };
    if details.get("conditional").and_then(Value::as_bool) == Some(true) {
        format!("Совпадение версий. Дополнительные условия поставщика требуют проверки. {label}.")
    } else if basis == "observed_file" {
        format!("Предварительное совпадение. {label}, регистрация пакета не подтверждена.")
    } else {
        format!("Подтверждён диапазон версий. {label}.")
    }
}

fn application_state(status: &str) -> &str {
    match status {
        "matched" => "Есть совпадения по версии",
        "no_match" => "По критериям БДУ и CVE совпадений нет",
        "no_catalog" => "Нет записей каталога для идентификации",
        _ => "Недостаточно данных для сопоставления",
    }
}

fn process_labels_value(row: &Value) -> String {
    let cves = strings(row.get("cve_ids"));
    let bdu = strings(row.get("bdu_ids"));
    if cves.is_empty() && bdu.is_empty() {
        let status = string(row, "catalog_status");
        return if status == "system" {
            "Системный компонент · см. раздел Windows".into()
        } else {
            application_state(status).into()
        };
    }
    let components: BTreeSet<String> = strings(row.get("component_cve_ids")).into_iter().collect();
    let product: BTreeSet<String> = cves
        .into_iter()
        .filter(|code| !components.contains(code))
        .collect();
    let mut parts = Vec::new();
    if !bdu.is_empty() {
        parts.push(format!("БДУ · {}", bdu.join(", ")));
    }
    if !components.is_empty() {
        parts.push(format!(
            "Компонент · {}",
            components.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    if !product.is_empty() {
        parts.push(format!(
            "Продукт · {}",
            product.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    parts.join(" / ")
}

fn version_evidence_labels_value(item: &Value) -> Vec<String> {
    version_observations(&item["version_evidence"])
}

fn version_observations(entries: &Value) -> Vec<String> {
    entries.as_array().into_iter().flatten()
        .map(|record| {
            let source = string(record, "source");
            let source = match source {
                "registry" => "Общесистемный реестр",
                "user_registry" => "Реестр пользователей",
                "msi" => "Windows Installer",
                "appx" => "AppX/MSIX",
                "services" => "Службы Windows",
                "files" => "Поиск по файлам",
                "windows_build" => "Сборка Windows",
                other => other,
            };
            let observed = string(record, "observed_at");
            let stamp = if !observed.is_empty()
                && record.get("previous_pass").and_then(Value::as_bool) == Some(true)
            {
                format!("Предыдущий проход {observed}")
            } else {
                observed.into()
            };
            [
                source.into(),
                string(record, "version").into(),
                string(record, "architecture").into(),
                string(record, "reference").into(),
                stamp,
            ]
            .into_iter()
            .filter(|part: &String| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" · ")
        })
        .collect()
}

fn card_heading_value(item: &Value) -> String {
    let primary = item
        .get("primary_bdu")
        .cloned()
        .unwrap_or_else(|| json!({}));
    [string(&primary, "id"), string(item, "id")]
        .into_iter()
        .filter(|code| !code.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

fn unescape_html(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn other_platform_guidance() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r"(?i)\b(?:linux|macos|mac os|ubuntu|debian|fedora|suse|redos|рэд ос|ред ос)\b")
            .expect("constant platform guidance regex")
    })
}

fn fallback_remediation(item: &Value) -> String {
    let bound = item.get("range").cloned().unwrap_or_else(|| json!({}));
    let mut action = if string(item, "product") == WINDOWS_PRODUCT {
        "Установите исправление Windows из бюллетеня этой CVE, завершите перезагрузку и проверьте рабочую сборку.".to_owned()
    } else {
        "Установите исправление поставщика для этой CVE и повторите проверку версии приложения."
            .into()
    };
    if rows(bound.get("variants")).is_empty()
        && bound.get("inclusive").and_then(Value::as_bool) == Some(false)
        && bound.get("exact").is_none_or(|exact| {
            exact.is_null() || exact.as_bool() == Some(false) || exact.as_str() == Some("")
        })
    {
        action += &format!(
            " Граница затронутого диапазона {} исключена. Сверьте целевую версию с бюллетенем.",
            string(&bound, "until")
        );
    } else {
        action += " Целевую исправленную версию сверяйте по бюллетеню поставщика.";
    }
    action
}

fn report_remediation_value(item: &Value) -> String {
    let primary = item
        .get("primary_bdu")
        .cloned()
        .unwrap_or_else(|| json!({}));
    for text in [
        string(&primary, "solution"),
        string(item, "remediation"),
        string(item, "solution"),
    ] {
        let clean = unescape_html(text);
        if !clean.is_empty() && !other_platform_guidance().is_match(&clean).unwrap_or(false) {
            return clean;
        }
    }
    if string(item, "id").starts_with("BDU:") {
        "Сверьте меры для Windows и обнаруженной версии ПО по карточке БДУ.".into()
    } else {
        fallback_remediation(item)
    }
}

pub(crate) fn source_url(code: &str) -> String {
    if let Some(code) = code.strip_prefix("BDU:") {
        format!("https://bdu.fstec.ru/vul/{code}")
    } else {
        format!("https://www.cve.org/CVERecord?id={code}")
    }
}

pub(crate) fn source_codes(item: TemplateValue) -> Result<Vec<String>, TemplateError> {
    Ok(source_codes_value(&template_json(&item)?))
}

pub(crate) fn source_counts(items: TemplateValue) -> Result<Vec<usize>, TemplateError> {
    let items = template_json(&items)?;
    let items = rows(Some(&items));
    let codes: BTreeSet<String> = items
        .iter()
        .flat_map(|item| strings(item.get("bdu_ids")))
        .collect();
    let cves = items
        .iter()
        .filter(|item| !string(item, "id").starts_with("BDU:"))
        .count();
    Ok(vec![codes.len(), cves])
}

pub(crate) fn assignment_label(item: TemplateValue) -> Result<String, TemplateError> {
    Ok(assignment_label_value(&template_json(&item)?))
}

pub(crate) fn process_labels(row: TemplateValue) -> Result<String, TemplateError> {
    Ok(process_labels_value(&template_json(&row)?))
}

pub(crate) fn card_heading(item: TemplateValue) -> Result<String, TemplateError> {
    Ok(card_heading_value(&template_json(&item)?))
}

pub(crate) fn report_remediation(item: TemplateValue) -> Result<String, TemplateError> {
    Ok(report_remediation_value(&template_json(&item)?))
}

pub(crate) fn affected_range_labels(bound: TemplateValue) -> Result<Vec<String>, TemplateError> {
    Ok(affected_range_labels_value(&template_json(&bound)?))
}

pub(crate) fn version_evidence_labels(item: TemplateValue) -> Result<Vec<String>, TemplateError> {
    Ok(version_evidence_labels_value(&template_json(&item)?))
}

pub(crate) fn review_criteria(item: TemplateValue) -> Result<Vec<String>, TemplateError> {
    Ok(review_criteria_value(&template_json(&item)?))
}

fn review_criteria_value(item: &Value) -> Vec<String> {
    item["criteria"].as_array().into_iter().flatten()
        .map(|criterion| {
            if string(item, "source") == "bdu" {
                [string(criterion, "version"), string(criterion, "platform")]
                    .into_iter()
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
                    .join(" · ")
            } else {
                affected_range_labels_value(criterion).join(" · ")
            }
        })
        .collect()
}

pub(crate) fn anchor(item: TemplateValue) -> Result<String, TemplateError> {
    Ok(item
        .get_item(&TemplateValue::from("_anchor"))?
        .as_str()
        .unwrap_or("")
        .to_owned())
}

pub(crate) fn assessment_for(row: TemplateValue) -> Result<TemplateValue, TemplateError> {
    let assessed = row.get_item(&TemplateValue::from("_assessment"))?;
    Ok(if assessed.is_undefined() {
        TemplateValue::from_serialize(json!({
            "ids": [], "bdu_ids": [], "status": "unverified"
        }))
    } else {
        assessed
    })
}

fn transport_label(transport: &str) -> &str {
    match transport {
        "rpc" => "WMI/RPC",
        "winrm" => "WinRM HTTPS",
        "winrm-http" => "WinRM HTTP",
        "ssh" => "SSH",
        "offline" => "Подписанный снимок",
        "smb" => "SMB",
        "agent" => "Агент HTTPS",
        other => other,
    }
}

fn status_label(status: &str) -> &str {
    match status {
        "complete" | "collected" => "Собрано",
        "partial" => "Собрано частично",
        "unavailable" => "Недоступно",
        "denied" => "Доступ отклонён",
        "untrusted" => "Подлинность узла не подтверждена",
        "timeout" => "Истекло время сбора",
        "failed" => "Ошибка сбора",
        "not_configured" => "Не настроено",
        "not_applicable" => "Неприменимо",
        _ => "—",
    }
}

pub(crate) fn snapshot_coverage(snapshot: &Value) -> Vec<Value> {
    let report = &snapshot["report"];
    if !report.pointer("/audit/sections")
        .and_then(Value::as_object)
        .is_some_and(|sections| !sections.is_empty())
    {
        return Vec::new();
    }
    coverage_rows(report, snapshot["transport"].as_str().unwrap_or("offline"))
}

fn observation_reason(reason: &str) -> &'static str {
    match reason {
        "access_denied" => "Windows отказала в чтении через WMI",
        "provider_unavailable" => "Провайдер WMI недоступен",
        "timeout" => "Истекло время чтения",
        "read_error" => "Ошибка при чтении данных",
        "firmware_type" => "Не удалось определить тип встроенного ПО",
        "secure_boot_variable" => "Не удалось прочитать переменную Secure Boot",
        "dism_initialize" => "Не удалось запустить DISM",
        "dism_open_session" => "Не удалось открыть сеанс DISM",
        "dism_get_packages" => "Не удалось получить список пакетов DISM",
        "esu_query" => "Не удалось проверить ESU",
        "cbs_reboot" => "Не удалось определить, требуется ли перезагрузка CBS",
        _ => "",
    }
}

fn coverage_counts(key: &str, entry: &Value) -> Vec<String> {
    if !matches!(string(entry, "status"), "partial" | "collected") {
        return vec![];
    }
    let fields: &[(&str, &str)] = match key {
        "hardware" => &[("processors", "Процессоры"), ("disks", "Диски"), ("interfaces", "Интерфейсы")],
        "services" => &[("entries", "Службы")],
        "local_accounts" => &[("accounts", "Учётные записи")],
        "processes" => &[("entries", "Процессы")],
        _ => return vec![],
    };
    let value = &entry["value"];
    let mut counts = Vec::new();
    for &(field, label) in fields {
        let Some(rows) = value[field].as_array() else { continue };
        let n = rows.iter().filter(|row| row.is_object()).count();
        if !rows.is_empty() && n == 0 {
            continue;
        }
        let mut text = format!("{label} · {n}");
        if key == "processes" {
            if let Some(total) = value["total"].as_u64().filter(|&total| total > n as u64) {
                text.push_str(&format!(" из {total}"));
            }
        }
        counts.push(text);
        if key == "processes" {
            for (status, label) in [
                ("collected", "Путь доступен"),
                ("unavailable", "Путь недоступен"),
                ("not_applicable", "Путь неприменим"),
            ] {
                let n = rows.iter().filter(|row| row["path_status"] == status).count();
                if n > 0 {
                    counts.push(format!("{label} · {n}"));
                }
            }
        }
    }
    counts
}

fn coverage_rows(report: &Value, transport: &str) -> Vec<Value> {
    let receipt = report
        .get("collection")
        .cloned()
        .unwrap_or_else(|| crate::inventory::inventory_receipt(report, transport));
    let current = receipt
        .get("sections")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let supplement = receipt
        .get("supplement")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let original = supplement
        .get("original")
        .cloned()
        .unwrap_or_else(|| current.clone());
    let source = transport_label(receipt["transport"].as_str().filter(|s| !s.is_empty()).unwrap_or(transport));
    let signed = supplement
        .get("sections")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let audit = report
        .pointer("/audit/sections")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let labels = [
        ("build", "Версия Windows"),
        ("servicing", "Обновления CBS"),
        ("password_policy", "Пароли и блокировка"),
        ("firewall", "Брандмауэр"),
        ("smb", "SMB"),
        ("defender", "Microsoft Defender"),
        ("remote_desktop", "RDP"),
        ("secure_boot", "Secure Boot"),
        ("disk_protection", "BitLocker"),
        ("uac", "UAC"),
        ("hardware", "Оборудование"),
        ("services", "Службы"),
        ("tcp", "TCP-слушатели"),
        ("udp", "UDP-сокеты"),
        ("system_files", "Системные каталоги и файлы"),
        ("local_accounts", "Локальные учётные записи"),
        ("processes", "Запущенные процессы"),
        ("system", "Идентификация узла"),
        ("updates", "Установленные обновления"),
        ("software", "Инвентаризация ПО"),
        ("files.smb", "Файлы в общих папках"),
        ("registry.wmi", "Чтение реестра Windows"),
        ("software.registry", "Общесистемный реестр"),
        ("software.user_registry", "Реестр пользователей"),
        ("software.msi", "Windows Installer"),
        ("software.appx", "AppX/MSIX"),
        ("software.services", "Службы Windows"),
        ("software.files", "Поиск по файлам"),
    ];
    let mut result = Vec::new();
    for (key, label) in labels {
        // Older receipts can omit sections still present in the sealed report.
        let entry = &audit[key];
        let Some(current_value) = current.get(key).or_else(|| entry.get("status").filter(|status| {
            matches!(status.as_str(), Some("collected" | "partial" | "unavailable" | "not_applicable"))
        })) else {
            continue;
        };
        let adopted = strings(supplement.get("adopted")).iter().any(|item| item == key);
        let transport_name = match key {
            "files.smb" => "SMB",
            "registry.wmi" => "WMI/RPC",
            _ => source,
        };
        let wmi_registry = report
            .get("wmi_registry")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let primary = if key == "software.registry"
            && wmi_registry.get("used").and_then(Value::as_bool) == Some(true)
        {
            wmi_registry.get("original").unwrap_or(&Value::Null)
        } else {
            original.get(key).unwrap_or(if adopted { &Value::Null } else { current_value })
        };
        let mut observations = vec![format!(
            "{transport_name} · {}",
            status_label(primary.as_str().unwrap_or(""))
        )];
        if key == "software.registry"
            && wmi_registry.get("used").and_then(Value::as_bool) == Some(true)
        {
            observations.push(format!(
                "WMI/RPC · {}",
                status_label(wmi_registry["status"].as_str().filter(|s| !s.is_empty())
                    .or_else(|| current_value.as_str()).unwrap_or(""))
            ));
        }
        if let Some(status) = signed.get(key).and_then(Value::as_str) {
            observations.push(format!("Подписанный снимок · {}", status_label(status)));
        }
        let stage = string(entry, "reason");
        let reason = observation_reason(stage);
        let native_code = if entry["status"] == "unavailable" && !reason.is_empty()
            && !matches!(stage, "access_denied" | "provider_unavailable" | "timeout" | "read_error")
        {
            entry["code"].as_i64().filter(|&code| (i32::MIN as i64..=u32::MAX as i64).contains(&code))
                .map(|code| format!("Код Windows · {code}"))
        } else {
            None
        };
        let scope_note = match entry.pointer("/value/scope").and_then(Value::as_str) {
            Some("registry_sample") => "Список из реестра. Текущее состояние служб недоступно.",
            Some("system_sample") => "Контрольная выборка системных файлов.",
            _ => "",
        };
        let mut notes: Vec<_> = [reason, native_code.as_deref().unwrap_or_default(), scope_note]
            .into_iter().filter(|s| !s.is_empty()).map(str::to_owned).collect();
        if key == "software.appx" && report["software_coverage"]["appx"]["scope"] == "current-user" {
            notes.push("Только текущий пользователь".to_owned());
        }
        notes.extend(coverage_counts(key, entry));
        let mut note = notes.join(" · ");
        let original_reason = supplement
            .pointer(&format!("/original_reasons/{key}"))
            .and_then(Value::as_str)
            .map(observation_reason)
            .filter(|reason| !reason.is_empty());
        if let Some(reason) = original_reason {
            note = [format!("{source}: {reason}"), note]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
        }
        result.push(json!({
            "label": label, "observations": observations,
            "status": status_label(current_value.as_str().unwrap_or("")),
            "note": note, "adopted": adopted,
        }));
    }
    result
}

fn product_risks(matches: &[Value]) -> Vec<Value> {
    let mut grouped = BTreeMap::<(String, String), Vec<Value>>::new();
    for item in matches {
        grouped
            .entry((
                string(item, "product").into(),
                string(item, "version").into(),
            ))
            .or_default()
            .push(item.clone());
    }
    let mut groups: Vec<_> = grouped.into_iter().collect();
    for (_, rows) in &mut groups {
        rows.sort_by(|left, right| risk_compare(risk(left), risk(right)));
    }
    groups.sort_by(|(left_key, left), (right_key, right)| {
        risk_compare(
            left.first().map(risk).unwrap_or(Risk {
                rank: SEVERITIES.len(),
                score: 0.0,
            }),
            right.first().map(risk).unwrap_or(Risk {
                rank: SEVERITIES.len(),
                score: 0.0,
            }),
        )
        .then_with(|| right.len().cmp(&left.len()))
        .then_with(|| left_key.cmp(right_key))
    });
    groups
        .into_iter()
        .map(|((name, version), rows)| json!([[name, version], rows]))
        .collect()
}

// Null and empty objects are placeholders. Keep recorded zero counts and leave
// validation of any other input to the existing format-specific reader.
fn oval_section<'a>(report: &'a Value, key: &str) -> Option<&'a Value> {
    report.get(key).filter(|entry| {
        !entry.is_null() && !matches!(entry, Value::Object(fields) if fields.is_empty())
    })
}

fn linux_context(snapshot: &Value, result: &Value) -> Result<Value, AuthError> {
    let saved = json!({
        "id": snapshot["id"], "asset": snapshot["asset"], "platform": "linux",
        "source_name": "Управляемая инвентаризация", "created_at": snapshot["captured_at"],
        "input_sha256": result["results_sha256"], "report": result,
    });
    let mut context = crate::oval_export::report_context(&saved)?;
    context["packages"] = snapshot["report"].get("software").cloned().unwrap_or_else(|| json!([]));
    Ok(context)
}

pub(crate) fn render_html(snapshot: &Value) -> Result<Vec<u8>, AuthError> {
    let report = snapshot.get("report").cloned().unwrap_or_else(|| json!({}));
    if let Some(result) = oval_section(&report, "linux_oval") {
        return crate::oval_export::render_html(&linux_context(snapshot, result)?);
    }
    let audit = report.get("audit").cloned().unwrap_or_else(|| json!({}));
    let order = FindingOrder::new(&audit);
    let assessment = InventoryAssessment::new(&audit);
    let tables = audit_tables(&report, &audit, &order, &assessment);
    let mut chart = Map::new();
    let mut chart_max = 1;
    for (level, label) in SEVERITIES {
        let count = order
            .matches
            .iter()
            .filter(|item| string(item, "severity") == level)
            .count();
        chart_max = chart_max.max(count);
        chart.insert(level.into(), json!(count));
        chart.insert(format!("{level}_label"), json!(label));
    }
    let severity: Map<String, Value> = SEVERITIES
        .into_iter()
        .map(|(level, label)| (level.into(), json!(label)))
        .collect();
    let coverage = snapshot_coverage(snapshot);
    let windows_items: Vec<Value> = order
        .matches
        .iter()
        .filter(|item| string(item, "scope") == "os" || string(item, "product") == WINDOWS_PRODUCT)
        .cloned()
        .collect();
    let context = json!({
        "snapshot": snapshot, "report": report, "audit": audit,
        "groups": product_risks(&order.matches), "chart": chart, "chart_max": chart_max,
        "matches": order.matches, "severity": severity,
        "application_state": {
            "matched": "Есть совпадения по версии",
            "no_match": "По критериям БДУ и CVE совпадений нет",
            "no_catalog": "Нет записей каталога для идентификации",
            "unverified": "Недостаточно данных для сопоставления",
        },
        "process_state": {
            "matched": "Есть совпадения по версии",
            "no_match": "По критериям БДУ и CVE совпадений нет",
            "no_catalog": "Нет записей каталога для идентификации",
            "unverified": "Недостаточно данных для сопоставления",
            "system": "Системный компонент · см. раздел Windows",
        },
        "values": tables.values, "accounts": tables.accounts, "services": tables.services,
        "software": tables.software, "files": tables.files, "control_files": tables.control_files,
        "applications": tables.applications, "processes": tables.processes,
        "ports": tables.ports, "findings": tables.findings,
        "port_state": {
            "reachable": "Доступен с сервера", "refused": "Соединение отклонено",
            "unconfirmed": "Доступ не подтверждён", "unverified": "Локальное наблюдение",
            "local": "Только loopback",
        },
        "windows_items": windows_items,
        "coverage_labels": {
            "complete": "Собрано", "partial": "Частично", "unavailable": "Недоступно",
            "not_configured": "Не настроено", "not_applicable": "Неприменимо",
        },
        "audit_coverage_rows": coverage,
        "file_collection_states": file_collection_states(),
        "password_fields": password_fields(),
        "applicability_labels": {
            "confirmed": "Подтверждено", "probable": "Вероятно",
            "insufficient": "Недостаточно данных", "not_applicable": "Неприменимо",
        },
    });
    crate::templates::render(
        "managed_audit_export.html",
        TemplateValue::from_serialize(&context),
    )
    .map(String::into_bytes)
    .map_err(|error| {
        eprintln!("Managed audit HTML export failed: {error}");
        AuthError::Unavailable
    })
}

#[cfg(test)]
pub(crate) fn rich_snapshot() -> Value {
    serde_json::json!({
        "id": "snapshot-1", "asset": "192.0.2.5", "hostname": "win.lab.example",
        "transport": "ssh", "identity": "AuditLedger", "captured_at": "2026-12-01T10:00:00+00:00",
        "report": {
            "os": "Windows 10", "facts_captured_at": "2026-12-01T10:00:00+00:00",
            "software_coverage": {"files": {"status": "partial", "roots": ["C:\\"]}},
            "collection": {"protocol": "auditledger-inventory/1", "transport": "ssh", "sections": {
                "password_policy": "partial", "software.files": "partial"
            }},
            "software": [
                {"name": "A Clean", "vendor": "Example Inc.", "version": "1.0", "kind": "application"},
                {"name": "QA <Product> & Co", "vendor": "Example Inc.", "version": "1.3", "kind": "file",
                 "evidence": [{"source": "files", "reference": "D:\\Portable\\tool.exe", "architecture": "x64"}]}
            ],
            "audit": {
                "vulnerability_matches": [{
                    "id": "CVE-2026-10001", "product": "QA <Product> & Co", "version": "1.3",
                    "scope": "application", "score": 2.0, "severity": "low",
                    "range": {"from": "1.0", "until": "2.0", "inclusive": false},
                    "assignment": {"basis": "observed_file"},
                    "version_evidence": [{"source": "files", "reference": "D:\\Portable\\tool.exe", "version": "1.3"}]
                }],
                "bdu_only": [], "application_assessment": [], "process_assessment": [],
                "ports": [{"protocol": "TCP", "port": 22, "ip": "0.0.0.0", "reachability": "unconfirmed",
                           "severity": "info", "explanation": "Локальное наблюдение"}],
                "findings": [], "sections": {
                    "password_policy": {"status": "partial", "value": {"values": {"MinimumPasswordLength": 0}}},
                    "local_accounts": {"status": "partial", "value": {"accounts": [], "groups": []}},
                    "system_files": {"status": "partial", "value": {"files": []}},
                    "services": {"status": "partial", "value": {"entries": []}}
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rich_snapshot_html_has_all_sections_escaping_and_partial_coverage() {
        let html = String::from_utf8(render_html(&rich_snapshot()).unwrap()).unwrap();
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
            assert!(html.contains(section), "missing section {section}");
        }
        assert!(html.contains("QA &lt;Product&gt; &amp; Co"));
        assert!(!html.contains("QA <Product> & Co"));
        assert!(html.contains("Собрано частично"));
        assert!(html.contains("Пароли и блокировка"));
    }

    #[test]
    fn empty_and_unavailable_facts_stay_explicit() {
        let empty = json!({"asset": "192.0.2.6", "report": {}});
        let html = String::from_utf8(render_html(&empty).unwrap()).unwrap();
        assert!(html.contains("Оценка по каталогу CVE не подтверждена."));
        assert!(!html.contains("Совпадений по проверенным версиям нет."));
        assert!(html.contains("Полная инвентаризация ПО"));

        let mut unavailable = rich_snapshot();
        unavailable["report"]["collection"]["sections"]["password_policy"] = json!("unavailable");
        unavailable["report"]["audit"]["sections"]["password_policy"]["status"] =
            json!("unavailable");
        let html = String::from_utf8(render_html(&unavailable).unwrap()).unwrap();
        assert!(html.contains("SSH · Недоступно"));
        assert!(!html.contains("SSH · Собрано</td>"));
    }

    #[test]
    fn html_distinguishes_unavailable_catalog_from_evaluated_empty_results() {
        for status in ["unavailable", "evaluated"] {
            let snapshot = json!({"report":{"audit":{"catalog_status":status}}});
            let html = String::from_utf8(render_html(&snapshot).unwrap()).unwrap();
            let evaluated = status == "evaluated";
            for label in [
                "Совпадений по проверенным версиям нет.",
                "Карточки уязвимостей по версиям ПО и ОС · 0",
                "class=\"chart\"",
            ] {
                assert_eq!(html.contains(label), evaluated, "{status}: {label}");
            }
            assert_eq!(
                html.contains("Для этого снимка редакция CVE недоступна."),
                !evaluated
            );
        }
    }

    #[test]
    fn coverage_retains_unlisted_counts_and_separates_secondary_source_status() {
        let report = json!({
            "collection": {"transport":"winrm","sections":{"software.registry":"partial"}},
            "wmi_registry": {"used":true, "original":"partial", "status":"complete"},
            "audit":{"sections":{
                "processes":{"status":"partial","value":{"total":4,"entries":[
                    {"pid":4,"path_status":"not_applicable"},{"pid":5,"path_status":"unavailable"},
                    {"pid":7,"path_status":"collected"}
                ]}},
                "hardware":{"status":"partial","value":{"processors":[{}],"interfaces":[]}},
                "services":{"status":"partial","reason":"timeout",
                    "value":{"entries":[{"name":"example"}],"scope":"registry_sample"}}
            }}
        });
        let rows = coverage_rows(&report, "offline");
        assert_eq!(rows.len(), 4);
        let notes = rows.iter().map(|row| string(row, "note")).collect::<Vec<_>>().join(" ");
        for text in ["Процессы · 3 из 4", "Путь доступен · 1", "Путь недоступен · 1",
                     "Путь неприменим · 1", "Процессоры · 1", "Интерфейсы · 0",
                     "Истекло время чтения", "Службы · 1", "Список из реестра"] {
            assert!(notes.contains(text), "{text} missing from {notes}");
        }
        assert!(!notes.contains("Диски · 0"));
        let registry = rows.iter().find(|row| row["observations"].get(1).is_some()).unwrap();
        assert_eq!(registry["observations"], json!(["WinRM HTTPS · Собрано частично","WMI/RPC · Собрано"]));
        assert_eq!(registry["status"], "Собрано частично");
    }

    #[test]
    fn coverage_reports_only_recorded_native_failure_codes_and_known_stages() {
        let mut report = json!({
            "software_coverage":{"appx":{"status":"partial", "scope":"current-user"}},
            "audit":{"sections":{
                "secure_boot":{"status":"unavailable","reason":"secure_boot_variable","code":5}
            }}
        });
        let notes = |report: &Value| {
            coverage_rows(report, "offline").iter().map(|row| string(row, "note"))
                .collect::<Vec<_>>().join(" ")
        };
        let text = notes(&report);
        assert!(text.contains("Не удалось прочитать переменную Secure Boot"));
        assert!(text.contains("Код Windows · 5"));
        assert!(text.contains("Только текущий пользователь"));
        for code in [json!(true), json!(4294967296_i64), json!(-2147483649_i64), json!("PRIVATE")] {
            report["audit"]["sections"]["secure_boot"]["code"] = code;
            let text = notes(&report);
            assert!(!text.contains("Код Windows") && !text.contains("PRIVATE"));
        }
        report["audit"]["sections"]["secure_boot"] = json!({"reason":"PRIVATE","status":"unavailable","code":1});
        report["collection"] = json!({"transport":"rpc","sections":{"secure_boot":"unavailable"},
            "supplement":{"original_reasons":{"secure_boot":"PRIVATE"}}});
        assert!(!notes(&report).contains("PRIVATE"));
    }

    #[test]
    fn export_distinguishes_unknown_policy_absence_and_missing_file_result() {
        let mut snapshot = rich_snapshot();
        let sections = &mut snapshot["report"]["audit"]["sections"];
        sections["password_policy"]["value"]["values"]["LockoutBadCount"] = Value::Null;
        sections["system_files"]["value"]["files"] = json!([
            {"path":"control-a","status":"collected","signature":"Verified<Example>","version":"1"},
            {"path":"control-b","status":"absent"},{"path":"control-c","status":"no_version"},
            {"path":"control-d","status":"unreported"}
        ]);
        let html = String::from_utf8(render_html(&snapshot).unwrap()).unwrap();
        for expected in ["Verified&lt;Example&gt;", "Файл не найден", "Нет результата запроса",
                         "Файл без версии", "MinimumPasswordLength</td><td>0</td>", "LockoutBadCount</td><td>—</td>"] {
            assert!(html.contains(expected), "missing {expected}");
        }
        for key in ["system_files","password_policy"] {
            snapshot["report"]["audit"]["sections"][key]["status"] = json!("unavailable");
            snapshot["report"]["collection"]["sections"][key] = json!("unavailable");
        }
        let html = String::from_utf8(render_html(&snapshot).unwrap()).unwrap();
        assert!(!html.contains("MinimumPasswordLength</td>"));
        assert!(!html.contains("control-a"));
    }

    #[test]
    fn finding_order_and_helpers_preserve_evidence_and_safe_fallbacks() {
        let mut snapshot = rich_snapshot();
        let finding = &mut snapshot["report"]["audit"]["vulnerability_matches"][0];
        finding["primary_bdu"] = json!({
            "id": "BDU:2026-10002", "solution": "Для Astra Linux обновите пакет"
        });
        finding["scope"] = json!("os");
        finding["bdu_ids"] = json!(["BDU:2026-10002"]);
        finding["remediation"] = json!("Установите исправление Windows.");
        assert_eq!(
            report_remediation_value(finding),
            "Установите исправление Windows."
        );
        let html = String::from_utf8(render_html(&snapshot).unwrap()).unwrap();
        assert!(html.contains("href=\"#finding-1\""));
        assert!(html.contains("id=\"finding-1\""));
        assert!(html.contains("https://bdu.fstec.ru/vul/2026-10002"));
        assert!(html.contains("Установите исправление Windows."));
        assert!(!html.contains("Для Astra Linux обновите пакет"));
    }
}
