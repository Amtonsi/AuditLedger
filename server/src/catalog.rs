use std::collections::{BTreeMap, BTreeSet};

use chrono::NaiveDate;
use postgres::GenericClient;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{auth::AuthError, remediation};

pub(crate) const NAMES: &str = r#"{
    "bdu": "БДУ ФСТЭК", "bda": "БДА АСУ ТП", "cve": "CVE Program",
    "nvd-cve": "NVD CVE", "nvd-cpe": "NVD CPE", "nvd-match": "NVD CPE Match"
}"#;
pub(crate) const KINDS: &str = r#"{
    "vulnerability": "Уязвимость", "industrial_software_vulnerability": "ПО и промышленные протоколы",
    "configuration_weakness": "Слабость конфигурации", "web_application_weakness": "Слабость веб-приложения"
}"#;
pub(crate) const FIELDS: &str = r#"{
    "product": "Продукт", "version": "Версия или граница диапазона", "platform": "Платформа",
    "severity": "Уровень опасности", "vector": "Вектор CVSS", "cwe": "CWE",
    "published": "Дата публикации", "repair": "Исправление и меры защиты"
}"#;
pub(crate) const SEVERITY_LABELS: &str = r#"{
    "critical": "Критический", "high": "Высокий", "medium": "Средний",
    "low": "Низкий", "none": "Отсутствует"
}"#;
const LOWER_RU: &str = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя";

#[derive(Debug, Default, Deserialize)]
pub(crate) struct CatalogQuery {
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub after: String,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub identifier: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub vector: String,
    #[serde(default)]
    pub cwe: String,
    #[serde(default)]
    pub since: String,
    #[serde(default)]
    pub until: String,
    #[serde(default)]
    pub baseline: Option<String>,
    #[serde(default)]
    pub current: Option<String>,
    #[serde(default)]
    pub change: String,
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Default)]
pub(crate) struct Filters {
    pub identifier: String,
    pub kind: String,
    pub product: String,
    pub version: String,
    pub platform: String,
    pub severity: String,
    pub vector: String,
    pub cwe: String,
    pub since: String,
    pub until: String,
}

impl Filters {
    pub fn as_json(&self) -> Value {
        json!({
            "identifier": self.identifier, "kind": self.kind, "product": self.product,
            "version": self.version, "platform": self.platform, "severity": self.severity,
            "vector": self.vector, "cwe": self.cwe, "since": self.since, "until": self.until,
        })
    }
}

pub(crate) fn filters(query: &CatalogQuery) -> Result<Filters, AuthError> {
    let lengths = [
        (&query.source, 24),
        (&query.after, 140),
        (&query.identifier, 140),
        (&query.kind, 60),
        (&query.product, 140),
        (&query.version, 140),
        (&query.platform, 140),
        (&query.vector, 140),
        (&query.cwe, 140),
        (&query.since, 10),
        (&query.until, 10),
    ];
    if lengths
        .iter()
        .any(|(value, limit)| value.chars().count() > *limit)
        || !matches!(
            query.severity.as_str(),
            "" | "critical" | "high" | "medium" | "low" | "none"
        )
        || !matches!(query.change.as_str(), "" | "added" | "changed" | "absent")
        || query.limit.is_some_and(|limit| !(1..=100).contains(&limit))
    {
        return Err(AuthError::InvalidInput(
            "Некорректные параметры каталога.".into(),
        ));
    }
    if !query.cwe.is_empty() {
        let digits = query.cwe.strip_prefix("CWE-").unwrap_or("");
        if digits.is_empty()
            || digits.len() > 9
            || !digits.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(AuthError::InvalidInput(
                "Некорректный идентификатор CWE.".into(),
            ));
        }
    }
    let start = parse_date(&query.since)?;
    let end = parse_date(&query.until)?;
    if start.zip(end).is_some_and(|(start, end)| start > end) {
        return Err(AuthError::InvalidInput(
            "Дата начала позже даты окончания".into(),
        ));
    }
    Ok(Filters {
        identifier: query.identifier.trim().to_owned(),
        kind: query.kind.clone(),
        product: query.product.trim().to_owned(),
        version: query.version.trim().to_owned(),
        platform: query.platform.trim().to_owned(),
        severity: query.severity.clone(),
        vector: query.vector.trim().to_owned(),
        cwe: query.cwe.clone(),
        since: query.since.clone(),
        until: query.until.clone(),
    })
}

pub(crate) fn parse_date(value: &str) -> Result<Option<NaiveDate>, AuthError> {
    if value.is_empty() {
        return Ok(None);
    }
    NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .map(Some)
        .map_err(|_| AuthError::InvalidInput("Укажите даты в формате ГГГГ-ММ-ДД".into()))
}

fn source(db: &mut impl GenericClient, name: &str) -> Result<Value, AuthError> {
    let row = db
        .query_opt(
            "SELECT name, active_revision::text,
            to_char(last_attempt, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'),
            to_char(last_success, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'), last_error
         FROM catalog_sources WHERE name = $1",
            &[&name],
        )?
        .ok_or(AuthError::NotFound("Источник не найден"))?;
    Ok(json!({
        "name": row.get::<_, &str>(0), "active_revision": row.get::<_, Option<&str>>(1),
        "last_attempt": row.get::<_, Option<&str>>(2), "last_success": row.get::<_, Option<&str>>(3),
        "last_error": row.get::<_, Option<&str>>(4),
    }))
}

fn revision_info(
    db: &mut impl GenericClient,
    name: &str,
    revision: Option<&str>,
) -> Result<Option<Value>, AuthError> {
    let Some(revision) = revision else {
        return Ok(None);
    };
    let row = db
        .query_opt(
            "SELECT id::text, record_count, coverage, revision_label, signer_sha256,
            to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
         FROM catalog_revisions WHERE source = $1 AND id = $2::text::uuid",
            &[&name, &revision],
        )?
        .ok_or(AuthError::NotFound("Редакция не найдена"))?;
    Ok(Some(json!({
        "id": row.get::<_, &str>(0), "record_count": row.get::<_, i32>(1),
        "coverage": row.get::<_, &str>(2), "revision_label": row.get::<_, &str>(3),
        "signer_sha256": row.get::<_, Option<&str>>(4), "created_at": row.get::<_, &str>(5),
    })))
}

pub(crate) fn title(record: &Value) -> Option<String> {
    if let Some(groups) = record.get("containers").and_then(Value::as_array) {
        for group in groups {
            if group.get("origin").and_then(Value::as_str) == Some("cna") {
                let data = group.get("data")?;
                if let Some(title) = data.get("title").and_then(Value::as_str) {
                    return Some(title.to_owned());
                }
                for key in ["descriptions", "rejectedReasons"] {
                    if let Some(value) = data.get(key).and_then(Value::as_array).and_then(|rows| {
                        rows.iter()
                            .find_map(|row| row.get("value").and_then(Value::as_str))
                    }) {
                        return Some(value.to_owned());
                    }
                }
            }
        }
    }
    ["title", "name", "vulnStatus", "state"]
        .iter()
        .find_map(|key| record.get(*key).and_then(Value::as_str).map(str::to_owned))
}

fn bdu_field(name: &str) -> String {
    format!("$.fields[*] ? (@.name == \"{name}\")")
}

fn xml_child(path: &str, name: &str) -> String {
    format!("{path}.children[*] ? (@.name == \"{name}\")")
}

fn cve_group() -> String {
    "$.containers[*].data".into()
}
fn cve_affected() -> String {
    "$.containers[*] ? (@.origin == \"cna\").data.affected[*]".into()
}
fn bdu_products() -> String {
    format!("{}.children[*]", bdu_field("vulnerable_software"))
}

pub(crate) fn paths(name: &str, field: &str) -> Vec<String> {
    let bdu = |key: &str| bdu_field(key);
    match (name, field) {
        ("bdu", "product") => vec![format!("{}.text", xml_child(&bdu_products(), "name"))],
        ("bdu", "version") => vec![format!("{}.text", xml_child(&bdu_products(), "version"))],
        ("bdu", "platform") => {
            let products = format!("{}.text", xml_child(&bdu_products(), "platform"));
            let environment = bdu("environment");
            ["name", "platform"]
                .iter()
                .map(|key| format!("{}.text", xml_child(&environment, key)))
                .chain(std::iter::once(products))
                .collect()
        }
        ("bdu", "severity") => vec![format!("{}.text", bdu("severity"))],
        ("bdu", "vector") => vec![format!("{}.text", xml_child(&bdu("cvss"), "vector"))],
        ("bdu", "cwe") => vec![format!(
            "{}.text",
            xml_child(&format!("{}.children[*]", bdu("cwes")), "identifier")
        )],
        ("bdu", "published") => vec![format!("{}.text", bdu("publication_date"))],
        ("bdu", "repair") => ["solution", "fix_status", "vul_elimination"]
            .iter()
            .map(|key| format!("{}.text", bdu(key)))
            .collect(),
        ("bdu", "description") => vec![format!("{}.text", bdu("description"))],
        ("bdu", "references") => vec![
            format!("{}.children[*].text", bdu("identifiers")),
            format!("{}.children[*].attributes.link", bdu("identifiers")),
            format!("{}.text", bdu("sources")),
        ],
        ("bda", "product") => vec!["$.fields.equipments[*].title".into()],
        ("bda", "version") => vec!["$.fields.software_versions[*].title".into()],
        ("bda", "platform") => vec!["$.fields.hardware_platforms[*].title".into()],
        ("bda", "severity") => vec!["$.fields.vulnerability_severity_levels.title".into()],
        ("bda", "vector") => vec![
            "$.fields.cvssv3_vector".into(),
            "$.fields.cvssv2_vector".into(),
        ],
        ("bda", "cwe") => vec!["$.relationships[*].to".into()],
        ("bda", "published") => vec!["$.fields.publication_at".into()],
        ("bda", "repair") => vec![
            "$.fields.repair_information".into(),
            "$.fields.possible_mitigation_measure".into(),
        ],
        ("bda", "description") => vec!["$.description".into()],
        ("bda", "references") => vec![
            "$.relationships[*].from".into(),
            "$.relationships[*].to".into(),
            "$.fields.source_links".into(),
        ],
        ("cve", "product") => vec![format!("{}.product", cve_affected())],
        ("cve", "version") => ["version", "lessThan", "lessThanOrEqual"]
            .iter()
            .map(|key| format!("{}.versions[*].{key}", cve_affected()))
            .collect(),
        ("cve", "platform") => vec![format!("{}.platforms[*]", cve_affected())],
        ("cve", "severity" | "vector") => {
            let suffix = if field == "severity" {
                "baseSeverity"
            } else {
                "vectorString"
            };
            ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"]
                .iter()
                .map(|key| format!("{}.metrics[*].{key}.{suffix}", cve_group()))
                .collect()
        }
        ("cve", "cwe") => vec![format!(
            "{}.problemTypes[*].descriptions[*].cweId",
            cve_group()
        )],
        ("cve", "published") => vec!["$.metadata.datePublished".into()],
        ("cve", "repair") => ["solutions", "workarounds"]
            .iter()
            .map(|key| format!("{}.{key}[*].value", cve_group()))
            .collect(),
        ("cve", "description") => vec![
            "$.containers[*] ? (@.origin == \"cna\").data.descriptions[*].value".into(),
            "$.containers[*] ? (@.origin == \"cna\").data.rejectedReasons[*].value".into(),
        ],
        ("cve", "references") => vec![
            format!("{}.references[*].url", cve_group()),
            format!("{}.references[*].name", cve_group()),
        ],
        _ => Vec::new(),
    }
}

pub(crate) fn facets(source: &str) -> Value {
    let fields = [
        "product",
        "version",
        "platform",
        "severity",
        "vector",
        "cwe",
        "published",
        "repair",
        "description",
        "references",
    ];
    let mut result = Map::new();
    for field in fields {
        let paths = paths(source, field);
        if !paths.is_empty() {
            result.insert(
                field.into(),
                Value::from_iter(paths.into_iter().map(Value::from)),
            );
        }
    }
    Value::Object(result)
}

struct Predicates {
    clauses: Vec<String>,
    values: Vec<String>,
}

impl Predicates {
    fn new() -> Self {
        Self {
            clauses: Vec::new(),
            values: Vec::new(),
        }
    }
    fn param(&mut self, value: impl Into<String>) -> String {
        self.values.push(value.into());
        format!("${}", self.values.len() + 2)
    }
    fn text_match(&mut self, expression: &str, value: &str) -> String {
        let value = value.to_lowercase();
        let mut folded = format!("lower({expression})");
        if value.chars().any(|character| LOWER_RU.contains(character)) {
            folded = format!(
                "translate({folded}, '{}', '{}')",
                LOWER_RU.to_uppercase(),
                LOWER_RU
            );
        }
        let parameter = self.param(value);
        format!("strpos({folded}, {parameter}) > 0")
    }
}

fn predicates(name: &str, filters: &Filters) -> Result<Predicates, AuthError> {
    let mut result = Predicates::new();
    if !filters.identifier.is_empty() {
        let parameter = result.param(filters.identifier.to_uppercase());
        result.clauses.push(format!("external_id ^@ {parameter}"));
    }
    if !filters.kind.is_empty() {
        let parameter = result.param(&filters.kind);
        result.clauses.push(format!("kind = {parameter}"));
    }
    let group = match name {
        "cve" => Some(cve_affected()),
        "bdu" => Some(bdu_products()),
        _ => None,
    };
    let mut grouped = Vec::new();
    if let Some(group_path) = &group {
        grouped = ["product", "version", "platform"]
            .into_iter()
            .filter(|field| match *field {
                "product" | "version" => true,
                _ => name == "cve",
            })
            .filter(|field| !field_value(filters, field).is_empty())
            .collect::<Vec<_>>();
        if grouped.len() > 1 {
            let mut group_conditions = Vec::new();
            for field in &grouped {
                let mut alternatives = Vec::new();
                for path in paths(name, field) {
                    let relative = path
                        .strip_prefix(group_path)
                        .map(|suffix| format!("${suffix}"))
                        .unwrap_or(path);
                    let path_parameter = result.param(relative);
                    let condition =
                        result.text_match("v.val #>> '{}'", field_value(filters, field));
                    alternatives.push(format!("EXISTS (SELECT FROM jsonb_path_query(product.val, {path_parameter}::text::jsonpath) AS v(val) WHERE {condition})"));
                }
                group_conditions.push(format!("({})", alternatives.join(" OR ")));
            }
            let group_parameter = result.param(group_path);
            result.clauses.push(format!("EXISTS (SELECT FROM jsonb_path_query(normalized, {group_parameter}::text::jsonpath) AS product(val) WHERE {})", group_conditions.join(" AND ")));
        }
    }
    for field in [
        "product", "version", "platform", "severity", "vector", "cwe", "since", "until",
    ] {
        let value = field_value(filters, field);
        if value.is_empty() || grouped.contains(&field) {
            continue;
        }
        let path_field = if matches!(field, "since" | "until") {
            "published"
        } else {
            field
        };
        let alternatives = paths(name, path_field);
        if alternatives.is_empty() {
            return Err(AuthError::InvalidInput(
                "Этот фильтр недоступен для выбранного источника".into(),
            ));
        }
        let mut conditions = Vec::new();
        for path in alternatives {
            let path_parameter = result.param(path);
            let condition = match field {
                "since" | "until" => {
                    let operator = if field == "since" { ">=" } else { "<=" };
                    let parameter = result.param(value);
                    format!(
                        "(CASE WHEN (x.val #>> '{{}}') ~ '^[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}' THEN left(x.val #>> '{{}}', 10) WHEN (x.val #>> '{{}}') ~ '^[0-9]{{2}}[.][0-9]{{2}}[.][0-9]{{4}}$' THEN right(x.val #>> '{{}}', 4) || '-' || substr(x.val #>> '{{}}', 4, 2) || '-' || left(x.val #>> '{{}}', 2) END) {operator} {parameter}"
                    )
                }
                "severity" => {
                    let labels: &[&str] = match value {
                        "critical" => &["critical", "критичес"],
                        "high" => &["high", "высок"],
                        "medium" => &["medium", "средн", "умеренн"],
                        "low" => &["low", "низк"],
                        _ => &["none"],
                    };
                    labels
                        .iter()
                        .map(|label| result.text_match("x.val #>> '{}'", label))
                        .collect::<Vec<_>>()
                        .join(" OR ")
                }
                "cwe" => {
                    let parameter = result.param(value.to_uppercase());
                    format!("upper(x.val #>> '{{}}') = {parameter}")
                }
                _ => result.text_match("x.val #>> '{}'", value),
            };
            conditions.push(format!("EXISTS (SELECT FROM jsonb_path_query(normalized, {path_parameter}::text::jsonpath) x(val) WHERE {condition})"));
        }
        result
            .clauses
            .push(format!("({})", conditions.join(" OR ")));
    }
    Ok(result)
}

fn field_value<'a>(filters: &'a Filters, field: &str) -> &'a str {
    match field {
        "product" => &filters.product,
        "version" => &filters.version,
        "platform" => &filters.platform,
        "severity" => &filters.severity,
        "vector" => &filters.vector,
        "cwe" => &filters.cwe,
        "since" => &filters.since,
        "until" => &filters.until,
        _ => "",
    }
}

pub(crate) fn page(
    db: &mut impl GenericClient,
    name: &str,
    limit: i64,
    after: &str,
    revision: Option<&str>,
    filters: &Filters,
) -> Result<Value, AuthError> {
    let source = source(db, name)?;
    let active = source.get("active_revision").and_then(Value::as_str);
    let revision = revision_info(db, name, revision.or(active))?;
    let predicates = predicates(name, filters)?;
    if !predicates.clauses.is_empty() {
        db.batch_execute("SET LOCAL statement_timeout = '45s'")?;
    }
    let mut records = Vec::new();
    let mut next_after = None;
    if let Some(info) = &revision {
        let mut sql = format!(
            "SELECT external_id, kind, original_name, normalized, sha256 FROM catalog_records WHERE revision_id = $1::text::uuid AND external_id > $2"
        );
        for clause in &predicates.clauses {
            sql.push_str(&format!(" AND {clause}"));
        }
        let limit_parameter = format!("${}", predicates.values.len() + 3);
        sql.push_str(&format!(
            " ORDER BY external_id LIMIT {limit_parameter}::text::integer"
        ));
        let revision_id = info["id"].as_str().unwrap_or("");
        let limit_text = (limit + 1).to_string();
        let mut values = vec![revision_id.to_owned(), after.to_owned()];
        values.extend(predicates.values);
        values.push(limit_text);
        let parameters: Vec<&(dyn postgres::types::ToSql + Sync)> = values
            .iter()
            .map(|value| value as &(dyn postgres::types::ToSql + Sync))
            .collect();
        let rows = db.query(&sql, &parameters)?;
        for row in rows.iter().take(limit as usize) {
            let normalized: Value = row.get(3);
            records.push(json!({
                "external_id": row.get::<_, &str>(0), "kind": row.get::<_, &str>(1),
                "original_name": row.get::<_, &str>(2), "normalized": &normalized,
                "sha256": row.get::<_, &str>(3 + 1), "title": title(&normalized),
            }));
        }
        if rows.len() > limit as usize {
            next_after = rows
                .get(limit as usize - 1)
                .map(|row| Value::from(row.get::<_, &str>(0)));
        }
    }
    Ok(
        json!({"source": source, "revision": revision, "records": records, "next_after": next_after}),
    )
}

pub(crate) fn metadata(
    db: &mut impl GenericClient,
    name: &str,
    normalized: &Value,
    keys: &[&str],
) -> Result<Value, AuthError> {
    let mut path_rows = Vec::new();
    for key in keys {
        for path in paths(name, key) {
            path_rows.push(((*key).to_owned(), path));
        }
    }
    if path_rows.is_empty() {
        return Ok(json!({}));
    }
    let fields: Vec<String> = path_rows.iter().map(|row| row.0.clone()).collect();
    let path_values: Vec<String> = path_rows.iter().map(|row| row.1.clone()).collect();
    let rows = db.query(
        "SELECT field, item.val #>> '{}' AS value
         FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS p(field, path, seq)
         CROSS JOIN LATERAL jsonb_path_query($3::jsonb, p.path::jsonpath)
             WITH ORDINALITY AS item(val, idx)
         WHERE jsonb_typeof(item.val) = 'string'
         ORDER BY seq, idx",
        &[&fields, &path_values, normalized],
    )?;
    let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in rows {
        let value: Option<String> = row.get(1);
        if let Some(value) = value
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
        {
            let field = row.get::<_, &str>(0).to_owned();
            let entries = values.entry(field).or_default();
            if !entries.contains(&value) {
                entries.push(value);
            }
        }
    }
    let mut result = Map::new();
    for (field, entries) in values {
        result.insert(
            field,
            Value::from_iter(entries.into_iter().map(Value::from)),
        );
    }
    Ok(Value::Object(result))
}

fn safe_link(value: Option<&str>) -> Option<String> {
    let value = value?;
    if value.len() > 2048
        || value.chars().any(|character| {
            character.is_whitespace() || character.is_control() || character == '\\'
        })
    {
        return None;
    }
    let remainder = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))?;
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        None
    } else {
        Some(value.to_owned())
    }
}

fn valid_identifier(value: &str) -> bool {
    if let Some(rest) = value.strip_prefix("CVE-") {
        return rest.split_once('-').is_some_and(|(year, number)| {
            year.len() == 4
                && year.bytes().all(|byte| byte.is_ascii_digit())
                && (4..=19).contains(&number.len())
                && number.bytes().all(|byte| byte.is_ascii_digit())
        });
    }
    if let Some(rest) = value.strip_prefix("BDU:") {
        return rest.split_once('-').is_some_and(|(year, number)| {
            year.len() == 4
                && year.bytes().all(|byte| byte.is_ascii_digit())
                && (1..=12).contains(&number.len())
                && number.bytes().all(|byte| byte.is_ascii_digit())
        });
    }
    if let Some(rest) = value.strip_prefix("BDA:") {
        return rest.split_once('-').is_some_and(|(year, number)| {
            year.len() == 4
                && year.bytes().all(|byte| byte.is_ascii_digit())
                && (1..=12).contains(&number.len())
                && number.bytes().all(|byte| byte.is_ascii_digit())
        }) || ((rest.starts_with('C') || rest.starts_with('W'))
            && (3..=12).contains(&(rest.len() - 1))
            && rest[1..].bytes().all(|byte| byte.is_ascii_digit()));
    }
    false
}

fn identifiers(value: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (index, _) in value.match_indices(|character: char| character.is_ascii_uppercase()) {
        let tail = &value[index..];
        let end = tail
            .char_indices()
            .take(40)
            .find_map(|(offset, character)| {
                (!character.is_ascii_alphanumeric() && !matches!(character, '-' | '_' | ':'))
                    .then_some(offset)
            })
            .unwrap_or(tail.len());
        let candidate = &tail[..end];
        if valid_identifier(candidate)
            && (index == 0
                || !value[..index].chars().next_back().is_some_and(|character| {
                    character.is_alphanumeric() || character == '_' || character == '-'
                }))
            && (end == tail.len()
                || !tail[end..].chars().next().is_some_and(|character| {
                    character.is_alphanumeric() || character == '_' || character == '-'
                }))
        {
            found.insert(candidate.to_owned());
        }
    }
    found
}

fn recorded_cves(record: &Value) -> BTreeSet<String> {
    let mut result = BTreeSet::new();
    for field in record
        .get("fields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if field.get("name").and_then(Value::as_str) != Some("identifiers") {
            continue;
        }
        for child in field
            .get("children")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let text = child.get("text").and_then(Value::as_str).unwrap_or("");
            if child.get("name").and_then(Value::as_str) == Some("identifier")
                && child
                    .get("attributes")
                    .and_then(|attributes| attributes.get("type"))
                    .and_then(Value::as_str)
                    == Some("CVE")
                && valid_identifier(text)
                && text.starts_with("CVE-")
            {
                result.insert(text.to_owned());
            }
        }
    }
    result
}

fn related_records(
    db: &mut impl GenericClient,
    name: &str,
    external_id: &str,
    explicit: &BTreeSet<String>,
) -> Result<Vec<Value>, AuthError> {
    let active = db.query(
        "SELECT name, active_revision::text FROM catalog_sources
         WHERE name IN ('bdu', 'bda', 'cve') AND active_revision IS NOT NULL",
        &[],
    )?;
    let identifiers: Vec<String> = explicit.iter().cloned().collect();
    let mut related = Vec::new();
    if !identifiers.is_empty() {
        for row in &active {
            let source_name = row.get::<_, &str>(0);
            let revision = row.get::<_, &str>(1);
            for item in db.query(
                "SELECT external_id, normalized->>'title' AS title FROM catalog_records
                 WHERE revision_id = $1::text::uuid AND external_id = ANY($2::text[])",
                &[&revision, &identifiers],
            )? {
                related.push(json!({"source": source_name, "revision_id": revision,
                    "external_id": item.get::<_, &str>(0), "title": item.get::<_, Option<&str>>(1)}));
            }
        }
    }
    if let Some(row) = active.iter().find(|row| row.get::<_, &str>(0) == "bda") {
        let revision = row.get::<_, &str>(1);
        let from = json!([{"from": external_id}]);
        let to = json!([{"to": external_id}]);
        for item in db.query(
            "SELECT external_id, normalized->>'title' AS title FROM catalog_records
             WHERE revision_id = $1::text::uuid AND external_id <> $2
             AND (normalized->'relationships' @> $3::jsonb OR normalized->'relationships' @> $4::jsonb)",
            &[&revision, &external_id, &from, &to],
        )? {
            related.push(json!({"source": "bda", "revision_id": revision,
                "external_id": item.get::<_, &str>(0), "title": item.get::<_, Option<&str>>(1)}));
        }
    }
    if name == "cve" {
        if let Some(row) = active.iter().find(|row| row.get::<_, &str>(0) == "bdu") {
            let revision = row.get::<_, &str>(1);
            let path = format!(
                "{}.children[*] ? (@.name == \"identifier\" && @.attributes.type == \"CVE\" && @.text == $ref)",
                bdu_field("identifiers")
            );
            for item in db.query(
                "SELECT external_id, normalized->>'title' AS title FROM catalog_records
                 WHERE revision_id = $1::text::uuid
                 AND jsonb_path_exists(normalized, $2::text::jsonpath, jsonb_build_object('ref', $3::text))",
                &[&revision, &path, &external_id],
            )? {
                related.push(json!({"source": "bdu", "revision_id": revision,
                    "external_id": item.get::<_, &str>(0), "title": item.get::<_, Option<&str>>(1)}));
            }
        }
    }
    related.sort_by(|left, right| {
        (left["source"].as_str(), left["external_id"].as_str())
            .cmp(&(right["source"].as_str(), right["external_id"].as_str()))
    });
    related.dedup_by(|left, right| {
        left["source"] == right["source"] && left["external_id"] == right["external_id"]
    });
    related.truncate(100);
    Ok(related)
}

pub(crate) fn detail(
    db: &mut impl GenericClient,
    name: &str,
    revision: &str,
    external_id: &str,
    user_id: &str,
) -> Result<Value, AuthError> {
    source(db, name)?;
    let info = revision_info(db, name, Some(revision))?;
    let row = db
        .query_opt(
            "SELECT r.external_id, r.kind, r.original_name, r.normalized, r.sha256, d.upstream_url
         FROM catalog_records r JOIN catalog_documents d USING (revision_id, original_name)
         WHERE r.revision_id = $1::text::uuid AND r.external_id = $2",
            &[&revision, &external_id],
        )?
        .ok_or(AuthError::NotFound("Запись не найдена"))?;
    let normalized: Value = row.get(3);
    let mut fields = metadata(
        db,
        name,
        &normalized,
        &[
            "product",
            "version",
            "platform",
            "severity",
            "vector",
            "cwe",
            "published",
            "repair",
            "description",
            "references",
        ],
    )?;
    let references = fields
        .get("references")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(object) = fields.as_object_mut() {
        object.remove("references");
    }
    let mut explicit = if name == "bdu" {
        recorded_cves(&normalized)
    } else {
        BTreeSet::new()
    };
    if name != "bdu" {
        for item in &references {
            for identifier in item.as_str().into_iter().flat_map(identifiers) {
                explicit.insert(identifier);
            }
        }
    }
    explicit.remove(external_id);
    let related = related_records(db, name, external_id, &explicit)?;
    let resolved: BTreeSet<String> = related
        .iter()
        .filter_map(|row| row["external_id"].as_str().map(str::to_owned))
        .collect();
    let unlinked: Vec<String> = explicit.difference(&resolved).take(100).cloned().collect();
    let mut links = Vec::new();
    for candidate in [
        normalized.get("url").and_then(Value::as_str),
        row.get::<_, Option<&str>>(5),
    ]
    .into_iter()
    .chain(references.iter().map(|value| value.as_str()))
    {
        if let Some(link) = safe_link(candidate) {
            if !links.contains(&link) {
                links.push(link);
            }
        }
        if links.len() == 25 {
            break;
        }
    }
    let record = json!({"external_id": row.get::<_, &str>(0), "kind": row.get::<_, &str>(1),
        "original_name": row.get::<_, &str>(2), "normalized": normalized, "sha256": row.get::<_, &str>(4)});
    let nodes = remediation::evidence(db, user_id, revision, external_id)?;
    Ok(
        json!({"row": record, "revision": info, "fields": fields, "title": title(record.get("normalized").unwrap_or(&Value::Null)),
        "links": links, "related": related, "unlinked": unlinked, "nodes": nodes}),
    )
}

pub(crate) fn compare(
    db: &mut impl GenericClient,
    name: &str,
    baseline: Option<&str>,
    current: Option<&str>,
    after: &str,
    kind: &str,
) -> Result<Value, AuthError> {
    let source = source(db, name)?;
    let revisions: Vec<Value> = db
        .query(
            "SELECT id::text, revision_label, coverage,
            to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
         FROM catalog_revisions WHERE source = $1 ORDER BY created_at DESC, id DESC",
            &[&name],
        )?
        .into_iter()
        .map(|row| {
            json!({"id": row.get::<_, &str>(0), "revision_label": row.get::<_, &str>(1),
        "coverage": row.get::<_, &str>(2), "created_at": row.get::<_, &str>(3)})
        })
        .collect();
    let current = current.or_else(|| source["active_revision"].as_str());
    let newer = revision_info(db, name, current)?;
    let mut selected_baseline = baseline.map(str::to_owned);
    if selected_baseline.is_none() {
        if let Some(newer) = &newer {
            selected_baseline = revisions
                .iter()
                .find(|revision| {
                    (revision["created_at"].as_str(), revision["id"].as_str())
                        < (newer["created_at"].as_str(), newer["id"].as_str())
                })
                .and_then(|revision| revision["id"].as_str().map(str::to_owned));
        }
    }
    let older = revision_info(db, name, selected_baseline.as_deref())?;
    let mut result = json!({"revisions": revisions, "older": older, "newer": newer});
    let (Some(older), Some(newer)) = (
        result["older"].clone().as_object().cloned(),
        result["newer"].clone().as_object().cloned(),
    ) else {
        return Ok(result);
    };
    if (older["created_at"].as_str(), older["id"].as_str())
        >= (newer["created_at"].as_str(), newer["id"].as_str())
    {
        result["error"] = Value::from("Выберите две разные редакции в порядке их загрузки.");
        return Ok(result);
    }
    db.batch_execute("SET LOCAL statement_timeout = '45s'")?;
    let old_id = older["id"].as_str().unwrap_or("");
    let new_id = newer["id"].as_str().unwrap_or("");
    let delta = "
        WITH old AS (SELECT external_id, sha256 FROM catalog_records WHERE revision_id = $1::text::uuid),
             new AS (SELECT external_id, sha256 FROM catalog_records WHERE revision_id = $2::text::uuid),
             changes AS (
                SELECT external_id, CASE WHEN old.sha256 IS NULL THEN 'added'
                    WHEN new.sha256 IS NULL THEN 'absent' ELSE 'changed' END AS status
                FROM old FULL OUTER JOIN new USING (external_id)
                WHERE old.sha256 IS DISTINCT FROM new.sha256
             )";
    let counts = db.query(
        &format!("{delta} SELECT status, count(*) FROM changes GROUP BY status"),
        &[&old_id, &new_id],
    )?;
    let mut count_map = Map::new();
    for row in counts {
        count_map.insert(
            row.get::<_, &str>(0).to_owned(),
            Value::from(row.get::<_, i64>(1)),
        );
    }
    let limit: i64 = 40;
    let query_limit = limit + 1;
    let rows = db.query(&format!("{delta}, selected AS (
            SELECT * FROM changes WHERE external_id > $3 AND ($4 = '' OR status = $4)
            ORDER BY external_id LIMIT $5::bigint
        )
        SELECT s.external_id, s.status, o.normalized AS before, n.normalized AS after
        FROM selected s
        LEFT JOIN catalog_records o ON o.revision_id = $1::text::uuid AND o.external_id = s.external_id
        LEFT JOIN catalog_records n ON n.revision_id = $2::text::uuid AND n.external_id = s.external_id
        ORDER BY s.external_id"), &[&old_id, &new_id, &after, &kind, &query_limit])?;
    let mut changes = Vec::new();
    for row in rows.iter().take(limit as usize) {
        let before: Option<Value> = row.get(2);
        let after_value: Option<Value> = row.get(3);
        let normalized = after_value
            .as_ref()
            .or(before.as_ref())
            .cloned()
            .unwrap_or(Value::Null);
        let status = row.get::<_, &str>(1);
        let mut edits = Vec::new();
        if status == "changed" {
            let before_fields = metadata(
                db,
                name,
                before.as_ref().unwrap_or(&Value::Null),
                &["repair", "severity", "vector"],
            )?;
            let after_fields = metadata(
                db,
                name,
                after_value.as_ref().unwrap_or(&Value::Null),
                &["repair", "severity", "vector"],
            )?;
            let labels: Value = serde_json::from_str(FIELDS).map_err(|_| AuthError::Unavailable)?;
            for key in ["repair", "severity", "vector"] {
                if before_fields.get(key) != after_fields.get(key) {
                    edits.push(labels[key].clone());
                }
            }
        }
        changes.push(
            json!({"external_id": row.get::<_, &str>(0), "status": status,
            "before": before, "after": after_value, "title": title(&normalized), "edits": edits}),
        );
    }
    result["counts"] = Value::Object(count_map);
    result["changes"] = Value::from(changes);
    result["next_after"] = if rows.len() > limit as usize {
        rows.get(limit as usize - 1)
            .map(|row| Value::from(row.get::<_, &str>(0)))
            .unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    Ok(result)
}
