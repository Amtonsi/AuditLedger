use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::IpAddr,
};

use chrono::{DateTime, FixedOffset, SecondsFormat, Utc};
use icu_casemap::CaseMapper;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value, json};

use crate::auth::AuthError;

pub(crate) const MAX_REPORT: usize = 240 * 1024;
pub(crate) const RULESET: &str = "1";
const UNKNOWN_VALUES: [&str; 7] = [
    "n/a",
    "unknown",
    "unspecified",
    "not applicable",
    "*",
    "-",
    "?",
];

fn invalid() -> AuthError {
    AuthError::InvalidInput("JSON не соответствует формату инвентаризации AuditLedger.".into())
}

#[derive(Serialize)]
pub(crate) struct StrictJson(pub(crate) Value);

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct JsonVisitor;
        impl<'de> Visitor<'de> for JsonVisitor {
            type Value = StrictJson;
            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a JSON value without duplicate keys")
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictJson(json!(value)))
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictJson(json!(value)))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictJson(json!(value)))
            }
            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(value)
                    .map(|n| StrictJson(Value::Number(n)))
                    .ok_or_else(|| E::custom("non-finite number"))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictJson(json!(value)))
            }
            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(StrictJson(json!(value)))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Null))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictJson(Value::Null))
            }
            fn visit_some<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                Deserialize::deserialize(deserializer)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element::<StrictJson>()? {
                    values.push(value.0);
                }
                Ok(StrictJson(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(de::Error::custom("duplicate JSON key"));
                    }
                    values.insert(key, map.next_value::<StrictJson>()?.0);
                }
                Ok(StrictJson(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(JsonVisitor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Origin {
    Upstream,
    Distribution,
    Unknown,
}
impl Default for Origin {
    fn default() -> Self {
        Self::Unknown
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Method {
    LocalSnapshot,
    AuthenticatedExport,
    ManualInventory,
    Synthetic,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Completeness {
    Complete,
    Partial,
    Failed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum VersionType {
    Exact,
    Semver,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Affected,
    Unaffected,
}
impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Affected => "affected",
            Self::Unaffected => "unaffected",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Product {
    vendor: String,
    product: String,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    distribution: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    origin: Origin,
    #[serde(default)]
    package_name: Option<String>,
    #[serde(default)]
    package_collection: Option<String>,
    #[serde(default)]
    components: BTreeMap<String, bool>,
    #[serde(default)]
    settings: BTreeMap<String, bool>,
    #[serde(default)]
    patches: BTreeMap<String, bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Condition {
    fact: String,
    key: String,
    expected: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalRule {
    vendor: String,
    product: String,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    distribution: Option<String>,
    origin: Origin,
    advisory: String,
    version: String,
    version_type: VersionType,
    #[serde(default)]
    less_than: Option<String>,
    #[serde(default)]
    less_than_or_equal: Option<String>,
    status: Status,
    #[serde(default)]
    conditions: Vec<Condition>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Check {
    reference: String,
    product: Product,
    #[serde(default)]
    rule: Option<LocalRule>,
}

fn serialize_time<S: Serializer>(
    value: &DateTime<FixedOffset>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&value.to_rfc3339_opts(SecondsFormat::AutoSi, true))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Inventory {
    schema_version: u8,
    pub(crate) asset: String,
    #[serde(serialize_with = "serialize_time")]
    captured_at: DateTime<FixedOffset>,
    method: Method,
    completeness: Completeness,
    #[serde(default)]
    collection_detail: Option<String>,
    checks: Vec<Check>,
}

fn text(value: &mut String) -> Result<(), AuthError> {
    *value = value.trim().to_owned();
    if value.chars().count() > 160 || value.chars().any(|c| c <= '\u{001f}' || c == '\u{007f}') {
        return Err(invalid());
    }
    Ok(())
}
fn optional_text(value: &mut Option<String>) -> Result<(), AuthError> {
    if let Some(value) = value {
        text(value)?;
    }
    Ok(())
}
fn fact_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 160
        && value.bytes().enumerate().all(|(index, b)| {
            b.is_ascii_alphanumeric() || index > 0 && matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
        })
}
fn facts(values: &BTreeMap<String, bool>) -> bool {
    values.len() <= 40 && values.keys().all(|key| fact_key(key))
}
fn digits(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
}
fn reference(value: &str) -> bool {
    if let Some(value) = value.strip_prefix("CVE-") {
        return value
            .split_once('-')
            .is_some_and(|(year, serial)| digits(year, 4, 4) && digits(serial, 4, 19));
    }
    if let Some(value) = value.strip_prefix("BDU:") {
        return value
            .split_once('-')
            .is_some_and(|(year, serial)| digits(year, 4, 4) && digits(serial, 1, 12));
    }
    if let Some(value) = value.strip_prefix("BDA:") {
        if value
            .split_once('-')
            .is_some_and(|(year, serial)| digits(year, 4, 4) && digits(serial, 1, 12))
        {
            return true;
        }
        let prefix = value.bytes().take_while(u8::is_ascii_uppercase).count();
        return (1..=10).contains(&prefix) && digits(&value[prefix..], 3, 12);
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Identifier {
    Numeric(String),
    Text(String),
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct Semver {
    numbers: [String; 3],
    pre: Vec<Identifier>,
}
fn numeric(value: &str) -> bool {
    digits(value, 1, 160) && (value == "0" || !value.starts_with('0'))
}
fn numeric_cmp(left: &str, right: &str) -> Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}
fn semver(value: &str) -> Option<Semver> {
    if value.len() > 160 || !value.is_ascii() {
        return None;
    }
    let (without_build, build) = value
        .split_once('+')
        .map_or((value, None), |(a, b)| (a, Some(b)));
    if build.is_some_and(|part| {
        part.is_empty()
            || part.split('.').any(|id| {
                id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    }) {
        return None;
    }
    let (core, pre) = without_build
        .split_once('-')
        .map_or((without_build, None), |(a, b)| (a, Some(b)));
    let parts = core.split('.').collect::<Vec<_>>();
    if parts.len() != 3 || !parts.iter().all(|part| numeric(part)) {
        return None;
    }
    let mut identifiers = Vec::new();
    if let Some(pre) = pre {
        for part in pre.split('.') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            identifiers.push(if part.bytes().all(|b| b.is_ascii_digit()) {
                if !numeric(part) {
                    return None;
                }
                Identifier::Numeric(part.to_owned())
            } else {
                Identifier::Text(part.to_owned())
            });
        }
    }
    Some(Semver {
        numbers: [parts[0].into(), parts[1].into(), parts[2].into()],
        pre: identifiers,
    })
}
impl Ord for Semver {
    fn cmp(&self, other: &Self) -> Ordering {
        for (left, right) in self.numbers.iter().zip(&other.numbers) {
            let ordering = numeric_cmp(left, right);
            if ordering != Ordering::Equal {
                return ordering;
            }
        }
        match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            (true, true) => return Ordering::Equal,
            _ => {}
        }
        for (left, right) in self.pre.iter().zip(&other.pre) {
            let ordering = match (left, right) {
                (Identifier::Numeric(a), Identifier::Numeric(b)) => numeric_cmp(a, b),
                (Identifier::Numeric(_), Identifier::Text(_)) => Ordering::Less,
                (Identifier::Text(_), Identifier::Numeric(_)) => Ordering::Greater,
                (Identifier::Text(a), Identifier::Text(b)) => a.cmp(b),
            };
            if ordering != Ordering::Equal {
                return ordering;
            }
        }
        self.pre.len().cmp(&other.pre.len())
    }
}
impl PartialOrd for Semver {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
fn same(left: Option<&str>, right: Option<&str>) -> bool {
    left.zip(right)
        .is_some_and(|(a, b)| CaseMapper::new().fold_string(a) == CaseMapper::new().fold_string(b))
}
fn unknown(value: &str) -> bool {
    UNKNOWN_VALUES
        .iter()
        .any(|item| CaseMapper::new().fold_string(value) == *item)
}

impl Inventory {
    pub(crate) fn references(&self) -> Vec<String> {
        self.checks
            .iter()
            .map(|check| check.reference.clone())
            .collect()
    }

    fn validate(&mut self) -> Result<(), AuthError> {
        if self.schema_version != 1 || !(1..=48).contains(&self.checks.len()) {
            return Err(invalid());
        }
        if self.captured_at > Utc::now() + chrono::Duration::minutes(5) {
            return Err(invalid());
        }
        if self.completeness != Completeness::Complete
            && self
                .collection_detail
                .as_deref()
                .is_none_or(|v| v.trim().is_empty())
        {
            return Err(invalid());
        }
        text(&mut self.asset)?;
        self.asset = self
            .asset
            .parse::<IpAddr>()
            .map_or_else(|_| self.asset.clone(), |ip| ip.to_string());
        optional_text(&mut self.collection_detail)?;
        for check in &mut self.checks {
            if !reference(&check.reference) {
                return Err(invalid());
            }
            let product = &mut check.product;
            for value in [&mut product.vendor, &mut product.product] {
                text(value)?;
            }
            for value in [
                &mut product.platform,
                &mut product.distribution,
                &mut product.version,
                &mut product.package_name,
                &mut product.package_collection,
            ] {
                optional_text(value)?;
            }
            if !facts(&product.components) || !facts(&product.settings) || !facts(&product.patches)
            {
                return Err(invalid());
            }
            if let Some(rule) = &mut check.rule {
                for value in [
                    &mut rule.vendor,
                    &mut rule.product,
                    &mut rule.advisory,
                    &mut rule.version,
                ] {
                    text(value)?;
                }
                for value in [
                    &mut rule.platform,
                    &mut rule.distribution,
                    &mut rule.less_than,
                    &mut rule.less_than_or_equal,
                ] {
                    optional_text(value)?;
                }
                let bounds = [
                    rule.less_than.as_deref(),
                    rule.less_than_or_equal.as_deref(),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
                if rule.origin == Origin::Distribution
                    && (rule.version_type != VersionType::Exact
                        || rule.distribution.is_none()
                        || rule.platform.is_none())
                    || rule.origin == Origin::Upstream && rule.distribution.is_some()
                    || bounds.len() > 1
                    || !bounds.is_empty() && rule.version_type != VersionType::Semver
                    || rule.conditions.len() > 12
                {
                    return Err(invalid());
                }
                if rule.version_type == VersionType::Semver {
                    let start = semver(&rule.version).ok_or_else(invalid)?;
                    if let Some(bound) = bounds.first() {
                        let upper = semver(bound).ok_or_else(invalid)?;
                        if start > upper || rule.less_than.is_some() && start == upper {
                            return Err(invalid());
                        }
                    }
                }
                let mut keys = BTreeSet::new();
                for condition in &mut rule.conditions {
                    if !matches!(
                        condition.fact.as_str(),
                        "components" | "settings" | "patches"
                    ) || !fact_key(&condition.key)
                        || !keys.insert((condition.fact.clone(), condition.key.clone()))
                    {
                        return Err(invalid());
                    }
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn parse(data: &[u8]) -> Result<Inventory, AuthError> {
    if data.is_empty() || data.len() > MAX_REPORT {
        return Err(AuthError::InvalidInput(
            "Файл слишком велик или пуст.".into(),
        ));
    }
    let text = std::str::from_utf8(data)
        .map_err(|_| invalid())?
        .strip_prefix('\u{feff}')
        .unwrap_or(std::str::from_utf8(data).map_err(|_| invalid())?);
    let StrictJson(value) = serde_json::from_str::<StrictJson>(text).map_err(|_| invalid())?;
    let mut inventory: Inventory = serde_json::from_value(value).map_err(|_| invalid())?;
    inventory.validate()?;
    Ok(inventory)
}

pub(crate) fn validate_source(
    source: &crate::node_sources::Source,
    inventory: &mut Inventory,
) -> Result<(), AuthError> {
    if inventory.asset != source.asset || inventory.method == Method::Synthetic {
        return Err(AuthError::InvalidInput(
            "Инвентаризация не соответствует настроенному узлу.".into(),
        ));
    }
    if inventory
        .checks
        .iter()
        .filter_map(|check| check.product.platform.as_deref())
        .any(|platform| {
            matches!(
                CaseMapper::new().fold_string(platform).as_ref(),
                "windows" | "linux"
            ) && !CaseMapper::new()
                .fold_string(platform)
                .eq_ignore_ascii_case(&source.platform)
        })
    {
        return Err(AuthError::InvalidInput(
            "Платформа в инвентаризации не соответствует источнику.".into(),
        ));
    }
    inventory.method = Method::AuthenticatedExport;
    Ok(())
}

fn match_semver(version: &str, start: &str, upper: Option<&str>, inclusive: bool) -> Option<bool> {
    let (actual, minimum) = (semver(version)?, semver(start)?);
    let maximum = match upper {
        Some("*") => None,
        Some(value) => Some(semver(value)?),
        None => None,
    };
    if upper.is_none() {
        return Some(actual == minimum);
    }
    Some(
        actual >= minimum
            && maximum
                .as_ref()
                .is_none_or(|max| actual < *max || inclusive && actual == *max),
    )
}

fn local_result(product: &Product, rule: &LocalRule) -> (&'static str, &'static str, Value) {
    let mut comparison = serde_json::to_value(rule).unwrap_or_else(|_| json!({}));
    comparison
        .as_object_mut()
        .expect("serialized rule")
        .remove("conditions");
    let mut evidence =
        json!({"advisory": rule.advisory, "comparison": comparison, "conditions": []});
    if !(same(Some(&product.vendor), Some(&rule.vendor))
        && same(Some(&product.product), Some(&rule.product))
        && product.origin == rule.origin
        && rule
            .platform
            .as_deref()
            .is_none_or(|value| same(product.platform.as_deref(), Some(value)))
        && rule
            .distribution
            .as_deref()
            .is_none_or(|value| same(product.distribution.as_deref(), Some(value))))
    {
        return ("unknown", "rule_identity", evidence);
    }
    let Some(version) = product.version.as_deref().filter(|value| !unknown(value)) else {
        return ("unknown", "missing_version", evidence);
    };
    let matched = if rule.version_type == VersionType::Exact {
        Some(version == rule.version)
    } else {
        match_semver(
            version,
            &rule.version,
            rule.less_than
                .as_deref()
                .or(rule.less_than_or_equal.as_deref()),
            rule.less_than_or_equal.is_some(),
        )
    };
    if matched != Some(true) {
        return (
            "unknown",
            if matched == Some(false) {
                "version_outside_rule"
            } else {
                "unsupported_version"
            },
            evidence,
        );
    }
    let conditions = evidence["conditions"]
        .as_array_mut()
        .expect("conditions array");
    for condition in &rule.conditions {
        let facts = match condition.fact.as_str() {
            "components" => &product.components,
            "settings" => &product.settings,
            _ => &product.patches,
        };
        conditions.push(
            json!({"fact": condition.fact, "key": condition.key, "expected": condition.expected,
            "actual": facts.get(&condition.key)}),
        );
    }
    if rule.status == Status::Affected
        && conditions
            .iter()
            .any(|row| !row["actual"].is_null() && row["actual"] != row["expected"])
    {
        return ("unaffected", "condition_false", evidence);
    }
    if conditions.iter().any(|row| row["actual"].is_null()) {
        return ("unknown", "condition_missing", evidence);
    }
    if conditions
        .iter()
        .any(|row| row["actual"] != row["expected"])
    {
        return ("unknown", "condition_false", evidence);
    }
    (rule.status.as_str(), "local_match", evidence)
}

fn version_status(actual: &str, row: &Value) -> Option<Value> {
    let start = row.get("version")?.as_str()?;
    let upper = row
        .get("lessThan")
        .and_then(Value::as_str)
        .or_else(|| row.get("lessThanOrEqual").and_then(Value::as_str));
    if upper.is_none() {
        return Some(if actual == start {
            row.get("status").cloned().unwrap_or(Value::Null)
        } else {
            json!(false)
        });
    }
    if row.get("versionType").and_then(Value::as_str) != Some("semver") {
        return None;
    }
    let inclusive = row.get("lessThanOrEqual").and_then(Value::as_str).is_some();
    match match_semver(actual, start, upper, inclusive) {
        None => return None,
        Some(false) => return Some(json!(false)),
        Some(true) => {}
    }
    let actual_version = semver(actual)?;
    let mut changes: Vec<(Semver, Value)> = Vec::new();
    for change in row
        .get("changes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let at = change.get("at")?.as_str()?;
        if match_semver(at, start, upper, inclusive) != Some(true) {
            return None;
        }
        changes.push((
            semver(at)?,
            change.get("status").cloned().unwrap_or(Value::Null),
        ));
    }
    let mut unique = BTreeSet::new();
    if changes.iter().any(|(at, _)| !unique.insert(at.clone())) {
        return None;
    }
    Some(
        changes
            .into_iter()
            .filter(|(at, _)| *at <= actual_version)
            .max_by(|(a, _), (b, _)| a.cmp(b))
            .map_or_else(
                || row.get("status").cloned().unwrap_or(Value::Null),
                |(_, status)| status,
            ),
    )
}

fn nonempty(value: Option<&Value>) -> bool {
    value.is_some_and(|value| match value {
        Value::Null => false,
        Value::Array(rows) => !rows.is_empty(),
        Value::String(text) => !text.is_empty(),
        _ => true,
    })
}

fn product_status(product: &Product, affected: &Value) -> (String, &'static str, Value) {
    let platforms = affected
        .get("platforms")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !platforms.is_empty()
        && !platforms
            .iter()
            .filter_map(Value::as_str)
            .any(|name| same(product.platform.as_deref(), Some(name)))
    {
        return (
            "unknown".into(),
            if product.platform.is_none() {
                "platform_unspecified"
            } else {
                "platform_outside_rule"
            },
            json!({}),
        );
    }
    for (field, fact) in [
        ("packageName", product.package_name.as_deref()),
        ("collectionURL", product.package_collection.as_deref()),
    ] {
        if affected
            .get(field)
            .and_then(Value::as_str)
            .is_some_and(|expected| Some(expected) != fact)
        {
            return ("unknown".into(), "package_identity", json!({}));
        }
    }
    if ["modules", "programFiles", "programRoutines"]
        .iter()
        .any(|field| nonempty(affected.get(*field)))
    {
        return ("unknown".into(), "catalog_conditions", json!({}));
    }
    let rows = affected
        .get("versions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let matches = rows
        .iter()
        .map(|row| {
            (
                version_status(product.version.as_deref().unwrap_or(""), row),
                row,
            )
        })
        .collect::<Vec<_>>();
    let states = matches
        .iter()
        .filter_map(|(status, _)| status.as_ref().and_then(Value::as_str))
        .collect::<BTreeSet<_>>();
    if matches.iter().any(|(status, _)| status.is_none()) || states.len() > 1 {
        return ("unknown".into(), "unsupported_version", json!({}));
    }
    if let Some(status) = states.iter().next() {
        return (
            (*status).into(),
            "catalog_match",
            json!({"versions": matches.iter().filter_map(|(status, row)|
            (status.as_ref().is_some_and(|status| *status != json!(false))).then_some((*row).clone())).collect::<Vec<_>>()}),
        );
    }
    let default = affected
        .get("defaultStatus")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    (
        default.into(),
        "catalog_default",
        json!({"default_status": default, "version_entries_checked": rows.len()}),
    )
}

fn catalog_result(product: &Product, record: &Value) -> (String, &'static str, Value) {
    if product.origin != Origin::Upstream {
        return ("unknown".into(), "package_advisory", json!({}));
    }
    let Some(version) = product.version.as_deref().filter(|value| !unknown(value)) else {
        return ("unknown".into(), "missing_version", json!({}));
    };
    let _ = version;
    let normalized = record.get("normalized").unwrap_or(&Value::Null);
    if normalized.get("state").and_then(Value::as_str) != Some("PUBLISHED") {
        return ("unknown".into(), "record_unavailable", json!({}));
    }
    let candidates = normalized
        .get("containers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|container| container.get("origin").and_then(Value::as_str) == Some("cna"))
        .flat_map(|container| {
            container
                .get("data")
                .and_then(|data| data.get("affected"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter(|item| {
            !unknown(&product.vendor)
                && !unknown(&product.product)
                && same(
                    Some(&product.vendor),
                    item.get("vendor").and_then(Value::as_str),
                )
                && same(
                    Some(&product.product),
                    item.get("product").and_then(Value::as_str),
                )
        })
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return ("unknown".into(), "product_identity", json!({}));
    }
    let evaluated = candidates
        .into_iter()
        .map(|item| product_status(product, item))
        .collect::<Vec<_>>();
    for (status, reason, evidence) in &evaluated {
        if status == "affected"
            && evaluated.iter().all(|(other, other_reason, _)| {
                other == "affected" || *other_reason == "platform_outside_rule"
            })
        {
            return (status.clone(), reason, evidence.clone());
        }
    }
    if evaluated.len() == 1 {
        return evaluated.into_iter().next().expect("one result");
    }
    if evaluated
        .iter()
        .all(|(status, _, _)| status == "unaffected")
    {
        return (
            "unaffected".into(),
            "catalog_match",
            json!({"alternatives": evaluated.into_iter().map(|(_, _, evidence)| evidence).collect::<Vec<_>>()}),
        );
    }
    ("unknown".into(), "catalog_ambiguous", json!({}))
}

pub(crate) fn evaluate(inventory: &Inventory, records: &BTreeMap<String, Value>) -> Vec<Value> {
    inventory.checks.iter().map(|check| {
        let record = records.get(&check.reference);
        let (status, reason, evidence) = if inventory.completeness == Completeness::Failed {
            ("unknown".into(), "collection_failed", json!({}))
        } else if let Some(rule) = &check.rule {
            let (status, reason, evidence) = local_result(&check.product, rule);
            (status.into(), reason, evidence)
        } else if record.is_none() {
            ("unknown".into(), "record_missing", json!({}))
        } else if !check.reference.starts_with("CVE-") {
            ("unknown".into(), "local_rule_required", json!({}))
        } else {
            catalog_result(&check.product, record.expect("record present"))
        };
        let catalog = record.map(|record| json!({"revision": record.get("revision"), "revision_label": record.get("revision_label"),
            "coverage": record.get("coverage"), "sha256": record.get("sha256")}));
        json!({"reference": check.reference, "engine": if check.rule.is_some() { "local" } else { "catalog" },
            "catalog": catalog, "status": status, "reason": reason, "evidence": evidence})
    }).collect()
}

pub(crate) fn demo(scenario: &str) -> Result<Value, AuthError> {
    let mut product = json!({"vendor":"Example Labs", "product":"ExampleServer", "platform":"linux", "origin":"upstream",
        "version":"2.4.4", "components":{"sample_feature":true}, "patches":{"EX-2026-001":false}});
    if scenario == "patched" {
        product["patches"]["EX-2026-001"] = json!(true);
    }
    if scenario == "incomplete" {
        product["patches"] = json!({});
    }
    let input = json!({"schema_version":1, "asset":"Учебный узел", "captured_at":"2025-01-01T12:00:00Z", "method":"synthetic",
        "completeness":if scenario == "incomplete" { "partial" } else { "complete" },
        "collection_detail":if scenario == "incomplete" { json!("Состояние исправления неизвестно") } else { Value::Null },
        "checks":[{"reference":"CVE-2099-0001", "product":product, "rule":{
            "vendor":"Example Labs", "product":"ExampleServer", "platform":"linux", "origin":"upstream",
            "advisory":"EX-2026-001 · учебное уведомление", "version":"2.4.0", "less_than_or_equal":"2.4.6",
            "version_type":"semver", "status":"affected", "conditions":[
                {"fact":"components", "key":"sample_feature", "expected":true},
                {"fact":"patches", "key":"EX-2026-001", "expected":false}]}}]});
    let inventory = parse(&serde_json::to_vec(&input).map_err(|_| AuthError::Unavailable)?)?;
    Ok(
        json!({"asset":inventory.asset, "ruleset":RULESET, "inventory":inventory, "results":evaluate(&inventory, &BTreeMap::new())}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sample() -> Value {
        json!({
            "schema_version": 1,
            "asset": "Учебный узел",
            "captured_at": "2025-01-01T12:00:00Z",
            "method": "synthetic",
            "completeness": "complete",
            "checks": [{
                "reference": "CVE-2099-0001",
                "product": {
                    "vendor": "Example Labs", "product": "ExampleServer", "platform": "linux",
                    "origin": "upstream", "version": "2.4.4",
                    "components": {"sample_feature": true}, "patches": {"EX-2026-001": false}
                },
                "rule": {
                    "vendor": "Example Labs", "product": "ExampleServer", "platform": "linux",
                    "origin": "upstream", "advisory": "EX-2026-001 · учебное уведомление",
                    "version": "2.4.0", "less_than_or_equal": "2.4.6", "version_type": "semver",
                    "status": "affected", "conditions": [
                        {"fact": "components", "key": "sample_feature", "expected": true},
                        {"fact": "patches", "key": "EX-2026-001", "expected": false}
                    ]
                }
            }]
        })
    }

    fn catalog_record(versions: Value) -> Value {
        json!({
            "external_id": "CVE-2099-0001", "revision": "test-revision", "revision_label": "selection-1",
            "coverage": "selection", "sha256": "test-hash",
            "normalized": {"state": "PUBLISHED", "containers": [{"origin": "cna", "data": {"affected": [{
                "vendor": "Example Labs", "product": "ExampleServer", "platforms": ["windows"],
                "defaultStatus": "unaffected", "versions": versions
            }]}}]}
        })
    }

    #[test]
    fn local_rules_preserve_conditions_and_semver_bounds() {
        for (patch, completeness, detail, expected) in [
            (json!(false), "complete", Value::Null, "affected"),
            (json!(true), "complete", Value::Null, "unaffected"),
            (
                Value::Null,
                "partial",
                json!("Состояние исправления неизвестно"),
                "unknown",
            ),
        ] {
            let mut input = sample();
            input["completeness"] = json!(completeness);
            input["collection_detail"] = detail;
            if patch.is_null() {
                input["checks"][0]["product"]["patches"]
                    .as_object_mut()
                    .unwrap()
                    .clear();
            } else {
                input["checks"][0]["product"]["patches"]["EX-2026-001"] = patch;
            }
            let inventory = parse(&serde_json::to_vec(&input).unwrap()).unwrap();
            let result = evaluate(&inventory, &BTreeMap::new()).pop().unwrap();
            assert_eq!(result["status"], expected);
        }
        for (version, expected, reason) in [
            ("2.4.6", "affected", "local_match"),
            ("2.4.7", "unknown", "version_outside_rule"),
        ] {
            let mut input = sample();
            input["checks"][0]["product"]["version"] = json!(version);
            let result = evaluate(
                &parse(&serde_json::to_vec(&input).unwrap()).unwrap(),
                &BTreeMap::new(),
            )
            .pop()
            .unwrap();
            assert_eq!(result["status"], expected);
            assert_eq!(result["reason"], reason);
        }
    }

    #[test]
    fn cna_semver_changes_and_provenance_match_python() {
        let versions = json!([{
            "version": "2.4.0-alpha", "lessThan": "2.4.7", "versionType": "semver", "status": "affected",
            "changes": [{"at": "2.4.5-rc.2", "status": "unaffected"}, {"at": "2.4.5-rc.10", "status": "affected"}]
        }]);
        for (actual, expected) in [
            ("2.4.5-rc.1", "affected"),
            ("2.4.5-rc.2", "unaffected"),
            ("2.4.5-rc.10+build53", "affected"),
            ("2.4.7", "unaffected"),
        ] {
            let mut input = sample();
            input["checks"][0]["rule"] = Value::Null;
            input["checks"][0]["product"]["platform"] = json!("Windows");
            input["checks"][0]["product"]["version"] = json!(actual);
            let inventory = parse(&serde_json::to_vec(&input).unwrap()).unwrap();
            let records =
                BTreeMap::from([("CVE-2099-0001".to_owned(), catalog_record(versions.clone()))]);
            let result = evaluate(&inventory, &records).pop().unwrap();
            assert_eq!(result["status"], expected, "{actual}");
            assert_eq!(result["catalog"]["revision"], "test-revision");
        }
    }

    #[test]
    fn strict_input_rejects_duplicate_json_and_non_boolean_facts() {
        let encoded = [0xef, 0xbb, 0xbf]
            .into_iter()
            .chain(serde_json::to_vec(&sample()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(parse(&encoded).unwrap().asset, "Учебный узел");
        assert!(parse(br#"{"checks":[],"checks":[]}"#).is_err());
        let mut input = sample();
        input["checks"][0]["product"]["components"]["sample_feature"] = json!("false");
        assert!(parse(&serde_json::to_vec(&input).unwrap()).is_err());
        input = sample();
        input["checks"][0]["reference"] = json!("not-a-reference");
        assert!(parse(&serde_json::to_vec(&input).unwrap()).is_err());
        input = sample();
        input["checks"][0]["rule"]["conditions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"fact":"components","key":"sample_feature","expected":false}));
        assert!(parse(&serde_json::to_vec(&input).unwrap()).is_err());
    }
}
