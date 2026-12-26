use std::{
    cell::RefCell,
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

use fancy_regex::Regex;
use serde_json::{Value, json};

use crate::{
    auth::AuthError,
    oval::{self, XmlNode},
};

const DEF: &str = oval::DEFINITIONS_NS;
const SC: &str = oval::CHARACTERISTICS_NS;
const ALT_DEF: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5#altx";
pub(crate) const ALT_FACTS: &[&str] = &[
    "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#alxt",
    "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#altx",
];
const WIN_DEF: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5#windows";
const WIN_FACTS: &str = "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#windows";
const IND_DEF: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent";
const IND_FACTS: &str = "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#independent";
const XSI_NIL: &str = "{http://www.w3.org/2001/XMLSchema-instance}nil";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    True,
    False,
    Unknown,
    Error,
    NotEvaluated,
    NotApplicable,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::True => "true",
            Self::False => "false",
            Self::Unknown => "unknown",
            Self::Error => "error",
            Self::NotEvaluated => "not evaluated",
            Self::NotApplicable => "not applicable",
        }
    }
}

pub(crate) fn join_outcomes(values: &[Outcome], operator: &str) -> Outcome {
    if !matches!(operator, "AND" | "OR" | "ONE" | "XOR") || values.is_empty() {
        return Outcome::NotEvaluated;
    }
    let applicable = values
        .iter()
        .copied()
        .filter(|value| *value != Outcome::NotApplicable)
        .collect::<Vec<_>>();
    if applicable.is_empty() {
        return Outcome::NotApplicable;
    }
    if operator == "AND" && applicable.contains(&Outcome::False) {
        return Outcome::False;
    }
    if operator == "OR" && applicable.contains(&Outcome::True) {
        return Outcome::True;
    }
    let truths = applicable
        .iter()
        .filter(|value| **value == Outcome::True)
        .count();
    if operator == "ONE" && truths > 1 {
        return Outcome::False;
    }
    for result in [Outcome::Error, Outcome::Unknown, Outcome::NotEvaluated] {
        if applicable.contains(&result) {
            return result;
        }
    }
    if operator == "AND" || operator == "ONE" && truths == 1 || operator == "XOR" && truths % 2 == 1
    {
        Outcome::True
    } else {
        Outcome::False
    }
}

pub(crate) fn aggregate(values: &[Outcome], check: &str) -> Outcome {
    match check {
        "all" => join_outcomes(values, "AND"),
        "at least one" => join_outcomes(values, "OR"),
        "only one" => join_outcomes(values, "ONE"),
        "none satisfy" => negate(join_outcomes(values, "OR"), "true"),
        _ => Outcome::NotEvaluated,
    }
}

// OVAL ExistenceEnumeration. Some counts already settle the question
// even when other candidates returned an error or were not collected.
fn existence_result(
    check: &str, existing: usize, absent: usize, errors: usize, uncollected: usize,
) -> Outcome {
    match check {
        "all_exist" if absent > 0 => Outcome::False,
        "none_exist" if existing > 0 => Outcome::False,
        "only_one_exists" if existing > 1 => Outcome::False,
        "at_least_one_exists" | "any_exist" if existing > 0 => Outcome::True,
        "any_exist" if errors == 0 => Outcome::True,
        _ if errors > 0 => Outcome::Error,
        _ if uncollected > 0 => Outcome::Unknown,
        "none_exist" => Outcome::True,
        _ if existing > 0 => Outcome::True,
        _ => Outcome::False,
    }
}

fn negate(result: Outcome, flag: &str) -> Outcome {
    match flag {
        "true" | "1" => match result {
            Outcome::True => Outcome::False,
            Outcome::False => Outcome::True,
            other => other,
        },
        "false" | "0" => result,
        _ => Outcome::NotEvaluated,
    }
}

fn normalized_int(value: &str) -> Option<(i8, String)> {
    let value = value.trim();
    let (sign, digits) = match value.as_bytes().first() {
        Some(b'-') => (-1, &value[1..]),
        Some(b'+') => (1, &value[1..]),
        Some(_) => (1, value),
        None => return None,
    };
    if digits.is_empty() || digits.len() > 128 || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        Some((0, "0".into()))
    } else {
        Some((sign, digits.into()))
    }
}

fn compare_int(first: &str, second: &str) -> Option<Ordering> {
    let (first_sign, first_digits) = normalized_int(first)?;
    let (second_sign, second_digits) = normalized_int(second)?;
    Some(match first_sign.cmp(&second_sign) {
        Ordering::Equal if first_sign == 0 => Ordering::Equal,
        Ordering::Equal => {
            let ordering = first_digits
                .len()
                .cmp(&second_digits.len())
                .then_with(|| first_digits.cmp(&second_digits));
            if first_sign < 0 {
                ordering.reverse()
            } else {
                ordering
            }
        }
        other => other,
    })
}

fn version_parts(value: &str) -> Option<Vec<String>> {
    let bytes = value.trim().as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return None;
    }
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index].is_ascii_digit() {
            if index - start >= 128 {
                return None;
            }
            index += 1;
            continue;
        }
        if index == start
            || index + 1 == bytes.len()
            || !bytes[index + 1].is_ascii_digit()
            || parts.len() >= 31
        {
            return None;
        }
        parts.push(
            value.trim()[start..index]
                .trim_start_matches('0')
                .to_owned(),
        );
        index += 1;
        start = index;
    }
    parts.push(
        value.trim()[start..index]
            .trim_start_matches('0')
            .to_owned(),
    );
    for part in &mut parts {
        if part.is_empty() {
            part.push('0');
        }
    }
    Some(parts)
}

fn compare_versions(first: &str, second: &str) -> Option<Ordering> {
    let mut first = version_parts(first)?;
    let mut second = version_parts(second)?;
    let length = first.len().max(second.len());
    first.resize(length, "0".into());
    second.resize(length, "0".into());
    for (first, second) in first.iter().zip(&second) {
        let ordering = first
            .len()
            .cmp(&second.len())
            .then_with(|| first.cmp(second));
        if ordering != Ordering::Equal {
            return Some(ordering);
        }
    }
    Some(Ordering::Equal)
}

// One compiled filter per evaluation. Never retain observed inventory values
// or keep expressions alive between snapshots. A rejected pattern also
// replaces the previous entry, so a parse failure cannot reuse another rule.
#[derive(Default)]
struct LastPattern(RefCell<Option<(String, Option<Regex>)>>);

impl LastPattern {
    fn compare(&self, expected: &str, observed: &str) -> Outcome {
        if expected.len() > 2048 || observed.len() > 4096 {
            return Outcome::NotEvaluated;
        }
        let mut last = self.0.borrow_mut();
        if last.as_ref().map(|(source, _)| source.as_str()) != Some(expected) {
            *last = Some((expected.to_owned(), Regex::new(expected).ok()));
        }
        match last.as_ref().and_then(|(_, regex)| regex.as_ref()?.is_match(observed).ok()) {
            Some(true) => Outcome::True,
            Some(false) => Outcome::False,
            None => Outcome::NotEvaluated,
        }
    }
}

fn compare_scalar(
    expected: &str,
    observed: &str,
    datatype: &str,
    operation: &str,
    patterns: Option<&LastPattern>,
) -> Outcome {
    if operation == "pattern match" && datatype == "string" {
        return patterns.map_or(Outcome::NotEvaluated, |cache| cache.compare(expected, observed));
    }
    let ordering = match datatype {
        "int" => compare_int(observed, expected),
        "version" => compare_versions(observed, expected),
        "boolean" => {
            let parse = |value: &str| match value.trim() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            };
            match (parse(expected), parse(observed)) {
                (Some(expected), Some(observed)) => Some(observed.cmp(&expected)),
                _ => None,
            }
        }
        "string" => Some(Ordering::Equal),
        _ => return Outcome::NotEvaluated,
    };
    if datatype != "string" && ordering.is_none() {
        return Outcome::Unknown;
    }
    if matches!(
        operation,
        "case insensitive equals" | "case insensitive not equal"
    ) && datatype == "string"
    {
        let mapper = icu_casemap::CaseMapper::new();
        let equal = mapper.fold_string(observed) == mapper.fold_string(expected);
        return if equal == (operation == "case insensitive equals") {
            Outcome::True
        } else {
            Outcome::False
        };
    }
    if matches!(operation, "equals" | "not equal") {
        let equal = match datatype {
            "string" => observed == expected,
            _ => ordering == Some(Ordering::Equal),
        };
        return if equal == (operation == "equals") {
            Outcome::True
        } else {
            Outcome::False
        };
    }
    match (operation, ordering) {
        ("greater than", Some(Ordering::Greater))
        | ("greater than or equal", Some(Ordering::Greater | Ordering::Equal))
        | ("less than", Some(Ordering::Less))
        | ("less than or equal", Some(Ordering::Less | Ordering::Equal))
            if matches!(datatype, "int" | "version") =>
        {
            Outcome::True
        }
        (
            "greater than" | "greater than or equal" | "less than" | "less than or equal",
            Some(_),
        ) if matches!(datatype, "int" | "version") => Outcome::False,
        _ => Outcome::NotEvaluated,
    }
}

fn indexed<'a>(
    root: &'a XmlNode,
    container: &str,
) -> Result<BTreeMap<String, &'a XmlNode>, AuthError> {
    let mut result = BTreeMap::new();
    if let Some(group) = root
        .child(DEF, container)
        .or_else(|| root.child(SC, container))
    {
        for row in &group.children {
            let id = row.attribute("id");
            if id.is_empty() {
                return Err(AuthError::InvalidInput(format!(
                    "В разделе {container} отсутствует идентификатор OVAL."
                )));
            }
            if result.insert(id.to_owned(), row).is_some() {
                return Err(AuthError::InvalidInput(format!(
                    "В разделе {container} повторяется идентификатор OVAL."
                )));
            }
        }
    }
    Ok(result)
}

fn collected<'a>(facts: &'a XmlNode) -> Result<BTreeMap<(String, String), &'a XmlNode>, AuthError> {
    let mut result = BTreeMap::new();
    if let Some(group) = facts.child(SC, "collected_objects") {
        for row in &group.children {
            let id = row.attribute("id");
            if id.is_empty() {
                return Err(AuthError::InvalidInput(
                    "В collected_objects отсутствует идентификатор OVAL.".into(),
                ));
            }
            let key = (id.to_owned(), row.attribute("variable_instance").to_owned());
            let key = (key.0, if key.1.is_empty() { "1".into() } else { key.1 });
            if result.insert(key, row).is_some() {
                return Err(AuthError::InvalidInput(
                    "В collected_objects повторяется идентификатор OVAL.".into(),
                ));
            }
        }
    }
    Ok(result)
}

fn field_datatype(field: &str) -> &'static str {
    if matches!(
        field,
        "instance"
            | "size"
            | "a_time"
            | "c_time"
            | "m_time"
            | "last_write_time"
            | "pid"
            | "ppid"
            | "creation_time"
            | "force_logoff"
            | "lockout_duration"
            | "lockout_observation_window"
            | "lockout_threshold"
            | "max_passwd_age"
            | "min_passwd_age"
            | "min_passwd_len"
            | "password_hist_len"
            | "volume_max_component_length"
            | "serial_number"
    ) {
        "int"
    } else if matches!(
        field,
        "dep_enabled" | "password_complexity" | "reversible_encryption" | "service_flag"
    ) || field.starts_with("file_") && field != "file_system"
    {
        "boolean"
    } else if matches!(field, "version" | "product_version" | "module_version") {
        "version"
    } else {
        "string"
    }
}

fn fields(namespace: &str, kind: &str) -> Option<&'static [&'static str]> {
    const PROCESS: &[&str] = &[
        "command_line",
        "pid",
        "ppid",
        "priority",
        "image_path",
        "current_dir",
    ];
    const PROCESS58: &[&str] = &[
        "command_line",
        "pid",
        "ppid",
        "priority",
        "image_path",
        "current_dir",
        "creation_time",
        "dep_enabled",
        "primary_window_text",
        "name",
    ];
    const VOLUME: &[&str] = &[
        "rootpath",
        "file_system",
        "name",
        "drive_type",
        "volume_max_component_length",
        "serial_number",
        "file_case_sensitive_search",
        "file_case_preserved_names",
        "file_unicode_on_disk",
        "file_persistent_acls",
        "file_file_compression",
        "file_volume_quotas",
        "file_supports_sparse_files",
        "file_supports_reparse_points",
        "file_supports_remote_storage",
        "file_volume_is_compressed",
        "file_supports_object_ids",
        "file_supports_encryption",
        "file_named_streams",
        "file_read_only_volume",
        "file_sequential_write_once",
        "file_supports_transactions",
        "file_supports_hard_links",
        "file_supports_extended_attributes",
        "file_supports_open_by_file_id",
        "file_supports_usn_journal",
    ];
    match (namespace, kind) {
        (ALT_DEF, "phpfile") => Some(&[
            "filepath",
            "path",
            "filename",
            "pattern",
            "instance",
            "text",
            "subexpression",
            "windows_view",
        ]),
        (ALT_DEF, "apachefile" | "nginxfile") => Some(&[
            "filepath",
            "path",
            "filename",
            "xpath",
            "value_of",
            "windows_view",
        ]),
        (ALT_DEF, "section") => Some(&["section_command", "section_config_lines", "config_line"]),
        (ALT_DEF, "terminallinesection") => Some(&[
            "section_command",
            "section_config_lines",
            "config_line",
            "access_class_in",
        ]),
        (ALT_DEF, "hostinfo") => Some(&["host_name", "domain_name"]),
        (WIN_DEF, "registry") => Some(&[
            "hive",
            "key",
            "name",
            "last_write_time",
            "type",
            "value",
            "windows_view",
        ]),
        (WIN_DEF, "appxapplication") => Some(&["name", "version"]),
        (WIN_DEF, "file") => Some(&[
            "filepath",
            "path",
            "filename",
            "owner",
            "size",
            "a_time",
            "c_time",
            "m_time",
            "ms_checksum",
            "version",
            "type",
            "development_class",
            "company",
            "internal_name",
            "language",
            "original_filename",
            "product_name",
            "product_version",
            "windows_view",
        ]),
        (WIN_DEF, "process") => Some(PROCESS),
        (WIN_DEF, "process58") => Some(PROCESS58),
        (WIN_DEF, "lockoutpolicy") => Some(&[
            "force_logoff",
            "lockout_duration",
            "lockout_observation_window",
            "lockout_threshold",
        ]),
        (WIN_DEF, "passwordpolicy") => Some(&[
            "max_passwd_age",
            "min_passwd_age",
            "min_passwd_len",
            "password_hist_len",
            "password_complexity",
            "reversible_encryption",
        ]),
        (WIN_DEF, "service") => Some(&[
            "service_name",
            "display_name",
            "description",
            "service_type",
            "start_type",
            "current_state",
            "controls_accepted",
            "start_name",
            "path",
            "pid",
            "service_flag",
            "dependencies",
        ]),
        (WIN_DEF, "cmdlet") => Some(&[
            "module_name",
            "module_id",
            "module_version",
            "verb",
            "noun",
            "parameters",
            "select",
            "value",
        ]),
        (WIN_DEF, "volume") => Some(VOLUME),
        (WIN_DEF, "wmi" | "wmi57") => Some(&["namespace", "wql", "result"]),
        (IND_DEF, "family") => Some(&["family"]),
        (IND_DEF, "filehash") => Some(&[
            "filepath",
            "path",
            "filename",
            "md5",
            "sha1",
            "windows_view",
        ]),
        (IND_DEF, "filehash58") => Some(&[
            "filepath",
            "path",
            "filename",
            "hash_type",
            "hash",
            "windows_view",
        ]),
        (IND_DEF, "environmentvariable") => Some(&["name", "value"]),
        (IND_DEF, "environmentvariable58") => Some(&["pid", "name", "value"]),
        (IND_DEF, "textfilecontent54") => Some(&[
            "filepath",
            "path",
            "filename",
            "pattern",
            "instance",
            "text",
            "subexpression",
        ]),
        (IND_DEF, "xmlfilecontent") => Some(&[]),
        (IND_DEF, "variable") => Some(&["var_ref", "value"]),
        _ => None,
    }
}

// OVAL SC EntityAttributeGroup masks collected data, never the matching definition.
fn masked(entity: &XmlNode) -> bool {
    entity.attributes.get("mask").is_some_and(|flag| !matches!(flag.trim(), "false" | "0"))
}

fn defender_platform_version(wanted: &XmlNode, item: &XmlNode, record: &XmlNode) -> XmlNode {
    let has_version = wanted.children.iter().any(|field| {
        field.is(DEF, "field")
            && field.attribute("name") == "version"
            && field.attribute("datatype") == "version"
    });
    if !has_version || masked(record) || record.children.len() != 1 {
        return record.clone();
    }
    let verb = item
        .child(WIN_FACTS, "verb")
        .map(|node| node.text.as_str())
        .unwrap_or("");
    let noun = item
        .child(WIN_FACTS, "noun")
        .map(|node| node.text.as_str())
        .unwrap_or("");
    let selected = item
        .child(WIN_FACTS, "select")
        .map(|node| node.children(SC, "field").collect::<Vec<_>>())
        .unwrap_or_default();
    let hidden = ["verb", "noun", "select"]
        .iter()
        .any(|name| item.child(WIN_FACTS, name).is_some_and(masked))
        || selected.iter().any(|node| masked(node));
    let exact_selection = !hidden && selected.len() == 1
        && selected[0].attribute("name") == "property"
        && selected[0].text.eq_ignore_ascii_case("amproductversion")
        && matches!(selected[0].attribute("status"), "" | "exists");
    if !hidden && (!verb.eq_ignore_ascii_case("get")
        || !noun.eq_ignore_ascii_case("mpcomputerstatus")
        || !exact_selection)
    {
        return record.clone();
    }
    let observed = &record.children[0];
    if !observed.is(SC, "field")
        || observed.attribute("name") != "amproductversion"
        || !observed.children.is_empty()
    {
        return record.clone();
    }
    let mut normalized = record.clone();
    let mut alias = observed.clone();
    alias.attributes.insert("name".into(), "version".into());
    if hidden || masked(observed) {
        alias.attributes.insert("mask".into(), "true".into());
        alias.text.clear();
    }
    normalized.children.push(alias);
    normalized
}

// OVAL SetOperatorEnumeration, UNION. Preserve an incomplete branch even
// when the other branch is complete. A non-applicable branch is neutral.
fn union_flag(left: &str, right: &str) -> Option<&'static str> {
    const FLAGS: [&str; 6] = [
        "error", "complete", "incomplete", "does not exist", "not collected", "not applicable",
    ];
    let left = FLAGS.into_iter().find(|&flag| flag == left)?;
    let right = FLAGS.into_iter().find(|&flag| flag == right)?;
    Some(match (left, right) {
        ("error", _) | (_, "error") => "error",
        (a, b) if a == b => a,
        ("not applicable", other) | (other, "not applicable") => other,
        ("incomplete" | "not collected", _) | (_, "incomplete" | "not collected") => "incomplete",
        _ => "complete",
    })
}

type VariableValues = Result<Vec<String>, Outcome>;

pub(crate) struct Evaluation<'a> {
    pub definitions: BTreeMap<String, &'a XmlNode>,
    pub(crate) tests: BTreeMap<String, &'a XmlNode>,
    pub(crate) objects: BTreeMap<String, &'a XmlNode>,
    pub(crate) states: BTreeMap<String, &'a XmlNode>,
    variables: BTreeMap<String, &'a XmlNode>,
    patterns: LastPattern,
    variable_cache: RefCell<BTreeMap<String, VariableValues>>,
    collected: BTreeMap<(String, String), &'a XmlNode>,
    pub(crate) other_instances: BTreeSet<String>,
    items: BTreeMap<String, &'a XmlNode>,
    test_cache: RefCell<BTreeMap<String, (Outcome, &'static str)>>,
    item_counts: RefCell<BTreeMap<String, Value>>,
    definition_cache: RefCell<BTreeMap<String, (Outcome, Vec<Value>)>>,
}

impl<'a> Evaluation<'a> {
    pub fn new(definitions: &'a XmlNode, facts: &'a XmlNode) -> Result<Self, AuthError> {
        let mut engine = Self::for_objects(definitions, facts)?;
        engine.definitions = indexed(definitions, "definitions")?;
        engine.tests = indexed(definitions, "tests")?;
        Ok(engine)
    }

    pub(crate) fn for_objects(definitions: &'a XmlNode, facts: &'a XmlNode) -> Result<Self, AuthError> {
        let collected = collected(facts)?;
        let other_instances = collected
            .keys()
            .filter(|(_, instance)| instance != "1")
            .map(|(id, _)| id.clone())
            .collect();
        Ok(Self {
            definitions: BTreeMap::new(),
            tests: BTreeMap::new(),
            objects: indexed(definitions, "objects")?,
            states: indexed(definitions, "states")?,
            variables: indexed(definitions, "variables")?,
            patterns: LastPattern::default(),
            variable_cache: RefCell::new(BTreeMap::new()),
            collected,
            other_instances,
            items: indexed(facts, "system_data")?,
            test_cache: RefCell::new(BTreeMap::new()),
            item_counts: RefCell::new(BTreeMap::new()),
            definition_cache: RefCell::new(BTreeMap::new()),
        })
    }

    pub fn configured(definitions: &XmlNode) -> bool {
        definitions
            .nodes()
            .iter()
            .any(|node| node.namespace == ALT_DEF)
    }

    pub fn has_windows_tests(definitions: &XmlNode) -> bool {
        definitions
            .child(DEF, "tests")
            .is_some_and(|tests| tests.children.iter().any(|test| test.namespace == WIN_DEF))
    }

    #[cfg(test)]
    pub(crate) fn tested_outcomes(&self) -> BTreeMap<String, [&'static str; 2]> {
        // Only cached decisions. Do not evaluate extra tests for diagnostics.
        self.test_cache
            .borrow()
            .iter()
            .map(|(id, (status, reason))| (id.clone(), [status.as_str(), *reason]))
            .collect()
    }

    pub(crate) fn test(&self, identifier: &str) -> (Outcome, &'static str) {
        if let Some(result) = self.test_cache.borrow().get(identifier).copied() {
            return result;
        }
        let result = self.evaluate_test(identifier);
        self.test_cache
            .borrow_mut()
            .insert(identifier.to_owned(), result);
        result
    }

    fn evaluate_test(&self, identifier: &str) -> (Outcome, &'static str) {
        let Some(test) = self.tests.get(identifier).copied() else {
            return (Outcome::Unknown, "test_missing");
        };
        let Some(kind) = test.name.strip_suffix("_test") else {
            return (Outcome::NotEvaluated, "unsupported");
        };
        if test.namespace == ALT_DEF && kind == "shellcmd" {
            return (Outcome::NotEvaluated, "command");
        }
        let definition_ns = test.namespace.as_str();
        let Some(supported) = fields(definition_ns, kind) else {
            return (
                Outcome::NotEvaluated,
                if definition_ns == IND_DEF {
                    "standard_oval"
                } else if matches!(definition_ns, ALT_DEF | WIN_DEF) {
                    "unsupported"
                } else {
                    "standard_oval"
                },
            );
        };
        let facts_namespaces: &[&str] = match definition_ns {
            ALT_DEF => ALT_FACTS,
            WIN_DEF => &[WIN_FACTS],
            IND_DEF => &[IND_FACTS],
            _ => return (Outcome::NotEvaluated, "standard_oval"),
        };
        let check = test.attribute("check");
        let objects = test.children(definition_ns, "object").collect::<Vec<_>>();
        if objects.len() != 1
            || !matches!(check, "all" | "at least one" | "only one" | "none satisfy")
        {
            return (Outcome::NotEvaluated, "unsupported");
        }
        let object_ref = objects[0].attribute("object_ref");
        let Some(object) = self.objects.get(object_ref).copied() else {
            return (Outcome::Unknown, "object_missing");
        };
        if !object.is(definition_ns, &format!("{kind}_object")) {
            return (Outcome::Unknown, "object_missing");
        }
        let mut path = Vec::new();
        let record = match self.recorded_object(
            object_ref,
            object,
            kind,
            definition_ns,
            facts_namespaces,
            supported,
            &mut path,
            0,
        ) {
            Ok(record) => record,
            Err(error) => return error,
        };
        let flag = record.attribute("flag");
        if flag == "error" {
            return (Outcome::Error, "collection");
        }
        let bindings = record.children(SC, "variable_value").collect::<Vec<_>>();
        let variables = object
            .nodes()
            .iter()
            .filter(|node| !node.attribute("var_ref").is_empty())
            .count();
        let has_variables = variables > 0;
        let has_set = object
            .nodes()
            .iter()
            .any(|node| node.is(DEF, "set") || node.is(DEF, "filter"));
        if has_variables || !bindings.is_empty() || has_set {
            let reusable = definition_ns == WIN_DEF && matches!(kind, "file" | "registry")
                || definition_ns == WIN_DEF
                    && kind == "service"
                    && !has_variables
                    && bindings.is_empty()
                || definition_ns == IND_DEF && matches!(kind, "textfilecontent54" | "variable");
            let binding_ids = bindings
                .iter()
                .map(|row| row.attribute("variable_id"))
                .collect::<BTreeSet<_>>();
            let object_variables = object
                .nodes()
                .iter()
                .map(|node| node.attribute("var_ref"))
                .filter(|id| !id.is_empty())
                .collect::<BTreeSet<_>>();
            if !reusable
                || !has_set && self.other_instances.contains(object_ref)
                || !object_variables.iter().all(|id| binding_ids.contains(id))
            {
                return (Outcome::NotEvaluated, "unsupported");
            }
        }
        let expected = test.attribute("check_existence");
        let expected = if expected.is_empty() {
            "at_least_one_exists"
        } else {
            expected
        };
        if !matches!(expected,
            "at_least_one_exists" | "none_exist" | "all_exist" | "only_one_exists" | "any_exist"
        ) {
            return (Outcome::NotEvaluated, "unsupported");
        }
        match flag {
            "not applicable" => return (Outcome::NotApplicable, "collection"),
            _ => {}
        }
        let item_kind = match kind {
            "process58" => "process",
            "textfilecontent54" => "textfilecontent",
            other => other,
        };
        let item_name = format!("{item_kind}_item");
        let references = record
            .children(SC, "reference")
            .map(|row| row.attribute("item_ref"))
            .collect::<Vec<_>>();
        let rows = references
            .iter()
            .map(|id| self.items.get(*id).copied())
            .collect::<Vec<_>>();
        let valid_kind = |row: &XmlNode| {
            row.name == item_name && facts_namespaces.contains(&row.namespace.as_str())
        };
        if flag == "does not exist" {
            if rows.iter().any(|row| {
                row.is_none_or(|row| {
                    !valid_kind(row) || row.attribute("status") != "does not exist"
                })
            }) {
                return (Outcome::Unknown, "collection");
            }
            return (
                if matches!(expected, "none_exist" | "any_exist") {
                    Outcome::True
                } else {
                    Outcome::False
                },
                "collection",
            );
        }
        let incomplete = flag == "incomplete";
        if (flag != "complete" && !incomplete) || (incomplete && rows.is_empty()) {
            return (Outcome::Unknown, "collection");
        }
        if rows.is_empty()
            || (references.len() > 1 && references.iter().collect::<BTreeSet<_>>().len() != references.len())
            || rows
                .iter()
                .any(|row| row.is_none_or(|row| !valid_kind(row)))
        {
            return (Outcome::Unknown, "item_missing");
        }
        let rows = rows.into_iter().flatten().collect::<Vec<_>>();
        let mut present = Vec::new();
        let (mut absent, mut errors, mut uncollected) = (0, 0, 0);
        for row in &rows {
            match row.attribute("status") {
                "" | "exists" => present.push(*row),
                "does not exist" => absent += 1,
                "error" => errors += 1,
                "not collected" => uncollected += 1,
                _ => return (Outcome::Unknown, "collection"),
            }
        }
        if kind == "variable" {
            let references = object.children(IND_DEF, "var_ref").collect::<Vec<_>>();
            let variable = if references.len() == 1 {
                Some(references[0].text.as_str())
            } else {
                None
            };
            for row in &present {
                let bindings = row.children(IND_FACTS, "var_ref").collect::<Vec<_>>();
                if bindings.iter().any(|field| field.attribute("status") == "error") {
                    return (Outcome::Error, "variable_binding");
                }
                if bindings.iter().any(|field| masked(field)) {
                    return (Outcome::Unknown, "variable_binding");
                }
                let values = bindings.iter()
                    .filter(|field| matches!(field.attribute("status"), "" | "exists"))
                    .map(|field| field.text.as_str())
                    .collect::<Vec<_>>();
                if !variable.is_some_and(|id| values == [id]) {
                    return (Outcome::Unknown, "variable_binding");
                }
            }
            if variable.is_none_or(str::is_empty) || self.other_instances.contains(object_ref) {
                return (Outcome::Unknown, "variable_binding");
            }
        }
        if !present.is_empty() && absent > 0 && errors + uncollected == 0 {
            self.item_counts.borrow_mut().insert(identifier.to_owned(), json!({
                "existing": present.len(), "absent": absent, "check": check, "check_existence": expected,
            }));
        }
        let existence = existence_result(expected, present.len(), absent, errors, uncollected);
        if incomplete {
            if (expected == "none_exist" && !present.is_empty())
                || (expected == "only_one_exists" && present.len() > 1)
            {
                return (Outcome::False, "collection");
            }
            if present.is_empty() {
                return (Outcome::Unknown, "collection");
            }
        } else if existence != Outcome::True || expected == "none_exist" {
            return (existence, "collection");
        }
        let state_refs = test
            .children(definition_ns, "state")
            .map(|node| node.attribute("state_ref"))
            .collect::<Vec<_>>();
        if state_refs.is_empty() {
            return (if incomplete { Outcome::Unknown } else { Outcome::True }, "collection");
        }
        let states = state_refs
            .iter()
            .map(|id| self.states.get(*id).copied())
            .collect::<Vec<_>>();
        if states.iter().any(|state| {
            state.is_none_or(|state| !state.is(definition_ns, &format!("{kind}_state")))
        }) {
            return (Outcome::Unknown, "state_missing");
        }
        let states = states.into_iter().flatten().collect::<Vec<_>>();
        let mut matches = present
            .iter()
            .map(|row| {
                join_outcomes(
                    &states
                        .iter()
                        .map(|state| self.compare_state(kind, state, row, definition_ns, supported, false))
                        .collect::<Vec<_>>(),
                    {
                        let operator = test.attribute("state_operator");
                        if operator.is_empty() { "AND" } else { operator }
                    },
                )
            })
            .collect::<Vec<_>>();
        if errors > 0 {
            matches.push(Outcome::Error);
        }
        if uncollected > 0 || incomplete {
            matches.push(Outcome::Unknown);
        }
        let result = aggregate(&matches, check);
        if incomplete && result != Outcome::False
            && !(check == "at least one" && result == Outcome::True
                && matches!(expected, "at_least_one_exists" | "any_exist"))
        {
            return (Outcome::Unknown, "collection");
        }
        (
            result,
            if result == Outcome::NotEvaluated {
                "unsupported"
            } else {
                "comparison"
            },
        )
    }

    fn string_variable(&self, identifier: &str) -> VariableValues {
        if let Some(values) = self.variable_cache.borrow().get(identifier).cloned() {
            return values;
        }
        let values = self.string_variable_at(identifier, &mut Vec::new(), &mut 256);
        self.variable_cache
            .borrow_mut()
            .insert(identifier.to_owned(), values.clone());
        values
    }

    fn registry_component_values(&self, component: &XmlNode) -> VariableValues {
        if !component.is(DEF, "object_component")
            || !component.children.is_empty()
            || component.attributes.len() != 2
            || component.attribute("item_field") != "value"
        {
            return Ok(Vec::new());
        }
        let identifier = component.attribute("object_ref");
        if self.other_instances.contains(identifier)
            || !self.objects.get(identifier).is_some_and(|object| {
                object.is(WIN_DEF, "registry_object")
                    && object
                        .nodes()
                        .iter()
                        .all(|node| node.attribute("var_ref").is_empty())
            })
        {
            return Ok(Vec::new());
        }
        let key = (identifier.to_owned(), "1".to_owned());
        let Some(record) = self.collected.get(&key).copied() else {
            return Ok(Vec::new());
        };
        if record.attribute("flag") != "complete" {
            return Ok(Vec::new());
        }
        let mut values = Vec::new();
        for reference in record.children(SC, "reference") {
            let Some(item) = self.items.get(reference.attribute("item_ref")).copied() else {
                return Ok(Vec::new());
            };
            if !item.is(WIN_FACTS, "registry_item")
                || !matches!(item.attribute("status"), "" | "exists")
            {
                return Ok(Vec::new());
            }
            for value in item.children(WIN_FACTS, "value") {
                // A hidden component cannot be omitted from unique or concatenated as "".
                if masked(value) {
                    return Err(if value.attribute("status") == "error" {
                        Outcome::Error
                    } else {
                        Outcome::Unknown
                    });
                }
                if matches!(value.attribute("status"), "" | "exists")
                    && value.children.is_empty()
                    && value.text.len() <= 2048
                    && !values.contains(&value.text)
                {
                    values.push(value.text.clone());
                }
            }
        }
        Ok(if values.len() <= 128 { values } else { Vec::new() })
    }

    fn string_variable_at(
        &self,
        identifier: &str,
        path: &mut Vec<String>,
        budget: &mut usize,
    ) -> VariableValues {
        if path.iter().any(|item| item == identifier) || path.len() >= 16 || *budget == 0 {
            return Ok(Vec::new());
        }
        *budget -= 1;
        let Some(variable) = self.variables.get(identifier).copied() else {
            return Ok(Vec::new());
        };
        if variable.attribute("datatype") != "string" {
            return Ok(Vec::new());
        }
        let nodes = variable
            .children
            .iter()
            .filter(|node| !node.is(DEF, "notes"))
            .collect::<Vec<_>>();
        if variable.is(DEF, "constant_variable")
            && nodes
                .iter()
                .all(|node| node.is(DEF, "value") && node.children.is_empty())
        {
            let values = nodes
                .iter()
                .map(|node| node.text.clone())
                .collect::<Vec<_>>();
            return Ok(if values.len() <= 128 && values.iter().all(|value| value.len() <= 2048) {
                values
            } else {
                Vec::new()
            });
        }
        if !variable.is(DEF, "local_variable") || nodes.len() != 1 {
            return Ok(Vec::new());
        }
        if nodes[0].is(DEF, "unique")
            && !nodes[0].children.is_empty()
            && nodes[0].children.len() <= 16
        {
            path.push(identifier.to_owned());
            let mut values = Vec::new();
            for node in &nodes[0].children {
                for value in self.registry_component_values(node)? {
                    if !values.contains(&value) {
                        values.push(value);
                    }
                }
            }
            path.pop();
            return Ok(if !values.is_empty() && values.len() <= 128 {
                values
            } else {
                Vec::new()
            });
        }
        if !nodes[0].is(DEF, "concat") || nodes[0].children.len() > 16 {
            return Ok(Vec::new());
        }
        path.push(identifier.to_owned());
        let mut parts = Vec::new();
        for node in &nodes[0].children {
            if node.is(DEF, "literal_component")
                && node.children.is_empty()
                && node.attributes.keys().all(|key| key == "datatype")
                && matches!(node.attribute("datatype"), "" | "string")
            {
                parts.push(vec![node.text.clone()]);
            } else if node.is(DEF, "variable_component")
                && node.children.is_empty()
                && node.attributes.len() == 1
                && !node.attribute("var_ref").is_empty()
            {
                parts.push(self.string_variable_at(node.attribute("var_ref"), path, budget)?);
            } else if node.is(DEF, "object_component") {
                parts.push(self.registry_component_values(node)?);
            } else {
                path.pop();
                return Ok(Vec::new());
            }
        }
        path.pop();
        if parts.is_empty()
            || parts.iter().any(Vec::is_empty)
            || parts
                .iter()
                .try_fold(1usize, |product, part| product.checked_mul(part.len()))
                .is_none_or(|size| size > 128)
            || parts
                .iter()
                .map(|part| part.iter().map(String::len).max().unwrap_or(0))
                .sum::<usize>()
                > 2048
        {
            return Ok(Vec::new());
        }
        let mut values = vec![String::new()];
        for part in parts {
            let mut combined = Vec::new();
            for prefix in &values {
                for suffix in &part {
                    combined.push(format!("{prefix}{suffix}"));
                }
            }
            values = combined;
        }
        Ok(values)
    }

    /// Reuse the result evaluator's set rules without evaluating a test.
    /// Never replace an explicit collection (including an error or partial result).
    pub(crate) fn derived_windows_set(&self, object: &XmlNode, kind: &str) -> Option<XmlNode> {
        let identifier = object.attribute("id");
        if !object.is(WIN_DEF, &format!("{kind}_object"))
            || object.child(DEF, "set").is_none()
            || !oval::valid_id(identifier, "obj")
            || object.attribute("version").is_empty()
            || self.collected.contains_key(&(identifier.to_owned(), "1".into()))
            || self.other_instances.contains(identifier)
        {
            return None;
        }
        let supported = fields(WIN_DEF, kind)?;
        self.recorded_object(
            identifier, object, kind, WIN_DEF, &[WIN_FACTS], supported, &mut Vec::new(), 0,
        ).ok()
    }

    fn recorded_object(
        &self,
        object_ref: &str,
        object: &XmlNode,
        kind: &str,
        definition_ns: &str,
        facts_namespaces: &[&str],
        supported: &[&str],
        path: &mut Vec<String>,
        depth: usize,
    ) -> Result<XmlNode, (Outcome, &'static str)> {
        let records = self
            .collected
            .range((object_ref.to_owned(), String::new())..)
            .take_while(|((identifier, _), _)| identifier == object_ref)
            .map(|(_, record)| *record)
            .collect::<Vec<_>>();
        let nodes = object
            .children
            .iter()
            .filter(|node| !node.is(DEF, "notes"))
            .collect::<Vec<_>>();
        if nodes.len() != 1 || !nodes[0].is(DEF, "set") {
            if depth > 0 && !records.is_empty() {
                return self.merge_recorded_instances(object_ref, object.attribute("version"), records);
            }
            let key = (object_ref.to_owned(), "1".to_owned());
            let Some(record) = self.collected.get(&key) else {
                return Err((Outcome::Unknown, "object_missing"));
            };
            if object.attribute("version").is_empty()
                || object.attribute("version") != record.attribute("version")
            {
                return Err((Outcome::Unknown, "object_missing"));
            }
            return Ok((*record).clone());
        }
        if !records.is_empty() {
            // Каждый записанный instance содержит свою вычисленную выборку; UNION объединяет их без повторной фильтрации.
            return self.merge_recorded_instances(object_ref, object.attribute("version"), records);
        }
        if path.iter().any(|identifier| identifier == object_ref) || depth >= 16 {
            return Err((Outcome::NotEvaluated, "unsupported"));
        }
        // Отсутствующий итоговый объект восстанавливается только из записанных дочерних выборов.
        path.push(object_ref.to_owned());
        let result = self.resolve_set(
            nodes[0],
            object_ref,
            object.attribute("version"),
            kind,
            definition_ns,
            facts_namespaces,
            supported,
            path,
            depth,
        );
        path.pop();
        result
    }

    fn merge_recorded_instances(
        &self,
        object_ref: &str,
        version: &str,
        records: Vec<&XmlNode>,
    ) -> Result<XmlNode, (Outcome, &'static str)> {
        let mut references = Vec::<String>::new();
        let mut bindings = Vec::<(String, String)>::new();
        let mut combined = "not applicable";
        for record in records {
            if version.is_empty() || record.attribute("version") != version {
                return Err((Outcome::Unknown, "object_missing"));
            }
            let flag = record.attribute("flag");
            combined = union_flag(combined, flag).ok_or((Outcome::Unknown, "collection"))?;
            match flag {
                "error" => return Err((Outcome::Error, "collection")),
                "not applicable" | "not collected" => continue,
                _ => {}
            }
            let selected = record
                .children(SC, "reference")
                .map(|row| row.attribute("item_ref").to_owned())
                .collect::<Vec<_>>();
            if flag == "complete" && selected.is_empty() {
                return Err((Outcome::Unknown, "item_missing"));
            }
            references.extend(selected);
            bindings.extend(record.children(SC, "variable_value").map(|row| {
                (row.attribute("variable_id").to_owned(), row.text.clone())
            }));
        }
        if references.iter().any(String::is_empty) {
            return Err((Outcome::Unknown, "item_missing"));
        }
        if bindings.iter().any(|(identifier, _)| identifier.is_empty()) {
            return Err((Outcome::NotEvaluated, "unsupported"));
        }
        references.sort();
        references.dedup();
        bindings.sort();
        bindings.dedup();
        if references.len() > 4096 || bindings.len() > 4096 {
            return Err((Outcome::NotEvaluated, "unsupported"));
        }
        let mut record = XmlNode {
            namespace: SC.into(),
            name: "object".into(),
            ..Default::default()
        };
        record.attributes.insert("id".into(), object_ref.into());
        record.attributes.insert("version".into(), version.into());
        record.attributes.insert(
            "flag".into(),
            combined.into(),
        );
        for (identifier, value) in bindings {
            let mut binding = XmlNode {
                namespace: SC.into(),
                name: "variable_value".into(),
                text: value,
                ..Default::default()
            };
            binding.attributes.insert("variable_id".into(), identifier);
            record.children.push(binding);
        }
        for reference in references {
            let mut item = XmlNode {
                namespace: SC.into(),
                name: "reference".into(),
                ..Default::default()
            };
            item.attributes.insert("item_ref".into(), reference);
            record.children.push(item);
        }
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_set(
        &self,
        node: &XmlNode,
        object_ref: &str,
        version: &str,
        kind: &str,
        definition_ns: &str,
        facts_namespaces: &[&str],
        supported: &[&str],
        path: &mut Vec<String>,
        depth: usize,
    ) -> Result<XmlNode, (Outcome, &'static str)> {
        if !matches!(node.attribute("set_operator"), "" | "UNION") || depth >= 16 {
            return Err((Outcome::NotEvaluated, "unsupported"));
        }
        let mut references = Vec::<String>::new();
        let mut bindings = Vec::<(String, String)>::new();
        let mut filters = Vec::<(String, String)>::new();
        let mut combined = "not applicable";
        let mut branches = 0usize;
        for child in &node.children {
            let selection = if child.is(DEF, "object_reference") {
                branches += 1;
                let identifier = child.text.trim();
                if !child.children.is_empty()
                    || !child.attributes.is_empty()
                    || !oval::valid_id(identifier, "obj")
                {
                    return Err((Outcome::NotEvaluated, "unsupported"));
                }
                let Some(referenced) = self.objects.get(identifier).copied() else {
                    return Err((Outcome::Unknown, "object_missing"));
                };
                if !referenced.is(definition_ns, &format!("{kind}_object")) {
                    return Err((Outcome::Unknown, "object_missing"));
                }
                if path.iter().any(|item| item == identifier) {
                    return Err((Outcome::NotEvaluated, "unsupported"));
                }
                self.recorded_object(
                    identifier,
                    referenced,
                    kind,
                    definition_ns,
                    facts_namespaces,
                    supported,
                    path,
                    depth + 1,
                )?
            } else if child.is(DEF, "set") {
                branches += 1;
                self.resolve_set(
                    child,
                    object_ref,
                    version,
                    kind,
                    definition_ns,
                    facts_namespaces,
                    supported,
                    path,
                    depth + 1,
                )?
            } else if child.is(DEF, "filter") {
                let action = child.attributes.get("action").map_or("exclude", String::as_str);
                let state_ref = child.text.trim();
                if !child.children.is_empty()
                    || child.attributes.keys().any(|name| name != "action")
                    || !matches!(action, "include" | "exclude")
                    || !oval::valid_id(state_ref, "ste")
                {
                    return Err((Outcome::NotEvaluated, "unsupported"));
                }
                filters.push((action.to_owned(), state_ref.to_owned()));
                continue;
            } else {
                return Err((Outcome::NotEvaluated, "unsupported"));
            };
            let flag = selection.attribute("flag");
            combined = union_flag(combined, flag).ok_or((Outcome::Unknown, "collection"))?;
            match flag {
                "error" => return Err((Outcome::Error, "collection")),
                "not applicable" | "not collected" => continue,
                _ => {}
            }
            let selected_references = selection
                .children(SC, "reference")
                .map(|row| row.attribute("item_ref").to_owned())
                .collect::<Vec<_>>();
            if selection.attribute("flag") == "complete" && selected_references.is_empty() {
                return Err((Outcome::Unknown, "item_missing"));
            }
            references.extend(selected_references);
            bindings.extend(selection.children(SC, "variable_value").map(|row| {
                (row.attribute("variable_id").to_owned(), row.text.clone())
            }));
        }
        if branches == 0 {
            return Err((Outcome::NotEvaluated, "unsupported"));
        }
        if references.iter().any(String::is_empty) {
            return Err((Outcome::Unknown, "item_missing"));
        }
        if bindings.iter().any(|(identifier, _)| identifier.is_empty()) {
            return Err((Outcome::NotEvaluated, "unsupported"));
        }
        references.sort();
        references.dedup();
        bindings.sort();
        bindings.dedup();
        if references.len() > 4096 || bindings.len() > 4096 {
            return Err((Outcome::NotEvaluated, "unsupported"));
        }
        let item_kind = match kind {
            "process58" => "process",
            "textfilecontent54" => "textfilecontent",
            other => other,
        };
        let item_name = format!("{item_kind}_item");
        if !filters.is_empty() {
            let mut kept = Vec::new();
            for reference in references {
                let Some(row) = self.items.get(reference.as_str()).copied() else {
                    return Err((Outcome::Unknown, "item_missing"));
                };
                if row.name != item_name || !facts_namespaces.contains(&row.namespace.as_str()) {
                    return Err((Outcome::Unknown, "item_missing"));
                }
                let status = row.attribute("status");
                if !matches!(status, "" | "exists" | "does not exist") {
                    return Err((
                        if status == "error" { Outcome::Error } else { Outcome::Unknown },
                        "collection",
                    ));
                }
                if status == "does not exist" {
                    kept.push(reference);
                    continue;
                }
                let votes = filters
                    .iter()
                    .map(|(action, state_ref)| {
                        let Some(state) = self.states.get(state_ref).copied() else {
                            return Err((Outcome::Unknown, "state_missing"));
                        };
                        if !state.is(definition_ns, &format!("{kind}_state")) {
                            return Err((Outcome::Unknown, "state_missing"));
                        }
                        let outcome = self.compare_state(
                            kind,
                            state,
                            row,
                            definition_ns,
                            supported,
                            true,
                        );
                        Ok(match outcome {
                            Outcome::True if action == "include" => Outcome::True,
                            Outcome::True => Outcome::False,
                            Outcome::False if action == "exclude" => Outcome::True,
                            Outcome::False => Outcome::False,
                            other => other,
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                match join_outcomes(&votes, "AND") {
                    Outcome::True => kept.push(reference),
                    Outcome::False => {}
                    Outcome::NotEvaluated => return Err((Outcome::NotEvaluated, "unsupported")),
                    Outcome::Error => return Err((Outcome::Error, "collection")),
                    _ => return Err((Outcome::Unknown, "collection")),
                }
            }
            references = kept;
            if combined == "complete" && !references.iter().any(|reference| {
                self.items.get(reference).is_some_and(|row| {
                    matches!(row.attribute("status"), "" | "exists")
                })
            }) {
                combined = "does not exist";
            }
        }
        let mut record = XmlNode {
            namespace: SC.into(),
            name: "object".into(),
            ..Default::default()
        };
        record.attributes.insert("id".into(), object_ref.into());
        record.attributes.insert("version".into(), version.into());
        record.attributes.insert(
            "flag".into(),
            combined.into(),
        );
        for (identifier, value) in bindings {
            let mut binding = XmlNode {
                namespace: SC.into(),
                name: "variable_value".into(),
                text: value,
                ..Default::default()
            };
            binding.attributes.insert("variable_id".into(), identifier);
            record.children.push(binding);
        }
        for reference in references {
            let mut item = XmlNode {
                namespace: SC.into(),
                name: "reference".into(),
                ..Default::default()
            };
            item.attributes.insert("item_ref".into(), reference);
            record.children.push(item);
        }
        Ok(record)
    }

    fn compare_state(
        &self,
        kind: &str,
        state: &XmlNode,
        item: &XmlNode,
        definition_ns: &str,
        supported: &[&str],
        filtering: bool,
    ) -> Outcome {
        let facts_ns = item.namespace.as_str();
        let mut dimensions = Vec::new();
        for wanted in &state.children {
            if wanted.namespace != definition_ns {
                if wanted.is(DEF, "notes") {
                    continue;
                }
                return Outcome::NotEvaluated;
            }
            let field = wanted.name.as_str();
            if !supported.contains(&field) {
                return Outcome::NotEvaluated;
            }
            let actual = item.children(facts_ns, field).collect::<Vec<_>>();
            if actual.is_empty() {
                dimensions.push(Outcome::Unknown);
                continue;
            }
            let cmdlet = kind == "cmdlet";
            let is_record = kind == "wmi57" && field == "result"
                || cmdlet && matches!(field, "parameters" | "select" | "value");
            let datatype = if is_record {
                "record"
            } else {
                field_datatype(field)
            };
            let actual = actual
                .into_iter()
                .map(|record| {
                    if cmdlet && field == "value" {
                        defender_platform_version(wanted, item, record)
                    } else {
                        record.clone()
                    }
                })
                .collect::<Vec<_>>();
            let registry_value = kind == "registry" && field == "value";
            let text_capture = kind == "textfilecontent54" && field == "subexpression";
            let variable_value = kind == "variable" && field == "value";
            let reference = if filtering { wanted.attribute("var_ref") } else { "" };
            let mut choices = vec![wanted.clone()];
            if !reference.is_empty() {
                let literals = match self.string_variable(reference) {
                    Ok(values) => values,
                    Err(status) => {
                        dimensions.push(status);
                        continue;
                    }
                };
                if literals.is_empty()
                    || !matches!(wanted.attribute("datatype"), "" | "string")
                    || !wanted.children.is_empty()
                {
                    return Outcome::NotEvaluated;
                }
                choices = literals
                    .into_iter()
                    .map(|literal| {
                        let mut choice = wanted.clone();
                        choice.attributes.remove("var_ref");
                        choice.attributes.remove("var_check");
                        choice.text = literal;
                        choice
                    })
                    .collect();
            }
            let outcomes = actual
                .iter()
                .map(|part| {
                    let checks = choices
                        .iter()
                        .map(|choice| {
                            self.compare_nodes(
                                choice,
                                part,
                                datatype,
                                registry_value || text_capture || variable_value || cmdlet,
                                registry_value
                                    && item.child(facts_ns, "type").is_some_and(|node| {
                                        !masked(node) && matches!(node.text.as_str(), "reg_dword" | "reg_qword")
                                    }),
                                filtering
                                    || cmdlet
                                    || variable_value
                                    || matches!(kind, "registry" | "textfilecontent54" | "wmi57"),
                            )
                        })
                        .collect::<Vec<_>>();
                    let var_check = wanted.attribute("var_check");
                    aggregate(
                        &checks,
                        if reference.is_empty() || var_check.is_empty() {
                            "all"
                        } else {
                            var_check
                        },
                    )
                })
                .collect::<Vec<_>>();
            let entity_check = wanted.attribute("entity_check");
            dimensions.push(aggregate(
                &outcomes,
                if entity_check.is_empty() {
                    "all"
                } else {
                    entity_check
                },
            ));
        }
        let operator = state.attribute("operator");
        join_outcomes(
            &dimensions,
            if operator.is_empty() { "AND" } else { operator },
        )
    }

    fn compare_record(
        &self,
        wanted: &XmlNode,
        actual: &XmlNode,
        recorded_string: bool,
        allow_pattern: bool,
    ) -> Outcome {
        if wanted.children.is_empty() || {
            let operation = wanted.attribute("operation");
            !operation.is_empty() && operation != "equals"
        } {
            return Outcome::NotEvaluated;
        }
        let mut expected = BTreeMap::new();
        for field in &wanted.children {
            let name = field.attribute("name");
            if !field.is(DEF, "field")
                || name.is_empty()
                || field.attribute("datatype") == "record"
                || expected.insert(name, field).is_some()
            {
                return Outcome::NotEvaluated;
            }
        }
        let mut values = BTreeMap::<&str, Vec<&XmlNode>>::new();
        for field in &actual.children {
            let name = field.attribute("name");
            if !field.is(SC, "field") || name.is_empty() || field.attribute("datatype") == "record"
            {
                return Outcome::Unknown;
            }
            values.entry(name).or_default().push(field);
        }
        let mut results = Vec::new();
        for (name, field) in expected {
            let Some(actual_values) = values.get(name) else {
                results.push(Outcome::Error);
                continue;
            };
            let reference = field.attribute("var_ref");
            let mut choices = vec![field.clone()];
            if !reference.is_empty() {
                let literals = match self.string_variable(reference) {
                    Ok(values) => values,
                    Err(status) => {
                        results.push(status);
                        continue;
                    }
                };
                if literals.is_empty()
                    || !matches!(field.attribute("datatype"), "" | "string")
                    || !field.children.is_empty()
                {
                    results.push(Outcome::NotEvaluated);
                    continue;
                }
                choices = literals
                    .into_iter()
                    .map(|literal| {
                        let mut choice = field.clone();
                        choice.attributes.remove("var_ref");
                        choice.attributes.remove("var_check");
                        choice.text = literal;
                        choice
                    })
                    .collect();
            }
            let outcomes = actual_values
                .iter()
                .map(|value| {
                    let checks = choices
                        .iter()
                        .map(|choice| {
                            let implicit_pattern = field.attribute("datatype").is_empty()
                                && choice.attribute("operation") == "pattern match";
                            let default_type = if implicit_pattern {
                                "string"
                            } else if field.attribute("datatype").is_empty() {
                                let actual_type = value.attribute("datatype");
                                if actual_type.is_empty() {
                                    "string"
                                } else {
                                    actual_type
                                }
                            } else {
                                "string"
                            };
                            self.compare_nodes(
                                choice,
                                value,
                                default_type,
                                recorded_string,
                                implicit_pattern,
                                allow_pattern,
                            )
                        })
                        .collect::<Vec<_>>();
                    let check = if reference.is_empty() {
                        "all"
                    } else {
                        field.attribute("var_check")
                    };
                    aggregate(&checks, if check.is_empty() { "all" } else { check })
                })
                .collect::<Vec<_>>();
            let entity_check = field.attribute("entity_check");
            results.push(aggregate(
                &outcomes,
                if entity_check.is_empty() {
                    "all"
                } else {
                    entity_check
                },
            ));
        }
        join_outcomes(&results, "AND")
    }

    fn compare_nodes(
        &self,
        wanted: &XmlNode,
        actual: &XmlNode,
        default_type: &str,
        recorded_string: bool,
        registry_integer: bool,
        allow_pattern: bool,
    ) -> Outcome {
        if !wanted.attribute("var_ref").is_empty()
            || matches!(
                wanted
                    .attributes
                    .get(XSI_NIL)
                    .or_else(|| wanted.attributes.get("xsi:nil"))
                    .map(String::as_str),
                Some("true" | "1")
            )
        {
            return Outcome::NotEvaluated;
        }
        let status = actual.attribute("status");
        if status == "error" {
            return Outcome::Error;
        }
        // The parent's mask takes precedence over any child field's mask.
        if !status.is_empty() && status != "exists"
            || masked(actual)
            || matches!(
                actual
                    .attributes
                    .get(XSI_NIL)
                    .or_else(|| actual.attributes.get("xsi:nil"))
                    .map(String::as_str),
                Some("true" | "1")
            )
        {
            return Outcome::Unknown;
        }
        let datatype = wanted.attribute("datatype");
        let datatype = if datatype.is_empty() {
            default_type
        } else {
            datatype
        };
        if default_type != "string" && datatype != default_type {
            return Outcome::NotEvaluated;
        }
        let actual_type = actual.attribute("datatype");
        let actual_type = if actual_type.is_empty() {
            default_type
        } else {
            actual_type
        };
        let convert_to_text = registry_integer && actual_type == "int" && datatype == "string";
        if actual_type != datatype
            && !(convert_to_text
                || recorded_string
                    && actual_type == "string"
                    && matches!(datatype, "version" | "int"))
        {
            return Outcome::Unknown;
        }
        if datatype == "record" && default_type == "record" {
            return self.compare_record(wanted, actual, recorded_string, allow_pattern);
        }
        if !wanted.children.is_empty() || !actual.children.is_empty() {
            return Outcome::NotEvaluated;
        }
        let observed = if convert_to_text {
            match normalized_int(actual.text.trim()) {
                Some((sign, digits)) if sign >= 0 => digits,
                Some((_, digits)) => format!("-{digits}"),
                None => return Outcome::Unknown,
            }
        } else {
            actual.text.clone()
        };
        compare_scalar(
            &wanted.text,
            &observed,
            datatype,
            {
                let operation = wanted.attribute("operation");
                if operation.is_empty() {
                    "equals"
                } else {
                    operation
                }
            },
            allow_pattern.then_some(&self.patterns),
        )
    }

    pub fn definition(&self, identifier: &str) -> (Outcome, Vec<Value>) {
        self.definition_at(identifier, &mut Vec::new(), 0)
    }

    fn definition_at(
        &self,
        identifier: &str,
        path: &mut Vec<String>,
        depth: usize,
    ) -> (Outcome, Vec<Value>) {
        if path.iter().any(|item| item == identifier) || depth >= 48 {
            return (Outcome::NotEvaluated, Vec::new());
        }
        if let Some(result) = self.definition_cache.borrow().get(identifier).cloned() {
            return result;
        }
        let Some(definition) = self.definitions.get(identifier).copied() else {
            return (Outcome::Unknown, Vec::new());
        };
        let trees = definition.children(DEF, "criteria").collect::<Vec<_>>();
        if trees.len() != 1
            || trees[0]
                .nodes()
                .iter()
                .any(|item| matches!(item.attribute("applicability_check"), "true" | "1"))
        {
            return (Outcome::NotEvaluated, Vec::new());
        }
        path.push(identifier.to_owned());
        let result = self.criteria(trees[0], path, depth + 1);
        path.pop();
        self.definition_cache
            .borrow_mut()
            .insert(identifier.to_owned(), result.clone());
        result
    }

    fn criteria(
        &self,
        node: &XmlNode,
        path: &mut Vec<String>,
        depth: usize,
    ) -> (Outcome, Vec<Value>) {
        if depth >= 48 {
            return (Outcome::NotEvaluated, Vec::new());
        }
        let mut evidence = Vec::new();
        let result = if node.attribute("variable_instance") != ""
            && node.attribute("variable_instance") != "1"
        {
            Outcome::NotEvaluated
        } else if node.is(DEF, "criterion") {
            let test_ref = node.attribute("test_ref");
            let (result, reason) = self.test(test_ref);
            let mut detail = json!({"id": test_ref, "result": result.as_str(), "reason": reason});
            if let Some(items) = self.item_counts.borrow().get(test_ref) {
                detail["items"] = items.clone();
            }
            evidence.push(detail);
            result
        } else if node.is(DEF, "extend_definition") {
            let (result, details) =
                self.definition_at(node.attribute("definition_ref"), path, depth + 1);
            evidence = details;
            result
        } else if node.is(DEF, "criteria") {
            let mut children = Vec::new();
            let mut groups = Vec::new();
            for child in &node.children {
                if child.namespace == DEF
                    && matches!(
                        child.name.as_str(),
                        "criteria" | "criterion" | "extend_definition"
                    )
                {
                    let (part, details) = self.criteria(child, path, depth + 1);
                    children.push(part);
                    groups.push((part, details));
                } else {
                    children.push(Outcome::NotEvaluated);
                }
            }
            let decision = join_outcomes(&children, {
                let operator = node.attribute("operator");
                if operator.is_empty() { "AND" } else { operator }
            });
            // Apply the budget after negation and child aggregation. A late
            // decisive branch must not be hidden behind unrelated outcomes.
            if groups.iter().map(|(_, rows)| rows.len()).sum::<usize>() > 32 {
                groups.sort_by_key(|(part, _)| *part != decision);
            }
            evidence = groups.into_iter().flat_map(|(_, detail)| detail).take(32).collect();
            decision
        } else {
            Outcome::NotEvaluated
        };
        (
            negate(result, {
                let flag = node.attribute("negate");
                if flag.is_empty() { "false" } else { flag }
            }),
            evidence,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Evaluation, Outcome, aggregate, compare_scalar, join_outcomes};

    const DEF: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5";
    const SC: &str = "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5";
    const WIN_DEF: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5#windows";
    const WIN_FACTS: &str = "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#windows";
    const IND_DEF: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent";
    const IND_FACTS: &str =
        "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#independent";
    const ALT_DEF: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5#altx";
    const ALT_FACTS: &str = "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#alxt";

    #[derive(Clone)]
    struct Options {
        flag: &'static str,
        version: &'static str,
        operation: &'static str,
        datatype: Option<&'static str>,
        definition_ns: &'static str,
        facts_ns: &'static str,
        existence: &'static str,
    }
    impl Default for Options {
        fn default() -> Self {
            Self {
                flag: "complete",
                version: "1",
                operation: "equals",
                datatype: Some("string"),
                definition_ns: ALT_DEF,
                facts_ns: ALT_FACTS,
                existence: "at_least_one_exists",
            }
        }
    }

    fn fixture(
        kind: &str,
        field: &str,
        expected: Option<&str>,
        observed: Option<&str>,
        options: Options,
    ) -> (String, String) {
        let datatype = options
            .datatype
            .map(|value| format!(" datatype=\"{value}\""))
            .unwrap_or_default();
        let item_kind = match kind {
            "process58" => "process",
            "textfilecontent54" => "textfilecontent",
            other => other,
        };
        let rules = format!(
            r#"<oval_definitions xmlns="{DEF}" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5">
<generator><c:schema_version>5.11.1</c:schema_version><c:timestamp>2025-01-01T00:00:00Z</c:timestamp></generator>
<definitions><definition id="oval:fixture:def:1" version="1" class="vulnerability"><metadata><title>Настройка</title>
<reference source="CVE" ref_id="CVE-2099-0001"/></metadata><criteria operator="AND"><criterion test_ref="oval:fixture:tst:1"/></criteria></definition></definitions>
<tests><{kind}_test xmlns="{ns}" id="oval:fixture:tst:1" version="1" check="all" check_existence="{existence}"><object object_ref="oval:fixture:obj:1"/><state state_ref="oval:fixture:ste:1"/></{kind}_test></tests>
<objects><{kind}_object xmlns="{ns}" id="oval:fixture:obj:1" version="1"><filepath>C:\Example.dll</filepath></{kind}_object></objects>
<states><{kind}_state xmlns="{ns}" id="oval:fixture:ste:1" version="1"><{field} operation="{op}"{datatype}>{expected}</{field}></{kind}_state></states>
</oval_definitions>"#,
            ns = options.definition_ns,
            kind = kind,
            field = field,
            op = options.operation,
            datatype = datatype,
            expected = expected.unwrap_or(""),
            existence = options.existence
        );
        let facts = format!(
            r#"<oval_system_characteristics xmlns="{SC}" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5">
<generator><c:schema_version>5.11.1</c:schema_version><c:timestamp>2025-01-01T00:00:00Z</c:timestamp></generator>
<system_info><os_name>Windows</os_name><primary_host_name>example.test</primary_host_name></system_info>
<collected_objects><object id="oval:fixture:obj:1" version="{version}" flag="{flag}">{reference}</object></collected_objects>
<system_data><{item_kind}_item xmlns="{facts_ns}" id="1" status="exists">{observed}</{item_kind}_item></system_data>
</oval_system_characteristics>"#,
            version = options.version,
            flag = options.flag,
            reference = if options.flag == "complete" {
                "<reference item_ref=\"1\"/>"
            } else {
                ""
            },
            facts_ns = options.facts_ns,
            item_kind = item_kind,
            observed = observed
                .map(|value| format!("<{field}{datatype}>{value}</{field}>"))
                .unwrap_or_default()
        );
        (facts, rules)
    }

    fn set_fixture(action: &str, variable_filter: bool) -> (String, String) {
        let (facts, rules) = fixture(
            "file",
            "version",
            Some("2.0"),
            Some("1.5"),
            Options {
                operation: "less than",
                datatype: Some("version"),
                definition_ns: WIN_DEF,
                facts_ns: WIN_FACTS,
                ..Options::default()
            },
        );
        let filter = if variable_filter {
            r#"<company operation="equals" var_ref="oval:fixture:var:1" var_check="at least one"></company>"#
                .to_owned()
        } else {
            "<company operation=\"equals\">Expected</company>".into()
        };
        let rules = rules
            .replace(
                r#"<filepath>C:\Example.dll</filepath>"#,
                &format!(
                    r#"<set xmlns="{DEF}"><set><object_reference>oval:fixture:obj:2</object_reference><object_reference>oval:fixture:obj:3</object_reference><filter action="{action}">oval:fixture:ste:2</filter></set></set>"#
                ),
            )
            .replace(
                "</objects>",
                &format!(r#"<file_object xmlns="{WIN_DEF}" id="oval:fixture:obj:2" version="1"><filepath>C:\Example.dll</filepath></file_object><file_object xmlns="{WIN_DEF}" id="oval:fixture:obj:3" version="1"><filepath>C:\Missing.dll</filepath></file_object></objects>"#),
            )
            .replace(
                "</states>",
                &format!(r#"<file_state xmlns="{WIN_DEF}" id="oval:fixture:ste:2" version="1">{filter}</file_state></states>"#),
            );
        let rules = if variable_filter {
            rules.replace(
                "</oval_definitions>",
                r#"<variables><constant_variable id="oval:fixture:var:1" version="1" datatype="string"><value>Other</value><value>Expected</value></constant_variable></variables></oval_definitions>"#,
            )
        } else {
            rules
        };
        let facts = facts
            .replace(
                r#"<object id="oval:fixture:obj:1" version="1" flag="complete"><reference item_ref="1"/></object>"#,
                r#"<object id="oval:fixture:obj:2" version="1" flag="complete"><reference item_ref="1"/></object><object id="oval:fixture:obj:3" version="1" flag="does not exist"><reference item_ref="2"/></object>"#,
            )
            .replace("</file_item>", "<company>Expected</company></file_item>")
            .replace(
                "</system_data>",
                r#"<file_item xmlns="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#windows" id="2" status="does not exist"></file_item></system_data>"#,
            );
        (facts, rules)
    }

    fn evaluate_details(facts_xml: &str, rules_xml: &str) -> (Outcome, Vec<serde_json::Value>) {
        let facts =
            crate::oval::document(facts_xml.as_bytes(), crate::oval::MAX_RESULTS_FILE, "facts")
                .unwrap();
        let rules = crate::oval::document(
            rules_xml.as_bytes(),
            crate::oval::MAX_DEFINITIONS_FILE,
            "rules",
        )
        .unwrap();
        let engine = Evaluation::new(&rules, &facts).unwrap();
        engine.definition("oval:fixture:def:1")
    }

    fn evaluate(facts_xml: &str, rules_xml: &str) -> Outcome {
        evaluate_details(facts_xml, rules_xml).0
    }

    #[test]
    fn provenance_retains_ten_bounded_criteria() {
        let (facts, rules) = fixture(
            "registry",
            "value",
            Some("example"),
            Some("example"),
            Options {
                definition_ns: WIN_DEF,
                facts_ns: WIN_FACTS,
                ..Options::default()
            },
        );
        let criterion = r#"<criterion test_ref="oval:fixture:tst:1"/>"#;
        let rules = rules.replace(criterion, &criterion.repeat(10));
        let (outcome, details) = evaluate_details(&facts, &rules);
        assert_eq!(outcome, Outcome::True);
        assert_eq!(details.len(), 10);
    }

    #[test]
    fn implements_oval_logical_tables() {
        assert_eq!(
            join_outcomes(&[Outcome::False, Outcome::Error], "AND"),
            Outcome::False
        );
        assert_eq!(
            join_outcomes(&[Outcome::True, Outcome::Unknown], "OR"),
            Outcome::True
        );
        assert_eq!(
            join_outcomes(&[Outcome::True, Outcome::True, Outcome::Unknown], "ONE"),
            Outcome::False
        );
        assert_eq!(
            join_outcomes(
                &[Outcome::True, Outcome::False, Outcome::NotApplicable],
                "XOR"
            ),
            Outcome::True
        );
        assert_eq!(
            join_outcomes(&[Outcome::True, Outcome::False, Outcome::Unknown], "XOR"),
            Outcome::Unknown
        );
        assert_eq!(
            aggregate(&[Outcome::False, Outcome::NotApplicable], "none satisfy"),
            Outcome::True
        );
    }

    #[test]
    fn filters_cache_only_the_current_expression_and_never_the_result() {
        let cache = super::LastPattern::default();
        let check = |pattern: &str, item: &str| compare_scalar(pattern, item, "string", "pattern match", Some(&cache));
        assert_eq!(check("^One$", "One"), Outcome::True);
        assert_eq!(check("^One$", "Two"), Outcome::False);
        assert_eq!(check("(", "One"), Outcome::NotEvaluated);
        assert_eq!(check("(", "Two"), Outcome::NotEvaluated);
        assert_eq!(check("^Two$", "Two"), Outcome::True);
        assert_eq!(check("^Two$", &"x".repeat(4097)), Outcome::NotEvaluated);
        assert_eq!(check(&"x".repeat(2049), "x"), Outcome::NotEvaluated);
        assert_eq!(check("^One$", "Two"), Outcome::False);
        assert_eq!(compare_scalar("^One$", "One", "string", "pattern match", None), Outcome::NotEvaluated);
    }

    #[test]
    fn compares_versions_numbers_booleans_and_relations() {
        assert_eq!(
            compare_scalar("3.1.0", "3-1", "version", "equals", None),
            Outcome::True
        );
        assert_eq!(
            compare_scalar("3.9", "3.10", "version", "less than", None),
            Outcome::False
        );
        assert_eq!(
            compare_scalar("10", "20", "int", "greater than", None),
            Outcome::True
        );
        assert_eq!(
            compare_scalar("true", "1", "boolean", "equals", None),
            Outcome::True
        );
        assert_eq!(
            compare_scalar("Mode", "mode", "string", "case insensitive equals", None),
            Outcome::True
        );
        assert_eq!(
            compare_scalar("3.10", "invalid version", "version", "less than", None),
            Outcome::Unknown
        );
    }

    #[test]
    fn evaluates_recorded_windows_file_version() {
        let (facts, rules) = fixture(
            "file",
            "version",
            Some("8.0.50727.7000"),
            Some("8.0.50727.7051"),
            Options {
                operation: "greater than or equal",
                datatype: Some("version"),
                definition_ns: WIN_DEF,
                facts_ns: WIN_FACTS,
                ..Options::default()
            },
        );
        assert_eq!(evaluate(&facts, &rules), Outcome::True);
    }

    #[test]
    fn registry_patterns_include_lookahead_and_invalid_patterns_skip() {
        for (observed, pattern, expected) in [
            ("2.3", "(?=^2\\.)^2\\.[0-4]$", Outcome::True),
            ("2.8", "(?=^2\\.)^2\\.[0-4]$", Outcome::False),
            ("2.3", "[", Outcome::NotEvaluated),
        ] {
            let (facts, rules) = fixture(
                "registry",
                "value",
                Some(pattern),
                Some(observed),
                Options {
                    operation: "pattern match",
                    definition_ns: WIN_DEF,
                    facts_ns: WIN_FACTS,
                    ..Options::default()
                },
            );
            assert_eq!(evaluate(&facts, &rules), expected);
        }
    }

    #[test]
    fn explicit_negative_items_respect_existence_check() {
        for (existence, expected) in [
            ("at_least_one_exists", Outcome::False),
            ("all_exist", Outcome::False),
            ("none_exist", Outcome::True),
        ] {
            let (facts, rules) = fixture(
                "file",
                "version",
                Some("2.0"),
                Some("1.0"),
                Options {
                    flag: "does not exist",
                    existence,
                    definition_ns: WIN_DEF,
                    facts_ns: WIN_FACTS,
                    ..Options::default()
                },
            );
            let facts = facts
                .replace("status=\"exists\"", "status=\"does not exist\"")
                .replace(
                    "</object></collected_objects>",
                    "<reference item_ref=\"1\"/></object></collected_objects>",
                );
            assert_eq!(evaluate(&facts, &rules), expected);
        }
    }

    // The offline acceptance runner uses this same test binary on the supplied
    // XML pair. It exports only identities and outcomes, never raw host facts.
    #[test]
    fn native_recorded_replay() {
        use sha2::{Digest, Sha256};

        fn replay(facts: &[u8], rules: &[u8]) -> serde_json::Value {
            let definitions = crate::oval::document(
                rules, crate::oval::MAX_DEFINITIONS_FILE, "definitions"
            ).unwrap();
            let characteristics = crate::oval::document(
                facts, crate::oval::MAX_RESULTS_FILE, "facts"
            ).unwrap();
            assert!(definitions.is(DEF, "oval_definitions"));
            assert!(characteristics.is(SC, "oval_system_characteristics"));
            let engine = Evaluation::new(&definitions, &characteristics).unwrap();
            let mut outcomes = Vec::new();
            for (id, rule) in &engine.definitions {
                assert!(crate::oval::valid_id(id, "def"));
                let result = engine.definition(id).0;
                outcomes.push(serde_json::json!([id, rule.attribute("version"), "1", result.as_str()]));
            }
            let mut tests = Vec::new();
            for (id, test) in &engine.tests {
                assert!(crate::oval::valid_id(id, "tst"));
                let (result, reason) = engine.test(id);
                tests.push(serde_json::json!([id, test.attribute("version"), "1", result.as_str(), reason]));
            }
            let mut coverage = crate::oval_evaluator::coverage(&definitions, &characteristics);
            coverage.as_object_mut().unwrap().remove("examples");
            drop(engine);
            drop(characteristics);
            drop(definitions);
            // The same inputs must survive the regular Windows report path,
            // including XML serialization, parsing and separation by class.
            let definitions_round_trip = if coverage.get("diagnostics").is_some() {
                let (_, report) = crate::oval_evaluator::evaluate(facts, rules, Some("windows")).unwrap();
                let mut persisted = std::collections::BTreeMap::new();
                for group in ["results", "policy_results"] {
                    for row in report[group].as_array().unwrap() {
                        let identity = (row["id"].as_str().unwrap(), row["version"].as_str().unwrap(),
                                        row["instance"].as_str().unwrap());
                        assert!(persisted.insert(identity, &row["result"]).is_none());
                    }
                }
                assert_eq!(persisted.len(), outcomes.len());
                for row in &outcomes {
                    let key = (row[0].as_str().unwrap(), row[1].as_str().unwrap(), row[2].as_str().unwrap());
                    assert_eq!(persisted.get(&key).copied(), Some(&row[3]));
                }
                assert_eq!(report["evaluation"]["coverage"]["diagnostics"], coverage["diagnostics"]);
                true
            } else {
                false
            };
            serde_json::json!({
                "definitions_round_trip": definitions_round_trip,
                "facts_sha256":format!("{:x}", Sha256::digest(facts)),
                "rules_sha256":format!("{:x}", Sha256::digest(rules)),
                "definitions":outcomes, "tests":tests, "coverage":coverage,
            })
        }

        let (facts, rules) = fixture("nginxfile", "value_of", Some("value"), Some("value"), Options::default());
        let sample = replay(facts.as_bytes(), rules.as_bytes());
        assert_eq!(sample["definitions"][0][3], "true");
        assert_eq!(sample["tests"][0][3], "true");
        assert!(!sample.to_string().contains("example.test"));
        if let Some(folder) = std::env::var_os("AUDITLEDGER_QA_REPLAY_DIR") {
            use std::{fs, io::Write, path::PathBuf};
            let root = PathBuf::from(folder);
            assert!(root.is_absolute());
            let load = |name: &str, limit: usize| {
                use std::io::Read;
                let mut bytes = Vec::new();
                fs::File::open(root.join(name)).unwrap().take(limit as u64 + 1)
                    .read_to_end(&mut bytes).unwrap();
                assert!(bytes.len() <= limit);
                bytes
            };
            let report = replay(
                &load("facts.xml", crate::oval::MAX_RESULTS_FILE),
                &load("definitions.xml", crate::oval::MAX_DEFINITIONS_FILE),
            );
            let mut output = std::io::BufWriter::new(fs::File::create_new(root.join("native.json")).unwrap());
            serde_json::to_writer(&mut output, &report).unwrap();
            output.flush().unwrap();
        }
    }

    #[test]
    fn complete_item_status_matrix_without_state() {
        let cases: Vec<(String, String, String)> = serde_json::from_str(include_str!(
            "../../tests/oval-existence-cases.json"
        )).unwrap();
        let (facts, rules) = fixture("file", "version", Some("1.0"), Some("1.0"), Options {
            definition_ns: WIN_DEF, facts_ns: WIN_FACTS, ..Options::default()
        });
        let rules = rules.replace(r#"<state state_ref="oval:fixture:ste:1"/>"#, "");
        for (check, statuses, expected) in cases {
            let mut references = String::new();
            let mut items = String::new();
            for (id, status) in (1..).zip(statuses.split(',')) {
                references.push_str(&format!(r#"<reference item_ref="{id}"/>"#));
                items.push_str(&format!(r#"<file_item xmlns="{WIN_FACTS}" id="{id}" status="{status}"/>"#));
            }
            let mut sample = facts.clone();
            let start = sample.find("<system_data>").unwrap() + "<system_data>".len();
            sample.replace_range(start..sample.find("</system_data>").unwrap(), &items);
            let sample = sample.replace(r#"<reference item_ref="1"/>"#, &references);
            let rules = rules.replace("at_least_one_exists", &check);
            assert_eq!(evaluate(&sample, &rules).as_str(), expected, "{check} {statuses}");
        }
    }

    #[test]
    fn file_check_ignores_an_explicitly_absent_candidate_and_records_why() {
        let (facts, rules) = fixture("file", "version", Some("8.0.50727.7000"), Some("8.0.50727.7051"), Options {
            operation: "greater than or equal", datatype: Some("version"),
            definition_ns: WIN_DEF, facts_ns: WIN_FACTS, ..Options::default()
        });
        let sample = facts.replace("</object></collected_objects>",
            r#"<reference item_ref="2"/></object></collected_objects>"#)
            .replace("</system_data>", &format!(
                r#"<file_item xmlns="{WIN_FACTS}" id="2" status="does not exist"/></system_data>"#));
        let (result, rows) = evaluate_details(&sample, &rules);
        assert_eq!(result, Outcome::True, "{rows:?}");
        assert_eq!(rows[0]["items"], serde_json::json!({
            "existing":1, "absent":1, "check":"all", "check_existence":"at_least_one_exists"
        }));
        assert_eq!(evaluate(&sample, &rules.replace("at_least_one_exists", "all_exist")), Outcome::False);
    }

    #[test]
    fn incomplete_object_requires_decisive_evidence() {
        for (check, observed, expected) in [
            ("all", "off", Outcome::Unknown), ("all", "on", Outcome::False),
            ("at least one", "off", Outcome::True), ("at least one", "on", Outcome::Unknown),
            ("only one", "off", Outcome::Unknown), ("none satisfy", "off", Outcome::False),
        ] {
            let (facts, rules) = fixture("nginxfile", "value_of", Some("off"), Some(observed), Options::default());
            let sample = facts.replace(r#"flag="complete""#, r#"flag="incomplete""#);
            let rules = rules.replace(r#"check="all""#, &format!(r#"check="{check}""#));
            assert_eq!(evaluate(&sample, &rules), expected, "{check} {observed}");
        }
    }

    #[test]
    fn bounded_evidence_keeps_the_decisive_negated_branch() {
        let (facts, rules) = fixture("nginxfile", "value_of", Some("off"), Some("off"), Options::default());
        let extra = r#"<criterion test_ref="oval:fixture:tst:1"/>"#.repeat(40);
        let rules = rules.replace("</criteria>", &format!(
            r#"{extra}<criterion test_ref="oval:fixture:tst:2" negate="true"/></criteria>"#));
        let start = rules.find("<nginxfile_test ").unwrap();
        let extra_test = rules[start..rules.find("</tests>").unwrap()]
            .replace("oval:fixture:tst:1", "oval:fixture:tst:2");
        let (result, rows) = evaluate_details(&facts, &rules.replace("</tests>", &format!("{extra_test}</tests>")));
        assert_eq!(result, Outcome::False);
        assert_eq!(rows.len(), 32);
        assert_eq!(rows[0]["id"], "oval:fixture:tst:2");
    }

    #[test]
    fn provenance_retains_late_contributing_unknown_reason() {
        let (facts, rules) = fixture(
            "registry",
            "value",
            Some("expected"),
            Some("expected"),
            Options::default(),
        );
        let mut criteria = String::new();
        for _ in 0..32 {
            criteria.push_str("<criterion test_ref=\"oval:fixture:tst:1\"/>");
        }
        criteria.push_str("<criterion test_ref=\"oval:fixture:tst:2\"/>");
        let rules = rules.replace("</criteria>", &format!("{criteria}</criteria>"));
        let rules = rules.replace(
            "</tests>",
            &format!("<registry_test xmlns=\"{WIN_DEF}\" id=\"oval:fixture:tst:2\" version=\"1\" check=\"all\"><object object_ref=\"oval:fixture:obj:missing\"/></registry_test></tests>"),
        );

        let (outcome, evidence) = evaluate_details(&facts, &rules);

        assert_eq!(outcome, Outcome::Unknown);
        assert!(evidence.iter().any(|row| {
            row["id"] == "oval:fixture:tst:2" && row["reason"] == "object_missing"
        }), "{evidence:?}");
    }

    #[test]
    fn collection_statuses_and_missing_values_keep_their_reasons() {
        for (flag, expected, reason) in [
            ("incomplete", Outcome::Unknown, "collection"),
            ("not applicable", Outcome::NotApplicable, "collection"),
            ("error", Outcome::Error, "collection"),
            ("does not exist", Outcome::False, "collection"),
        ] {
            let (facts, rules) = fixture(
                "nginxfile",
                "value_of",
                Some("off"),
                Some("off"),
                Options {
                    flag,
                    ..Options::default()
                },
            );
            let (actual, evidence) = evaluate_details(&facts, &rules);
            assert_eq!(actual, expected);
            assert_eq!(evidence[0]["reason"], reason);
        }
        let (facts, rules) = fixture(
            "nginxfile",
            "value_of",
            Some("off"),
            None,
            Options::default(),
        );
        let (actual, evidence) = evaluate_details(&facts, &rules);
        assert_eq!(actual, Outcome::Unknown);
        assert_eq!(evidence[0]["reason"], "comparison");
    }

    #[test]
    fn registry_dword_can_match_a_string_state() {
        let (facts, rules) = fixture(
            "registry",
            "value",
            Some("533325"),
            Some("533325"),
            Options {
                definition_ns: WIN_DEF,
                facts_ns: WIN_FACTS,
                ..Options::default()
            },
        );
        let facts = facts.replace(
            "<value datatype=\"string\">533325</value>",
            "<type>reg_dword</type><value datatype=\"int\">533325</value>",
        );
        assert_eq!(evaluate(&facts, &rules), Outcome::True);
    }

    #[test]
    fn standard_criterion_is_skipped_without_becoming_false() {
        let (facts, rules) = fixture(
            "nginxfile",
            "value_of",
            Some("off"),
            Some("off"),
            Options::default(),
        );
        let rules = rules.replace("</criteria></definition>",
            "<criterion test_ref=\"oval:fixture:tst:2\"/></criteria></definition>")
            .replace("</tests>", "<sql57_test xmlns=\"http://oval.mitre.org/XMLSchema/oval-definitions-5#independent\" id=\"oval:fixture:tst:2\"/></tests>");
        let (result, evidence) = evaluate_details(&facts, &rules);
        assert_eq!(result, Outcome::NotEvaluated);
        assert_eq!(evidence[1]["reason"], "standard_oval");
        let rules = rules.replace("criteria operator=\"AND\"", "criteria operator=\"OR\"");
        assert_eq!(evaluate(&facts, &rules), Outcome::True);
        let rules = rules.replace(
            "<criterion test_ref=\"oval:fixture:tst:1\"/>",
            "<criterion test_ref=\"oval:fixture:tst:1\" applicability_check=\"true\"/>",
        );
        assert_eq!(evaluate(&facts, &rules), Outcome::NotEvaluated);
    }

    #[test]
    fn windows_file_requires_a_unique_recorded_variable_binding() {
        let (facts, rules) = fixture(
            "file",
            "version",
            Some("2.0"),
            Some("1.9"),
            Options {
                operation: "less than",
                datatype: Some("version"),
                definition_ns: WIN_DEF,
                facts_ns: WIN_FACTS,
                ..Options::default()
            },
        );
        let rules = rules.replace(
            "<filepath>C:\\Example.dll</filepath>",
            "<filepath var_ref=\"oval:fixture:var:1\">C:\\Example.dll</filepath>",
        );
        let facts = facts.replace("</object></collected_objects>",
            "<variable_value variable_id=\"oval:fixture:var:1\">C:\\Example.dll</variable_value></object></collected_objects>");
        assert_eq!(evaluate(&facts, &rules), Outcome::True);
        let facts = facts.replace("</collected_objects>",
            "<object id=\"oval:fixture:obj:1\" version=\"1\" flag=\"does not exist\" variable_instance=\"2\"/></collected_objects>");
        assert_eq!(evaluate(&facts, &rules), Outcome::NotEvaluated);
    }

    #[test]
    fn recorded_variable_version_requires_matching_variable_identity() {
        let (facts, rules) = fixture(
            "variable",
            "value",
            Some("10.0.19045.3000"),
            Some("10.0.19045.2006"),
            Options {
                datatype: Some("version"),
                operation: "less than",
                definition_ns: IND_DEF,
                facts_ns: IND_FACTS,
                ..Options::default()
            },
        );
        let rules = rules.replace(
            "</variable_object>",
            "<var_ref>oval:fixture:var:1</var_ref></variable_object>",
        );
        let facts = facts.replace("</object></collected_objects>",
            "<variable_value variable_id=\"oval:fixture:var:1\">10.0.19045.2006</variable_value></object></collected_objects>")
            .replace("<value datatype=\"version\">10.0.19045.2006</value>",
                "<var_ref>oval:fixture:var:1</var_ref><value>10.0.19045.2006</value>");
        assert_eq!(evaluate(&facts, &rules), Outcome::True);
        for field in ["var_ref", "value"] {
            let hidden = facts.replace(&format!("<{field}>"), &format!(r#"<{field} mask="1">"#));
            assert_eq!(evaluate(&hidden, &rules), Outcome::Unknown);
            let failed = hidden.replace(r#"mask="1""#, r#"mask="1" status="error""#);
            assert_eq!(evaluate(&failed, &rules), Outcome::Error);
        }
        let facts = facts.replace(
            "<var_ref>oval:fixture:var:1</var_ref><value>",
            "<var_ref>oval:fixture:var:2</var_ref><value>",
        );
        assert_eq!(evaluate(&facts, &rules), Outcome::Unknown);
    }

    #[test]
    fn masked_value_is_distinct_from_an_empty_string_or_an_absent_item() {
        for operation in ["equals", "not equal"] {
            for expected in ["", "expected"] {
                let (facts, rules) = fixture(
                    "registry",
                    "value",
                    Some(expected),
                    Some(""),
                    Options {
                        operation,
                        definition_ns: WIN_DEF,
                        facts_ns: WIN_FACTS,
                        ..Options::default()
                    },
                );
                let clear = if expected.is_empty() == (operation == "equals") {
                    Outcome::True
                } else {
                    Outcome::False
                };
                let rules = rules.replace("<value operation=", r#"<value mask="true" operation="#);
                assert_eq!(evaluate(&facts, &rules), clear);
                for (flag, result) in [
                    ("true", Outcome::Unknown),
                    ("1", Outcome::Unknown),
                    ("false", clear),
                    ("0", clear),
                ] {
                    let marked = facts.replace("<value ", &format!(r#"<value mask="{flag}" "#));
                    assert_eq!(evaluate(&marked, &rules), result);
                }
                let hidden = facts.replace("<value ", r#"<value mask="true" "#);
                let failed = hidden.replace("<value ", r#"<value status="error" "#);
                assert_eq!(evaluate(&failed, &rules), Outcome::Error);
                let existence = rules.replace(r#"<state state_ref="oval:fixture:ste:1"/>"#, "");
                assert_eq!(evaluate(&hidden, &existence), Outcome::True);
            }
        }
    }

    #[test]
    fn masked_filter_cannot_include_or_exclude_an_item() {
        for action in ["include", "exclude"] {
            for variable in [false, true] {
                let (facts, rules) = set_fixture(action, variable);
                let hidden = facts.replace("<company>", r#"<company mask="1">"#);
                assert_eq!(evaluate(&hidden, &rules), Outcome::Unknown);
            }
        }
    }

    #[test]
    fn masked_registry_components_cannot_form_a_partial_variable() {
        let (facts, rules) = fixture(
            "registry",
            "value",
            Some("visible"),
            Some("visible"),
            Options {
                definition_ns: WIN_DEF,
                facts_ns: WIN_FACTS,
                ..Options::default()
            },
        );
        let rules = rules.replace(
            "</oval_definitions>",
            r#"<variables>
                <local_variable id="oval:fixture:var:1" version="1" datatype="string">
                    <unique><object_component object_ref="oval:fixture:obj:1" item_field="value"/></unique>
                </local_variable>
                <local_variable id="oval:fixture:var:2" version="1" datatype="string">
                    <concat><literal_component>x</literal_component><variable_component var_ref="oval:fixture:var:1"/></concat>
                </local_variable>
                <local_variable id="oval:fixture:var:3" version="1" datatype="string">
                    <concat><literal_component>x</literal_component><object_component object_ref="oval:fixture:obj:1" item_field="value"/></concat>
                </local_variable>
            </variables></oval_definitions>"#,
        );
        let rules = crate::oval::document(
            rules.as_bytes(),
            crate::oval::MAX_DEFINITIONS_FILE,
            "rules",
        ).unwrap();
        for (flags, failure) in [
            (r#"mask="0""#, None),
            (r#"mask="true""#, Some(Outcome::Unknown)),
            (r#"mask="1" status="error""#, Some(Outcome::Error)),
        ] {
            let facts = facts.replace(
                "</registry_item>",
                &format!("<value {flags}>extra</value></registry_item>"),
            );
            let facts = crate::oval::document(
                facts.as_bytes(),
                crate::oval::MAX_RESULTS_FILE,
                "facts",
            ).unwrap();
            let engine = Evaluation::new(&rules, &facts).unwrap();
            for (id, prefix) in [(1, ""), (2, "x"), (3, "x")] {
                let values = engine.string_variable(&format!("oval:fixture:var:{id}"));
                let expected = match failure {
                    Some(status) => Err(status),
                    None => Ok(vec![format!("{prefix}visible"), format!("{prefix}extra")]),
                };
                assert_eq!(values, expected);
            }
        }
    }

    #[test]
    fn xsi_nil_entities_are_never_compared_as_literal_values() {
        let (facts, rules) = fixture(
            "nginxfile",
            "value_of",
            Some("off"),
            Some("off"),
            Options::default(),
        );
        let rules = rules.replace("<value_of operation=",
            "<value_of xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:nil=\"true\" operation=");
        assert_eq!(evaluate(&facts, &rules), Outcome::NotEvaluated);
    }

    #[test]
    fn cmdlet_records_match_fields_within_each_record() {
        let (facts, rules) = fixture(
            "cmdlet",
            "value",
            None,
            None,
            Options {
                datatype: Some("record"),
                definition_ns: WIN_DEF,
                facts_ns: WIN_FACTS,
                ..Options::default()
            },
        );
        let rules = rules.replace("<value operation=\"equals\" datatype=\"record\"></value>",
            "<value operation=\"equals\" datatype=\"record\" entity_check=\"at least one\"><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-definitions-5\" name=\"name\" operation=\"pattern match\">^Example\\.App$</field><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-definitions-5\" name=\"version\" datatype=\"version\" operation=\"less than\">2.0</field></value>");
        let facts = facts.replace("</cmdlet_item>",
            "<value datatype=\"record\"><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5\" name=\"name\">Example.App</field><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5\" name=\"version\">2.5</field></value><value datatype=\"record\"><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5\" name=\"name\">Example.Other</field><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5\" name=\"version\">1.5</field></value></cmdlet_item>");
        assert_eq!(evaluate(&facts, &rules), Outcome::False);
        let facts = facts.replace(
            "name=\"version\">2.5</field>",
            "name=\"version\">1.5</field>",
        );
        assert_eq!(evaluate(&facts, &rules), Outcome::True);
    }

    #[test]
    fn defender_platform_alias_requires_exact_selected_property() {
        let (facts, rules) = fixture(
            "cmdlet",
            "value",
            None,
            None,
            Options {
                datatype: Some("record"),
                definition_ns: WIN_DEF,
                facts_ns: WIN_FACTS,
                ..Options::default()
            },
        );
        let rules = rules.replace("<value operation=\"equals\" datatype=\"record\"></value>",
            "<value operation=\"equals\" datatype=\"record\"><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-definitions-5\" name=\"version\" datatype=\"version\" operation=\"less than\">4.18.23110.3</field></value>");
        let facts = facts.replace("</cmdlet_item>",
            "<verb>Get</verb><noun>MpComputerStatus</noun><select datatype=\"record\"><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5\" name=\"property\">AMProductVersion</field></select><value datatype=\"record\"><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5\" name=\"amproductversion\">4.18.26100.4</field></value></cmdlet_item>");
        assert_eq!(evaluate(&facts, &rules), Outcome::False);
        let facts = facts.replace("4.18.26100.4", "4.18.22000.1");
        assert_eq!(evaluate(&facts, &rules), Outcome::True);
        for (source, hidden) in [
            ("<verb>", r#"<verb mask="1">"#),
            ("<noun>", r#"<noun mask="true">"#),
            ("<select ", r#"<select mask="1" "#),
            (r#"name="property""#, r#"name="property" mask="1""#),
            ("<value ", r#"<value mask="true" "#),
            (r#"name="amproductversion""#, r#"name="amproductversion" mask="1""#),
        ] {
            assert_eq!(evaluate(&facts.replace(source, hidden), &rules), Outcome::Unknown);
        }
        let facts = facts.replace("AMProductVersion", "AMEngineVersion");
        assert_eq!(evaluate(&facts, &rules), Outcome::Error);
    }

    #[test]
    fn wmi_record_field_without_datatype_uses_actual_scalar_type() {
        let (facts, rules) = fixture(
            "wmi57",
            "result",
            None,
            None,
            Options {
                datatype: Some("record"),
                definition_ns: WIN_DEF,
                facts_ns: WIN_FACTS,
                ..Options::default()
            },
        );
        let rules = rules.replace(
            "<result operation=\"equals\" datatype=\"record\"></result>",
            "<result operation=\"equals\" datatype=\"record\"><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-definitions-5\" name=\"domainrole\">1</field></result>",
        );
        let facts = facts.replace(
            "</wmi57_item>",
            "<result datatype=\"record\"><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5\" name=\"domainrole\" datatype=\"int\">0</field></result></wmi57_item>",
        );
        assert_eq!(evaluate(&facts, &rules), Outcome::False);
        let facts = facts.replace("datatype=\"int\">0</field>", "datatype=\"int\">1</field>");
        assert_eq!(evaluate(&facts, &rules), Outcome::True);
        for (parent, child, status, expected) in [
            ("false", "0", "exists", Outcome::True),
            ("true", "false", "exists", Outcome::Unknown),
            ("1", "0", "exists", Outcome::Unknown),
            ("0", "true", "exists", Outcome::Unknown),
            ("false", "1", "exists", Outcome::Unknown),
            ("0", "1", "error", Outcome::Error),
        ] {
            let marked = facts
                .replace("<result ", &format!(r#"<result mask="{parent}" "#))
                .replace("<field ", &format!(r#"<field mask="{child}" status="{status}" "#));
            assert_eq!(evaluate(&marked, &rules), expected);
        }
        let rules = rules.replace(
            "name=\"domainrole\">1</field>",
            "name=\"domainrole\" datatype=\"string\">1</field>",
        );
        assert_eq!(evaluate(&facts, &rules), Outcome::Unknown);
    }

    #[test]
    fn wmi_pattern_match_uses_text_without_erasing_explicit_type_mismatches() {
        let (facts, rules) = fixture(
            "wmi57",
            "result",
            None,
            None,
            Options {
                datatype: Some("record"),
                definition_ns: WIN_DEF,
                facts_ns: WIN_FACTS,
                ..Options::default()
            },
        );
        let rules = rules.replace(
            "<result operation=\"equals\" datatype=\"record\"></result>",
            "<result operation=\"equals\" datatype=\"record\"><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-definitions-5\" name=\"domainrole\" operation=\"pattern match\">^[4-5]$</field></result>",
        );
        let facts = facts.replace(
            "</wmi57_item>",
            "<result datatype=\"record\"><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5\" name=\"domainrole\" datatype=\"int\">0</field></result></wmi57_item>",
        );
        assert_eq!(evaluate(&facts, &rules), Outcome::False);
        let facts = facts.replace("datatype=\"int\">0</field>", "datatype=\"int\">4</field>");
        assert_eq!(evaluate(&facts, &rules), Outcome::True);
        let rules = rules.replace(
            "operation=\"pattern match\">",
            "operation=\"pattern match\" datatype=\"string\">",
        );
        assert_eq!(evaluate(&facts, &rules), Outcome::Unknown);
    }

    #[test]
    fn xmlfilecontent_recorded_error_precedes_unsupported_xpath_semantics() {
        let (facts, rules) = fixture(
            "xmlfilecontent",
            "xpath",
            Some("/root/value"),
            None,
            Options {
                flag: "error",
                definition_ns: IND_DEF,
                facts_ns: IND_FACTS,
                ..Options::default()
            },
        );
        let (outcome, evidence) = evaluate_details(&facts, &rules);
        assert_eq!(outcome, Outcome::Error);
        assert_eq!(evidence[0]["reason"], "collection");

        let rules = rules.replace(
            "<xmlfilecontent_object ",
            "<xmlfilecontent_object var_ref=\"oval:fixture:var:1\" ",
        );
        let facts = facts.replace(
            "</object></collected_objects>",
            "<variable_value variable_id=\"oval:fixture:var:1\">/root/value</variable_value></object></collected_objects>",
        );
        let (outcome, evidence) = evaluate_details(&facts, &rules);
        assert_eq!(outcome, Outcome::Error);
        assert_eq!(evidence[0]["reason"], "collection");

        let (facts, rules) = fixture(
            "xmlfilecontent",
            "xpath",
            Some("/root/value"),
            None,
            Options {
                definition_ns: IND_DEF,
                facts_ns: IND_FACTS,
                ..Options::default()
            },
        );
        assert_eq!(evaluate(&facts, &rules), Outcome::NotEvaluated);
    }

    #[test]
    fn wmi_record_resolves_bounded_literal_pattern_variables() {
        let (facts, rules) = fixture(
            "wmi57",
            "result",
            None,
            None,
            Options {
                datatype: Some("record"),
                definition_ns: WIN_DEF,
                facts_ns: WIN_FACTS,
                ..Options::default()
            },
        );
        let rules = rules.replace("<result operation=\"equals\" datatype=\"record\"></result>",
            "<result operation=\"equals\" datatype=\"record\"><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-definitions-5\" name=\"name\" operation=\"pattern match\" var_ref=\"oval:fixture:var:2\" var_check=\"at least one\"/></result>")
            .replace("</oval_definitions>", "<variables><constant_variable id=\"oval:fixture:var:1\" version=\"1\" datatype=\"string\"><value>One</value><value>Two</value></constant_variable><local_variable id=\"oval:fixture:var:2\" version=\"1\" datatype=\"string\"><concat><literal_component>^</literal_component><variable_component var_ref=\"oval:fixture:var:1\"/><literal_component>$</literal_component></concat></local_variable></variables></oval_definitions>");
        let facts = facts.replace("</wmi57_item>",
            "<result datatype=\"record\"><field xmlns=\"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5\" name=\"name\">Other</field></result></wmi57_item>");
        assert_eq!(evaluate(&facts, &rules), Outcome::False);
        let facts = facts.replace("name=\"name\">Other</field>", "name=\"name\">Two</field>");
        assert_eq!(evaluate(&facts, &rules), Outcome::True);
        let rules = rules.replace(
            "variable_component var_ref=\"oval:fixture:var:1\"",
            "variable_component var_ref=\"oval:fixture:var:2\"",
        );
        assert_eq!(evaluate(&facts, &rules), Outcome::NotEvaluated);
    }

    #[test]
    fn union_keeps_confirmed_items_across_not_applicable_branches() {
        let (facts, rules) = set_fixture("include", false);
        let updated = facts.replace(
            r#"flag="does not exist"><reference item_ref="2"/>"#,
            r#"flag="not applicable">"#,
        );
        assert_ne!(facts, updated);
        let reversed = rules.replace(
            "obj:2</object_reference><object_reference>oval:fixture:obj:3",
            "obj:3</object_reference><object_reference>oval:fixture:obj:2",
        );
        assert_ne!(rules, reversed);
        for profile in [&rules, &reversed] {
            assert_eq!(evaluate(&updated, profile), Outcome::True);
            for (flag, expected) in [("does not exist", Outcome::False),
                ("not applicable", Outcome::NotApplicable), ("error", Outcome::Error),
                ("not collected", Outcome::Unknown)] {
                let pair = updated.replace(
                    r#"flag="complete"><reference item_ref="1"/>"#,
                    &format!(r#"flag="{flag}">"#),
                );
                assert_eq!(evaluate(&pair, profile), expected, "{flag}");
            }
        }
    }

    #[test]
    fn union_flags_follow_the_oval_collection_table() {
        let flags = ["error", "complete", "incomplete", "does not exist", "not collected", "not applicable"];
        let table = ["000000", "012121", "022222", "012323", "022244", "012345"];
        for (left, row) in flags.into_iter().zip(table) {
            for (right, expected) in flags.into_iter().zip(row.bytes()) {
                assert_eq!(
                    super::union_flag(left, right),
                    Some(flags[usize::from(expected - b'0')]),
                    "{left} + {right}",
                );
            }
        }
        assert_eq!(super::union_flag("unknown status", "complete"), None);
    }

    #[test]
    fn set_references_apply_filters_and_keep_provenance() {
        let (facts, rules) = set_fixture("include", false);
        let (outcome, evidence) = evaluate_details(&facts, &rules);
        assert_eq!(outcome, Outcome::True);
        assert_eq!(evidence[0]["reason"], "comparison");
        let facts = facts.replace("<company>Expected</company>", "<company>Other</company>");
        let (outcome, evidence) = evaluate_details(&facts, &rules);
        assert_eq!(outcome, Outcome::False);
        assert_eq!(evidence[0]["reason"], "collection");

        let (facts, rules) = set_fixture("exclude", false);
        let default_action = rules.replace(" action=\"exclude\"", "");
        assert_ne!(default_action, rules);
        assert_eq!(evaluate(&facts, &rules), Outcome::False);
        assert_eq!(evaluate(&facts, &default_action), Outcome::False);
        let facts = facts.replace("<company>Expected</company>", "<company>Other</company>");
        assert_eq!(evaluate(&facts, &rules), Outcome::True);
        assert_eq!(evaluate(&facts, &default_action), Outcome::True);

        let (facts, rules) = set_fixture("include", true);
        assert_eq!(evaluate(&facts, &rules), Outcome::True);
        let facts = facts.replace("<company>Expected</company>", "<company>Unmatched</company>");
        assert_eq!(evaluate(&facts, &rules), Outcome::False);
    }

    #[test]
    fn set_resolution_preserves_unknown_and_merges_variable_instances() {
        let (facts, rules) = set_fixture("include", false);
        let facts = facts.replace("<company>Expected</company>", "");
        let (outcome, evidence) = evaluate_details(&facts, &rules);
        assert_eq!(outcome, Outcome::Unknown);
        assert_eq!(evidence[0]["reason"], "collection");

        let (facts, rules) = set_fixture("include", false);
        let facts = facts
            .replace(
                r#"<object id="oval:fixture:obj:2" version="1" flag="complete"><reference item_ref="1"/></object>"#,
                r#"<object id="oval:fixture:obj:2" version="1" flag="does not exist"><reference item_ref="1"/></object>"#,
            )
            .replace(r#"id="1" status="exists""#, r#"id="1" status="does not exist""#)
            .replace(
                "</collected_objects>",
                r#"<object id="oval:fixture:obj:2" version="1" flag="complete" variable_instance="2"><reference item_ref="3"/><variable_value variable_id="oval:fixture:var:path">second</variable_value></object></collected_objects>"#,
            )
            .replace(
                "</system_data>",
                r#"<file_item xmlns="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#windows" id="3" status="exists"><version datatype="version">1.5</version><company>Expected</company></file_item></system_data>"#,
            );
        let (outcome, evidence) = evaluate_details(&facts, &rules);
        assert_eq!(outcome, Outcome::True);
        assert_eq!(evidence[0]["reason"], "comparison");

        let (facts, rules) = set_fixture("include", false);
        let facts = facts.replace(
            r#"<object id="oval:fixture:obj:2" version="1" flag="complete"><reference item_ref="1"/></object>"#,
            "",
        );
        let (outcome, evidence) = evaluate_details(&facts, &rules);
        assert_eq!(outcome, Outcome::Unknown);
        assert_eq!(evidence[0]["reason"], "object_missing");

        let (facts, rules) = set_fixture("include", false);
        let facts = facts.replace(
            r#"<object id="oval:fixture:obj:2" version="1" flag="complete"><reference item_ref="1"/></object>"#,
            r#"<object id="oval:fixture:obj:2" version="1" flag="complete"></object>"#,
        );
        let (outcome, evidence) = evaluate_details(&facts, &rules);
        assert_eq!(outcome, Outcome::Unknown);
        assert_eq!(evidence[0]["reason"], "item_missing");

        let (facts, rules) = set_fixture("include", false);
        let rules = rules.replace(
            "<set><object_reference>",
            "<set><set></set><object_reference>",
        );
        let (outcome, evidence) = evaluate_details(&facts, &rules);
        assert_eq!(outcome, Outcome::NotEvaluated);
        assert_eq!(evidence[0]["reason"], "unsupported");
    }

    #[test]
    fn set_object_merges_its_own_recorded_variable_instances() {
        let (facts, rules) = set_fixture("include", false);
        let facts = facts
            .replace(
                "</collected_objects>",
                r#"<object id="oval:fixture:obj:1" version="1" flag="does not exist" variable_instance="1"><reference item_ref="2"/><variable_value variable_id="oval:fixture:var:path">first</variable_value></object><object id="oval:fixture:obj:1" version="1" flag="complete" variable_instance="2"><reference item_ref="3"/><variable_value variable_id="oval:fixture:var:path">second</variable_value></object></collected_objects>"#,
            )
            .replace(
                "</system_data>",
                r#"<file_item xmlns="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#windows" id="3" status="exists"><version datatype="version">1.5</version><company>Expected</company></file_item></system_data>"#,
            );
        let (outcome, evidence) = evaluate_details(&facts, &rules);
        assert_eq!(outcome, Outcome::True);
        assert_eq!(evidence[0]["reason"], "comparison");
    }
}
