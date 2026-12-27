use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use quick_xml::{NsReader, events::Event, name::ResolveResult};
use serde_json::{Map, Value, json};

use crate::auth::AuthError;

pub(crate) const RESULTS_NS: &str = "http://oval.mitre.org/XMLSchema/oval-results-5";
pub(crate) const DEFINITIONS_NS: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5";
pub(crate) const CHARACTERISTICS_NS: &str =
    "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5";
pub(crate) const COMMON_NS: &str = "http://oval.mitre.org/XMLSchema/oval-common-5";
pub(crate) const MAX_RESULTS_FILE: usize = 16 * 1024 * 1024;
pub(crate) const MAX_DEFINITIONS_FILE: usize = 160 * 1024 * 1024;
pub(crate) const MAX_DEFINITIONS: usize = 80_000;
pub(crate) const RESULTS: &[&str] = &[
    "true",
    "false",
    "unknown",
    "error",
    "not evaluated",
    "not applicable",
];

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

#[derive(Debug, Default, Clone)]
pub(crate) struct XmlNode {
    pub namespace: String,
    pub name: String,
    pub attributes: BTreeMap<String, String>,
    pub children: Vec<XmlNode>,
    pub text: String,
}

impl XmlNode {
    pub fn is(&self, namespace: &str, name: &str) -> bool {
        self.namespace == namespace && self.name == name
    }
    pub fn attribute(&self, name: &str) -> &str {
        self.attributes.get(name).map(String::as_str).unwrap_or("")
    }
    pub fn child(&self, namespace: &str, name: &str) -> Option<&XmlNode> {
        self.children.iter().find(|node| node.is(namespace, name))
    }
    pub fn child_mut(&mut self, namespace: &str, name: &str) -> Option<&mut XmlNode> {
        self.children
            .iter_mut()
            .find(|node| node.is(namespace, name))
    }
    pub fn children<'a>(
        &'a self,
        namespace: &'a str,
        name: &'a str,
    ) -> impl Iterator<Item = &'a XmlNode> {
        self.children
            .iter()
            .filter(move |node| node.is(namespace, name))
    }
    pub fn path(&self, path: &[(&str, &str)]) -> Option<&XmlNode> {
        let mut node = self;
        for (namespace, name) in path {
            node = node.child(namespace, name)?;
        }
        Some(node)
    }
    pub fn nodes(&self) -> Vec<&XmlNode> {
        fn walk<'a>(node: &'a XmlNode, output: &mut Vec<&'a XmlNode>) {
            output.push(node);
            for child in &node.children {
                walk(child, output);
            }
        }
        let mut output = Vec::new();
        walk(self, &mut output);
        output
    }
    pub fn descendants<'a>(&'a self, namespace: &str, name: &str) -> Vec<&'a XmlNode> {
        fn walk<'a>(node: &'a XmlNode, namespace: &str, name: &str, output: &mut Vec<&'a XmlNode>) {
            for child in &node.children {
                if child.is(namespace, name) {
                    output.push(child);
                }
                walk(child, namespace, name, output);
            }
        }
        let mut output = Vec::new();
        walk(self, namespace, name, &mut output);
        output
    }
}

// Resolve nil by its namespace, since an XML producer can use any prefix.
// A look-alike attribute must never turn a value query into a key-only query.
fn attribute_name(reader: &NsReader<&[u8]>, key: quick_xml::name::QName<'_>) -> String {
    if key.as_ref().ends_with(b":nil") {
        let (ns, _) = reader.resolve_attribute(key);
        if matches!(ns, ResolveResult::Bound(namespace)
            if namespace.as_ref() == b"http://www.w3.org/2001/XMLSchema-instance")
        {
            return "xsi:nil".into();
        }
        if key.as_ref() == b"xsi:nil" {
            return "{unresolved}nil".into();
        }
    }
    String::from_utf8_lossy(key.as_ref()).into_owned()
}

pub(crate) fn document(
    data: &[u8],
    limit: usize,
    message: &'static str,
) -> Result<XmlNode, AuthError> {
    if data.is_empty() || data.len() > limit {
        return Err(invalid(message));
    }
    let content = std::str::from_utf8(data).map_err(|_| invalid(message))?;
    if content.contains("<!DOCTYPE") || content.contains("<!ENTITY") {
        return Err(invalid(message));
    }
    let mut reader = NsReader::from_str(content);
    reader.config_mut().check_end_names = true;
    reader.config_mut().allow_dangling_amp = false;
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut root = None;
    let mut nodes = 0usize;
    loop {
        let (resolved, event) = reader.read_resolved_event().map_err(|_| invalid(message))?;
        match event {
            Event::Start(start) => {
                let namespace = match resolved {
                    ResolveResult::Bound(namespace) => {
                        String::from_utf8_lossy(namespace.as_ref()).into_owned()
                    }
                    ResolveResult::Unbound => String::new(),
                    ResolveResult::Unknown(_) => return Err(invalid(message)),
                };
                let mut node = XmlNode {
                    namespace,
                    name: String::from_utf8_lossy(start.local_name().as_ref()).into_owned(),
                    ..Default::default()
                };
                for attribute in start.attributes().with_checks(true) {
                    let attribute = attribute.map_err(|_| invalid(message))?;
                    let key = attribute_name(&reader, attribute.key);
                    let value = attribute
                        .unescape_value()
                        .map_err(|_| invalid(message))?
                        .into_owned();
                    if node.attributes.insert(key, value).is_some() || node.attributes.len() > 64 {
                        return Err(invalid(message));
                    }
                }
                stack.push(node);
                nodes += 1;
            }
            Event::Empty(start) => {
                let namespace = match resolved {
                    ResolveResult::Bound(namespace) => {
                        String::from_utf8_lossy(namespace.as_ref()).into_owned()
                    }
                    ResolveResult::Unbound => String::new(),
                    ResolveResult::Unknown(_) => return Err(invalid(message)),
                };
                let mut node = XmlNode {
                    namespace,
                    name: String::from_utf8_lossy(start.local_name().as_ref()).into_owned(),
                    ..Default::default()
                };
                for attribute in start.attributes().with_checks(true) {
                    let attribute = attribute.map_err(|_| invalid(message))?;
                    let key = attribute_name(&reader, attribute.key);
                    let value = attribute
                        .unescape_value()
                        .map_err(|_| invalid(message))?
                        .into_owned();
                    if node.attributes.insert(key, value).is_some() || node.attributes.len() > 64 {
                        return Err(invalid(message));
                    }
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else if root.replace(node).is_some() {
                    return Err(invalid(message));
                }
                nodes += 1;
            }
            Event::Text(text) => {
                if let Some(node) = stack.last_mut() {
                    node.text
                        .push_str(&text.xml_content().map_err(|_| invalid(message))?);
                }
            }
            Event::CData(text) => {
                if let Some(node) = stack.last_mut() {
                    node.text
                        .push_str(&text.decode().map_err(|_| invalid(message))?);
                }
            }
            Event::GeneralRef(reference) => {
                let node = stack.last_mut().ok_or_else(|| invalid(message))?;
                let name: &[u8] = reference.as_ref();
                let resolved = match name {
                    b"amp" => '&',
                    b"lt" => '<',
                    b"gt" => '>',
                    b"quot" => '"',
                    b"apos" => '\'',
                    _ => reference
                        .resolve_char_ref()
                        .map_err(|_| invalid(message))?
                        .ok_or_else(|| invalid(message))?,
                };
                node.text.push(resolved);
            }
            Event::End(_) => {
                let node = stack.pop().ok_or_else(|| invalid(message))?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else if root.replace(node).is_some() {
                    return Err(invalid(message));
                }
            }
            Event::DocType(_) => return Err(invalid(message)),
            Event::Eof => break,
            _ => {}
        }
        if stack.len() > 64 || nodes > 2_000_000 {
            return Err(invalid(message));
        }
    }
    if !stack.is_empty() {
        return Err(invalid(message));
    }
    let root = root.ok_or_else(|| invalid(message))?;
    if !root
        .descendants("http://www.w3.org/2001/XInclude", "include")
        .is_empty()
    {
        return Err(invalid(message));
    }
    Ok(root)
}

pub(crate) fn label(value: &str, length: usize) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(length)
        .collect()
}

pub(crate) fn positive(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 18
        && !value.starts_with('0')
        && value.bytes().all(|byte| byte.is_ascii_digit())
}

pub(crate) fn valid_id(value: &str, kind: &str) -> bool {
    let Some(rest) = value.strip_prefix("oval:") else {
        return false;
    };
    let Some((namespace, number)) = rest.rsplit_once(&format!(":{kind}:")) else {
        return false;
    };
    !namespace.is_empty()
        && namespace.len() <= 110
        && namespace
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        && positive(number)
}

fn reference(value: &str) -> bool {
    if let Some(number) = value.strip_prefix("CVE-") {
        let Some((year, sequence)) = number.split_once('-') else {
            return false;
        };
        return year.len() == 4
            && year.bytes().all(|byte| byte.is_ascii_digit())
            && (4..=19).contains(&sequence.len())
            && sequence.bytes().all(|byte| byte.is_ascii_digit());
    }
    if let Some(number) = value.strip_prefix("BDU:") {
        let Some((year, sequence)) = number.split_once('-') else {
            return false;
        };
        return year.len() == 4
            && year.bytes().all(|byte| byte.is_ascii_digit())
            && (1..=12).contains(&sequence.len())
            && sequence.bytes().all(|byte| byte.is_ascii_digit());
    }
    false
}

pub(crate) fn addresses(info: Option<&XmlNode>) -> Vec<String> {
    let mut result = BTreeSet::new();
    if let Some(interfaces) = info.and_then(|node| node.child(CHARACTERISTICS_NS, "interfaces")) {
        for interface in interfaces.children(CHARACTERISTICS_NS, "interface") {
            for name in ["ip_address", "ipv6_address"] {
                for entry in interface.children(CHARACTERISTICS_NS, name) {
                    if let Ok(address) = entry.text.trim().parse::<IpAddr>() {
                        result.insert(address.to_string());
                    }
                }
            }
        }
    }
    result.into_iter().collect()
}

pub(crate) fn system_metadata(info: Option<&XmlNode>) -> Map<String, Value> {
    let text = |name: &str| {
        info.and_then(|node| node.child(CHARACTERISTICS_NS, name))
            .map(|node| label(&node.text, 160))
            .unwrap_or_default()
    };
    let mut result = Map::new();
    result.insert("host".into(), json!(text("primary_host_name")));
    result.insert("os".into(), json!(text("os_name")));
    result.insert("addresses".into(), json!(addresses(info)));
    result
}

fn definition_metadata(
    root: &XmlNode,
    definitions_root: Option<&XmlNode>,
) -> Result<BTreeMap<(String, String), Value>, AuthError> {
    let container = if let Some(definitions) = definitions_root {
        definitions.child(DEFINITIONS_NS, "definitions")
    } else {
        root.child(DEFINITIONS_NS, "oval_definitions")
            .and_then(|node| node.child(DEFINITIONS_NS, "definitions"))
    };
    let definitions = container
        .map(|node| {
            node.children(DEFINITIONS_NS, "definition")
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if definitions.len() > MAX_DEFINITIONS {
        return Err(invalid("Слишком много определений OVAL."));
    }
    let mut records = BTreeMap::new();
    for item in definitions {
        let key = (
            item.attribute("id").to_owned(),
            item.attribute("version").to_owned(),
        );
        if records.contains_key(&key) {
            return Err(invalid("Вложенное определение OVAL повторяется."));
        }
        let metadata = item.child(DEFINITIONS_NS, "metadata");
        let mut references = Vec::new();
        let mut record = Map::new();
        if let Some(metadata) = metadata {
            for node in metadata.children(DEFINITIONS_NS, "reference") {
                let id = node.attribute("ref_id");
                if reference(id) {
                    references.push(id.to_owned());
                }
            }
            for (field, path, limit) in [
                ("description", &[(DEFINITIONS_NS, "description")][..], 2400),
                (
                    "remediation",
                    &[(DEFINITIONS_NS, "bdu"), (DEFINITIONS_NS, "remediation")][..],
                    2400,
                ),
                (
                    "severity",
                    &[(DEFINITIONS_NS, "bdu"), (DEFINITIONS_NS, "severity")][..],
                    40,
                ),
            ] {
                if let Some(value) = metadata
                    .path(path)
                    .map(|node| label(&node.text, limit))
                    .filter(|value| !value.is_empty())
                {
                    record.insert(field.into(), json!(value));
                }
            }
            for field in ["cvssv40", "cvssv31", "cvssv30", "cvssv20"] {
                if let Some(value) = metadata
                    .path(&[(DEFINITIONS_NS, "bdu"), (DEFINITIONS_NS, field)])
                    .map(|node| label(&node.text, 256))
                    .filter(|value| !value.is_empty())
                {
                    record.insert("cvss".into(), json!(value));
                    break;
                }
            }
            let products = metadata
                .children(DEFINITIONS_NS, "affected")
                .flat_map(|node| node.children(DEFINITIONS_NS, "product"))
                .map(|node| label(&node.text, 160))
                .filter(|value| !value.is_empty())
                .collect::<Vec<_>>();
            if !products.is_empty() {
                record.insert("products".into(), json!(products));
            }
        }
        record.insert("class".into(), json!(item.attribute("class")));
        record.insert(
            "title".into(),
            json!(
                metadata
                    .and_then(|node| node.child(DEFINITIONS_NS, "title"))
                    .map(|node| label(&node.text, 160))
                    .unwrap_or_default()
            ),
        );
        record.insert("references".into(), json!(references));
        records.insert(key, Value::Object(record));
    }
    Ok(records)
}

/// Historical vulnerability rows omit the class. New unclassified rows must
/// remain explicit so downstream consumers never promote them to findings.
pub(crate) fn is_vulnerability(row: &Value) -> bool {
    row.get("class").map_or(true, |class| class == "vulnerability")
}

pub(crate) fn parse(data: &[u8], definitions: Option<&[u8]>) -> Result<Value, AuthError> {
    let root = document(
        data,
        MAX_RESULTS_FILE,
        "Файл OVAL Results пуст, повреждён или превышает 16 МиБ.",
    )?;
    if !root.is(RESULTS_NS, "oval_results") {
        return Err(invalid("Ожидается XML отчёта OVAL Results 5."));
    }
    let definitions_root = definitions
        .map(|data| {
            document(
                data,
                MAX_DEFINITIONS_FILE,
                "Ожидается OVAL Definitions до 160 МиБ без внешних включений.",
            )
        })
        .transpose()?;
    if let Some(root) = &definitions_root {
        if !root.is(DEFINITIONS_NS, "oval_definitions") {
            return Err(invalid("Ожидается OVAL Definitions 5."));
        }
    }
    // Count by local name first so a second container in a different
    // namespace cannot disappear before the uniqueness check.
    fn result_container<'a>(parent: &'a XmlNode, name: &str) -> Option<&'a XmlNode> {
        let mut nodes = parent.children.iter().filter(|node| node.name == name);
        let node = nodes.next()?;
        (node.namespace == RESULTS_NS && nodes.next().is_none()).then_some(node)
    }
    // The XML reader already limits depth. Walk extensions as well, since a
    // second results section or row can otherwise be hidden inside one.
    fn misplaced_results(parent: &XmlNode) -> bool {
        parent.children.iter().any(|node| {
            let misplaced = node.namespace == RESULTS_NS
                && match node.name.as_str() {
                    "oval_results" => true,
                    "results" => !parent.is(RESULTS_NS, "oval_results"),
                    "system" => !parent.is(RESULTS_NS, "results"),
                    "definitions" => !parent.is(RESULTS_NS, "system"),
                    "definition" => !parent.is(RESULTS_NS, "definitions"),
                    _ => false,
                };
            misplaced || misplaced_results(node)
        })
    }
    if misplaced_results(&root) {
        return Err(invalid("Нарушена структура разделов отчёта OVAL Results."));
    }
    let Some(system) =
        result_container(&root, "results").and_then(|results| result_container(results, "system"))
    else {
        return Err(invalid(
            "Для привязки к проекту отчёт OVAL должен описывать один узел.",
        ));
    };
    let Some(definitions) = result_container(system, "definitions") else {
        return Err(invalid(
            "В отчёте OVAL требуется один раздел definitions в пространстве имён Results.",
        ));
    };
    let items = &definitions.children;
    if items.is_empty() || items.len() > MAX_DEFINITIONS {
        return Err(invalid(
            "В отчёте должно быть от 1 до 80 000 результатов OVAL.",
        ));
    }
    let metadata = definition_metadata(&root, definitions_root.as_ref())?;
    let info = system.path(&[
        (CHARACTERISTICS_NS, "oval_system_characteristics"),
        (CHARACTERISTICS_NS, "system_info"),
    ]);
    let mut report = system_metadata(info);
    let mut results = Vec::new();
    let mut policies = Vec::new();
    let mut counts = BTreeMap::<String, u64>::new();
    let mut seen = BTreeSet::new();
    for item in items {
        if !item.is(RESULTS_NS, "definition")
            || item.attributes.keys().any(|key| {
                key.rsplit_once(':').is_some_and(|(prefix, field)| {
                    prefix != "xmlns"
                        && matches!(
                            field,
                            "definition_id" | "version" | "variable_instance" | "result" | "class"
                        )
                })
            })
        {
            return Err(invalid("Некорректная строка отчёта OVAL Results."));
        }
        let identifier = item.attribute("definition_id");
        let version = item.attribute("version");
        let instance = item
            .attributes
            .get("variable_instance")
            .map(String::as_str)
            .unwrap_or("1");
        let result = item.attribute("result");
        if !valid_id(identifier, "def")
            || !positive(version)
            || !positive(instance)
            || !RESULTS.contains(&result)
        {
            return Err(invalid(
                "В отчёте есть некорректный идентификатор, версия или результат OVAL.",
            ));
        }
        let key = (
            identifier.to_owned(),
            version.to_owned(),
            instance.to_owned(),
        );
        if !seen.insert(key) {
            return Err(invalid(
                "Один и тот же экземпляр определения OVAL указан дважды.",
            ));
        }
        let empty = Value::Object(Map::new());
        let details = metadata
            .get(&(identifier.to_owned(), version.to_owned()))
            .unwrap_or(&empty);
        let classified = item.attribute("class");
        let metadata_class = details["class"].as_str().unwrap_or("");
        if !classified.is_empty() && !metadata_class.is_empty() && classified != metadata_class {
            return Err(invalid("Класс результата OVAL расходится с определением."));
        }
        let classified = if classified.is_empty() {
            metadata_class
        } else {
            classified
        };
        if classified != "vulnerability" {
            let category = if classified.is_empty() {
                "unclassified"
            } else {
                "non_vulnerability"
            };
            *counts.entry(category.into()).or_default() += 1;
        } else {
            *counts.entry(result.into()).or_default() += 1;
        }
        let mut tests = Vec::new();
        for test in item.descendants(RESULTS_NS, "criterion") {
            let test_id = test.attribute("test_ref");
            let test_result = test.attribute("result");
            if valid_id(test_id, "tst") && RESULTS.contains(&test_result) {
                tests.push(json!({"id": test_id, "result": test_result}));
            }
        }
        let mut row = Map::new();
        row.insert("id".into(), json!(identifier));
        row.insert("version".into(), json!(version));
        row.insert("instance".into(), json!(instance));
        row.insert("result".into(), json!(result));
        row.insert(
            "title".into(),
            json!(details["title"].as_str().unwrap_or("")),
        );
        row.insert("references".into(), details["references"].clone());
        row.insert("tests".into(), json!(tests));
        if classified != "vulnerability" {
            let kind = if classified.is_empty() { "unclassified" } else { classified };
            row.insert("class".into(), json!(kind));
        }
        if result == "true" {
            for field in ["description", "remediation", "severity", "cvss", "products"] {
                if let Some(value) = details.get(field) {
                    row.insert(field.into(), value.clone());
                }
            }
        }
        if matches!(classified, "patch" | "compliance") {
            row.insert("class".into(), json!(classified));
            row.insert(
                "class_label".into(),
                json!(if classified == "patch" {
                    "Применимость исправления"
                } else {
                    "Требование конфигурации"
                }),
            );
            row.insert(
                "label".into(),
                json!(match result {
                    "true" => "Условие выполнено",
                    "false" => "Условие не выполнено",
                    "unknown" => "Недостаточно данных",
                    "error" => "Ошибка проверки",
                    "not evaluated" => "Проверка пропущена",
                    _ => "Неприменимо",
                }),
            );
            policies.push(Value::Object(row));
        } else {
            results.push(Value::Object(row));
        }
    }
    let generator = root.child(RESULTS_NS, "generator");
    let generated = |name: &str, limit: usize| {
        generator
            .and_then(|node| node.child(COMMON_NS, name))
            .map(|node| label(&node.text, limit))
            .unwrap_or_default()
    };
    report.insert("engine".into(), json!(generated("product_name", 160)));
    report.insert("completed_at".into(), json!(generated("timestamp", 64)));
    report.insert("schema".into(), json!(generated("schema_version", 40)));
    report.insert("total".into(), json!(seen.len()));
    report.insert("counts".into(), json!(counts));
    report.insert("results".into(), json!(results));
    report.insert("policy_results".into(), json!(policies));
    Ok(Value::Object(report))
}

pub(crate) fn validate_node(
    report: &Value,
    platform: &str,
    expected_hostname: Option<&str>,
    asset: &str,
) -> Result<(), AuthError> {
    if let Some(expected) = expected_hostname.filter(|value| !value.is_empty()) {
        if !expected.eq_ignore_ascii_case(report["host"].as_str().unwrap_or("")) {
            return Err(invalid(
                "Имя узла в XML не совпадает с настройкой источника.",
            ));
        }
    }
    let name = report["os"].as_str().unwrap_or("").to_lowercase();
    let reported = if name
        .split(|ch: char| !ch.is_alphanumeric())
        .any(|part| part == "windows")
    {
        Some("windows")
    } else if name
        .split(|ch: char| !ch.is_alphanumeric())
        .any(|part| part == "linux")
    {
        Some("linux")
    } else {
        None
    };
    if reported.is_some_and(|reported| reported != platform) {
        return Err(invalid("Платформа в XML не соответствует выбранному узлу."));
    }
    if let Ok(address) = asset.parse::<IpAddr>() {
        let addresses = report["addresses"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        if !addresses.is_empty() && !addresses.contains(&address.to_string().as_str()) {
            return Err(invalid(
                "IP источника отсутствует среди адресов, указанных в OVAL.",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    const OVAL_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<oval_results xmlns="http://oval.mitre.org/XMLSchema/oval-results-5"
  xmlns:d="http://oval.mitre.org/XMLSchema/oval-definitions-5"
  xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5"
  xmlns:s="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5">
  <generator><c:product_name>Example OVAL Reader</c:product_name>
    <c:schema_version>5.11.2</c:schema_version><c:timestamp>2025-01-01T00:00:00Z</c:timestamp></generator>
  <d:oval_definitions><d:definitions>
    <d:definition id="oval:example:def:1" version="3" class="vulnerability"><d:metadata>
      <d:title>Illustrative device advisory</d:title><d:reference source="CVE" ref_id="CVE-2099-0001"/>
    </d:metadata></d:definition>
    <d:definition id="oval:example:def:7" version="1" class="patch"/>
  </d:definitions></d:oval_definitions>
  <results><system><definitions>
    <definition definition_id="oval:example:def:1" version="3" result="true">
      <criteria><criteria><criterion test_ref="oval:example:tst:1" result="true"/></criteria></criteria>
    </definition>
    <definition definition_id="oval:example:def:2" version="1" class="vulnerability" result="false"/>
    <definition definition_id="oval:example:def:3" version="1" class="vulnerability" result="unknown"/>
    <definition definition_id="oval:example:def:4" version="1" class="vulnerability" result="error"/>
    <definition definition_id="oval:example:def:5" version="1" class="vulnerability" result="not evaluated"/>
    <definition definition_id="oval:example:def:6" version="1" class="vulnerability" result="not applicable"/>
    <definition definition_id="oval:example:def:7" version="1" result="true"/>
    <definition definition_id="oval:example:def:8" version="1" result="true"/>
  </definitions>
  <s:oval_system_characteristics><s:system_info><s:os_name>Test Windows</s:os_name>
    <s:primary_host_name>windows-lab.example</s:primary_host_name>
    <s:interfaces><s:interface><s:ip_address>192.0.2.10</s:ip_address></s:interface></s:interfaces>
  </s:system_info></s:oval_system_characteristics>
  </system></results>
</oval_results>"#;

    fn parse_fixture(definitions: &str, results: &str) -> Value {
        let data = format!(
            r#"<oval_results xmlns="http://oval.mitre.org/XMLSchema/oval-results-5" xmlns:d="http://oval.mitre.org/XMLSchema/oval-definitions-5"><d:oval_definitions><d:definitions>{definitions}</d:definitions></d:oval_definitions><results><system><definitions>{results}</definitions></system></results></oval_results>"#
        );
        super::parse(data.as_bytes(), None).unwrap()
    }

    #[test]
    fn preserves_all_bdu_references_in_source_order_without_deduplication() {
        let expected = (1..=17)
            .map(|number| format!("BDU:2099-{number:04}"))
            .chain(std::iter::once("BDU:2099-0001".into()))
            .collect::<Vec<_>>();
        let references = expected
            .iter()
            .map(|id| format!(r#"<d:reference source="BDU" ref_id="{id}"/>"#))
            .collect::<String>();
        let report = parse_fixture(
            &format!(
                r#"<d:definition id="oval:example:def:1" version="1" class="vulnerability"><d:metadata>{references}</d:metadata></d:definition>"#
            ),
            r#"<definition definition_id="oval:example:def:1" version="1" result="false"/>"#,
        );

        assert_eq!(report["results"][0]["references"], json!(expected));
    }

    #[test]
    fn preserves_all_affected_products_in_source_order_without_deduplication() {
        let expected = (1..=17)
            .map(|number| format!("Product {number}"))
            .chain(std::iter::once("Product 1".into()))
            .collect::<Vec<_>>();
        let products = expected
            .iter()
            .map(|name| format!("<d:product>{name}</d:product>"))
            .collect::<String>();
        let report = parse_fixture(
            &format!(
                r#"<d:definition id="oval:example:def:1" version="1" class="vulnerability"><d:metadata><d:affected>{products}</d:affected></d:metadata></d:definition>"#
            ),
            r#"<definition definition_id="oval:example:def:1" version="1" result="true"/>"#,
        );

        assert_eq!(report["results"][0]["products"], json!(expected));
    }

    #[test]
    fn preserves_all_contributing_tests_without_deduplication() {
        let expected = (1..=9)
            .map(|number| format!("oval:example:tst:{number}"))
            .chain(std::iter::once("oval:example:tst:1".into()))
            .collect::<Vec<_>>();
        let criteria = expected
            .iter()
            .map(|id| format!(r#"<criterion test_ref="{id}" result="true"/>"#))
            .collect::<String>();
        let report = parse_fixture(
            r#"<d:definition id="oval:example:def:1" version="1" class="vulnerability"/>"#,
            &format!(
                r#"<definition definition_id="oval:example:def:1" version="1" result="true"><criteria>{criteria}</criteria></definition>"#
            ),
        );
        let expected = expected
            .iter()
            .map(|id| json!({"id": id, "result": "true"}))
            .collect::<Vec<_>>();

        assert_eq!(report["results"][0]["tests"], json!(expected));
    }

    const SAVED_INVENTORY: &str = r#"<r:oval_results
        xmlns:r="http://oval.mitre.org/XMLSchema/oval-results-5"
        xmlns:d="http://oval.mitre.org/XMLSchema/oval-definitions-5"
        xmlns:x="urn:example:extension">
        <d:oval_definitions><d:definitions/></d:oval_definitions>
        <r:results><r:system><r:definitions>
            <r:definition definition_id="oval:example:def:1" version="1" class="inventory" result="true"/>
        </r:definitions></r:system></r:results>
    </r:oval_results>"#;

    #[test]
    fn saved_xml_rejects_duplicate_or_foreign_containers() {
        for name in ["results", "system", "definitions"] {
            let close = format!("</r:{name}>");
            for prefix in ["r", "x", "d"] {
                let extra = format!("{close}<{prefix}:{name}/>");
                let data = SAVED_INVENTORY.replace(&close, &extra);
                assert!(super::parse(data.as_bytes(), None).is_err(), "{extra}");
            }
        }
    }

    #[test]
    fn saved_xml_rejects_foreign_and_hidden_rows() {
        for row in [
            r#"<x:definition definition_id="oval:example:def:2" version="1" class="inventory" result="true"/>"#,
            "<d:definition/>",
            "<x:wrapper><r:definition/></x:wrapper>",
            "<x:wrapper/>",
        ] {
            let data =
                SAVED_INVENTORY.replace("</r:definitions>", &format!("{row}</r:definitions>"));
            assert!(super::parse(data.as_bytes(), None).is_err(), "{row}");
        }
    }

    #[test]
    fn saved_xml_rejects_extra_result_nodes_under_extensions_or_rows() {
        for name in [
            "oval_results",
            "results",
            "system",
            "definitions",
            "definition",
        ] {
            let hidden = format!("<x:extension><r:{name}/></x:extension></r:oval_results>");
            let data = SAVED_INVENTORY.replace("</r:oval_results>", &hidden);
            assert!(super::parse(data.as_bytes(), None).is_err(), "{name}");
        }
        let nested = SAVED_INVENTORY.replace(
            r#"result="true"/>"#,
            r#"result="true"><r:criteria><r:definition/></r:criteria></r:definition>"#,
        );
        assert!(super::parse(nested.as_bytes(), None).is_err());
    }

    #[test]
    fn saved_xml_rejects_namespaced_row_attributes_and_empty_instance() {
        for attr in [
            r#"x:definition_id="oval:example:def:2""#,
            r#"x:version="2""#,
            r#"x:variable_instance="7""#,
            r#"x:result="true""#,
            r#"x:class="inventory""#,
            r#"variable_instance="""#,
        ] {
            let data = SAVED_INVENTORY.replace("<r:definition ", &format!("<r:definition {attr} "));
            assert!(super::parse(data.as_bytes(), None).is_err(), "{attr}");
        }
    }

    #[test]
    fn saved_xml_keeps_extensions_declarations_and_distinct_instances() {
        let data = SAVED_INVENTORY.replace(
            "<r:definition ",
            r#"<r:definition xmlns:version="urn:example" x:note="ok" definition_id="oval:example:def:1"
                version="1" class="inventory" result="true"><x:note><x:definition/></x:note></r:definition>
                <r:definition variable_instance="2" "#,
        );
        let report = super::parse(data.as_bytes(), None).unwrap();
        assert_eq!(report["total"], 2);
        assert_eq!(report["results"][0]["instance"], "1");
        assert_eq!(report["results"][1]["instance"], "2");
        let duplicate = data.replace(r#"variable_instance="2""#, r#"variable_instance="1""#);
        assert!(super::parse(duplicate.as_bytes(), None).is_err());
    }

    #[test]
    fn preserves_inventory_results_and_repeated_variable_instances() {
        let report = parse_fixture(
            r#"<d:definition id="oval:example:def:1" version="7" class="inventory"><d:metadata><d:title>Installed product</d:title><d:reference source="BDU" ref_id="BDU:2099-0001"/></d:metadata></d:definition>"#,
            r#"<definition definition_id="oval:example:def:1" version="7" class="inventory" result="true"/><definition definition_id="oval:example:def:1" version="7" class="inventory" result="false" variable_instance="560"/>"#,
        );

        assert_eq!(report["total"], 2);
        assert_eq!(report["counts"]["non_vulnerability"], 2);
        assert_eq!(report["policy_results"], json!([]));
        let rows = report["results"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["class"], "inventory");
        assert_eq!(rows[0]["result"], "true");
        assert_eq!(rows[0]["instance"], "1");
        assert_eq!(rows[0]["references"], json!(["BDU:2099-0001"]));
        assert_eq!(rows[1]["class"], "inventory");
        assert_eq!(rows[1]["result"], "false");
        assert_eq!(rows[1]["instance"], "560");
        assert_eq!(rows[1]["references"], json!(["BDU:2099-0001"]));
    }

    #[test]
    fn parses_vulnerability_policy_metadata_and_six_results() {
        let report = super::parse(OVAL_XML.as_bytes(), None).unwrap();
        assert_eq!(report["host"], "windows-lab.example");
        assert_eq!(report["total"], 8);
        for status in [
            "true",
            "false",
            "unknown",
            "error",
            "not evaluated",
            "not applicable",
            "unclassified",
            "non_vulnerability",
        ] {
            assert_eq!(report["counts"][status], 1, "{status}");
        }
        let first = &report["results"][0];
        assert_eq!(first["id"], "oval:example:def:1");
        assert_eq!(first["version"], "3");
        assert_eq!(first["references"], json!(["CVE-2099-0001"]));
        assert_eq!(
            first["tests"],
            json!([{"id": "oval:example:tst:1", "result": "true"}])
        );
        assert_eq!(report["policy_results"][0]["class"], "patch");
        let unclassified = report["results"].as_array().unwrap().last().unwrap();
        assert_eq!(unclassified["class"], "unclassified");
        assert!(!super::is_vulnerability(unclassified));
        assert!(super::is_vulnerability(first));
    }

    #[test]
    fn document_resolves_only_predefined_and_numeric_text_references() {
        let root = super::document(
            br#"<root xmlns="urn:test">(?&lt;![0-9.]) &amp; &gt; &quot; &apos; &#60; &#x3c;</root>"#,
            4096,
            "fixture",
        )
        .unwrap();
        assert_eq!(root.text, "(?<![0-9.]) & > \" ' < <");
        assert!(
            super::document(
                br#"<root xmlns="urn:test">&unknown;</root>"#,
                4096,
                "fixture"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_dtd_ambiguous_systems_duplicates_and_conflicting_classes() {
        let cases = [
            OVAL_XML.replace(
                "<oval_results ",
                "<!DOCTYPE oval_results SYSTEM \"file:///outside\"><oval_results ",
            ),
            OVAL_XML.replace("<results><system>", "<results><system/><system>"),
            OVAL_XML.replace("def:3\" version", "def:2\" version"),
            OVAL_XML
                .replace("class=\"patch\"", "class=\"compliance\"")
                .replace(
                    "def:7\" version=\"1\" result=",
                    "def:7\" version=\"1\" class=\"patch\" result=",
                ),
            OVAL_XML.replace("result=\"false\"", "result=\"different\""),
        ];
        for data in cases {
            assert!(
                super::parse(data.as_bytes(), None).is_err(),
                "{}",
                &data[..90]
            );
        }
    }

    #[test]
    fn validates_hostname_platform_and_source_address() {
        let report = super::parse(OVAL_XML.as_bytes(), None).unwrap();
        assert!(
            super::validate_node(
                &report,
                "windows",
                Some("WINDOWS-LAB.EXAMPLE"),
                "192.0.2.10"
            )
            .is_ok()
        );
        assert!(super::validate_node(&report, "windows", Some("other.example"), "").is_err());
        assert!(super::validate_node(&report, "linux", None, "").is_err());
        assert!(super::validate_node(&report, "windows", None, "192.0.2.11").is_err());
        assert!(super::validate_node(&report, "windows", None, "source.example").is_ok());
    }
}
