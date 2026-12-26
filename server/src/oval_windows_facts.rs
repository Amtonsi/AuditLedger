use std::collections::{BTreeMap, BTreeSet};

use chrono::{SecondsFormat, Utc};
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    auth::AuthError,
    canonical,
    oval::{self, XmlNode},
    oval_altex::{Evaluation, Outcome},
    oval_evaluator,
};

mod adaudit_materializer;
mod adselfservice_materializer;
mod composer_materializer;
mod edge_materializer;
mod snapshot_sets;
mod thunderbird_esr_materializer;
mod weblogic_materializer;

const DEF: &str = oval::DEFINITIONS_NS;
const SC: &str = oval::CHARACTERISTICS_NS;
const WIN_DEF: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5#windows";
const WIN_FACTS: &str = "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#windows";
const IND_DEF: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent";
const IND_FACTS: &str = "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#independent";
const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const PROGRAM_FILES: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
const APPLICATION_MANAGER_INSTALL: &str =
    r"^SOFTWARE\\AdventNet\\ManageEngine Applications Manager.*$";
const APPLICATION_MANAGER_PREFIX: &str = r"SOFTWARE\AdventNet\ManageEngine Applications Manager";
const GRAAL_ENVIRONMENT: &str = r"SYSTEM\ControlSet001\Control\Session Manager\Environment";
const NODEJS_INSTALL: &str = r"SOFTWARE\Node.js";
const THUNDERBIRD_INSTALL: &str = r"^Software\\Mozilla\\Mozilla Thunderbird\\.*$";
const THUNDERBIRD_INSTALL_NAME: &str = r"^[i|I]nstall [d|D]irectory$";
const FIREFOX_PREFIX: &str = r"Software\Mozilla\Mozilla Firefox\";
const ENVIRONMENT: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
const FRAMEWORK: &str = r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4";
const MAX_TARGETS: usize = 32;
const MAX_SELECTED: usize = 16;

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}
fn sha256(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn positive(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 18
        && !value.starts_with('0')
        && value.bytes().all(|byte| byte.is_ascii_digit())
}
fn field_text<'a>(item: &'a XmlNode, name: &str) -> &'a str {
    item.child(WIN_FACTS, name)
        .map(|node| node.text.as_str())
        .unwrap_or("")
}
fn build(value: &str) -> bool {
    let parts = value.split('.').collect::<Vec<_>>();
    parts.len() == 3
        && [3, 3, 8].into_iter().zip(parts).all(|(limit, part)| {
            (1..=limit).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn snapshot_identity(facts: &XmlNode) -> Option<Value> {
    let info = facts.child(SC, "system_info")?;
    let host = info
        .child(SC, "primary_host_name")?
        .text
        .split('.')
        .next()?;
    let host = {
        let dns = crate::node_identity::dns_name(Some(host));
        if dns.is_empty() {
            crate::node_identity::netbios_name(Some(host)).to_lowercase()
        } else {
            dns
        }
    };
    let version = &info.child(SC, "os_version")?.text;
    let architecture = match info.child(SC, "architecture")?.text.to_lowercase().as_str() {
        "x64" | "amd64" | "x86_64" => "x64",
        "x86" | "i386" => "x86",
        "arm64" => "arm64",
        _ => return None,
    };
    let collected = facts
        .child(SC, "collected_objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .filter(|object| object.attribute("flag") == "complete")
        .flat_map(|object| object.children(SC, "reference"))
        .map(|reference| reference.attribute("item_ref"))
        .collect::<BTreeSet<_>>();
    let native_view = if architecture == "x86" {
        "32_bit"
    } else {
        "64_bit"
    };
    let mut revisions = BTreeSet::new();
    for item in facts
        .child(SC, "system_data")
        .into_iter()
        .flat_map(|system| system.children(WIN_FACTS, "registry_item"))
    {
        if !collected.contains(item.attribute("id"))
            || !matches!(item.attribute("status"), "" | "exists")
            || field_text(item, "hive") != "HKEY_LOCAL_MACHINE"
            || !field_text(item, "key").eq_ignore_ascii_case(CURRENT_VERSION)
            || !field_text(item, "name").eq_ignore_ascii_case("ubr")
            || field_text(item, "type") != "reg_dword"
            || field_text(item, "windows_view") != native_view
        {
            continue;
        }
        let Some(value) = item.child(WIN_FACTS, "value") else {
            continue;
        };
        if !matches!(value.attribute("status"), "" | "exists")
            || value.attribute("datatype") != "int"
        {
            continue;
        }
        let value = value.text.trim();
        if (1..=10).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit()) {
            revisions.insert(value.parse::<u64>().ok()?);
        }
    }
    if host.is_empty() || !build(version) || revisions.len() != 1 {
        return None;
    }
    Some(
        json!({"host":host, "version":version, "arch":architecture, "ubr":revisions.into_iter().next()?}),
    )
}

fn literal<'a>(object: &'a XmlNode, name: &str) -> Option<&'a str> {
    let values = object
        .children
        .iter()
        .filter(|child| child.is(WIN_DEF, name))
        .collect::<Vec<_>>();
    let value = match values.as_slice() {
        [value] => *value,
        _ => return None,
    };
    if !value.children.is_empty()
        || !value
            .attributes
            .keys()
            .all(|key| matches!(key.as_str(), "operation" | "datatype"))
    {
        return None;
    }
    let operation = value
        .attributes
        .get("operation")
        .map_or("equals", String::as_str);
    let datatype = value
        .attributes
        .get("datatype")
        .map_or("string", String::as_str);
    (matches!(operation, "equals" | "case insensitive equals") && datatype == "string")
        .then_some(value.text.as_str())
}

fn reserved(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}
fn safe_system_path(path: &str) -> bool {
    if path.len() > 240 || !path.is_ascii() {
        return false;
    }
    let parts = path.split('\\').collect::<Vec<_>>();
    if parts.len() < 4
        || parts[0].len() != 2
        || !parts[0].as_bytes()[0].is_ascii_alphabetic()
        || parts[0].as_bytes()[1] != b':'
        || !parts[1].eq_ignore_ascii_case("Windows")
        || !["System32", "SysWOW64", "Microsoft.NET"]
            .iter()
            .any(|part| parts[2].eq_ignore_ascii_case(part))
    {
        return false;
    }
    let extension = parts[parts.len() - 1]
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase());
    if !extension.is_some_and(|extension| matches!(extension.as_str(), "exe" | "dll" | "sys")) {
        return false;
    }
    parts.iter().skip(1).all(|part| {
        !part.is_empty()
            && part.len() <= 240
            && *part != "."
            && *part != ".."
            && !part.ends_with(['.', ' '])
            && !reserved(part)
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_. -".contains(&byte))
    })
}
fn registry_name(key: &str, name: &str) -> bool {
    let key = key.to_lowercase();
    let name = name.to_lowercase();
    if matches!(
        (key.as_str(), name.as_str()),
        (r"software\microsoft\windows defender\signature updates", "engineversion")
            | (r"software\microsoft\microsoft antimalware\signature updates", "engineversion")
            | (r"software\microsoft\forefront server security\sharepoint\scan engines\microsoft", "engine version")
            | (r"software\microsoft\internet explorer", "version")
            | (r"software\microsoft\cryptography\wintrust\config", "enablecertpaddingcheck")
            | (r"software\microsoft\windows nt\currentversion\profilelist", "programdata")
            | (r"software\microsoft\net framework setup\ndp\v3.0", "sp")
            | (r"software\microsoft\net framework setup\ndp\v3.0", "install")
            | (r"software\microsoft\net framework setup\ndp\v3.5", "install")
            | (r"software\microsoft\net framework setup\ndp\v4\client", "install")
            | (r"software\microsoft\net framework setup\ndp\v4\full", "install")
    ) {
        return true;
    }
    if key == CURRENT_VERSION.to_lowercase() {
        return [
            "currentbuild",
            "currentbuildnumber",
            "currentmajorversionnumber",
            "currentminorversionnumber",
            "ubr",
            "installationtype",
            "productname",
            "editionid",
            "displayversion",
            "releaseid",
            "systemroot",
        ]
        .contains(&name.to_lowercase().as_str());
    }
    if key == ENVIRONMENT.to_lowercase() {
        return name.eq_ignore_ascii_case("PROCESSOR_ARCHITECTURE");
    }
    if key == PROGRAM_FILES.to_lowercase() {
        return name.eq_ignore_ascii_case("ProgramFilesDir");
    }
    if key == GRAAL_ENVIRONMENT.to_lowercase() {
        return name.eq_ignore_ascii_case("JAVA_HOME");
    }
    if key == NODEJS_INSTALL.to_lowercase() {
        return name.eq_ignore_ascii_case("InstallPath");
    }
    if key.starts_with("software\\microsoft\\windows\\currentversion\\uninstall\\") {
        let subkey = &key["software\\microsoft\\windows\\currentversion\\uninstall\\".len()..];
        return !subkey.is_empty()
            && subkey.len() <= 240
            && !subkey.contains(['\\', '/', '\0'])
            && matches!(subkey, "." | "..") == false
            && matches!(
                name.to_lowercase().as_str(),
                "displayname" | "displayversion"
            );
    }
    [
        format!("{}\\full", FRAMEWORK.to_lowercase()),
        format!("{}\\client", FRAMEWORK.to_lowercase()),
    ]
    .contains(&key)
        && matches!(name.to_lowercase().as_str(), "release" | "version")
}

// windows_view selects an alternate view only on 64-bit Windows.
fn effective_windows_view(behavior: Option<&XmlNode>, native: &str) -> Option<&'static str> {
    let view = behavior.map_or("", |b| b.attribute("windows_view"));
    match (native, view) {
        ("32_bit", "" | "32_bit" | "64_bit") | ("64_bit", "32_bit") => Some("32_bit"),
        ("64_bit", "" | "64_bit") => Some("64_bit"),
        _ => None,
    }
}

// Keep the snapshot-only empty-name cases out of the targeted live query plan.
// A nil name selects the key. An empty, non-nil name selects its default value.
fn snapshot_registry_request(object: &XmlNode, native_view: &str) -> Option<Value> {
    let mut names = object.children(WIN_DEF, "name");
    let name = names.next()?;
    if names.next().is_some() {
        return None;
    }
    if !name.text.is_empty() {
        return request_for(object, "registry", native_view);
    }
    if !name.children.is_empty()
        || name.attributes.keys().any(|k| !matches!(k.as_str(), "xsi:nil" | "operation" | "datatype"))
        || !matches!(name.attribute("operation"), "" | "equals" | "case insensitive equals")
        || !matches!(name.attribute("datatype"), "" | "string")
        || literal(object, "hive")? != "HKEY_LOCAL_MACHINE"
        || object.children.iter().any(|row| {
            !row.is(DEF, "notes")
                && !(row.namespace == WIN_DEF
                    && matches!(row.name.as_str(), "behaviors" | "hive" | "key" | "name"))
        })
    {
        return None;
    }
    let key_only = match name.attributes.get("xsi:nil").map(String::as_str) {
        Some("1" | "true") => true,
        None | Some("0" | "false") => false,
        _ => return None,
    };
    let key = literal(object, "key")?.replace("\\\\", "\\");
    if !printable(&key) || key.starts_with('\\') || key.ends_with('\\') || key.contains('!') {
        return None;
    }
    let mut behaviors = object.children(WIN_DEF, "behaviors");
    let behavior = behaviors.next();
    if behaviors.next().is_some()
        || behavior.is_some_and(|b| {
            !b.children.is_empty() || b.attributes.keys().any(|k| k != "windows_view")
        })
    {
        return None;
    }
    let view = effective_windows_view(behavior, native_view)?;
    Some(json!({"kind":"registry", "key":key, "name":"", "key_only":key_only, "view":view}))
}

fn request_for(object: &XmlNode, kind: &str, native_view: &str) -> Option<Value> {
    let behaviors = object.children(WIN_DEF, "behaviors").collect::<Vec<_>>();
    if behaviors.len() > 1
        || behaviors.first().is_some_and(|behavior| {
            !behavior.children.is_empty()
                || !behavior.attributes.keys().all(|key| key == "windows_view")
        })
    {
        return None;
    }
    let view = effective_windows_view(behaviors.first().copied(), native_view)?;
    let fields = object
        .children
        .iter()
        .filter(|child| !child.is(DEF, "notes") && !child.is(WIN_DEF, "behaviors"))
        .map(|child| (child.namespace.as_str(), child.name.as_str()))
        .collect::<BTreeSet<_>>();
    if kind == "file" {
        let filepath = BTreeSet::from([(WIN_DEF, "filepath")]);
        let split = BTreeSet::from([(WIN_DEF, "path"), (WIN_DEF, "filename")]);
        let path = if fields == filepath {
            literal(object, "filepath")?.to_owned()
        } else if fields == split {
            let directory = literal(object, "path")?;
            let name = literal(object, "filename")?;
            if directory.is_empty() || name.is_empty() || name.contains(['\\', '/']) {
                return None;
            }
            format!("{}\\{}", directory.trim_end_matches('\\'), name)
        } else {
            return None;
        };
        if view == native_view && safe_system_path(&path) {
            return Some(json!({"kind":"file", "path":path, "view":view}));
        }
    } else if kind == "registry"
        && fields == BTreeSet::from([(WIN_DEF, "hive"), (WIN_DEF, "key"), (WIN_DEF, "name")])
    {
        if let Some(key) = object.child(WIN_DEF, "key").filter(|key| {
            key.attribute("operation") == "pattern match" && key.text == APPLICATION_MANAGER_INSTALL
        }) {
            let _ = key;
            if literal(object, "hive")? == "HKEY_LOCAL_MACHINE"
                && literal(object, "name")? == "InstallHome"
            {
                return Some(
                    json!({"kind":"registry", "key":APPLICATION_MANAGER_INSTALL, "name":"InstallHome", "view":view}),
                );
            }
        }
        let thunderbird = |field: &str, expected: &str| {
            object.child(WIN_DEF, field).is_some_and(|node| {
                node.children.is_empty()
                    && node.attributes.len() == 1
                    && node.attribute("operation") == "pattern match"
                    && node.text == expected
            })
        };
        if thunderbird("key", THUNDERBIRD_INSTALL)
            && thunderbird("name", THUNDERBIRD_INSTALL_NAME)
            && literal(object, "hive")? == "HKEY_LOCAL_MACHINE"
        {
            return Some(json!({
                "kind":"registry", "key":THUNDERBIRD_INSTALL,
                "name":THUNDERBIRD_INSTALL_NAME, "view":view
            }));
        }
        let key = literal(object, "key")?.replace("\\\\", "\\");
        let name = literal(object, "name")?;
        if literal(object, "hive")? == "HKEY_LOCAL_MACHINE"
            && (registry_name(&key, name)
                || printable(&key) && printable(name) && !key.starts_with('\\') && !key.ends_with('\\'))
        {
            return Some(json!({"kind":"registry", "key":key, "name":name, "view":view}));
        }
    } else if kind == "appxapplication" && fields == BTreeSet::from([(WIN_DEF, "name")]) {
        let name = literal(object, "name")?;
        if view == native_view && !name.is_empty() {
            return Some(json!({"kind":"appxapplication", "name":name, "view":view}));
        }
    }
    None
}

fn service_request(object: &XmlNode) -> Option<Value> {
    let fields = object
        .children
        .iter()
        .filter(|child| !child.is(DEF, "notes"))
        .map(|child| (child.namespace.as_str(), child.name.as_str()))
        .collect::<BTreeSet<_>>();
    if fields != BTreeSet::from([(WIN_DEF, "service_name")]) {
        return None;
    }
    let name = literal(object, "service_name")?;
    (!name.is_empty() && printable(name)).then(|| json!({"kind":"service", "name":name}))
}

fn variable_reference(object: &XmlNode) -> Option<&str> {
    let nodes = object
        .children
        .iter()
        .filter(|node| !node.is(DEF, "notes"))
        .collect::<Vec<_>>();
    match nodes.as_slice() {
        [reference]
            if reference.is(IND_DEF, "var_ref")
                && reference.children.is_empty()
                && reference.attributes.is_empty()
                && oval::valid_id(&reference.text, "var") =>
        {
            Some(reference.text.as_str())
        }
        _ => None,
    }
}

fn accepts_probe(engine: &Evaluation<'_>, test: &XmlNode, kind: &str) -> bool {
    let allowed: &[&str] = match kind {
        "file" => &["filepath", "path", "filename", "version", "windows_view"],
        "registry" => &["hive", "key", "name", "value", "type", "windows_view"],
        "appxapplication" => &["name", "version", "windows_view"],
        _ => return false,
    };
    test.children(WIN_DEF, "state").all(|reference| {
        engine
            .states
            .get(reference.attribute("state_ref"))
            .is_some_and(|state| {
                state.is(WIN_DEF, &format!("{kind}_state"))
                    && state.children.iter().all(|child| {
                        child.is(DEF, "notes")
                            || child.namespace == WIN_DEF
                                && allowed.contains(&child.name.as_str())
                                && child.attribute("var_ref").is_empty()
                    })
            })
    })
}
fn pending(outcome: Outcome) -> bool {
    matches!(
        outcome,
        Outcome::Unknown | Outcome::Error | Outcome::NotEvaluated
    )
}
fn reason_supported(reason: &str) -> bool {
    matches!(
        reason,
        "object_missing" | "item_missing" | "collection" | "comparison"
    )
}

pub(crate) fn diagnose(
    engine: &Evaluation<'_>,
    identifiers: &[String],
    native_view: &str,
) -> Result<(Vec<Value>, Vec<Value>), AuthError> {
    let mut plan = Vec::new();
    let mut planned = BTreeMap::<String, usize>::new();
    let mut rows = Vec::new();
    for identifier in identifiers {
        let (status, _) = engine.definition(identifier);
        let mut details = Vec::new();
        let mut visited = BTreeSet::new();
        let mut test_ids = BTreeSet::new();
        let mut stack = if pending(status) {
            vec![identifier.clone()]
        } else {
            Vec::new()
        };
        while let Some(name) = stack.pop() {
            if !visited.insert(name.clone()) {
                continue;
            }
            if visited.len() > oval::MAX_DEFINITIONS {
                return Err(invalid("Слишком много зависимых определений OVAL."));
            }
            let Some(definition) = engine.definitions.get(&name).copied() else {
                continue;
            };
            let criteria = definition.children(DEF, "criteria").collect::<Vec<_>>();
            if criteria.len() != 1
                || criteria[0].nodes().iter().any(|node| {
                    !matches!(node.attribute("applicability_check"), "" | "false" | "0")
                })
            {
                continue;
            }
            stack.extend(
                definition
                    .descendants(DEF, "extend_definition")
                    .into_iter()
                    .map(|node| node.attribute("definition_ref").to_owned()),
            );
            for criterion in definition.descendants(DEF, "criterion") {
                let test_id = criterion.attribute("test_ref");
                if !test_ids.insert(test_id.to_owned())
                    || !oval::valid_id(test_id, "tst")
                    || !matches!(criterion.attribute("variable_instance"), "" | "1")
                {
                    continue;
                }
                let (outcome, reason) = engine.test(test_id);
                if !pending(outcome) {
                    continue;
                }
                let Some(test) = engine.tests.get(test_id).copied() else {
                    details.push(json!({"test":test_id, "reason":reason, "method":"unsupported"}));
                    continue;
                };
                let references = test.children(WIN_DEF, "object").collect::<Vec<_>>();
                let object_id = match references.as_slice() {
                    [reference] if oval::valid_id(reference.attribute("object_ref"), "obj") => {
                        Some(reference.attribute("object_ref"))
                    }
                    _ => None,
                };
                let object = object_id.and_then(|id| engine.objects.get(id).copied());
                let kind = test.name.strip_suffix("_test").unwrap_or("");
                let mut request = None;
                if let (Some(id), Some(object)) = (object_id, object) {
                    if reason_supported(reason)
                        && !engine.other_instances.contains(id)
                        && object.is(WIN_DEF, &format!("{kind}_object"))
                        && positive(object.attribute("version"))
                        && accepts_probe(engine, test, kind)
                    {
                        request = request_for(object, kind, native_view);
                    }
                }
                let mut detail = json!({"test":test_id, "reason":reason, "method":"unsupported"});
                if let Some(request) = request {
                    let id = object_id.unwrap_or("");
                    if planned.contains_key(id) || plan.len() < MAX_TARGETS {
                        let index = *planned.entry(id.into()).or_insert_with(|| {
                            let index = plan.len();
                            let mut target = json!({"id":index, "object":id, "version":object.map(|node| node.attribute("version")).unwrap_or("")});
                            target.as_object_mut().expect("target").extend(request.as_object().expect("request").clone());
                            plan.push(target);
                            index
                        });
                        let _ = index;
                        detail["method"] = request["kind"].clone();
                        detail["target"] = json!(
                            request
                                .get("path")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                                .unwrap_or_else(|| format!(
                                    "{}\\{}",
                                    request["key"].as_str().unwrap_or(""),
                                    request["name"].as_str().unwrap_or("")
                                ))
                        );
                    } else {
                        detail["method"] = json!("batch_limit");
                    }
                }
                if let Some(id) = object_id {
                    detail["object"] = json!(id);
                }
                if details.len() < 64 {
                    details.push(detail);
                }
            }
        }
        rows.push(json!({"id":identifier, "result":status.as_str(), "tests":details}));
    }
    Ok((rows, plan))
}

fn file_version(value: &str) -> bool {
    oval_version(value)
}
fn printable(value: &str) -> bool {
    let length = value.chars().count();
    length > 0
        && length <= 300
        && value.chars().all(|character| {
            !character.is_control() && (!character.is_whitespace() || character == ' ')
        })
}
fn xml_node(namespace: &str, name: &str, text: &str, datatype: Option<&str>) -> XmlNode {
    let mut attributes = BTreeMap::new();
    if let Some(datatype) = datatype {
        attributes.insert("datatype".into(), datatype.into());
    }
    XmlNode {
        namespace: namespace.into(),
        name: name.into(),
        attributes,
        children: Vec::new(),
        text: text.into(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FactSource {
    Collector,
    SavedInventory,
}

fn merge_facts(
    facts: &mut XmlNode,
    plan: &[Value],
    payload: &Value,
    source: FactSource,
) -> Result<Vec<Value>, AuthError> {
    let rows = payload
        .as_array()
        .ok_or_else(|| invalid("Неверный ответ точечного сборщика Windows."))?;
    if rows.len() > plan.len() {
        return Err(invalid("Неверный ответ точечного сборщика Windows."));
    }
    let mut received = BTreeMap::new();
    for row in rows {
        let id = row
            .get("id")
            .and_then(Value::as_u64)
            .filter(|id| (*id as usize) < plan.len());
        let status = row.get("status").and_then(Value::as_str);
        let (Some(id), Some(status)) = (id, status) else {
            return Err(invalid(
                "Неверный объект в ответе точечного сборщика Windows.",
            ));
        };
        if !matches!(status, "complete" | "absent" | "unavailable")
            || received.insert(id as usize, row).is_some()
        {
            return Err(invalid(
                "Неверный объект в ответе точечного сборщика Windows.",
            ));
        }
    }
    if !facts.is(SC, "oval_system_characteristics") {
        return Err(invalid("Ожидаются OVAL System Characteristics."));
    }
    if facts.child(SC, "collected_objects").is_none() {
        facts.children.push(XmlNode {
            namespace: SC.into(),
            name: "collected_objects".into(),
            ..Default::default()
        });
    }
    if facts.child(SC, "system_data").is_none() {
        facts.children.push(XmlNode {
            namespace: SC.into(),
            name: "system_data".into(),
            ..Default::default()
        });
    }
    let mut counter = 1u64;
    let mut evidence = Vec::new();
    for request in plan {
        let index = request["id"].as_u64().unwrap_or(u64::MAX) as usize;
        let observation = received.get(&index).copied();
        let mut outcome = observation
            .and_then(|row| row["status"].as_str())
            .unwrap_or("unavailable");
        let kind = request["kind"].as_str().unwrap_or("");
        let independent = matches!(kind, "family" | "variable");
        let mut values: Vec<(String, String)> =
            if matches!(kind, "appxapplication" | "family" | "variable" | "service" | "registry") {
                Vec::new()
            } else {
                vec![(
                    "windows_view".into(),
                    request["view"].as_str().unwrap_or("").into(),
                )]
            };
        if outcome == "complete" {
            let value = observation
                .and_then(|row| row["value"].as_str())
                .unwrap_or("");
            if kind == "service" {
                let fields = observation.and_then(|row| row["value"].as_object());
                let valid = fields.is_some_and(|fields| {
                    fields.keys().all(|field| {
                        matches!(
                            field.as_str(),
                            "service_name"
                                | "display_name"
                                | "current_state"
                                | "start_type"
                                | "start_name"
                                | "path"
                        )
                    }) && fields
                        .iter()
                        .all(|(_, value)| value.as_str().is_some_and(|value| printable(value)))
                        && fields["service_name"].as_str().is_some_and(|name| {
                            name.eq_ignore_ascii_case(request["name"].as_str().unwrap_or(""))
                        })
                });
                if !valid {
                    outcome = "unavailable";
                } else if let Some(fields) = fields {
                    for field in [
                        "service_name",
                        "display_name",
                        "current_state",
                        "start_type",
                        "start_name",
                        "path",
                    ] {
                        if let Some(value) = fields.get(field).and_then(Value::as_str) {
                            values.push((field.into(), value.into()));
                        }
                    }
                }
            } else if kind == "family" {
                if value != "windows" {
                    outcome = "unavailable";
                } else {
                    values.push(("family".into(), value.into()));
                }
            } else if kind == "variable" {
                let reference = request["var_ref"].as_str().unwrap_or("");
                if !oval::valid_id(reference, "var") || value.is_empty() || !printable(value) {
                    outcome = "unavailable";
                } else {
                    values.extend([
                        ("var_ref".into(), reference.into()),
                        ("value".into(), value.into()),
                    ]);
                }
            } else if kind == "file" {
                if source == FactSource::Collector && !file_version(value) {
                    outcome = "unavailable";
                } else {
                    let path = request["path"].as_str().unwrap_or("");
                    let (directory, name) = path
                        .rsplit_once('\\')
                        .ok_or_else(|| invalid("Неверный путь Windows."))?;
                    values.extend([
                        ("filepath".into(), path.into()),
                        ("path".into(), directory.into()),
                        ("filename".into(), name.into()),
                    ]);
                    if let Some(row) = observation {
                        append_file_versions(&mut values, row);
                    }
                }
            } else if request["kind"] == "appxapplication" {
                let name = request["name"].as_str().unwrap_or("");
                if !printable(name) || !printable(value) {
                    outcome = "unavailable";
                } else {
                    values.extend([
                        ("name".into(), name.into()),
                        ("version".into(), value.into()),
                    ]);
                }
            } else {
                let registry_type = observation
                    .and_then(|row| row["type"].as_str())
                    .unwrap_or("");
                let key_only = kind == "registry" && request["key_only"] == true;
                let empty_string = matches!(registry_type, "reg_sz" | "reg_expand_sz")
                    && observation.and_then(|row| row["value"].as_str()) == Some("");
                if observation.and_then(|row| row["windows_view"].as_str())
                    .is_some_and(|view| request["view"] != view)
                {
                    outcome = "unavailable";
                } else if key_only {
                    if request["name"] != "" || observation.is_none_or(|row| {
                        row.get("type").is_some() || row.get("value").is_some()
                    }) {
                        outcome = "unavailable";
                    }
                    values.extend([
                        ("hive".into(), "HKEY_LOCAL_MACHINE".into()),
                        ("key".into(), request["key"].as_str().unwrap_or("").into()),
                    ]);
                } else if (!empty_string && !printable(value))
                    || !matches!(registry_type, "reg_sz" | "reg_expand_sz" | "reg_dword")
                    || registry_type == "reg_dword"
                        && !((1..=10).contains(&value.len())
                            && value.bytes().all(|byte| byte.is_ascii_digit()))
                {
                    outcome = "unavailable";
                } else {
                    values.extend([
                        ("hive".into(), "HKEY_LOCAL_MACHINE".into()),
                        (
                            "key".into(),
                            observation
                                .and_then(|row| row["key"].as_str())
                                .filter(|key| !key.is_empty())
                                .unwrap_or(request["key"].as_str().unwrap_or(""))
                                .into(),
                        ),
                        ("name".into(), request["name"].as_str().unwrap_or("").into()),
                        ("type".into(), registry_type.into()),
                        ("value".into(), value.into()),
                    ]);
                }
                values.push((
                    "windows_view".into(),
                    observation
                        .and_then(|row| row["windows_view"].as_str())
                        .unwrap_or(request["view"].as_str().unwrap_or(""))
                        .into(),
                ));
            }
        }
        let mut entry = json!({"object":request["object"], "status":outcome});
        if outcome == "unavailable" {
            evidence.push(entry);
            continue;
        }
        let object_id = request["object"].as_str().unwrap_or("");
        let (directory, name) = (SC, "collected_objects");
        let collected = facts
            .child_mut(directory, name)
            .expect("created collected objects");
        collected.children.retain(|object| {
            !(object.attribute("id") == object_id
                && matches!(object.attribute("variable_instance"), "" | "1"))
        });
        let mut record = XmlNode {
            namespace: SC.into(),
            name: "object".into(),
            ..Default::default()
        };
        record.attributes.insert("id".into(), object_id.into());
        record.attributes.insert(
            "version".into(),
            request["version"].as_str().unwrap_or("").into(),
        );
        record.attributes.insert(
            "flag".into(),
            if outcome == "complete" {
                "complete"
            } else {
                "does not exist"
            }
            .into(),
        );
        if outcome == "complete" && kind == "file" {
            if let (Some(identifier), Some(value)) =
                (request["var_ref"].as_str(), request["binding"].as_str())
            {
                let mut binding = XmlNode {
                    namespace: SC.into(),
                    name: "variable_value".into(),
                    text: value.into(),
                    ..Default::default()
                };
                binding
                    .attributes
                    .insert("variable_id".into(), identifier.into());
                record.children.push(binding);
            }
        }
        if outcome == "complete" {
            let system = facts.child(SC, "system_data").expect("created system data");
            while system
                .children
                .iter()
                .any(|item| item.attribute("id") == counter.to_string())
            {
                counter += 1;
            }
            let item_id = counter.to_string();
            counter += 1;
            let mut reference = XmlNode {
                namespace: SC.into(),
                name: "reference".into(),
                ..Default::default()
            };
            reference
                .attributes
                .insert("item_ref".into(), item_id.clone());
            record.children.push(reference);
            let mut item = XmlNode {
                namespace: if independent {
                    IND_FACTS.into()
                } else {
                    WIN_FACTS.into()
                },
                name: format!("{kind}_item"),
                ..Default::default()
            };
            item.attributes.insert("id".into(), item_id);
            item.attributes.insert("status".into(), "exists".into());
            for (field, content) in values {
                let datatype = if matches!(field.as_str(), "version" | "product_version") {
                    Some("version")
                } else if field == "value"
                    && item
                        .children
                        .iter()
                        .any(|node| node.name == "type" && node.text == "reg_dword")
                {
                    Some("int")
                } else {
                    None
                };
                item.children.push(xml_node(
                    &item.namespace.clone(),
                    &field,
                    &content,
                    datatype,
                ));
            }
            facts
                .child_mut(SC, "system_data")
                .expect("created system data")
                .children
                .push(item);
            entry["value"] = observation
                .map(|row| row["value"].clone())
                .unwrap_or(Value::Null);
        }
        facts
            .child_mut(SC, "collected_objects")
            .expect("created collected objects")
            .children
            .push(record);
        evidence.push(entry);
    }
    Ok(evidence)
}

pub(crate) fn evaluate_targeted<F>(
    facts_xml: &[u8],
    rules_xml: &[u8],
    identifiers: &[String],
    mut collect: F,
) -> Result<(Vec<u8>, Value), AuthError>
where
    F: FnMut(&Value, &[Value]) -> Result<Value, AuthError>,
{
    let mut ids = Vec::new();
    for identifier in identifiers {
        if !ids.contains(identifier) {
            ids.push(identifier.clone());
        }
    }
    if ids.is_empty() || ids.len() > MAX_SELECTED || ids.iter().any(|id| !oval::valid_id(id, "def"))
    {
        return Err(invalid("Выберите определения OVAL для точечной проверки."));
    }
    let mut facts = oval::document(
        facts_xml,
        oval::MAX_RESULTS_FILE,
        "Файл узла должен содержать OVAL System Characteristics без внешних включений.",
    )?;
    let definitions = oval::document(
        rules_xml,
        oval::MAX_DEFINITIONS_FILE,
        "Ожидается OVAL Definitions до 160 МиБ без внешних включений.",
    )?;
    if !facts.is(SC, "oval_system_characteristics") || !definitions.is(DEF, "oval_definitions") {
        return Err(invalid("Неверный формат OVAL для точечной проверки."));
    }
    let engine = Evaluation::new(&definitions, &facts)?;
    if ids.iter().any(|id| !engine.definitions.contains_key(id)) {
        return Err(invalid(
            "Выбранное определение отсутствует в закреплённой редакции OVAL.",
        ));
    }
    let identity = snapshot_identity(&facts);
    let native_view = if identity
        .as_ref()
        .and_then(|identity| identity["arch"].as_str())
        == Some("x86")
    {
        "32_bit"
    } else {
        "64_bit"
    };
    let (before, plan) = diagnose(&engine, &ids, native_view)?;
    let mut evidence = Vec::new();
    let mut collected_at = Value::Null;
    if !plan.is_empty() {
        let identity = identity.ok_or_else(|| {
            invalid("В исходном снимке отсутствуют сборка, ревизия или идентификатор Windows.")
        })?;
        let observed = collect(&identity, &plan)?;
        if observed.get("identity") != Some(&identity) {
            return Err(invalid(
                "Имя, архитектура, сборка или ревизия Windows изменились. Выполните новый аудит.",
            ));
        }
        collected_at = json!(Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true));
        evidence = merge_facts(
            &mut facts,
            &plan,
            observed.get("facts").unwrap_or(&Value::Null),
            FactSource::Collector,
        )?;
    }
    let (result, provenance) = weblogic_materializer::recorded_results(
        &facts,
        &definitions,
        "AuditLedger Windows OVAL",
        Some(&ids),
    )?;
    let mut report = oval::parse(&result, Some(rules_xml))?;
    for (key, value) in oval::system_metadata(facts.child(SC, "system_info")) {
        report[key] = value;
    }
    for rows in ["results", "policy_results"] {
        for row in report[rows].as_array_mut().into_iter().flatten() {
            if let Some(tests) = provenance.get(row["id"].as_str().unwrap_or("")) {
                row["tests"] = json!(tests);
            }
        }
    }
    let facts_at = facts
        .path(&[(SC, "generator"), (oval::COMMON_NS, "timestamp")])
        .map(|node| oval::label(&node.text, 64))
        .unwrap_or_default();
    let collected = evidence
        .iter()
        .filter(|row| matches!(row["status"].as_str(), Some("complete" | "absent")))
        .count();
    let mut evaluation = Map::new();
    evaluation.insert("mode".into(), json!("windows-targeted"));
    evaluation.insert("facts_sha256".into(), json!(sha256(facts_xml)));
    evaluation.insert("definitions_sha256".into(), json!(sha256(rules_xml)));
    evaluation.insert("facts_at".into(), json!(facts_at));
    evaluation.insert("targeted".into(), json!({"before":before, "requested":plan.len(), "evidence":evidence,
        "collected_at":collected_at, "evidence_sha256":canonical::digest(&json!(evidence)), "collected":collected}));
    report["evaluation"] = Value::Object(evaluation);
    Ok((result, report))
}

pub(crate) struct ActiveAssessment {
    pub(crate) report: Value,
    pub(crate) complete: bool,
}

fn safe_snapshot_path(path: &str) -> bool {
    if path.len() > 260 || !path.is_ascii() {
        return false;
    }
    let parts = path.split('\\').collect::<Vec<_>>();
    if parts.len() < 4
        || parts[0].len() != 2
        || !parts[0].as_bytes()[0].is_ascii_alphabetic()
        || parts[0].as_bytes()[1] != b':'
        || parts[1].is_empty()
    {
        return false;
    }
    let extension = parts[parts.len() - 1]
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase());
    if !extension.is_some_and(|extension| {
        matches!(
            extension.as_str(),
            "exe" | "dll" | "sys" | "ocx" | "cpl" | "scr" | "com" | "drv"
        )
    }) {
        return false;
    }
    parts.iter().skip(1).all(|part| {
        !part.is_empty()
            && part.len() <= 240
            && *part != "."
            && *part != ".."
            && !part.ends_with(['.', ' '])
            && !reserved(part)
            && part.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || b"_. -{}()".contains(&byte)
            })
    })
}

// A recorded path proves presence independently of its optional metadata.
// Never replace FileVersion with the version of the product that shipped it.
struct RecordedFile<'a> {
    path: &'a str,
    version: Option<&'a str>,
    product: Option<&'a str>,
}

impl<'a> RecordedFile<'a> {
    fn from_row(path: &'a str, row: &'a Value, evidence: &'a Value) -> Self {
        let product = evidence["product_version"].as_str().filter(|v| file_version(v));
        let version = row["version"].as_str().and_then(|raw| {
            if file_version(raw) {
                return Some(raw);
            }
            // Legacy .NET inventories can include a build label on FileVersion.
            // Only accept an independently corroborated numeric prefix.
            let (number, label) = raw.split_once(" built by: ")?;
            (!label.trim().is_empty() && product == Some(number)).then_some(number)
        });
        Self { path, version, product }
    }

    fn reconcile(&mut self, other: Self) {
        // An ambiguous field stays unknown even if a later row repeats a value.
        self.path = self.path.min(other.path);
        if self.version != other.version {
            self.version = None;
        }
        if self.product != other.product {
            self.product = None;
        }
    }

    fn observation(&self, id: usize) -> Value {
        let mut row = json!({"id":id, "status":"complete"});
        if let Some(version) = self.version {
            row["value"] = json!(version);
        }
        if let Some(product) = self.product {
            row["product_version"] = json!(product);
        }
        row
    }
}

struct RecordedFiles<'a> {
    by_path: BTreeMap<String, RecordedFile<'a>>,
    complete: bool,
}

impl<'a> RecordedFiles<'a> {
    fn new(report: &'a Value) -> Self {
        use std::collections::btree_map::Entry;
        let mut by_path: BTreeMap<String, RecordedFile<'a>> = BTreeMap::new();
        for row in report["software"].as_array().into_iter().flatten() {
            if row["kind"] != "file" {
                continue;
            }
            for evidence in row["evidence"].as_array().into_iter().flatten() {
                let Some(path) = evidence["reference"].as_str().filter(|p| !p.is_empty()) else {
                    continue;
                };
                let file = RecordedFile::from_row(path, row, evidence);
                match by_path.entry(path.to_ascii_lowercase()) {
                    Entry::Vacant(slot) => { slot.insert(file); }
                    Entry::Occupied(mut slot) => slot.get_mut().reconcile(file),
                }
            }
        }
        Self {
            by_path,
            complete: report.pointer("/software_coverage/files/status")
                .and_then(Value::as_str) == Some("complete"),
        }
    }

    fn observation(&self, id: usize, path: &str) -> Value {
        if let Some(file) = self.by_path.get(&path.to_ascii_lowercase()) {
            file.observation(id)
        } else if self.complete {
            json!({"id":id, "status":"absent"})
        } else {
            json!({"id":id, "status":"unavailable"})
        }
    }
}

fn append_file_versions(fields: &mut Vec<(String, String)>, observation: &Value) {
    for (key, name) in [("value", "version"), ("product_version", "product_version")] {
        if let Some(value) = observation[key].as_str().filter(|v| file_version(v)) {
            fields.push((name.into(), value.into()));
        }
    }
}

fn snapshot_file_pattern_observations(
    files: &RecordedFiles<'_>,
    root: &str,
    filename: &str,
    path_pattern: bool,
    filename_pattern: bool,
    recurse_depth: i32,
) -> Vec<(String, Value)> {
    let path_regex = path_pattern.then(|| Regex::new(root).ok()).flatten();
    let filename_regex = filename_pattern.then(|| Regex::new(filename).ok()).flatten();
    let root = root.trim_end_matches('\\');
    let mut collected = BTreeMap::new();
    for file in files.by_path.values() {
        let reference = file.path;
        if !safe_snapshot_path(reference) {
            continue;
        }
        let Some((directory, name)) = reference.rsplit_once('\\') else {
            continue;
        };
        let path_matches = if recurse_depth != 0 {
            directory.len() > root.len()
                && directory[..root.len()].eq_ignore_ascii_case(root)
                && directory[root.len()..].starts_with('\\')
                && {
                    let depth = directory[root.len()..]
                        .trim_start_matches('\\')
                        .split('\\')
                        .count();
                    recurse_depth == -1 || depth <= recurse_depth as usize
                }
        } else if let Some(expression) = &path_regex {
            expression.is_match(directory).unwrap_or(false)
        } else {
            directory.eq_ignore_ascii_case(root)
        };
        if !path_matches {
            continue;
        }
        let filename_matches = if let Some(expression) = &filename_regex {
            expression.is_match(name).unwrap_or(false)
        } else {
            name.eq_ignore_ascii_case(filename)
        };
        if !filename_matches {
            continue;
        }
        collected.insert(reference.to_owned(), file.observation(0));
    }
    collected.into_iter().collect()
}

struct VariableFileRequest {
    identifier: String,
    filename: String,
    view: String,
    var_check: String,
    filepath: bool,
    path_pattern: bool,
    filename_pattern: bool,
    recurse_depth: i32,
}

fn variable_file_request(object: &XmlNode, native_view: &str) -> Option<VariableFileRequest> {
    let behaviors = object.children(WIN_DEF, "behaviors").collect::<Vec<_>>();
    if behaviors.len() > 1
        || behaviors.first().is_some_and(|behavior| {
            !behavior.children.is_empty()
                || !behavior.attributes.keys().all(|key| {
                    matches!(key.as_str(), "windows_view" | "max_depth" | "recurse_direction")
                })
        })
    {
        return None;
    }
    let view = effective_windows_view(behaviors.first().copied(), native_view)?;
    let recurse_depth = match behaviors.first() {
        None => 0,
        Some(behavior)
            if behavior.attribute("recurse_direction").is_empty()
                && behavior.attribute("max_depth").is_empty() =>
        {
            0
        }
        Some(behavior) if behavior.attribute("recurse_direction") == "down" => {
            match behavior.attribute("max_depth") {
                "" | "-1" => -1,
                "1" | "2" | "3" | "4" => behavior.attribute("max_depth").parse().ok()?,
                _ => return None,
            }
        }
        _ => return None,
    };
    let fields = object
        .children
        .iter()
        .filter(|child| !child.is(DEF, "notes") && !child.is(WIN_DEF, "behaviors"))
        .map(|child| (child.namespace.as_str(), child.name.as_str()))
        .collect::<BTreeSet<_>>();
    let split = BTreeSet::from([(WIN_DEF, "path"), (WIN_DEF, "filename")]);
    let filepath = fields == BTreeSet::from([(WIN_DEF, "filepath")]);
    if !filepath && fields != split {
        return None;
    }
    let path = object.child(WIN_DEF, if filepath { "filepath" } else { "path" })?;
    if !path.children.is_empty()
        || !path.text.is_empty()
        || !path.attributes.keys().all(|key| {
            matches!(key.as_str(), "var_ref" | "var_check" | "datatype" | "operation")
        })
        || !matches!(path.attribute("var_check"), "" | "all" | "at least one")
        || !matches!(path.attribute("operation"), "" | "equals" | "pattern match")
        || filepath && path.attribute("operation") == "pattern match"
        || !matches!(path.attribute("datatype"), "" | "string")
        || !oval::valid_id(path.attribute("var_ref"), "var")
    {
        return None;
    }
    let filename = if filepath {
        String::new()
    } else {
        let filename = object.child(WIN_DEF, "filename")?;
        if !filename.children.is_empty()
            || filename.text.is_empty()
            || !filename.attributes.keys().all(|key| matches!(key.as_str(), "operation" | "datatype"))
            || !matches!(
                filename.attribute("operation"),
                "" | "equals" | "case insensitive equals" | "pattern match"
            )
            || !matches!(filename.attribute("datatype"), "" | "string")
        {
            return None;
        }
        filename.text.clone()
    };
    let path_pattern = path.attribute("operation") == "pattern match";
    let filename_pattern = !filepath
        && object
            .child(WIN_DEF, "filename")
            .is_some_and(|filename| filename.attribute("operation") == "pattern match");
    if path_pattern && Regex::new(path.attribute("var_ref")).is_err()
        || filename_pattern && Regex::new(&filename).is_err()
    {
        return None;
    }
    if !filename_pattern && filename.contains(['\\', '/']) {
        return None;
    }
    Some(VariableFileRequest {
        identifier: path.attribute("var_ref").to_owned(),
        filename,
        view: view.to_owned(),
        var_check: path.attribute("var_check").to_owned(),
        filepath,
        path_pattern,
        filename_pattern,
        recurse_depth,
    })
}

fn merge_snapshot_variable_files(
    facts: &mut XmlNode,
    definitions: &XmlNode,
    files: &RecordedFiles<'_>,
    native_view: &str,
    observations: &BTreeMap<String, (Value, Value)>,
) {
    for object in definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .filter(|object| object.is(WIN_DEF, "file_object"))
    {
        let Some(request) = variable_file_request(object, native_view) else {
            continue;
        };
        let Some(roots) = snapshot_variable_values(
            definitions,
            &request.identifier,
            observations,
            &BTreeMap::new(),
            &mut Vec::new(),
            &mut 256,
        ) else {
            continue;
        };
        if request.path_pattern && roots.iter().any(|root| Regex::new(root).is_err()) {
            continue;
        }
        let mut instances = Vec::new();
        let mut unavailable = false;
        for root in &roots {
            let mut collected = BTreeMap::new();
            if request.path_pattern || request.filename_pattern || request.recurse_depth != 0 {
                for (path, observation) in snapshot_file_pattern_observations(
                    files,
                    root,
                    &request.filename,
                    request.path_pattern,
                    request.filename_pattern,
                    request.recurse_depth,
                ) {
                    collected.entry(path).or_insert(observation);
                }
            } else {
                let path = if request.filepath {
                    root.clone()
                } else {
                    format!(r"{}\{}", root.trim_end_matches('\\'), request.filename)
                };
                if !safe_snapshot_path(&path) {
                    unavailable = true;
                    break;
                }
                let observation = files.observation(0, &path);
                if observation["status"] == "unavailable" {
                    unavailable = true;
                    break;
                }
                if observation["status"] == "complete" {
                    collected.insert(path, observation);
                }
            }
            instances.push((root, collected));
        }
        if unavailable
            || instances.iter().all(|(_, collected)| collected.is_empty()) && !files.complete
            || facts
                .child(SC, "collected_objects")
                .into_iter()
                .flat_map(|objects| objects.children(SC, "object"))
                .any(|record| record.attribute("id") == object.attribute("id"))
        {
            continue;
        }
        if request.var_check == "at least one"
            && instances.iter().any(|(_, collected)| !collected.is_empty())
        {
            instances.retain(|(_, collected)| !collected.is_empty());
        }
        for (index, (root, collected)) in instances.into_iter().enumerate() {
            let mut record = collected_record(
                object,
                if collected.is_empty() { "does not exist" } else { "complete" },
            );
            record
                .attributes
                .insert("variable_instance".into(), (index + 1).to_string());
            record_binding(&mut record, &request.identifier, root);
            for (path, observation) in collected {
                let (directory, name) = path.rsplit_once('\\').unwrap();
                let directory = directory.to_owned();
                let name = name.to_owned();
                let mut fields = vec![
                    ("filepath".into(), path),
                    ("path".into(), directory),
                    ("filename".into(), name),
                    ("windows_view".into(), request.view.clone()),
                ];
                append_file_versions(&mut fields, &observation);
                push_fact_item(facts, &mut record, WIN_FACTS, "file_item", fields);
            }
            facts
                .child_mut(SC, "collected_objects")
                .expect("created collected objects")
                .children
                .push(record);
        }
    }
}

fn reference_matches(reference: &str, key: &str) -> bool {
    let reference = reference.to_lowercase();
    let key = key.to_lowercase();
    reference == key
        || reference.strip_prefix("hklm\\") == Some(key.as_str())
        || reference.strip_prefix("hkey_local_machine\\") == Some(key.as_str())
}

fn strip_registry_prefix<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .get(..prefix.len())
        .filter(|start| start.eq_ignore_ascii_case(prefix))
        .map(|_| &value[prefix.len()..])
}

fn registry_reference_view_matches(
    reference: &str,
    key: &str,
    native_view: &str,
    requested_view: &str,
) -> bool {
    let reference = strip_registry_prefix(reference, "HKEY_LOCAL_MACHINE\\")
        .or_else(|| strip_registry_prefix(reference, "HKLM\\"))
        .unwrap_or(reference);
    let (normalized, view) = if let Some(suffix) =
        strip_registry_prefix(reference, r"SOFTWARE\WOW6432Node\")
    {
        if native_view == "32_bit" {
            return false;
        }
        (format!(r"SOFTWARE\{suffix}"), "32_bit")
    } else {
        (reference.to_owned(), native_view)
    };
    view == requested_view && reference_matches(&normalized, key)
}

fn release_part(report: &Value, index: usize) -> String {
    report["release"]
        .as_str()
        .unwrap_or("")
        .split('.')
        .nth(index)
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 10
                && value.bytes().all(|byte| byte.is_ascii_digit())
        })
        .unwrap_or("")
        .to_owned()
}

fn normalized_product_identity(report: &Value) -> Option<Value> {
    let caption = report["os"].as_str()?;
    if caption.is_ascii() || !printable(caption) {
        return None;
    }
    let platform = crate::windows_platform::from_report(report)?;
    let edition = report
        .pointer("/audit/sections/build/value/edition")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| {
            value.is_ascii()
                && printable(value)
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'-'))
        })?;
    if report["edition_id"]
        .as_str()
        .filter(|value| !value.is_empty())
        .is_some_and(|value| !value.eq_ignore_ascii_case(edition))
    {
        return None;
    }
    Some(json!({
        "source":"normalized_cim",
        "normalization":"windows_platform_and_native_edition",
        "original_cim":caption,
        "value":format!("Microsoft {} {edition}", platform.family),
        "family":platform.family,
        "release":platform.release_label,
        "edition":edition,
    }))
}

// Index only the recorded observations, never a live machine. Case aliases
// of the same Windows key/value must agree within each registry view. Keep
// original spelling and the exact typed data in the signed inventory.
struct RecordedRegistry<'a> {
    report: &'a Value,
    entries: BTreeMap<String, BTreeMap<&'a str, Option<&'a Value>>>,
}

impl<'a> RecordedRegistry<'a> {
    fn new(report: &'a Value) -> Self {
        let mut index = Self { report, entries: BTreeMap::new() };
        for (name, views) in report["registry_facts"].as_object().into_iter().flatten() {
            let entry = index.entries.entry(name.to_ascii_lowercase()).or_default();
            for row in views.as_array().into_iter().flatten() {
                let Some(view @ ("32_bit" | "64_bit")) = row["windows_view"].as_str() else {
                    continue;
                };
                let value = entry.entry(view).or_insert(Some(row));
                if *value != Some(row) {
                    *value = None;
                }
            }
        }
        index
    }

    fn summary(&self) -> Value {
        // Report counts only. A conflict counts as unavailable, never as absence.
        let mut totals = Vec::new();
        for view in ["64_bit", "32_bit"] {
            let (mut present, mut absent, mut unavailable) = (0usize, 0usize, 0usize);
            for entry in self.entries.values().filter_map(|views| views.get(view)) {
                match entry.and_then(|row| row["status"].as_str()) {
                    Some("complete") => present += 1,
                    Some("absent") => absent += 1,
                    _ => unavailable += 1,
                }
            }
            if present + absent + unavailable > 0 {
                totals.push(json!({
                    "windows_view":view, "present":present,
                    "absent":absent, "unavailable":unavailable
                }));
            }
        }
        json!(totals)
    }
}

fn recorded_registry_observation(
    registry: &RecordedRegistry<'_>,
    id: usize,
    key: &str,
    name: Option<&str>,
    view: &str,
) -> Option<Value> {
    if key.contains('!') || name.is_some_and(|n| n.contains('!')) {
        return None;
    }
    let reference = match name {
        None => format!(r"HKEY_LOCAL_MACHINE\{key}"),
        Some(name) => format!(r"HKEY_LOCAL_MACHINE\{key}!{name}"),
    };
    let entry = registry.entries.get(&reference.to_ascii_lowercase())?.get(view)?;
    let Some(fact) = entry else {
        return Some(json!({"id":id, "status":"unavailable"}));
    };
    match fact["status"].as_str().unwrap_or("") {
        "complete" => {
            let mut observation = json!({"id":id, "status":"complete", "windows_view":view});
            if name.is_some() {
                observation["type"] = fact["type"].clone();
                observation["value"] = fact["value"].clone();
            }
            Some(observation)
        }
        "absent" => Some(json!({"id":id, "status":"absent"})),
        _ => Some(json!({"id":id, "status":"unavailable"})),
    }
}

fn snapshot_registry_observation(
    registry: &RecordedRegistry<'_>,
    id: usize,
    key: &str,
    name: &str,
    revision: u64,
    processor_architecture: &str,
    native_view: &str,
    view: &str,
    complete_inventory: bool,
) -> Value {
    let report = registry.report;
    if let Some(observation) = recorded_registry_observation(registry, id, key, Some(name), view) {
        return observation;
    }
    let current = key.eq_ignore_ascii_case(CURRENT_VERSION);
    let uninstall = key
        .to_lowercase()
        .starts_with("software\\microsoft\\windows\\currentversion\\uninstall\\");
    let framework = key.to_lowercase().starts_with(&FRAMEWORK.to_lowercase());
    let (value, registry_type) = match name.to_lowercase().as_str() {
        "installhome" if key == APPLICATION_MANAGER_INSTALL => {
            let row = report["software"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|row| row["source"] == "registry")
                .find(|row| {
                    row["reference"].as_str().is_some_and(|reference| {
                        reference
                            .to_ascii_lowercase()
                            .starts_with(&APPLICATION_MANAGER_PREFIX.to_ascii_lowercase())
                            || reference.to_ascii_lowercase().starts_with(&format!(
                                "hklm\\{}",
                                APPLICATION_MANAGER_PREFIX.to_ascii_lowercase()
                            ))
                    }) && row["install_home"]
                        .as_str()
                        .is_some_and(|value| !value.is_empty())
                });
            let Some(row) = row else {
                return if complete_inventory {
                    json!({"id":id, "status":"absent"})
                } else {
                    json!({"id":id, "status":"unavailable"})
                };
            };
            return json!({
                "id":id, "status":"complete", "type":"reg_sz",
                "key":row["reference"], "value":row["install_home"],
            });
        }
        "installpath" if key.eq_ignore_ascii_case(NODEJS_INSTALL) => {
            let home = &report["nodejs_home"];
            if home["status"] != "complete" {
                return json!({"id":id, "status":"unavailable"});
            }
            let root = &home[if view == "32_bit" { "wow64" } else { "native" }];
            if root.is_null() {
                return if complete_inventory {
                    json!({"id":id, "status":"absent"})
                } else {
                    json!({"id":id, "status":"unavailable"})
                };
            }
            return root["value"]
                .as_str()
                .filter(|value| !value.is_empty())
                .map(|value| {
                    json!({
                        "id":id, "status":"complete", "type":"reg_sz",
                        "key":root["key"], "value":value
                    })
                })
                .unwrap_or_else(|| json!({"id":id, "status":"unavailable"}));
        }
        "systemroot" if current => {
            let mut values = BTreeSet::new();
            for row in report["software"].as_array().into_iter().flatten() {
                if !row["name"].as_str().is_some_and(|name| name.eq_ignore_ascii_case("SystemRoot")) {
                    continue;
                }
                let mut evidence = Vec::new();
                if row["source"] == "registry" {
                    evidence.push(row);
                }
                evidence.extend(
                    row["evidence"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|evidence| evidence["source"] == "registry"),
                );
                for evidence in evidence {
                    if evidence["reference"].as_str().is_some_and(|reference| reference_matches(reference, key)) {
                        if let Some(value) = evidence["value"].as_str() {
                            values.insert(value.to_owned());
                        }
                    }
                }
            }
            if values.len() != 1 {
                return json!({"id":id, "status":if values.is_empty() && complete_inventory { "absent" } else { "unavailable" }});
            }
            let value = values.into_iter().next().unwrap_or_default();
            let probe = format!(r"{}\System32\ntoskrnl.exe", value.trim_end_matches('\\'));
            if !printable(&value) || !safe_system_path(&probe) {
                return json!({"id":id, "status":"unavailable"});
            }
            return json!({"id":id, "status":"complete", "type":"reg_sz", "value":value});
        }
        "ubr" if current => (revision.to_string(), "reg_dword"),
        "currentbuild" | "currentbuildnumber" if current => {
            (report["build"].as_str().unwrap_or("").to_owned(), "reg_sz")
        }
        "currentmajorversionnumber" if current => (release_part(report, 0), "reg_dword"),
        "currentminorversionnumber" if current => (release_part(report, 1), "reg_dword"),
        "processor_architecture" if key.eq_ignore_ascii_case(ENVIRONMENT) => {
            (processor_architecture.to_owned(), "reg_sz")
        }
        "java_home" if key.eq_ignore_ascii_case(GRAAL_ENVIRONMENT) => (
            report["java_home"].as_str().unwrap_or("").to_owned(),
            "reg_sz",
        ),
        name if key == THUNDERBIRD_INSTALL && name == THUNDERBIRD_INSTALL_NAME.to_lowercase() => (
            report["thunderbird_home"].as_str().unwrap_or("").to_owned(),
            "reg_sz",
        ),
        "programfilesdir" if key.eq_ignore_ascii_case(PROGRAM_FILES) => {
            let field = if view == "32_bit" {
                "directory_x86"
            } else {
                "directory"
            };
            (
                report["program_files"][field]
                    .as_str()
                    .or(report["program_files"]["directory"].as_str())
                    .unwrap_or("")
                    .to_owned(),
                "reg_sz",
            )
        }
        "productname" if current => {
            let caption = report["os"].as_str().unwrap_or("");
            if caption.is_ascii() {
                (caption.to_owned(), "reg_sz")
            } else if let Some(identity) = normalized_product_identity(report) {
                (
                    identity["value"].as_str().unwrap_or("").to_owned(),
                    "reg_sz",
                )
            } else {
                return json!({"id":id, "status":"unavailable"});
            }
        }
        "installationtype" if current => (
            report["installation_type"]
                .as_str()
                .unwrap_or("")
                .to_owned(),
            "reg_sz",
        ),
        "displayversion" if current => (
            report["display_version"].as_str().unwrap_or("").to_owned(),
            "reg_sz",
        ),
        "editionid" if current => (
            report["edition_id"].as_str().unwrap_or("").to_owned(),
            "reg_sz",
        ),
        "releaseid" if current => (
            report["release_id"].as_str().unwrap_or("").to_owned(),
            "reg_sz",
        ),
        "displayname" | "displayversion" | "version" | "release" if uninstall || framework => {
            let mut values = BTreeSet::new();
            for row in report["software"].as_array().into_iter().flatten() {
                let mut evidence = Vec::new();
                if row["source"] == "registry" {
                    evidence.push(row);
                }
                evidence.extend(
                    row["evidence"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|evidence| evidence["source"] == "registry"),
                );
                for evidence in evidence {
                    let matches = evidence["reference"].as_str().is_some_and(|reference| {
                        registry_reference_view_matches(reference, key, native_view, view)
                    });
                    if matches {
                        let value = if name.eq_ignore_ascii_case("displayname") {
                            row["name"].as_str()
                        } else {
                            row["version"].as_str()
                        };
                        values.insert(value.unwrap_or("").to_owned());
                    }
                }
            }
            let registry_type = if framework && name.eq_ignore_ascii_case("release") {
                "reg_dword"
            } else {
                "reg_sz"
            };
            if values.len() > 1 || values.first().is_some_and(|value| value.is_empty()) {
                return json!({"id":id, "status":"unavailable"});
            }
            if let Some(value) = values.into_iter().next() {
                return json!({"id":id, "status":"complete", "type":registry_type, "value":value});
            }
            (String::new(), registry_type)
        }
        _ => return json!({"id":id, "status":"unavailable"}),
    };
    if value.is_empty() {
        return if complete_inventory {
            json!({"id":id, "status":"absent"})
        } else {
            json!({"id":id, "status":"unavailable"})
        };
    }
    json!({"id":id, "status":"complete", "type":registry_type, "value":value})
}

fn snapshot_appx_observation(
    report: &Value,
    id: usize,
    name: &str,
    complete_inventory: bool,
) -> Value {
    // The scalar representation must not turn a listed package into an
    // absence, or choose a version by the order of the inventory rows.
    let mut version = None;
    for row in report["software"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| matches!(row["kind"].as_str(), Some("appx" | "framework")))
        .filter(|row| {
            row["name"]
                .as_str()
                .is_some_and(|saved| saved.eq_ignore_ascii_case(name))
        })
    {
        let Some(value) = row["version"].as_str().map(str::trim).filter(|v| !v.is_empty()) else {
            return json!({"id":id, "status":"unavailable"});
        };
        if version.is_some_and(|saved| saved != value) {
            return json!({"id":id, "status":"unavailable"});
        }
        version = Some(value);
    }
    if let Some(version) = version {
        json!({"id":id, "status":"complete", "value":version})
    } else if complete_inventory {
        json!({"id":id, "status":"absent"})
    } else {
        json!({"id":id, "status":"unavailable"})
    }
}

fn service_current_state(value: &str) -> Option<&'static str> {
    Some(match value.trim().to_ascii_lowercase().as_str() {
        "running" => "SERVICE_RUNNING",
        "stopped" => "SERVICE_STOPPED",
        "start pending" => "SERVICE_START_PENDING",
        "stop pending" => "SERVICE_STOP_PENDING",
        "continue pending" => "SERVICE_CONTINUE_PENDING",
        "pause pending" => "SERVICE_PAUSE_PENDING",
        "paused" => "SERVICE_PAUSED",
        _ => return None,
    })
}

fn service_start_type(value: &str) -> Option<&'static str> {
    Some(match value.trim().to_ascii_lowercase().as_str() {
        "auto" => "SERVICE_AUTO_START",
        "manual" => "SERVICE_DEMAND_START",
        "disabled" => "SERVICE_DISABLED",
        "boot" => "SERVICE_BOOT_START",
        "system" => "SERVICE_SYSTEM_START",
        _ => return None,
    })
}

fn snapshot_service_observation(report: &Value, id: usize, name: &str) -> Value {
    let section = report.pointer("/audit/sections/services");
    let status = section.and_then(|section| section["status"].as_str());
    let complete = status == Some("complete")
        || status == Some("collected")
            && report
                .pointer("/software_coverage/services/status")
                .and_then(Value::as_str)
                == Some("complete");
    let entries = section
        .and_then(|section| section.pointer("/value/entries"))
        .and_then(Value::as_array);
    let mut matches = entries.into_iter().flatten().filter(|entry| {
        entry["name"]
            .as_str()
            .is_some_and(|saved| saved.eq_ignore_ascii_case(name))
    });
    let Some(entry) = matches.next() else {
        return if complete {
            json!({"id":id, "status":"absent"})
        } else {
            json!({"id":id, "status":"unavailable"})
        };
    };
    if matches.next().is_some() {
        return json!({"id":id, "status":"unavailable"});
    }
    let mut fields = Map::new();
    fields.insert("service_name".into(), entry["name"].clone());
    for (source, target) in [
        ("display", "display_name"),
        ("identity", "start_name"),
        ("binary", "path"),
    ] {
        if let Some(value) = entry[source].as_str().filter(|value| printable(value)) {
            fields.insert(target.into(), json!(value));
        }
    }
    if let Some(value) = entry["state"].as_str().and_then(service_current_state) {
        fields.insert("current_state".into(), json!(value));
    }
    if let Some(value) = entry["startup"].as_str().and_then(service_start_type) {
        fields.insert("start_type".into(), json!(value));
    }
    json!({"id":id, "status":"complete", "value":fields})
}

fn valid_variable_text(values: &[String]) -> bool {
    !values.is_empty()
        && values.len() <= 128
        && values.iter().all(|value| {
            value.len() <= 2048
                && value.chars().all(|character| {
                    !character.is_control() && (!character.is_whitespace() || character == ' ')
                })
        })
}

fn oval_version(value: &str) -> bool {
    let parts = value.split('.').collect::<Vec<_>>();
    (1..=32).contains(&parts.len())
        && parts.iter().all(|part| {
            (1..=128).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn valid_variable_values(values: &[String], datatype: &str) -> bool {
    valid_variable_text(values)
        && match datatype {
            "string" => true,
            "version" => values.iter().all(|value| oval_version(value)),
            _ => false,
        }
}

fn snapshot_concat_values(
    definitions: &XmlNode,
    identifier: &str,
    concat: &XmlNode,
    datatype: &str,
    observations: &BTreeMap<String, (Value, Value)>,
    text_values: &BTreeMap<String, Vec<String>>,
    path: &mut Vec<String>,
    budget: &mut usize,
) -> Option<Vec<String>> {
    if concat.children.is_empty() || concat.children.len() > 16 {
        return None;
    }
    path.push(identifier.to_owned());
    let mut parts = Vec::new();
    for component in &concat.children {
        let values = if component.is(DEF, "literal_component")
            && component.children.is_empty()
            && component.attributes.keys().all(|key| key == "datatype")
            && matches!(component.attribute("datatype"), "" | "string")
        {
            vec![component.text.clone()]
        } else if component.is(DEF, "variable_component")
            && component.children.is_empty()
            && component.attributes.len() == 1
            && !component.attribute("var_ref").is_empty()
        {
            match snapshot_variable_values(
                definitions,
                component.attribute("var_ref"),
                observations,
                text_values,
                path,
                budget,
            ) {
                Some(values) => values,
                None => {
                    path.pop();
                    return None;
                }
            }
        } else if component.is(DEF, "escape_regex")
            && component.children.len() == 1
            && component.attributes.is_empty()
        {
            let inner = &component.children[0];
            if !inner.is(DEF, "object_component")
                || !inner.children.is_empty()
                || inner.attributes.len() != 2
                || inner.attribute("item_field") != "value"
            {
                path.pop();
                return None;
            }
            let Some((request, observation)) = observations.get(inner.attribute("object_ref")) else {
                path.pop();
                return None;
            };
            if request["kind"] != "registry" || observation["status"] != "complete" {
                path.pop();
                return None;
            }
            let Some(value) = observation["value"].as_str() else {
                path.pop();
                return None;
            };
            vec![fancy_regex::escape(value).into_owned()]
        } else if component.is(DEF, "object_component")
            && component.children.is_empty()
            && component.attributes.len() == 2
        {
            let Some((request, observation)) = observations.get(component.attribute("object_ref"))
            else {
                path.pop();
                return None;
            };
            if observation["status"] != "complete" {
                path.pop();
                return None;
            }
            let field = match component.attribute("item_field") {
                "key" if request["kind"] == "registry_set" => "keys",
                "value" if request["kind"] == "registry_set" => "values",
                "subexpression" if request["kind"] == "textfilecontent54_set" => "subexpressions",
                "key" if request["kind"] == "registry" => "key",
                "value" if request["kind"] == "registry" => "value",
                _ => {
                    path.pop();
                    return None;
                }
            };
            if request["kind"] == "registry" {
                let value = observation[field].as_str().or_else(|| {
                    if field == "key" { request["key"].as_str() } else { None }
                });
                match value {
                    Some(value) => vec![value.to_owned()],
                    None => {
                        path.pop();
                        return None;
                    }
                }
            } else {
                let Some(values) = observation[field].as_array() else {
                    path.pop();
                    return None;
                };
                let mut resolved = Vec::new();
                for value in values {
                    let Some(value) = value.as_str() else {
                        path.pop();
                        return None;
                    };
                    resolved.push(value.to_owned());
                }
                resolved
            }
        } else {
            path.pop();
            return None;
        };
        if !valid_variable_text(&values) {
            path.pop();
            return None;
        }
        parts.push(values);
    }
    path.pop();
    let mut values = vec![String::new()];
    for part in parts {
        let mut combined = Vec::new();
        for prefix in &values {
            for suffix in &part {
                combined.push(format!("{prefix}{suffix}"));
            }
        }
        if !valid_variable_text(&combined) {
            return None;
        }
        values = combined;
    }
    if matches!(
        identifier,
        "oval:ru.altx-soft.win:var:480" | "oval:ru.altx-soft.win:var:2352"
    ) && !values.iter().all(|value| oval_version(value))
    {
        return None;
    }
    valid_variable_values(&values, datatype).then_some(values)
}

fn snapshot_variable_values(
    definitions: &XmlNode,
    identifier: &str,
    observations: &BTreeMap<String, (Value, Value)>,
    text_values: &BTreeMap<String, Vec<String>>,
    path: &mut Vec<String>,
    budget: &mut usize,
) -> Option<Vec<String>> {
    if path.iter().any(|item| item == identifier) || path.len() >= 16 || *budget == 0 {
        return None;
    }
    *budget -= 1;
    let variable = definitions
        .child(DEF, "variables")?
        .children
        .iter()
        .find(|node| node.attribute("id") == identifier)?;
    let datatype = variable.attribute("datatype");
    if !matches!(datatype, "string" | "version") {
        return None;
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
        return valid_variable_values(&values, datatype).then_some(values);
    }
    if let [component] = nodes.as_slice() {
        if variable.is(DEF, "local_variable")
            && component.is(DEF, "object_component")
            && component.children.is_empty()
            && component.attributes.len() == 2
        {
            let (request, observation) = observations.get(component.attribute("object_ref"))?;
            if observation["status"] != "complete" {
                return None;
            }
            let values = match component.attribute("item_field") {
                "key" if request["kind"] == "registry_set" => observation["keys"]
                    .as_array()?
                    .iter()
                    .map(|value| value.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()?,
                "value" if request["kind"] == "registry_set" => observation["values"]
                    .as_array()?
                    .iter()
                    .map(|value| value.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()?,
                "key" if request["kind"] == "registry" => {
                    vec![observation["key"].as_str().or_else(|| request["key"].as_str())?.to_owned()]
                }
                "value" if request["kind"] == "registry" => {
                    vec![observation["value"].as_str()?.to_owned()]
                }
                _ => return None,
            };
            return valid_variable_values(&values, datatype).then_some(values);
        }
    }
    if let [capture] = nodes.as_slice() {
        if variable.is(DEF, "local_variable")
            && variable.attribute("datatype") == "string"
            && capture.is(DEF, "regex_capture")
            && capture.children.len() == 1
            && capture.attribute("pattern").len() <= 2048
        {
            let component = &capture.children[0];
            if !component.is(DEF, "object_component")
                || !component.children.is_empty()
                || component.attributes.len() != 2
                || component.attribute("item_field") != "text"
            {
                return None;
            }
            let expression = Regex::new(capture.attribute("pattern")).ok()?;
            let mut values = Vec::new();
            for text in text_values
                .get(component.attribute("object_ref"))
                .into_iter()
                .flatten()
            {
                let Ok(Some(captures)) = expression.captures(text) else {
                    continue;
                };
                let Some(value) = captures.get(1) else {
                    continue;
                };
                if !values.iter().any(|saved| saved == value.as_str()) {
                    values.push(value.as_str().to_owned());
                }
            }
            return valid_variable_values(&values, datatype).then_some(values);
        }
    }
    if let [unique] = nodes.as_slice() {
        if variable.is(DEF, "local_variable")
            && unique.is(DEF, "unique")
            && !unique.children.is_empty()
            && unique.children.len() <= 16
        {
            path.push(identifier.to_owned());
            let mut values = Vec::new();
            for component in &unique.children {
                if component.is(DEF, "concat") {
                    let Some(part) = snapshot_concat_values(
                        definitions,
                        identifier,
                        component,
                        datatype,
                        observations,
                        text_values,
                        path,
                        budget,
                    ) else {
                        path.pop();
                        return None;
                    };
                    for value in part {
                        if !values.iter().any(|saved| saved == &value) {
                            values.push(value);
                        }
                    }
                    continue;
                }
                let Some((request, observation)) =
                    observations.get(component.attribute("object_ref"))
                else {
                    path.pop();
                    return None;
                };
                if !component.is(DEF, "object_component")
                    || !component.children.is_empty()
                    || component.attributes.len() != 2
                    || component.attribute("item_field") != "value"
                    || !matches!(request["kind"].as_str(), Some("registry" | "registry_set"))
                    || observation["status"] != "complete"
                {
                    path.pop();
                    return None;
                }
                let component_values = if request["kind"] == "registry" {
                    vec![observation["value"].as_str()]
                } else {
                    observation["values"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|value| value.as_str())
                        .collect::<Vec<_>>()
                };
                for value in component_values.into_iter().flatten() {
                    if !values.iter().any(|saved| saved == value) {
                        values.push(value.to_owned());
                    }
                }
            }
            path.pop();
            return valid_variable_values(&values, datatype).then_some(values);
        }
    }
    let concat = match nodes.as_slice() {
        [node] if variable.is(DEF, "local_variable") && node.is(DEF, "concat") => *node,
        _ => return None,
    };
    snapshot_concat_values(
        definitions,
        identifier,
        concat,
        datatype,
        observations,
        text_values,
        path,
        budget,
    )
}

struct VariableRegistryRequest {
    identifier: String,
    name: String,
    view: String,
}

fn variable_registry_request(object: &XmlNode, native_view: &str) -> Option<VariableRegistryRequest> {
    let behaviors = object.children(WIN_DEF, "behaviors").collect::<Vec<_>>();
    if behaviors.len() > 1
        || behaviors.first().is_some_and(|behavior| {
            !behavior.children.is_empty()
                || !behavior.attributes.keys().all(|key| key == "windows_view")
        })
    {
        return None;
    }
    let view = effective_windows_view(behaviors.first().copied(), native_view)?;
    let fields = object
        .children
        .iter()
        .filter(|child| !child.is(DEF, "notes") && !child.is(WIN_DEF, "behaviors"))
        .map(|child| (child.namespace.as_str(), child.name.as_str()))
        .collect::<BTreeSet<_>>();
    if fields != BTreeSet::from([(WIN_DEF, "hive"), (WIN_DEF, "key"), (WIN_DEF, "name")])
        || literal(object, "hive")? != "HKEY_LOCAL_MACHINE"
    {
        return None;
    }
    let mut keys = object.children(WIN_DEF, "key");
    let key = keys.next()?;
    if keys.next().is_some()
        || !key.children.is_empty()
        || !key.text.is_empty()
        || !key.attributes.keys().all(|attribute| {
            matches!(attribute.as_str(), "var_ref" | "var_check" | "operation" | "datatype")
        })
        || !matches!(key.attribute("var_check"), "" | "all" | "at least one")
        || !matches!(key.attribute("operation"), "" | "equals")
        || !matches!(key.attribute("datatype"), "" | "string")
        || !oval::valid_id(key.attribute("var_ref"), "var")
    {
        return None;
    }
    let name = literal(object, "name")?;
    if !printable(name) {
        return None;
    }
    Some(VariableRegistryRequest {
        identifier: key.attribute("var_ref").to_owned(),
        name: name.to_owned(),
        view: view.to_owned(),
    })
}

fn merge_snapshot_variable_registry(
    facts: &mut XmlNode,
    definitions: &XmlNode,
    registry: &RecordedRegistry<'_>,
    revision: u64,
    processor_architecture: &str,
    native_view: &str,
    complete_registry: bool,
    observations: &mut BTreeMap<String, (Value, Value)>,
) {
    for object in definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .filter(|object| object.is(WIN_DEF, "registry_object"))
    {
        let Some(request) = variable_registry_request(object, native_view) else {
            continue;
        };
        let Some(roots) = snapshot_variable_values(
            definitions,
            &request.identifier,
            observations,
            &BTreeMap::new(),
            &mut Vec::new(),
            &mut 256,
        ) else {
            continue;
        };
        let roots = roots.into_iter().fold(Vec::new(), |mut roots, root| {
            if !roots.contains(&root) {
                roots.push(root);
            }
            roots
        });
        // Dropping an invalid binding would present the rest as exhaustive.
        if roots.is_empty() || roots.iter().any(|root| {
            !printable(root) || root.starts_with('\\') || root.ends_with('\\')
        }) {
            continue;
        }
        let resolved = roots
            .iter()
            .map(|root| {
                snapshot_registry_observation(
                    registry,
                    0,
                    root,
                    &request.name,
                    revision,
                    processor_architecture,
                    native_view,
                    &request.view,
                    complete_registry,
                )
            })
            .collect::<Vec<_>>();
        if resolved.iter().any(|observation| {
            observation["status"] == "unavailable"
                || observation["status"] == "complete"
                    && (!printable(observation["value"].as_str().unwrap_or(""))
                        || !matches!(observation["type"].as_str(), Some("reg_sz" | "reg_dword"))
                        || observation["type"] == "reg_dword"
                            && !observation["value"]
                                .as_str()
                                .is_some_and(|value| (1..=10).contains(&value.len())
                                    && value.bytes().all(|byte| byte.is_ascii_digit())))
        }) {
            continue;
        }
        if facts
            .child(SC, "collected_objects")
            .into_iter()
            .flat_map(|objects| objects.children(SC, "object"))
            .any(|record| record.attribute("id") == object.attribute("id"))
        {
            continue;
        }
        for (index, (root, observation)) in roots.iter().zip(&resolved).enumerate() {
            let complete = observation["status"] == "complete";
            let mut record = collected_record(
                object,
                if complete { "complete" } else { "does not exist" },
            );
            record
                .attributes
                .insert("variable_instance".into(), (index + 1).to_string());
            record_binding(&mut record, &request.identifier, root);
            if complete {
                push_fact_item(
                    facts,
                    &mut record,
                    WIN_FACTS,
                    "registry_item",
                    vec![
                        ("hive".into(), "HKEY_LOCAL_MACHINE".into()),
                        (
                            "key".into(),
                            observation["key"].as_str().unwrap_or(root).to_owned(),
                        ),
                        ("name".into(), request.name.clone()),
                        (
                            "type".into(),
                            observation["type"].as_str().unwrap_or("").to_owned(),
                        ),
                        (
                            "value".into(),
                            observation["value"].as_str().unwrap_or("").to_owned(),
                        ),
                        ("windows_view".into(), request.view.clone()),
                    ],
                );
            }
            facts
                .child_mut(SC, "collected_objects")
                .expect("created collected objects")
                .children
                .push(record);
        }
        if roots.len() == 1 {
            observations.insert(
                object.attribute("id").into(),
                (json!({"kind":"registry","key":roots[0]}), resolved[0].clone()),
            );
        } else {
            // variable_value records include unsuccessful lookups. An
            // object_component may only read fields of actual matching items.
            let keys = roots.iter().zip(&resolved)
                .filter(|(_, observation)| observation["status"] == "complete")
                .map(|(root, observation)| observation["key"].as_str().unwrap_or(root))
                .collect::<Vec<_>>();
            let values = resolved
                .iter()
                .filter(|observation| observation["status"] == "complete")
                .filter_map(|observation| observation["value"].as_str().map(str::to_owned))
                .collect::<Vec<_>>();
            observations.insert(
                object.attribute("id").into(),
                (
                    json!({"kind":"registry_set"}),
                    json!({
                        "status":if values.is_empty() { "does not exist" } else { "complete" },
                        "keys":keys,
                        "values":values,
                    }),
                ),
            );
        }
    }
}

fn merge_snapshot_variables(
    facts: &mut XmlNode,
    definitions: &XmlNode,
    objects: &[(&XmlNode, String)],
    observations: &BTreeMap<String, (Value, Value)>,
    text_values: &BTreeMap<String, Vec<String>>,
) {
    let mut counter = 1u64;
    for (object, identifier) in objects {
        let Some(datatype) = definitions
            .child(DEF, "variables")
            .into_iter()
            .flat_map(|variables| &variables.children)
            .find(|variable| variable.attribute("id") == identifier)
            .map(|variable| variable.attribute("datatype"))
        else {
            continue;
        };
        let Some(values) = snapshot_variable_values(
            definitions,
            identifier,
            observations,
            text_values,
            &mut Vec::new(),
            &mut 256,
        ) else {
            continue;
        };
        let mut record = XmlNode {
            namespace: SC.into(),
            name: "object".into(),
            ..Default::default()
        };
        record
            .attributes
            .insert("id".into(), object.attribute("id").into());
        record
            .attributes
            .insert("version".into(), object.attribute("version").into());
        record.attributes.insert("flag".into(), "complete".into());
        for value in values {
            let system = facts.child(SC, "system_data").expect("created system data");
            while system
                .children
                .iter()
                .any(|item| item.attribute("id") == counter.to_string())
            {
                counter += 1;
            }
            let item_id = counter.to_string();
            counter += 1;
            let mut reference = XmlNode {
                namespace: SC.into(),
                name: "reference".into(),
                ..Default::default()
            };
            reference
                .attributes
                .insert("item_ref".into(), item_id.clone());
            record.children.push(reference);
            let mut binding = XmlNode {
                namespace: SC.into(),
                name: "variable_value".into(),
                text: value.clone(),
                ..Default::default()
            };
            binding
                .attributes
                .insert("variable_id".into(), identifier.clone());
            record.children.push(binding);
            let mut item = XmlNode {
                namespace: IND_FACTS.into(),
                name: "variable_item".into(),
                ..Default::default()
            };
            item.attributes.insert("id".into(), item_id);
            item.attributes.insert("status".into(), "exists".into());
            item.children.extend([
                xml_node(IND_FACTS, "var_ref", identifier, None),
                xml_node(IND_FACTS, "value", &value, Some(datatype)),
            ]);
            facts
                .child_mut(SC, "system_data")
                .expect("created system data")
                .children
                .push(item);
        }
        facts
            .child_mut(SC, "collected_objects")
            .expect("created collected objects")
            .children
            .push(record);
    }
}

fn variable_sources_at(
    definitions: &XmlNode,
    identifier: &str,
    path: &mut Vec<String>,
    budget: &mut usize,
    sources: &mut Vec<String>,
    source_fields: &mut Vec<Value>,
) {
    if path.iter().any(|item| item == identifier) || path.len() >= 16 || *budget == 0 {
        return;
    }
    *budget -= 1;
    let Some(variable) = definitions
        .child(DEF, "variables")
        .into_iter()
        .flat_map(|variables| &variables.children)
        .find(|node| node.attribute("id") == identifier)
    else {
        return;
    };
    if !matches!(variable.attribute("datatype"), "string" | "version") {
        return;
    }
    let nodes = variable
        .children
        .iter()
        .filter(|node| !node.is(DEF, "notes"))
        .collect::<Vec<_>>();
    if let [capture] = nodes.as_slice() {
        if variable.is(DEF, "local_variable") && capture.is(DEF, "regex_capture") {
            for component in &capture.children {
                if component.is(DEF, "object_component")
                    && component.attribute("item_field") == "text"
                {
                    let identifier = component.attribute("object_ref").to_owned();
                    if !identifier.is_empty() && !sources.contains(&identifier) {
                        sources.push(identifier.clone());
                    }
                    source_fields.push(json!({"object":identifier, "field":"text"}));
                }
            }
            return;
        }
    }
    let concat = match nodes.as_slice() {
        [node]
            if variable.is(DEF, "local_variable")
                && node.is(DEF, "concat")
                && !node.children.is_empty()
                && node.children.len() <= 16 =>
        {
            *node
        }
        _ => return,
    };
    path.push(identifier.to_owned());
    for component in &concat.children {
        if component.is(DEF, "variable_component") && component.children.is_empty() {
            variable_sources_at(
                definitions,
                component.attribute("var_ref"),
                path,
                budget,
                sources,
                source_fields,
            );
        } else if component.is(DEF, "object_component")
            && component.children.is_empty()
            && matches!(
                component.attribute("item_field"),
                "key" | "value" | "text" | "subexpression"
            )
        {
            let identifier = component.attribute("object_ref").to_owned();
            if !identifier.is_empty() && !sources.contains(&identifier) {
                sources.push(identifier.clone());
            }
            source_fields.push(json!({
                "object":identifier, "field":component.attribute("item_field")
            }));
        }
    }
    path.pop();
}

fn variable_provenance(definitions: &XmlNode, facts: &XmlNode) -> Vec<Value> {
    let mut rows = Vec::new();
    for object in definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .filter(|object| object.is(IND_DEF, "variable_object"))
    {
        let Some(identifier) = variable_reference(object) else {
            continue;
        };
        let Some(datatype) = definitions
            .child(DEF, "variables")
            .into_iter()
            .flat_map(|variables| &variables.children)
            .find(|variable| variable.attribute("id") == identifier)
            .map(|variable| variable.attribute("datatype"))
        else {
            continue;
        };
        for record in facts
            .child(SC, "collected_objects")
            .into_iter()
            .flat_map(|objects| objects.children(SC, "object"))
            .filter(|record| record.attribute("id") == object.attribute("id"))
        {
            let values = record
                .children(SC, "variable_value")
                .filter(|value| value.attribute("variable_id") == identifier)
                .map(|value| value.text.clone())
                .collect::<Vec<_>>();
            if values.is_empty() {
                continue;
            }
            let mut sources = Vec::new();
            let mut source_fields = Vec::new();
            variable_sources_at(
                definitions,
                identifier,
                &mut Vec::new(),
                &mut 256,
                &mut sources,
                &mut source_fields,
            );
            rows.push(json!({
                "object":object.attribute("id"), "var_ref":identifier, "datatype":datatype,
                "flag":record.attribute("flag"), "values":values, "sources":sources,
                "source_fields":source_fields,
            }));
        }
    }
    rows
}

#[derive(Clone)]
struct FirefoxRoot {
    hive: String,
    key: String,
    view: String,
    path: String,
}

fn firefox_root(value: &Value, hive: &str, view: &str) -> Option<FirefoxRoot> {
    let root = value.as_object()?;
    if root.len() != 3 || root["hive"] != hive {
        return None;
    }
    let key = root["key"].as_str()?;
    let path = root["value"].as_str()?;
    let suffix = if hive == "HKEY_LOCAL_MACHINE" {
        key.strip_prefix(FIREFOX_PREFIX)?
    } else {
        let (_, user_key) = key.split_once('\\')?;
        user_key.strip_prefix(FIREFOX_PREFIX)?
    };
    if suffix.is_empty()
        || suffix.contains(['\\', '/'])
        || !key.is_ascii()
        || key.len() > 384
        || !safe_textfile_path(path)
    {
        return None;
    }
    Some(FirefoxRoot {
        hive: hive.into(),
        key: key.into(),
        view: view.into(),
        path: path.into(),
    })
}

fn firefox_roots(report: &Value, native_view: &str) -> Option<Vec<FirefoxRoot>> {
    let fact = report["firefox_home"].as_object()?;
    if fact.len() != 4 || fact["status"] != "complete" {
        return None;
    }
    let mut roots = Vec::new();
    for (field, view) in [("native", native_view), ("wow64", "32_bit")] {
        let value = &fact[field];
        if !value.is_null() {
            roots.push(firefox_root(value, "HKEY_LOCAL_MACHINE", view)?);
        }
    }
    let users = fact["users"].as_array()?;
    if users.len() > 32 {
        return None;
    }
    for value in users {
        roots.push(firefox_root(value, "HKEY_USERS", native_view)?);
    }
    let mut unique = BTreeSet::new();
    if roots.len() > 96
        || roots.iter().any(|root| {
            !unique.insert(format!(
                "{}\\{}\\{}",
                root.hive.to_lowercase(),
                root.key.to_lowercase(),
                root.path.to_lowercase()
            ))
        })
    {
        return None;
    }
    Some(roots)
}

fn firefox_set_object<'a>(definitions: &'a XmlNode) -> Option<&'a XmlNode> {
    let object = definitions
        .child(DEF, "objects")?
        .children
        .iter()
        .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:49145")?;
    let [set] = object.children.as_slice() else {
        return None;
    };
    let [machine, users] = set.children.as_slice() else {
        return None;
    };
    let references = |node: &XmlNode| {
        node.children
            .iter()
            .filter(|child| child.is(DEF, "object_reference"))
            .map(|child| child.text.clone())
            .collect::<Vec<_>>()
    };
    if !set.is(DEF, "set")
        || !machine.is(DEF, "set")
        || !users.is(DEF, "set")
        || references(set).len() != 0
        || references(machine)
            != [
                "oval:ru.altx-soft.win:obj:49148",
                "oval:ru.altx-soft.win:obj:49147",
            ]
        || references(users) != ["oval:ru.altx-soft.win:obj:49146"]
        || set
            .nodes()
            .iter()
            .any(|node| node.is(DEF, "filter") || !node.children.is_empty() && !node.is(DEF, "set"))
    {
        return None;
    }
    Some(object)
}

fn thunderbird_file_request(object: &XmlNode, report: &Value, native_view: &str) -> Option<Value> {
    if object.attribute("id") != "oval:ru.altx-soft.win:obj:49142" {
        return None;
    }
    let paths = object.children(WIN_DEF, "path").collect::<Vec<_>>();
    let filenames = object.children(WIN_DEF, "filename").collect::<Vec<_>>();
    let ([path], [filename]) = (paths.as_slice(), filenames.as_slice()) else {
        return None;
    };
    if path.attributes.len() != 2
        || path.attribute("var_ref") != "oval:ru.altx-soft.win:var:3553"
        || path.attribute("var_check") != "at least one"
        || !path.children.is_empty()
        || !matches!(filename.attribute("operation"), "" | "equals")
        || filename.text != "thunderbird.exe"
        || object.children.len() != 2
    {
        return None;
    }
    let root = report["thunderbird_home"].as_str()?;
    let executable = format!("{}\\thunderbird.exe", root.trim_end_matches('\\'));
    safe_textfile_path(&executable).then(|| {
        json!({
            "kind":"file", "path":executable, "view":native_view,
            "var_ref":"oval:ru.altx-soft.win:var:3553", "binding":root
        })
    })
}

fn sqlite_textfilecontent_request(
    object: &XmlNode,
    definitions: &XmlNode,
    observations: &BTreeMap<String, (Value, Value)>,
    native_view: &str,
) -> Option<(Vec<String>, String, String)> {
    let behaviors = object.children(IND_DEF, "behaviors").collect::<Vec<_>>();
    let paths = object.children(IND_DEF, "path").collect::<Vec<_>>();
    let filenames = object.children(IND_DEF, "filename").collect::<Vec<_>>();
    let patterns = object.children(IND_DEF, "pattern").collect::<Vec<_>>();
    let instances = object.children(IND_DEF, "instance").collect::<Vec<_>>();
    let ([behavior], [path], [filename], [pattern], [instance]) = (
        behaviors.as_slice(),
        paths.as_slice(),
        filenames.as_slice(),
        patterns.as_slice(),
        instances.as_slice(),
    ) else {
        return None;
    };
    if native_view != "64_bit"
        || behavior.attributes.len() != 3
        || behavior.attribute("max_depth") != "-1"
        || behavior.attribute("recurse_direction") != "down"
        || behavior.attribute("windows_view") != "64_bit"
        || path.attributes.len() != 2
        || path.attribute("var_check") != "at least one"
        || !path.children.is_empty()
        || filename.attribute("operation") != "case insensitive equals"
        || !filename.text.eq_ignore_ascii_case("sqlite3.dll")
        || pattern.attribute("operation") != "pattern match"
        || pattern.text != r"(?<![0-9.])(3\.[0-9]+\.[0-9]+)(?![0-9.])"
        || instance.attribute("datatype") != "int"
        || instance.attribute("operation") != "greater than or equal"
        || instance.text != "1"
        || object
            .children
            .iter()
            .filter(|node| !node.is(DEF, "notes"))
            .count()
            != 5
    {
        return None;
    }
    let identifier = path.attribute("var_ref");
    let roots = snapshot_variable_values(
        definitions,
        identifier,
        observations,
        &BTreeMap::new(),
        &mut Vec::new(),
        &mut 256,
    )?;
    if roots.iter().any(|root| !safe_textfile_path(root)) {
        return None;
    }
    Some((roots, identifier.to_owned(), pattern.text.clone()))
}

fn thunderbird_textfilecontent_request(
    object: &XmlNode,
    definitions: &XmlNode,
    observations: &BTreeMap<String, (Value, Value)>,
) -> Option<(String, String, String, String)> {
    if object.attribute("id") != "oval:ru.altx-soft.win:obj:49143" {
        return None;
    }
    let paths = object.children(IND_DEF, "path").collect::<Vec<_>>();
    let filenames = object.children(IND_DEF, "filename").collect::<Vec<_>>();
    let patterns = object.children(IND_DEF, "pattern").collect::<Vec<_>>();
    let instances = object.children(IND_DEF, "instance").collect::<Vec<_>>();
    let ([root], [filename], [pattern], [instance]) = (
        paths.as_slice(),
        filenames.as_slice(),
        patterns.as_slice(),
        instances.as_slice(),
    ) else {
        return None;
    };
    if root.attributes.len() != 2
        || root.attribute("var_ref") != "oval:ru.altx-soft.win:var:3554"
        || root.attribute("var_check") != "at least one"
        || !root.children.is_empty()
        || !matches!(filename.attribute("operation"), "" | "equals")
        || filename.text != "channel-prefs.js"
        || pattern.attribute("operation") != "pattern match"
        || pattern.text != r"^.*app\.update\.channel.*release.*$"
        || instance.attribute("datatype") != "int"
        || !matches!(instance.attribute("operation"), "" | "equals")
        || instance.text != "1"
        || object.children.len() != 4
    {
        return None;
    }
    let identifier = root.attribute("var_ref");
    let roots = snapshot_variable_values(
        definitions,
        identifier,
        observations,
        &BTreeMap::new(),
        &mut Vec::new(),
        &mut 256,
    )?;
    if roots.len() != 1 || !safe_textfile_path(&roots[0]) {
        return None;
    }
    let path = format!("{}\\channel-prefs.js", roots[0].trim_end_matches('\\'));
    Some((
        path,
        identifier.to_owned(),
        roots[0].clone(),
        pattern.text.clone(),
    ))
}

fn firefox_textfilecontent_request(
    object: &XmlNode,
    definitions: &XmlNode,
    observations: &BTreeMap<String, (Value, Value)>,
) -> Option<(Vec<String>, String, Vec<String>, String)> {
    let expected = match object.attribute("id") {
        "oval:ru.altx-soft.win:obj:49149" => r"^.*app\.update\.channel.*release.*$",
        "oval:ru.altx-soft.win:obj:49659" => r"^.*app\.update\.channel.*esr.*$",
        _ => return None,
    };
    let paths = object.children(IND_DEF, "path").collect::<Vec<_>>();
    let filenames = object.children(IND_DEF, "filename").collect::<Vec<_>>();
    let patterns = object.children(IND_DEF, "pattern").collect::<Vec<_>>();
    let instances = object.children(IND_DEF, "instance").collect::<Vec<_>>();
    let ([root], [filename], [pattern], [instance]) = (
        paths.as_slice(),
        filenames.as_slice(),
        patterns.as_slice(),
        instances.as_slice(),
    ) else {
        return None;
    };
    if root.attributes.len() != 2
        || root.attribute("var_ref") != "oval:ru.altx-soft.win:var:3556"
        || root.attribute("var_check") != "at least one"
        || !root.children.is_empty()
        || !matches!(filename.attribute("operation"), "" | "equals")
        || filename.text != "channel-prefs.js"
        || pattern.attribute("operation") != "pattern match"
        || pattern.text != expected
        || instance.attribute("datatype") != "int"
        || !matches!(instance.attribute("operation"), "" | "equals")
        || instance.text != "1"
        || object.children.len() != 4
    {
        return None;
    }
    let identifier = root.attribute("var_ref");
    let roots = snapshot_variable_values(
        definitions,
        identifier,
        observations,
        &BTreeMap::new(),
        &mut Vec::new(),
        &mut 256,
    )?;
    if roots.is_empty() || roots.iter().any(|root| !safe_textfile_path(root)) {
        return None;
    }
    let paths = roots
        .iter()
        .map(|root| format!("{}\\channel-prefs.js", root.trim_end_matches('\\')))
        .collect();
    Some((paths, identifier.to_owned(), roots, pattern.text.clone()))
}

fn graal_textfilecontent_request(
    object: &XmlNode,
    definitions: &XmlNode,
    observations: &BTreeMap<String, (Value, Value)>,
) -> Option<(String, String, String, String)> {
    let paths = object.children(IND_DEF, "path").collect::<Vec<_>>();
    let filenames = object.children(IND_DEF, "filename").collect::<Vec<_>>();
    let patterns = object.children(IND_DEF, "pattern").collect::<Vec<_>>();
    let instances = object.children(IND_DEF, "instance").collect::<Vec<_>>();
    let ([root], [filename], [pattern], [instance]) = (
        paths.as_slice(),
        filenames.as_slice(),
        patterns.as_slice(),
        instances.as_slice(),
    ) else {
        return None;
    };
    let expected = match object.attribute("id") {
        "oval:ru.altx-soft.win:obj:55959" => r#"JAVA_VERSION="(\d+\.\d+\.\d+)""#,
        "oval:ru.altx-soft.win:obj:55960" => r#"GRAALVM_VERSION="([\.\d]+)""#,
        _ => return None,
    };
    if root.attributes.len() != 2
        || root.attribute("var_ref") != "oval:ru.altx-soft.win:var:5799"
        || root.attribute("var_check") != "at least one"
        || !root.children.is_empty()
        || !matches!(filename.attribute("operation"), "" | "equals")
        || filename.text != "release"
        || pattern.attribute("operation") != "pattern match"
        || pattern.text != expected
        || instance.attribute("datatype") != "int"
        || !matches!(instance.attribute("operation"), "" | "equals")
        || instance.text != "1"
        || object
            .children
            .iter()
            .filter(|node| !node.is(DEF, "notes"))
            .count()
            != 4
    {
        return None;
    }
    let identifier = root.attribute("var_ref");
    let roots = snapshot_variable_values(
        definitions,
        identifier,
        observations,
        &BTreeMap::new(),
        &mut Vec::new(),
        &mut 256,
    )?;
    if roots.len() != 1 || !safe_textfile_path(&roots[0]) {
        return None;
    }
    Some((
        format!("{}\\release", roots[0].trim_end_matches('\\')),
        identifier.to_owned(),
        roots[0].clone(),
        pattern.text.clone(),
    ))
}

fn nodejs_textfilecontent_request(
    object: &XmlNode,
    definitions: &XmlNode,
    observations: &BTreeMap<String, (Value, Value)>,
    report: &Value,
) -> Option<(Vec<String>, String, Vec<String>, String)> {
    if object.attribute("id") != "oval:ru.altx-soft.win:obj:45201"
        || object.attribute("version") != "2"
        || object.children.len() != 5
    {
        return None;
    }
    let behaviors = object.children(IND_DEF, "behaviors").collect::<Vec<_>>();
    let paths = object.children(IND_DEF, "path").collect::<Vec<_>>();
    let filenames = object.children(IND_DEF, "filename").collect::<Vec<_>>();
    let patterns = object.children(IND_DEF, "pattern").collect::<Vec<_>>();
    let instances = object.children(IND_DEF, "instance").collect::<Vec<_>>();
    let ([behaviors], [path], [filename], [pattern], [instance]) = (
        behaviors.as_slice(),
        paths.as_slice(),
        filenames.as_slice(),
        patterns.as_slice(),
        instances.as_slice(),
    ) else {
        return None;
    };
    if behaviors.attributes.len() != 2
        || behaviors.attribute("max_depth") != "3"
        || behaviors.attribute("recurse_direction") != "down"
        || path.attributes.len() != 2
        || path.attribute("var_ref") != "oval:ru.altx-soft.win:var:548"
        || path.attribute("var_check") != "at least one"
        || !path.children.is_empty()
        || !filename.attributes.is_empty()
        || filename.text != "package.json"
        || pattern.attribute("operation") != "pattern match"
        || pattern.text != r#"^[\w\W]*"_id": ".*?@(.*?)""#
        || instance.attribute("datatype") != "int"
        || !matches!(instance.attribute("operation"), "" | "equals")
        || instance.text != "1"
    {
        return None;
    }
    let identifier = path.attribute("var_ref");
    let roots = snapshot_variable_values(
        definitions,
        identifier,
        observations,
        &BTreeMap::new(),
        &mut Vec::new(),
        &mut 256,
    )?;
    if roots.is_empty()
        || roots
            .iter()
            .any(|root| !safe_textfile_path(root.trim_end_matches('\\')))
    {
        return None;
    }
    let paths = nodejs_package_paths(report, &roots);
    Some((paths, identifier.to_owned(), roots, pattern.text.clone()))
}

fn literal_textfilecontent_request(object: &XmlNode) -> Option<(String, String, String)> {
    let paths = object.children(IND_DEF, "path").collect::<Vec<_>>();
    let filenames = object.children(IND_DEF, "filename").collect::<Vec<_>>();
    let patterns = object.children(IND_DEF, "pattern").collect::<Vec<_>>();
    let instances = object.children(IND_DEF, "instance").collect::<Vec<_>>();
    let ([directory], [filename], [pattern], [instance]) = (
        paths.as_slice(),
        filenames.as_slice(),
        patterns.as_slice(),
        instances.as_slice(),
    ) else {
        return None;
    };
    if !matches!(directory.attribute("operation"), "" | "equals")
        || !directory.attribute("var_ref").is_empty()
        || directory.text != r"C:\ManageEngine\DesktopCentral_Server\logs"
        || !matches!(filename.attribute("operation"), "" | "equals")
        || filename.text != "build-history.txt"
        || pattern.attribute("operation") != "pattern match"
        || pattern.text != r"^.*addedBy.*$"
        || instance.attribute("datatype") != "int"
        || !matches!(instance.attribute("operation"), "" | "equals")
        || instance.text != "1"
        || object
            .children
            .iter()
            .filter(|node| !node.is(DEF, "notes"))
            .count()
            != 4
    {
        return None;
    }
    let path = format!("{}\\{}", directory.text, filename.text);
    safe_textfile_path(&path).then_some((path, filename.text.clone(), pattern.text.clone()))
}

fn filepath_textfilecontent_request(
    object: &XmlNode,
    definitions: &XmlNode,
    observations: &BTreeMap<String, (Value, Value)>,
) -> Option<(String, String, String, String)> {
    let filepaths = object.children(IND_DEF, "filepath").collect::<Vec<_>>();
    let patterns = object.children(IND_DEF, "pattern").collect::<Vec<_>>();
    let instances = object.children(IND_DEF, "instance").collect::<Vec<_>>();
    let ([filepath], [pattern], [instance]) = (
        filepaths.as_slice(),
        patterns.as_slice(),
        instances.as_slice(),
    ) else {
        return None;
    };
    if filepath.attributes.len() != 2
        || filepath.attribute("var_ref") != "oval:ru.altx-soft.win:var:2542"
        || filepath.attribute("var_check") != "at least one"
        || !filepath.children.is_empty()
        || pattern.attribute("operation") != "pattern match"
        || pattern.text != r"^[\w\W]*?build.number=(\d+)\n[\w\W]*$"
        || instance.attribute("datatype") != "int"
        || !matches!(instance.attribute("operation"), "" | "equals")
        || instance.text != "1"
        || object
            .children
            .iter()
            .filter(|node| !node.is(DEF, "notes"))
            .count()
            != 3
    {
        return None;
    }
    let identifier = filepath.attribute("var_ref");
    let path = snapshot_variable_values(
        definitions,
        identifier,
        observations,
        &BTreeMap::new(),
        &mut Vec::new(),
        &mut 256,
    )?;
    if path.len() != 1 || !safe_textfile_path(&path[0]) {
        return None;
    }
    Some((
        path[0].clone(),
        identifier.to_owned(),
        pattern.text.clone(),
        "About.properties".into(),
    ))
}

fn safe_textfile_path(path: &str) -> bool {
    if path.len() < 4 || path.len() > 384 || !path.is_ascii() {
        return false;
    }
    let parts = path.split('\\').collect::<Vec<_>>();
    parts[0].len() == 2
        && parts[0].as_bytes()[0].is_ascii_alphabetic()
        && parts[0].as_bytes()[1] == b':'
        && parts.iter().skip(1).all(|part| {
            !part.is_empty()
                && !matches!(*part, "." | "..")
                && !part.ends_with(['.', ' '])
                && part.bytes().all(|byte| byte > 0x1f && byte != 0x7f)
        })
}

fn nodejs_package_paths(report: &Value, roots: &[String]) -> Vec<String> {
    let mut paths = BTreeMap::<String, String>::new();
    for (path, _) in report["textfilecontent54"]
        .as_object()
        .into_iter()
        .flatten()
    {
        if !safe_textfile_path(path)
            || !path
                .rsplit('\\')
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case("package.json"))
        {
            continue;
        }
        let directory = path
            .rsplit_once('\\')
            .map(|(parent, _)| parent)
            .unwrap_or("");
        let in_scope = roots.iter().any(|root| {
            let root = root.trim_end_matches('\\');
            if directory.eq_ignore_ascii_case(root) {
                return true;
            }
            let prefix = format!(r"{root}\");
            directory.len() > prefix.len()
                && directory[..prefix.len()].eq_ignore_ascii_case(&prefix)
                && directory[prefix.len()..].split('\\').count() <= 3
        });
        if in_scope {
            paths
                .entry(path.to_lowercase())
                .or_insert_with(|| path.clone());
        }
    }
    paths.into_values().collect()
}

fn textfilecontent_paths(report: &Value, roots: &[String], filename: &str) -> Vec<String> {
    let mut paths = BTreeMap::<String, String>::new();
    for row in report["software"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["kind"] == "file")
    {
        for reference in row["evidence"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|evidence| evidence["reference"].as_str())
        {
            if !safe_textfile_path(reference) {
                continue;
            }
            for root in roots {
                let prefix = format!("{}\\", root.trim_end_matches('\\'));
                if reference.len() > prefix.len()
                    && reference[..prefix.len()].eq_ignore_ascii_case(&prefix)
                    && reference
                        .rsplit('\\')
                        .next()
                        .is_some_and(|name| name.eq_ignore_ascii_case(filename))
                {
                    paths
                        .entry(reference.to_lowercase())
                        .or_insert_with(|| reference.to_owned());
                }
            }
        }
    }
    paths.into_values().collect()
}

fn textfilecontent_evidence<'a>(report: &'a Value, path: &str) -> Option<&'a Value> {
    report["textfilecontent54"]
        .as_object()?
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(path))
        .map(|(_, evidence)| evidence)
}

fn collected_record(object: &XmlNode, flag: &str) -> XmlNode {
    let mut record = XmlNode {
        namespace: SC.into(),
        name: "object".into(),
        ..Default::default()
    };
    record
        .attributes
        .insert("id".into(), object.attribute("id").into());
    record
        .attributes
        .insert("version".into(), object.attribute("version").into());
    record.attributes.insert("flag".into(), flag.into());
    record
}

fn record_binding(record: &mut XmlNode, identifier: &str, value: &str) {
    let mut binding = XmlNode {
        namespace: SC.into(),
        name: "variable_value".into(),
        text: value.into(),
        ..Default::default()
    };
    binding
        .attributes
        .insert("variable_id".into(), identifier.into());
    record.children.push(binding);
}

fn merge_snapshot_nodejs_installed(facts: &mut XmlNode, definitions: &XmlNode, report: &Value) {
    let Some(objects) = definitions.child(DEF, "objects") else {
        return;
    };
    let Some(object) = objects
        .children
        .iter()
        .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:38687")
    else {
        return;
    };
    let Some(set) = object.children.first().filter(|node| node.is(DEF, "set")) else {
        return;
    };
    if !object.is(WIN_DEF, "registry_object")
        || object.attribute("version") != "2"
        || object.children.len() != 1
        || set.children.len() != 3
        || !set.children[0].is(DEF, "object_reference")
        || set.children[0].text != "oval:ru.altx-soft.win:obj:48632"
        || !set.children[1].is(DEF, "object_reference")
        || set.children[1].text != "oval:ru.altx-soft.win:obj:48631"
        || !set.children[2].is(DEF, "filter")
        || set.children[2].attribute("action") != "include"
        || set.children[2].text != "oval:ru.altx-soft.win:ste:40935"
    {
        return;
    }
    for (identifier, view) in [
        ("oval:ru.altx-soft.win:obj:48632", "64_bit"),
        ("oval:ru.altx-soft.win:obj:48631", "32_bit"),
    ] {
        let Some(child) = objects
            .children
            .iter()
            .find(|child| child.attribute("id") == identifier)
        else {
            return;
        };
        let behaviors = child.children(WIN_DEF, "behaviors").collect::<Vec<_>>();
        if !child.is(WIN_DEF, "registry_object")
            || child.attribute("version") != "5"
            || child.child(WIN_DEF, "hive").is_none_or(|node| {
                !node.attributes.is_empty() || node.text != "HKEY_LOCAL_MACHINE"
            })
            || child.child(WIN_DEF, "key").is_none_or(|node| {
                node.attribute("operation") != "pattern match"
                    || node.text != r"^Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\.*$"
            })
            || child.child(WIN_DEF, "name").is_none_or(|node| {
                !node.attributes.is_empty() || node.text != "DisplayName"
            })
            || child.children.len() != if view == "32_bit" { 4 } else { 3 }
            || (view == "32_bit"
                && (behaviors.len() != 1
                    || behaviors[0].attributes.len() != 1
                    || behaviors[0].attribute("windows_view") != "32_bit"
                    || !behaviors[0].children.is_empty()))
            || (view == "64_bit" && !behaviors.is_empty())
        {
            return;
        }
    }
    if definitions
        .child(DEF, "states")
        .and_then(|states| {
            states
                .children
                .iter()
                .find(|state| state.attribute("id") == "oval:ru.altx-soft.win:ste:40935")
        })
        .is_none_or(|state| {
            !state.is(WIN_DEF, "registry_state")
                || state.attribute("version") != "2"
                || state.child(WIN_DEF, "value").is_none_or(|value| {
                    !value.attributes.is_empty() || value.text != "Node.js"
                })
        })
    {
        return;
    }

    let home = &report["nodejs_home"];
    let complete = home["status"] == "complete"
        && report
            .pointer("/software_coverage/registry/status")
            .and_then(Value::as_str)
            == Some("complete");
    let mut views = Vec::new();
    let mut malformed = false;
    for (field, view) in [("native", "64_bit"), ("wow64", "32_bit")] {
        if home[field].is_null() {
            continue;
        }
        let root = &home[field];
        if root["hive"] != "HKEY_LOCAL_MACHINE"
            || !root["key"]
                .as_str()
                .is_some_and(|key| key.eq_ignore_ascii_case(NODEJS_INSTALL))
            || root["value"].as_str().is_none_or(str::is_empty)
        {
            malformed = true;
        } else {
            views.push(view);
        }
    }
    let mut rows = BTreeMap::<String, String>::new();
    for row in report["software"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["name"] == "Node.js")
    {
        for evidence in row["evidence"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|evidence| evidence["source"] == "registry")
        {
            let Some(reference) = evidence["reference"].as_str() else {
                continue;
            };
            let normalized = reference.to_ascii_lowercase();
            let key = normalized
                .strip_prefix("hkey_local_machine\\")
                .or_else(|| normalized.strip_prefix("hklm\\"))
                .unwrap_or(&normalized);
            let valid = key
                .strip_prefix("software\\microsoft\\windows\\currentversion\\uninstall\\")
                .is_some_and(|suffix| {
                    !suffix.is_empty()
                        && !matches!(suffix, "." | "..")
                        && !suffix.contains(['\\', '/', '\0'])
                });
            if valid {
                rows.entry(reference.to_lowercase())
                    .or_insert_with(|| reference.to_owned());
            }
        }
    }
    let flag = if malformed || !complete {
        "incomplete"
    } else if views.is_empty() && rows.is_empty() {
        "does not exist"
    } else if views.len() == 1 && !rows.is_empty() {
        "complete"
    } else {
        "incomplete"
    };
    let mut record = collected_record(object, flag);
    if flag == "complete" {
        for reference in rows.into_values() {
            push_fact_item(
                facts,
                &mut record,
                WIN_FACTS,
                "registry_item",
                vec![
                    ("hive".into(), "HKEY_LOCAL_MACHINE".into()),
                    ("key".into(), reference),
                    ("name".into(), "DisplayName".into()),
                    ("type".into(), "reg_sz".into()),
                    ("value".into(), "Node.js".into()),
                    ("windows_view".into(), views[0].into()),
                ],
            );
        }
    }
    facts
        .child_mut(SC, "collected_objects")
        .expect("created collected objects")
        .children
        .push(record);
}

fn merge_snapshot_nodejs_set(
    facts: &mut XmlNode,
    definitions: &XmlNode,
    observations: &mut BTreeMap<String, (Value, Value)>,
) {
    let Some(object) = definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:45200")
    else {
        return;
    };
    let valid = object.is(WIN_DEF, "registry_object")
        && object.attribute("version") == "2"
        && object.children.len() == 1
        && object.children[0].is(DEF, "set")
        && object.children[0].children.len() == 2
        && object.children[0]
            .children
            .iter()
            .map(|node| node.text.as_str())
            .eq([
                "oval:ru.altx-soft.win:obj:45202",
                "oval:ru.altx-soft.win:obj:45203",
            ])
        && object.children[0]
            .children
            .iter()
            .all(|node| node.is(DEF, "object_reference") && node.children.is_empty());
    if !valid {
        return;
    }
    let children = [
        "oval:ru.altx-soft.win:obj:45202",
        "oval:ru.altx-soft.win:obj:45203",
    ];
    let incomplete = children.iter().any(|identifier| {
        observations
            .get(*identifier)
            .is_none_or(|(_, observation)| observation["status"] == "unavailable")
    });
    let mut roots = Vec::new();
    if !incomplete {
        for identifier in children {
            if let Some((_, observation)) = observations.get(identifier) {
                if observation["status"] == "complete" {
                    if let Some(value) = observation["value"].as_str() {
                        roots.push(value.to_owned());
                    }
                }
            }
        }
    }
    let mut record = collected_record(
        object,
        if incomplete {
            "incomplete"
        } else if roots.is_empty() {
            "does not exist"
        } else {
            "complete"
        },
    );
    if !roots.is_empty() {
        for identifier in children {
            let Some(reference) = facts
                .child(SC, "collected_objects")
                .into_iter()
                .flat_map(|objects| objects.children(SC, "object"))
                .find(|record| record.attribute("id") == identifier)
                .into_iter()
                .flat_map(|record| record.children(SC, "reference"))
                .next()
            else {
                continue;
            };
            record.children.push(reference.clone());
        }
    }
    if !incomplete {
        observations.insert(
            object.attribute("id").into(),
            (
                json!({"kind":"registry_set"}),
                json!({
                    "status":if roots.is_empty() { "does not exist" } else { "complete" },
                    "values":roots
                }),
            ),
        );
    }
    facts
        .child_mut(SC, "collected_objects")
        .expect("created collected objects")
        .children
        .push(record);
}

fn nodejs_absent_record(object: &XmlNode) -> XmlNode {
    let mut record = collected_record(object, "does not exist");
    // Объявляем вычисленный пустой набор переменных, не создавая корневой элемент или элемент пакета.
    record_binding(&mut record, "oval:ru.altx-soft.win:var:548", "");
    record
}

fn nodejs_incomplete_record(
    object: &XmlNode,
    observations: &BTreeMap<String, (Value, Value)>,
) -> XmlNode {
    let mut record = collected_record(object, "incomplete");
    if let Some((_, observation)) = observations.get("oval:ru.altx-soft.win:obj:45200") {
        if observation["status"] == "complete" {
            for root in observation["values"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                record_binding(
                    &mut record,
                    "oval:ru.altx-soft.win:var:548",
                    &format!(r"{root}node_modules\"),
                );
            }
        }
    }
    record
}

fn push_fact_item(
    facts: &mut XmlNode,
    record: &mut XmlNode,
    namespace: &str,
    kind: &str,
    fields: Vec<(String, String)>,
) {
    let system = facts.child(SC, "system_data").expect("created system data");
    let mut counter = system.children.len() + 1;
    let mut identifier = counter.to_string();
    while system.children.iter().any(|item| item.attribute("id") == identifier) {
        counter += 1;
        identifier = counter.to_string();
    }
    let mut reference = XmlNode {
        namespace: SC.into(),
        name: "reference".into(),
        ..Default::default()
    };
    reference
        .attributes
        .insert("item_ref".into(), identifier.clone());
    record.children.push(reference);
    let mut item = XmlNode {
        namespace: namespace.into(),
        name: kind.into(),
        ..Default::default()
    };
    item.attributes.insert("id".into(), identifier);
    item.attributes.insert("status".into(), "exists".into());
    for (name, value) in fields {
        let datatype = if name == "instance" {
            Some("int")
        } else {
            matches!(name.as_str(), "version" | "product_version").then_some("version")
        };
        item.children
            .push(xml_node(namespace, &name, &value, datatype));
    }
    facts
        .child_mut(SC, "system_data")
        .expect("created system data")
        .children
        .push(item);
}

fn appx_cmdlet_object(object: &XmlNode) -> bool {
    let scalar = |name: &str, text: &str| {
        object.child(WIN_DEF, name).is_some_and(|node| {
            node.text == text && node.children.is_empty() && node.attributes.is_empty()
        })
    };
    let nil = |name: &str, datatype: Option<&str>| {
        object.child(WIN_DEF, name).is_some_and(|node| {
            node.children.is_empty()
                && node.text.is_empty()
                && node.attribute("xsi:nil") == "true"
                && node.attribute("datatype") == datatype.unwrap_or("")
                && node.attributes.len() == 1 + usize::from(datatype.is_some())
        })
    };
    let selection = |name: &str, field_name: &str, text: &str| {
        object.child(WIN_DEF, name).is_some_and(|node| {
            let fields = node.children(DEF, "field").collect::<Vec<_>>();
            node.attributes.len() == 1
                && node.attribute("datatype") == "record"
                && fields.len() == 1
                && node.children.len() == 1
                && fields[0].children.is_empty()
                && fields[0].attributes.len() == 1
                && fields[0].attribute("name") == field_name
                && fields[0].text == text
        })
    };
    object.is(WIN_DEF, "cmdlet_object")
        && object.attribute("id") == "oval:ru.altx-soft.win:obj:52234"
        && object.attribute("version") == "1"
        && object.children.len() == 7
        && scalar("module_name", "Appx")
        && nil("module_id", None)
        && nil("module_version", Some("version"))
        && scalar("verb", "Get")
        && scalar("noun", "AppxPackage")
        && selection("parameters", "allusers", "")
        && selection("select", "property", "name,version")
}

fn appx_cmdlet_field(name: &str, text: &str, datatype: Option<&str>) -> XmlNode {
    let mut field = xml_node(SC, "field", text, datatype);
    field.attributes.insert("name".into(), name.into());
    field
}

fn push_appx_cmdlet_item(facts: &mut XmlNode, record: &mut XmlNode, name: &str, version: &str) {
    let system = facts.child(SC, "system_data").expect("created system data");
    let mut counter = system.children.len() + 1;
    let mut identifier = counter.to_string();
    while system.children.iter().any(|item| item.attribute("id") == identifier) {
        counter += 1;
        identifier = counter.to_string();
    }
    let mut reference = XmlNode {
        namespace: SC.into(),
        name: "reference".into(),
        ..Default::default()
    };
    reference
        .attributes
        .insert("item_ref".into(), identifier.clone());
    record.children.push(reference);

    let mut item = XmlNode {
        namespace: WIN_FACTS.into(),
        name: "cmdlet_item".into(),
        ..Default::default()
    };
    item.attributes.insert("id".into(), identifier);
    item.attributes.insert("status".into(), "exists".into());
    item.children.extend([
        xml_node(WIN_FACTS, "module_name", "Appx", None),
        xml_node(WIN_FACTS, "verb", "Get", None),
        xml_node(WIN_FACTS, "noun", "AppxPackage", None),
    ]);
    let mut parameters = xml_node(WIN_FACTS, "parameters", "", Some("record"));
    parameters
        .children
        .push(appx_cmdlet_field("allusers", "", None));
    item.children.push(parameters);
    let mut select = xml_node(WIN_FACTS, "select", "", Some("record"));
    select
        .children
        .push(appx_cmdlet_field("property", "name,version", None));
    item.children.push(select);
    let mut value = xml_node(WIN_FACTS, "value", "", Some("record"));
    value.children.extend([
        appx_cmdlet_field("name", name, None),
        appx_cmdlet_field("version", version, Some("version")),
    ]);
    item.children.push(value);
    facts
        .child_mut(SC, "system_data")
        .expect("created system data")
        .children
        .push(item);
}

fn merge_snapshot_appx_cmdlet(facts: &mut XmlNode, definitions: &XmlNode, report: &Value) {
    let Some(object) = definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:52234")
    else {
        return;
    };
    if !appx_cmdlet_object(object) {
        return;
    }
    let status = report
        .pointer("/software_coverage/appx/status")
        .and_then(Value::as_str);
    let complete = status == Some("complete");
    let mut packages = Vec::new();
    let mut valid = true;
    if let Some(software) = report["software"].as_array() {
        for row in software
            .iter()
            .filter(|row| matches!(row["kind"].as_str(), Some("appx" | "framework")))
        {
            let name = row["name"].as_str().filter(|name| printable(name));
            let version = row["version"]
                .as_str()
                .filter(|version| oval_version(version));
            if let (Some(name), Some(version)) = (name, version) {
                packages.push((name, version));
            } else {
                valid = false;
            }
        }
    } else {
        valid = false;
    }
    let flag = if status == Some("not_applicable") && valid && packages.is_empty() {
        "does not exist"
    } else if !complete || !valid {
        "incomplete"
    } else if packages.is_empty() {
        "does not exist"
    } else {
        "complete"
    };
    let mut record = collected_record(object, flag);
    for (name, version) in packages {
        push_appx_cmdlet_item(facts, &mut record, name, version);
    }
    facts
        .child_mut(SC, "collected_objects")
        .expect("created collected objects")
        .children
        .push(record);
}

fn defender_cmdlet_object(object: &XmlNode) -> bool {
    let nil = |name: &str, datatype: Option<&str>| {
        object.child(WIN_DEF, name).is_some_and(|node| {
            node.children.is_empty()
                && node.text.is_empty()
                && node.attribute("xsi:nil") == "true"
                && node.attribute("datatype") == datatype.unwrap_or("")
                && node.attributes.len() == 1 + usize::from(datatype.is_some())
        })
    };
    let scalar = |name: &str, text: &str| {
        object.child(WIN_DEF, name).is_some_and(|node| {
            node.text == text && node.children.is_empty() && node.attributes.is_empty()
        })
    };
    let parameters = object.child(WIN_DEF, "parameters").is_some_and(|node| {
        node.children.is_empty() && node.attributes.len() == 1 && node.attribute("datatype") == "record"
    });
    let select = object.child(WIN_DEF, "select").is_some_and(|node| {
        let fields = node.children(DEF, "field").collect::<Vec<_>>();
        node.attributes.len() == 1
            && node.attribute("datatype") == "record"
            && fields.len() == 1
            && node.children.len() == 1
            && fields[0].children.is_empty()
            && fields[0].attributes.len() == 1
            && fields[0].attribute("name") == "property"
            && fields[0].text == "AMProductVersion"
    });
    object.is(WIN_DEF, "cmdlet_object")
        && object.attribute("id") == "oval:ru.altx-soft.win:obj:53347"
        && object.attribute("version") == "1"
        && object.children.len() == 7
        && nil("module_name", None)
        && nil("module_id", None)
        && nil("module_version", Some("version"))
        && scalar("verb", "Get")
        && scalar("noun", "MpComputerStatus")
        && parameters
        && select
}

fn push_defender_cmdlet_item(facts: &mut XmlNode, record: &mut XmlNode, version: &str) {
    let system = facts.child(SC, "system_data").expect("created system data");
    let mut counter = 1u64;
    while system.children.iter().any(|item| item.attribute("id") == counter.to_string()) {
        counter += 1;
    }
    let identifier = counter.to_string();
    let mut reference = XmlNode {
        namespace: SC.into(),
        name: "reference".into(),
        ..Default::default()
    };
    reference.attributes.insert("item_ref".into(), identifier.clone());
    record.children.push(reference);
    let mut item = XmlNode {
        namespace: WIN_FACTS.into(),
        name: "cmdlet_item".into(),
        ..Default::default()
    };
    item.attributes.insert("id".into(), identifier);
    item.attributes.insert("status".into(), "exists".into());
    item.children.extend([
        xml_node(WIN_FACTS, "module_name", "Defender", None),
        xml_node(WIN_FACTS, "verb", "Get", None),
        xml_node(WIN_FACTS, "noun", "MpComputerStatus", None),
        xml_node(WIN_FACTS, "parameters", "", Some("record")),
    ]);
    let mut select = xml_node(WIN_FACTS, "select", "", Some("record"));
    select.children.push(appx_cmdlet_field("property", "AMProductVersion", None));
    item.children.push(select);
    let mut value = xml_node(WIN_FACTS, "value", "", Some("record"));
    value.children.push(appx_cmdlet_field("amproductversion", version, Some("version")));
    item.children.push(value);
    facts.child_mut(SC, "system_data").expect("created system data").children.push(item);
}

fn merge_snapshot_defender_cmdlet(facts: &mut XmlNode, definitions: &XmlNode, report: &Value) {
    let Some(object) = definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:53347")
    else {
        return;
    };
    if !defender_cmdlet_object(object) {
        return;
    }
    let mut versions = BTreeSet::new();
    let mut valid = true;
    for row in report["software"].as_array().into_iter().flatten() {
        if row["kind"] != "file" {
            continue;
        }
        for evidence in row["evidence"].as_array().into_iter().flatten() {
            if !evidence["reference"].as_str().is_some_and(|reference| {
                let normalized = reference.replace('/', "\\");
                let prefix = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\";
                normalized.len() > prefix.len()
                    && normalized[..prefix.len()].eq_ignore_ascii_case(prefix)
                    && normalized.rsplit('\\').next().is_some_and(|name| name.eq_ignore_ascii_case("MsMpEng.exe"))
            }) {
                continue;
            }
            if let Some(version) = row["version"].as_str().filter(|version| oval_version(version)) {
                versions.insert(version.to_owned());
            } else {
                valid = false;
            }
            if let Some(version) = evidence["product_version"].as_str() {
                if !oval_version(version) || row["version"].as_str() != Some(version) {
                    valid = false;
                }
            }
        }
    }
    let legacy_build = report["build"]
        .as_str()
        .and_then(|value| value.parse::<u64>().ok())
        .or_else(|| report["build"].as_u64())
        .is_some_and(|build| build < 9200);
    let legacy_service_only = legacy_build
        && report.pointer("/audit/sections/defender/status").and_then(Value::as_str)
            == Some("partial")
        && report.pointer("/audit/sections/defender/value/source").and_then(Value::as_str)
            == Some("Win32_Service");
    let complete = report
        .pointer("/software_coverage/files/status")
        .and_then(Value::as_str)
        == Some("complete")
        && valid
        && versions.len() == 1;
    let flag = if legacy_service_only && versions.is_empty() {
        "does not exist"
    } else if complete {
        "complete"
    } else {
        "incomplete"
    };
    let mut record = collected_record(object, flag);
    if let Some(version) = complete.then(|| versions.into_iter().next()).flatten() {
        push_defender_cmdlet_item(facts, &mut record, &version);
    }
    facts.child_mut(SC, "collected_objects").expect("created collected objects").children.push(record);
}

fn merge_snapshot_firefox_set(
    facts: &mut XmlNode,
    definitions: &XmlNode,
    report: &Value,
    complete_inventory: bool,
    native_view: &str,
    observations: &mut BTreeMap<String, (Value, Value)>,
) {
    let Some(object) = firefox_set_object(definitions) else {
        return;
    };
    let Some(roots) = firefox_roots(report, native_view) else {
        return;
    };
    if roots.is_empty() && !complete_inventory {
        return;
    }
    let mut record = collected_record(
        object,
        if roots.is_empty() {
            "does not exist"
        } else {
            "complete"
        },
    );
    for root in &roots {
        push_fact_item(
            facts,
            &mut record,
            WIN_FACTS,
            "registry_item",
            vec![
                ("hive".into(), root.hive.clone()),
                ("key".into(), root.key.clone()),
                ("name".into(), "Install Directory".into()),
                ("type".into(), "reg_sz".into()),
                ("value".into(), root.path.clone()),
                ("windows_view".into(), root.view.clone()),
            ],
        );
    }
    if !roots.is_empty() {
        observations.insert(
            object.attribute("id").into(),
            (
                json!({"kind":"registry_set"}),
                json!({
                    "status":"complete",
                    "values":roots.iter().map(|root| root.path.clone()).collect::<Vec<_>>()
                }),
            ),
        );
    }
    facts
        .child_mut(SC, "collected_objects")
        .expect("created collected objects")
        .children
        .push(record);
    for (identifier, hive, view) in [
        (
            "oval:ru.altx-soft.win:obj:49147",
            "HKEY_LOCAL_MACHINE",
            native_view,
        ),
        (
            "oval:ru.altx-soft.win:obj:49148",
            "HKEY_LOCAL_MACHINE",
            "32_bit",
        ),
        ("oval:ru.altx-soft.win:obj:49146", "HKEY_USERS", native_view),
    ] {
        let Some(object) = definitions
            .child(DEF, "objects")
            .into_iter()
            .flat_map(|objects| &objects.children)
            .find(|object| object.attribute("id") == identifier)
        else {
            continue;
        };
        let selected = roots
            .iter()
            .filter(|root| root.hive == hive && root.view == view)
            .collect::<Vec<_>>();
        if selected.is_empty() && !complete_inventory {
            continue;
        }
        let mut record = collected_record(
            object,
            if selected.is_empty() {
                "does not exist"
            } else {
                "complete"
            },
        );
        for root in selected {
            push_fact_item(
                facts,
                &mut record,
                WIN_FACTS,
                "registry_item",
                vec![
                    ("hive".into(), root.hive.clone()),
                    ("key".into(), root.key.clone()),
                    ("name".into(), "Install Directory".into()),
                    ("type".into(), "reg_sz".into()),
                    ("value".into(), root.path.clone()),
                    ("windows_view".into(), root.view.clone()),
                ],
            );
        }
        facts
            .child_mut(SC, "collected_objects")
            .expect("created collected objects")
            .children
            .push(record);
    }
}

#[allow(clippy::too_many_arguments)]
fn merge_snapshot_textfilecontent(
    facts: &mut XmlNode,
    definitions: &XmlNode,
    objects: &[&XmlNode],
    report: &Value,
    observations: &mut BTreeMap<String, (Value, Value)>,
    native_view: &str,
) {
    let complete_inventory = report
        .pointer("/software_coverage/files/status")
        .and_then(Value::as_str)
        == Some("complete");
    let mut counter = 1u64;
    for object in objects {
        if object.attribute("id") == "oval:ru.altx-soft.win:obj:45201"
            && (report["nodejs_packages"]["status"] != "complete"
                || [
                    "oval:ru.altx-soft.win:obj:45202",
                    "oval:ru.altx-soft.win:obj:45203",
                ]
                .iter()
                .any(|identifier| {
                    observations
                        .get(*identifier)
                        .is_none_or(|(_, observation)| observation["status"] == "unavailable")
                }))
        {
            facts
                .child_mut(SC, "collected_objects")
                .expect("created collected objects")
                .children
                .push(nodejs_incomplete_record(object, observations));
            continue;
        }
        if object.attribute("id") == "oval:ru.altx-soft.win:obj:45201"
            && observations
                .get("oval:ru.altx-soft.win:obj:45200")
                .is_some_and(|(_, observation)| observation["status"] == "does not exist")
        {
            let record = if complete_inventory {
                nodejs_absent_record(object)
            } else {
                nodejs_incomplete_record(object, observations)
            };
            facts
                .child_mut(SC, "collected_objects")
                .expect("created collected objects")
                .children
                .push(record);
            continue;
        }
        let (paths, variable, bindings, pattern, filename, multiple, whole_file) =
            if let Some((paths, variable, roots, pattern)) =
                nodejs_textfilecontent_request(object, definitions, observations, report)
            {
                (
                    paths,
                    Some(variable),
                    roots,
                    pattern,
                    "package.json".to_owned(),
                    true,
                    true,
                )
            } else if let Some((paths, variable, roots, pattern)) =
                adaudit_materializer::textfilecontent_request(object, definitions, observations)
            {
                (
                    paths,
                    Some(variable),
                    roots,
                    pattern,
                    "product.conf".to_owned(),
                    true,
                    true,
                )
            } else if let Some((paths, variable, roots, pattern)) =
                adselfservice_materializer::textfilecontent_request(
                    object,
                    definitions,
                    observations,
                )
            {
                (
                    paths,
                    Some(variable),
                    roots,
                    pattern,
                    "product.conf".to_owned(),
                    true,
                    true,
                )
            } else if let Some((roots, variable, pattern)) =
                sqlite_textfilecontent_request(object, definitions, observations, native_view)
            {
                let paths = textfilecontent_paths(report, &roots, "sqlite3.dll");
                (
                    paths,
                    Some(variable),
                    roots,
                    pattern,
                    "sqlite3.dll".to_owned(),
                    true,
                    false,
                )
            } else if let Some((paths, variable, roots, pattern)) =
                firefox_textfilecontent_request(object, definitions, observations)
            {
                (
                    paths,
                    Some(variable),
                    roots,
                    pattern,
                    "channel-prefs.js".to_owned(),
                    true,
                    false,
                )
            } else if let Some((path, variable, root, pattern)) =
                thunderbird_esr_materializer::textfilecontent_request(
                    object,
                    definitions,
                    observations,
                )
            {
                (
                    vec![path],
                    Some(variable),
                    vec![root],
                    pattern,
                    "channel-prefs.js".to_owned(),
                    false,
                    false,
                )
            } else if let Some((path, variable, root, pattern)) =
                thunderbird_textfilecontent_request(object, definitions, observations)
            {
                (
                    vec![path],
                    Some(variable),
                    vec![root],
                    pattern,
                    "channel-prefs.js".to_owned(),
                    false,
                    false,
                )
            } else if let Some((path, variable, root, pattern)) =
                graal_textfilecontent_request(object, definitions, observations)
            {
                (
                    vec![path],
                    Some(variable),
                    vec![root],
                    pattern,
                    "release".to_owned(),
                    false,
                    false,
                )
            } else if let Some((path, filename, pattern)) = literal_textfilecontent_request(object)
            {
                let directory = path
                    .rsplit_once('\\')
                    .map(|(parent, _)| parent)
                    .unwrap_or("");
                let paths = textfilecontent_paths(report, &[directory.to_owned()], &filename)
                    .into_iter()
                    .filter(|candidate| candidate.eq_ignore_ascii_case(&path))
                    .collect();
                (paths, None, Vec::new(), pattern, filename, false, false)
            } else if let Some((path, variable, pattern, filename)) =
                filepath_textfilecontent_request(object, definitions, observations)
            {
                let paths = vec![path.clone()];
                let bindings = vec![path];
                (
                    paths,
                    Some(variable),
                    bindings,
                    pattern,
                    filename,
                    false,
                    true,
                )
            } else {
                continue;
            };
        if paths.is_empty() && !complete_inventory {
            if object.attribute("id") == "oval:ru.altx-soft.win:obj:45201" {
                facts
                    .child_mut(SC, "collected_objects")
                    .expect("created collected objects")
                    .children
                    .push(nodejs_incomplete_record(object, observations));
            }
            continue;
        }
        let expression = match Regex::new(&pattern) {
            Ok(expression) => expression,
            Err(_) => continue,
        };
        let mut rows: Vec<Vec<(String, String)>> = Vec::new();
        let mut subexpressions = Vec::new();
        let mut unavailable = false;
        for path in paths {
            let evidence = textfilecontent_evidence(report, &path).unwrap_or(&Value::Null);
            match evidence["status"].as_str() {
                Some("complete") => {
                    let Some(lines) = evidence["lines"].as_array() else {
                        unavailable = true;
                        break;
                    };
                    if lines.len() > 8192 {
                        unavailable = true;
                        break;
                    }
                    let joined;
                    let lines = if whole_file {
                        joined = Value::String(
                            lines
                                .iter()
                                .map(|line| line.as_str().unwrap_or(""))
                                .collect::<Vec<_>>()
                                .join("\n"),
                        );
                        std::slice::from_ref(&joined)
                    } else {
                        lines.as_slice()
                    };
                    for line in lines {
                        let Some(line) = line.as_str().filter(|line| line.len() <= 4 * 1024 * 1024)
                        else {
                            unavailable = true;
                            break;
                        };
                        let Ok(Some(captures)) = expression.captures(line) else {
                            continue;
                        };
                        let Some(text) = captures.get(0) else {
                            continue;
                        };
                        if rows.len() >= 128 {
                            unavailable = true;
                            break;
                        }
                        let directory = path
                            .rsplit_once('\\')
                            .map(|(parent, _)| parent)
                            .unwrap_or("");
                        let mut fields = vec![
                            ("filepath".into(), path.clone()),
                            ("path".into(), directory.to_owned()),
                            ("filename".into(), filename.clone()),
                            ("pattern".into(), pattern.clone()),
                            (
                                "instance".into(),
                                if object.attribute("id") == "oval:ru.altx-soft.win:obj:45201" {
                                    "1".to_owned()
                                } else {
                                    (rows.len() + 1).to_string()
                                },
                            ),
                            ("text".into(), text.as_str().to_owned()),
                        ];
                        if let Some(subexpression) = captures.get(1) {
                            subexpressions.push(subexpression.as_str().to_owned());
                            fields
                                .push(("subexpression".into(), subexpression.as_str().to_owned()));
                        }
                        rows.push(fields);
                        if !multiple {
                            break;
                        }
                    }
                }
                Some("absent") => {}
                None if complete_inventory
                    && matches!(
                        object.attribute("id"),
                        "oval:ru.altx-soft.win:obj:45038"
                            | "oval:ru.altx-soft.win:obj:45039"
                            | "oval:ru.altx-soft.win:obj:45657"
                            | "oval:ru.altx-soft.win:obj:45659"
                    ) => {}
                _ => {
                    unavailable = true;
                }
            }
            if unavailable || !multiple && !rows.is_empty() {
                break;
            }
        }
        if unavailable {
            if object.attribute("id") == "oval:ru.altx-soft.win:obj:45201" {
                facts
                    .child_mut(SC, "collected_objects")
                    .expect("created collected objects")
                    .children
                    .push(nodejs_incomplete_record(object, observations));
            }
            continue;
        }
        let mut record = XmlNode {
            namespace: SC.into(),
            name: "object".into(),
            ..Default::default()
        };
        record
            .attributes
            .insert("id".into(), object.attribute("id").into());
        record
            .attributes
            .insert("version".into(), object.attribute("version").into());
        record.attributes.insert(
            "flag".into(),
            if rows.is_empty() {
                "does not exist"
            } else {
                "complete"
            }
            .into(),
        );
        if let Some(variable) = variable {
            for root in bindings {
                let mut binding = XmlNode {
                    namespace: SC.into(),
                    name: "variable_value".into(),
                    text: root,
                    ..Default::default()
                };
                binding
                    .attributes
                    .insert("variable_id".into(), variable.clone());
                record.children.push(binding);
            }
        }
        if !subexpressions.is_empty()
            && matches!(
                object.attribute("id"),
                "oval:ru.altx-soft.win:obj:45038"
                    | "oval:ru.altx-soft.win:obj:45039"
                    | "oval:ru.altx-soft.win:obj:45657"
                    | "oval:ru.altx-soft.win:obj:45659"
            )
        {
            observations.insert(
                object.attribute("id").into(),
                (
                    json!({"kind":"textfilecontent54_set"}),
                    json!({"status":"complete", "subexpressions":subexpressions}),
                ),
            );
        }
        for fields in rows {
            let system = facts.child(SC, "system_data").expect("created system data");
            while system
                .children
                .iter()
                .any(|item| item.attribute("id") == counter.to_string())
            {
                counter += 1;
            }
            let item_id = counter.to_string();
            counter += 1;
            let mut reference = XmlNode {
                namespace: SC.into(),
                name: "reference".into(),
                ..Default::default()
            };
            reference
                .attributes
                .insert("item_ref".into(), item_id.clone());
            record.children.push(reference);
            let mut item = XmlNode {
                namespace: IND_FACTS.into(),
                name: "textfilecontent_item".into(),
                ..Default::default()
            };
            item.attributes.insert("id".into(), item_id);
            item.attributes.insert("status".into(), "exists".into());
            for (name, value) in fields {
                item.children.push(xml_node(
                    IND_FACTS,
                    &name,
                    &value,
                    (name == "instance").then_some("int"),
                ));
            }
            facts
                .child_mut(SC, "system_data")
                .expect("created system data")
                .children
                .push(item);
        }
        facts
            .child_mut(SC, "collected_objects")
            .expect("created collected objects")
            .children
            .push(record);
    }
}

fn firefox_file_object(object: &XmlNode) -> Option<(&str, &str)> {
    let (text_object, variable) = match object.attribute("id") {
        "oval:ru.altx-soft.win:obj:49150" => (
            "oval:ru.altx-soft.win:obj:49149",
            "oval:ru.altx-soft.win:var:3557",
        ),
        "oval:ru.altx-soft.win:obj:49660" => (
            "oval:ru.altx-soft.win:obj:49659",
            "oval:ru.altx-soft.win:var:3670",
        ),
        _ => return None,
    };
    let paths = object.children(WIN_DEF, "path").collect::<Vec<_>>();
    let filenames = object.children(WIN_DEF, "filename").collect::<Vec<_>>();
    let ([path], [filename]) = (paths.as_slice(), filenames.as_slice()) else {
        return None;
    };
    if path.attributes.len() != 2
        || path.attribute("var_ref") != variable
        || path.attribute("var_check") != "at least one"
        || !path.children.is_empty()
        || !matches!(filename.attribute("operation"), "" | "equals")
        || filename.text != "firefox.exe"
        || object.children.len() != 2
    {
        return None;
    }
    Some((text_object, variable))
}

fn captured_executable_roots(facts: &XmlNode, identifier: &str) -> Vec<String> {
    let expression = Regex::new(r"^(.*)\\defaults.*$").expect("fixed Firefox path regex");
    let mut roots = Vec::new();
    let Some(record) = facts
        .child(SC, "collected_objects")
        .into_iter()
        .flat_map(|objects| objects.children(SC, "object"))
        .find(|record| record.attribute("id") == identifier)
    else {
        return roots;
    };
    for reference in record.children(SC, "reference") {
        let Some(item) = facts
            .child(SC, "system_data")
            .into_iter()
            .flat_map(|system| system.children.iter())
            .find(|item| item.attribute("id") == reference.attribute("item_ref"))
        else {
            continue;
        };
        let Some(path) = item.child(IND_FACTS, "path") else {
            continue;
        };
        if let Ok(Some(captures)) = expression.captures(&path.text) {
            if let Some(root) = captures.get(1).map(|root| root.as_str()) {
                if safe_textfile_path(root) && !roots.iter().any(|saved| saved == root) {
                    roots.push(root.to_owned());
                }
            }
        }
    }
    roots
}

fn merge_snapshot_firefox_files(
    facts: &mut XmlNode,
    definitions: &XmlNode,
    files: &RecordedFiles<'_>,
    native_view: &str,
) {
    let complete_inventory = files.complete;
    for object in definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
    {
        let Some((text_object, variable)) = firefox_file_object(object) else {
            continue;
        };
        let roots = captured_executable_roots(facts, text_object);
        if roots.is_empty() {
            if complete_inventory {
                let record = collected_record(object, "not applicable");
                facts
                    .child_mut(SC, "collected_objects")
                    .expect("created collected objects")
                    .children
                    .push(record);
            }
            continue;
        }
        let mut record = collected_record(object, "complete");
        let mut items = 0usize;
        let mut unavailable = false;
        for root in &roots {
            let path = format!("{}\\firefox.exe", root.trim_end_matches('\\'));
            let observation = files.observation(0, &path);
            match observation["status"].as_str() {
                Some("complete") => {
                    let directory = path.rsplit_once('\\').unwrap().0.to_owned();
                    let mut fields = vec![
                        ("filepath".into(), path.clone()),
                        ("path".into(), directory),
                        ("filename".into(), "firefox.exe".into()),
                        ("windows_view".into(), native_view.to_owned()),
                    ];
                    append_file_versions(&mut fields, &observation);
                    push_fact_item(facts, &mut record, WIN_FACTS, "file_item", fields);
                    items += 1;
                }
                Some("absent") => {}
                _ => {
                    unavailable = true;
                    break;
                }
            }
        }
        if unavailable || items == 0 && !complete_inventory {
            continue;
        }
        if items == 0 {
            record
                .attributes
                .insert("flag".into(), "does not exist".into());
        }
        for root in roots {
            record_binding(&mut record, variable, &root);
        }
        facts
            .child_mut(SC, "collected_objects")
            .expect("created collected objects")
            .children
            .push(record);
    }
}

fn collected_text_values(definitions: &XmlNode, facts: &XmlNode) -> BTreeMap<String, Vec<String>> {
    let items = facts
        .child(SC, "system_data")
        .into_iter()
        .flat_map(|system| &system.children)
        .map(|item| (item.attribute("id"), item))
        .collect::<BTreeMap<_, _>>();
    let mut result = BTreeMap::new();
    for object in definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .filter(|object| object.is(IND_DEF, "textfilecontent54_object"))
    {
        let mut values = Vec::new();
        for record in facts
            .child(SC, "collected_objects")
            .into_iter()
            .flat_map(|objects| objects.children(SC, "object"))
            .filter(|record| {
                record.attribute("id") == object.attribute("id")
                    && record.attribute("flag") == "complete"
            })
        {
            for reference in record.children(SC, "reference") {
                if let Some(text) = items
                    .get(reference.attribute("item_ref"))
                    .and_then(|item| item.child(IND_FACTS, "text"))
                {
                    values.push(text.text.clone());
                }
            }
        }
        if !values.is_empty() {
            result.insert(object.attribute("id").to_owned(), values);
        }
    }
    result
}

fn textfilecontent_provenance(definitions: &XmlNode, facts: &XmlNode) -> Vec<Value> {
    let mut rows = Vec::new();
    for object in definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .filter(|object| object.is(IND_DEF, "textfilecontent54_object"))
    {
        for record in facts
            .child(SC, "collected_objects")
            .into_iter()
            .flat_map(|objects| objects.children(SC, "object"))
            .filter(|record| record.attribute("id") == object.attribute("id"))
        {
            let bindings = record
                .children(SC, "variable_value")
                .map(|value| json!({"variable_id":value.attribute("variable_id"), "value":value.text}))
                .collect::<Vec<_>>();
            let references = record
                .children(SC, "reference")
                .map(|reference| reference.attribute("item_ref").to_owned())
                .collect::<Vec<_>>();
            rows.push(json!({
                "object":object.attribute("id"), "flag":record.attribute("flag"),
                "bindings":bindings, "references":references,
            }));
        }
    }
    rows
}

fn registry_provenance(definitions: &XmlNode, facts: &XmlNode) -> Vec<Value> {
    let items = facts
        .child(SC, "system_data")
        .into_iter()
        .flat_map(|system| &system.children)
        .map(|item| (item.attribute("id"), item))
        .collect::<BTreeMap<_, _>>();
    let mut rows = Vec::new();
    for object in definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .filter(|object| object.is(WIN_DEF, "registry_object"))
    {
        for record in facts
            .child(SC, "collected_objects")
            .into_iter()
            .flat_map(|objects| objects.children(SC, "object"))
            .filter(|record| record.attribute("id") == object.attribute("id"))
        {
            let bindings = record
                .children(SC, "variable_value")
                .map(|value| {
                    json!({"variable_id":value.attribute("variable_id"), "value":value.text})
                })
                .collect::<Vec<_>>();
            let mut collected = Vec::new();
            for reference in record.children(SC, "reference") {
                let identifier = reference.attribute("item_ref");
                let Some(item) = items.get(identifier).copied() else {
                    collected.push(json!({"id":identifier, "status":"missing"}));
                    continue;
                };
                if !item.is(WIN_FACTS, "registry_item") {
                    collected.push(json!({"id":identifier, "status":"unsupported"}));
                    continue;
                }
                let field = |name: &str| {
                    item.child(WIN_FACTS, name)
                        .map(|node| Value::String(node.text.clone()))
                        .unwrap_or(Value::Null)
                };
                let values = item
                    .children(WIN_FACTS, "value")
                    .map(|value| {
                        json!({
                            "value":value.text,
                            "status":if value.attribute("status").is_empty() { "exists" } else { value.attribute("status") },
                            "datatype":if value.attribute("datatype").is_empty() { "string" } else { value.attribute("datatype") },
                        })
                    })
                    .collect::<Vec<_>>();
                collected.push(json!({
                    "id":identifier,
                    "status":if item.attribute("status").is_empty() { "exists" } else { item.attribute("status") },
                    "hive":field("hive"),
                    "key":field("key"),
                    "name":field("name"),
                    "type":field("type"),
                    "windows_view":field("windows_view"),
                    "values":values,
                }));
            }
            rows.push(json!({
                "object":object.attribute("id"),
                "flag":record.attribute("flag"),
                "bindings":bindings,
                "items":collected,
            }));
        }
    }
    rows
}

fn file_provenance(definitions: &XmlNode, facts: &XmlNode) -> Vec<Value> {
    let items = facts
        .child(SC, "system_data")
        .into_iter()
        .flat_map(|system| &system.children)
        .map(|item| (item.attribute("id"), item))
        .collect::<BTreeMap<_, _>>();
    let mut rows = Vec::new();
    for object in definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .filter(|object| object.is(WIN_DEF, "file_object"))
    {
        for record in facts
            .child(SC, "collected_objects")
            .into_iter()
            .flat_map(|objects| objects.children(SC, "object"))
            .filter(|record| record.attribute("id") == object.attribute("id"))
        {
            let bindings = record
                .children(SC, "variable_value")
                .map(|value| {
                    json!({"variable_id":value.attribute("variable_id"), "value":value.text})
                })
                .collect::<Vec<_>>();
            let mut collected = Vec::new();
            for reference in record.children(SC, "reference") {
                let identifier = reference.attribute("item_ref");
                let Some(item) = items.get(identifier).copied() else {
                    collected.push(json!({"id":identifier, "status":"missing"}));
                    continue;
                };
                if !item.is(WIN_FACTS, "file_item") {
                    collected.push(json!({"id":identifier, "status":"unsupported"}));
                    continue;
                }
                let field = |name: &str| {
                    item.child(WIN_FACTS, name)
                        .map(|node| Value::String(node.text.clone()))
                        .unwrap_or(Value::Null)
                };
                collected.push(json!({
                    "id":identifier,
                    "status":if item.attribute("status").is_empty() { "exists" } else { item.attribute("status") },
                    "filepath":field("filepath"),
                    "path":field("path"),
                    "filename":field("filename"),
                    "version":field("version"),
                    "product_version":field("product_version"),
                    "windows_view":field("windows_view"),
                }));
            }
            rows.push(json!({
                "object":object.attribute("id"), "flag":record.attribute("flag"),
                "bindings":bindings, "items":collected,
            }));
        }
    }
    rows
}

fn cmdlet_provenance_value(node: Option<&XmlNode>) -> Value {
    let Some(node) = node else {
        return Value::Null;
    };
    json!({
        "datatype":node.attribute("datatype"),
        "fields":node.children(SC, "field").map(|field| {
            json!({
                "name":field.attribute("name"), "text":field.text,
                "datatype":field.attribute("datatype"), "operation":field.attribute("operation"),
            })
        }).collect::<Vec<_>>(),
    })
}

fn cmdlet_provenance(definitions: &XmlNode, facts: &XmlNode) -> Vec<Value> {
    let items = facts
        .child(SC, "system_data")
        .into_iter()
        .flat_map(|system| &system.children)
        .map(|item| (item.attribute("id"), item))
        .collect::<BTreeMap<_, _>>();
    let mut rows = Vec::new();
    for object in definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .filter(|object| object.is(WIN_DEF, "cmdlet_object"))
    {
        for record in facts
            .child(SC, "collected_objects")
            .into_iter()
            .flat_map(|objects| objects.children(SC, "object"))
            .filter(|record| record.attribute("id") == object.attribute("id"))
        {
            let mut collected = Vec::new();
            for reference in record.children(SC, "reference") {
                let identifier = reference.attribute("item_ref");
                let Some(item) = items.get(identifier).copied() else {
                    collected.push(json!({"id":identifier, "status":"missing"}));
                    continue;
                };
                if !item.is(WIN_FACTS, "cmdlet_item") {
                    collected.push(json!({"id":identifier, "status":"unsupported"}));
                    continue;
                }
                let field = |name: &str| {
                    item.child(WIN_FACTS, name)
                        .map(|node| Value::String(node.text.clone()))
                        .unwrap_or(Value::Null)
                };
                collected.push(json!({
                    "id":identifier,
                    "status":if item.attribute("status").is_empty() { "exists" } else { item.attribute("status") },
                    "module_name":field("module_name"),
                    "module_id":field("module_id"),
                    "module_version":field("module_version"),
                    "verb":field("verb"),
                    "noun":field("noun"),
                    "parameters":cmdlet_provenance_value(item.child(WIN_FACTS, "parameters")),
                    "select":cmdlet_provenance_value(item.child(WIN_FACTS, "select")),
                    "value":cmdlet_provenance_value(item.child(WIN_FACTS, "value")),
                }));
            }
            rows.push(json!({
                "object":object.attribute("id"), "flag":record.attribute("flag"), "items":collected,
            }));
        }
    }
    rows
}

fn snapshot_facts(
    report: &Value,
    definitions: &XmlNode,
    timestamp: &str,
) -> Result<XmlNode, AuthError> {
    let (architecture, native_view, processor_architecture) = match report["architecture"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "64-bit" | "x64" | "amd64" | "64-разрядная" => ("x64", "64_bit", "AMD64"),
        "32-bit" | "x86" | "32-разрядная" => ("x86", "32_bit", "X86"),
        "arm64" => ("arm64", "64_bit", "ARM64"),
        _ => {
            return Err(invalid(
                "Снимок Windows не содержит поддерживаемую архитектуру.",
            ));
        }
    };
    let revision = report["revision"]
        .as_u64()
        .ok_or_else(|| invalid("Снимок Windows не содержит ревизию UBR."))?;
    let mut generator = XmlNode {
        namespace: SC.into(),
        name: "generator".into(),
        ..Default::default()
    };
    generator
        .children
        .push(xml_node(oval::COMMON_NS, "timestamp", timestamp, None));
    let mut info = XmlNode {
        namespace: SC.into(),
        name: "system_info".into(),
        ..Default::default()
    };
    for (name, value) in [
        ("os_name", report["os"].as_str().unwrap_or("").to_owned()),
        (
            "os_version",
            report["release"].as_str().unwrap_or("").to_owned(),
        ),
        ("architecture", architecture.into()),
        (
            "primary_host_name",
            report["host"].as_str().unwrap_or("").to_owned(),
        ),
    ] {
        info.children.push(xml_node(SC, name, &value, None));
    }
    info.children.push(XmlNode {
        namespace: SC.into(),
        name: "interfaces".into(),
        ..Default::default()
    });
    let mut facts = XmlNode {
        namespace: SC.into(),
        name: "oval_system_characteristics".into(),
        ..Default::default()
    };
    facts.children.extend([
        generator,
        info,
        XmlNode {
            namespace: SC.into(),
            name: "collected_objects".into(),
            ..Default::default()
        },
        XmlNode {
            namespace: SC.into(),
            name: "system_data".into(),
            ..Default::default()
        },
    ]);
    let files = RecordedFiles::new(report);
    let complete_registry = report
        .pointer("/software_coverage/registry/status")
        .and_then(Value::as_str)
        == Some("complete");
    let complete_appx = report
        .pointer("/software_coverage/appx/status")
        .and_then(Value::as_str)
        == Some("complete");
    let mut plan = Vec::new();
    let mut observations = Vec::new();
    let registry = RecordedRegistry::new(report);
    let mut variable_objects = Vec::new();
    let mut textfilecontent_objects = Vec::new();
    if let Some(objects) = definitions.child(DEF, "objects") {
        for object in &objects.children {
            let request = if object.is(WIN_DEF, "file_object") {
                thunderbird_file_request(object, report, native_view)
                    .or_else(|| request_for(object, "file", native_view))
            } else if object.is(WIN_DEF, "registry_object") {
                if weblogic_materializer::owns_registry(object, definitions) {
                    continue;
                }
                snapshot_registry_request(object, native_view)
            } else if object.is(WIN_DEF, "appxapplication_object") {
                request_for(object, "appxapplication", native_view)
            } else if object.is(WIN_DEF, "service_object") {
                service_request(object)
            } else if object.is(IND_DEF, "family_object") && object.children.is_empty() {
                Some(json!({"kind":"family"}))
            } else if object.is(IND_DEF, "variable_object") {
                if let Some(reference) = variable_reference(object) {
                    variable_objects.push((object, reference.to_owned()));
                }
                None
            } else if object.is(IND_DEF, "textfilecontent54_object") {
                textfilecontent_objects.push(object);
                None
            } else {
                None
            };
            let Some(mut request) = request else { continue };
            let id = plan.len();
            let observation = if request["kind"] == "file" {
                files.observation(id, request["path"].as_str().unwrap_or(""))
            } else if request["kind"] == "registry" && request["name"] == "" {
                let name = (request["key_only"] != true).then_some("");
                recorded_registry_observation(
                    &registry,
                    id,
                    request["key"].as_str().unwrap_or(""),
                    name,
                    request["view"].as_str().unwrap_or(native_view),
                ).unwrap_or_else(|| json!({"id":id,"status":"unavailable"}))
            } else if request["kind"] == "registry" {
                snapshot_registry_observation(
                    &registry,
                    id,
                    request["key"].as_str().unwrap_or(""),
                    request["name"].as_str().unwrap_or(""),
                    revision,
                    processor_architecture,
                    native_view,
                    request["view"].as_str().unwrap_or(native_view),
                    complete_registry,
                )
            } else if request["kind"] == "appxapplication" {
                snapshot_appx_observation(
                    report,
                    id,
                    request["name"].as_str().unwrap_or(""),
                    complete_appx,
                )
            } else if request["kind"] == "service" {
                snapshot_service_observation(report, id, request["name"].as_str().unwrap_or(""))
            } else if request["kind"] == "family" {
                json!({"id":id, "status":"complete", "value":"windows"})
            } else {
                json!({"id":id, "status":"unavailable"})
            };
            request["id"] = json!(id);
            request["object"] = json!(object.attribute("id"));
            request["version"] = json!(object.attribute("version"));
            plan.push(request);
            observations.push(observation);
        }
    }
    if !plan.iter().any(|request| {
        request["kind"] == "registry"
            && request["key"]
                .as_str()
                .is_some_and(|key| key.eq_ignore_ascii_case(CURRENT_VERSION))
            && request["name"]
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case("UBR"))
            && request["view"] == native_view
    }) {
        let id = plan.len();
        plan.push(
            json!({"id":id, "object":"snapshot:ubr", "version":"1", "kind":"registry",
            "key":CURRENT_VERSION, "name":"UBR", "view":native_view}),
        );
        observations.push(
            json!({"id":id, "status":"complete", "type":"reg_dword", "value":revision.to_string()}),
        );
    }
    let mut saved = plan
        .iter()
        .zip(&observations)
        .map(|(request, observation)| {
            (
                request["object"].as_str().unwrap_or("").to_owned(),
                (request.clone(), observation.clone()),
            )
        })
        .collect::<BTreeMap<_, _>>();
    merge_facts(&mut facts, &plan, &json!(observations), FactSource::SavedInventory)?;
    snapshot_sets::save_registry_sets(&facts, definitions, &mut saved, true)?;
    merge_snapshot_variable_registry(
        &mut facts,
        definitions,
        &registry,
        revision,
        &processor_architecture,
        native_view,
        complete_registry,
        &mut saved,
    );
    snapshot_sets::save_registry_sets(&facts, definitions, &mut saved, true)?;
    merge_snapshot_variable_files(&mut facts, definitions, &files, native_view, &saved);
    composer_materializer::merge(&mut facts, definitions, report, native_view);
    weblogic_materializer::merge(&mut facts, definitions, report, native_view, &registry);
    merge_snapshot_appx_cmdlet(&mut facts, definitions, report);
    merge_snapshot_defender_cmdlet(&mut facts, definitions, report);
    merge_snapshot_nodejs_installed(&mut facts, definitions, report);
    merge_snapshot_nodejs_set(&mut facts, definitions, &mut saved);
    adaudit_materializer::merge(&mut facts, definitions, report, native_view, &mut saved);
    adselfservice_materializer::merge(&mut facts, definitions, report, native_view, &mut saved);
    edge_materializer::merge(&mut facts, definitions, report, native_view, &mut saved);
    merge_snapshot_firefox_set(
        &mut facts,
        definitions,
        report,
        complete_registry,
        native_view,
        &mut saved,
    );
    merge_snapshot_textfilecontent(
        &mut facts,
        definitions,
        &textfilecontent_objects,
        report,
        &mut saved,
        native_view,
    );
    thunderbird_esr_materializer::merge_file(&mut facts, definitions, &files, native_view);
    merge_snapshot_firefox_files(&mut facts, definitions, &files, native_view);
    // Preserve explicit observations from specialized collectors. Resolve
    // filtered selections before the variables that consume their item keys.
    snapshot_sets::display_names(&mut facts, definitions, report, native_view);
    if snapshot_sets::derive(&mut facts, definitions)? > 0 {
        snapshot_sets::save_registry_sets(&facts, definitions, &mut saved, false)?;
        merge_snapshot_variable_registry(
            &mut facts, definitions, &registry, revision, &processor_architecture,
            native_view, complete_registry, &mut saved,
        );
        snapshot_sets::derive(&mut facts, definitions)?;
        snapshot_sets::save_registry_sets(&facts, definitions, &mut saved, false)?;
        merge_snapshot_variable_files(&mut facts, definitions, &files, native_view, &saved);
        snapshot_sets::derive(&mut facts, definitions)?;
    }
    let text_values = collected_text_values(definitions, &facts);
    merge_snapshot_variables(
        &mut facts,
        definitions,
        &variable_objects,
        &saved,
        &text_values,
    );
    if snapshot_identity(&facts).is_none() {
        return Err(invalid(
            "Снимок Windows не содержит идентификатор, сборку или ревизию.",
        ));
    }
    Ok(facts)
}

// A receipt date is useful for sorting old snapshots but does not prove when
// the facts were collected. In particular, a cache hit must not copy this field.
pub(crate) fn collection_timestamp(report: &Value) -> Option<&str> {
    if report["facts_time_source"] == "received" {
        return None;
    }
    report["facts_captured_at"].as_str()
        .filter(|stamp| chrono::DateTime::parse_from_rfc3339(stamp).is_ok())
}

// The combined report needs unique display instances. The profile and
// original OVAL variable_instance remain the identity for external comparisons.
fn record_result_origin(
    row: &mut Value,
    profile: &str,
    identifiers: &mut BTreeSet<(String, String, String)>,
) -> Result<String, AuthError> {
    let identifier = row["id"].as_str().unwrap_or("").to_owned();
    let mut instance = row["instance"].as_str().unwrap_or("1").to_owned();
    row["source_profile"] = json!(profile);
    row["source_instance"] = json!(instance);
    let mut suffix = 2u64;
    while !identifiers.insert((
        identifier.to_owned(),
        row["version"].as_str().unwrap_or("").to_owned(),
        instance.clone(),
    )) {
        instance = suffix.to_string();
        suffix += 1;
        if suffix > 16 {
            return Err(invalid("Слишком много экземпляров определения OVAL."));
        }
    }
    row["instance"] = json!(instance);
    Ok(identifier)
}

pub(crate) fn assess_active(
    report: &Value,
    root: &std::path::Path,
) -> Result<Option<ActiveAssessment>, AuthError> {
    let Some(active) = crate::oval_fstec::active(root) else {
        return Ok(None);
    };
    let parts = active["parts"].as_array().cloned().unwrap_or_default();
    if parts.is_empty() {
        return Err(invalid("Активная редакция ФСТЭК не содержит частей OVAL."));
    }
    let evaluated_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let collected_at = collection_timestamp(report);
    let mut complete = true;
    let mut results = Vec::new();
    let mut policies = Vec::new();
    let mut counts = BTreeMap::<String, u64>::new();
    let mut total = 0u64;
    let mut hashes = Map::new();
    let mut evaluations = Vec::new();
    let mut metadata = Map::new();
    let mut identifiers = BTreeSet::new();
    for part in parts {
        let profile = part["profile"]
            .as_str()
            .ok_or_else(|| invalid("Некорректная часть активной редакции ФСТЭК."))?;
        let digest = part["sha256"]
            .as_str()
            .ok_or_else(|| invalid("Некорректная часть активной редакции ФСТЭК."))?;
        let (rules, signature) = crate::oval_fstec::resolve(root, profile, digest)?;
        let definitions = oval::document(
            &rules,
            oval::MAX_DEFINITIONS_FILE,
            "Ожидается OVAL Definitions до 160 МиБ без внешних включений.",
        )?;
        let facts = snapshot_facts(report, &definitions, collected_at.unwrap_or(&evaluated_at))?;
        let (xml, provenance) = weblogic_materializer::recorded_results(
            &facts,
            &definitions,
            "AuditLedger Windows OVAL",
            None,
        )?;
        let hash = sha256(&xml);
        let mut current = oval::parse(&xml, Some(&rules))?;
        for (key, value) in oval::system_metadata(facts.child(SC, "system_info")) {
            metadata.insert(key, value);
        }
        let mut reassigned = 0usize;
        for key in ["results", "policy_results"] {
            for row in current[key].as_array_mut().into_iter().flatten() {
                let identifier = record_result_origin(row, profile, &mut identifiers)?;
                if row["instance"] != row["source_instance"] {
                    reassigned += 1;
                }
                if let Some(tests) = provenance.get(&identifier) {
                    row["tests"] = json!(tests);
                }
            }
        }
        let coverage = oval_evaluator::coverage(&definitions, &facts);
        if coverage["missing"].as_u64().unwrap_or(0) > 0
            || coverage["incomplete"].as_u64().unwrap_or(0) > 0
        {
            complete = false;
        }
        for (status, count) in current["counts"].as_object().into_iter().flatten() {
            if matches!(status.as_str(), "unknown" | "error" | "not evaluated")
                && count.as_u64().unwrap_or(0) > 0
            {
                complete = false;
            }
            *counts.entry(status.clone()).or_default() += count.as_u64().unwrap_or(0);
        }
        total = total.saturating_add(current["total"].as_u64().unwrap_or(0));
        results.extend(current["results"].as_array().cloned().unwrap_or_default());
        policies.extend(
            current["policy_results"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
        );
        hashes.insert(profile.into(), json!(hash));
        evaluations.push(json!({
            "profile":profile, "signature":signature, "results_sha256":hash,
            "rules_sha256":digest, "reassigned_instances":reassigned,
            "coverage":coverage, "variables":variable_provenance(&definitions, &facts),
            "registry":registry_provenance(&definitions, &facts),
            "files":file_provenance(&definitions, &facts),
            "cmdlets":cmdlet_provenance(&definitions, &facts),
            "textfilecontent":textfilecontent_provenance(&definitions, &facts),
        }));
    }
    let mut evaluation = json!({
        "mode":"windows-recorded", "facts_at":collected_at, "evaluated_at":evaluated_at,
        "registry_views":RecordedRegistry::new(report).summary(), "parts":evaluations
    });
    if let Some(identity) = normalized_product_identity(report) {
        evaluation["product_identity"] = identity;
    }
    Ok(Some(ActiveAssessment {
        report: json!({
            "results":results, "policy_results":policies, "counts":counts, "total":total,
            "results_sha256":hashes, "evaluation":evaluation,
            "host":metadata.remove("host").unwrap_or(Value::Null),
            "os":metadata.remove("os").unwrap_or(Value::Null),
            "addresses":metadata.remove("addresses").unwrap_or_else(|| json!([])),
        }),
        complete,
    }))
}

#[cfg(test)]
pub(crate) mod adaudit;
#[cfg(test)]
pub(crate) mod adselfservice;

#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use std::{fs, path::Path};
    use zip::{ZipWriter, write::SimpleFileOptions};

    pub(crate) const DEFINITION: &str = "oval:fixture:def:1";
    const RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator><definitions><definition id="oval:fixture:def:1" version="1" class="vulnerability"><metadata><title>Windows file fixture</title><reference ref_id="CVE-2099-0001"/></metadata><criteria><criterion test_ref="oval:fixture:tst:1"/></criteria></definition></definitions><tests><w:file_test id="oval:fixture:tst:1" version="1" check="all"><w:object object_ref="oval:fixture:obj:1"/><w:state state_ref="oval:fixture:ste:1"/></w:file_test></tests><objects><w:file_object id="oval:fixture:obj:1" version="1"><w:filepath>C:\Windows\System32\ntdll.dll</w:filepath></w:file_object></objects><states><w:file_state id="oval:fixture:ste:1" version="1"><w:version datatype="version" operation="less than">10.0.19045.3000</w:version></w:file_state></states><ds:Signature/></oval_definitions>"#;

    const REGISTRY_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator><definitions><definition id="oval:fixture:def:3" version="1" class="vulnerability"><metadata><title>Uninstall fixture</title></metadata><criteria operator="AND"><criterion test_ref="oval:fixture:tst:3"/><criterion test_ref="oval:fixture:tst:4"/></criteria></definition></definitions><tests><w:registry_test id="oval:fixture:tst:3" version="1" check="all"><w:object object_ref="oval:fixture:obj:3"/><w:state state_ref="oval:fixture:ste:3"/></w:registry_test><w:registry_test id="oval:fixture:tst:4" version="1" check="all"><w:object object_ref="oval:fixture:obj:4"/><w:state state_ref="oval:fixture:ste:4"/></w:registry_test></tests><objects><w:registry_object id="oval:fixture:obj:3" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ExampleApp</w:key><w:name>DisplayVersion</w:name></w:registry_object><w:registry_object id="oval:fixture:obj:4" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ExampleApp</w:key><w:name>DisplayName</w:name></w:registry_object></objects><states><w:registry_state id="oval:fixture:ste:3" version="1"><w:value datatype="version" operation="less than">2.0.0.0</w:value></w:registry_state><w:registry_state id="oval:fixture:ste:4" version="1"><w:value>Example App</w:value></w:registry_state></states><ds:Signature/></oval_definitions>"#;
    const APPX_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator><definitions><definition id="oval:fixture:def:4" version="1" class="vulnerability"><metadata><title>Appx fixture</title></metadata><criteria operator="AND"><criterion test_ref="oval:fixture:tst:5"/><criterion test_ref="oval:fixture:tst:6"/></criteria></definition></definitions><tests><w:appxapplication_test id="oval:fixture:tst:5" version="1" check="all"><w:object object_ref="oval:fixture:obj:5"/><w:state state_ref="oval:fixture:ste:5"/></w:appxapplication_test><w:appxapplication_test id="oval:fixture:tst:6" version="1" check="all"><w:object object_ref="oval:fixture:obj:5"/><w:state state_ref="oval:fixture:ste:6"/></w:appxapplication_test></tests><objects><w:appxapplication_object id="oval:fixture:obj:5" version="1"><w:name>Contoso.App</w:name></w:appxapplication_object></objects><states><w:appxapplication_state id="oval:fixture:ste:5" version="1"><w:name>Contoso.App</w:name></w:appxapplication_state><w:appxapplication_state id="oval:fixture:ste:6" version="1"><w:version datatype="version" operation="less than">2.0.0.0</w:version></w:appxapplication_state></states><ds:Signature/></oval_definitions>"#;
    const APPX_CMDLET_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
      <definitions>
        <definition id="oval:ru.altx-soft.win:def:522340" version="1" class="inventory"><metadata><title>Photos installed</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:522340"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:522341" version="1" class="vulnerability"><metadata><title>Photos before the next build</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:522341"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:522342" version="1" class="vulnerability"><metadata><title>Photos before the installed build</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:522342"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:522343" version="1" class="vulnerability"><metadata><title>Bing Weather before the next build</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:522343"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:522344" version="1" class="vulnerability"><metadata><title>Record fields must stay together</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:522344"/></criteria></definition>
      </definitions>
      <tests>
        <w:cmdlet_test id="oval:ru.altx-soft.win:tst:522340" version="1" check="at least one" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:52234"/><w:state state_ref="oval:ru.altx-soft.win:ste:522340"/></w:cmdlet_test>
        <w:cmdlet_test id="oval:ru.altx-soft.win:tst:522341" version="1" check="at least one" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:52234"/><w:state state_ref="oval:ru.altx-soft.win:ste:522341"/></w:cmdlet_test>
        <w:cmdlet_test id="oval:ru.altx-soft.win:tst:522342" version="1" check="at least one" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:52234"/><w:state state_ref="oval:ru.altx-soft.win:ste:522342"/></w:cmdlet_test>
        <w:cmdlet_test id="oval:ru.altx-soft.win:tst:522343" version="1" check="at least one" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:52234"/><w:state state_ref="oval:ru.altx-soft.win:ste:522343"/></w:cmdlet_test>
        <w:cmdlet_test id="oval:ru.altx-soft.win:tst:522344" version="1" check="at least one" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:52234"/><w:state state_ref="oval:ru.altx-soft.win:ste:522344"/></w:cmdlet_test>
      </tests>
      <objects>
        <w:cmdlet_object id="oval:ru.altx-soft.win:obj:52234" version="1" comment="Names of all installed Appx packages">
          <w:module_name>Appx</w:module_name><w:module_id xsi:nil="true"/><w:module_version datatype="version" xsi:nil="true"/>
          <w:verb>Get</w:verb><w:noun>AppxPackage</w:noun>
          <w:parameters datatype="record"><field name="allusers"/></w:parameters>
          <w:select datatype="record"><field name="property">name,version</field></w:select>
        </w:cmdlet_object>
      </objects>
      <states>
        <w:cmdlet_state id="oval:ru.altx-soft.win:ste:522340" version="1"><w:value datatype="record" entity_check="at least one"><field name="name">Microsoft.Windows.Photos</field></w:value></w:cmdlet_state>
        <w:cmdlet_state id="oval:ru.altx-soft.win:ste:522341" version="1"><w:value datatype="record" entity_check="at least one"><field name="name">Microsoft.Windows.Photos</field><field name="version" datatype="version" operation="less than">2026.11090.22001.1</field></w:value></w:cmdlet_state>
        <w:cmdlet_state id="oval:ru.altx-soft.win:ste:522342" version="1"><w:value datatype="record" entity_check="at least one"><field name="name">Microsoft.Windows.Photos</field><field name="version" datatype="version" operation="less than">2026.11090.22001.0</field></w:value></w:cmdlet_state>
        <w:cmdlet_state id="oval:ru.altx-soft.win:ste:522343" version="1"><w:value datatype="record" entity_check="at least one"><field name="name">Microsoft.BingWeather</field><field name="version" datatype="version" operation="less than">4.54.63057.1</field></w:value></w:cmdlet_state>
        <w:cmdlet_state id="oval:ru.altx-soft.win:ste:522344" version="1"><w:value datatype="record" entity_check="at least one"><field name="name">Microsoft.Windows.Photos</field><field name="version" datatype="version" operation="less than">5.0.0.0</field></w:value></w:cmdlet_state>
      </states><ds:Signature/>
    </oval_definitions>"#;

    pub(crate) fn appx_cmdlet_definitions() -> XmlNode {
        oval::document(
            APPX_CMDLET_RULES.as_bytes(),
            oval::MAX_DEFINITIONS_FILE,
            "Appx cmdlet",
        )
        .unwrap()
    }

    const NET_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator><definitions><definition id="oval:fixture:def:5" version="1" class="vulnerability"><metadata><title>Framework fixture</title></metadata><criteria><criterion test_ref="oval:fixture:tst:7"/></criteria></definition></definitions><tests><w:registry_test id="oval:fixture:tst:7" version="1" check="all"><w:object object_ref="oval:fixture:obj:7"/><w:state state_ref="oval:fixture:ste:7"/></w:registry_test></tests><objects><w:registry_object id="oval:fixture:obj:7" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full</w:key><w:name>Release</w:name></w:registry_object></objects><states><w:registry_state id="oval:fixture:ste:7" version="1"><w:value datatype="int" operation="greater than or equal">533320</w:value></w:registry_state></states><ds:Signature/></oval_definitions>"#;
    const CURRENT_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator><definitions><definition id="oval:fixture:def:6" version="1" class="vulnerability"><metadata><title>CurrentVersion fixture</title></metadata><criteria><criterion test_ref="oval:fixture:tst:8"/></criteria></definition></definitions><tests><w:registry_test id="oval:fixture:tst:8" version="1" check="all"><w:object object_ref="oval:fixture:obj:8"/><w:state state_ref="oval:fixture:ste:8"/></w:registry_test></tests><objects><w:registry_object id="oval:fixture:obj:8" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>ProductName</w:name></w:registry_object></objects><states><w:registry_state id="oval:fixture:ste:8" version="1"><w:value>Microsoft Windows 10 Pro</w:value></w:registry_state></states><ds:Signature/></oval_definitions>"#;

    const IDENTITY_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
      <definitions>
        <definition id="oval:ru.fstec:def:87359" version="1" class="inventory"><metadata><title>Microsoft Windows 10 22H2</title></metadata><criteria operator="AND">
          <criterion test_ref="oval:ru.fstec:tst:87359"/><criterion test_ref="oval:ru.fstec:tst:87360"/><criterion test_ref="oval:ru.fstec:tst:87361"/>
          <criterion test_ref="oval:ru.fstec:tst:87362"/><criterion test_ref="oval:ru.fstec:tst:87363"/><criterion test_ref="oval:ru.fstec:tst:87364"/>
          <criterion test_ref="oval:ru.fstec:tst:74512"/><criterion test_ref="oval:ru.fstec:tst:87365"/>
        </criteria></definition>
        <definition id="oval:ru.fstec:def:90001" version="1" class="vulnerability"><metadata><title>NTFS version</title></metadata><criteria><criterion test_ref="oval:ru.fstec:tst:136523"/></criteria></definition>
      </definitions>
      <tests>
        <w:registry_test id="oval:ru.fstec:tst:87359" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:87359"/><w:state state_ref="oval:ru.fstec:ste:87359"/></w:registry_test>
        <w:registry_test id="oval:ru.fstec:tst:87360" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:87360"/><w:state state_ref="oval:ru.fstec:ste:87360"/></w:registry_test>
        <w:registry_test id="oval:ru.fstec:tst:87361" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:87361"/><w:state state_ref="oval:ru.fstec:ste:87361"/></w:registry_test>
        <w:registry_test id="oval:ru.fstec:tst:87362" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:87362"/><w:state state_ref="oval:ru.fstec:ste:87362"/></w:registry_test>
        <w:registry_test id="oval:ru.fstec:tst:87363" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:87363"/><w:state state_ref="oval:ru.fstec:ste:87363"/></w:registry_test>
        <w:registry_test id="oval:ru.fstec:tst:87364" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:87364"/><w:state state_ref="oval:ru.fstec:ste:87364"/></w:registry_test>
        <w:registry_test id="oval:ru.fstec:tst:74512" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:74512"/><w:state state_ref="oval:ru.fstec:ste:74512"/></w:registry_test>
        <i:family_test id="oval:ru.fstec:tst:87365" version="1" check="all"><i:object object_ref="oval:ru.fstec:obj:87365"/><i:state state_ref="oval:ru.fstec:ste:87365"/></i:family_test>
        <i:variable_test id="oval:ru.fstec:tst:136523" version="1" check="all"><i:object object_ref="oval:ru.fstec:obj:90001"/><i:state state_ref="oval:ru.fstec:ste:90001"/></i:variable_test>
      </tests>
      <objects>
        <w:registry_object id="oval:ru.fstec:obj:87359" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>CurrentBuild</w:name></w:registry_object>
        <w:registry_object id="oval:ru.fstec:obj:87360" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>ProductName</w:name></w:registry_object>
        <w:registry_object id="oval:ru.fstec:obj:87361" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>DisplayVersion</w:name></w:registry_object>
        <w:registry_object id="oval:ru.fstec:obj:87362" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>InstallationType</w:name></w:registry_object>
        <w:registry_object id="oval:ru.fstec:obj:87363" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>EditionID</w:name></w:registry_object>
        <w:registry_object id="oval:ru.fstec:obj:87364" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>ReleaseId</w:name></w:registry_object>
        <w:registry_object id="oval:ru.fstec:obj:74512" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SYSTEM\CurrentControlSet\Control\Session Manager\Environment</w:key><w:name>PROCESSOR_ARCHITECTURE</w:name></w:registry_object>
        <i:family_object id="oval:ru.fstec:obj:87365" version="1"/>
        <w:registry_object id="oval:ru.fstec:obj:5441" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>CurrentMajorVersionNumber</w:name></w:registry_object>
        <w:registry_object id="oval:ru.fstec:obj:5442" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>CurrentMinorVersionNumber</w:name></w:registry_object>
        <w:registry_object id="oval:ru.fstec:obj:5443" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>CurrentBuildNumber</w:name></w:registry_object>
        <w:registry_object id="oval:ru.fstec:obj:5444" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>UBR</w:name></w:registry_object>
        <i:variable_object id="oval:ru.fstec:obj:90001" version="1"><notes><note>NTFS full version</note></notes><i:var_ref>oval:ru.fstec:var:5441</i:var_ref></i:variable_object>
      </objects>
      <states>
        <w:registry_state id="oval:ru.fstec:ste:87359" version="1"><w:value>19045</w:value></w:registry_state>
        <w:registry_state id="oval:ru.fstec:ste:87360" version="1"><w:value>Microsoft Windows 10 Pro</w:value></w:registry_state>
        <w:registry_state id="oval:ru.fstec:ste:87361" version="1"><w:value>22H2</w:value></w:registry_state>
        <w:registry_state id="oval:ru.fstec:ste:87362" version="1"><w:value>Client</w:value></w:registry_state>
        <w:registry_state id="oval:ru.fstec:ste:87363" version="1"><w:value>Professional</w:value></w:registry_state>
        <w:registry_state id="oval:ru.fstec:ste:87364" version="1"><w:value>2009</w:value></w:registry_state>
        <w:registry_state id="oval:ru.fstec:ste:74512" version="1"><w:value>AMD64</w:value></w:registry_state>
        <i:family_state id="oval:ru.fstec:ste:87365" version="1"><i:family>windows</i:family></i:family_state>
        <i:variable_state id="oval:ru.fstec:ste:90001" version="1"><i:value datatype="version" operation="equals">10.0.19045.2006</i:value></i:variable_state>
      </states>
      <variables><local_variable id="oval:ru.fstec:var:5441" version="1" datatype="version"><concat>
        <object_component object_ref="oval:ru.fstec:obj:5441" item_field="value"/><literal_component>.</literal_component>
        <object_component object_ref="oval:ru.fstec:obj:5442" item_field="value"/><literal_component>.</literal_component>
        <object_component object_ref="oval:ru.fstec:obj:5443" item_field="value"/><literal_component>.</literal_component>
        <object_component object_ref="oval:ru.fstec:obj:5444" item_field="value"/>
      </concat></local_variable></variables><ds:Signature/>
    </oval_definitions>"#;

    const SERVICE_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
      <definitions>
        <definition id="oval:ru.fstec:def:91001" version="1" class="vulnerability"><metadata><title>Print Spooler service</title></metadata><criteria operator="AND">
          <criterion test_ref="oval:ru.fstec:tst:91001"/><criterion test_ref="oval:ru.fstec:tst:91002"/><criterion test_ref="oval:ru.fstec:tst:91003"/>
          <criterion test_ref="oval:ru.fstec:tst:91004"/><criterion test_ref="oval:ru.fstec:tst:91005"/><criterion test_ref="oval:ru.fstec:tst:91006"/>
        </criteria></definition>
        <definition id="oval:ru.fstec:def:96278" version="1" class="inventory"><metadata><title>Windows 10 installed</title></metadata><criteria><criterion test_ref="oval:ru.fstec:tst:96278"/></criteria></definition>
      </definitions>
      <tests>
        <w:registry_test id="oval:ru.fstec:tst:96278" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:96278"/><w:state state_ref="oval:ru.fstec:ste:96278"/></w:registry_test>
        <w:service_test id="oval:ru.fstec:tst:91001" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:91001"/><w:state state_ref="oval:ru.fstec:ste:91001"/></w:service_test>
        <w:service_test id="oval:ru.fstec:tst:91002" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:91001"/><w:state state_ref="oval:ru.fstec:ste:91002"/></w:service_test>
        <w:service_test id="oval:ru.fstec:tst:91003" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:91001"/><w:state state_ref="oval:ru.fstec:ste:91003"/></w:service_test>
        <w:service_test id="oval:ru.fstec:tst:91004" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:91001"/><w:state state_ref="oval:ru.fstec:ste:91004"/></w:service_test>
        <w:service_test id="oval:ru.fstec:tst:91005" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:91001"/><w:state state_ref="oval:ru.fstec:ste:91005"/></w:service_test>
        <w:service_test id="oval:ru.fstec:tst:91006" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:91001"/><w:state state_ref="oval:ru.fstec:ste:91006"/></w:service_test>
        <w:service_test id="oval:ru.fstec:tst:91007" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:91001"/><w:state state_ref="oval:ru.fstec:ste:91007"/></w:service_test>
        <w:service_test id="oval:ru.fstec:tst:91008" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:91001"/><w:state state_ref="oval:ru.fstec:ste:91008"/></w:service_test>
        <w:service_test id="oval:ru.fstec:tst:91009" version="1" check="all"><w:object object_ref="oval:ru.fstec:obj:91001"/><w:state state_ref="oval:ru.fstec:ste:91009"/></w:service_test>
      </tests>
      <objects>
        <w:registry_object id="oval:ru.fstec:obj:96278" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>ProductName</w:name></w:registry_object>
        <w:service_object id="oval:ru.fstec:obj:91001" version="1"><w:service_name>Spooler</w:service_name></w:service_object>
      </objects>
      <states>
        <w:registry_state id="oval:ru.fstec:ste:96278" version="1"><w:value operation="pattern match">^Microsoft Windows 10(?: |$)</w:value></w:registry_state>
        <w:service_state id="oval:ru.fstec:ste:91001" version="1"><w:service_name>Spooler</w:service_name></w:service_state>
        <w:service_state id="oval:ru.fstec:ste:91002" version="1"><w:display_name>Print Spooler</w:display_name></w:service_state>
        <w:service_state id="oval:ru.fstec:ste:91003" version="1"><w:current_state>SERVICE_RUNNING</w:current_state></w:service_state>
        <w:service_state id="oval:ru.fstec:ste:91004" version="1"><w:start_type>SERVICE_AUTO_START</w:start_type></w:service_state>
        <w:service_state id="oval:ru.fstec:ste:91005" version="1"><w:start_name>LocalSystem</w:start_name></w:service_state>
        <w:service_state id="oval:ru.fstec:ste:91006" version="1"><w:path>C:\Windows\System32\spoolsv.exe</w:path></w:service_state>
        <w:service_state id="oval:ru.fstec:ste:91007" version="1"><w:service_type>SERVICE_WIN32_OWN_PROCESS</w:service_type></w:service_state>
        <w:service_state id="oval:ru.fstec:ste:91008" version="1"><w:controls_accepted>SERVICE_ACCEPT_STOP</w:controls_accepted></w:service_state>
        <w:service_state id="oval:ru.fstec:ste:91009" version="1"><w:dependencies>RPCSS</w:dependencies></w:service_state>
      </states><ds:Signature/>
    </oval_definitions>"#;

    const GENERIC_VARIABLE_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
      <definitions>
        <definition id="oval:ru.fstec:def:92001" version="1" class="vulnerability"><metadata><title>Constant version</title></metadata><criteria><criterion test_ref="oval:ru.fstec:tst:92001"/></criteria></definition>
        <definition id="oval:ru.fstec:def:92002" version="1" class="vulnerability"><metadata><title>Normalized product variable</title></metadata><criteria><criterion test_ref="oval:ru.fstec:tst:92002"/></criteria></definition>
        <definition id="oval:ru.fstec:def:92003" version="1" class="vulnerability"><metadata><title>Nested version variable</title></metadata><criteria><criterion test_ref="oval:ru.fstec:tst:92003"/></criteria></definition>
      </definitions>
      <tests>
        <i:variable_test id="oval:ru.fstec:tst:92001" version="1" check="at least one"><i:object object_ref="oval:ru.fstec:obj:92001"/><i:state state_ref="oval:ru.fstec:ste:92001"/></i:variable_test>
        <i:variable_test id="oval:ru.fstec:tst:92002" version="1" check="all"><i:object object_ref="oval:ru.fstec:obj:92002"/><i:state state_ref="oval:ru.fstec:ste:92002"/></i:variable_test>
        <i:variable_test id="oval:ru.fstec:tst:92003" version="1" check="all"><i:object object_ref="oval:ru.fstec:obj:92003"/><i:state state_ref="oval:ru.fstec:ste:92003"/></i:variable_test>
      </tests>
      <objects>
        <w:registry_object id="oval:ru.fstec:obj:92011" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>CurrentBuildNumber</w:name></w:registry_object>
        <w:registry_object id="oval:ru.fstec:obj:92012" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>UBR</w:name></w:registry_object>
        <w:registry_object id="oval:ru.fstec:obj:92013" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>ProductName</w:name></w:registry_object>
        <i:variable_object id="oval:ru.fstec:obj:92001" version="1"><i:var_ref>oval:ru.fstec:var:92001</i:var_ref></i:variable_object>
        <i:variable_object id="oval:ru.fstec:obj:92002" version="1"><i:var_ref>oval:ru.fstec:var:92005</i:var_ref></i:variable_object>
        <i:variable_object id="oval:ru.fstec:obj:92003" version="1"><i:var_ref>oval:ru.fstec:var:92004</i:var_ref></i:variable_object>
      </objects>
      <states>
        <i:variable_state id="oval:ru.fstec:ste:92001" version="1"><i:value datatype="version" operation="equals">10.0.19045.2006</i:value></i:variable_state>
        <i:variable_state id="oval:ru.fstec:ste:92002" version="1"><i:value>Microsoft Windows 10 Education</i:value></i:variable_state>
        <i:variable_state id="oval:ru.fstec:ste:92003" version="1"><i:value datatype="version" operation="equals">10.0.19045.2006</i:value></i:variable_state>
      </states>
      <variables>
        <constant_variable id="oval:ru.fstec:var:92001" version="1" datatype="string"><value>10.0.19045.2006</value><value>10.0.19045.3000</value></constant_variable>
        <constant_variable id="oval:ru.fstec:var:92002" version="1" datatype="string"><value>10.0</value></constant_variable>
        <local_variable id="oval:ru.fstec:var:92003" version="1" datatype="string"><concat>
          <variable_component var_ref="oval:ru.fstec:var:92002"/><literal_component>.</literal_component>
          <object_component object_ref="oval:ru.fstec:obj:92011" item_field="value"/><literal_component>.</literal_component>
          <object_component object_ref="oval:ru.fstec:obj:92012" item_field="value"/>
        </concat></local_variable>
        <local_variable id="oval:ru.fstec:var:92004" version="1" datatype="string"><concat><variable_component var_ref="oval:ru.fstec:var:92003"/></concat></local_variable>
        <local_variable id="oval:ru.fstec:var:92005" version="1" datatype="string"><concat><object_component object_ref="oval:ru.fstec:obj:92013" item_field="value"/></concat></local_variable>
      </variables><ds:Signature/>
    </oval_definitions>"#;

    const SQLITE_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
      <definitions><definition id="oval:fixture:def:93001" version="1" class="vulnerability"><metadata><title>SQLite before 3.42.0</title><reference ref_id="CVE-2099-0002"/></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:800168"/></criteria></definition></definitions>
      <tests><i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:800168" version="2" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:78342"/><i:state state_ref="oval:ru.altx-soft.win:ste:295189"/></i:textfilecontent54_test></tests>
      <objects>
        <w:registry_object id="oval:ru.altx-soft.win:obj:48714" version="8"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows\CurrentVersion</w:key><w:name>ProgramFilesDir</w:name></w:registry_object>
        <w:registry_object id="oval:ru.altx-soft.win:obj:48767" version="3"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows\CurrentVersion</w:key><w:name>ProgramFilesDir</w:name></w:registry_object>
        <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:78342" version="1"><i:behaviors max_depth="-1" recurse_direction="down" windows_view="64_bit"/><i:path var_ref="oval:ru.altx-soft.win:var:2088" var_check="at least one"/><i:filename operation="case insensitive equals">sqlite3.dll</i:filename><i:pattern operation="pattern match">(?&lt;![0-9.])(3\.[0-9]+\.[0-9]+)(?![0-9.])</i:pattern><i:instance datatype="int" operation="greater than or equal">1</i:instance></i:textfilecontent54_object>
      </objects>
      <states><i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:295189" version="1"><i:subexpression datatype="version" operation="less than" entity_check="at least one">3.42.0</i:subexpression></i:textfilecontent54_state></states>
      <variables><local_variable id="oval:ru.altx-soft.win:var:2088" version="2" datatype="string"><unique><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48714"/><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48767"/></unique></local_variable></variables><ds:Signature/>
    </oval_definitions>"#;

    const NODEJS_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
      <definitions>
        <definition class="inventory" id="oval:ru.altx-soft.win:def:81839" version="2"><metadata><title>Node.js modules is installed</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:88622"/></criteria></definition>
        <definition class="vulnerability" id="oval:ru.altx-soft.win:def:129274" version="2"><metadata><title>DOMPurify before 2.4.2</title></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:81839"/><criterion test_ref="oval:ru.altx-soft.win:tst:139345"/></criteria></definition>
        <definition class="vulnerability" id="oval:ru.altx-soft.win:def:72292" version="9"><metadata><title>DOMPurify before 2.0.17</title></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:81839"/><criterion test_ref="oval:ru.altx-soft.win:tst:70458"/></criteria></definition>
        <definition class="vulnerability" id="oval:ru.altx-soft.win:def:96073" version="7"><metadata><title>cdm.objectmodel before 1.7.4</title></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:81839"/><criterion test_ref="oval:ru.altx-soft.win:tst:104216"/></criteria></definition>
      </definitions>
      <tests>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:88622" version="2" check="at least one" check_existence="at_least_one_exists"><i:object object_ref="oval:ru.altx-soft.win:obj:45201"/></i:textfilecontent54_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:139345" version="1" check="at least one" check_existence="at_least_one_exists"><i:object object_ref="oval:ru.altx-soft.win:obj:45201"/><i:state state_ref="oval:ru.altx-soft.win:ste:77543"/></i:textfilecontent54_test>
        <w:registry_test id="oval:ru.altx-soft.win:tst:41600" version="2" check="at least one" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:38687"/></w:registry_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:70458" version="1" check="at least one" check_existence="at_least_one_exists"><i:object object_ref="oval:ru.altx-soft.win:obj:45201"/><i:state state_ref="oval:ru.altx-soft.ind:ste:3705"/></i:textfilecontent54_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:104216" version="1" check="at least one" check_existence="at_least_one_exists"><i:object object_ref="oval:ru.altx-soft.win:obj:45201"/><i:state state_ref="oval:ru.altx-soft.ind:ste:11856"/></i:textfilecontent54_test>
      </tests>
      <objects>
        <w:registry_object id="oval:ru.altx-soft.win:obj:38687" version="2"><oval-def:set xmlns:oval-def="http://oval.mitre.org/XMLSchema/oval-definitions-5"><oval-def:object_reference>oval:ru.altx-soft.win:obj:48632</oval-def:object_reference><oval-def:object_reference>oval:ru.altx-soft.win:obj:48631</oval-def:object_reference><oval-def:filter action="include">oval:ru.altx-soft.win:ste:40935</oval-def:filter></oval-def:set></w:registry_object>
        <w:registry_object id="oval:ru.altx-soft.win:obj:48632" version="5"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key operation="pattern match">^Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\.*$</w:key><w:name>DisplayName</w:name></w:registry_object>
        <w:registry_object id="oval:ru.altx-soft.win:obj:48631" version="5"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key operation="pattern match">^Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\.*$</w:key><w:name>DisplayName</w:name></w:registry_object>
        <w:registry_object id="oval:ru.altx-soft.win:obj:45200" version="2"><oval-def:set xmlns:oval-def="http://oval.mitre.org/XMLSchema/oval-definitions-5"><oval-def:object_reference>oval:ru.altx-soft.win:obj:45202</oval-def:object_reference><oval-def:object_reference>oval:ru.altx-soft.win:obj:45203</oval-def:object_reference></oval-def:set></w:registry_object>
        <w:registry_object id="oval:ru.altx-soft.win:obj:45202" version="2"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Node.js</w:key><w:name>InstallPath</w:name></w:registry_object>
        <w:registry_object id="oval:ru.altx-soft.win:obj:45203" version="2"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Node.js</w:key><w:name>InstallPath</w:name></w:registry_object>
        <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:45201" version="2"><i:behaviors max_depth="3" recurse_direction="down"/><i:path var_ref="oval:ru.altx-soft.win:var:548" var_check="at least one"/><i:filename>package.json</i:filename><i:pattern operation="pattern match">^[\w\W]*"_id": ".*?@(.*?)"</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
      </objects>
      <states>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:77543" version="1"><i:text operation="pattern match">^[\w\W]*"_id": "dompurify@</i:text><i:subexpression datatype="version" operation="less than">2.4.2</i:subexpression></i:textfilecontent54_state>
        <w:registry_state id="oval:ru.altx-soft.win:ste:40935" version="2"><w:value>Node.js</w:value></w:registry_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.ind:ste:3705" version="1"><i:text operation="pattern match">^[\w\W]*"_id": "dompurify@</i:text><i:subexpression datatype="version" operation="less than">2.0.17</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.ind:ste:11856" version="1"><i:text operation="pattern match">^[\w\W]*"_id": "cdm.objectmodel@</i:text><i:subexpression datatype="version" operation="less than">1.7.4</i:subexpression></i:textfilecontent54_state>
      </states>
      <variables><local_variable id="oval:ru.altx-soft.win:var:548" version="2" datatype="string"><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:45200"/><literal_component>node_modules\</literal_component></concat></local_variable></variables><ds:Signature/>
    </oval_definitions>"#;

    pub(crate) fn nodejs_definitions() -> XmlNode {
        oval::document(
            NODEJS_RULES.as_bytes(),
            oval::MAX_DEFINITIONS_FILE,
            "Node.js textfilecontent54",
        )
        .unwrap()
    }

    const MANAGE_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
      <definitions>
        <definition id="oval:ru.altx-soft.win:def:43268" version="1" class="inventory"><metadata><title>ManageEngine Desktop Central 9.0</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:43268"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:43388" version="9" class="vulnerability"><metadata><title>ManageEngine Desktop Central before 90109</title><reference ref_id="CVE-2014-7862"/></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:43268"/><criterion test_ref="oval:ru.altx-soft.win:tst:40588"/></criteria></definition>
      </definitions>
      <tests>
        <i:family_test id="oval:ru.altx-soft.win:tst:43268" version="1" check="all"><i:object object_ref="oval:ru.altx-soft.win:obj:43268"/><i:state state_ref="oval:ru.altx-soft.win:ste:43268"/></i:family_test>
        <i:variable_test id="oval:ru.altx-soft.win:tst:40588" version="1" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:38404"/><i:state state_ref="oval:ru.altx-soft.win:ste:39999"/></i:variable_test>
      </tests>
      <objects>
        <i:family_object id="oval:ru.altx-soft.win:obj:43268" version="1"/>
        <i:variable_object id="oval:ru.altx-soft.win:obj:38404" version="1"><i:var_ref>oval:ru.altx-soft.win:var:38118</i:var_ref></i:variable_object>
        <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:38405" version="1"><i:path>C:\ManageEngine\DesktopCentral_Server\logs</i:path><i:filename>build-history.txt</i:filename><i:pattern operation="pattern match">^.*addedBy.*$</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
      </objects>
      <states>
        <i:family_state id="oval:ru.altx-soft.win:ste:43268" version="1"><i:family>windows</i:family></i:family_state>
        <i:variable_state id="oval:ru.altx-soft.win:ste:39999" version="1"><i:value datatype="int" operation="less than">90109</i:value></i:variable_state>
      </states>
      <variables><local_variable id="oval:ru.altx-soft.win:var:38118" version="1" datatype="string"><regex_capture pattern="^([0-9]*) .*$"><object_component item_field="text" object_ref="oval:ru.altx-soft.win:obj:38405"/></regex_capture></local_variable></variables><ds:Signature/>
    </oval_definitions>"#;

    const APPLICATION_MANAGER_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
      <definitions>
        <definition id="oval:ru.altx-soft.win:def:61060" version="1" class="inventory"><metadata><title>ManageEngine Applications Manager</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:61060"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:101344" version="2" class="vulnerability"><metadata><title>ManageEngine Applications Manager vulnerable builds</title><reference ref_id="CVE-2023-38333"/></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:61060"/><criteria operator="OR"><criterion test_ref="oval:ru.altx-soft.win:tst:108742"/><criterion test_ref="oval:ru.altx-soft.win:tst:108743"/><criterion test_ref="oval:ru.altx-soft.win:tst:108744"/><criterion test_ref="oval:ru.altx-soft.win:tst:108745"/></criteria></criteria></definition>
      </definitions>
      <tests>
        <i:family_test id="oval:ru.altx-soft.win:tst:61060" version="1" check="all"><i:object object_ref="oval:ru.altx-soft.win:obj:61060"/><i:state state_ref="oval:ru.altx-soft.win:ste:61060"/></i:family_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:108742" version="1" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:46131"/><i:state state_ref="oval:ru.altx-soft.win:ste:54222"/><i:state state_ref="oval:ru.altx-soft.win:ste:54223"/></i:textfilecontent54_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:108743" version="1" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:46131"/><i:state state_ref="oval:ru.altx-soft.win:ste:54224"/><i:state state_ref="oval:ru.altx-soft.win:ste:54225"/></i:textfilecontent54_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:108744" version="2" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:46131"/><i:state state_ref="oval:ru.altx-soft.win:ste:54226"/><i:state state_ref="oval:ru.altx-soft.win:ste:54227"/></i:textfilecontent54_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:108745" version="2" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:46131"/><i:state state_ref="oval:ru.altx-soft.win:ste:54228"/></i:textfilecontent54_test>
      </tests>
      <objects>
        <i:family_object id="oval:ru.altx-soft.win:obj:61060" version="1"/>
        <w:registry_object id="oval:ru.altx-soft.win:obj:46130" version="1"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key operation="pattern match">^SOFTWARE\\AdventNet\\ManageEngine Applications Manager.*$</w:key><w:name>InstallHome</w:name></w:registry_object>
        <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:46131" version="1"><i:filepath var_ref="oval:ru.altx-soft.win:var:2542" var_check="at least one"/><i:pattern operation="pattern match">^[\w\W]*?build.number=(\d+)\n[\w\W]*$</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
      </objects>
      <states>
        <i:family_state id="oval:ru.altx-soft.win:ste:61060" version="1"><i:family>windows</i:family></i:family_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:54222" version="1"><i:subexpression datatype="version" operation="greater than or equal">16367</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:54223" version="1"><i:subexpression datatype="version" operation="less than">16369</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:54224" version="1"><i:subexpression datatype="version" operation="greater than or equal">16424</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:54225" version="1"><i:subexpression datatype="version" operation="less than">16429</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:54226" version="1"><i:subexpression datatype="version" operation="greater than or equal">16512</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:54227" version="1"><i:subexpression datatype="version" operation="less than">16519</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:54228" version="1"><i:subexpression datatype="version" operation="equals">16530</i:subexpression></i:textfilecontent54_state>
      </states>
      <variables><local_variable id="oval:ru.altx-soft.win:var:2542" version="1" datatype="string"><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:46130"/><literal_component>\conf\About.properties</literal_component></concat></local_variable></variables><ds:Signature/>
    </oval_definitions>"#;

    pub(crate) const FIREFOX_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
      <definitions>
        <definition id="oval:ru.altx-soft.win:def:96973" version="3" class="vulnerability"><metadata><title>Firefox before 121.0</title><reference ref_id="CVE-2023-6871"/></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:74058"/><criterion test_ref="oval:ru.altx-soft.win:tst:105296"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:97544" version="3" class="vulnerability"><metadata><title>Firefox and Thunderbird vulnerable versions</title><reference ref_id="CVE-2024-0742"/></metadata><criteria operator="OR"><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:74058"/><criterion test_ref="oval:ru.altx-soft.win:tst:105728"/></criteria><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:74200"/><criterion test_ref="oval:ru.altx-soft.win:tst:105727"/></criteria><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:74057"/><criterion test_ref="oval:ru.altx-soft.win:tst:105726"/></criteria></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:74058" version="99" class="inventory"><metadata><title>Mozilla Firefox Mainline release is installed</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:74472"/><criterion test_ref="oval:ru.altx-soft.win:tst:74470"/><criterion test_ref="oval:ru.altx-soft.win:tst:74471"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:74200" version="97" class="inventory"><metadata><title>Mozilla Firefox ESR is installed</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:76056"/><criterion test_ref="oval:ru.altx-soft.win:tst:74470"/><criterion test_ref="oval:ru.altx-soft.win:tst:76055"/></criteria></definition>
      </definitions>
      <tests>
        <w:registry_test id="oval:ru.altx-soft.win:tst:74470" version="2" check="all" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:49145"/></w:registry_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:74471" version="2" check="all" check_existence="at_least_one_exists"><i:object object_ref="oval:ru.altx-soft.win:obj:49149"/></i:textfilecontent54_test>
        <w:file_test id="oval:ru.altx-soft.win:tst:74472" version="3" check="all" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:49150"/><w:state state_ref="oval:ru.altx-soft.win:ste:42298"/></w:file_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:76055" version="2" check="all" check_existence="at_least_one_exists"><i:object object_ref="oval:ru.altx-soft.win:obj:49659"/></i:textfilecontent54_test>
        <w:file_test id="oval:ru.altx-soft.win:tst:76056" version="3" check="all" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:49660"/><w:state state_ref="oval:ru.altx-soft.win:ste:42298"/></w:file_test>
        <w:file_test id="oval:ru.altx-soft.win:tst:105296" version="2" check="at least one" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:49150"/><w:state state_ref="oval:ru.altx-soft.win:ste:80450"/></w:file_test>
        <w:file_test id="oval:ru.altx-soft.win:tst:105727" version="2" check="at least one" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:49660"/><w:state state_ref="oval:ru.altx-soft.win:ste:80448"/></w:file_test>
        <w:file_test id="oval:ru.altx-soft.win:tst:105728" version="2" check="at least one" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:49150"/><w:state state_ref="oval:ru.altx-soft.win:ste:80449"/></w:file_test>
      </tests>
      <objects>
        <w:registry_object id="oval:ru.altx-soft.win:obj:49145" version="8"><oval-def:set xmlns:oval-def="http://oval.mitre.org/XMLSchema/oval-definitions-5"><oval-def:set><oval-def:object_reference>oval:ru.altx-soft.win:obj:49148</oval-def:object_reference><oval-def:object_reference>oval:ru.altx-soft.win:obj:49147</oval-def:object_reference></oval-def:set><oval-def:set><oval-def:object_reference>oval:ru.altx-soft.win:obj:49146</oval-def:object_reference></oval-def:set></oval-def:set></w:registry_object>
        <w:registry_object id="oval:ru.altx-soft.win:obj:49146" version="1"><w:hive>HKEY_USERS</w:hive><w:key operation="pattern match" var_check="at least one" var_ref="oval:ru.altx-soft.win:var:3555"/><w:name operation="pattern match">^[i|I]nstall [d|D]irectory$</w:name></w:registry_object>
        <w:registry_object id="oval:ru.altx-soft.win:obj:49147" version="2"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key operation="pattern match">^Software\\Mozilla\\Mozilla Firefox\\.*$</w:key><w:name operation="pattern match">^[i|I]nstall [d|D]irectory$</w:name></w:registry_object>
        <w:registry_object id="oval:ru.altx-soft.win:obj:49148" version="5"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key operation="pattern match">^Software\\Mozilla\\Mozilla Firefox\\.*$</w:key><w:name operation="pattern match">^[i|I]nstall [d|D]irectory$</w:name></w:registry_object>
        <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:49149" version="17"><i:path var_check="at least one" var_ref="oval:ru.altx-soft.win:var:3556"/><i:filename>channel-prefs.js</i:filename><i:pattern operation="pattern match">^.*app\.update\.channel.*release.*$</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
        <w:file_object id="oval:ru.altx-soft.win:obj:49150" version="17"><w:path var_check="at least one" var_ref="oval:ru.altx-soft.win:var:3557"/><w:filename>firefox.exe</w:filename></w:file_object>
        <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:49659" version="17"><i:path var_check="at least one" var_ref="oval:ru.altx-soft.win:var:3556"/><i:filename>channel-prefs.js</i:filename><i:pattern operation="pattern match">^.*app\.update\.channel.*esr.*$</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
        <w:file_object id="oval:ru.altx-soft.win:obj:49660" version="17"><w:path var_check="at least one" var_ref="oval:ru.altx-soft.win:var:3670"/><w:filename>firefox.exe</w:filename></w:file_object>
      </objects>
      <states>
        <w:file_state id="oval:ru.altx-soft.win:ste:42298" version="1"><w:product_version datatype="version" operation="greater than">0.0</w:product_version></w:file_state>
        <w:file_state id="oval:ru.altx-soft.win:ste:80448" version="1"><w:version datatype="version" operation="less than">115.7</w:version></w:file_state>
        <w:file_state id="oval:ru.altx-soft.win:ste:80449" version="1"><w:version datatype="version" operation="less than">122.0</w:version></w:file_state>
        <w:file_state id="oval:ru.altx-soft.win:ste:80450" version="1"><w:version datatype="version" operation="less than">121.0</w:version></w:file_state>
      </states>
      <variables>
        <local_variable id="oval:ru.altx-soft.win:var:3555" version="2" datatype="string"><concat><literal_component>^</literal_component><escape_regex><object_component item_field="key" object_ref="oval:ru.altx-soft.win:obj:48737"/></escape_regex><literal_component>\\SOFTWARE\\Mozilla\\Mozilla Firefox\\.*$</literal_component></concat></local_variable>
        <local_variable id="oval:ru.altx-soft.win:var:3556" version="17" datatype="string"><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:49145"/><literal_component>\defaults\pref</literal_component></concat></local_variable>
        <local_variable id="oval:ru.altx-soft.win:var:3557" version="17" datatype="string"><regex_capture pattern="^(.*)\\defaults.*$"><object_component item_field="path" object_ref="oval:ru.altx-soft.win:obj:49149"/></regex_capture></local_variable>
        <local_variable id="oval:ru.altx-soft.win:var:3670" version="17" datatype="string"><regex_capture pattern="^(.*)\\defaults.*$"><object_component item_field="path" object_ref="oval:ru.altx-soft.win:obj:49659"/></regex_capture></local_variable>
      </variables><ds:Signature/>
    </oval_definitions>"#;

    pub(crate) fn firefox_definitions() -> XmlNode {
        oval::document(
            FIREFOX_RULES.as_bytes(),
            oval::MAX_DEFINITIONS_FILE,
            "Firefox textfilecontent54",
        )
        .unwrap()
    }

    const THUNDERBIRD_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
      <definitions>
        <definition id="oval:ru.altx-soft.win:def:102247" version="3" class="vulnerability"><metadata><title>Thunderbird ESR before 128.2</title><reference source="CVE" ref_id="CVE-2024-8394"/><reference source="FSTEC" ref_id="BDU:2024-09443"/></metadata><criteria operator="AND"><extend_definition definition_ref="oval:ru.altx-soft.win:def:74199"/><criterion test_ref="oval:ru.altx-soft.win:tst:141727"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:97543" version="4" class="vulnerability"><metadata><title>Thunderbird before 115.7</title><reference ref_id="CVE-2024-0741"/></metadata><criteria operator="OR"><criteria comment="Mozilla Firefox"><extend_definition definition_ref="oval:ru.altx-soft.win:def:74058"/><criterion test_ref="oval:ru.altx-soft.win:tst:105728"/></criteria><criteria comment="Mozilla Firefox ESR"><extend_definition definition_ref="oval:ru.altx-soft.win:def:74200"/><criterion test_ref="oval:ru.altx-soft.win:tst:105727"/></criteria><criteria comment="Mozilla Thunderbird"><extend_definition definition_ref="oval:ru.altx-soft.win:def:74057"/><criterion test_ref="oval:ru.altx-soft.win:tst:105726"/></criteria></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:74057" version="39" class="inventory"><metadata><title>Mozilla Thunderbird Mainline release is installed</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:74467"/><criterion test_ref="oval:ru.altx-soft.win:tst:74469"/><criterion test_ref="oval:ru.altx-soft.win:tst:74468"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:74199" version="22" class="inventory"><metadata><title>Mozilla Thunderbird ESR is installed</title></metadata><criteria operator="AND"><criterion test_ref="oval:ru.altx-soft.win:tst:76054"/><criterion test_ref="oval:ru.altx-soft.win:tst:74469"/><criterion test_ref="oval:ru.altx-soft.win:tst:76053"/></criteria></definition>
      </definitions>
      <tests>
        <w:file_test id="oval:ru.altx-soft.win:tst:74467" version="3" check_existence="at_least_one_exists" check="all"><w:object object_ref="oval:ru.altx-soft.win:obj:49142"/><w:state state_ref="oval:ru.altx-soft.win:ste:42298"/></w:file_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:74468" version="2" check_existence="at_least_one_exists" check="all"><i:object object_ref="oval:ru.altx-soft.win:obj:49143"/></i:textfilecontent54_test>
        <w:registry_test id="oval:ru.altx-soft.win:tst:74469" version="2" check_existence="at_least_one_exists" check="all"><w:object object_ref="oval:ru.altx-soft.win:obj:49144"/></w:registry_test>
        <w:file_test id="oval:ru.altx-soft.win:tst:105726" version="2" check_existence="at_least_one_exists" check="at least one"><w:object object_ref="oval:ru.altx-soft.win:obj:49142"/><w:state state_ref="oval:ru.altx-soft.win:ste:80448"/></w:file_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:76053" version="2" check_existence="at_least_one_exists" check="all"><i:object object_ref="oval:ru.altx-soft.win:obj:49657"/></i:textfilecontent54_test>
        <w:file_test id="oval:ru.altx-soft.win:tst:76054" version="3" check_existence="at_least_one_exists" check="all"><w:object object_ref="oval:ru.altx-soft.win:obj:49658"/><w:state state_ref="oval:ru.altx-soft.win:ste:42298"/></w:file_test>
        <w:file_test id="oval:ru.altx-soft.win:tst:141727" version="1" check_existence="at_least_one_exists" check="at least one"><w:object object_ref="oval:ru.altx-soft.win:obj:49658"/><w:state state_ref="oval:ru.altx-soft.win:ste:80427"/></w:file_test>
      </tests>
      <objects>
        <w:file_object id="oval:ru.altx-soft.win:obj:49142" version="3"><w:path var_ref="oval:ru.altx-soft.win:var:3553" var_check="at least one"/><w:filename>thunderbird.exe</w:filename></w:file_object>
        <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:49143" version="3"><i:path var_check="at least one" var_ref="oval:ru.altx-soft.win:var:3554"/><i:filename>channel-prefs.js</i:filename><i:pattern operation="pattern match">^.*app\.update\.channel.*release.*$</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
        <w:registry_object id="oval:ru.altx-soft.win:obj:49144" version="2"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key operation="pattern match">^Software\\Mozilla\\Mozilla Thunderbird\\.*$</w:key><w:name operation="pattern match">^[i|I]nstall [d|D]irectory$</w:name></w:registry_object>
        <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:49657" version="3"><i:path var_check="at least one" var_ref="oval:ru.altx-soft.win:var:3554"/><i:filename>channel-prefs.js</i:filename><i:pattern operation="pattern match">^.*app\.update\.channel.*esr.*$</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
        <w:file_object id="oval:ru.altx-soft.win:obj:49658" version="3"><w:path var_ref="oval:ru.altx-soft.win:var:3669" var_check="at least one"/><w:filename>thunderbird.exe</w:filename></w:file_object>
      </objects>
      <states>
        <w:file_state id="oval:ru.altx-soft.win:ste:42298" version="1"><w:product_version datatype="version" operation="greater than">0.0</w:product_version></w:file_state>
        <w:file_state id="oval:ru.altx-soft.win:ste:80448" version="1"><w:version datatype="version" operation="less than">115.7</w:version></w:file_state>
        <w:file_state id="oval:ru.altx-soft.win:ste:80427" version="1"><w:version datatype="version" operation="less than">128.2</w:version></w:file_state>
      </states>
      <variables>
        <local_variable id="oval:ru.altx-soft.win:var:3553" version="3" datatype="string"><regex_capture pattern="^(.*)\\defaults.*$"><object_component item_field="path" object_ref="oval:ru.altx-soft.win:obj:49143"/></regex_capture></local_variable>
        <local_variable id="oval:ru.altx-soft.win:var:3554" version="2" datatype="string"><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:49144"/><literal_component>\defaults\pref</literal_component></concat></local_variable>
        <local_variable id="oval:ru.altx-soft.win:var:3669" version="3" datatype="string"><regex_capture pattern="^(.*)\\defaults.*$"><object_component item_field="path" object_ref="oval:ru.altx-soft.win:obj:49657"/></regex_capture></local_variable>
      </variables><ds:Signature/>
    </oval_definitions>"#;

    pub(crate) fn thunderbird_definitions() -> XmlNode {
        oval::document(
            THUNDERBIRD_RULES.as_bytes(),
            oval::MAX_DEFINITIONS_FILE,
            "Thunderbird textfilecontent54",
        )
        .unwrap()
    }

    pub(crate) fn thunderbird_outcomes(
        report: &Value,
        identifiers: &[&str],
    ) -> BTreeMap<String, Outcome> {
        let definitions = thunderbird_definitions();
        let facts = snapshot_facts(report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = Evaluation::new(&definitions, &facts).unwrap();
        identifiers
            .iter()
            .map(|identifier| {
                let outcome = if oval::valid_id(identifier, "def") {
                    engine.definition(identifier).0
                } else {
                    engine.test(identifier).0
                };
                ((*identifier).to_owned(), outcome)
            })
            .collect()
    }

    const GRAAL_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
      <definitions>
        <definition id="oval:ru.altx-soft.win:def:100919" version="1" class="inventory"><metadata><title>GraalVM for JDK</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:100919"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:100920" version="1" class="inventory"><metadata><title>GraalVM Enterprise Edition</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:100919"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:125704" version="3" class="vulnerability"><metadata><title>GraalVM vulnerable versions</title><reference ref_id="CVE-2024-21211"/></metadata><criteria operator="OR"><criteria comment="JDK"><extend_definition definition_ref="oval:ru.altx-soft.win:def:100919"/><criteria operator="OR"><criterion test_ref="oval:ru.altx-soft.win:tst:136744"/><criterion test_ref="oval:ru.altx-soft.win:tst:136745"/><criterion test_ref="oval:ru.altx-soft.win:tst:133847"/></criteria></criteria><criteria comment="Enterprise"><extend_definition definition_ref="oval:ru.altx-soft.win:def:100920"/><criteria operator="OR"><criterion test_ref="oval:ru.altx-soft.win:tst:136743"/><criterion test_ref="oval:ru.altx-soft.win:tst:136742"/></criteria></criteria></criteria></definition>
      </definitions>
      <tests>
        <i:family_test id="oval:ru.altx-soft.win:tst:100919" version="1" check="all"><i:object object_ref="oval:ru.altx-soft.win:obj:100919"/><i:state state_ref="oval:ru.altx-soft.win:ste:100919"/></i:family_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:136744" version="2" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:55959"/><i:state state_ref="oval:ru.altx-soft.win:ste:74099"/><i:state state_ref="oval:ru.altx-soft.win:ste:74116"/></i:textfilecontent54_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:136745" version="2" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:55959"/><i:state state_ref="oval:ru.altx-soft.win:ste:74097"/><i:state state_ref="oval:ru.altx-soft.win:ste:74114"/></i:textfilecontent54_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:133847" version="2" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:55959"/><i:state state_ref="oval:ru.altx-soft.win:ste:74115"/></i:textfilecontent54_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:136743" version="2" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:55960"/><i:state state_ref="oval:ru.altx-soft.win:ste:74107"/><i:state state_ref="oval:ru.altx-soft.win:ste:74113"/></i:textfilecontent54_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:136742" version="2" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:55960"/><i:state state_ref="oval:ru.altx-soft.win:ste:74095"/><i:state state_ref="oval:ru.altx-soft.win:ste:74112"/></i:textfilecontent54_test>
      </tests>
      <objects>
        <i:family_object id="oval:ru.altx-soft.win:obj:100919" version="1"/>
        <w:registry_object id="oval:ru.altx-soft.win:obj:55958" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SYSTEM\ControlSet001\Control\Session Manager\Environment</w:key><w:name>JAVA_HOME</w:name></w:registry_object>
        <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:55959" version="1"><i:path var_check="at least one" var_ref="oval:ru.altx-soft.win:var:5799"/><i:filename>release</i:filename><i:pattern operation="pattern match">JAVA_VERSION="(\d+\.\d+\.\d+)"</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
        <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:55960" version="2"><i:path var_check="at least one" var_ref="oval:ru.altx-soft.win:var:5799"/><i:filename>release</i:filename><i:pattern operation="pattern match">GRAALVM_VERSION="([\.\d]+)"</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
      </objects>
      <states>
        <i:family_state id="oval:ru.altx-soft.win:ste:100919" version="1"><i:family>windows</i:family></i:family_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:74099" version="1"><i:subexpression datatype="version" operation="greater than or equal">17.0.0</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:74116" version="1"><i:subexpression datatype="version" operation="less than or equal">17.0.12</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:74097" version="1"><i:subexpression datatype="version" operation="greater than or equal">21.0.0</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:74114" version="1"><i:subexpression datatype="version" operation="less than or equal">21.0.4</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:74115" version="1"><i:subexpression datatype="version" operation="equals">23</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:74107" version="1"><i:subexpression datatype="version" operation="greater than or equal">20.3.0</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:74113" version="1"><i:subexpression datatype="version" operation="less than or equal">20.3.15</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:74095" version="1"><i:subexpression datatype="version" operation="greater than or equal">21.3.0</i:subexpression></i:textfilecontent54_state>
        <i:textfilecontent54_state id="oval:ru.altx-soft.win:ste:74112" version="1"><i:subexpression datatype="version" operation="less than or equal">21.3.11</i:subexpression></i:textfilecontent54_state>
      </states>
      <variables><local_variable id="oval:ru.altx-soft.win:var:5799" version="1" datatype="string"><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:55958"/></local_variable></variables><ds:Signature/>
    </oval_definitions>"#;

    pub(crate) fn graal_definitions() -> XmlNode {
        oval::document(
            GRAAL_RULES.as_bytes(),
            oval::MAX_DEFINITIONS_FILE,
            "GraalVM textfilecontent54",
        )
        .unwrap()
    }

    pub(crate) fn application_manager_definitions() -> XmlNode {
        oval::document(
            APPLICATION_MANAGER_RULES.as_bytes(),
            oval::MAX_DEFINITIONS_FILE,
            "Applications Manager textfilecontent54",
        )
        .unwrap()
    }

    const WEBLOGIC_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-12-15T06:40:27</c:timestamp></generator>
      <definitions>
        <definition id="oval:ru.altx-soft.win:def:80527" version="1" class="inventory"><metadata><title>Oracle WebLogic Server is installed</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:80527"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:104001" version="1" class="vulnerability"><metadata><title>WebLogic 12.2.1.3</title></metadata><criteria operator="AND"><extend_definition definition_ref="oval:ru.altx-soft.win:def:80527"/><criterion test_ref="oval:ru.altx-soft.win:tst:68039"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:104002" version="1" class="vulnerability"><metadata><title>Another WebLogic version</title></metadata><criteria operator="AND"><extend_definition definition_ref="oval:ru.altx-soft.win:def:80527"/><criterion test_ref="oval:ru.altx-soft.win:tst:99999"/></criteria></definition>
      </definitions>
      <tests>
        <w:registry_test id="oval:ru.altx-soft.win:tst:80527" check="at least one" check_existence="at_least_one_exists" version="2"><w:object object_ref="oval:ru.altx-soft.win:obj:50215"/></w:registry_test>
        <i:xmlfilecontent_test id="oval:ru.altx-soft.win:tst:68039" version="3" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:50216"/><i:state state_ref="oval:ru.altx-soft.win:ste:11379"/></i:xmlfilecontent_test>
        <i:xmlfilecontent_test id="oval:ru.altx-soft.win:tst:99999" version="1" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:50216"/><i:state state_ref="oval:ru.altx-soft.win:ste:99999"/></i:xmlfilecontent_test>
      </tests>
      <objects>
        <w:registry_object id="oval:ru.altx-soft.win:obj:50215" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Oracle WebLogic</w:key><w:name>DisplayIcon</w:name></w:registry_object>
        <i:xmlfilecontent_object id="oval:ru.altx-soft.win:obj:50216" version="1"><i:filepath var_ref="oval:ru.altx-soft.win:var:3791" var_check="all"/><i:xpath>uninstall-definition/@version</i:xpath></i:xmlfilecontent_object>
      </objects>
      <states>
        <i:xmlfilecontent_state id="oval:ru.altx-soft.win:ste:11379" version="1"><i:value_of datatype="version">12.2.1.3</i:value_of></i:xmlfilecontent_state>
        <i:xmlfilecontent_state id="oval:ru.altx-soft.win:ste:99999" version="1"><i:value_of datatype="version">14.1.1.0</i:value_of></i:xmlfilecontent_state>
      </states>
      <variables><local_variable id="oval:ru.altx-soft.win:var:3791" version="1" datatype="string"><concat><regex_capture pattern="(.+)uninstall\.ico"><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:50215"/></regex_capture><literal_component>wls_uninstall.xml</literal_component></concat></local_variable></variables>
    </oval_definitions>"#;

    pub(crate) fn weblogic_definitions() -> XmlNode {
        oval::document(
            WEBLOGIC_RULES.as_bytes(),
            oval::MAX_DEFINITIONS_FILE,
            "WebLogic xmlfilecontent",
        )
        .unwrap()
    }

    const COMPOSER_RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
      <definitions>
        <definition id="oval:ru.altx-soft.win:def:98251" version="1" class="inventory"><metadata><title>Global Composer installed.json</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:98251"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:98252" version="1" class="inventory"><metadata><title>Global Composer packages</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:98252"/></criteria></definition>
        <definition id="oval:ru.altx-soft.win:def:103517" version="1" class="vulnerability"><metadata><title>Moodle before 2.6.11</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:103517"/></criteria></definition>
      </definitions>
      <tests>
        <w:file_test id="oval:ru.altx-soft.win:tst:98251" check="at least one" check_existence="at_least_one_exists" version="1"><w:object object_ref="oval:ru.altx-soft.win:obj:53364"/></w:file_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:98252" check_existence="at_least_one_exists" check="at least one" version="1"><i:object object_ref="oval:ru.altx-soft.win:obj:53365"/></i:textfilecontent54_test>
        <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:103517" check_existence="at_least_one_exists" check="at least one" version="1"><i:object object_ref="oval:ru.altx-soft.win:obj:53365"/><i:state state_ref="oval:ru.altx-soft.ind:ste:11536"/></i:textfilecontent54_test>
      </tests>
      <objects>
        <w:registry_object comment="File path of ProfileImagePath from registry" id="oval:ru.altx-soft.win:obj:51173" version="1"><w:behaviors recurse_direction="down" max_depth="1"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList</w:key><w:name>ProfileImagePath</w:name></w:registry_object>
        <w:file_object id="oval:ru.altx-soft.win:obj:53364" version="1"><w:filepath var_ref="oval:ru.altx-soft.win:var:4734" var_check="at least one"/></w:file_object>
        <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:53365" version="1"><i:filepath var_ref="oval:ru.altx-soft.win:var:4735" var_check="at least one"/><i:pattern operation="pattern match">"name": ".+?",[\r\s]+?"version".+?[\r\s]+?"version_normalized": "(.*?)"</i:pattern><i:instance datatype="int" operation="greater than or equal">1</i:instance></i:textfilecontent54_object>
      </objects>
      <states><i:textfilecontent54_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" id="oval:ru.altx-soft.ind:ste:11536" version="1"><i:text operation="pattern match">"name": "moodle/moodle"</i:text><i:subexpression datatype="version" operation="less than">2.6.11</i:subexpression></i:textfilecontent54_state></states>
      <variables>
        <local_variable comment="File path of global composer/installed.json" datatype="string" id="oval:ru.altx-soft.win:var:4734" version="1"><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:51173"/><literal_component>\AppData\Roaming\Composer\vendor\composer\installed.json</literal_component></concat></local_variable>
        <local_variable id="oval:ru.altx-soft.win:var:4735" version="1" datatype="string" comment="filepath to composer/installed.json"><object_component item_field="filepath" object_ref="oval:ru.altx-soft.win:obj:53364"/></local_variable>
      </variables><ds:Signature/>
    </oval_definitions>"#;

    pub(crate) fn composer_definitions() -> XmlNode {
        oval::document(
            COMPOSER_RULES.as_bytes(),
            oval::MAX_DEFINITIONS_FILE,
            "Composer textfilecontent54",
        )
        .unwrap()
    }

    pub(crate) fn manage_definitions() -> XmlNode {
        oval::document(
            MANAGE_RULES.as_bytes(),
            oval::MAX_DEFINITIONS_FILE,
            "ManageEngine textfilecontent54",
        )
        .unwrap()
    }

    pub(crate) fn sqlite_definitions() -> XmlNode {
        oval::document(
            SQLITE_RULES.as_bytes(),
            oval::MAX_DEFINITIONS_FILE,
            "sqlite textfilecontent54",
        )
        .unwrap()
    }

    pub(crate) fn identity_definitions() -> XmlNode {
        oval::document(
            IDENTITY_RULES.as_bytes(),
            oval::MAX_DEFINITIONS_FILE,
            "identity",
        )
        .unwrap()
    }

    pub(crate) fn service_definitions() -> XmlNode {
        oval::document(
            SERVICE_RULES.as_bytes(),
            oval::MAX_DEFINITIONS_FILE,
            "services",
        )
        .unwrap()
    }

    pub(crate) fn generic_variable_definitions() -> XmlNode {
        oval::document(
            GENERIC_VARIABLE_RULES.as_bytes(),
            oval::MAX_DEFINITIONS_FILE,
            "generic variables",
        )
        .unwrap()
    }

    fn append_fixture_nodes(rules: &mut String, document: &str, name: &str) {
        let start = document.find(&format!("<{name}>")).unwrap() + name.len() + 2;
        let end = document[start..].find(&format!("</{name}>")).unwrap() + start;
        let mut additions = String::new();
        for node in document[start..end]
            .lines()
            .filter(|line| !line.trim().is_empty())
        {
            let duplicate = node.find("id=\"").and_then(|start| {
                let id = &node[start + 4..];
                let end = id.find('"')?;
                let id = &id[..end];
                rules.lines().find(|line| {
                    line.find("id=\"")
                        .and_then(|start| {
                            let existing = &line[start + 4..];
                            let end = existing.find('"')?;
                            Some(&existing[..end] == id)
                        })
                        .unwrap_or(false)
                })
            });
            if duplicate.is_some_and(|existing| existing.trim() == node.trim()) {
                continue;
            }
            additions.push_str(node);
            additions.push('\n');
        }
        *rules = rules.replace(&format!("</{name}>"), &format!("\n{additions}</{name}>"));
    }

    pub(crate) fn append_fixture_states(rules: &mut String, document: &str) {
        append_fixture_nodes(rules, document, "states");
    }

    fn append_fixture_objects(rules: &mut String, document: &str) {
        append_fixture_nodes(rules, document, "objects");
    }

    fn combined_service_rules(sqlite: bool) -> String {
        fn section(document: &str, name: &str) -> String {
            let start = document.find(&format!("<{name}>")).unwrap() + name.len() + 2;
            let end = document[start..].find(&format!("</{name}>")).unwrap() + start;
            document[start..end].to_owned()
        }
        let mut rules = SERVICE_RULES.replace(
            "xmlns:ds=",
            "xmlns:ns1=\"http://oval.mitre.org/XMLSchema/oval-definitions-5\" xmlns:ds=",
        );
        for name in ["definitions", "tests", "objects", "states"] {
            rules = rules.replace(
                &format!("</{name}>"),
                &format!("{}</{name}>", section(GENERIC_VARIABLE_RULES, name)),
            );
        }
        rules = rules.replace(
            "<ds:Signature/>",
            &format!(
                "<variables>{}</variables><ds:Signature/>",
                section(GENERIC_VARIABLE_RULES, "variables")
            ),
        );
        if sqlite {
            for document in [
                SQLITE_RULES,
                MANAGE_RULES,
                APPLICATION_MANAGER_RULES,
                GRAAL_RULES,
                THUNDERBIRD_RULES,
                FIREFOX_RULES,
                super::adaudit::RULES,
                super::adselfservice::RULES,
            ] {
                for name in ["definitions", "tests"] {
                    rules = rules.replace(
                        &format!("</{name}>"),
                        &format!("{}</{name}>", section(document, name)),
                    );
                }
                append_fixture_objects(&mut rules, document);
                append_fixture_states(&mut rules, document);
                rules = rules.replace(
                    "</variables>",
                    &format!("{}</variables>", section(document, "variables")),
                );
            }
        }
        rules
    }

    pub(crate) fn install(root: &Path) -> Value {
        install_parts(root, false, false, false, false)
    }

    pub(crate) fn install_identity(root: &Path) -> Value {
        install_parts(root, true, false, false, false)
    }

    pub(crate) fn install_services(root: &Path) -> Value {
        install_parts(root, true, true, false, false)
    }

    pub(crate) fn install_variables(root: &Path) -> Value {
        install_parts(root, true, true, true, false)
    }

    pub(crate) fn install_text(root: &Path) -> Value {
        install_parts(root, true, true, true, true)
    }

    fn install_parts(
        root: &Path,
        identity: bool,
        services: bool,
        variables: bool,
        text: bool,
    ) -> Value {
        let archive_path = root.join("fstec.zip");
        let mut archive = ZipWriter::new(fs::File::create(&archive_path).unwrap());
        archive
            .start_file(
                "AllForFSTEC_2026_11_11_create_sign_part1.xml",
                SimpleFileOptions::default(),
            )
            .unwrap();
        std::io::Write::write_all(&mut archive, RULES.as_bytes()).unwrap();
        archive
            .start_file(
                "AllForFSTEC_2026_11_11_create_sign_part2.xml",
                SimpleFileOptions::default(),
            )
            .unwrap();
        let second = RULES
            .replace("oval:fixture:def:1", "oval:fixture:def:2")
            .replace("10.0.19045.3000", "10.0.19045.2000");
        std::io::Write::write_all(&mut archive, second.as_bytes()).unwrap();
        for (index, rules) in [REGISTRY_RULES, APPX_RULES, NET_RULES, CURRENT_RULES]
            .into_iter()
            .enumerate()
        {
            archive
                .start_file(
                    format!("AllForFSTEC_2026_11_11_create_sign_part{}.xml", index + 3),
                    SimpleFileOptions::default(),
                )
                .unwrap();
            std::io::Write::write_all(&mut archive, rules.as_bytes()).unwrap();
        }
        if identity {
            archive
                .start_file(
                    "AllForFSTEC_2026_11_11_create_sign_part7.xml",
                    SimpleFileOptions::default(),
                )
                .unwrap();
            std::io::Write::write_all(&mut archive, IDENTITY_RULES.as_bytes()).unwrap();
        }
        if services {
            archive
                .start_file(
                    "AllForFSTEC_2026_11_11_create_sign_part8.xml",
                    SimpleFileOptions::default(),
                )
                .unwrap();
            let rules = if variables {
                combined_service_rules(text)
            } else {
                SERVICE_RULES.to_owned()
            };
            std::io::Write::write_all(&mut archive, rules.as_bytes()).unwrap();
        }
        archive.finish().unwrap();
        let checksum = format!("{:x}", Sha256::digest(fs::read(&archive_path).unwrap()));
        let edition =
            crate::oval_fstec::import_archive(&archive_path, root, Some(&checksum), false).unwrap();
        let mut part = edition["parts"][0].clone();
        part["source_sha256"] = edition["sha256"].clone();
        part
    }

    pub(crate) fn snapshot() -> Value {
        json!({
            "host":"example", "os":"Microsoft Windows 10 Pro", "release":"10.0.19045", "build":"19045",
            "revision":2006, "architecture":"64-bit", "role":"workstation",
            "installation_type":"Client", "display_version":"25H2", "edition_id":"Professional", "release_id":"2009",
            "software":[
                {"kind":"file", "name":"ntdll.dll", "version":"10.0.19045.2006", "vendor":"Microsoft",
                    "evidence":[{"source":"files", "reference":"C:\\Windows\\System32\\ntdll.dll"}]},
                {"kind":"application", "name":"Example App", "version":"1.2.3.4", "vendor":"Example", "source":"registry",
                    "reference":"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ExampleApp"},
                {"kind":"application", "name":"Release", "version":"533325", "source":"registry",
                    "reference":"SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full"},
                {"kind":"appx", "name":"Contoso.App", "version":"1.0.0.0", "source":"appx", "reference":"Contoso.App"}
            ],
            "software_coverage":{"files":{"status":"complete"}, "registry":{"status":"complete"}, "appx":{"status":"complete"}},
            "audit":{"sections":{}, "findings":[], "ports":[]}, "warnings":[]
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};

    const DEFINITION: &str = "oval:fixture:def:1";
    const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    fn identity() -> Value {
        json!({"host":"example", "version":"10.0.19045", "ubr":2006, "arch":"x64"})
    }

    fn fixture(kind: &str, path: &str) -> (Vec<u8>, Vec<u8>) {
        let (field, object_fields, expected, datatype, operation) = if kind == "file" {
            (
                "version",
                format!("<w:filepath>{}</w:filepath>", path),
                "10.0.19045.2007",
                "version",
                "less than",
            )
        } else {
            (
                "value",
                format!(
                    "<w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>{}</w:key><w:name>UBR</w:name>",
                    CURRENT_VERSION
                ),
                "3000",
                "int",
                "less than",
            )
        };
        let rules = format!(
            r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows">
          <definitions><definition id="{DEFINITION}" version="1" class="vulnerability"><metadata><title>Targeted</title><reference ref_id="CVE-2099-0001"/></metadata><criteria><criterion test_ref="oval:fixture:tst:1"/></criteria></definition></definitions>
          <tests><w:{kind}_test id="oval:fixture:tst:1" version="1" check="all"><w:object object_ref="oval:fixture:obj:1"/><w:state state_ref="oval:fixture:ste:1"/></w:{kind}_test></tests>
          <objects><w:{kind}_object id="oval:fixture:obj:1" version="1">{object_fields}</w:{kind}_object></objects>
          <states><w:{kind}_state id="oval:fixture:ste:1" version="1"><w:{field} datatype="{datatype}" operation="{operation}">{expected}</w:{field}></w:{kind}_state></states>
        </oval_definitions>"#
        );
        let facts = format!(
            r#"<oval_system_characteristics xmlns="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#windows" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5">
          <generator><c:timestamp>2026-01-01T00:00:00Z</c:timestamp></generator>
          <system_info><os_name>Windows 10</os_name><os_version>10.0.19045</os_version><architecture>x64</architecture><primary_host_name>example.test</primary_host_name><interfaces/></system_info>
          <collected_objects><object id="oval:fixture:obj:1" version="1" flag="not collected"/><object id="oval:fixture:obj:2" version="1" flag="complete"><reference item_ref="2"/></object></collected_objects>
          <system_data><w:registry_item id="2" status="exists"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>{CURRENT_VERSION}</w:key><w:name>UBR</w:name><w:type>reg_dword</w:type><w:windows_view>64_bit</w:windows_view><w:value datatype="int">2006</w:value></w:registry_item></system_data>
        </oval_system_characteristics>"#
        );
        (facts.into_bytes(), rules.into_bytes())
    }

    fn appx_cmdlet_report() -> Value {
        let mut report = super::fixture::snapshot();
        report["software"] = json!([
            {
                "evidence":[{
                    "reference":"Microsoft.Windows.Photos_2026.11090.22001.0_x64__8wekyb3d8bbwe",
                    "registrations":1,
                    "source":"appx"
                }],
                "kind":"appx",
                "name":"Microsoft.Windows.Photos",
                "vendor":"CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
                "version":"2026.11090.22001.0"
            },
            {
                "evidence":[{
                    "reference":"Microsoft.BingWeather_4.54.63057.0_x64__8wekyb3d8bbwe",
                    "registrations":1,
                    "source":"appx"
                }],
                "kind":"appx",
                "name":"Microsoft.BingWeather",
                "vendor":"CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
                "version":"4.54.63057.0"
            }
        ]);
        report
    }

    fn appx_cmdlet_collected(facts: &super::XmlNode) -> &super::XmlNode {
        facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:52234")
            .expect("Appx cmdlet object must be collected")
    }

    #[test]
    fn appx_cmdlet_materializes_real_packages_and_evaluates_record_version_boundaries() {
        let definitions = super::fixture::appx_cmdlet_definitions();
        let facts =
            super::snapshot_facts(&appx_cmdlet_report(), &definitions, "2026-01-01T00:00:00Z")
                .unwrap();
        let collected = appx_cmdlet_collected(&facts);
        assert_eq!(collected.attribute("flag"), "complete");
        assert_eq!(collected.children(super::SC, "reference").count(), 2);

        let items = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "cmdlet_item")
            .collect::<Vec<_>>();
        assert_eq!(items.len(), 2);
        for (item, (name, version)) in items.iter().zip([
            ("Microsoft.Windows.Photos", "2026.11090.22001.0"),
            ("Microsoft.BingWeather", "4.54.63057.0"),
        ]) {
            assert_eq!(item.children.len(), 6);
            assert_eq!(
                item.child(super::WIN_FACTS, "module_name").unwrap().text,
                "Appx"
            );
            assert_eq!(item.child(super::WIN_FACTS, "verb").unwrap().text, "Get");
            assert_eq!(
                item.child(super::WIN_FACTS, "noun").unwrap().text,
                "AppxPackage"
            );
            let parameters = item.child(super::WIN_FACTS, "parameters").unwrap();
            assert_eq!(parameters.attribute("datatype"), "record");
            let allusers = parameters.children(super::SC, "field").collect::<Vec<_>>();
            assert_eq!(allusers.len(), 1);
            assert_eq!(allusers[0].attribute("name"), "allusers");
            assert!(allusers[0].text.is_empty());
            let select = item.child(super::WIN_FACTS, "select").unwrap();
            assert_eq!(select.attribute("datatype"), "record");
            let selected = select.children(super::SC, "field").collect::<Vec<_>>();
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].attribute("name"), "property");
            assert_eq!(selected[0].text, "name,version");

            let values = item.children(super::WIN_FACTS, "value").collect::<Vec<_>>();
            assert_eq!(values.len(), 1);
            assert_eq!(values[0].attribute("datatype"), "record");
            let fields = values[0].children(super::SC, "field").collect::<Vec<_>>();
            assert_eq!(fields.len(), 2);
            assert_eq!(fields[0].attribute("name"), "name");
            assert_eq!(fields[0].text, name);
            assert_eq!(fields[1].attribute("name"), "version");
            assert_eq!(fields[1].attribute("datatype"), "version");
            assert_eq!(fields[1].text, version);
        }

        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        for (suffix, expected) in [
            ("522340", super::Outcome::True),
            ("522341", super::Outcome::True),
            ("522342", super::Outcome::False),
            ("522343", super::Outcome::True),
            ("522344", super::Outcome::False),
        ] {
            assert_eq!(
                engine
                    .test(&format!("oval:ru.altx-soft.win:tst:{suffix}"))
                    .0,
                expected,
                "{suffix}"
            );
        }
    }

    #[test]
    fn appx_cmdlet_includes_framework_rows_in_order_with_distinct_items() {
        let mut report = appx_cmdlet_report();
        report["software"].as_array_mut().unwrap().push(json!({
            "evidence":[{
                "reference":"Microsoft.NET.Native.Framework.2.2_2.2.29512.0_x64__8wekyb3d8bbwe",
                "registrations":1,
                "source":"appx"
            }],
            "kind":"framework",
            "name":"Microsoft.NET.Native.Framework.2.2",
            "vendor":"Microsoft",
            "version":"2.2.29512.0"
        }));
        let definitions = super::fixture::appx_cmdlet_definitions();
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let collected = appx_cmdlet_collected(&facts);
        assert_eq!(collected.attribute("flag"), "complete");
        let items = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "cmdlet_item")
            .collect::<Vec<_>>();
        assert_eq!(items.len(), 3);
        let actual = items
            .iter()
            .map(|item| {
                assert_eq!(item.child(super::WIN_FACTS, "module_name").unwrap().text, "Appx");
                assert_eq!(item.child(super::WIN_FACTS, "verb").unwrap().text, "Get");
                assert_eq!(item.child(super::WIN_FACTS, "noun").unwrap().text, "AppxPackage");
                let fields = item
                    .child(super::WIN_FACTS, "value")
                    .unwrap()
                    .children(super::SC, "field")
                    .collect::<Vec<_>>();
                (fields[0].text.as_str(), fields[1].text.as_str())
            })
            .collect::<Vec<_>>();
        assert_eq!(actual, vec![
            ("Microsoft.Windows.Photos", "2026.11090.22001.0"),
            ("Microsoft.BingWeather", "4.54.63057.0"),
            ("Microsoft.NET.Native.Framework.2.2", "2.2.29512.0"),
        ]);
        let identifiers = items.iter().map(|item| item.attribute("id")).collect::<Vec<_>>();
        assert_eq!(identifiers.iter().copied().collect::<std::collections::BTreeSet<_>>().len(), 3);
        assert_eq!(
            collected.children(super::SC, "reference").map(|reference| reference.attribute("item_ref")).collect::<Vec<_>>(),
            identifiers
        );
    }

    #[test]
    fn appx_cmdlet_accepts_framework_only_inventory() {
        let mut report = appx_cmdlet_report();
        report["software"] = json!([{
            "evidence":[{
                "reference":"Microsoft.NET.Native.Framework.2.2_2.2.29512.0_x64__8wekyb3d8bbwe",
                "registrations":1,
                "source":"appx"
            }],
            "kind":"framework",
            "name":"Microsoft.NET.Native.Framework.2.2",
            "vendor":"Microsoft",
            "version":"2.2.29512.0"
        }]);
        let definitions = super::fixture::appx_cmdlet_definitions();
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let collected = appx_cmdlet_collected(&facts);
        assert_eq!(collected.attribute("flag"), "complete");
        assert_eq!(collected.children(super::SC, "reference").count(), 1);
        let item = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "cmdlet_item")
            .next()
            .unwrap();
        let fields = item
            .child(super::WIN_FACTS, "value")
            .unwrap()
            .children(super::SC, "field")
            .collect::<Vec<_>>();
        assert_eq!(fields[0].text, "Microsoft.NET.Native.Framework.2.2");
        assert_eq!(fields[1].text, "2.2.29512.0");
    }

    #[test]
    fn appx_cmdlet_invalid_framework_row_preserves_valid_items() {
        let mut report = appx_cmdlet_report();
        report["software"].as_array_mut().unwrap().extend([
            json!({
                "kind":"framework",
                "name":"Microsoft.NET.Native.Framework.2.2",
                "version":"2.2.29512.0"
            }),
            json!({
                "kind":"framework",
                "name":"Microsoft.Corrupted.Framework",
                "version":"not-an-oval-version"
            }),
        ]);
        let definitions = super::fixture::appx_cmdlet_definitions();
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let collected = appx_cmdlet_collected(&facts);
        let items = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "cmdlet_item")
            .collect::<Vec<_>>();
        assert_eq!(items.len(), 3);
        assert_eq!(collected.attribute("flag"), "incomplete");
        assert_eq!(collected.children(super::SC, "reference").count(), 3);
        // For "at least one", a matching record is decisive even when a
        // different row is unusable. A non-match still cannot prove absence.
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(engine.test("oval:ru.altx-soft.win:tst:522342").0, super::Outcome::Unknown);
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:522340").0,
            super::Outcome::True
        );
    }

    #[test]
    fn scalar_appx_observation_keeps_missing_and_conflicting_versions_unresolved() {
        let observe = |rows: Value, complete: bool| {
            super::snapshot_appx_observation(&json!({"software":rows}), 7, "Sample.App", complete)
        };
        let present = json!({"name":"Sample.App", "kind":"appx", "version":"1.2.0"});
        let copy = json!({"name":"sample.app", "kind":"framework", "version":"1.2.0"});
        let other = json!({"name":"Other", "kind":"appx", "version":"7.0"});
        for complete in [true, false] {
            for value in [Value::Null, json!(""), json!("   "), json!("2.0.0")] {
                let ambiguous = json!({"name":"sample.app", "kind":"framework", "version":value});
                for rows in [json!([ambiguous, present]), json!([present, ambiguous])] {
                    assert_eq!(observe(rows, complete), json!({"id":7, "status":"unavailable"}));
                }
                if value != "2.0.0" {
                    assert_eq!(observe(json!([ambiguous]), complete)["status"], "unavailable");
                }
            }
            assert_eq!(
                observe(json!([other, copy, present]), complete),
                json!({"id":7, "status":"complete", "value":"1.2.0"})
            );
            assert_eq!(
                observe(json!([other]), complete)["status"],
                if complete { "absent" } else { "unavailable" }
            );
        }
    }

    #[test]
    fn appx_cmdlet_coverage_never_turns_partial_inventory_into_absence() {
        let definitions = super::fixture::appx_cmdlet_definitions();
        for status in ["partial", "unavailable"] {
            let mut report = appx_cmdlet_report();
            report["software_coverage"]["appx"]["status"] = json!(status);
            let facts =
                super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
            let collected = appx_cmdlet_collected(&facts);
            assert_eq!(collected.attribute("flag"), "incomplete", "{status}");
            assert_eq!(collected.children(super::SC, "reference").count(), 2);
            let engine = super::Evaluation::new(&definitions, &facts).unwrap();
            assert_eq!(
                engine.test("oval:ru.altx-soft.win:tst:522340").0,
                super::Outcome::True,
                "{status}"
            );

            assert_eq!(
                engine.test("oval:ru.altx-soft.win:tst:522342").0,
                super::Outcome::Unknown,
                "{status}: a non-matching subset must not establish absence"
            );
            report["software"] = json!([]);
            let facts =
                super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
            let collected = appx_cmdlet_collected(&facts);
            assert_eq!(collected.attribute("flag"), "incomplete", "{status}");
            assert_eq!(collected.children(super::SC, "reference").count(), 0);
            let engine = super::Evaluation::new(&definitions, &facts).unwrap();
            assert_eq!(
                engine.test("oval:ru.altx-soft.win:tst:522340").0,
                super::Outcome::Unknown,
                "{status}"
            );
        }

        let mut report = appx_cmdlet_report();
        report["software"] = json!([]);
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(
            appx_cmdlet_collected(&facts).attribute("flag"),
            "does not exist"
        );
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:522340").0,
            super::Outcome::False
        );
    }

    #[test]
    fn appx_cmdlet_not_applicable_is_absence_not_incomplete_collection() {
        let mut report = appx_cmdlet_report();
        report["software"] = json!([]);
        report["software_coverage"]["appx"]["status"] = json!("not_applicable");
        let definitions = super::fixture::appx_cmdlet_definitions();
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let collected = appx_cmdlet_collected(&facts);

        assert_eq!(collected.attribute("flag"), "does not exist");
        assert_eq!(collected.children(super::SC, "reference").count(), 0);
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:522340").0,
            super::Outcome::False
        );
    }

    #[test]
    fn appx_cmdlet_materializer_is_pinned_to_the_get_appx_package_shape() {
        let mut definitions = super::fixture::appx_cmdlet_definitions();
        let object = definitions
            .child_mut(super::DEF, "objects")
            .unwrap()
            .children
            .iter_mut()
            .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:52234")
            .unwrap();
        object.child_mut(super::WIN_DEF, "noun").unwrap().text = "AppxPackageOther".into();
        let facts =
            super::snapshot_facts(&appx_cmdlet_report(), &definitions, "2026-01-01T00:00:00Z")
                .unwrap();
        assert!(
            facts
                .child(super::SC, "collected_objects")
                .unwrap()
                .children(super::SC, "object")
                .all(|object| object.attribute("id") != "oval:ru.altx-soft.win:obj:52234")
        );
    }

    #[test]
    fn variable_unique_evaluates_nested_framework_concat_components() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects><w:registry_object id="oval:ru.altx-soft.win:obj:48667" version="11"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>SystemRoot</w:name></w:registry_object></objects>
              <states/>
              <variables><local_variable id="oval:ru.altx-soft.win:var:3462" version="25" datatype="string"><unique>
                <concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48667"/><literal_component>\Microsoft.NET\Framework\v4.0.30319</literal_component></concat>
                <concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48667"/><literal_component>\Microsoft.NET\Framework64\v4.0.30319</literal_component></concat>
              </unique></local_variable></variables><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "nested unique concat",
        )
        .unwrap();
        let observations = BTreeMap::from([(
            "oval:ru.altx-soft.win:obj:48667".to_string(),
            (
                json!({"kind":"registry"}),
                json!({"status":"complete", "value":r"C:\Windows"}),
            ),
        )]);

        assert_eq!(
            super::snapshot_variable_values(
                &definitions,
                "oval:ru.altx-soft.win:var:3462",
                &observations,
                &BTreeMap::new(),
                &mut Vec::new(),
                &mut 256,
            ),
            Some(vec![
                r"C:\Windows\Microsoft.NET\Framework\v4.0.30319".to_string(),
                r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319".to_string(),
            ])
        );
    }

    #[test]
    fn variable_concat_escapes_systemroot_inside_driverstore_regex() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects><w:registry_object id="oval:ru.altx-soft.win:obj:48667" version="11"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>SystemRoot</w:name></w:registry_object></objects>
              <states/>
              <variables><local_variable id="oval:ru.altx-soft.win:var:66" version="3" datatype="string"><concat>
                <literal_component>^</literal_component>
                <escape_regex><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48667"/></escape_regex>
                <literal_component>\\System32\\DriverStore\\FileRepository\\.*$</literal_component>
              </concat></local_variable></variables><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "escaped concat",
        )
        .unwrap();
        let observations = BTreeMap::from([(
            "oval:ru.altx-soft.win:obj:48667".to_string(),
            (
                json!({"kind":"registry"}),
                json!({"status":"complete", "value":r"C:\Windows"}),
            ),
        )]);

        assert_eq!(
            super::snapshot_variable_values(
                &definitions,
                "oval:ru.altx-soft.win:var:66",
                &observations,
                &BTreeMap::new(),
                &mut Vec::new(),
                &mut 256,
            ),
            Some(vec![r"^C:\\Windows\\System32\\DriverStore\\FileRepository\\.*$".to_string()])
        );
    }

    #[test]
    fn registry_snapshot_separates_key_default_and_named_values() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                    xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows"
                    xmlns:s="http://www.w3.org/2001/XMLSchema-instance"
                    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
              <definitions/><tests/><objects>
                <w:registry_object id="oval:fixture:obj:1" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Example</w:key><w:name xsi:nil="true"/></w:registry_object>
                <w:registry_object id="oval:fixture:obj:2" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Example</w:key><w:name/></w:registry_object>
                <w:registry_object id="oval:fixture:obj:3" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Example</w:key><w:name>Label</w:name></w:registry_object>
                <w:registry_object id="oval:fixture:obj:4" version="1"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Example</w:key><w:name s:nil="1"/></w:registry_object>
                <w:registry_object id="oval:fixture:obj:5" version="1"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Example</w:key><w:name s:nil="false"/></w:registry_object>
                <w:registry_object id="oval:fixture:obj:6" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Example</w:key><w:name xsi:nil="true">Label</w:name></w:registry_object>
                <w:registry_object id="oval:fixture:obj:7" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Example</w:key><w:name/><w:name/></w:registry_object>
                <w:registry_object id="oval:fixture:obj:8" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Example</w:key><w:name operation="pattern match"/></w:registry_object>
              </objects><states/><variables/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "registry key and default value",
        ).unwrap();
        let mut report = super::fixture::snapshot();
        report["platform"] = json!("windows");
        report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Example": [
                {"status":"complete", "windows_view":"64_bit"},
                {"status":"absent", "windows_view":"32_bit"}],
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Example!": [
                {"status":"complete","type":"reg_sz","value":"", "windows_view":"64_bit"},
                {"status":"absent", "windows_view":"32_bit"}],
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Example!Label": [
                {"status":"complete","type":"reg_sz","value":"title","windows_view":"64_bit"}],
        });
        let mut report = crate::inventory::windows_report(&report).unwrap();
        let snapshot = |report: &serde_json::Value| {
            super::snapshot_facts(report, &definitions, "2026-01-01T00:00:00Z").unwrap()
        };
        let facts = snapshot(&report);
        let records = facts.child(super::SC, "collected_objects").unwrap();
        let get = |id: &str| records.children(super::SC, "object")
            .find(|row| row.attribute("id") == id);
        for (id, name, value) in [
            ("oval:fixture:obj:1", None, None),
            ("oval:fixture:obj:2", Some(""), Some("")),
            ("oval:fixture:obj:3", Some("Label"), Some("title")),
        ] {
            let record = get(id).unwrap_or_else(|| panic!("missing {id}"));
            assert_eq!(record.attribute("flag"), "complete");
            let item_id = record.child(super::SC, "reference").unwrap().attribute("item_ref");
            let item = facts.child(super::SC, "system_data").unwrap()
                .children(super::WIN_FACTS, "registry_item")
                .find(|row| row.attribute("id") == item_id).unwrap();
            assert_eq!(item.children(super::WIN_FACTS, "windows_view").count(), 1);
            assert_eq!(item.child(super::WIN_FACTS, "name").map(|x| x.text.as_str()), name);
            assert_eq!(item.child(super::WIN_FACTS, "value").map(|x| x.text.as_str()), value);
        }
        for id in ["oval:fixture:obj:4", "oval:fixture:obj:5"] {
            assert_eq!(get(id).unwrap().attribute("flag"), "does not exist");
        }
        for id in ["oval:fixture:obj:6", "oval:fixture:obj:7", "oval:fixture:obj:8"] {
            assert!(get(id).is_none());
        }
        // A key from a legacy snapshot is not evidence for its unnamed value.
        report["registry_facts"].as_object_mut().unwrap()
            .remove(r"HKEY_LOCAL_MACHINE\SOFTWARE\Example!");
        let facts = snapshot(&report);
        assert!(!facts.child(super::SC, "collected_objects").unwrap().children(super::SC, "object")
            .any(|r| r.attribute("id") == "oval:fixture:obj:2"));
    }

    #[test]
    fn registry_snapshot_uses_native_view_on_32_bit_windows() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                    xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows">
              <objects>
                <w:registry_object id="oval:fixture:obj:41" version="1"><w:behaviors windows_view="64_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Example</w:key><w:name>Label</w:name></w:registry_object>
                <w:registry_object id="oval:fixture:obj:42" version="1"><w:behaviors windows_view="other"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Example</w:key><w:name>Label</w:name></w:registry_object>
              </objects>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "windows view on x86",
        ).unwrap();
        let mut report = super::fixture::snapshot();
        report["architecture"] = json!("x86");
        report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Example!Label": [
                {"status":"complete","type":"reg_sz","value":"native","windows_view":"32_bit"},
                {"status":"complete","type":"reg_sz","value":"other","windows_view":"64_bit"}],
        });
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let items = facts.child(super::SC, "system_data").unwrap()
            .children(super::WIN_FACTS, "registry_item")
            .filter(|row| row.child(super::WIN_FACTS, "name").is_some_and(|n| n.text == "Label"))
            .collect::<Vec<_>>();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].child(super::WIN_FACTS, "value").unwrap().text, "native");
        assert_eq!(items[0].child(super::WIN_FACTS, "windows_view").unwrap().text, "32_bit");
    }

    // Exercise the production materialization path separately from replay of
    // System Characteristics. This process never receives ScanOVAL outcomes.
    /// Exercise the production importer and count object coverage only.
    /// No definitions, OVAL tests, saved outcomes or reference facts are evaluated.
    #[test]
    fn native_snapshot_quality() {
        use std::{collections::BTreeMap, fs, io::{Read, Write}, path::PathBuf};

        fn project(report: &Value, rules: &[u8]) -> Value {
            let mut objects = super::oval::document(
                rules, super::oval::MAX_DEFINITIONS_FILE, "definitions",
            ).unwrap();
            assert!(objects.is(super::DEF, "oval_definitions"));
            objects.children.retain(|node| {
                node.is(super::DEF, "objects") || node.is(super::DEF, "variables")
                    || node.is(super::DEF, "states")
            });
            assert!(objects.child(super::DEF, "objects").is_some());
            let measured = |input: &Value| {
                let stamp = super::collection_timestamp(input).unwrap();
                let facts = super::snapshot_facts(input, &objects, stamp).unwrap();
                let mut coverage = super::oval_evaluator::coverage(&objects, &facts);
                coverage.as_object_mut().unwrap().remove("examples");
                coverage
            };
            let mut baseline = report.clone();
            baseline.as_object_mut().unwrap().remove("registry_facts");
            json!({
                "profile_sha256":super::sha256(rules),
                "with_registry":measured(report),
                "without_registry":measured(&baseline),
            })
        }

        let (_, rules) = fixture("registry", "");
        let mut example = super::fixture::snapshot();
        example["facts_captured_at"] = json!("2026-01-01T00:00:00Z");
        let control = project(&example, &rules);
        assert_eq!(control["with_registry"]["available"], 1);
        assert_eq!(control["with_registry"], control["without_registry"]);
        assert!(!control.to_string().contains("example"));

        let Some(folder) = std::env::var_os("AUDITLEDGER_QA_INVENTORY_DIR") else { return };
        let root = PathBuf::from(folder);
        assert!(root.is_absolute());
        let read = |name: &str, limit: usize| {
            let mut data = Vec::new();
            fs::File::open(root.join(name)).unwrap().take(limit as u64 + 1)
                .read_to_end(&mut data).unwrap();
            assert!(!data.is_empty() && data.len() <= limit);
            data
        };
        let raw = read("snapshot.json", 128 * 1024 * 1024);
        let source: Value = serde_json::from_slice(&raw).unwrap();
        assert!(source["format"] == "auditledger-windows-offline/1");
        assert!(source["file_walk_only"] != true);
        let input = &source["inventory"]["registry_facts"];
        assert!(input.as_object().is_some_and(|map| !map.is_empty()));
        let report = crate::windows_snapshots::parse(&raw, "", None, None, None).unwrap();
        // Avoid printing sensitive values in assertion failures.
        assert!(input == &report["registry_facts"], "registry observations changed on import");
        let original = chrono::DateTime::parse_from_rfc3339(source["captured_at"].as_str().unwrap()).unwrap();
        let recorded = chrono::DateTime::parse_from_rfc3339(super::collection_timestamp(&report).unwrap()).unwrap();
        assert!(original == recorded, "collector timestamp changed on import");
        let file_source = &source["sections"]["system_files"];
        let mut system_files = json!({});
        if matches!(file_source["status"].as_str(), Some("collected" | "partial")) {
            let mut direct = &file_source["value"];
            if direct.get("files").is_none() && direct.get("folders").is_none() {
                direct = &direct["value"];
            }
            let value = &report["audit"]["sections"]["system_files"]["value"];
            assert!(direct == value, "system file sample changed on import");
            for key in ["files", "folders"] {
                system_files[key] = json!(value[key].as_array().unwrap().len());
            }
        }
        let mut sections = BTreeMap::<&str, usize>::new();
        for section in report["audit"]["sections"].as_object().unwrap().values() {
            let state = match section["status"].as_str() {
                Some(s @ ("collected" | "partial" | "not_applicable" | "unavailable")) => s,
                _ => "other",
            };
            *sections.entry(state).or_default() += 1;
        }
        let mut profiles = Vec::new();
        for index in 0..8 {
            let name = format!("profile-{index}.xml");
            if !root.join(&name).is_file() { break }
            let profile = read(&name, super::oval::MAX_DEFINITIONS_FILE);
            profiles.push(project(&report, &profile));
        }
        let summary = json!({
            "snapshot_sha256":super::sha256(&raw),
            "registry_records":input.as_object().unwrap().len(),
            "registry_views":super::RecordedRegistry::new(&report).summary(),
            "audit_sections":sections,
            "system_files":system_files,
            "audit_incomplete":report["warnings"].as_array().unwrap().iter()
                .any(|warning| warning == "windows_audit_incomplete"),
            "profiles":profiles,
        });
        let mut output = std::io::BufWriter::new(fs::File::create_new(root.join("quality.json")).unwrap());
        serde_json::to_writer(&mut output, &summary).unwrap();
        output.flush().unwrap();
    }

    #[test]
    fn native_snapshot_replay() {
        fn replay(report: &Value, rules: &[u8]) -> Value {
            assert!(report.get("windows_oval").is_none(), "previous results in replay input");
            let definitions = super::oval::document(
                rules, super::oval::MAX_DEFINITIONS_FILE, "definitions"
            ).unwrap();
            let timestamp = super::collection_timestamp(report).unwrap_or("1970-01-01T00:00:00Z");
            let facts = super::snapshot_facts(report, &definitions, timestamp).unwrap();
            // Keep the normal 32-row evidence budget in user-facing reports.
            // The offline verifier needs the full index of already evaluated tests.
            let adapted = super::weblogic_materializer::adapted_documents(&definitions, &facts);
            let (defs, input) = adapted.as_ref().map(|(d, f)| (d, f)).unwrap_or((&definitions, &facts));
            let engine = super::Evaluation::new(defs, input).unwrap();
            let (xml, _) = super::oval_evaluator::recorded_results_for(
                &engine, "AuditLedger Windows OVAL", None,
            ).unwrap();
            let trace = engine.tested_outcomes();
            let mut flags = Vec::new();
            if let Some(collected) = input.child(super::SC, "collected_objects") {
                for row in collected.children(super::SC, "object") {
                    flags.push([row.attribute("id"), row.attribute("version"), row.attribute("flag")]);
                }
            }
            let current = super::oval::parse(&xml, Some(rules)).unwrap();
            let coverage = super::oval_evaluator::coverage(&definitions, &facts);
            let mut rows = Vec::new();
            for group in ["results", "policy_results"] {
                for row in current[group].as_array().unwrap() {
                    rows.push(json!([row["id"], row["version"], row["instance"], row["result"]]));
                }
            }
            json!({
                "rules_sha256":super::sha256(rules),
                "definitions":rows,
                "trace":trace, "object_flags":flags,
                "coverage":{"available":coverage["available"],"incomplete":coverage["incomplete"],
                            "missing":coverage["missing"],"diagnostics":coverage["diagnostics"]},
                "registry_views":super::RecordedRegistry::new(report).summary(),
            })
        }
        let (_, rules) = fixture("registry", "");
        let mut sample = super::fixture::snapshot();
        let observed = replay(&sample, &rules);
        assert_eq!(observed["definitions"][0], json!([DEFINITION, "1", "1", "true"]));
        assert!(!observed.to_string().contains("example"));
        let trace = observed["trace"].as_object().unwrap();
        assert_eq!(trace.len(), 1);
        assert_eq!(trace.values().next().unwrap()[0], "true");
        sample["revision"] = json!(4000);
        assert_eq!(replay(&sample, &rules)["definitions"][0][3], "false");

        if let Some(folder) = std::env::var_os("AUDITLEDGER_QA_SNAPSHOT_REPLAY_DIR") {
            use std::{fs, io::{Read, Write}, path::PathBuf};
            let root = PathBuf::from(folder);
            assert!(root.is_absolute());
            let load = |name: &str, limit: usize| {
                let mut bytes = Vec::new();
                fs::File::open(root.join(name)).unwrap().take(limit as u64 + 1)
                    .read_to_end(&mut bytes).unwrap();
                assert!(bytes.len() <= limit);
                bytes
            };
            let rules = load("definitions.xml", super::oval::MAX_DEFINITIONS_FILE);
            let data = load("inventory.json", 128 * 1024 * 1024);
            let inventory: Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(inventory["platform"], "windows");
            let mut report = replay(&inventory, &rules);
            report["inventory_sha256"] = json!(super::sha256(&data));
            let mut output = std::io::BufWriter::new(fs::File::create_new(root.join("native.json")).unwrap());
            serde_json::to_writer(&mut output, &report).unwrap();
            output.flush().unwrap();
        }
    }

    #[test]
    fn multipart_results_keep_original_instances_and_profiles() {
        let mut used = std::collections::BTreeSet::new();
        for (part, input, display) in [
            ("part-a", "1", "1"), ("part-b", "1", "2"), ("part-a", "7", "7"),
            ("part-b", "7", "3"),
        ] {
            let mut row = json!({"id":"oval:demo:def:1", "version":"3", "instance":input});
            let id = super::record_result_origin(&mut row, part, &mut used).unwrap();
            assert_eq!(id, "oval:demo:def:1");
            assert_eq!(row["source_profile"], part);
            assert_eq!(row["source_instance"], input);
            assert_eq!(row["instance"], display);
        }
        assert_eq!(used.len(), 4);
    }

    #[test]
    fn registry_aliases_agree_per_view_or_remain_unavailable() {
        let lookup = |report: &Value, view| {
            super::recorded_registry_observation(&super::RecordedRegistry::new(report), 9, r"SOFTWARE\Sample", Some("Path"), view)
                .expect("recorded alias")
        };
        let mut report = json!({"registry_facts":{
            r"HKEY_LOCAL_MACHINE\software\sample!path":[
                {"windows_view":"32_bit","status":"complete","type":"reg_sz","value":"Folder"},
                {"windows_view":"64_bit","status":"absent"}
            ]
        }});
        assert_eq!(lookup(&report, "32_bit")["value"], "Folder");
        assert_eq!(lookup(&report, "64_bit")["status"], "absent");
        let alias = r"HKEY_LOCAL_MACHINE\SOFTWARE\Sample!Path";
        report["registry_facts"][alias] = json!([
            {"windows_view":"32_bit","status":"complete","type":"reg_sz","value":"Folder"}
        ]);
        assert_eq!(lookup(&report, "32_bit")["value"], "Folder");
        report["registry_facts"][alias][0]["value"] = json!("FOLDER");
        assert_eq!(lookup(&report, "32_bit")["status"], "unavailable");
        report["registry_facts"][alias][0] = json!({"windows_view":"32_bit","status":"absent"});
        assert_eq!(lookup(&report, "32_bit")["status"], "unavailable");
        assert_eq!(lookup(&report, "64_bit")["status"], "absent");
        let summary = super::RecordedRegistry::new(&report).summary();
        assert_eq!(summary, json!([
            {"windows_view":"64_bit","present":0,"absent":1,"unavailable":0},
            {"windows_view":"32_bit","present":0,"absent":0,"unavailable":1},
        ]));
        assert!(super::recorded_registry_observation(
            &super::RecordedRegistry::new(&report), 0, r"SOFTWARE\Sample", None, "32_bit"
        ).is_none());
    }

    #[test]
    fn literal_registry_key_and_name_use_recorded_native_value_and_view() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects><w:registry_object id="oval:ru.altx-soft.win:obj:28257" version="2"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\PHP</w:key><w:name>Version</w:name></w:registry_object></objects>
              <states/><variables/><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "literal registry native evidence",
        )
        .unwrap();
        let mut report = super::fixture::snapshot();
        report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\PHP!Version": [
                {"status":"complete", "type":"reg_sz", "value":"8.4.27", "windows_view":"32_bit"}
            ]
        });

        report["platform"] = json!("windows");
        let report = crate::inventory::windows_report(&report).unwrap();
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let record = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .into_iter()
            .find(|record| record.attribute("id") == "oval:ru.altx-soft.win:obj:28257")
            .expect("literal registry object must be collected from native evidence");
        assert_eq!(record.attribute("flag"), "complete");
        let item = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "registry_item")
            .into_iter()
            .find(|item| item.child(super::WIN_FACTS, "key").is_some_and(|key| key.text == r"SOFTWARE\PHP"))
            .expect("literal registry native value");
        assert_eq!(item.child(super::WIN_FACTS, "name").unwrap().text, "Version");
        assert_eq!(item.child(super::WIN_FACTS, "type").unwrap().text, "reg_sz");
        assert_eq!(item.child(super::WIN_FACTS, "value").unwrap().text, "8.4.27");
        assert_eq!(item.child(super::WIN_FACTS, "windows_view").unwrap().text, "32_bit");
    }

    #[test]
    fn literal_registry_absence_requires_recorded_native_absence() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects><w:registry_object id="oval:ru.altx-soft.win:obj:28257" version="2"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\PHP</w:key><w:name>Version</w:name></w:registry_object></objects>
              <states/><variables/><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "literal registry absence evidence",
        )
        .unwrap();
        let object_flag = |facts: &super::XmlNode| {
            facts
                .child(super::SC, "collected_objects")
                .unwrap()
                .children(super::SC, "object")
                .into_iter()
                .find(|record| record.attribute("id") == "oval:ru.altx-soft.win:obj:28257")
                .map(|record| record.attribute("flag").to_owned())
        };
        let mut absent_report = super::fixture::snapshot();
        absent_report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\PHP!Version": [
                {"status":"absent", "windows_view":"32_bit"}
            ]
        });
        let absent = super::snapshot_facts(&absent_report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(object_flag(&absent).as_deref(), Some("does not exist"));

        let missing_report = super::fixture::snapshot();
        let missing = super::snapshot_facts(&missing_report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert!(object_flag(&missing).is_none(), "missing native fact must not become absent");
    }

    fn recorded_file_outcome(report: &Value, field: Option<&str>) -> super::Outcome {
        let (_, xml) = fixture("file", r"C:\Windows\System32\example.dll");
        let rules = String::from_utf8(xml).unwrap();
        let rules = if let Some(name) = field {
            rules.replace("w:version", &format!("w:{name}"))
        } else {
            rules.replace(r#"<w:state state_ref="oval:fixture:ste:1"/>"#, "")
        };
        let definitions = super::oval::document(
            rules.as_bytes(), super::oval::MAX_DEFINITIONS_FILE, "file metadata",
        ).unwrap();
        let facts = super::snapshot_facts(report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        engine.test("oval:fixture:tst:1").0
    }

    fn file_row(version: &str, product: &str) -> Value {
        json!({
            "kind":"file", "name":"Example", "version":version,
            "evidence":[{"source":"files", "reference":r"C:\Windows\System32\example.dll",
                         "product_version":product}]
        })
    }

    #[test]
    fn saved_path_without_version_proves_presence_only() {
        use super::Outcome::{False, True, Unknown};
        let mut report = super::fixture::snapshot();
        report["software_coverage"] = json!({"files":{"status":"complete"}});
        report["software"] = json!([]);
        assert_eq!(recorded_file_outcome(&report, None), False);
        report["software_coverage"]["files"]["status"] = json!("partial");
        assert_eq!(recorded_file_outcome(&report, None), Unknown);
        for status in ["complete", "partial"] {
            report["software_coverage"]["files"]["status"] = json!(status);
            for (version, product, wanted_file, wanted_product) in [
                ("", "", Unknown, Unknown),
                ("", "1.0", Unknown, True),
                ("1.2 descriptive edition", "1.0", Unknown, True),
                ("1.2 built by: EXAMPLE", "9.0", Unknown, True),
                ("1.2 built by: EXAMPLE", "1.2", True, True),
                ("10.0.19045.2008", "1.0", False, True),
                ("0", "", True, Unknown),
            ] {
                report["software"] = json!([file_row(version, product)]);
                assert_eq!(recorded_file_outcome(&report, None), True, "{version} {status}");
                assert_eq!(recorded_file_outcome(&report, Some("version")), wanted_file, "{version}");
                assert_eq!(recorded_file_outcome(&report, Some("product_version")), wanted_product);
            }
        }
    }

    #[test]
    fn conflicting_file_metadata_is_unresolved_per_field_and_order_independent() {
        use super::Outcome::{True, Unknown};
        let mut report = super::fixture::snapshot();
        report["software_coverage"] = json!({"files":{"status":"complete"}});
        for (v, p, file_result, product_result) in [
            ("1", "2", True, True),
            ("2", "2", Unknown, True),
            ("1", "3", True, Unknown),
            ("", "3", Unknown, Unknown),
        ] {
            let a = file_row("1", "2");
            let mut b = file_row(v, p);
            b["evidence"][0]["reference"] = json!(r"c:\WINDOWS\system32\EXAMPLE.dll");
            for rows in [json!([a, b, a]), json!([b, a, a])] {
                report["software"] = rows;
                assert_eq!(recorded_file_outcome(&report, None), True);
                assert_eq!(recorded_file_outcome(&report, Some("version")), file_result);
                assert_eq!(recorded_file_outcome(&report, Some("product_version")), product_result);
                let files = super::RecordedFiles::new(&report);
                let matches = super::snapshot_file_pattern_observations(
                    &files, r"C:\Windows\System32", r"(?i)^example\.dll$", false, true, 0,
                );
                assert_eq!(matches.len(), 1);
                assert_eq!(matches[0].1, files.observation(0, r"C:\Windows\System32\example.dll"));
            }
        }
    }

    #[test]
    fn collector_without_a_value_does_not_prove_file_presence() {
        let (xml, _) = fixture("file", r"C:\Windows\System32\example.dll");
        let mut facts = super::oval::document(
            &xml, super::oval::MAX_DEFINITIONS_FILE, "file metadata",
        ).unwrap();
        let plan = [json!({
            "kind":"file", "id":0, "object":"oval:fixture:obj:1", "version":"1",
            "path":r"C:\Windows\System32\example.dll", "view":"64_bit"
        })];
        let evidence = super::merge_facts(
            &mut facts, &plan, &json!([{"id":0,"status":"complete","product_version":"2"}]),
            super::FactSource::Collector,
        ).unwrap();
        assert_eq!(evidence[0]["status"], "unavailable");
    }

    #[test]
    fn variable_path_literal_filename_preserves_each_resolved_file_instance() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects>
                <w:file_object id="oval:ru.altx-soft.win:obj:21117" version="2"><w:path var_ref="oval:ru.altx-soft.win:var:23048" var_check="at least one"/><w:filename>7z.exe</w:filename></w:file_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:50176" version="1"><set xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><object_reference>oval:ru.altx-soft.win:obj:50178</object_reference><object_reference>oval:ru.altx-soft.win:obj:50177</object_reference></set></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:50178" version="1"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\7-Zip</w:key><w:name>Path</w:name></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:50177" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\7-Zip</w:key><w:name>Path</w:name></w:registry_object>
              </objects><states/>
              <variables><local_variable id="oval:ru.altx-soft.win:var:23048" version="3" datatype="string"><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:50176"/></local_variable></variables><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "variable path literal filename evidence",
        )
        .unwrap();
        let mut report = super::fixture::snapshot();
        report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\7-Zip!Path": [
                {"status":"complete", "type":"reg_sz", "value":r"C:\Program Files\7-Zip", "windows_view":"64_bit"},
                {"status":"complete", "type":"reg_sz", "value":r"C:\Program Files (x86)\7-Zip", "windows_view":"32_bit"}
            ]
        });
        report["software"] = json!([
            {"kind":"file", "name":"7z", "version":"25.1.0.0", "evidence":[{"source":"files", "reference":r"C:\Program Files\7-Zip\7z.exe", "product_version":"25.1.0.0"}]},
            {"kind":"file", "name":"7z", "version":"25.1.0.0", "evidence":[{"source":"files", "reference":r"C:\Program Files (x86)\7-Zip\7z.exe", "product_version":"25.1.0.0"}]}
        ]);

        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let records = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .into_iter()
            .filter(|record| record.attribute("id") == "oval:ru.altx-soft.win:obj:21117")
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        for (index, record) in records.iter().enumerate() {
            assert_eq!(record.attribute("flag"), "complete");
            assert_eq!(record.attribute("variable_instance"), (index + 1).to_string());
            let binding = record.children(super::SC, "variable_value").next().unwrap();
            assert_eq!(binding.attribute("variable_id"), "oval:ru.altx-soft.win:var:23048");
            let reference = record.children(super::SC, "reference").next().unwrap().attribute("item_ref");
            let item = facts
                .child(super::SC, "system_data")
                .unwrap()
                .children(super::WIN_FACTS, "file_item")
                .into_iter()
                .find(|item| item.attribute("id") == reference)
                .unwrap();
            let expected = format!(r"{}\7z.exe", binding.text.trim_end_matches('\\'));
            assert_eq!(item.child(super::WIN_FACTS, "filepath").unwrap().text, expected);
            assert_eq!(item.child(super::WIN_FACTS, "version").unwrap().text, "25.1.0.0");
        }
    }

    #[test]
    fn variable_filepath_uses_complete_values_from_multi_instance_registry_object() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects>
                <w:file_object id="oval:ru.altx-soft.win:obj:28302" version="1"><w:filepath var_ref="oval:ru.altx-soft.win:var:28017" var_check="at least one"/></w:file_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:28303" version="1"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key var_ref="oval:ru.altx-soft.win:var:28018" var_check="at least one"/><w:name>DisplayIcon</w:name></w:registry_object>
              </objects><states/>
              <variables>
                <constant_variable id="oval:ru.altx-soft.win:var:28018" version="1" datatype="string"><value>SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\winscp3_is1</value><value>SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\winscp2_is1</value></constant_variable>
                <local_variable id="oval:ru.altx-soft.win:var:28017" version="1" datatype="string"><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:28303"/></local_variable>
              </variables><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "variable filepath evidence",
        )
        .unwrap();
        let mut report = super::fixture::snapshot();
        report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\winscp3_is1!DisplayIcon": [
                {"status":"complete", "type":"reg_sz", "value":r"C:\Program Files (x86)\WinSCP\WinSCP.exe", "windows_view":"32_bit"}
            ],
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\winscp2_is1!DisplayIcon": [
                {"status":"absent", "windows_view":"32_bit"}
            ]
        });
        report["software"] = json!([
            {"kind":"file", "name":"WinSCP", "version":"6.3.5.0", "evidence":[{"source":"files", "reference":r"C:\Program Files (x86)\WinSCP\WinSCP.exe", "product_version":"6.3.5.0"}]}
        ]);

        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let registry_records = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .into_iter()
            .filter(|record| record.attribute("id") == "oval:ru.altx-soft.win:obj:28303")
            .collect::<Vec<_>>();
        assert_eq!(registry_records.len(), 2);
        let record = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .into_iter()
            .find(|record| record.attribute("id") == "oval:ru.altx-soft.win:obj:28302")
            .expect("variable filepath object");
        assert_eq!(record.attribute("flag"), "complete");
        assert_eq!(record.attribute("variable_instance"), "1");
        let reference = record.children(super::SC, "reference").next().unwrap().attribute("item_ref");
        let item = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "file_item")
            .into_iter()
            .find(|item| item.attribute("id") == reference)
            .unwrap();
        assert_eq!(item.child(super::WIN_FACTS, "filepath").unwrap().text, r"C:\Program Files (x86)\WinSCP\WinSCP.exe");
        assert_eq!(item.child(super::WIN_FACTS, "version").unwrap().text, "6.3.5.0");
    }

    #[test]
    fn variable_path_filename_pattern_keeps_native_and_wow64_matches_separate() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects>
                <w:file_object id="oval:ru.altx-soft.win:obj:43260" version="1"><w:path var_ref="oval:ru.altx-soft.win:var:2115" var_check="at least one"/><w:filename operation="pattern match">^NAVENG(32|64)\.DLL$</w:filename></w:file_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:43257" version="1"><set xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><object_reference>oval:ru.altx-soft.win:obj:43258</object_reference><object_reference>oval:ru.altx-soft.win:obj:43259</object_reference></set></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:43258" version="1"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Symantec\Symantec Endpoint Protection\CurrentVersion\Content</w:key><w:name>VirusDefs</w:name></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:43259" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Symantec\Symantec Endpoint Protection\CurrentVersion\Content</w:key><w:name>VirusDefs</w:name></w:registry_object>
              </objects><states/>
              <variables><local_variable id="oval:ru.altx-soft.win:var:2115" version="1" datatype="string"><unique><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:43257"/></unique></local_variable></variables><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "variable filename pattern evidence",
        )
        .unwrap();
        let mut report = super::fixture::snapshot();
        report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Symantec\Symantec Endpoint Protection\CurrentVersion\Content!VirusDefs": [
                {"status":"complete", "type":"reg_sz", "value":r"C:\Program Files\Symantec\Engine64", "windows_view":"64_bit"},
                {"status":"complete", "type":"reg_sz", "value":r"C:\Program Files (x86)\Symantec\Engine", "windows_view":"32_bit"}
            ]
        });
        report["software"] = json!([
            {"kind":"file", "name":"NAVENG64", "version":"14.3.0.0", "evidence":[{"source":"files", "reference":r"C:\Program Files\Symantec\Engine64\NAVENG64.DLL", "product_version":"14.3.0.0"}]},
            {"kind":"file", "name":"NAVENG32", "version":"14.3.0.0", "evidence":[{"source":"files", "reference":r"C:\Program Files (x86)\Symantec\Engine\NAVENG32.DLL", "product_version":"14.3.0.0"}]}
        ]);

        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let records = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .into_iter()
            .filter(|record| record.attribute("id") == "oval:ru.altx-soft.win:obj:43260")
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        for (index, record) in records.iter().enumerate() {
            assert_eq!(record.attribute("flag"), "complete");
            assert_eq!(record.attribute("variable_instance"), (index + 1).to_string());
            let binding = record.children(super::SC, "variable_value").next().unwrap();
            let reference = record.children(super::SC, "reference").next().unwrap().attribute("item_ref");
            let item = facts
                .child(super::SC, "system_data")
                .unwrap()
                .children(super::WIN_FACTS, "file_item")
                .into_iter()
                .find(|item| item.attribute("id") == reference)
                .unwrap();
            let expected_name = if binding.text.contains("Engine64") { "NAVENG64.DLL" } else { "NAVENG32.DLL" };
            assert_eq!(item.child(super::WIN_FACTS, "filename").unwrap().text, expected_name);
            assert_eq!(item.child(super::WIN_FACTS, "path").unwrap().text, binding.text);
        }
    }

    #[test]
    fn variable_path_recursive_respects_pinned_max_depth() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects>
                <w:file_object id="oval:ru.altx-soft.win:obj:43616" version="1"><w:behaviors max_depth="2" recurse_direction="down"/><w:path var_ref="oval:ru.altx-soft.win:var:2235" var_check="at least one"/><w:filename>DotNetNuke.dll</w:filename></w:file_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:43615" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\INetStp</w:key><w:name>PathWWWRoot</w:name></w:registry_object>
              </objects><states/>
              <variables><local_variable id="oval:ru.altx-soft.win:var:2235" version="1" datatype="string"><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:43615"/></local_variable></variables><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "variable recursive file evidence",
        )
        .unwrap();
        let mut report = super::fixture::snapshot();
        report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\INetStp!PathWWWRoot": [
                {"status":"complete", "type":"reg_sz", "value":r"C:\Inetpub\wwwroot", "windows_view":"64_bit"}
            ]
        });
        report["software"] = json!([
            {"kind":"file", "name":"DotNetNuke", "version":"9.1.0.0", "evidence":[{"source":"files", "reference":r"C:\Inetpub\wwwroot\Site\Bin\DotNetNuke.dll", "product_version":"9.1.0.0"}]},
            {"kind":"file", "name":"DotNetNuke", "version":"9.2.0.0", "evidence":[{"source":"files", "reference":r"C:\Inetpub\wwwroot\Site\Bin\TooDeep\DotNetNuke.dll", "product_version":"9.2.0.0"}]}
        ]);

        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let record = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .into_iter()
            .find(|record| record.attribute("id") == "oval:ru.altx-soft.win:obj:43616")
            .expect("recursive variable file object");
        assert_eq!(record.attribute("flag"), "complete");
        assert_eq!(record.attribute("variable_instance"), "1");
        assert_eq!(record.children(super::SC, "reference").count(), 1);
        let reference = record.children(super::SC, "reference").next().unwrap().attribute("item_ref");
        let item = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "file_item")
            .into_iter()
            .find(|item| item.attribute("id") == reference)
            .unwrap();
        assert_eq!(item.child(super::WIN_FACTS, "filepath").unwrap().text, r"C:\Inetpub\wwwroot\Site\Bin\DotNetNuke.dll");
        assert_eq!(item.child(super::WIN_FACTS, "version").unwrap().text, "9.1.0.0");
    }

    #[test]
    fn variable_path_recursive_unlimited_preserves_deep_program_files_instances() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects>
                <w:file_object id="oval:ru.altx-soft.win:obj:43096" version="1"><w:behaviors max_depth="-1" recurse_direction="down"/><w:path var_ref="oval:ru.altx-soft.win:var:2088" var_check="at least one"/><w:filename>php.exe</w:filename></w:file_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:48714" version="8"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows\CurrentVersion</w:key><w:name>ProgramFilesDir</w:name></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:48767" version="3"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows\CurrentVersion</w:key><w:name>ProgramFilesDir</w:name></w:registry_object>
              </objects><states/>
              <variables><local_variable id="oval:ru.altx-soft.win:var:2088" version="2" datatype="string"><unique><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48714"/><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48767"/></unique></local_variable></variables><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "variable unlimited recursive evidence",
        )
        .unwrap();
        let mut report = super::fixture::snapshot();
        report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion!ProgramFilesDir": [
                {"status":"complete", "type":"reg_sz", "value":r"C:\Program Files", "windows_view":"64_bit"},
                {"status":"complete", "type":"reg_sz", "value":r"C:\Program Files (x86)", "windows_view":"32_bit"}
            ]
        });
        report["software"] = json!([
            {"kind":"file", "name":"php", "version":"8.4.27.0", "evidence":[{"source":"files", "reference":r"C:\Program Files\PHP\8.4\bin\php.exe", "product_version":"8.4.27.0"}]},
            {"kind":"file", "name":"php", "version":"8.3.36.0", "evidence":[{"source":"files", "reference":r"C:\Program Files (x86)\PHP\8.3\bin\php.exe", "product_version":"8.3.36.0"}]}
        ]);

        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let records = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .into_iter()
            .filter(|record| record.attribute("id") == "oval:ru.altx-soft.win:obj:43096")
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        for (index, record) in records.iter().enumerate() {
            assert_eq!(record.attribute("flag"), "complete");
            assert_eq!(record.attribute("variable_instance"), (index + 1).to_string());
            assert_eq!(record.children(super::SC, "reference").count(), 1);
        }
    }

    #[test]
    fn variable_registry_key_uses_resolved_literal_and_wow64_uninstall_evidence() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects>
                <w:registry_object id="oval:ru.altx-soft.win:obj:38368" version="1"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key var_check="all" var_ref="oval:ru.altx-soft.win:var:38107"/><w:name>DisplayVersion</w:name></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:38369" version="1"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Adobe\Adobe Acrobat\2015\Installer</w:key><w:name>ENU_GUID</w:name></w:registry_object>
              </objects><states/>
              <variables><local_variable id="oval:ru.altx-soft.win:var:38107" version="1" datatype="string"><concat><literal_component>SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\</literal_component><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:38369"/></concat></local_variable></variables><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "variable registry key native evidence",
        )
        .unwrap();
        let mut report = super::fixture::snapshot();
        report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Adobe\Adobe Acrobat\2015\Installer!ENU_GUID": [
                {"status":"complete", "type":"reg_sz", "value":"TEST-ACROBAT-2015", "windows_view":"32_bit"}
            ]
        });
        report["software"] = json!([
            {"kind":"application", "name":"Adobe Acrobat", "version":"15.0.0", "source":"registry",
             "reference":r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\TEST-ACROBAT-2015"}
        ]);

        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let record = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .into_iter()
            .find(|record| record.attribute("id") == "oval:ru.altx-soft.win:obj:38368")
            .expect("resolved variable registry object");
        assert_eq!(record.attribute("flag"), "complete");
        assert_eq!(record.attribute("variable_instance"), "1");
        let binding = record.children(super::SC, "variable_value").next().unwrap();
        assert_eq!(binding.attribute("variable_id"), "oval:ru.altx-soft.win:var:38107");
        assert_eq!(binding.text, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TEST-ACROBAT-2015");
        let item = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "registry_item")
            .into_iter()
            .find(|item| item.child(super::WIN_FACTS, "name").is_some_and(|name| name.text == "DisplayVersion"))
            .expect("resolved DisplayVersion item");
        assert_eq!(item.child(super::WIN_FACTS, "value").unwrap().text, "15.0.0");
        assert_eq!(item.child(super::WIN_FACTS, "windows_view").unwrap().text, "32_bit");
    }

    #[test]
    fn recorded_registry_facts_cover_defender_ie_dotnet_and_key_existence() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects>
                <w:registry_object id="oval:ru.altx-soft.win:obj:50127" version="2"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows Defender\Signature Updates</w:key><w:name>EngineVersion</w:name></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:49525" version="3"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows Defender</w:key><w:name xsi:nil="true"/></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:48671" version="5"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Internet Explorer</w:key><w:name>Version</w:name></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:48682" version="3"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5</w:key><w:name>Install</w:name></w:registry_object>
              </objects><states/><variables/><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "recorded registry facts",
        )
        .unwrap();
        let mut report = super::fixture::snapshot();
        report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Signature Updates!EngineVersion": [{"status":"complete", "type":"reg_sz", "value":"1.1.6402.0", "windows_view":"64_bit"}],
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender": [{"status":"complete", "windows_view":"64_bit"}],
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Internet Explorer!Version": [{"status":"complete", "type":"reg_sz", "value":"11.0.1900", "windows_view":"64_bit"}],
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5!Install": [{"status":"complete", "type":"reg_dword", "value":"1", "windows_view":"64_bit"}],
        });

        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let records = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .collect::<Vec<_>>();
        for identifier in ["50127", "49525", "48671", "48682"] {
            let record = records
                .iter()
                .find(|record| record.attribute("id").ends_with(identifier))
                .unwrap_or_else(|| panic!("missing {identifier}"));
            assert_eq!(record.attribute("flag"), "complete", "{identifier}");
            assert_eq!(record.children(super::SC, "reference").count(), 1);
        }
        let items = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "registry_item")
            .collect::<Vec<_>>();
        assert!(items.iter().any(|item| {
            item.child(super::WIN_FACTS, "name")
                .is_some_and(|name| name.text == "EngineVersion")
                && item.child(super::WIN_FACTS, "value").unwrap().text == "1.1.6402.0"
        }));
        assert!(items.iter().any(|item| {
            item.child(super::WIN_FACTS, "name")
                .is_some_and(|name| name.text == "Version")
                && item.child(super::WIN_FACTS, "value").unwrap().text == "11.0.1900"
        }));
        assert!(items.iter().any(|item| {
            item.child(super::WIN_FACTS, "name")
                .is_some_and(|name| name.text == "Install")
                && item.child(super::WIN_FACTS, "value").unwrap().text == "1"
        }));
        assert!(items.iter().any(|item| {
            item.child(super::WIN_FACTS, "name").is_none()
                && item.child(super::WIN_FACTS, "key").unwrap().text == r"SOFTWARE\Microsoft\Windows Defender"
        }));
    }

    #[test]
    fn registry_sets_unite_native_and_wow64_recorded_facts() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects>
                <w:registry_object id="oval:ru.altx-soft.win:obj:49924" version="5"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Client</w:key><w:name>Release</w:name></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:50658" version="3"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Client</w:key><w:name>Release</w:name></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:50657" version="3"><set xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><object_reference>oval:ru.altx-soft.win:obj:49924</object_reference><object_reference>oval:ru.altx-soft.win:obj:50658</object_reference></set></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:50687" version="2"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Microsoft Antimalware\Signature Updates</w:key><w:name>EngineVersion</w:name></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:50688" version="2"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Microsoft Antimalware\Signature Updates</w:key><w:name>EngineVersion</w:name></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:50686" version="2"><set xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><object_reference>oval:ru.altx-soft.win:obj:50687</object_reference><object_reference>oval:ru.altx-soft.win:obj:50688</object_reference></set></w:registry_object>
              </objects><states/><variables/><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "registry sets",
        )
        .unwrap();
        let mut report = super::fixture::snapshot();
        report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Client!Release": [
                {"status":"complete", "type":"reg_dword", "value":"533325", "windows_view":"64_bit"},
                {"status":"complete", "type":"reg_dword", "value":"533325", "windows_view":"32_bit"}
            ],
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Microsoft Antimalware\Signature Updates!EngineVersion": [
                {"status":"complete", "type":"reg_sz", "value":"1.1.6402.0", "windows_view":"64_bit"},
                {"status":"complete", "type":"reg_sz", "value":"1.1.6402.0", "windows_view":"32_bit"}
            ],
        });

        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let records = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .collect::<Vec<_>>();
        for identifier in ["50657", "50686"] {
            let record = records
                .iter()
                .find(|record| record.attribute("id").ends_with(identifier))
                .unwrap_or_else(|| panic!("missing {identifier}"));
            assert_eq!(record.attribute("flag"), "complete");
            assert_eq!(record.children(super::SC, "reference").count(), 2);
        }
    }

    #[test]
    fn variable_files_cover_defender_driverstore_http_and_winspool() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects>
                <w:registry_object id="oval:ru.altx-soft.win:obj:48667" version="11"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>SystemRoot</w:name></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:44753" version="1"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList</w:key><w:name>ProgramData</w:name></w:registry_object>
                <w:file_object id="oval:ru.altx-soft.win:obj:44750" version="3"><w:behaviors max_depth="1" recurse_direction="down"/><w:path datatype="string" var_ref="oval:ru.altx-soft.win:var:368"/><w:filename>MpEngine.dll</w:filename></w:file_object>
                <w:file_object id="oval:ru.altx-soft.win:obj:47558" version="2"><w:path var_check="all" var_ref="oval:ru.altx-soft.win:var:3464"/><w:filename operation="pattern match">^igdkmd(32|64)?\.sys$</w:filename></w:file_object>
                <w:file_object id="oval:ru.altx-soft.win:obj:47559" version="1"><w:path var_ref="oval:ru.altx-soft.win:var:66" operation="pattern match" var_check="at least one"/><w:filename operation="pattern match">^igdkmd(32|64)?\.sys$</w:filename></w:file_object>
                <w:file_object id="oval:ru.altx-soft.win:obj:47557" version="1"><set xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><object_reference>oval:ru.altx-soft.win:obj:47558</object_reference><object_reference>oval:ru.altx-soft.win:obj:47559</object_reference></set></w:file_object>
                <w:file_object id="oval:ru.altx-soft.win:obj:49531" version="36"><w:path var_ref="oval:ru.altx-soft.win:var:3464"/><w:filename>Http.sys</w:filename></w:file_object>
                <w:file_object id="oval:ru.altx-soft.win:obj:45825" version="2"><w:path var_check="all" var_ref="oval:ru.altx-soft.win:var:3458"/><w:filename>winspool.drv</w:filename></w:file_object>
              </objects><states/>
              <variables>
                <local_variable id="oval:ru.altx-soft.win:var:368" version="1" datatype="string"><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:44753"/><literal_component>\Microsoft\Windows Defender\Definition Updates</literal_component></concat></local_variable>
                <local_variable id="oval:ru.altx-soft.win:var:3464" version="36" datatype="string"><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48667"/><literal_component>\System32\drivers</literal_component></concat></local_variable>
                <local_variable id="oval:ru.altx-soft.win:var:3458" version="32" datatype="string"><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48667"/><literal_component>\System32</literal_component></concat></local_variable>
                <local_variable id="oval:ru.altx-soft.win:var:66" version="3" datatype="string"><concat><literal_component>^</literal_component><escape_regex><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48667"/></escape_regex><literal_component>\\System32\\DriverStore\\FileRepository\\.*$</literal_component></concat></local_variable>
              </variables><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "variable file coverage",
        )
        .unwrap();
        let mut report = super::fixture::snapshot();
        for identifier in ["47558", "47559"] {
            let object = definitions
                .child(super::DEF, "objects")
                .unwrap()
                .children
                .iter()
                .find(|object| object.attribute("id").ends_with(identifier))
                .unwrap();
            assert!(super::variable_file_request(object, "64_bit").is_some(), "{identifier}");
        }
        report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList!ProgramData": [{"status":"complete", "type":"reg_sz", "value":r"C:\ProgramData", "windows_view":"64_bit"}],
        });
        report["software"] = json!([
            {"kind":"application", "name":"SystemRoot", "version":"", "source":"registry", "reference":super::CURRENT_VERSION, "value":r"C:\Windows"},
            {"kind":"file", "name":"MpEngine", "version":"1.1.6402.0", "evidence":[{"source":"files", "reference":r"C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{D2B0B133-42ED-44D3-809A-46EBB62BA863}\mpengine.dll", "product_version":"1.1.6402.0"}]},
            {"kind":"file", "name":"igdkmd64", "version":"8.15.10.1749", "evidence":[{"source":"files", "reference":r"C:\Windows\System32\drivers\igdkmd64.sys", "product_version":"8.15.10.1749"}]},
            {"kind":"file", "name":"igdkmd64", "version":"8.15.10.1749", "evidence":[{"source":"files", "reference":r"C:\Windows\System32\DriverStore\FileRepository\igdlh.inf_amd64_neutral_54a12b57f547d08e\igdkmd64.sys", "product_version":"8.15.10.1749"}]},
            {"kind":"file", "name":"http", "version":"6.1.7601.25734", "evidence":[{"source":"files", "reference":r"C:\Windows\System32\drivers\http.sys", "product_version":"6.1.7600.16385"}]},
            {"kind":"file", "name":"winspool", "version":"6.1.7601.25757", "evidence":[{"source":"files", "reference":r"C:\Windows\System32\winspool.drv", "product_version":"6.1.7601.25757"}]},
        ]);

        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let records = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .collect::<Vec<_>>();
        for identifier in ["44750", "47557", "49531", "45825"] {
            let record = records
                .iter()
                .find(|record| record.attribute("id").ends_with(identifier))
                .unwrap_or_else(|| panic!("missing {identifier}"));
            assert_eq!(record.attribute("flag"), "complete", "{identifier}");
            assert!(record.children(super::SC, "reference").count() > 0);
        }
        let files = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "file_item")
            .collect::<Vec<_>>();
        assert!(files.iter().any(|item| {
            item.child(super::WIN_FACTS, "filepath").unwrap().text.ends_with("mpengine.dll")
                && item.child(super::WIN_FACTS, "version").unwrap().text == "1.1.6402.0"
        }));
        assert_eq!(files.iter().filter(|item| item.child(super::WIN_FACTS, "filename").unwrap().text == "igdkmd64.sys").count(), 2);
        assert!(files.iter().any(|item| item.child(super::WIN_FACTS, "filename").unwrap().text == "winspool.drv"));
    }

    #[test]
    fn framework_files_use_programfiles_and_numeric_product_versions() {
        let definitions = super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <definitions/><tests/>
              <objects>
                <w:registry_object id="oval:ru.altx-soft.win:obj:48667" version="11"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>SystemRoot</w:name></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:48714" version="8"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows\CurrentVersion</w:key><w:name>ProgramFilesDir</w:name></w:registry_object>
                <w:registry_object id="oval:ru.altx-soft.win:obj:48767" version="3"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows\CurrentVersion</w:key><w:name>ProgramFilesDir</w:name></w:registry_object>
                <w:file_object id="oval:ru.altx-soft.win:obj:48885" version="26"><w:path var_check="at least one" var_ref="oval:ru.altx-soft.win:var:3462"/><w:filename>System.web.dll</w:filename></w:file_object>
                <w:file_object id="oval:ru.altx-soft.win:obj:48677" version="26"><w:path var_check="at least one" var_ref="oval:ru.altx-soft.win:var:3460"/><w:filename>Mscorlib.dll</w:filename></w:file_object>
                <w:file_object id="oval:ru.altx-soft.win:obj:48713" version="7"><w:path var_check="all" var_ref="oval:ru.altx-soft.win:var:3467"/><w:filename>Wab32.dll</w:filename></w:file_object>
                <w:file_object id="oval:ru.altx-soft.win:obj:48932" version="7"><w:path var_check="at least one" var_ref="oval:ru.altx-soft.win:var:3481"/><w:filename>WindowsBase.dll</w:filename></w:file_object>
                <w:file_object id="oval:ru.altx-soft.win:obj:49223" version="7"><w:path var_check="at least one" var_ref="oval:ru.altx-soft.win:var:3481"/><w:filename>presentationcore.dll</w:filename></w:file_object>
              </objects><states/>
              <variables>
                <local_variable id="oval:ru.altx-soft.win:var:3462" version="25" datatype="string"><unique><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48667"/><literal_component>\Microsoft.NET\Framework\v4.0.30319</literal_component></concat><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48667"/><literal_component>\Microsoft.NET\Framework64\v4.0.30319</literal_component></concat></unique></local_variable>
                <local_variable id="oval:ru.altx-soft.win:var:3460" version="26" datatype="string"><unique><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48667"/><literal_component>\Microsoft.NET\Framework\v2.0.50727</literal_component></concat><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48667"/><literal_component>\Microsoft.NET\Framework64\v2.0.50727</literal_component></concat></unique></local_variable>
                <local_variable id="oval:ru.altx-soft.win:var:3467" version="8" datatype="string"><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48714"/><literal_component>\Common Files\System</literal_component></concat></local_variable>
                <local_variable id="oval:ru.altx-soft.win:var:3481" version="7" datatype="string"><concat><variable_component var_ref="oval:ru.altx-soft.win:var:2088"/><literal_component>\Reference Assemblies\Microsoft\Framework\v3.0</literal_component></concat></local_variable>
                <local_variable id="oval:ru.altx-soft.win:var:2088" version="2" datatype="string"><unique><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48714"/><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:48767"/></unique></local_variable>
              </variables><ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "framework file coverage",
        )
        .unwrap();
        let mut report = super::fixture::snapshot();
        report["registry_facts"] = json!({
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion!ProgramFilesDir": [
                {"status":"complete", "type":"reg_sz", "value":r"C:\Program Files", "windows_view":"64_bit"},
                {"status":"complete", "type":"reg_sz", "value":r"C:\Program Files (x86)", "windows_view":"32_bit"}
            ],
        });
        report["software"] = json!([
            {"kind":"application", "name":"SystemRoot", "version":"", "source":"registry", "reference":super::CURRENT_VERSION, "value":r"C:\Windows"},
            {"kind":"file", "name":"System.Web", "version":"4.8.4465.0 built by: NET48REL1LAST_B", "evidence":[{"source":"files", "reference":r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\System.Web.dll", "product_version":"4.8.4465.0"}]},
            {"kind":"file", "name":"System.Web", "version":"4.8.4465.0 built by: NET48REL1LAST_B", "evidence":[{"source":"files", "reference":r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll", "product_version":"4.8.4465.0"}]},
            {"kind":"file", "name":"mscorlib", "version":"2.0.50727.8813", "evidence":[{"source":"files", "reference":r"C:\Windows\Microsoft.NET\Framework\v2.0.50727\mscorlib.dll", "product_version":"2.0.50727.8813"}]},
            {"kind":"file", "name":"mscorlib", "version":"2.0.50727.8813", "evidence":[{"source":"files", "reference":r"C:\Windows\Microsoft.NET\Framework64\v2.0.50727\mscorlib.dll", "product_version":"2.0.50727.8813"}]},
            {"kind":"file", "name":"wab32", "version":"6.1.7601.25652", "evidence":[{"source":"files", "reference":r"C:\Program Files\Common Files\System\wab32.dll", "product_version":"6.1.7601.25652"}]},
            {"kind":"file", "name":"wab32", "version":"6.1.7601.25652", "evidence":[{"source":"files", "reference":r"C:\Program Files (x86)\Common Files\System\wab32.dll", "product_version":"6.1.7601.25652"}]},
            {"kind":"file", "name":"WindowsBase", "version":"3.0.6920.8833 built by: QFE", "evidence":[{"source":"files", "reference":r"C:\Program Files\Reference Assemblies\Microsoft\Framework\v3.0\WindowsBase.dll", "product_version":"3.0.6920.8833"}]},
            {"kind":"file", "name":"PresentationCore", "version":"3.0.6920.8833 built by: QFE", "evidence":[{"source":"files", "reference":r"C:\Program Files (x86)\Reference Assemblies\Microsoft\Framework\v3.0\PresentationCore.dll", "product_version":"3.0.6920.8833"}]},
        ]);

        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let records = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .collect::<Vec<_>>();
        for identifier in ["48885", "48677", "48713", "48932", "49223"] {
            let record = records
                .iter()
                .find(|record| record.attribute("id").ends_with(identifier))
                .unwrap_or_else(|| panic!("missing {identifier}"));
            assert_eq!(record.attribute("flag"), "complete", "{identifier}");
            assert!(record.children(super::SC, "reference").count() > 0);
        }
        let files = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "file_item")
            .collect::<Vec<_>>();
        assert!(files.iter().any(|item| {
            item.child(super::WIN_FACTS, "filename").unwrap().text == "System.web.dll"
                && item.child(super::WIN_FACTS, "version").unwrap().text == "4.8.4465.0"
        }));
        assert!(files.iter().any(|item| {
            item.child(super::WIN_FACTS, "filename").unwrap().text == "WindowsBase.dll"
                && item.child(super::WIN_FACTS, "version").unwrap().text == "3.0.6920.8833"
        }));
        assert!(files.iter().all(|item| !item.child(super::WIN_FACTS, "version").unwrap().text.contains("built by")));
    }

    #[test]
    fn active_fstec_assessment_preserves_provenance_hash_and_missing_evidence() {
        let root =
            std::env::temp_dir().join(format!("auditledger-windows-fstec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let profile = super::fixture::install(&root);
        let report = super::fixture::snapshot();
        let assessment = super::assess_active(&report, &root).unwrap().unwrap();
        assert!(assessment.complete, "{}", assessment.report);
        assert_eq!(
            assessment.report["results"][0]["id"],
            super::fixture::DEFINITION
        );
        assert_eq!(assessment.report["counts"]["true"], 5);
        assert!(
            assessment.report["results"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["id"] == "oval:fixture:def:3")
        );
        assert!(
            assessment.report["results"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["id"] == "oval:fixture:def:4")
        );
        assert_eq!(
            assessment.report["evaluation"]["parts"][0]["profile"],
            profile["profile"]
        );
        assert_eq!(
            assessment.report["evaluation"]["parts"][0]["signature"]["source_sha256"],
            profile["source_sha256"]
        );
        assert!(
            assessment.report["results_sha256"][profile["profile"].as_str().unwrap()]
                .as_str()
                .is_some_and(|value| value.len() == 64)
        );
        assert_eq!(report["software_coverage"]["files"]["status"], "complete");
        let mut missing = report;
        missing["software_coverage"]["files"]["status"] = json!("partial");
        missing["software"] = json!([]);
        let assessment = super::assess_active(&missing, &root).unwrap().unwrap();
        assert!(!assessment.complete);
        assert_eq!(assessment.report["counts"]["unknown"], 2);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn active_fstec_assessment_supports_22h2_identity_and_ntfs_variable() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-windows-fstec-identity-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        super::fixture::install_identity(&root);
        let mut report = super::fixture::snapshot();
        report["display_version"] = json!("22H2");
        let definitions = super::fixture::identity_definitions();
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let collected = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .find(|object| object.attribute("id") == "oval:ru.fstec:obj:90001")
            .expect("var:5441 variable_object collection");
        assert_eq!(collected.attribute("flag"), "complete");
        let binding = collected
            .children(super::SC, "variable_value")
            .find(|value| value.attribute("variable_id") == "oval:ru.fstec:var:5441")
            .unwrap();
        assert_eq!(binding.text, "10.0.19045.2006");
        assert!(
            facts
                .child(super::SC, "system_data")
                .unwrap()
                .children(super::IND_FACTS, "variable_item")
                .any(|item| {
                    item.child(super::IND_FACTS, "var_ref")
                        .is_some_and(|field| field.text == "oval:ru.fstec:var:5441")
                        && item
                            .child(super::IND_FACTS, "value")
                            .is_some_and(|field| field.text == "10.0.19045.2006")
                })
        );
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        for identifier in [
            "oval:ru.fstec:tst:87359",
            "oval:ru.fstec:tst:87360",
            "oval:ru.fstec:tst:87361",
            "oval:ru.fstec:tst:87362",
            "oval:ru.fstec:tst:87363",
            "oval:ru.fstec:tst:87364",
            "oval:ru.fstec:tst:74512",
            "oval:ru.fstec:tst:87365",
            "oval:ru.fstec:tst:136523",
        ] {
            let observed = engine.test(identifier);
            assert_eq!(
                observed.0,
                super::Outcome::True,
                "{identifier}: {observed:?}"
            );
        }
        for identifier in ["oval:ru.fstec:def:87359", "oval:ru.fstec:def:90001"] {
            assert_eq!(
                engine.definition(identifier).0,
                super::Outcome::True,
                "{identifier}"
            );
        }
        let assessment = super::assess_active(&report, &root).unwrap().unwrap();
        assert!(assessment.complete, "{}", assessment.report);
        let result = assessment.report["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "oval:ru.fstec:def:90001")
            .unwrap();
        assert_eq!(result["result"], "true", "{result}");
        assert_eq!(assessment.report["counts"]["true"], 6);
        assert_eq!(assessment.report["counts"]["non_vulnerability"], 1);
        let part = assessment.report["evaluation"]["parts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|part| part["profile"] == "fstec-windows-part7")
            .unwrap();
        let variable = &part["variables"][0];
        assert_eq!(variable["object"], "oval:ru.fstec:obj:90001");
        assert_eq!(variable["var_ref"], "oval:ru.fstec:var:5441");
        assert_eq!(variable["datatype"], "version");
        assert_eq!(variable["flag"], "complete");
        assert_eq!(variable["values"], json!(["10.0.19045.2006"]));
        assert_eq!(
            variable["sources"],
            json!([
                "oval:ru.fstec:obj:5441",
                "oval:ru.fstec:obj:5442",
                "oval:ru.fstec:obj:5443",
                "oval:ru.fstec:obj:5444"
            ])
        );

        let mut optional = report;
        optional.as_object_mut().unwrap().remove("edition_id");
        optional.as_object_mut().unwrap().remove("release_id");
        let facts = super::snapshot_facts(&optional, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.fstec:def:87359").0,
            super::Outcome::False
        );
        assert_eq!(
            engine.definition("oval:ru.fstec:def:90001").0,
            super::Outcome::True
        );
        let assessment = super::assess_active(&optional, &root).unwrap().unwrap();
        assert!(assessment.complete, "{}", assessment.report);

        let mut missing = optional;
        missing.as_object_mut().unwrap().remove("build");
        let facts = super::snapshot_facts(&missing, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert!(
            !facts
                .child(super::SC, "collected_objects")
                .unwrap()
                .children(super::SC, "object")
                .any(|object| object.attribute("id") == "oval:ru.fstec:obj:90001")
        );
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.fstec:def:90001").0,
            super::Outcome::Unknown
        );
        let assessment = super::assess_active(&missing, &root).unwrap().unwrap();
        assert!(!assessment.complete);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn active_fstec_assessment_supports_service_fields_without_inventing_missing_data() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-windows-fstec-services-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        super::fixture::install_services(&root);
        let mut report = super::fixture::snapshot();
        report["display_version"] = json!("22H2");
        report["audit"]["sections"]["services"] = json!({
            "status":"complete", "value":{"entries":[{
                "name":"Spooler", "display":"Print Spooler", "state":"Running",
                "startup":"Auto", "identity":"LocalSystem",
                "binary":r"C:\Windows\System32\spoolsv.exe"
            }]}
        });
        let definitions = super::fixture::service_definitions();
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.fstec:def:91001").0,
            super::Outcome::True
        );
        for identifier in [
            "oval:ru.fstec:tst:91007",
            "oval:ru.fstec:tst:91008",
            "oval:ru.fstec:tst:91009",
        ] {
            assert_eq!(
                engine.test(identifier).0,
                super::Outcome::Unknown,
                "{identifier}"
            );
        }
        let assessment = super::assess_active(&report, &root).unwrap().unwrap();
        assert!(assessment.complete, "{}", assessment.report);
        assert_eq!(assessment.report["counts"]["true"], 7);
        let result = assessment.report["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "oval:ru.fstec:def:91001")
            .unwrap();
        assert_eq!(result["result"], "true");

        let entry = report["audit"]["sections"]["services"]["value"]["entries"][0]
            .as_object_mut()
            .unwrap();
        for field in ["display", "state", "startup", "identity", "binary"] {
            entry.remove(field);
        }
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.fstec:tst:91001").0,
            super::Outcome::True
        );
        for identifier in [
            "oval:ru.fstec:tst:91002",
            "oval:ru.fstec:tst:91003",
            "oval:ru.fstec:tst:91004",
            "oval:ru.fstec:tst:91005",
            "oval:ru.fstec:tst:91006",
        ] {
            assert_eq!(
                engine.test(identifier).0,
                super::Outcome::Unknown,
                "{identifier}"
            );
        }
        let assessment = super::assess_active(&report, &root).unwrap().unwrap();
        assert!(!assessment.complete);

        report["audit"]["sections"]["services"]["value"]["entries"] = json!([]);
        report["audit"]["sections"]["services"]["status"] = json!("partial");
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.fstec:def:91001").0,
            super::Outcome::Unknown
        );
        report["audit"]["sections"]["services"]["status"] = json!("complete");
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.fstec:def:91001").0,
            super::Outcome::False
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn collected_services_use_coverage_for_absence_and_preserve_fields() {
        let mut report = super::fixture::snapshot();
        report["audit"]["sections"]["services"] = json!({
            "status":"collected", "value":{"entries":[{
                "name":"Spooler", "display":"Print Spooler", "state":"Running",
                "startup":"Auto", "identity":"LocalSystem",
                "binary":r"C:\Windows\System32\spoolsv.exe"
            }]}
        });
        report["software_coverage"]["services"] = json!({
            "status":"complete", "records":262, "errors":0, "limited":false
        });
        let definitions = super::fixture::service_definitions();
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.fstec:def:91001").0,
            super::Outcome::True
        );
        assert_eq!(
            super::snapshot_service_observation(&report, 7, "AuditLedgerMissingService"),
            json!({"id":7, "status":"absent"})
        );

        for status in ["partial", "unavailable"] {
            report["software_coverage"]["services"]["status"] = json!(status);
            assert_eq!(
                super::snapshot_service_observation(&report, 7, "AuditLedgerMissingService")["status"],
                "unavailable",
                "{status}"
            );
        }
        report["software_coverage"]
            .as_object_mut()
            .unwrap()
            .remove("services");
        assert_eq!(
            super::snapshot_service_observation(&report, 7, "AuditLedgerMissingService")["status"],
            "unavailable"
        );
    }

    #[test]
    fn generic_variables_use_saved_facts_without_duplicate_registry_items() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-windows-fstec-generic-variables-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        super::fixture::install_variables(&root);
        let mut report = super::fixture::snapshot();
        report["os"] = json!("Майкрософт Windows 10 для образовательных учреждений");
        report["display_version"] = json!("22H2");
        report["edition_id"] = json!("Education");
        report["audit"]["sections"]["build"] = json!({
            "status":"partial", "value":{
                "build":"19045", "display_version":"22H2", "edition":"Education"
            }
        });
        report["audit"]["sections"]["services"] = json!({
            "status":"complete", "value":{"entries":[{
                "name":"Spooler", "display":"Print Spooler", "state":"Running",
                "startup":"Auto", "identity":"LocalSystem",
                "binary":r"C:\Windows\System32\spoolsv.exe"
            }]}
        });
        let definitions = super::fixture::generic_variable_definitions();
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        for identifier in [
            "oval:ru.fstec:def:92001",
            "oval:ru.fstec:def:92002",
            "oval:ru.fstec:def:92003",
        ] {
            assert_eq!(
                engine.definition(identifier).0,
                super::Outcome::True,
                "{identifier}"
            );
        }
        let ubr = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "registry_item")
            .filter(|item| {
                super::field_text(item, "key").eq_ignore_ascii_case(super::CURRENT_VERSION)
                    && super::field_text(item, "name").eq_ignore_ascii_case("UBR")
            })
            .count();
        assert_eq!(ubr, 1);
        let assessment = super::assess_active(&report, &root).unwrap().unwrap();
        assert!(assessment.complete, "{}", assessment.report);
        assert_eq!(assessment.report["counts"]["true"], 9);
        for identifier in [
            "oval:ru.fstec:def:92001",
            "oval:ru.fstec:def:92002",
            "oval:ru.fstec:def:92003",
        ] {
            let result = assessment.report["results"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == identifier)
                .unwrap();
            assert_eq!(result["result"], "true", "{identifier}: {result}");
        }
        assert_eq!(
            assessment.report["evaluation"]["product_identity"]["source"],
            "normalized_cim"
        );

        report.as_object_mut().unwrap().remove("build");
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.fstec:def:92001").0,
            super::Outcome::True
        );
        assert_eq!(
            engine.definition("oval:ru.fstec:def:92002").0,
            super::Outcome::True
        );
        assert_eq!(
            engine.definition("oval:ru.fstec:def:92003").0,
            super::Outcome::Unknown
        );
        let assessment = super::assess_active(&report, &root).unwrap().unwrap();
        assert!(!assessment.complete);

        let mut invalid = definitions;
        let variable = invalid
            .child_mut(super::DEF, "variables")
            .unwrap()
            .children
            .iter_mut()
            .find(|variable| variable.attribute("id") == "oval:ru.fstec:var:92001")
            .unwrap();
        variable
            .attributes
            .insert("datatype".into(), "version".into());
        variable.children[1].text = "not-a-version".into();
        let facts = super::snapshot_facts(&report, &invalid, "2026-01-01T00:00:00Z").unwrap();
        assert!(
            !facts
                .child(super::SC, "collected_objects")
                .unwrap()
                .children(super::SC, "object")
                .any(|object| object.attribute("id") == "oval:ru.fstec:obj:92001")
        );
        let engine = super::Evaluation::new(&invalid, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.fstec:def:92001").0,
            super::Outcome::Unknown
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn russian_education_22h2_uses_normalized_cim_product_identity() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-windows-fstec-russian-education-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        super::fixture::install_services(&root);
        let mut report = super::fixture::snapshot();
        report["os"] = json!("Майкрософт Windows 10 для образовательных учреждений");
        report["display_version"] = json!("22H2");
        report["edition_id"] = json!("Education");
        report["audit"]["sections"]["build"] = json!({
            "status":"partial", "value":{
                "build":"19045", "display_version":"22H2", "edition":"Education"
            }
        });
        report["audit"]["sections"]["services"] = json!({
            "status":"complete", "value":{"entries":[{
                "name":"Spooler", "display":"Print Spooler", "state":"Running",
                "startup":"Auto", "identity":"LocalSystem",
                "binary":r"C:\Windows\System32\spoolsv.exe"
            }]}
        });
        let definitions = super::fixture::service_definitions();
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.fstec:def:96278").0,
            super::Outcome::True
        );
        let assessment = super::assess_active(&report, &root).unwrap().unwrap();
        assert!(assessment.complete, "{}", assessment.report);
        assert_eq!(assessment.report["counts"]["non_vulnerability"], 2);
        assert_eq!(
            assessment.report["evaluation"]["product_identity"]["source"],
            "normalized_cim"
        );
        assert_eq!(
            assessment.report["evaluation"]["product_identity"]["value"],
            "Microsoft Windows 10 Education"
        );
        assert_eq!(
            assessment.report["evaluation"]["product_identity"]["original_cim"],
            report["os"]
        );

        report["audit"]["sections"]["build"]["value"]
            .as_object_mut()
            .unwrap()
            .remove("edition");
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.fstec:def:96278").0,
            super::Outcome::Unknown
        );
        let assessment = super::assess_active(&report, &root).unwrap().unwrap();
        assert!(!assessment.complete);
        assert!(
            assessment.report["evaluation"]
                .get("product_identity")
                .is_none()
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn combined_textfilecontent_install_deduplicates_identical_states() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-combined-textfilecontent-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        super::fixture::install_text(&root);
        let assessed = super::assess_active(&super::fixture::snapshot(), &root)
            .unwrap()
            .expect("combined textfilecontent fixture");
        assert!(assessed.report["evaluation"]["parts"].as_array().is_some());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn combined_fixture_deduplication_preserves_conflicting_states() {
        let mut rules = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows"><states></states></oval_definitions>"#.to_owned();
        let first = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows"><states><w:file_state id="oval:fixture:ste:duplicate" version="1"><w:version datatype="version">1.0</w:version></w:file_state></states></oval_definitions>"#;
        super::fixture::append_fixture_states(&mut rules, first);
        super::fixture::append_fixture_states(&mut rules, first);
        assert_eq!(rules.matches("oval:fixture:ste:duplicate").count(), 1);
        let conflicting = first.replace(">1.0</w:version>", ">2.0</w:version>");
        super::fixture::append_fixture_states(&mut rules, &conflicting);
        assert_eq!(rules.matches("oval:fixture:ste:duplicate").count(), 2);
        let definitions = super::oval::document(
            rules.as_bytes(),
            super::oval::MAX_DEFINITIONS_FILE,
            "conflicting duplicate fixture",
        )
        .unwrap();
        // Projection now indexes states to resolve filters. Both projection
        // and evaluation of independently collected facts must reject the
        // conflict, specifically in the states section.
        let report = super::fixture::snapshot();
        let stamp = "2026-01-01T00:00:00Z";
        let input = super::oval::document(
            first.as_bytes(), super::oval::MAX_DEFINITIONS_FILE, "unique state",
        ).unwrap();
        let facts = super::snapshot_facts(&report, &input, stamp).unwrap();
        assert!(super::Evaluation::new(&input, &facts).is_ok());
        for error in [
            super::snapshot_facts(&report, &definitions, stamp).err(),
            super::Evaluation::new(&definitions, &facts).err(),
        ] {
            assert!(matches!(
                error, Some(super::AuthError::InvalidInput(message))
                if message.contains("states") && message.contains("повторяется")
            ));
        }
    }

    #[test]
    fn textfilecontent54_firefox_supports_only_pinned_mainline_esr_set() {
        const ROOT: &str = r"C:\Firefox";
        const EXE: &str = r"C:\Firefox\firefox.exe";
        const PREFS: &str = r"C:\Firefox\defaults\pref\channel-prefs.js";
        let definitions = super::fixture::firefox_definitions();
        let evaluate_with = |definitions: &super::oval::XmlNode,
                             report: &Value,
                             identifier: &str| {
            let facts = super::snapshot_facts(report, definitions, "2026-01-01T00:00:00Z").unwrap();
            super::Evaluation::new(definitions, &facts)
                .unwrap()
                .definition(identifier)
        };
        let evaluate =
            |report: &Value, identifier: &str| evaluate_with(&definitions, report, identifier);
        let mut report = super::fixture::snapshot();
        report["firefox_home"] = json!({
            "status":"complete",
            "native":{"hive":"HKEY_LOCAL_MACHINE", "key":r"Software\Mozilla\Mozilla Firefox\120.0", "value":ROOT},
            "wow64":null, "users":[]
        });
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"file", "name":"Firefox", "version":"120.9",
            "evidence":[{"source":"files", "reference":EXE, "product_version":"120.9"}]
        }));
        assert_eq!(
            evaluate(&report, "oval:ru.altx-soft.win:def:74058").0,
            super::Outcome::Unknown
        );
        assert_eq!(
            evaluate(&report, "oval:ru.altx-soft.win:def:96973").0,
            super::Outcome::Unknown
        );

        report["textfilecontent54"] = json!({
            PREFS:{"status":"complete", "lines":["pref(\"app.update.channel\", \"release\");"]}
        });
        assert_eq!(
            evaluate(&report, "oval:ru.altx-soft.win:def:74058").0,
            super::Outcome::True
        );
        assert_eq!(
            evaluate(&report, "oval:ru.altx-soft.win:def:96973").0,
            super::Outcome::True
        );
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let objects = facts.child(super::SC, "collected_objects").unwrap();
        let set = objects
            .children(super::SC, "object")
            .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:49145")
            .unwrap();
        assert_eq!(set.attribute("flag"), "complete");
        assert_eq!(set.children(super::SC, "reference").count(), 1);
        for (object_id, variable_id, value) in [
            (
                "oval:ru.altx-soft.win:obj:49149",
                "oval:ru.altx-soft.win:var:3556",
                r"C:\Firefox\defaults\pref",
            ),
            (
                "oval:ru.altx-soft.win:obj:49150",
                "oval:ru.altx-soft.win:var:3557",
                ROOT,
            ),
        ] {
            let object = objects
                .children(super::SC, "object")
                .find(|object| object.attribute("id") == object_id)
                .unwrap();
            assert!(object.children(super::SC, "variable_value").any(|binding| {
                binding.attribute("variable_id") == variable_id && binding.text == value
            }));
        }

        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["version"] = json!("121.0");
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["evidence"][0]["product_version"] = json!("121.0");
        assert_eq!(
            evaluate(&report, "oval:ru.altx-soft.win:def:96973").0,
            super::Outcome::False
        );
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["version"] = json!("115.6");
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["evidence"][0]["product_version"] = json!("115.6");
        report["firefox_home"]["native"] = Value::Null;
        report["firefox_home"]["wow64"] = json!({
            "hive":"HKEY_LOCAL_MACHINE", "key":r"Software\Mozilla\Mozilla Firefox\115.0", "value":ROOT
        });
        report["textfilecontent54"][PREFS]["lines"] =
            json!(["pref(\"app.update.channel\", \"esr\");"]);
        assert_eq!(
            evaluate(&report, "oval:ru.altx-soft.win:def:74200").0,
            super::Outcome::True
        );
        assert_eq!(
            evaluate(&report, "oval:ru.altx-soft.win:def:97544").0,
            super::Outcome::True
        );
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["version"] = json!("115.7");
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["evidence"][0]["product_version"] = json!("115.7");
        assert_eq!(
            evaluate(&report, "oval:ru.altx-soft.win:def:97544").0,
            super::Outcome::Unknown
        );
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(
            super::Evaluation::new(&definitions, &facts)
                .unwrap()
                .test("oval:ru.altx-soft.win:tst:105727")
                .0,
            super::Outcome::False
        );

        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["version"] = json!("115.6");
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["evidence"][0]["product_version"] = json!("115.6");
        report["textfilecontent54"][PREFS] =
            json!({"status":"unavailable", "reason":"access_denied"});
        assert_eq!(
            evaluate(&report, "oval:ru.altx-soft.win:def:74200").0,
            super::Outcome::Unknown
        );
        report["textfilecontent54"] = json!({});
        report["software_coverage"]["files"]["status"] = json!("partial");
        assert_eq!(
            evaluate(&report, "oval:ru.altx-soft.win:def:74200").0,
            super::Outcome::Unknown
        );
        report["software_coverage"]["files"]["status"] = json!("complete");
        report["textfilecontent54"] = json!({PREFS:{"status":"complete", "lines":["pref(\"app.update.channel\", \"esr\");"]}});
        report["firefox_home"]["status"] = json!("unavailable");
        assert_eq!(
            evaluate(&report, "oval:ru.altx-soft.win:def:74200").0,
            super::Outcome::Unknown
        );
        report["firefox_home"]["status"] = json!("complete");
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["evidence"][0]["product_version"] = Value::Null;
        assert_eq!(
            evaluate(&report, "oval:ru.altx-soft.win:def:74200").0,
            super::Outcome::Unknown
        );

        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["evidence"][0]["product_version"] = json!("115.6");
        report["firefox_home"]["wow64"] = Value::Null;
        report["firefox_home"]["users"] = json!([{
            "hive":"HKEY_USERS", "key":r"S-1-5-21-1\Software\Mozilla\Mozilla Firefox\115.0", "value":r"D:\FirefoxUser"
        }]);
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["evidence"][0]["reference"] = json!(r"D:\FirefoxUser\firefox.exe");
        report["textfilecontent54"] = json!({
            r"D:\FirefoxUser\defaults\pref\channel-prefs.js":{"status":"complete", "lines":["pref(\"app.update.channel\", \"esr\");"]}
        });
        assert_eq!(
            evaluate(&report, "oval:ru.altx-soft.win:def:74200").0,
            super::Outcome::True
        );
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let user_item = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "registry_item")
            .find(|item| {
                item.child(super::WIN_FACTS, "value")
                    .is_some_and(|value| value.text == r"D:\FirefoxUser")
            })
            .unwrap();
        assert_eq!(
            user_item
                .child(super::WIN_FACTS, "windows_view")
                .unwrap()
                .text,
            "64_bit"
        );

        for (from, to) in [
            (
                r#"id="oval:ru.altx-soft.win:obj:49149""#,
                r#"id="oval:ru.altx-soft.win:obj:99999""#,
            ),
            (
                r"^.*app\.update\.channel.*release.*$",
                r"^.*app\.update\.channel.*beta.*$",
            ),
            (
                r#"var_ref="oval:ru.altx-soft.win:var:3556""#,
                r#"var_ref="oval:ru.altx-soft.win:var:99999""#,
            ),
        ] {
            let bad = super::oval::document(
                super::fixture::FIREFOX_RULES.replace(from, to).as_bytes(),
                super::oval::MAX_DEFINITIONS_FILE,
                "invalid Firefox fixture",
            )
            .unwrap();
            assert_eq!(
                evaluate_with(&bad, &report, "oval:ru.altx-soft.win:tst:74471").0,
                super::Outcome::Unknown,
                "{from}"
            );
        }
        let mut bad = super::fixture::firefox_definitions();
        bad.child_mut(super::DEF, "objects")
            .unwrap()
            .children
            .iter_mut()
            .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:49145")
            .unwrap()
            .children[0]
            .children
            .push(super::xml_node(
                super::DEF,
                "filter",
                "oval:fixture:state:1",
                None,
            ));
        assert_eq!(
            evaluate_with(&bad, &report, "oval:ru.altx-soft.win:def:74200").0,
            super::Outcome::Unknown
        );
    }

    #[test]
    fn textfilecontent54_thunderbird_requires_install_directory_channel_and_product_version() {
        const ROOT: &str = r"C:\Thunderbird";
        const EXE: &str = r"C:\Thunderbird\thunderbird.exe";
        const PREFS: &str = r"C:\Thunderbird\defaults\pref\channel-prefs.js";
        let definitions = super::fixture::thunderbird_definitions();
        let mut report = super::fixture::snapshot();
        report["thunderbird_home"] = json!(ROOT);
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"file", "name":"Thunderbird", "version":"115.6",
            "evidence":[{"source":"files", "reference":EXE, "product_version":"115.6"}]
        }));
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:74057").0,
            super::Outcome::Unknown
        );
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:97543").0,
            super::Outcome::Unknown
        );

        report["textfilecontent54"] = json!({
            PREFS:{"status":"complete", "lines":["pref(\"app.update.channel\", \"release\");"]}
        });
        let text_object = definitions
            .child(super::DEF, "objects")
            .unwrap()
            .children
            .iter()
            .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:49143")
            .unwrap();
        let registry_object = definitions
            .child(super::DEF, "objects")
            .unwrap()
            .children
            .iter()
            .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:49144")
            .unwrap();
        assert_eq!(
            super::request_for(registry_object, "registry", "64_bit"),
            Some(json!({
                "kind":"registry", "key":super::THUNDERBIRD_INSTALL,
                "name":super::THUNDERBIRD_INSTALL_NAME, "view":"32_bit"
            }))
        );
        assert_eq!(
            super::snapshot_registry_observation(
                &super::RecordedRegistry::new(&report),
                0,
                super::THUNDERBIRD_INSTALL,
                super::THUNDERBIRD_INSTALL_NAME,
                2006,
                "AMD64",
                "64_bit",
                "32_bit",
                true,
            )["status"],
            "complete"
        );
        let observations = std::collections::BTreeMap::from([(
            "oval:ru.altx-soft.win:obj:49144".to_owned(),
            (
                json!({"kind":"registry"}),
                json!({"status":"complete", "value":ROOT}),
            ),
        )]);
        assert_eq!(
            super::thunderbird_textfilecontent_request(text_object, &definitions, &observations)
                .map(|request| request.0),
            Some(PREFS.to_owned())
        );
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        for identifier in [
            "oval:ru.altx-soft.win:tst:74467",
            "oval:ru.altx-soft.win:tst:74469",
            "oval:ru.altx-soft.win:tst:74468",
        ] {
            let result = engine.test(identifier);
            assert_eq!(result.0, super::Outcome::True, "{identifier}: {}", result.1);
        }
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:74057").0,
            super::Outcome::True
        );
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:97543").0,
            super::Outcome::True
        );
        let objects = facts.child(super::SC, "collected_objects").unwrap();
        let text = objects
            .children(super::SC, "object")
            .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:49143")
            .unwrap();
        assert_eq!(text.attribute("flag"), "complete");
        assert!(text.children(super::SC, "variable_value").any(|value| {
            value.attribute("variable_id") == "oval:ru.altx-soft.win:var:3554"
                && value.text == r"C:\Thunderbird\defaults\pref"
        }));
        let executable = objects
            .children(super::SC, "object")
            .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:49142")
            .unwrap();
        assert!(
            executable
                .children(super::SC, "variable_value")
                .any(|value| {
                    value.attribute("variable_id") == "oval:ru.altx-soft.win:var:3553"
                        && value.text == ROOT
                })
        );

        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["version"] = json!("115.7");
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["evidence"][0]["product_version"] = json!("115.7");
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:97543").0,
            super::Outcome::Unknown
        );
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["version"] = json!("115.6");
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["evidence"][0]["product_version"] = Value::Null;
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:74057").0,
            super::Outcome::Unknown
        );
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["evidence"][0]["product_version"] = json!("115.6");
        report["thunderbird_home"] = Value::Null;
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:97543").0,
            super::Outcome::Unknown
        );
        report["thunderbird_home"] = json!(ROOT);
        report["textfilecontent54"][PREFS] =
            json!({"status":"unavailable", "reason":"access_denied"});
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:97543").0,
            super::Outcome::Unknown
        );
        report["textfilecontent54"][PREFS] = json!({
            "status":"complete", "lines":["pref(\"app.update.channel\", \"esr\");"]
        });
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:74057").0,
            super::Outcome::False
        );
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:74199").0,
            super::Outcome::True
        );
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:102247").0,
            super::Outcome::True
        );
        for identifier in [
            "oval:ru.altx-soft.win:tst:76053",
            "oval:ru.altx-soft.win:tst:76054",
            "oval:ru.altx-soft.win:tst:74469",
        ] {
            assert_eq!(
                engine.test(identifier).0,
                super::Outcome::True,
                "{identifier}"
            );
        }
        let objects = facts.child(super::SC, "collected_objects").unwrap();
        let text = objects
            .children(super::SC, "object")
            .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:49657")
            .unwrap();
        assert_eq!(text.attribute("flag"), "complete");
        assert_eq!(text.children(super::SC, "reference").count(), 1);
        assert!(text.children(super::SC, "variable_value").any(|value| {
            value.attribute("variable_id") == "oval:ru.altx-soft.win:var:3554"
                && value.text == r"C:\Thunderbird\defaults\pref"
        }));
        let executable = objects
            .children(super::SC, "object")
            .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:49658")
            .unwrap();
        assert_eq!(executable.attribute("flag"), "complete");
        assert_eq!(executable.children(super::SC, "reference").count(), 1);
        assert!(
            executable
                .children(super::SC, "variable_value")
                .any(|value| {
                    value.attribute("variable_id") == "oval:ru.altx-soft.win:var:3669"
                        && value.text == ROOT
                })
        );

        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["version"] = json!("128.2");
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["evidence"][0]["product_version"] = json!("128.2");
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:74199").0,
            super::Outcome::True
        );
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:102247").0,
            super::Outcome::False
        );
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:141727").0,
            super::Outcome::False
        );
    }

    fn nodejs_report() -> Value {
        let mut report = super::fixture::snapshot();
        report["nodejs_home"] = json!({
            "status":"complete",
            "native":{"hive":"HKEY_LOCAL_MACHINE", "key":r"SOFTWARE\Node.js", "value":r"C:\Nodejs\"},
            "wow64":null
        });
        report["nodejs_packages"] = json!({"status":"complete"});
        report
    }

    fn nodejs_package(version: &str) -> Value {
        json!({"status":"complete", "lines":["{", format!(r#"  "_id": "dompurify@{version}""#), "}"]})
    }

    fn nodejs_collected<'a>(facts: &'a super::XmlNode, identifier: &str) -> &'a super::XmlNode {
        facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .find(|object| object.attribute("id") == identifier)
            .unwrap_or_else(|| panic!("missing collected object {identifier}"))
    }

    #[test]
    fn registry_nodejs_installed_uses_pinned_uninstall_set_and_complete_coverage() {
        // Минимальная обёртка скопирована из части снимка 09664076-ad3f-429c-a01f-9d66ccee37bc без Node.js.
        let envelope = json!({
            "platform":"windows",
            "report":{
                "platform":"windows", "architecture":"64-разрядная", "host":"DESKTOP-GICC5H1",
                "os":"Майкрософт Windows 10 для образовательных учреждений",
                "release":"10.0.19045", "build":"19045", "revision":2006,
                "installation_type":"Client", "role":"workstation", "software":[],
                "software_coverage":{"files":{"status":"complete"}, "registry":{"status":"complete"}},
                "nodejs_home":{"status":"complete", "native":null, "wow64":null},
                "nodejs_packages":{"status":"complete"}
            }
        });
        let absent = crate::inventory::windows_report(&envelope["report"]).unwrap();
        let definitions = super::fixture::nodejs_definitions();
        let facts = super::snapshot_facts(&absent, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(
            nodejs_collected(&facts, "oval:ru.altx-soft.win:obj:38687").attribute("flag"),
            "does not exist"
        );
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        let (outcome, reason) = engine.test("oval:ru.altx-soft.win:tst:41600");
        assert_eq!(outcome, super::Outcome::False);
        assert_ne!(reason, "object_missing");
        for identifier in [
            "oval:ru.altx-soft.win:def:72292",
            "oval:ru.altx-soft.win:def:96073",
        ] {
            assert_eq!(engine.definition(identifier).0, super::Outcome::False);
        }

        let mut present = absent.clone();
        present["nodejs_home"]["native"] = json!({
            "hive":"HKEY_LOCAL_MACHINE", "key":r"SOFTWARE\Node.js", "value":r"C:\Nodejs\"
        });
        present["software"].as_array_mut().unwrap().push(json!({
            "kind":"application", "name":"Node.js", "version":"24.15.0", "vendor":"Node.js Foundation",
            "evidence":[{
                "source":"registry",
                "reference":r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{943F6D8C-08E2-4F54-8E3D-623E82DC6BF0}"
            }]
        }));
        let facts = super::snapshot_facts(&present, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let record = nodejs_collected(&facts, "oval:ru.altx-soft.win:obj:38687");
        assert_eq!(record.attribute("flag"), "complete");
        assert_eq!(record.children(super::SC, "reference").count(), 1);
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:41600").0,
            super::Outcome::True
        );
        for identifier in [
            "oval:ru.altx-soft.win:def:72292",
            "oval:ru.altx-soft.win:def:96073",
        ] {
            assert_eq!(engine.definition(identifier).0, super::Outcome::False);
        }
        let item = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "registry_item")
            .find(|item| {
                item.child(super::WIN_FACTS, "name")
                    .is_some_and(|node| node.text == "DisplayName")
            })
            .unwrap();
        assert_eq!(
            item.child(super::WIN_FACTS, "value")
                .map(|node| node.text.as_str()),
            Some("Node.js")
        );
        assert_eq!(
            item.child(super::WIN_FACTS, "windows_view")
                .map(|node| node.text.as_str()),
            Some("64_bit")
        );

        for (home_status, registry_status) in [
            ("partial", "complete"),
            ("error", "complete"),
            ("unavailable", "complete"),
            ("complete", "partial"),
            ("complete", "unavailable"),
        ] {
            let mut report = absent.clone();
            report["nodejs_home"]["status"] = json!(home_status);
            report["software_coverage"]["registry"]["status"] = json!(registry_status);
            let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
            assert_eq!(
                nodejs_collected(&facts, "oval:ru.altx-soft.win:obj:38687").attribute("flag"),
                "incomplete",
                "home={home_status}, registry={registry_status}"
            );
        }
        let mut conflict = absent.clone();
        conflict["software"] = present["software"].clone();
        let facts = super::snapshot_facts(&conflict, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(
            nodejs_collected(&facts, "oval:ru.altx-soft.win:obj:38687").attribute("flag"),
            "incomplete"
        );
    }

    #[test]
    fn textfilecontent54_nodejs_absence_from_real_snapshot_envelope_is_not_object_missing() {
        // Минимальная обёртка скопирована из evidence/vmware-targets/windows10-servicing-weblogic-01-agent-snapshot-decrypted.json.
        let envelope = json!({
            "platform":"windows",
            "report":{
                "platform":"windows", "architecture":"64-разрядная", "host":"DESKTOP-GICC5H1",
                "os":"Майкрософт Windows 10 для образовательных учреждений",
                "release":"10.0.19045", "build":"19045", "revision":2006,
                "installation_type":"Client", "role":"workstation", "software":[],
                "software_coverage":{"files":{"status":"complete"}, "registry":{"status":"complete"}},
                "nodejs_home":{"status":"complete", "native":null, "wow64":null},
                "nodejs_packages":{"status":"complete"}
            }
        });
        let report = crate::inventory::windows_report(&envelope["report"]).unwrap();
        let definitions = super::fixture::nodejs_definitions();
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        for identifier in [
            "oval:ru.altx-soft.win:obj:45200",
            "oval:ru.altx-soft.win:obj:45201",
        ] {
            let record = nodejs_collected(&facts, identifier);
            assert_eq!(record.attribute("flag"), "does not exist", "{identifier}");
            assert_eq!(record.children(super::SC, "reference").count(), 0);
        }
        assert_eq!(
            facts
                .child(super::SC, "system_data")
                .unwrap()
                .children(super::IND_FACTS, "textfilecontent_item")
                .count(),
            0
        );
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        for identifier in [
            "oval:ru.altx-soft.win:tst:88622",
            "oval:ru.altx-soft.win:tst:139345",
        ] {
            let (outcome, reason) = engine.test(identifier);
            assert_eq!(outcome, super::Outcome::False, "{identifier}");
            assert_ne!(reason, "object_missing", "{identifier}");
        }
        for identifier in [
            "oval:ru.altx-soft.win:def:81839",
            "oval:ru.altx-soft.win:def:129274",
        ] {
            assert_eq!(engine.definition(identifier).0, super::Outcome::False);
        }

        for (home_status, package_status) in [
            ("partial", "complete"),
            ("complete", "partial"),
            ("complete", "error"),
            ("complete", "unavailable"),
        ] {
            let mut report = report.clone();
            report["nodejs_home"]["status"] = json!(home_status);
            report["nodejs_packages"]["status"] = json!(package_status);
            let facts =
                super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
            assert_eq!(
                nodejs_collected(&facts, "oval:ru.altx-soft.win:obj:45201").attribute("flag"),
                "incomplete",
                "home={home_status}, packages={package_status}"
            );
        }
    }

    #[test]
    fn textfilecontent54_nodejs_is_bounded_deduplicated_and_version_aware() {
        const ROOT: &str = r"C:\Nodejs\node_modules\package.json";
        const DEPTH_ONE: &str = r"C:\Nodejs\node_modules\dompurify\package.json";
        const DEPTH_ONE_CASE: &str = r"C:\Nodejs\node_modules\DOMPurify\package.json";
        const DEPTH_THREE: &str = r"C:\Nodejs\node_modules\one\two\three\package.json";
        const DEPTH_FOUR: &str = r"C:\Nodejs\node_modules\one\two\three\four\package.json";
        const OUTSIDE: &str = r"C:\Other\node_modules\dompurify\package.json";
        let definitions = super::fixture::nodejs_definitions();
        let state = definitions
            .child(super::DEF, "states")
            .unwrap()
            .children(super::IND_DEF, "textfilecontent54_state")
            .next()
            .unwrap()
            .child(super::IND_DEF, "subexpression")
            .unwrap();
        assert_eq!(state.attribute("datatype"), "version");
        assert_eq!(state.attribute("operation"), "less than");
        assert_eq!(state.text, "2.4.2");

        let mut report = nodejs_report();
        report["textfilecontent54"] = json!({
            ROOT:nodejs_package("2.4.1"),
            DEPTH_ONE:nodejs_package("2.4.1"),
            DEPTH_ONE_CASE:nodejs_package("2.4.1"),
            DEPTH_THREE:nodejs_package("2.4.1"),
            DEPTH_FOUR:nodejs_package("2.4.1"),
            OUTSIDE:nodejs_package("2.4.1")
        });
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let record = nodejs_collected(&facts, "oval:ru.altx-soft.win:obj:45201");
        assert_eq!(record.attribute("flag"), "complete");
        assert_eq!(record.children(super::SC, "reference").count(), 3);
        let items = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::IND_FACTS, "textfilecontent_item")
            .collect::<Vec<_>>();
        assert_eq!(items.len(), 3);
        let mut paths = items
            .iter()
            .map(|item| {
                let instance = item.child(super::IND_FACTS, "instance").unwrap();
                assert_eq!(instance.text, "1");
                assert_eq!(instance.attribute("datatype"), "int");
                item.child(super::IND_FACTS, "filepath")
                    .unwrap()
                    .text
                    .to_ascii_lowercase()
            })
            .collect::<Vec<_>>();
        paths.sort();
        assert_eq!(
            paths,
            vec![
                DEPTH_ONE.to_ascii_lowercase(),
                DEPTH_THREE.to_ascii_lowercase(),
                ROOT.to_ascii_lowercase()
            ]
        );
        assert!(!paths.contains(&DEPTH_FOUR.to_ascii_lowercase()));
        assert!(!paths.contains(&OUTSIDE.to_ascii_lowercase()));
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:139345").0,
            super::Outcome::True
        );

        for (version, expected) in [
            ("2.4.1", super::Outcome::True),
            ("2.4.2", super::Outcome::False),
            ("2.4.10", super::Outcome::False),
        ] {
            let mut report = nodejs_report();
            report["textfilecontent54"] = json!({DEPTH_ONE:nodejs_package(version)});
            let facts =
                super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
            let engine = super::Evaluation::new(&definitions, &facts).unwrap();
            assert_eq!(
                engine.test("oval:ru.altx-soft.win:tst:139345").0,
                expected,
                "version {version}"
            );
        }

        report["nodejs_packages"] = json!({"status":"unavailable"});
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(
            nodejs_collected(&facts, "oval:ru.altx-soft.win:obj:45201").attribute("flag"),
            "incomplete"
        );
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:139345").0,
            super::Outcome::Unknown
        );
    }

    #[test]
    fn textfilecontent54_graalvm_requires_java_home_and_release_content() {
        const PATH: &str = r"D:\GraalVM\release";
        let definitions = super::fixture::graal_definitions();
        let mut report = super::fixture::snapshot();
        report["java_home"] = json!(r"D:\GraalVM");
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:125704").0,
            super::Outcome::Unknown
        );

        report["textfilecontent54"] = json!({
            PATH:{"status":"complete", "lines":["JAVA_VERSION=\"17.0.12\"", "GRAALVM_VERSION=\"21.3.11\""]}
        });
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        for identifier in [
            "oval:ru.altx-soft.win:obj:55959",
            "oval:ru.altx-soft.win:obj:55960",
        ] {
            let record = facts
                .child(super::SC, "collected_objects")
                .unwrap()
                .children(super::SC, "object")
                .find(|object| object.attribute("id") == identifier)
                .unwrap_or_else(|| panic!("missing collected object {identifier}"));
            assert_eq!(record.attribute("flag"), "complete");
        }
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:125704").0,
            super::Outcome::True
        );
        let values = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::IND_FACTS, "textfilecontent_item")
            .filter_map(|item| item.child(super::IND_FACTS, "subexpression"))
            .map(|node| node.text.clone())
            .collect::<Vec<_>>();
        assert!(values.contains(&"17.0.12".to_owned()));
        assert!(values.contains(&"21.3.11".to_owned()));
        assert!(
            facts
                .child(super::SC, "collected_objects")
                .unwrap()
                .children(super::SC, "object")
                .filter(|object| matches!(
                    object.attribute("id"),
                    "oval:ru.altx-soft.win:obj:55959" | "oval:ru.altx-soft.win:obj:55960"
                ))
                .all(
                    |object| object.children(super::SC, "variable_value").any(|value| {
                        value.attribute("variable_id") == "oval:ru.altx-soft.win:var:5799"
                            && value.text == r"D:\GraalVM"
                    })
                )
        );

        report["textfilecontent54"][PATH] = json!({
            "status":"complete", "lines":["JAVA_VERSION=\"17.0.13\"", "GRAALVM_VERSION=\"21.3.12\""]
        });
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:125704").0,
            super::Outcome::False
        );
        report["java_home"] = Value::Null;
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:125704").0,
            super::Outcome::Unknown
        );
        report["java_home"] = json!(r"D:\GraalVM");
        report["textfilecontent54"][PATH] =
            json!({"status":"unavailable", "reason":"access_denied"});
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:125704").0,
            super::Outcome::Unknown
        );
    }

    #[test]
    fn textfilecontent54_applications_manager_requires_native_install_home_and_full_content() {
        const PATH: &str = r"D:\ManageEngine\conf\About.properties";
        let definitions = super::fixture::application_manager_definitions();
        let mut report = super::fixture::snapshot();
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"application", "name":"ManageEngine Applications Manager", "version":"16424",
            "source":"registry", "reference":r"SOFTWARE\AdventNet\ManageEngine Applications Manager",
            "install_home":r"D:\ManageEngine"
        }));
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:101344").0,
            super::Outcome::Unknown
        );

        report["textfilecontent54"] = json!({
            PATH:{"status":"complete", "lines":["product=Manager", "build.number=16424", "other=x"]}
        });
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:101344").0,
            super::Outcome::True
        );
        let text = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::IND_FACTS, "textfilecontent_item")
            .next()
            .unwrap();
        assert_eq!(
            text.child(super::IND_FACTS, "subexpression")
                .map(|node| node.text.as_str()),
            Some("16424")
        );
        let object = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:46131")
            .unwrap();
        assert!(object.children(super::SC, "variable_value").any(|value| {
            value.attribute("variable_id") == "oval:ru.altx-soft.win:var:2542" && value.text == PATH
        }));

        report["textfilecontent54"][PATH] = json!({
            "status":"complete", "lines":["product=Manager", "build.number=20000"]
        });
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:101344").0,
            super::Outcome::False
        );
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["install_home"] = Value::Null;
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:101344").0,
            super::Outcome::Unknown
        );
        report["software"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap()["install_home"] = json!(r"D:\ManageEngine");
        report["textfilecontent54"][PATH] =
            json!({"status":"unavailable", "reason":"access_denied"});
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:101344").0,
            super::Outcome::Unknown
        );
    }

    #[test]
    fn textfilecontent54_manage_engine_uses_literal_path_and_regex_capture_variable() {
        const PATH: &str = r"C:\ManageEngine\DesktopCentral_Server\logs\build-history.txt";
        let definitions = super::fixture::manage_definitions();
        let mut report = super::fixture::snapshot();
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"file", "name":"ManageEngine Desktop Central", "version":"90100",
            "evidence":[{"source":"files", "reference":PATH}]
        }));
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:43388").0,
            super::Outcome::Unknown
        );

        report["textfilecontent54"] = json!({
            PATH:{"status":"complete", "lines":["90100 addedBy QA"]}
        });
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:43268").0,
            super::Outcome::True
        );
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:43388").0,
            super::Outcome::True
        );
        let text = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::IND_FACTS, "textfilecontent_item")
            .next()
            .unwrap();
        assert_eq!(
            text.child(super::IND_FACTS, "text")
                .map(|node| node.text.as_str()),
            Some("90100 addedBy QA")
        );
        assert!(text.child(super::IND_FACTS, "subexpression").is_none());
        let variable = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::IND_FACTS, "variable_item")
            .find(|item| {
                item.child(super::IND_FACTS, "var_ref")
                    .is_some_and(|node| node.text == "oval:ru.altx-soft.win:var:38118")
            })
            .unwrap();
        assert_eq!(
            variable
                .child(super::IND_FACTS, "value")
                .map(|node| node.text.as_str()),
            Some("90100")
        );

        report["textfilecontent54"][PATH] =
            json!({"status":"complete", "lines":["90109 addedBy QA"]});
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:43388").0,
            super::Outcome::False
        );
        report["textfilecontent54"][PATH] =
            json!({"status":"unavailable", "reason":"access_denied"});
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:43388").0,
            super::Outcome::Unknown
        );
    }

    #[test]
    fn textfilecontent54_sqlite_requires_recorded_content_not_only_a_path() {
        const PATH: &str = r"C:\Program Files\WindowsApps\Microsoft.BingWeather_4.25.20211.0_x64__8wekyb3d8bbwe\sqlite3.dll";
        let definitions = super::fixture::sqlite_definitions();
        let observations = std::collections::BTreeMap::from([
            (
                "oval:ru.altx-soft.win:obj:48714".to_owned(),
                (
                    json!({"kind":"registry"}),
                    json!({"status":"complete", "value":r"C:\Program Files (x86)"}),
                ),
            ),
            (
                "oval:ru.altx-soft.win:obj:48767".to_owned(),
                (
                    json!({"kind":"registry"}),
                    json!({"status":"complete", "value":r"C:\Program Files"}),
                ),
            ),
        ]);
        let object = definitions
            .child(super::DEF, "objects")
            .unwrap()
            .children(super::IND_DEF, "textfilecontent54_object")
            .next()
            .unwrap();
        let roots = super::snapshot_variable_values(
            &definitions,
            "oval:ru.altx-soft.win:var:2088",
            &observations,
            &BTreeMap::new(),
            &mut Vec::new(),
            &mut 256,
        );
        assert_eq!(
            roots,
            Some(vec![
                r"C:\Program Files (x86)".to_owned(),
                r"C:\Program Files".to_owned()
            ])
        );
        assert!(
            super::sqlite_textfilecontent_request(object, &definitions, &observations, "64_bit")
                .is_some()
        );
        let mut report = super::fixture::snapshot();
        report["program_files"] = json!({
            "directory":r"C:\Program Files", "directory_x86":r"C:\Program Files (x86)"
        });
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"file", "name":"SQLite", "version":"3.41.0",
            "evidence":[{"source":"files", "reference":PATH}]
        }));
        let roots = super::snapshot_variable_values(
            &definitions,
            "oval:ru.altx-soft.win:var:2088",
            &observations,
            &BTreeMap::new(),
            &mut Vec::new(),
            &mut 256,
        )
        .unwrap();
        assert!(super::safe_textfile_path(PATH));
        assert_eq!(
            super::textfilecontent_paths(&report, &roots, "sqlite3.dll"),
            vec![PATH.to_owned()]
        );
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        let path_only = engine.test("oval:ru.altx-soft.win:tst:800168");
        assert_eq!(path_only.0, super::Outcome::Unknown, "{path_only:?}");

        report["textfilecontent54"] = json!({
            PATH:{"status":"complete", "lines":["SQLite version 3.41.0", "SQLite version 3.50.0"]}
        });
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        let observed = engine.test("oval:ru.altx-soft.win:tst:800168");
        assert_eq!(observed.0, super::Outcome::True, "{observed:?}");
        let items = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::IND_FACTS, "textfilecontent_item")
            .collect::<Vec<_>>();
        assert_eq!(items.len(), 2);
        for (index, item) in items.iter().enumerate() {
            assert_eq!(
                item.child(super::IND_FACTS, "filepath")
                    .map(|node| node.text.as_str()),
                Some(PATH)
            );
            assert_eq!(
                item.child(super::IND_FACTS, "instance")
                    .map(|node| node.text.as_str()),
                Some((index + 1).to_string()).as_deref()
            );
        }
        assert_eq!(
            items[0]
                .child(super::IND_FACTS, "subexpression")
                .map(|node| node.text.as_str()),
            Some("3.41.0")
        );
        assert_eq!(
            items[1]
                .child(super::IND_FACTS, "subexpression")
                .map(|node| node.text.as_str()),
            Some("3.50.0")
        );

        report["textfilecontent54"][PATH] =
            json!({"status":"unavailable", "reason":"access_denied"});
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:800168").0,
            super::Outcome::Unknown
        );
    }

    const COMPOSER_PATH: &str =
        r"C:\Users\alice\AppData\Roaming\Composer\vendor\composer\installed.json";
    const COMPOSER_JSON: &str = r#"{
  "packages": [
    {
      "name": "moodle/moodle",
      "version": "v2.6.10",
      "version_normalized": "2.6.10.0"
    },
    {
      "name": "vendor/other",
      "version": "9.9.9",
      "version_normalized": "9.9.9.0"
    },
    {
      "name": "vendor/no-normalized",
      "version": "1.0.0"
    },
    {
      "name": "vendor/neighbor",
      "version": "3.0.0",
      "version_normalized": "3.0.0.0"
    }
  ],
  "dev": false
}"#;

    fn composer_record<'a>(
        facts: &'a super::XmlNode,
        identifier: &str,
    ) -> Option<&'a super::XmlNode> {
        facts
            .child(super::SC, "collected_objects")
            .into_iter()
            .flat_map(|objects| objects.children(super::SC, "object"))
            .find(|record| record.attribute("id") == identifier)
    }

    #[test]
    fn composer_whole_file_records_keep_package_boundaries_and_dedup_profile_paths() {
        let definitions = super::fixture::composer_definitions();
        let mut report = super::fixture::snapshot();
        let evidence = json!({
            "status":"complete",
            "lines":COMPOSER_JSON.lines().collect::<Vec<_>>()
        });
        report["textfilecontent54"][COMPOSER_PATH] = evidence.clone();
        report["textfilecontent54"][COMPOSER_PATH.to_uppercase()] = evidence;
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();

        let file = composer_record(&facts, "oval:ru.altx-soft.win:obj:53364").unwrap();
        assert_eq!(file.attribute("flag"), "complete");
        assert_eq!(file.children(super::SC, "reference").count(), 1);
        let text = composer_record(&facts, "oval:ru.altx-soft.win:obj:53365").unwrap();
        assert_eq!(text.attribute("flag"), "complete");
        assert_eq!(text.children(super::SC, "reference").count(), 3);
        let items = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::IND_FACTS, "textfilecontent_item")
            .collect::<Vec<_>>();
        assert_eq!(items.len(), 3);
        assert_eq!(
            items
                .iter()
                .map(|item| item
                    .child(super::IND_FACTS, "instance")
                    .unwrap()
                    .text
                    .as_str())
                .collect::<Vec<_>>(),
            ["1", "2", "3"]
        );
        assert_eq!(
            items[0]
                .child(super::IND_FACTS, "subexpression")
                .map(|node| node.text.as_str()),
            Some("2.6.10.0")
        );
        assert!(
            items[0]
                .child(super::IND_FACTS, "text")
                .is_some_and(|node| node.text.contains(r#""name": "moodle/moodle""#))
        );
        assert!(items.iter().all(|item| {
            item.child(super::IND_FACTS, "text")
                .is_some_and(|node| !node.text.contains("vendor/no-normalized"))
        }));

        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:98251").0,
            super::Outcome::True
        );
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:98252").0,
            super::Outcome::True
        );
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:103517").0,
            super::Outcome::True
        );
    }

    #[test]
    fn composer_absent_requires_full_scoped_evidence() {
        let definitions = super::fixture::composer_definitions();
        let mut report = super::fixture::snapshot();
        report["textfilecontent54"] = json!({});
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert!(composer_record(&facts, "oval:ru.altx-soft.win:obj:53364").is_none());
        assert!(composer_record(&facts, "oval:ru.altx-soft.win:obj:53365").is_none());
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:98251").0,
            super::Outcome::Unknown
        );

        report["textfilecontent54"][COMPOSER_PATH] = json!({"status":"absent"});
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        for identifier in [
            "oval:ru.altx-soft.win:obj:53364",
            "oval:ru.altx-soft.win:obj:53365",
        ] {
            assert_eq!(
                composer_record(&facts, identifier)
                    .unwrap()
                    .attribute("flag"),
                "does not exist"
            );
        }
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:98251").0,
            super::Outcome::False
        );
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:98252").0,
            super::Outcome::False
        );
    }

    #[test]
    fn composer_unavailable_and_malformed_content_are_incomplete_without_partial_items() {
        let definitions = super::fixture::composer_definitions();
        let mut report = super::fixture::snapshot();
        report["textfilecontent54"][COMPOSER_PATH] =
            json!({"status":"unavailable", "reason":"access_denied"});
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        for identifier in [
            "oval:ru.altx-soft.win:obj:53364",
            "oval:ru.altx-soft.win:obj:53365",
        ] {
            assert_eq!(
                composer_record(&facts, identifier)
                    .unwrap()
                    .attribute("flag"),
                "incomplete"
            );
        }
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:98252").0,
            super::Outcome::Unknown
        );

        let truncated = &COMPOSER_JSON[..COMPOSER_JSON.len() - 2];
        report["textfilecontent54"][COMPOSER_PATH] = json!({
            "status":"complete", "lines":truncated.lines().collect::<Vec<_>>()
        });
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(
            composer_record(&facts, "oval:ru.altx-soft.win:obj:53364")
                .unwrap()
                .attribute("flag"),
            "complete"
        );
        assert_eq!(
            composer_record(&facts, "oval:ru.altx-soft.win:obj:53365")
                .unwrap()
                .attribute("flag"),
            "incomplete"
        );
        assert_eq!(
            facts
                .child(super::SC, "system_data")
                .unwrap()
                .children(super::IND_FACTS, "textfilecontent_item")
                .count(),
            0
        );
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:103517").0,
            super::Outcome::Unknown
        );
    }

    const WEBLOGIC_ICON: &str = r"C:\Oracle\Middleware\Oracle_Home\uninstall.ico";
    const WEBLOGIC_XML: &str = r"C:\Oracle\Middleware\Oracle_Home\wls_uninstall.xml";

    fn weblogic_registry(status: &str) -> Value {
        if status == "complete" {
            json!({"status":status, "type":"reg_sz", "value":WEBLOGIC_ICON, "lines":[WEBLOGIC_ICON]})
        } else {
            json!({"status":status})
        }
    }

    fn weblogic_xml(content: &str) -> Value {
        json!({"status":"complete", "lines":content.lines().collect::<Vec<_>>()})
    }

    fn weblogic_outcomes(facts: &super::XmlNode, definitions: &super::XmlNode) -> BTreeMap<String, String> {
        let (xml, _) = super::weblogic_materializer::recorded_results(
            facts,
            definitions,
            "WebLogic test",
            None,
        )
        .unwrap();
        let report = super::oval::document(&xml, super::oval::MAX_RESULTS_FILE, "WebLogic results").unwrap();
        report
            .descendants(super::oval::RESULTS_NS, "definition")
            .into_iter()
            .map(|row| {
                (
                    row.attribute("definition_id").to_owned(),
                    row.attribute("result").to_owned(),
                )
            })
            .collect()
    }

    #[test]
    fn scoped_and_typed_registry_evidence_must_share_one_consistent_object() {
        let definitions = super::fixture::weblogic_definitions();
        for (typed, scoped, expected) in [
            ("complete", None, "complete"),
            ("complete", Some("complete"), "complete"),
            ("absent", Some("absent"), "does not exist"),
            ("complete", Some("absent"), "incomplete"),
            ("absent", Some("complete"), "incomplete"),
            ("unavailable", Some("complete"), "incomplete"),
        ] {
            let mut report = super::fixture::snapshot();
            let mut row = weblogic_registry(typed);
            row["windows_view"] = json!("64_bit");
            row.as_object_mut().unwrap().remove("lines");
            report["registry_facts"] = json!({
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Oracle WebLogic!DisplayIcon":
                [row, {"windows_view":"32_bit","status":"unavailable"}]
            });
            if let Some(status) = scoped {
                report["textfilecontent54"][super::weblogic_materializer::REGISTRY_REFERENCE] =
                    weblogic_registry(status);
            }
            let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
            let records = facts.child(super::SC, "collected_objects").unwrap()
                .children(super::SC, "object")
                .filter(|row| row.attribute("id") == "oval:ru.altx-soft.win:obj:50215")
                .collect::<Vec<_>>();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].attribute("flag"), expected);
            assert!(super::Evaluation::new(&definitions, &facts).is_ok());
        }
    }

    #[test]
    fn weblogic_materializes_exact_xml_path_dedup_and_version_state() {
        let definitions = super::fixture::weblogic_definitions();
        let mut report = super::fixture::snapshot();
        let registry = weblogic_registry("complete");
        report["textfilecontent54"][super::weblogic_materializer::REGISTRY_REFERENCE] = registry.clone();
        report["textfilecontent54"][super::weblogic_materializer::REGISTRY_REFERENCE.to_uppercase()] = registry;
        let xml = weblogic_xml(r#"<?xml version="1.0"?><uninstall-definition version="12.2.1.3"><component/></uninstall-definition>"#);
        report["textfilecontent54"][WEBLOGIC_XML] = xml.clone();
        report["textfilecontent54"][WEBLOGIC_XML.to_uppercase()] = xml;
        report["textfilecontent54"][r"C:\other\wls_uninstall.xml"] =
            weblogic_xml(r#"<uninstall-definition version="14.1.1.0"/>"#);

        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        let registry = composer_record(&facts, "oval:ru.altx-soft.win:obj:50215").unwrap();
        assert_eq!(registry.attribute("flag"), "complete");
        assert_eq!(registry.children(super::SC, "reference").count(), 1);
        let xml = composer_record(&facts, "oval:ru.altx-soft.win:obj:50216").unwrap();
        assert_eq!(xml.attribute("flag"), "complete");
        assert_eq!(xml.children(super::SC, "reference").count(), 1);
        let bindings = xml.children(super::SC, "variable_value").collect::<Vec<_>>();
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].attribute("variable_id"), "oval:ru.altx-soft.win:var:3791");
        assert_eq!(bindings[0].text, WEBLOGIC_XML);
        let items = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::IND_FACTS, "xmlfilecontent_item")
            .collect::<Vec<_>>();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].child(super::IND_FACTS, "filepath").unwrap().text, WEBLOGIC_XML);
        assert_eq!(items[0].child(super::IND_FACTS, "xpath").unwrap().text, "uninstall-definition/@version");
        let version = items[0].child(super::IND_FACTS, "value_of").unwrap();
        assert_eq!(version.text, "12.2.1.3");
        assert_eq!(version.attribute("datatype"), "version");

        let outcomes = weblogic_outcomes(&facts, &definitions);
        assert_eq!(outcomes["oval:ru.altx-soft.win:def:80527"], "true");
        assert_eq!(outcomes["oval:ru.altx-soft.win:def:104001"], "true");
        assert_eq!(outcomes["oval:ru.altx-soft.win:def:104002"], "false");
    }

    #[test]
    fn weblogic_missing_attribute_and_malformed_xml_are_incomplete() {
        let definitions = super::fixture::weblogic_definitions();
        for content in [
            r#"<uninstall-definition><component/></uninstall-definition>"#,
            r#"<uninstall-definition version="12.2.1.3">"#,
        ] {
            let mut report = super::fixture::snapshot();
            report["textfilecontent54"][super::weblogic_materializer::REGISTRY_REFERENCE] = weblogic_registry("complete");
            report["textfilecontent54"][WEBLOGIC_XML] = weblogic_xml(content);
            let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
            assert_eq!(composer_record(&facts, "oval:ru.altx-soft.win:obj:50215").unwrap().attribute("flag"), "complete");
            let xml = composer_record(&facts, "oval:ru.altx-soft.win:obj:50216").unwrap();
            assert_eq!(xml.attribute("flag"), "incomplete", "{content}");
            assert_eq!(xml.children(super::SC, "reference").count(), 0);
            assert_eq!(weblogic_outcomes(&facts, &definitions)["oval:ru.altx-soft.win:def:104001"], "unknown");
        }
    }

    #[test]
    fn weblogic_absence_requires_complete_registry_and_file_evidence() {
        let definitions = super::fixture::weblogic_definitions();
        let mut report = super::fixture::snapshot();
        report["textfilecontent54"] = json!({});
        for (registry, xml, registry_flag, xml_flag, expected) in [
            (None, None, "incomplete", "incomplete", "unknown"),
            (Some("partial"), None, "incomplete", "incomplete", "unknown"),
            (Some("absent"), None, "does not exist", "does not exist", "false"),
            (Some("complete"), None, "complete", "incomplete", "unknown"),
            (Some("complete"), Some("absent"), "complete", "does not exist", "false"),
            (Some("complete"), Some("unavailable"), "complete", "incomplete", "unknown"),
        ] {
            report["textfilecontent54"] = json!({});
            if let Some(status) = registry {
                report["textfilecontent54"][super::weblogic_materializer::REGISTRY_REFERENCE] = weblogic_registry(status);
            }
            if let Some(status) = xml {
                report["textfilecontent54"][WEBLOGIC_XML] = json!({"status":status});
            }
            let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
            assert_eq!(composer_record(&facts, "oval:ru.altx-soft.win:obj:50215").unwrap().attribute("flag"), registry_flag);
            assert_eq!(composer_record(&facts, "oval:ru.altx-soft.win:obj:50216").unwrap().attribute("flag"), xml_flag);
            assert_eq!(weblogic_outcomes(&facts, &definitions)["oval:ru.altx-soft.win:def:104001"], expected);
        }
    }

    #[test]
    fn weblogic_invalid_icon_and_conflicting_scoped_rows_never_create_partial_items() {
        let definitions = super::fixture::weblogic_definitions();
        let mut report = super::fixture::snapshot();
        report["textfilecontent54"][super::weblogic_materializer::REGISTRY_REFERENCE] =
            json!({"status":"complete", "type":"reg_sz", "value":r"C:\Oracle\other.ico"});
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(composer_record(&facts, "oval:ru.altx-soft.win:obj:50215").unwrap().attribute("flag"), "complete");
        assert_eq!(composer_record(&facts, "oval:ru.altx-soft.win:obj:50216").unwrap().attribute("flag"), "incomplete");

        report["textfilecontent54"][super::weblogic_materializer::REGISTRY_REFERENCE.to_uppercase()] =
            json!({"status":"complete", "type":"reg_sz", "value":r"D:\WebLogic\uninstall.ico"});
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(composer_record(&facts, "oval:ru.altx-soft.win:obj:50215").unwrap().attribute("flag"), "incomplete");
        assert_eq!(facts.child(super::SC, "system_data").unwrap().children(super::WIN_FACTS, "registry_item").count(), 1);

        let mut report = super::fixture::snapshot();
        report["textfilecontent54"][super::weblogic_materializer::REGISTRY_REFERENCE] = weblogic_registry("complete");
        report["textfilecontent54"][WEBLOGIC_XML] = weblogic_xml(r#"<uninstall-definition version="12.2.1.3"/>"#);
        report["textfilecontent54"][WEBLOGIC_XML.to_uppercase()] = weblogic_xml(r#"<uninstall-definition version="14.1.1.0"/>"#);
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(composer_record(&facts, "oval:ru.altx-soft.win:obj:50216").unwrap().attribute("flag"), "incomplete");
        assert_eq!(facts.child(super::SC, "system_data").unwrap().children(super::IND_FACTS, "xmlfilecontent_item").count(), 0);
    }

    #[test]
    fn weblogic_scoped_registry_survives_windows_report_normalization() {
        let definitions = super::fixture::weblogic_definitions();
        let report = crate::inventory::windows_report(&json!({
            "platform":"windows", "host":"example", "os":"Microsoft Windows 10 Pro",
            "release":"10.0.19045", "build":"19045", "revision":2006,
            "architecture":"64-bit", "software":[],
            "software_coverage":{"files":{"status":"complete"}, "registry":{"status":"complete"}},
            "textfilecontent54":{
                super::weblogic_materializer::REGISTRY_REFERENCE:weblogic_registry("complete"),
                WEBLOGIC_XML:weblogic_xml(r#"<uninstall-definition version="12.2.1.3"/>"#)
            }
        }))
        .unwrap();
        assert_eq!(
            report["textfilecontent54"][super::weblogic_materializer::REGISTRY_REFERENCE]["lines"][0],
            WEBLOGIC_ICON
        );
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(composer_record(&facts, "oval:ru.altx-soft.win:obj:50215").unwrap().attribute("flag"), "complete");
        assert_eq!(composer_record(&facts, "oval:ru.altx-soft.win:obj:50216").unwrap().attribute("flag"), "complete");
        assert_eq!(weblogic_outcomes(&facts, &definitions)["oval:ru.altx-soft.win:def:104001"], "true");
    }

    #[test]
    fn weblogic_materializer_is_pinned_to_one_xpath_and_variable_shape() {
        let mut definitions = super::fixture::weblogic_definitions();
        definitions
            .child_mut(super::DEF, "objects")
            .unwrap()
            .children
            .iter_mut()
            .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:50216")
            .unwrap()
            .child_mut(super::IND_DEF, "xpath")
            .unwrap()
            .text = "//@version".into();
        let mut report = super::fixture::snapshot();
        report["textfilecontent54"][super::weblogic_materializer::REGISTRY_REFERENCE] = weblogic_registry("complete");
        report["textfilecontent54"][WEBLOGIC_XML] = weblogic_xml(r#"<uninstall-definition version="12.2.1.3"/>"#);
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
        assert!(composer_record(&facts, "oval:ru.altx-soft.win:obj:50215").is_none());
        assert!(composer_record(&facts, "oval:ru.altx-soft.win:obj:50216").is_none());
    }

    #[test]
    fn active_fstec_assessment_accepts_localized_architecture() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-windows-fstec-localized-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let profile = super::fixture::install(&root);
        for architecture in ["64-разрядная", "32-разрядная"] {
            let mut report = super::fixture::snapshot();
            report["architecture"] = json!(architecture);
            let assessment = super::assess_active(&report, &root).unwrap().unwrap();
            assert!(assessment.complete, "{architecture}: {}", assessment.report);
            assert_eq!(
                assessment.report["evaluation"]["parts"][0]["profile"],
                profile["profile"]
            );
            assert!(
                assessment.report["results_sha256"][profile["profile"].as_str().unwrap()]
                    .as_str()
                    .is_some_and(|value| value.len() == 64)
            );
            assert_eq!(report["software_coverage"]["files"]["status"], "complete");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn identity_requires_collected_native_ubr_and_valid_host_build() {
        let (facts, _) = fixture("file", r"C:\Windows\System32\ntdll.dll");
        let facts = crate::oval::document(&facts, crate::oval::MAX_RESULTS_FILE, "facts").unwrap();
        assert_eq!(super::snapshot_identity(&facts), Some(identity()));
        let mut changed = facts.clone();
        changed
            .child_mut(crate::oval::CHARACTERISTICS_NS, "collected_objects")
            .unwrap()
            .children[1]
            .attributes
            .insert("flag".into(), "not collected".into());
        assert_eq!(super::snapshot_identity(&changed), None);
    }

    #[test]
    fn identity_accepts_valid_unicode_netbios_hostname() {
        let (facts, _) = fixture("file", r"C:\Windows\System32\ntdll.dll");
        let mut facts = crate::oval::document(&facts, crate::oval::MAX_RESULTS_FILE, "facts").unwrap();
        facts
            .child_mut(crate::oval::CHARACTERISTICS_NS, "system_info")
            .unwrap()
            .child_mut(crate::oval::CHARACTERISTICS_NS, "primary_host_name")
            .unwrap()
            .text = "IMPAL-ПК".into();
        assert!(super::snapshot_identity(&facts).is_some());
    }

    #[test]
    fn targeted_rechecks_only_selected_rule_with_matching_identity() {
        let (facts, rules) = fixture("file", r"C:\Windows\System32\ntdll.dll");
        let mut calls = 0;
        let (_, report) = super::evaluate_targeted(&facts, &rules, &[DEFINITION.into()], |observed, plan| {
            calls += 1;
            assert_eq!(observed, &identity());
            assert_eq!(plan[0]["kind"], "file");
            Ok(json!({"identity": identity(), "facts": [{"id":0, "status":"complete", "value":"10.0.19045.2006"}]}))
        }).unwrap();
        assert_eq!(calls, 1);
        assert_eq!(report["results"].as_array().unwrap().len(), 1);
        assert_eq!(report["results"][0]["id"], DEFINITION);
        assert_eq!(report["counts"]["true"], 1);
        assert_eq!(report["evaluation"]["targeted"]["collected"], 1);
        assert_eq!(report["evaluation"]["mode"], "windows-targeted");
    }

    #[test]
    fn changed_revision_cannot_update_old_results() {
        let (facts, rules) = fixture("file", r"C:\Windows\System32\ntdll.dll");
        let error = super::evaluate_targeted(&facts, &rules, &[DEFINITION.into()], |_, _| {
            let mut changed = identity();
            changed["ubr"] = json!(2007);
            Ok(json!({"identity":changed, "facts":[]}))
        })
        .unwrap_err();
        assert!(format!("{error:?}").contains("ревизия"));
    }

    #[test]
    fn unsafe_paths_and_unsupported_registry_patterns_never_reach_collector() {
        for path in [
            r"\\host\share\example.dll",
            r"C:\Windows\System32\..\ntdll.dll",
            r"C:\Users\test.dll",
        ] {
            let (facts, rules) = fixture("file", path);
            let mut called = false;
            let (_, report) =
                super::evaluate_targeted(&facts, &rules, &[DEFINITION.into()], |_, _| {
                    called = true;
                    Ok(json!({}))
                })
                .unwrap();
            assert!(!called, "{path}");
            assert_eq!(report["counts"]["unknown"], 1);
            assert_eq!(
                report["evaluation"]["targeted"]["before"][0]["tests"][0]["method"],
                "unsupported"
            );
        }
        let (facts, rules) = fixture("registry", "");
        let rules = String::from_utf8(rules).unwrap().replace(
            "<w:name>UBR</w:name>",
            "<w:name operation=\"pattern match\">UBR</w:name>",
        );
        let mut called = false;
        let (_, report) =
            super::evaluate_targeted(&facts, rules.as_bytes(), &[DEFINITION.into()], |_, _| {
                called = true;
                Ok(json!({}))
            })
            .unwrap();
        assert!(!called);
        assert_eq!(report["counts"]["unknown"], 1);
    }

    #[test]
    fn denied_probe_keeps_unknown_and_exact_registry_probe_can_be_merged() {
        let (facts, rules) = fixture("file", r"C:\Windows\System32\ntdll.dll");
        let (_, report) = super::evaluate_targeted(&facts, &rules, &[DEFINITION.into()], |_, _| {
            Ok(json!({"identity":identity(), "facts":[{"id":0, "status":"unavailable"}]}))
        })
        .unwrap();
        assert_eq!(report["counts"]["unknown"], 1);
        assert_eq!(report["evaluation"]["targeted"]["collected"], 0);
        let (facts, rules) = fixture("registry", "");
        let (_, report) = super::evaluate_targeted(&facts, &rules, &[DEFINITION.into()], |_, plan| {
            assert_eq!(plan[0]["name"], "UBR");
            Ok(json!({"identity":identity(), "facts":[{"id":0, "status":"complete", "type":"reg_dword", "value":"2006"}]}))
        }).unwrap();
        assert_eq!(report["counts"]["true"], 1);
    }

    #[test]
    fn direct_registry_observation_separates_native_wow_and_conflicting_values() {
        let direct = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge";
        let wow = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge";
        let report = json!({"software":[
            {"kind":"application", "name":"Microsoft Edge", "version":"92.0.902.67", "evidence":[
                {"source":"registry", "reference":direct}
            ]},
            {"kind":"application", "name":"Microsoft Edge", "version":"159.0.4402.72", "source":"registry", "reference":wow}
        ]});
        assert_eq!(
            super::snapshot_registry_observation(
                &super::RecordedRegistry::new(&report), 0, direct, "DisplayVersion", 2006, "AMD64", "64_bit", "32_bit", true,
            ),
            json!({"id":0, "status":"complete", "type":"reg_sz", "value":"159.0.4402.72"})
        );
        assert_eq!(
            super::snapshot_registry_observation(
                &super::RecordedRegistry::new(&report), 1, direct, "DisplayVersion", 2006, "AMD64", "64_bit", "64_bit", true,
            ),
            json!({"id":1, "status":"complete", "type":"reg_sz", "value":"92.0.902.67"})
        );
        let mut conflict = report;
        conflict["software"].as_array_mut().unwrap().push(
            json!({"kind":"application", "name":"Microsoft Edge", "version":"160.0.0.1", "source":"registry", "reference":wow}),
        );
        assert_eq!(
            super::snapshot_registry_observation(
                &super::RecordedRegistry::new(&conflict), 2, direct, "DisplayVersion", 2006, "AMD64", "64_bit", "32_bit", true,
            )["status"],
            "unavailable"
        );
    }

    fn edge_definitions() -> super::XmlNode {
        let rules = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows">
          <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-12-15T06:40:27</c:timestamp></generator>
          <definitions>
            <definition id="oval:ru.altx-soft.win:def:66249" version="3" class="inventory"><metadata><title>Microsoft Edge (Chromium-based) is installed</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:64369"/><criterion test_ref="oval:ru.altx-soft.win:tst:64370"/></criteria></definition>
            <definition id="oval:ru.altx-soft.win:def:78825" version="6" class="vulnerability"><metadata><title>Microsoft Edge before 92.0.902.78</title><reference source="FSTEC" ref_id="BDU:2021-04238"/></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:66249"/><criterion test_ref="oval:ru.altx-soft.win:tst:86036"/></criteria></definition>
          </definitions>
          <tests>
            <w:registry_test id="oval:ru.altx-soft.win:tst:64369" version="1" check="at least one" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:47104"/></w:registry_test>
            <w:registry_test id="oval:ru.altx-soft.win:tst:64370" version="1" check="at least one" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:47105"/></w:registry_test>
            <w:registry_test id="oval:ru.altx-soft.win:tst:86036" version="1" check="at least one" check_existence="at_least_one_exists"><w:object object_ref="oval:ru.altx-soft.win:obj:47105"/><w:state state_ref="oval:ru.altx-soft.win:ste:41610"/></w:registry_test>
          </tests>
          <objects>
            <w:registry_object id="oval:ru.altx-soft.win:obj:47104" version="2"><set><object_reference>oval:ru.altx-soft.win:obj:48631</object_reference><filter action="include">oval:ru.altx-soft.win:ste:19534</filter></set></w:registry_object>
            <w:registry_object id="oval:ru.altx-soft.win:obj:47105" version="1"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key var_ref="oval:ru.altx-soft.win:var:2898" var_check="at least one"/><w:name>DisplayVersion</w:name></w:registry_object>
            <w:registry_object id="oval:ru.altx-soft.win:obj:48631" version="5"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key operation="pattern match">^Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\.*$</w:key><w:name>DisplayName</w:name></w:registry_object>
          </objects>
          <states>
            <w:registry_state id="oval:ru.altx-soft.win:ste:19534" version="1"><w:value operation="pattern match">^Microsoft Edge( Beta| Dev)?$</w:value></w:registry_state>
            <w:registry_state id="oval:ru.altx-soft.win:ste:41610" version="1"><w:value datatype="version" operation="less than">92.0.902.78</w:value></w:registry_state>
          </states>
          <variables><local_variable id="oval:ru.altx-soft.win:var:2898" version="1" datatype="string"><object_component item_field="key" object_ref="oval:ru.altx-soft.win:obj:47104"/></local_variable></variables>
        </oval_definitions>"#;
        super::oval::document(rules.as_bytes(), super::oval::MAX_DEFINITIONS_FILE, "Edge registry")
            .unwrap()
    }

    fn edge_report() -> Value {
        let mut report = super::fixture::snapshot();
        report["software"] = json!([
            {"kind":"application", "name":"Microsoft Edge", "version":"92.0.902.67", "evidence":[
                {"source":"registry", "scope":"machine", "reference":r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge"}
            ]},
            {"kind":"application", "name":"Microsoft Edge", "version":"159.0.4402.72", "evidence":[
                {"source":"registry", "scope":"machine", "reference":r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge"}
            ]}
        ]);
        report
    }

    fn edge_object<'a>(facts: &'a super::XmlNode, suffix: &str) -> &'a super::XmlNode {
        facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .find(|object| object.attribute("id") == format!("oval:ru.altx-soft.win:obj:{suffix}"))
            .expect("Edge registry object")
    }

    #[test]
    fn edge_registry_set_variable_and_version_use_only_wow6432_evidence() {
        let definitions = edge_definitions();
        let facts = super::snapshot_facts(&edge_report(), &definitions, "2026-01-01T00:00:00Z")
            .unwrap();
        for suffix in ["47104", "47105"] {
            assert_eq!(edge_object(&facts, suffix).attribute("flag"), "complete");
            assert_eq!(edge_object(&facts, suffix).children(super::SC, "reference").count(), 1);
        }
        assert_eq!(edge_object(&facts, "48631").children(super::SC, "reference").count(), 1);
        assert_eq!(
            edge_object(&facts, "47105")
                .children(super::SC, "variable_value")
                .map(|binding| binding.text.as_str())
                .collect::<Vec<_>>(),
            [r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge"]
        );
        let items = facts
            .child(super::SC, "system_data")
            .unwrap()
            .children(super::WIN_FACTS, "registry_item")
            .filter(|item| {
                item.child(super::WIN_FACTS, "key").is_some_and(|key| {
                    key.text.ends_with(r"Uninstall\Microsoft Edge")
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(items.len(), 3, "base DisplayName, filtered DisplayName and DisplayVersion");
        for item in items {
            assert_eq!(item.child(super::WIN_FACTS, "windows_view").unwrap().text, "32_bit");
            assert!(!item.child(super::WIN_FACTS, "key").unwrap().text.contains("WOW6432Node"));
        }
        let provenance = super::registry_provenance(&definitions, &facts);
        let version = provenance
            .iter()
            .find(|row| row["object"] == "oval:ru.altx-soft.win:obj:47105")
            .expect("registry provenance");
        assert_eq!(version["items"][0]["windows_view"], "32_bit");
        assert_eq!(version["items"][0]["values"][0]["value"], "159.0.4402.72");
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(engine.definition("oval:ru.altx-soft.win:def:66249").0, super::Outcome::True);
        assert_eq!(engine.definition("oval:ru.altx-soft.win:def:78825").0, super::Outcome::False);
        assert_eq!(engine.test("oval:ru.altx-soft.win:tst:86036").0, super::Outcome::False);
    }

    #[test]
    fn edge_registry_distinguishes_absence_unavailability_and_native_view() {
        let definitions = edge_definitions();
        let mut native_only = edge_report();
        native_only["software"][1]["evidence"] = json!([]);
        let facts = super::snapshot_facts(&native_only, &definitions, "2026-01-01T00:00:00Z")
            .unwrap();
        for suffix in ["47104", "47105", "48631"] {
            assert_eq!(edge_object(&facts, suffix).attribute("flag"), "does not exist");
            assert_eq!(edge_object(&facts, suffix).children(super::SC, "reference").count(), 0);
        }
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(engine.definition("oval:ru.altx-soft.win:def:66249").0, super::Outcome::False);
        assert_eq!(engine.definition("oval:ru.altx-soft.win:def:78825").0, super::Outcome::False);

        let mut unavailable = edge_report();
        unavailable["software_coverage"]["registry"]["status"] = json!("partial");
        let facts = super::snapshot_facts(&unavailable, &definitions, "2026-01-01T00:00:00Z")
            .unwrap();
        for suffix in ["47104", "47105", "48631"] {
            assert_eq!(edge_object(&facts, suffix).attribute("flag"), "incomplete");
            assert_eq!(edge_object(&facts, suffix).children(super::SC, "reference").count(), 0);
        }
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(engine.definition("oval:ru.altx-soft.win:def:66249").0, super::Outcome::Unknown);
        assert_eq!(engine.definition("oval:ru.altx-soft.win:def:78825").0, super::Outcome::Unknown);
    }

    #[test]
    fn real_edge_snapshot_projects_wow6432_registry_without_confirming_edge92() {
        let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("workspace root");
        let snapshot = std::env::var("AUDITLEDGER_QA_EDGE_SNAPSHOT")
            .or_else(|_| std::env::var("AUDITLEDGER_QA_SNAPSHOT"))
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| {
                workspace.join("evidence/vmware-targets/windows10-optimized-agent-snapshot-decrypted.json")
            });
        let state = std::env::var("AUDITLEDGER_QA_STATE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| workspace.join("qa/laptop-vm-server-data/app/state"));
        let output_override = std::env::var("AUDITLEDGER_QA_OUTPUT").ok();
        let output = output_override
            .as_ref()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!(
                    "auditledger-edge-registry-{}.json",
                    std::process::id()
                ))
            });
        let snapshot: Value = serde_json::from_slice(&std::fs::read(snapshot).unwrap()).unwrap();
        let assessment = super::assess_active(&snapshot["report"], &state).unwrap().unwrap();
        let results = assessment.report["results"].as_array().unwrap();
        let parts = assessment.report["evaluation"]["parts"].as_array().unwrap();
        let mut origins = std::collections::BTreeSet::new();
        let mut reassigned = 0u64;
        for group in ["results", "policy_results"] {
            for row in assessment.report[group].as_array().unwrap() {
                let profile = row["source_profile"].as_str().unwrap();
                assert!(parts.iter().any(|part| part["profile"] == profile
                    && part["rules_sha256"].as_str().is_some_and(|s| s.len() == 64)));
                assert!(origins.insert((
                    profile, row["id"].as_str().unwrap(), row["version"].as_str().unwrap(),
                    row["source_instance"].as_str().unwrap()
                )));
                reassigned += u64::from(row["instance"] != row["source_instance"]);
            }
        }
        assert_eq!(reassigned, parts.iter().map(|p| p["reassigned_instances"].as_u64().unwrap()).sum::<u64>());
        assert_eq!(
            results.iter().find(|row| row["id"] == "oval:ru.altx-soft.win:def:78825").unwrap()["result"],
            "false"
        );
        let registry_rows = assessment.report["evaluation"]["parts"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|part| part["registry"].as_array().into_iter().flatten())
            .collect::<Vec<_>>();
        let installed = registry_rows
            .iter()
            .find(|row| row["object"] == "oval:ru.altx-soft.win:obj:47104")
            .expect("real Edge DisplayName provenance");
        assert_eq!(installed["flag"], "complete");
        let registry = registry_rows
            .iter()
            .find(|row| row["object"] == "oval:ru.altx-soft.win:obj:47105")
            .expect("real Edge DisplayVersion provenance");
        assert_eq!(registry["items"][0]["windows_view"], "32_bit");
        assert_eq!(registry["items"][0]["values"][0]["value"], "159.0.4402.72");
        let mut evaluated = snapshot;
        evaluated["report"]["windows_oval"] = assessment.report;
        std::fs::write(&output, serde_json::to_vec(&evaluated).unwrap()).unwrap();
        if output_override.is_none() {
            std::fs::remove_file(output).unwrap();
        }
    }

    fn official_part2_definitions() -> super::XmlNode {
        let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("workspace root");
        let state = std::env::var("AUDITLEDGER_QA_STATE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| workspace.join("qa/laptop-vm-server-data/app/state"));
        let active = crate::oval_fstec::active(&state).expect("active FSTEC edition");
        let part = active["parts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|part| part["profile"] == "fstec-windows-part2")
            .expect("official FSTEC part2");
        let (rules, _) = crate::oval_fstec::resolve(
            &state,
            part["profile"].as_str().unwrap(),
            part["sha256"].as_str().unwrap(),
        )
        .unwrap();
        super::oval::document(
            &rules,
            super::oval::MAX_DEFINITIONS_FILE,
            "Official FSTEC part2",
        )
        .unwrap()
    }

    fn official_ntoskrnl_report(with_system_root: bool) -> Value {
        let mut report = super::fixture::snapshot();
        report["display_version"] = json!("22H2");
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"file", "name":"ntoskrnl.exe", "version":"10.0.19041.2006", "vendor":"Microsoft",
            "evidence":[{"source":"files", "reference":r"C:\Windows\System32\ntoskrnl.exe"}]
        }));
        if with_system_root {
            report["software"].as_array_mut().unwrap().push(json!({
                "kind":"application", "name":"SystemRoot", "version":"", "vendor":"",
                "evidence":[{"source":"registry", "reference":CURRENT_VERSION, "value":r"C:\Windows"}]
            }));
        }
        report
    }

    #[test]
    fn official_variable_path_file_uses_recorded_systemroot() {
        let definitions = official_part2_definitions();
        let facts = super::snapshot_facts(
            &official_ntoskrnl_report(true),
            &definitions,
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:94628").0,
            super::Outcome::True
        );
    }

    #[test]
    fn official_variable_path_file_without_systemroot_stays_unknown() {
        let definitions = official_part2_definitions();
        let facts = super::snapshot_facts(
            &official_ntoskrnl_report(false),
            &definitions,
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:94628").0,
            super::Outcome::Unknown
        );
    }

    #[test]
    fn official_file_set_unites_variable_children() {
        let definitions = official_part2_definitions();
        let mut report = official_ntoskrnl_report(true);
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"file", "name":"clfs.sys", "version":"10.0.19041.2006", "vendor":"Microsoft",
            "evidence":[{"source":"files", "reference":r"C:\Windows\System32\drivers\clfs.sys"}]
        }));
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z")
            .unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:96447").0,
            super::Outcome::True
        );
    }

    #[test]
    fn official_variable_file_provenance_preserves_evidence() {
        let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("workspace root");
        let state = std::env::var("AUDITLEDGER_QA_STATE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| workspace.join("qa/laptop-vm-server-data/app/state"));
        let assessment = super::assess_active(&official_ntoskrnl_report(true), &state)
            .unwrap()
            .unwrap();
        let rows = assessment.report["evaluation"]["parts"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|part| part["files"].as_array().into_iter().flatten())
            .filter(|row| row["object"] == "oval:ru.altx-soft.win:obj:48731")
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 2, "both official FSTEC parts carry this file object");
        for row in rows {
            assert_eq!(row["flag"], "complete");
            assert_eq!(row["items"][0]["filepath"], r"C:\Windows\System32\Ntoskrnl.exe");
            assert_eq!(row["items"][0]["version"], "10.0.19041.2006");
            assert_eq!(row["items"][0]["windows_view"], "64_bit");
        }
    }

    fn official_frozen_snapshot() -> Value {
        let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("workspace root");
        let snapshot = std::env::var("AUDITLEDGER_QA_DEFENDER_SNAPSHOT")
            .or_else(|_| std::env::var("AUDITLEDGER_QA_SNAPSHOT"))
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| {
                workspace.join("evidence/vmware-targets/windows10-attempt20-agent-snapshot-decrypted.json")
            });
        serde_json::from_slice(&std::fs::read(snapshot).unwrap()).unwrap()
    }

    fn official_state_root() -> std::path::PathBuf {
        let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("workspace root");
        std::env::var("AUDITLEDGER_QA_STATE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| workspace.join("qa/laptop-vm-server-data/app/state"))
    }

    fn official_part1_definitions() -> super::XmlNode {
        let state = official_state_root();
        let active = crate::oval_fstec::active(&state).expect("active FSTEC edition");
        let part = active["parts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|part| part["profile"] == "fstec-windows-part1")
            .expect("official FSTEC part1");
        let (rules, _) = crate::oval_fstec::resolve(
            &state,
            part["profile"].as_str().unwrap(),
            part["sha256"].as_str().unwrap(),
        )
        .unwrap();
        super::oval::document(
            &rules,
            super::oval::MAX_DEFINITIONS_FILE,
            "Official FSTEC part1",
        )
        .unwrap()
    }

    #[test]
    fn official_defender_rows_use_frozen_facts_and_provenance() {
        let snapshot = official_frozen_snapshot();
        let assessment = super::assess_active(&snapshot["report"], &official_state_root())
            .unwrap()
            .unwrap();
        let results = assessment.report["results"].as_array().unwrap();
        for identifier in [
            "oval:ru.altx-soft.win:def:96309",
            "oval:ru.altx-soft.win:def:98641",
            "oval:ru.altx-soft.win:def:131502",
            "oval:ru.altx-soft.win:def:91074",
        ] {
            assert_eq!(
                results.iter().find(|row| row["id"] == identifier).unwrap()["result"],
                "false",
                "{identifier} must use the recorded current Defender platform version"
            );
        }
        assert_eq!(
            results.iter().find(|row| row["id"] == "oval:ru.altx-soft.win:def:85110").unwrap()["result"],
            "false"
        );
        let rows = assessment.report["evaluation"]["parts"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|part| part["cmdlets"].as_array().into_iter().flatten())
            .filter(|row| row["object"] == "oval:ru.altx-soft.win:obj:53347")
            .collect::<Vec<_>>();
        assert!(!rows.is_empty());
        for row in rows {
            assert_eq!(row["flag"], "complete");
            assert_eq!(row["items"][0]["module_name"], "Defender");
            assert_eq!(row["items"][0]["select"]["fields"][0]["text"], "AMProductVersion");
            assert_eq!(row["items"][0]["value"]["fields"][0]["text"], "4.18.26110.10");
        }
    }

    #[test]
    fn official_defender_partial_coverage_never_creates_boolean_rows() {
        let mut snapshot = official_frozen_snapshot();
        snapshot["report"]["software_coverage"]["files"]["status"] = json!("partial");
        let definitions = official_part1_definitions();
        let facts = super::snapshot_facts(&snapshot["report"], &definitions, "2026-01-01T00:00:00Z")
            .unwrap();
        let record = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .find(|record| record.attribute("id") == "oval:ru.altx-soft.win:obj:53347")
            .unwrap();
        assert_eq!(record.attribute("flag"), "incomplete");
        assert_eq!(record.children(super::SC, "reference").count(), 0);
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        for identifier in [
            "oval:ru.altx-soft.win:def:96309",
            "oval:ru.altx-soft.win:def:98641",
            "oval:ru.altx-soft.win:def:131502",
            "oval:ru.altx-soft.win:def:91074",
        ] {
            assert_eq!(engine.definition(identifier).0, super::Outcome::Unknown, "{identifier}");
        }
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:85110").0,
            super::Outcome::False
        );
    }

    #[test]
    fn official_defender_partial_unavailable_and_missing_coverage_stay_unknown() {
        for status in [Some("partial"), Some("unavailable"), None] {
            let mut snapshot = official_frozen_snapshot();
            if let Some(status) = status {
                snapshot["report"]["software_coverage"]["files"]["status"] = json!(status);
            } else {
                snapshot["report"]["software_coverage"]["files"]
                    .as_object_mut()
                    .unwrap()
                    .remove("status");
            }
            let definitions = official_part1_definitions();
            let facts = super::snapshot_facts(&snapshot["report"], &definitions, "2026-01-01T00:00:00Z")
                .unwrap();
            let record = facts
                .child(super::SC, "collected_objects")
                .unwrap()
                .children(super::SC, "object")
                .find(|record| record.attribute("id") == "oval:ru.altx-soft.win:obj:53347")
                .unwrap();
            assert_eq!(record.attribute("flag"), "incomplete", "{status:?}");
            let engine = super::Evaluation::new(&definitions, &facts).unwrap();
            assert_eq!(
                engine.definition("oval:ru.altx-soft.win:def:96309").0,
                super::Outcome::Unknown,
                "{status:?}"
            );
        }
    }

    fn legacy_defender_definitions() -> super::XmlNode {
        super::oval::document(
            br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-12-24T00:00:00</c:timestamp></generator>
              <definitions><definition id="oval:ru.altx-soft.win:def:96309" version="1" class="vulnerability"><metadata><title>Legacy Defender fixture</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:104503"/></criteria></definition></definitions>
              <tests><w:cmdlet_test id="oval:ru.altx-soft.win:tst:104503" version="1" check="all"><w:object object_ref="oval:ru.altx-soft.win:obj:53347"/><w:state state_ref="oval:ru.altx-soft.win:ste:533470"/></w:cmdlet_test></tests>
              <objects><w:cmdlet_object id="oval:ru.altx-soft.win:obj:53347" version="1"><w:module_name xsi:nil="true"/><w:module_id xsi:nil="true"/><w:module_version xsi:nil="true" datatype="version"/><w:verb>Get</w:verb><w:noun>MpComputerStatus</w:noun><w:parameters datatype="record"/><w:select datatype="record"><field name="property">AMProductVersion</field></w:select></w:cmdlet_object></objects>
              <states><w:cmdlet_state id="oval:ru.altx-soft.win:ste:533470" version="1"><w:value datatype="record" entity_check="at least one"><field name="version" datatype="version" operation="less than">4.18.0.0</field></w:value></w:cmdlet_state></states>
              <ds:Signature/>
            </oval_definitions>"#,
            super::oval::MAX_DEFINITIONS_FILE,
            "Legacy Defender cmdlet",
        )
        .unwrap()
    }

    #[test]
    fn legacy_defender_service_only_is_absence_not_incomplete_collection() {
        let mut report = super::fixture::snapshot();
        report["build"] = json!("7601");
        report["release"] = json!("6.1.7601");
        report["software"] = json!([]);
        report["audit"]["sections"]["defender"] = json!({
            "status":"partial",
            "value":{
                "installed":true,
                "service_state":"Stopped",
                "start_mode":"Manual",
                "source":"Win32_Service"
            }
        });
        let definitions = legacy_defender_definitions();
        let facts = super::snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z")
            .unwrap();
        let record = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .find(|record| record.attribute("id") == "oval:ru.altx-soft.win:obj:53347")
            .unwrap();

        assert_eq!(record.attribute("flag"), "does not exist");
        assert_eq!(record.children(super::SC, "reference").count(), 0);
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:104503").0,
            super::Outcome::False
        );
    }

    #[test]
    fn official_defender_without_evidence_stays_unknown() {
        let mut snapshot = official_frozen_snapshot();
        snapshot["report"]["software"] = json!([]);
        let definitions = official_part1_definitions();
        let facts = super::snapshot_facts(&snapshot["report"], &definitions, "2026-01-01T00:00:00Z")
            .unwrap();
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.definition("oval:ru.altx-soft.win:def:96309").0,
            super::Outcome::Unknown
        );
    }

    #[test]
    fn official_defender_materializer_collects_product_version() {
        let snapshot = official_frozen_snapshot();
        let definitions = official_part1_definitions();
        let object = definitions
            .child(super::DEF, "objects")
            .unwrap()
            .children
            .iter()
            .find(|object| object.attribute("id") == "oval:ru.altx-soft.win:obj:53347")
            .unwrap();
        assert!(super::defender_cmdlet_object(object));
        let facts = super::snapshot_facts(&snapshot["report"], &definitions, "2026-01-01T00:00:00Z")
            .unwrap();
        let record = facts
            .child(super::SC, "collected_objects")
            .unwrap()
            .children(super::SC, "object")
            .find(|record| record.attribute("id") == "oval:ru.altx-soft.win:obj:53347")
            .unwrap();
        assert_eq!(record.attribute("flag"), "complete");
        let engine = super::Evaluation::new(&definitions, &facts).unwrap();
        assert_eq!(
            engine.test("oval:ru.altx-soft.win:tst:104503").0,
            super::Outcome::False
        );
    }
}
