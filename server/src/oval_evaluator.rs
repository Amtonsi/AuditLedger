use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

use chrono::{SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    auth::AuthError,
    oval::{self, XmlNode},
    oval_altex::{self, Evaluation},
};

static HEAVY_EVALUATION: Mutex<()> = Mutex::new(());

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}
fn sha256(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn oscap() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("AUDIT_OSCAP")
        .map(PathBuf::from)
        .filter(|path| path.is_file())
    {
        return Some(path);
    }
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        for name in if cfg!(windows) {
            &["oscap.exe", "oscap"][..]
        } else {
            &["oscap"][..]
        } {
            let candidate = directory.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

pub(crate) fn coverage(definitions: &XmlNode, characteristics: &XmlNode) -> Value {
    let mut flags = BTreeMap::<(String, String), BTreeSet<String>>::new();
    if let Some(objects) = characteristics.child(oval::CHARACTERISTICS_NS, "collected_objects") {
        for row in objects.children(oval::CHARACTERISTICS_NS, "object") {
            flags
                .entry((
                    row.attribute("id").to_owned(),
                    row.attribute("version").to_owned(),
                ))
                .or_default()
                .insert(row.attribute("flag").to_owned());
        }
    }
    let mut counts = BTreeMap::<&str, u64>::new();
    let mut examples = Vec::new();
    if let Some(objects) = definitions.child(oval::DEFINITIONS_NS, "objects") {
        for object in &objects.children {
            let identity = (
                object.attribute("id").to_owned(),
                object.attribute("version").to_owned(),
            );
            let status = match flags.get(&identity) {
                None => "missing",
                Some(statuses)
                    if statuses.iter().all(|flag| {
                        matches!(
                            flag.as_str(),
                            "complete" | "does not exist" | "not applicable"
                        )
                    }) =>
                {
                    "available"
                }
                _ => "incomplete",
            };
            *counts.entry(status).or_default() += 1;
            if status != "available" && examples.len() < 100 {
                examples.push(json!({"id": identity.0, "version": identity.1, "status": status}));
            }
        }
    }
    json!({"available": counts.get("available").copied().unwrap_or(0),
           "incomplete": counts.get("incomplete").copied().unwrap_or(0),
           "missing": counts.get("missing").copied().unwrap_or(0), "examples": examples})
}

pub(crate) fn remove_custom_items(facts: &mut XmlNode) -> bool {
    let Some(data) = facts.child_mut(oval::CHARACTERISTICS_NS, "system_data") else {
        return false;
    };
    let removed = data
        .children
        .iter()
        .filter(|item| oval_altex::ALT_FACTS.contains(&item.namespace.as_str()))
        .map(|item| item.attribute("id").to_owned())
        .collect::<BTreeSet<_>>();
    if removed.is_empty() {
        return false;
    }
    data.children
        .retain(|item| !oval_altex::ALT_FACTS.contains(&item.namespace.as_str()));
    if let Some(objects) = facts.child_mut(oval::CHARACTERISTICS_NS, "collected_objects") {
        objects.children.retain(|object| {
            !object
                .children(oval::CHARACTERISTICS_NS, "reference")
                .any(|reference| removed.contains(reference.attribute("item_ref")))
        });
    }
    true
}

pub(crate) fn escape(value: &str, attribute: bool) -> String {
    let mut output = value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    if attribute {
        output = output
            .replace('"', "&quot;")
            .replace('\r', "&#13;")
            .replace('\n', "&#10;")
            .replace('\t', "&#9;");
    }
    output
}

pub(crate) fn recorded_results(
    characteristics: &XmlNode,
    definitions: &XmlNode,
    product: &str,
    identifiers: Option<&[String]>,
) -> Result<(Vec<u8>, BTreeMap<String, Vec<Value>>), AuthError> {
    let engine = Evaluation::new(definitions, characteristics)?;
    if engine.definitions.len() > oval::MAX_DEFINITIONS {
        return Err(invalid("Слишком много определений OVAL."));
    }
    let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<oval_results xmlns=\"{}\" xmlns:c=\"{}\"><generator><c:product_name>{}</c:product_name><c:timestamp>{timestamp}</c:timestamp></generator><results><system><definitions>",
        oval::RESULTS_NS,
        oval::COMMON_NS,
        escape(product, false)
    );
    let mut provenance = BTreeMap::new();
    for (identifier, definition) in &engine.definitions {
        if identifiers.is_some_and(|selected| !selected.contains(identifier)) {
            continue;
        }
        let (status, details) = engine.definition(identifier);
        xml.push_str(&format!(
            "<definition definition_id=\"{}\" version=\"{}\" result=\"{}\"/>",
            escape(identifier, true),
            escape(definition.attribute("version"), true),
            status.as_str()
        ));
        provenance.insert(
            identifier.clone(),
            details
                .into_iter()
                .filter(|item| {
                    item["id"]
                        .as_str()
                        .is_some_and(|id| oval::valid_id(id, "tst"))
                })
                .collect::<Vec<_>>(),
        );
    }
    xml.push_str("</definitions></system></results></oval_results>");
    Ok((xml.into_bytes(), provenance))
}

pub(crate) fn compact_directives(definitions: &XmlNode) -> Vec<u8> {
    let recorded = definitions
        .path(&[
            (oval::DEFINITIONS_NS, "generator"),
            (oval::COMMON_NS, "schema_version"),
        ])
        .map(|node| node.text.trim())
        .unwrap_or("");
    let valid_version = recorded.strip_prefix('5').is_some_and(|rest| {
        let parts = rest.split('.').collect::<Vec<_>>();
        (1..=3).contains(&parts.len())
            && parts.iter().all(|part| {
                (1..=3).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
            })
    });
    let version = if valid_version { recorded } else { "5.11.1" };
    let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<oval_directives xmlns=\"http://oval.mitre.org/XMLSchema/oval-directives-5\" xmlns:c=\"{}\" xmlns:r=\"{}\"><generator><c:product_name>AuditLedger</c:product_name><c:schema_version>{version}</c:schema_version><c:timestamp>{timestamp}</c:timestamp></generator><directives include_source_definitions=\"false\">",
        oval::COMMON_NS,
        oval::RESULTS_NS
    );
    for status in oval::RESULTS {
        let name = status.replace(' ', "_");
        let content = if *status == "true" { "full" } else { "thin" };
        xml.push_str(&format!(
            "<r:definition_{name} reported=\"true\" content=\"{content}\"/>"
        ));
    }
    xml.push_str("</directives></oval_directives>");
    xml.into_bytes()
}

fn serialize_document(root: &XmlNode) -> Vec<u8> {
    fn write_node(node: &XmlNode, output: &mut String) {
        output.push('<');
        output.push_str(&node.name);
        if !node.namespace.is_empty() {
            output.push_str(&format!(" xmlns=\"{}\"", escape(&node.namespace, true)));
        }
        if node.attributes.keys().any(|key| key.starts_with("xsi:")) {
            output.push_str(" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"");
        }
        for (key, value) in &node.attributes {
            if key == "xmlns" || key.starts_with("xmlns:") || key.starts_with("xsi:") {
                continue;
            }
            output.push_str(&format!(" {key}=\"{}\"", escape(value, true)));
        }
        for (key, value) in &node.attributes {
            if key.starts_with("xsi:") {
                output.push_str(&format!(" {key}=\"{}\"", escape(value, true)));
            }
        }
        if node.children.is_empty() && node.text.is_empty() {
            output.push_str("/>");
            return;
        }
        output.push('>');
        output.push_str(&escape(&node.text, false));
        for child in &node.children {
            write_node(child, output);
        }
        output.push_str(&format!("</{}>", node.name));
    }
    let mut output = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n".to_owned();
    write_node(root, &mut output);
    output.into_bytes()
}

struct TemporaryDirectory(PathBuf);
impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temporary_directory() -> Result<TemporaryDirectory, AuthError> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| AuthError::Unavailable)?;
    let path = std::env::temp_dir().join(format!(
        "auditledger-oval-{}",
        data_encoding::HEXLOWER.encode(&random)
    ));
    fs::create_dir(&path).map_err(|_| AuthError::Unavailable)?;
    Ok(TemporaryDirectory(path))
}

fn write_file(path: &Path, data: &[u8]) -> Result<(), AuthError> {
    fs::write(path, data).map_err(|_| AuthError::Unavailable)
}

fn openscap_results(
    facts: &[u8],
    rules: &[u8],
    definitions: &XmlNode,
) -> Result<Vec<u8>, AuthError> {
    let executable = oscap().ok_or(AuthError::Unavailable)?;
    let directory = temporary_directory()?;
    let definition_path = directory.0.join("definitions.xml");
    let facts_path = directory.0.join("facts.xml");
    let results_path = directory.0.join("results.xml");
    let directives_path = directory.0.join("directives.xml");
    write_file(&definition_path, rules)?;
    write_file(&facts_path, facts)?;
    write_file(&directives_path, &compact_directives(definitions))?;
    let mut command = Command::new(executable);
    command
        .args(["oval", "analyse", "--directives"])
        .arg(&directives_path)
        .arg("--results")
        .arg(&results_path)
        .arg(&definition_path)
        .arg(&facts_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .current_dir(&directory.0);
    command.env_clear();
    for key in ["SYSTEMROOT", "WINDIR", "LANG", "LC_ALL"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child = command.spawn().map_err(|_| AuthError::Unavailable)?;
    let deadline = Instant::now() + Duration::from_secs(45);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(100)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AuthError::Unavailable);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AuthError::Unavailable);
            }
        }
    };
    if !status.success() {
        return Err(invalid(
            "OpenSCAP не смог обработать определения или характеристики узла.",
        ));
    }
    let file = fs::File::open(&results_path)
        .map_err(|_| invalid("OpenSCAP не создал файл результатов OVAL."))?;
    let mut data = Vec::new();
    file.take((oval::MAX_RESULTS_FILE + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| AuthError::Unavailable)?;
    if data.len() > oval::MAX_RESULTS_FILE {
        return Err(invalid("Файл OVAL Results превышает 16 МиБ."));
    }
    Ok(data)
}

fn evaluate_documents(
    facts: &[u8],
    rules: &[u8],
    platform: Option<&str>,
) -> Result<(Vec<u8>, Value), AuthError> {
    let characteristics = oval::document(
        facts,
        oval::MAX_RESULTS_FILE,
        "Файл узла должен содержать OVAL System Characteristics без внешних включений.",
    )?;
    if !characteristics.is(oval::CHARACTERISTICS_NS, "oval_system_characteristics") {
        return Err(invalid(
            "Файл узла должен содержать OVAL System Characteristics без внешних включений.",
        ));
    }
    let definitions = oval::document(
        rules,
        oval::MAX_DEFINITIONS_FILE,
        "Ожидается OVAL Definitions до 160 МиБ без внешних включений.",
    )?;
    if !definitions.is(oval::DEFINITIONS_NS, "oval_definitions") {
        return Err(invalid(
            "Ожидается OVAL Definitions до 160 МиБ без внешних включений.",
        ));
    }
    let facts_coverage = coverage(&definitions, &characteristics);
    let (mode, product) = if Evaluation::configured(&definitions) {
        ("altex-recorded", "AuditLedger ALTEX")
    } else if platform == Some("windows")
        || platform.is_none() && Evaluation::has_windows_tests(&definitions) && oscap().is_none()
    {
        ("windows-recorded", "AuditLedger Windows OVAL")
    } else {
        ("", "")
    };
    let (data, provenance) = if mode.is_empty() {
        let mut standard_characteristics = characteristics.clone();
        let cleaned = if remove_custom_items(&mut standard_characteristics) {
            Some(serialize_document(&standard_characteristics))
        } else {
            None
        };
        (
            openscap_results(cleaned.as_deref().unwrap_or(facts), rules, &definitions)?,
            BTreeMap::new(),
        )
    } else {
        let (data, provenance) = recorded_results(&characteristics, &definitions, product, None)?;
        (data, provenance)
    };
    let mut report = oval::parse(&data, Some(rules))?;
    if !mode.is_empty() {
        for rows in ["results", "policy_results"] {
            for row in report[rows].as_array_mut().into_iter().flatten() {
                if let Some(tests) = provenance.get(row["id"].as_str().unwrap_or("")) {
                    row["tests"] = json!(tests);
                }
            }
        }
    }
    let info = characteristics.child(oval::CHARACTERISTICS_NS, "system_info");
    for (key, value) in oval::system_metadata(info) {
        report[key] = value;
    }
    let mut evaluation = Map::new();
    evaluation.insert("facts_sha256".into(), json!(sha256(facts)));
    evaluation.insert("definitions_sha256".into(), json!(sha256(rules)));
    let facts_at = characteristics
        .path(&[
            (oval::CHARACTERISTICS_NS, "generator"),
            (oval::COMMON_NS, "timestamp"),
        ])
        .map(|node| oval::label(&node.text, 64))
        .unwrap_or_default();
    evaluation.insert("facts_at".into(), json!(facts_at));
    if ["available", "incomplete", "missing"]
        .iter()
        .any(|key| facts_coverage[key].as_u64().unwrap_or(0) > 0)
    {
        evaluation.insert("coverage".into(), facts_coverage);
    }
    if !mode.is_empty() {
        evaluation.insert("mode".into(), json!(mode));
    }
    report["evaluation"] = Value::Object(evaluation);
    Ok((data, report))
}

pub(crate) fn evaluate(
    facts: &[u8],
    rules: &[u8],
    platform: Option<&str>,
) -> Result<(Vec<u8>, Value), AuthError> {
    if rules.len() > 48 * 1024 * 1024 {
        let _guard = HEAVY_EVALUATION
            .lock()
            .map_err(|_| AuthError::Unavailable)?;
        evaluate_documents(facts, rules, platform)
    } else {
        evaluate_documents(facts, rules, platform)
    }
}

#[cfg(test)]
mod tests {
    const FACTS: &str = r#"<oval_system_characteristics xmlns="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#windows" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5">
<generator><c:timestamp>2025-01-01T03:00:00Z</c:timestamp></generator><system_info><os_name>Windows 11</os_name><primary_host_name>lab.example</primary_host_name><interfaces><interface><ip_address>192.0.2.25</ip_address></interface></interfaces></system_info>
<collected_objects><object id="oval:fixture:obj:1" version="1" flag="complete"><reference item_ref="1"/></object></collected_objects>
<system_data><w:file_item id="1"><w:version datatype="version">2.1</w:version></w:file_item></system_data></oval_system_characteristics>"#;
    const RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5">
<generator><c:schema_version>5.11.1</c:schema_version></generator><definitions><definition id="oval:fixture:def:1" version="3" class="vulnerability"><metadata><title>Example rule</title><reference ref_id="CVE-2099-0001"/></metadata><criteria><criterion test_ref="oval:fixture:tst:1"/></criteria></definition></definitions>
<tests><w:file_test id="oval:fixture:tst:1" version="1" check="all"><w:object object_ref="oval:fixture:obj:1"/><w:state state_ref="oval:fixture:ste:1"/></w:file_test></tests>
<objects><w:file_object id="oval:fixture:obj:1" version="1"><w:filepath>C:\Example.dll</w:filepath></w:file_object></objects>
<states><w:file_state id="oval:fixture:ste:1" version="1"><w:version datatype="version" operation="greater than or equal">2.0</w:version></w:file_state></states></oval_definitions>"#;

    #[test]
    fn recorded_windows_results_include_provenance_hashes_and_coverage() {
        let (data, report) =
            super::evaluate(FACTS.as_bytes(), RULES.as_bytes(), Some("windows")).unwrap();
        assert!(
            String::from_utf8(data)
                .unwrap()
                .contains("AuditLedger Windows OVAL")
        );
        assert_eq!(report["host"], "lab.example");
        assert_eq!(report["addresses"], serde_json::json!(["192.0.2.25"]));
        assert_eq!(report["counts"]["true"], 1);
        assert_eq!(report["results"][0]["tests"][0]["reason"], "comparison");
        assert_eq!(report["evaluation"]["mode"], "windows-recorded");
        assert_eq!(report["evaluation"]["facts_at"], "2025-01-01T03:00:00Z");
        assert_eq!(
            report["evaluation"]["facts_sha256"].as_str().unwrap().len(),
            64
        );
        assert_eq!(
            report["evaluation"]["definitions_sha256"]
                .as_str()
                .unwrap()
                .len(),
            64
        );
        assert_eq!(report["evaluation"]["coverage"]["available"], 1);
    }

    #[test]
    fn coverage_distinguishes_missing_and_incomplete_objects() {
        let facts = crate::oval::document(
            FACTS
                .replace("flag=\"complete\"", "flag=\"incomplete\"")
                .as_bytes(),
            crate::oval::MAX_RESULTS_FILE,
            "facts",
        )
        .unwrap();
        let rules =
            crate::oval::document(RULES.as_bytes(), crate::oval::MAX_DEFINITIONS_FILE, "rules")
                .unwrap();
        let coverage = super::coverage(&rules, &facts);
        assert_eq!(coverage["incomplete"], 1);
        assert_eq!(coverage["examples"][0]["id"], "oval:fixture:obj:1");
        let facts = crate::oval::document(
            FACTS
                .replace(
                    "oval:fixture:obj:1\" version=\"1\" flag=\"complete\"",
                    "oval:fixture:obj:2\" version=\"1\" flag=\"complete\"",
                )
                .as_bytes(),
            crate::oval::MAX_RESULTS_FILE,
            "facts",
        )
        .unwrap();
        let coverage = super::coverage(&rules, &facts);
        assert_eq!(coverage["missing"], 1);
    }

    #[test]
    fn compact_directives_request_all_six_result_classes() {
        let rules =
            crate::oval::document(RULES.as_bytes(), crate::oval::MAX_DEFINITIONS_FILE, "rules")
                .unwrap();
        let directives = super::compact_directives(&rules);
        let text = String::from_utf8(directives).unwrap();
        assert!(text.contains("include_source_definitions=\"false\""));
        for status in [
            "true",
            "false",
            "unknown",
            "error",
            "not_evaluated",
            "not_applicable",
        ] {
            assert!(text.contains(&format!("definition_{status}")), "{status}");
        }
        assert!(text.contains("content=\"full\""));
        assert!(text.matches("content=\"thin\"").count() >= 5);
    }

    #[test]
    fn removes_altex_items_and_their_collected_references_before_external_evaluation() {
        let custom = FACTS.replace(
            "xmlns:w=\"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#windows\"",
            "xmlns:w=\"http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#alxt\"",
        );
        let mut facts =
            crate::oval::document(custom.as_bytes(), crate::oval::MAX_RESULTS_FILE, "facts")
                .unwrap();
        assert!(super::remove_custom_items(&mut facts));
        assert!(
            facts
                .child(crate::oval::CHARACTERISTICS_NS, "system_data")
                .unwrap()
                .children
                .is_empty()
        );
        assert!(
            facts
                .child(crate::oval::CHARACTERISTICS_NS, "collected_objects")
                .unwrap()
                .children
                .is_empty()
        );
    }
}
