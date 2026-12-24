use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use chrono::{SecondsFormat, Utc};
use fancy_regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    auth::AuthError,
    oval::{self, XmlNode},
    oval_evaluator::escape,
};

const DEF: &str = oval::DEFINITIONS_NS;
const SC: &str = oval::CHARACTERISTICS_NS;
const COMMON: &str = oval::COMMON_NS;
const LINUX_DEF: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5#linux";
const LINUX_SC: &str = "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#linux";
const IND_DEF: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent";
const IND_SC: &str = "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#independent";

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}
fn text(value: Option<&Value>) -> &str {
    value.and_then(Value::as_str).unwrap_or("")
}
fn package_name(value: &str) -> bool {
    (1..=240).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.+-".contains(&byte))
}

pub(crate) fn package_fields(row: &Value, manager: &str) -> Result<Value, AuthError> {
    if !matches!(manager, "rpm" | "dpkg") {
        return Err(invalid("Неизвестный менеджер пакетов Linux."));
    }
    let evr = text(row.get("version"));
    let (epoch, base, explicit_epoch) = match evr.split_once(':') {
        Some((epoch, base)) => (epoch, base, true),
        None => ("0", evr, false),
    };
    let (upstream, release) = match base.rsplit_once('-') {
        Some((upstream, release)) => (upstream, release),
        None => (base, ""),
    };
    let name = text(row.get("name"))
        .split_once(':')
        .map_or(text(row.get("name")), |(name, _)| name);
    Ok(
        json!({"name": name, "arch": text(row.get("architecture")), "epoch": epoch,
        "release": release, "version": upstream,
        "evr": if explicit_epoch || manager == "dpkg" { evr.to_owned() } else { format!("0:{evr}") }}),
    )
}

fn plain_value<'a>(
    object: &'a XmlNode,
    namespace: &str,
    name: &str,
    operation: &str,
) -> Option<&'a str> {
    object
        .child(namespace, name)
        .filter(|node| {
            node.children.is_empty()
                && node
                    .attributes
                    .get("operation")
                    .map_or("equals", String::as_str)
                    == operation
                && !node.attributes.contains_key("var_ref")
        })
        .map(|node| node.text.as_str())
}

fn release_pattern(path: &str, pattern: &str) -> bool {
    match path {
        "/etc/os-release" => matches!(
            pattern,
            r#"^NAME="(.*)"\s*$"# | r#"^VERSION_ID="?(.*?)"?\s*$"#
        ),
        "/etc/astra_version" => {
            matches!(pattern, r"^([\d+\.]+)$" | r"^SE ([\d+\.]+) \(smolensk\)$")
        }
        "/etc/astra/build_version" | "/etc/astra/hotfix_version" | "/etc/astra_license" => {
            matches!(pattern, r"^(.+)$" | r"^DESCRIPTION=(.+)$")
                && (path != "/etc/astra_license" || pattern == r"^DESCRIPTION=(.+)$")
                && (path == "/etc/astra_license" || pattern == r"^(.+)$")
        }
        _ => false,
    }
}

fn release_values(object: &XmlNode, report: &Value) -> Option<Vec<Vec<(String, String)>>> {
    let allowed = [
        "filepath",
        "path",
        "filename",
        "pattern",
        "behaviors",
        "instance",
    ];
    if object
        .children
        .iter()
        .any(|node| node.namespace != IND_DEF || !allowed.contains(&node.name.as_str()))
    {
        return None;
    }
    let directory = plain_value(object, IND_DEF, "path", "equals");
    let filename = plain_value(object, IND_DEF, "filename", "equals");
    let combined = match (directory, filename) {
        (Some(directory), Some(filename)) => format!("{directory}/{filename}"),
        _ => String::new(),
    };
    let path = plain_value(object, IND_DEF, "filepath", "equals")
        .filter(|path| !path.is_empty())
        .unwrap_or(&combined);
    let pattern = plain_value(object, IND_DEF, "pattern", "pattern match")?;
    if !release_pattern(path, pattern)
        || plain_value(object, IND_DEF, "instance", "equals") != Some("1")
    {
        return None;
    }
    let expression = Regex::new(pattern).ok()?;
    let lines = report.get("release_facts")?.get(path)?.as_array()?;
    let mut rows = Vec::new();
    for line in lines.iter().filter_map(Value::as_str) {
        let Ok(Some(captures)) = expression.captures(line) else {
            continue;
        };
        let Some(subexpression) = captures.get(1) else {
            continue;
        };
        let (parent, name) = path.rsplit_once('/')?;
        rows.push(vec![
            ("filepath".into(), path.into()),
            ("path".into(), parent.into()),
            ("filename".into(), name.into()),
            ("pattern".into(), pattern.into()),
            ("instance".into(), (rows.len() + 1).to_string()),
            ("text".into(), line.into()),
            ("subexpression".into(), subexpression.as_str().into()),
        ]);
        if rows.len() == 1 {
            break;
        }
    }
    if rows.is_empty() { None } else { Some(rows) }
}

fn field(name: &str, value: &str, datatype: Option<&str>) -> String {
    let datatype = datatype
        .map(|value| format!(" datatype=\"{}\"", escape(value, true)))
        .unwrap_or_default();
    format!("<{name}{datatype}>{}</{name}>", escape(value, false))
}

pub(crate) fn characteristics(
    definitions: &XmlNode,
    report: &Value,
    facts_at: &str,
) -> Result<Vec<u8>, AuthError> {
    let manager = text(report.get("manager"));
    let (kind, datatype) = match manager {
        "rpm" => ("rpminfo", "evr_string"),
        "dpkg" => ("dpkginfo", "debian_evr_string"),
        _ => return Err(invalid("Профиль Linux должен использовать RPM или DPKG.")),
    };
    for field_name in ["os", "release", "architecture", "host"] {
        if report.get(field_name).and_then(Value::as_str).is_none() {
            return Err(invalid(
                "Отчёт Linux не содержит обязательные данные системы.",
            ));
        }
    }
    let warnings = report
        .get("warnings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<BTreeSet<_>>();
    let mut incomplete =
        warnings.contains("software_unavailable") || warnings.contains("software_truncated");
    let mut packages = BTreeMap::<String, Vec<Vec<(String, String)>>>::new();
    for row in report
        .get("software")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let entry = package_fields(row, manager)?;
        let name = entry["name"].as_str().unwrap_or("").to_owned();
        if !package_name(&name)
            || entry["version"].as_str().unwrap_or("").is_empty()
            || !entry["epoch"].as_str().is_some_and(|epoch| {
                !epoch.is_empty() && epoch.bytes().all(|byte| byte.is_ascii_digit())
            })
        {
            incomplete = true;
        }
        packages.entry(name).or_default().push(
            ["name", "arch", "epoch", "release", "version", "evr"]
                .into_iter()
                .map(|field| (field.into(), entry[field].as_str().unwrap_or("").into()))
                .collect(),
        );
    }
    let os_name = report
        .get("distribution")
        .and_then(Value::as_str)
        .unwrap_or(text(report.get("os")));
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<oval_system_characteristics xmlns=\"{SC}\" xmlns:c=\"{COMMON}\" xmlns:l=\"{LINUX_SC}\" xmlns:i=\"{IND_SC}\"><generator><c:product_name>AuditLedger</c:product_name><c:schema_version>5.11.1</c:schema_version><c:timestamp>{}</c:timestamp></generator><system_info>",
        escape(facts_at, false)
    );
    for (name, value) in [
        ("os_name", os_name),
        ("os_version", text(report.get("release"))),
        ("architecture", text(report.get("architecture"))),
        ("primary_host_name", text(report.get("host"))),
    ] {
        xml.push_str(&field(name, value, None));
    }
    xml.push_str("<interfaces/></system_info><collected_objects>");
    let mut items = String::new();
    let mut emitted = BTreeMap::<String, String>::new();
    let Some(objects) = definitions.child(DEF, "objects") else {
        return Err(invalid("OVAL Definitions не содержит раздел objects."));
    };
    for object in &objects.children {
        let rows = if object.is(LINUX_DEF, &format!("{kind}_object"))
            && object.children.len() == 1
            && !incomplete
        {
            plain_value(object, LINUX_DEF, "name", "equals")
                .filter(|name| package_name(name))
                .map(|name| packages.get(name).cloned().unwrap_or_default())
        } else if object.is(IND_DEF, "family_object") && object.children.is_empty() {
            Some(vec![vec![("family".into(), "unix".into())]])
        } else if object.is(IND_DEF, "textfilecontent54_object") {
            release_values(object, report)
        } else {
            None
        };
        let Some(rows) = rows else {
            continue;
        };
        xml.push_str(&format!(
            "<object id=\"{}\" version=\"{}\" flag=\"{}\">",
            escape(object.attribute("id"), true),
            escape(object.attribute("version"), true),
            if rows.is_empty() {
                "does not exist"
            } else {
                "complete"
            }
        ));
        let (namespace, prefix, item_name) = if object.namespace == LINUX_DEF {
            (LINUX_SC, "l", kind)
        } else if object.name == "family_object" {
            (IND_SC, "i", "family")
        } else {
            (IND_SC, "i", "textfilecontent")
        };
        for fields in rows {
            let mut item = format!("<{prefix}:{item_name}_item");
            let key = format!(
                "{}:{namespace}:{}",
                item_name,
                fields
                    .iter()
                    .map(|(name, value)| format!("{name}={value}"))
                    .collect::<Vec<_>>()
                    .join("\u{1}")
            );
            let next_id = (emitted.len() + 1).to_string();
            let item_id = emitted.entry(key).or_insert_with(|| {
                item.push_str(&format!(" id=\"{}\" status=\"exists\">", next_id));
                for (name, value) in fields {
                    if !value.is_empty() {
                        let datatype = if name == "evr" {
                            Some(datatype)
                        } else if name == "instance" {
                            Some("int")
                        } else {
                            None
                        };
                        item.push_str(&field(&format!("{prefix}:{name}"), &value, datatype));
                    }
                }
                item.push_str(&format!("</{prefix}:{item_name}_item>"));
                items.push_str(&item);
                next_id
            });
            xml.push_str(&format!(
                "<reference item_ref=\"{}\"/>",
                escape(item_id, true)
            ));
        }
        xml.push_str("</object>");
    }
    xml.push_str("</collected_objects><system_data>");
    xml.push_str(&items);
    xml.push_str("</system_data></oval_system_characteristics>");
    Ok(xml.into_bytes())
}

pub(crate) fn evaluate(report: &Value, profile: &Value, root: &Path) -> Result<Value, AuthError> {
    let name = profile
        .get("profile")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Недопустимая редакция профиля OVAL."))?;
    let digest = profile
        .get("sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Недопустимая редакция профиля OVAL."))?;
    let (rules, signature) = crate::oval_profiles::resolve(root, name, digest, "linux")?;
    let definitions = oval::document(
        &rules,
        oval::MAX_DEFINITIONS_FILE,
        "Ожидается OVAL Definitions до 160 МиБ без внешних включений.",
    )?;
    let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, false);
    let facts = characteristics(&definitions, report, &timestamp)?;
    let (xml, mut results) = crate::oval_evaluator::evaluate(&facts, &rules, Some("linux"))?;
    results["evaluation"]["signature"] = signature;
    results["profile"] = json!(name);
    results["results_sha256"] = json!(format!("{:x}", Sha256::digest(&xml)));
    Ok(results)
}

#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ed25519_dalek::{
        SigningKey,
        pkcs8::{EncodePrivateKey, EncodePublicKey},
    };
    use std::{fs, path::PathBuf};

    pub(crate) struct LinuxOvalFixture {
        pub root: PathBuf,
        pub profile: Value,
        pub signer: String,
        pub results_hash: String,
        pub definitions_hash: String,
        environment: crate::test_env::EnvRestore,
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    impl LinuxOvalFixture {
        pub fn report(&self) -> Value {
            json!({
                "host":"linux.example", "os":"Linux", "distribution":"Astra Linux",
                "distribution_id":"astra", "distribution_version":"1.8", "release":"1.8",
                "architecture":"amd64", "manager":"dpkg",
                "software":[{"name":"example:amd64", "version":"2:3.1~rc1-4", "architecture":"amd64"}],
                "warnings":[], "release_facts":{"/etc/os-release":["NAME=\"Astra Linux\"", "VERSION_ID=\"1.8\""]}
            })
        }

        pub fn set(&mut self, name: &'static str, value: impl Into<std::ffi::OsString>) {
            self.environment.set(name, value);
        }
    }

    impl Drop for LinuxOvalFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn pem(tag: &str, der: &[u8]) -> String {
        let encoded = STANDARD.encode(der);
        let lines = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        format!("-----BEGIN {tag}-----\n{lines}\n-----END {tag}-----\n")
    }

    const RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:l="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent"><definitions><definition id="oval:test:def:1" version="1" class="vulnerability"><metadata><title>Linux fixture</title><reference source="CVE" ref_id="CVE-2099-0001"/></metadata></definition></definitions><objects><l:dpkginfo_object id="oval:test:obj:1" version="2"><l:name>example</l:name></l:dpkginfo_object><l:dpkginfo_object id="oval:test:obj:2" version="1"><l:name>absent</l:name></l:dpkginfo_object><l:dpkginfo_object id="oval:test:obj:3" version="1"><l:name operation="pattern match">.*</l:name></l:dpkginfo_object><i:family_object id="oval:test:obj:4" version="1"/><i:textfilecontent54_object id="oval:test:obj:5" version="1"><i:filepath>/etc/os-release</i:filepath><i:pattern operation="pattern match">^NAME="(.*)"\s*$</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object></objects><tests/><states/></oval_definitions>"#;
    const RESULTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?><oval_results xmlns="http://oval.mitre.org/XMLSchema/oval-results-5" xmlns:d="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:s="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5"><generator><c:timestamp>2026-01-01T00:00:00Z</c:timestamp></generator><results><system><definitions><definition definition_id="oval:test:def:1" version="1" result="true"/></definitions><s:oval_system_characteristics><s:system_info><s:os_name>Linux</s:os_name><s:primary_host_name>linux.example</s:primary_host_name><s:interfaces/></s:system_info></s:oval_system_characteristics></system></results></oval_results>"#;

    pub(crate) fn linux_oval() -> LinuxOvalFixture {
        let _guard = crate::test_env::ENVIRONMENT.lock().unwrap();
        let root = std::env::temp_dir().join(format!(
            "auditledger-linux-oval-{}",
            data_encoding::HEXLOWER.encode(&{
                let mut bytes = [0u8; 12];
                getrandom::fill(&mut bytes).unwrap();
                bytes
            })
        ));
        fs::create_dir(&root).unwrap();
        let trust = root.join("trust");
        fs::create_dir(&trust).unwrap();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let secret = root.join("private.pem");
        fs::write(
            &secret,
            pem("PRIVATE KEY", key.to_pkcs8_der().unwrap().as_bytes()),
        )
        .unwrap();
        let signer = format!("{:x}", Sha256::digest(key.verifying_key().as_bytes()));
        fs::write(
            trust.join(format!("{signer}.pem")),
            pem(
                "PUBLIC KEY",
                key.verifying_key().to_public_key_der().unwrap().as_bytes(),
            ),
        )
        .unwrap();
        let oscap = root.join("oscap.cmd");
        let results = STANDARD.encode(RESULTS);
        fs::write(
            &oscap,
            format!("@echo off\r\nC:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -NonInteractive -Command \"[IO.File]::WriteAllBytes('%6',[Convert]::FromBase64String('{results}'))\"\r\n"),
        )
        .unwrap();
        let mut environment = crate::test_env::EnvRestore::new();
        environment.set("AUDIT_OVAL_SIGNING_KEY", &secret);
        environment.set("AUDIT_OVAL_TRUST_DIR", &trust);
        environment.set("AUDIT_OSCAP", &oscap);
        let bundle = root.join("profile.zip");
        let info =
            crate::oval_profiles::pack("linux-test", "linux", RULES.as_bytes(), &bundle, "fixture")
                .unwrap();
        crate::oval_profiles::install(&bundle, &root).unwrap();
        let profile = json!({
            "profile":"linux-test", "sha256":info["sha256"], "distribution_id":"astra",
            "distribution_version":"1.8", "manager":"dpkg"
        });
        LinuxOvalFixture {
            root,
            profile,
            signer,
            results_hash: format!("{:x}", Sha256::digest(RESULTS)),
            definitions_hash: format!("{:x}", Sha256::digest(RULES)),
            environment,
            _guard,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    fn definitions(manager: &str) -> crate::oval::XmlNode {
        let kind = if manager == "rpm" {
            "rpminfo"
        } else {
            "dpkginfo"
        };
        let xml = format!(
            r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:l="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent">
          <objects>
            <l:{kind}_object id="oval:test:obj:1" version="2"><l:name>example</l:name></l:{kind}_object>
            <l:{kind}_object id="oval:test:obj:2" version="1"><l:name>absent</l:name></l:{kind}_object>
            <l:{kind}_object id="oval:test:obj:3" version="1"><l:name operation="pattern match">.*</l:name></l:{kind}_object>
            <i:family_object id="oval:test:obj:4" version="1"/>
            <i:textfilecontent54_object id="oval:test:obj:5" version="1"><i:filepath>/etc/os-release</i:filepath><i:pattern operation="pattern match">^NAME="(.*)"\s*$</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
          </objects>
        </oval_definitions>"#
        );
        crate::oval::document(xml.as_bytes(), crate::oval::MAX_DEFINITIONS_FILE, "rules").unwrap()
    }

    fn report(manager: &str) -> serde_json::Value {
        json!({
            "host": "linux.example", "os": "Linux", "distribution": "Astra Linux", "release": "1.8",
            "architecture": "amd64", "manager": manager,
            "software": [{"name": "example:amd64", "version": "2:3.1~rc1-4", "architecture": "amd64"}],
            "warnings": [], "release_facts": {"/etc/os-release": ["NAME=\"Astra Linux\"", "VERSION_ID=\"1.8\""]}
        })
    }

    #[test]
    fn package_fields_preserve_epoch_upstream_release_and_architecture() {
        for manager in ["rpm", "dpkg"] {
            let fields = super::package_fields(&report(manager)["software"][0], manager).unwrap();
            assert_eq!(fields["name"], "example");
            assert_eq!(fields["arch"], "amd64");
            assert_eq!(fields["epoch"], "2");
            assert_eq!(fields["version"], "3.1~rc1");
            assert_eq!(fields["release"], "4");
            assert_eq!(fields["evr"], "2:3.1~rc1-4");
        }
        let rpm = super::package_fields(
            &json!({"name":"pkg", "version":"1.2-3", "architecture":"x86_64"}),
            "rpm",
        )
        .unwrap();
        assert_eq!(rpm["evr"], "0:1.2-3");
        assert_eq!(rpm["epoch"], "0");
    }

    #[test]
    fn package_family_and_release_characteristics_have_exact_coverage() {
        for (manager, kind, datatype) in [
            ("rpm", "rpminfo", "evr_string"),
            ("dpkg", "dpkginfo", "debian_evr_string"),
        ] {
            let rules = definitions(manager);
            let xml = super::characteristics(&rules, &report(manager), "2026-01-01T00:00:00+00:00")
                .unwrap();
            let facts =
                crate::oval::document(&xml, crate::oval::MAX_RESULTS_FILE, "facts").unwrap();
            let linux = "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#linux";
            let independent =
                "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#independent";
            let item_name = format!("{kind}_item");
            let package = facts
                .child(crate::oval::CHARACTERISTICS_NS, "system_data")
                .unwrap()
                .children(linux, &item_name)
                .next()
                .unwrap();
            let evr = package.child(linux, "evr").unwrap();
            assert_eq!(evr.text, "2:3.1~rc1-4");
            assert_eq!(evr.attribute("datatype"), datatype);
            assert!(
                facts
                    .descendants(independent, "family_item")
                    .iter()
                    .any(|item| item
                        .child(independent, "family")
                        .is_some_and(|field| field.text == "unix"))
            );
            let release = facts.descendants(independent, "textfilecontent_item");
            assert_eq!(release.len(), 1);
            assert_eq!(
                release[0].child(independent, "subexpression").unwrap().text,
                "Astra Linux"
            );
            let objects = facts
                .child(crate::oval::CHARACTERISTICS_NS, "collected_objects")
                .unwrap();
            assert_eq!(
                objects
                    .children
                    .iter()
                    .map(|object| object.attribute("flag"))
                    .collect::<Vec<_>>(),
                ["complete", "does not exist", "complete", "complete"]
            );
            assert_eq!(
                crate::oval_evaluator::coverage(&rules, &facts),
                json!({
                    "available": 4, "incomplete": 0, "missing": 1,
                    "examples": [{"id": "oval:test:obj:3", "version": "1", "status": "missing"}]
                })
            );
            let mut partial = report(manager);
            partial["warnings"] = json!(["software_truncated"]);
            let xml =
                super::characteristics(&rules, &partial, "2026-01-01T00:00:00+00:00").unwrap();
            let partial =
                crate::oval::document(&xml, crate::oval::MAX_RESULTS_FILE, "facts").unwrap();
            let coverage = crate::oval_evaluator::coverage(&rules, &partial);
            assert_eq!(coverage["missing"], 3);
            assert_eq!(coverage["available"], 2);
        }
    }

    #[test]
    fn evaluate_preserves_linux_profile_signature_and_actual_results_hash() {
        let fixture = super::fixture::linux_oval();
        let result = super::evaluate(&fixture.report(), &fixture.profile, &fixture.root).unwrap();
        assert_eq!(result["profile"], "linux-test");
        assert_eq!(result["evaluation"]["signature"]["algorithm"], "Ed25519");
        assert_eq!(result["evaluation"]["signature"]["sha256"], fixture.signer);
        assert_eq!(result["results_sha256"], fixture.results_hash);
        assert_eq!(result["counts"]["true"], 1);
        assert_eq!(result["host"], "linux.example");
        assert_eq!(
            result["evaluation"]["definitions_sha256"],
            fixture.definitions_hash
        );
        assert!(
            result["evaluation"]["facts_sha256"]
                .as_str()
                .is_some_and(|value| value.len() == 64)
        );
    }
}
