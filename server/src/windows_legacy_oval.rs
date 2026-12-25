use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::{auth::AuthError, oval, oval_evaluator, windows_platform};

const DEF: &str = oval::DEFINITIONS_NS;
const SC: &str = oval::CHARACTERISTICS_NS;
const WIN_DEF: &str = "http://oval.mitre.org/XMLSchema/oval-definitions-5#windows";
const WIN_FACTS: &str = "http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#windows";

struct Bulletin {
    number: u32,
    year: u32,
    kb: &'static str,
    cve: &'static str,
    severity: &'static str,
    path: &'static str,
    title: &'static str,
    xp2: Option<u32>,
    xp3: Option<u32>,
    nt52sp1: Option<u32>,
    nt52sp2: Option<u32>,
    file_source: &'static str,
}

const BULLETINS: &[Bulletin] = &[
    Bulletin {
        number: 67,
        year: 2008,
        kb: "KB958644",
        cve: "CVE-2008-4250",
        severity: "critical",
        path: "System32\\netapi32.dll",
        title: "Уязвимость службы Server в Windows",
        xp2: Some(3462),
        xp3: Some(5694),
        nt52sp1: Some(3229),
        nt52sp2: Some(4392),
        file_source: "https://support.microsoft.com/en-us/servicing/os/windows-server/2018/04/ms08-067-vulnerability-in-server-service-could-allow-remote-code-execution",
    },
    Bulletin {
        number: 68,
        year: 2008,
        kb: "KB957097",
        cve: "CVE-2008-4037",
        severity: "high",
        path: "System32\\drivers\\mrxsmb.sys",
        title: "Уязвимость клиента SMB в Windows",
        xp2: Some(3467),
        xp3: Some(5700),
        nt52sp1: Some(3206),
        nt52sp2: Some(4369),
        file_source: "https://support.microsoft.com/en-us/servicing/os/windows-server/2018/04/ms08-068-vulnerability-in-smb-could-allow-remote-code-execution",
    },
    Bulletin {
        number: 20,
        year: 2010,
        kb: "KB980232",
        cve: "CVE-2010-0269",
        severity: "critical",
        path: "System32\\drivers\\mrxsmb.sys",
        title: "Уязвимость выделения памяти в клиенте SMB",
        xp2: Some(3675),
        xp3: Some(5944),
        nt52sp1: None,
        nt52sp2: None,
        file_source: "https://support.microsoft.com/en-us/servicing/os/windows/2017/01/ms10-020-vulnerabilities-in-smb-client-could-allow-remote-code-execution",
    },
];

impl Bulletin {
    fn fixed(&self, cohort: &str) -> Option<u32> {
        match cohort {
            "xp2" => self.xp2,
            "xp3" => self.xp3,
            "nt52sp1" => self.nt52sp1,
            "nt52sp2" => self.nt52sp2,
            _ => None,
        }
    }
    fn replaced_by(&self, cohort: &str) -> &'static [&'static str] {
        if self.number == 68 && matches!(cohort, "xp2" | "xp3" | "nt52sp2") {
            &["KB978251", "KB980232"]
        } else {
            &[]
        }
    }
}

pub(crate) fn service_branch(report: &Value) -> Option<(&'static str, u32, Option<u32>)> {
    let profile = windows_platform::from_report(report)?;
    let sp = report.get("service_pack")?.as_u64()?;
    if profile.family == "Windows XP" && matches!(sp, 2 | 3) {
        return Some(if sp == 2 {
            ("xp2", 2180, Some(5512))
        } else {
            ("xp3", 5512, None)
        });
    }
    if matches!(
        profile.family.as_str(),
        "Windows XP Professional x64" | "Windows Server 2003" | "Windows Server 2003 R2"
    ) && matches!(sp, 1 | 2)
    {
        return Some(if sp == 1 {
            ("nt52sp1", 1830, Some(3959))
        } else {
            ("nt52sp2", 3959, None)
        });
    }
    None
}

fn file_version(value: &str) -> Option<[u32; 4]> {
    let core = value
        .split_once(char::is_whitespace)
        .map(|(core, _)| core)
        .unwrap_or(value);
    let parts = core.split('.').collect::<Vec<_>>();
    if parts.len() != 4
        || parts.iter().any(|part| {
            part.is_empty() || part.len() > 6 || !part.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        return None;
    }
    let mut version = [0u32; 4];
    for (target, part) in version.iter_mut().zip(parts) {
        *target = part.parse().ok()?;
    }
    Some(version)
}

fn observed_file(
    rows: &[Value],
    path: &str,
    build: [u32; 3],
    low: u32,
    high: Option<u32>,
) -> Option<(String, [u32; 4])> {
    let candidates = rows
        .iter()
        .filter(|row| {
            row.get("relative_path")
                .and_then(Value::as_str)
                .is_some_and(|value| value.eq_ignore_ascii_case(path))
        })
        .collect::<Vec<_>>();
    if candidates.len() != 1 {
        return None;
    }
    let row = candidates[0];
    let physical = row.get("path")?.as_str()?;
    let bytes = physical.as_bytes();
    if physical.len() < 3
        || physical.starts_with("\\\\")
        || bytes[1] != b':'
        || bytes[2] != b'\\'
        || !bytes[0].is_ascii_alphabetic()
        || !physical
            .to_lowercase()
            .ends_with(&format!("\\{}", path.to_lowercase()))
    {
        return None;
    }
    let version = file_version(row.get("version")?.as_str()?)?;
    if version[..3] != build || version[3] < low || high.is_some_and(|high| version[3] >= high) {
        return None;
    }
    Some((physical.to_owned(), version))
}

fn version_text(version: &[u32]) -> String {
    version
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

pub(crate) fn evaluate(
    report: &Value,
    rows: &[Value],
) -> Result<(Option<Value>, Vec<Value>), AuthError> {
    let Some(profile) = windows_platform::from_report(report) else {
        return Ok((None, Vec::new()));
    };
    let Some((cohort, low, high)) = service_branch(report) else {
        return Ok((None, Vec::new()));
    };
    let build = report
        .get("release")
        .and_then(Value::as_str)
        .and_then(|release| {
            let parts = release
                .split('.')
                .map(str::parse::<u32>)
                .collect::<Result<Vec<_>, _>>()
                .ok()?;
            if parts.len() == 3 {
                Some([parts[0], parts[1], parts[2]])
            } else {
                None
            }
        });
    let Some(build) = build else {
        return Ok((None, Vec::new()));
    };
    let sp = report
        .get("service_pack")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut definitions = format!(
        "<oval_definitions xmlns=\"{DEF}\" xmlns:w=\"{WIN_DEF}\"><definitions><placeholder/></definitions><tests></tests><objects></objects><states></states></oval_definitions>"
    );
    let mut def_rows = String::new();
    let mut test_rows = String::new();
    let mut object_rows = String::new();
    let mut state_rows = String::new();
    let mut facts = format!(
        "<oval_system_characteristics xmlns=\"{SC}\" xmlns:w=\"{WIN_FACTS}\"><system_info><os_name>{}</os_name><os_version>{}</os_version><architecture>{}</architecture><primary_host_name>{}</primary_host_name></system_info><collected_objects>",
        oval_evaluator::escape(
            report
                .get("os")
                .and_then(Value::as_str)
                .unwrap_or(&profile.family),
            false
        ),
        version_text(&build),
        profile.architecture,
        oval_evaluator::escape(
            report.get("host").and_then(Value::as_str).unwrap_or(""),
            false
        )
    );
    let mut collected = String::new();
    let mut items = String::new();
    let mut by_definition = BTreeMap::new();
    for rule in BULLETINS {
        let Some(revision) = rule.fixed(cohort) else {
            continue;
        };
        let identifier = format!("oval:org.auditledger.legacy:def:{}", rule.number);
        let test_id = format!("oval:org.auditledger.legacy:tst:{}", rule.number);
        let object_id = format!("oval:org.auditledger.legacy:obj:{}", rule.number);
        let state_id = format!("oval:org.auditledger.legacy:ste:{}", rule.number);
        let fixed = [build[0], build[1], build[2], revision];
        let fixed_text = version_text(&fixed);
        let bulletin = format!(
            "https://learn.microsoft.com/en-us/security-updates/securitybulletins/{}/ms{:02}-{:03}",
            rule.year,
            rule.year % 100,
            rule.number
        );
        def_rows.push_str(&format!("<definition id=\"{identifier}\" version=\"1\" class=\"vulnerability\"><metadata><title>{}</title><affected family=\"windows\"><platform>{} SP{} {}</platform></affected><reference source=\"CVE\" ref_id=\"{}\" ref_url=\"{bulletin}\"/><description>Сопоставление версии системного файла с бюллетенем производителя.</description></metadata><criteria><criterion test_ref=\"{test_id}\" comment=\"Версия файла ниже подтверждённого исправления\"/></criteria></definition>",
            oval_evaluator::escape(rule.title, false), profile.family, sp, profile.architecture, rule.cve));
        test_rows.push_str(&format!("<w:file_test id=\"{test_id}\" version=\"1\" check=\"all\" check_existence=\"at_least_one_exists\" comment=\"{}\"><w:object object_ref=\"{object_id}\"/><w:state state_ref=\"{state_id}\"/></w:file_test>", rule.path));
        state_rows.push_str(&format!("<w:file_state id=\"{state_id}\" version=\"1\"><w:version datatype=\"version\" operation=\"less than\">{fixed_text}</w:version></w:file_state>"));
        let observed = observed_file(rows, rule.path, build, low, high);
        let updates = report
            .get("updates")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        let conflicting = observed
            .as_ref()
            .is_some_and(|(_, version)| version < &fixed)
            && (updates.contains(&rule.kb)
                || rule
                    .replaced_by(cohort)
                    .iter()
                    .any(|kb| updates.contains(kb)));
        let usable = observed.as_ref().filter(|_| !conflicting);
        object_rows.push_str(&format!("<w:file_object id=\"{object_id}\" version=\"1\"><w:filepath>{}</w:filepath></w:file_object>",
            oval_evaluator::escape(usable.map(|value| value.0.as_str()).unwrap_or(rule.path), false)));
        collected.push_str(&format!(
            "<object id=\"{object_id}\" version=\"1\" flag=\"{}\">",
            if usable.is_some() {
                "complete"
            } else {
                "not collected"
            }
        ));
        if let Some((physical, version)) = usable {
            collected.push_str(&format!("<reference item_ref=\"{}\"/>", rule.number));
            items.push_str(&format!("<w:file_item id=\"{}\" status=\"exists\"><w:filepath>{}</w:filepath><w:version datatype=\"version\">{}</w:version></w:file_item>",
                rule.number, oval_evaluator::escape(physical, false), version_text(version)));
            by_definition.insert(identifier.clone(), json!({
                "id": rule.cve, "oval_id": identifier, "source": "cve", "scope": "os", "vendor": "microsoft",
                "product": profile.product(), "title": rule.title, "version": version_text(version), "severity": rule.severity,
                "score": 0, "bdu_ids": [], "advisories": [bulletin, rule.file_source],
                "evidence": format!("{} SP{} {} · {} · {}", profile.family, sp, profile.architecture, physical, rule.kb),
                "range": {"from": version_text(&[build[0], build[1], build[2], low]), "until": fixed_text, "inclusive": false},
                "version_evidence": [{"source": "files", "reference": physical, "version": version_text(version)}],
                "assignment": {"basis": "system_file", "conditional": true},
                "remediation": format!("Проверьте установку {} или заменяющего исправления по бюллетеню Microsoft.", rule.kb),
            }));
        }
        collected.push_str("</object>");
    }
    definitions = definitions
        .replace("<placeholder/>", &def_rows)
        .replace("<tests></tests>", &format!("<tests>{test_rows}</tests>"))
        .replace(
            "<objects></objects>",
            &format!("<objects>{object_rows}</objects>"),
        )
        .replace(
            "<states></states>",
            &format!("<states>{state_rows}</states>"),
        );
    facts.push_str(&collected);
    facts.push_str("</collected_objects><system_data>");
    facts.push_str(&items);
    facts.push_str("</system_data></oval_system_characteristics>");
    let (_, assessment) =
        oval_evaluator::evaluate(facts.as_bytes(), definitions.as_bytes(), Some("windows"))?;
    let matches = assessment["results"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| crate::oval::is_vulnerability(row) && row["result"] == "true")
        .filter_map(|row| by_definition.get(row["id"].as_str().unwrap_or("")).cloned())
        .collect();
    Ok((Some(assessment), matches))
}

pub(crate) fn merge_findings(matches: &mut Vec<Value>, oval_matches: Vec<Value>) {
    for evidence in oval_matches {
        let key = (evidence["id"].as_str(), evidence["scope"].as_str());
        let existing = matches
            .iter_mut()
            .find(|item| (item["id"].as_str(), item["scope"].as_str()) == key);
        if let Some(item) = existing {
            item["oval_id"] = evidence["oval_id"].clone();
            let combined = item["version_evidence"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .chain(
                    evidence["version_evidence"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default(),
                )
                .collect::<Vec<_>>();
            item["version_evidence"] = Value::Array(combined);
            let mut seen = std::collections::BTreeSet::new();
            let advisories = item["advisories"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .chain(
                    evidence["advisories"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default(),
                )
                .filter(|entry| {
                    entry
                        .as_str()
                        .is_some_and(|url| seen.insert(url.to_owned()))
                })
                .collect::<Vec<_>>();
            item["advisories"] = Value::Array(advisories);
        } else {
            matches.push(evidence);
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn report() -> Value {
        json!({"os": "Microsoft Windows XP Professional", "host": "xp-lab", "role": "workstation",
               "release": "5.1.2600", "build": "2600", "architecture": "x86", "service_pack": 3, "updates": []})
    }

    fn rows(version: &str) -> Value {
        json!([{"relative_path": "System32\\netapi32.dll", "path": "C:\\Windows\\System32\\netapi32.dll", "version": version}])
    }

    #[test]
    fn xp_sp3_file_below_ms08_067_fix_produces_cve_evidence() {
        let (assessment, matches) =
            super::evaluate(&report(), rows("5.1.2600.5600").as_array().unwrap()).unwrap();
        let assessment = assessment.unwrap();
        assert_eq!(assessment["counts"]["true"], 1);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["id"], "CVE-2008-4250");
        assert_eq!(matches[0]["oval_id"], "oval:org.auditledger.legacy:def:67");
        assert_eq!(matches[0]["assignment"]["basis"], "system_file");
    }

    #[test]
    fn confirmed_kb_supersedes_conflicting_old_file_version() {
        let mut report = report();
        report["updates"] = json!(["KB958644"]);
        let (_, matches) =
            super::evaluate(&report, rows("5.1.2600.5600").as_array().unwrap()).unwrap();
        assert!(matches.is_empty());
    }

    #[test]
    fn fixed_file_and_non_legacy_platform_do_not_create_findings() {
        let (_, matches) =
            super::evaluate(&report(), rows("5.1.2600.5694").as_array().unwrap()).unwrap();
        assert!(matches.is_empty());
        let modern = json!({"os": "Windows 11", "role": "workstation", "release": "10.0.26100", "build": "26100", "architecture": "x64"});
        let (assessment, matches) =
            super::evaluate(&modern, rows("5.1.2600.5600").as_array().unwrap()).unwrap();
        assert!(assessment.is_none());
        assert!(matches.is_empty());
    }

    #[test]
    fn merge_findings_combines_evidence_without_duplicating_advisories() {
        let mut matches = vec![json!({"id":"CVE-2008-4250", "scope":"os", "oval_id":"old",
            "version_evidence":[{"source":"registry", "reference":"KB958644"}],
            "advisories":["https://example/advisory"]})];
        let oval = vec![json!({"id":"CVE-2008-4250", "scope":"os", "oval_id":"new",
            "version_evidence":[{"source":"files", "reference":"C:\\Windows\\System32\\netapi32.dll"}],
            "advisories":["https://example/advisory", "https://example/bulletin"]})];
        super::merge_findings(&mut matches, oval);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["oval_id"], "new");
        assert_eq!(matches[0]["version_evidence"].as_array().unwrap().len(), 2);
        assert_eq!(matches[0]["advisories"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn observed_file_requires_unique_absolute_matching_path_and_service_branch() {
        let mut report = report();
        report["service_pack"] = json!(1);
        assert!(super::service_branch(&report).is_none());
        let bad = json!([{"relative_path": "System32\\netapi32.dll", "path": "\\\\host\\share\\netapi32.dll", "version": "5.1.2600.5600"}]);
        let (assessment, matches) = super::evaluate(&report, bad.as_array().unwrap()).unwrap();
        assert!(assessment.is_none());
        assert!(matches.is_empty());
        report["service_pack"] = json!(3);
        let duplicate = json!([
            rows("5.1.2600.5600")[0].clone(),
            rows("5.1.2600.5600")[0].clone()
        ]);
        let (assessment, matches) =
            super::evaluate(&report, duplicate.as_array().unwrap()).unwrap();
        assert!(assessment.is_some());
        assert!(matches.is_empty());
    }
}
