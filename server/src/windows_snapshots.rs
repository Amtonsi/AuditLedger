use crate::{
    auth::AuthError,
    file_inventory, inventory,
    node_identity::{dns_name, netbios_name},
    windows_audit, windows_platform,
};
use chrono::Utc;
use serde_json::{Map, Value, json};

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

const LEGACY_SYSTEM_FILES: [&str; 2] = ["System32\\netapi32.dll", "System32\\drivers\\mrxsmb.sys"];

fn normalize_registry_section(section: &mut Value, required: &[&str], legacy_sample: bool) {
    if !matches!(section["status"].as_str(), Some("collected" | "partial")) {
        return;
    }
    let Some(mut value) = section.get("value").and_then(Value::as_object).cloned() else {
        return;
    };
    let missing = required
        .iter()
        .filter(|name| !value.get(**name).is_some_and(Value::is_boolean))
        .map(|name| json!(name))
        .collect::<Vec<_>>();
    let known = required.len() - missing.len();
    value.insert("missing".into(), Value::Array(missing));
    let other_flags = required.contains(&"server_sign")
        && ["smb1", "guest"].iter().any(|key| value.get(*key).is_some_and(Value::is_boolean));
    if known == 0 && !other_flags {
        section["status"] = json!("unavailable");
        section.as_object_mut().unwrap().remove("value");
        return;
    }
    let partial = known < required.len() || (!legacy_sample && section["status"] == "partial");
    section["status"] = json!(if partial { "partial" } else { "collected" });
    section["value"] = Value::Object(value);
}

fn normalize_system_files(section: &mut Value) {
    let Some(mut value) = section.get("value").and_then(Value::as_object).cloned() else {
        return;
    };
    if value.get("scope").and_then(Value::as_str) != Some("system_sample")
        || value
            .get("expected")
            .and_then(Value::as_array)
            .is_none_or(|rows| {
                rows.len() != LEGACY_SYSTEM_FILES.len()
                    || !rows
                        .iter()
                        .zip(LEGACY_SYSTEM_FILES)
                        .all(|(actual, expected)| actual.as_str() == Some(expected))
            })
    {
        return;
    }
    let mut missing = Vec::new();
    let mut collected = 0;
    for expected in LEGACY_SYSTEM_FILES {
        let found = value
            .get("files")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|row| {
                row.get("relative_path").and_then(Value::as_str) == Some(expected)
                    && row
                        .get("version")
                        .and_then(Value::as_str)
                        .is_some_and(|version| !version.trim().is_empty())
            });
        if found {
            collected += 1;
        } else {
            missing.push(json!(expected));
        }
    }
    value.insert("missing".into(), Value::Array(missing));
    section["status"] = json!(if collected == LEGACY_SYSTEM_FILES.len() {
        "collected"
    } else if collected > 0 {
        "partial"
    } else {
        "unavailable"
    });
    section["value"] = Value::Object(value);
}

fn normalize_processes(section: &mut Value) {
    let Some(mut value) = section.get("value").and_then(Value::as_object).cloned() else {
        return;
    };
    let Some(total) = value.get("total").and_then(Value::as_u64) else {
        // Some sources use a different section format with no process count.
        return;
    };
    let Some(mut entries) = value.get("entries").and_then(Value::as_array).cloned() else {
        section["status"] = json!("partial");
        return;
    };
    let mut listed = total == entries.len() as u64
        && value.get("enumeration").is_none_or(|state| state == "complete");
    let mut missing = Vec::new();
    let mut not_applicable = Vec::new();
    for row in &mut entries {
        let Some(process) = row.as_object_mut() else {
            listed = false;
            continue;
        };
        let pid = process.get("pid").and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok());
        listed &= pid.is_some();
        let has_path = process
            .get("path")
            .and_then(Value::as_str)
            .is_some_and(|path| !path.trim().is_empty());
        if has_path {
            process.insert("path_status".into(), json!("collected"));
            continue;
        }
        if matches!(pid, Some(0 | 4)) {
            process.insert("path_status".into(), json!("not_applicable"));
            not_applicable.push(json!(pid));
        } else {
            process.insert("path_status".into(), json!("unavailable"));
            missing.push(json!(pid));
        }
    }
    let enumeration = if listed {
        "complete"
    } else {
        "partial"
    };
    value.insert("entries".into(), Value::Array(entries));
    value.insert("enumeration".into(), json!(enumeration));
    let complete = enumeration == "complete" && missing.is_empty();
    value.insert("missing_executable_path".into(), Value::Array(missing));
    value.insert(
        "executable_path_not_applicable".into(),
        Value::Array(not_applicable),
    );
    section["status"] = json!(if complete { "collected" } else { "partial" });
    section["value"] = Value::Object(value);
}

fn normalize_registry_flags(sections: &mut Map<String, Value>, xp: bool, legacy_sample: bool) {
    if let Some(section) = sections.get_mut("smb") {
        normalize_registry_section(section, &["server_sign", "client_sign"], legacy_sample);
    }
    if let Some(section) = sections.get_mut("remote_desktop") {
        if xp {
            if let Some(value) = section.get("value").and_then(Value::as_object).cloned() {
                let mut value = value;
                value.insert("nla".into(), json!("not_applicable"));
                section["value"] = Value::Object(value);
            }
            normalize_registry_section(section, &["enabled"], legacy_sample);
        } else {
            normalize_registry_section(section, &["enabled", "nla"], legacy_sample);
        }
    }
}

fn normalize_offline_sections(document: Value, xp: bool) -> Value {
    let mut sections = document.as_object().cloned().unwrap_or_default();
    if let Some(section) = sections.get_mut("system_files") {
        normalize_system_files(section);
    }
    normalize_registry_flags(&mut sections, xp, xp);
    if let Some(section) = sections.get_mut("processes") {
        if matches!(section["status"].as_str(), Some("collected" | "partial")) {
            normalize_processes(section);
        }
    }
    Value::Object(sections)
}

fn text(value: Option<&Value>) -> String {
    value
        .and_then(Value::as_str)
        .map(|value| {
            value
                .chars()
                .map(|ch| {
                    if ch == ' ' || (!ch.is_control() && !ch.is_whitespace()) {
                        ch
                    } else {
                        ' '
                    }
                })
                .collect::<String>()
                .trim()
                .chars()
                .take(320)
                .collect()
        })
        .unwrap_or_default()
}

fn identity(document: &Value, host: &str) -> Result<Value, AuthError> {
    let mut netbios = netbios_name(document.get("netbios_name").and_then(Value::as_str));
    let mut dns = dns_name(document.get("dns_name").and_then(Value::as_str));
    let nested = &document["inventory"];
    if netbios.is_empty() {
        netbios = netbios_name(nested.get("netbios_name").and_then(Value::as_str));
    }
    if netbios.is_empty() {
        netbios = netbios_name(Some(host));
    }
    for observed in [
        dns_name(nested.get("dns_name").and_then(Value::as_str)),
        dns_name(Some(host)),
    ] {
        if observed.contains('.') {
            if dns.contains('.') && dns != observed {
                return Err(invalid("Полные имена Windows в снимке противоречат друг другу."));
            }
            dns = observed;
        }
    }
    if dns.is_empty() {
        dns = dns_name(nested.get("dns_name").and_then(Value::as_str));
    }
    Ok(json!({"dns_name":dns, "netbios_name":netbios}))
}

fn expected_name(expected: &str, host: &str, identity: &Value) -> bool {
    let normalize = |value: &str| {
        let dns = dns_name(Some(value));
        if dns.is_empty() {
            value.trim_end_matches('.').to_lowercase()
        } else {
            dns
        }
    };
    let expected_normalized = normalize(expected);
    let expected_netbios = netbios_name(Some(expected));
    !expected_normalized.is_empty()
        && [
            host,
            identity["dns_name"].as_str().unwrap_or(""),
            identity["netbios_name"].as_str().unwrap_or(""),
        ]
        .into_iter()
        .filter(|value| !value.is_empty())
        .any(|value| {
            if expected_netbios.is_empty() {
                normalize(value) == expected_normalized
            } else if value.contains('.') && dns_name(Some(value)).is_empty() {
                false
            } else {
                netbios_name(Some(value.split('.').next().unwrap_or(""))) == expected_netbios
            }
        })
}

// Keep the same precision as the offline importer, including 100 ns Windows ticks.
// Reject excess nonzero digits instead of silently making two captures identical.
fn capture_time(value: &Value) -> Result<String, AuthError> {
    value
        .as_str()
        .and_then(crate::snapshot_storage::capture_instant)
        .map(|captured| captured.to_rfc3339())
        .ok_or_else(|| invalid("Дата сбора в снимке Windows указана неверно."))
}

fn modern(
    document: &Value,
    file_walk_scope: Option<&str>,
    previous: Option<&Value>,
) -> Result<Value, AuthError> {
    let facts = document
        .get("inventory")
        .filter(|value| value.is_object())
        .ok_or_else(|| {
            invalid("В снимке отсутствуют сведения об инвентаризации или разделах аудита.")
        })?;
    if !document.get("sections").is_some_and(Value::is_object) {
        return Err(invalid(
            "В снимке отсутствуют сведения об инвентаризации или разделах аудита.",
        ));
    }
    let mut report = inventory::windows_report(facts)?;
    if let Some(scope) = file_walk_scope {
        file_inventory::apply_pass(
            &mut report,
            facts.get("file_walk_progress").unwrap_or(&Value::Null),
            previous,
            scope,
            &Utc::now().to_rfc3339(),
        );
    }
    let mut sections = document["sections"].clone();
    if document.get("file_walk_only").and_then(Value::as_bool) == Some(true) {
        let previous =
            previous.ok_or_else(|| invalid("Файловый проход не связан с сохранённым снимком."))?;
        let files = report
            .pointer("/software_coverage/files")
            .cloned()
            .unwrap_or(Value::Null);
        if files.get("resumed").and_then(Value::as_bool) != Some(true) {
            return Err(invalid("Файловый проход не связан с сохранённым снимком."));
        }
        sections = previous
            .pointer("/audit/sections")
            .cloned()
            .ok_or_else(|| invalid("Файловый проход не связан с сохранённым снимком."))?;
        let mut software = previous
            .get("software")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|row| row["kind"] != "file")
            .cloned()
            .collect::<Vec<_>>();
        software.extend(report["software"].as_array().into_iter().flatten().cloned());
        report["software"] = Value::Array(software);
        let mut coverage = previous
            .get("software_coverage")
            .and_then(Value::as_object)
            .cloned()
            .ok_or_else(|| invalid("Файловый проход не связан с сохранённым снимком."))?;
        coverage.insert("files".into(), files);
        report["software_coverage"] = Value::Object(coverage);
        // Some file-only chunks omit the base inventory. A new observation,
        // even an explicit empty or unavailable one, must take precedence.
        if facts.get("registry_facts").is_none() {
            if let Some(prior) = inventory::registry_facts(previous.get("registry_facts")) {
                report["registry_facts"] = prior;
                report["registry_facts_inherited"] = json!(true);
                let observed = if previous["registry_facts_inherited"] == true {
                    previous["registry_facts_at"].as_str()
                        .filter(|stamp| chrono::DateTime::parse_from_rfc3339(stamp).is_ok())
                } else {
                    crate::oval_windows_facts::collection_timestamp(previous)
                };
                report["registry_facts_at"] = json!(observed);
            }
        }
        report["updates"] = previous
            .get("updates")
            .cloned()
            .unwrap_or_else(|| json!([]));
        report["warnings"] = Value::Array(
            previous
                .get("warnings")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|warning| {
                    !matches!(
                        warning.as_str(),
                        Some("windows_software_incomplete" | "windows_audit_incomplete")
                    )
                })
                .cloned()
                .collect(),
        );
        if report["software_coverage"].as_object().is_some_and(|rows| {
            rows.values()
                .any(|row| matches!(row["status"].as_str(), Some("partial" | "unavailable")))
        }) {
            report["warnings"]
                .as_array_mut()
                .unwrap()
                .push(json!("windows_software_incomplete"));
        }
    }
    let platform = windows_platform::from_report(&report)
        .ok_or_else(|| invalid("Снимок не содержит согласованных сведений о версии Windows."))?;
    report["collector"] = json!("auditledger-windows-offline/1");
    report["_platform_role"] = json!(platform.role);
    report["_sections"] = normalize_offline_sections(sections, platform.major < 6);
    Ok(report)
}

fn local_account_rid(sid: &Value) -> Option<u32> {
    let mut parts = sid.as_str()?.strip_prefix("S-1-5-21-")?.split('-');
    let mut rid = None;
    for _ in 0..4 {
        let part = parts.next()?;
        if part.len() > 10 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        rid = Some(part.parse::<u32>().ok()?);
    }
    if parts.next().is_some() { None } else { rid }
}

fn legacy(document: &Value) -> Result<Value, AuthError> {
    for field in ["release", "build", "architecture", "host", "os", "role"] {
        if text(document.get(field)).is_empty() {
            return Err(invalid(
                "В снимке отсутствуют параметры идентификации Windows.",
            ));
        }
    }
    if document
        .get("service_pack")
        .and_then(Value::as_u64)
        .filter(|value| *value <= 3)
        .is_none()
    {
        return Err(invalid("Некорректный номер Windows Service Pack."));
    }
    let platform = windows_platform::from_report(document)
        .ok_or_else(|| invalid("Сборка и редакция Windows не соответствуют профилю сбора."))?;
    let coverage = document
        .get("coverage")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("Отсутствуют статусы сбора данных Windows."))?;
    let mut required: std::collections::BTreeSet<&str> =
        ["registry32", "updates", "services", "local_accounts"]
            .into_iter()
            .collect();
    if platform.architecture != "x86" {
        required.insert("registry64");
    }
    let actual: std::collections::BTreeSet<&str> = coverage.keys().map(String::as_str).collect();
    if actual != required
        || coverage.iter().any(|(name, status)| {
            !matches!(
                status.as_str(),
                Some("collected" | "partial" | "unavailable")
            ) && !(name == "local_accounts"
                && status.as_str() == Some("not_applicable")
                && platform.role == "domain_controller")
        })
    {
        return Err(invalid("Отсутствуют статусы сбора данных Windows."));
    }
    for section in ["software", "updates", "services", "local_accounts"] {
        if !document.get(section).is_some_and(Value::is_array) {
            return Err(invalid("Некорректные разделы снимка Windows."));
        }
    }
    let mut report = json!({"warnings": [], "manager": "registry", "platform": "windows", "collector": "auditledger-windows-legacy/1"});
    for field in ["release", "build", "architecture", "host", "os", "role"] {
        report[field] = json!(text(document.get(field)));
    }
    report["product"] = json!(platform.product());
    report["service_pack"] = document["service_pack"].clone();
    if let Some(revision) = document
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|value| *value <= u32::MAX as u64)
    {
        report["revision"] = json!(revision);
    }
    if let Some(installation) = document.get("installation_type").and_then(Value::as_str) {
        report["installation_type"] = json!(installation.to_lowercase());
    }
    let mut states = coverage.clone();
    // Discarded rows cannot be reported as a fully read, empty table.
    for name in ["services", "local_accounts"] {
        if states[name] == "collected" && document[name].as_array().unwrap().iter().any(|row| {
            row["name"].as_str().is_none_or(|s| s.trim().is_empty())
        }) {
            states.insert(name.into(), json!("partial"));
        }
    }
    report["coverage"] = Value::Object(states.clone());
    let input = document.as_object().unwrap();
    inventory::check_windows_lists(input, &mut report, true);
    let updates: std::collections::BTreeSet<String> = document["updates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| text(Some(value)).chars().take(80).collect())
        .filter(|value: &String| !value.is_empty())
        .collect();
    report["updates"] = Value::Array(updates.into_iter().map(Value::String).collect());
    report["software"] = Value::Array(inventory::windows_software(
        document.get("software"),
        true,
        false,
        false,
    ));
    let registry: Vec<&str> = ["registry32", "registry64"]
        .into_iter()
        .filter_map(|name| coverage.get(name).and_then(Value::as_str))
        .collect();
    let registry_status = if registry.iter().all(|status| *status == "collected") {
        "complete"
    } else if registry.iter().all(|status| *status == "unavailable") {
        "unavailable"
    } else {
        "partial"
    };
    let registry_records = document["software"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row.get("source").and_then(Value::as_str) == Some("registry"))
        .count();
    // Older WSH exports report service coverage at the top level only.
    // Explicit per-source metadata always takes precedence, even if unavailable.
    let supplied = &document["software_coverage"];
    let services = supplied.get("services").cloned().unwrap_or_else(|| {
        let state = if states["services"] == "collected" {
            "complete"
        } else {
            states["services"].as_str().unwrap_or("unavailable")
        };
        json!({"status": state, "records": document["services"].as_array().unwrap().len()})
    });
    let raw = json!({"registry": {"status": registry_status, "records": registry_records},
        "msi": supplied.get("msi"), "user_registry": supplied.get("user_registry"),
        "services": services, "files": supplied.get("files")});
    inventory::apply_software_coverage(input, &mut report, &raw, Some(&platform));
    let mut sections = json!({"build": {"status": "partial", "value": {"version": report["release"], "build": report["build"], "service_pack": report["service_pack"]}}});
    let files = document
        .get("system_files")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter(|row| row.is_object() && row.get("path").is_some_and(Value::is_string))
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    sections["system_files"] = json!({
        "status": "unavailable",
        "value": {"files": files, "scope": "system_sample", "expected": LEGACY_SYSTEM_FILES}
    });
    let services = document["services"].as_array().unwrap().iter().filter(|row| row.is_object()).map(|row| json!({
        "name": row.get("name"), "display": row.get("display_name"), "state": row.get("state"), "startup": row.get("start_mode"),
        "identity": row["identity"].as_str(), "binary": row["binary"].as_str(),
        "pid": row["pid"].as_u64().and_then(|n| u32::try_from(n).ok())
    })).filter(|row| row["name"].as_str().is_some_and(|name| !name.trim().is_empty())).collect::<Vec<_>>();
    sections["services"] = json!({"status": states["services"], "value": {"entries": services}});
    let accounts = document["local_accounts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row.is_object())
        .map(|row| {
            // WSH uses a Boolean here. Newer reports use this name for a date.
            let expires = row["password_expires"].as_bool()
                .or_else(|| row["password_expires_flag"].as_bool());
            let rid = local_account_rid(&row["sid"]);
            let mut row = row.as_object().cloned().unwrap_or_default();
            row.insert("password_expires_flag".into(), json!(expires));
            row.insert("builtin_rid".into(), json!(rid));
            row.insert(
                "enabled".into(),
                row.get("disabled")
                    .and_then(Value::as_bool)
                    .map(|disabled| json!(!disabled))
                    .unwrap_or(Value::Null),
            );
            Value::Object(row)
        })
        .filter(|row| row["name"].as_str().is_some_and(|name| !name.trim().is_empty()))
        .collect::<Vec<_>>();
    sections["local_accounts"] =
        json!({"status": states["local_accounts"], "value": {"accounts": accounts}});
    if let Some(configuration) = document.get("configuration").and_then(Value::as_object) {
        for name in ["smb", "remote_desktop"] {
            if let Some(values) = configuration.get(name).and_then(Value::as_object) {
                let flags = Map::from_iter(
                    values
                        .iter()
                        .filter(|(_, value)| value.is_boolean())
                        .map(|(key, value)| (key.clone(), value.clone())),
                );
                if !flags.is_empty() {
                    sections[name] = json!({"status": "partial", "value": flags});
                }
            }
        }
    }
    report["_legacy_sections"] = normalize_offline_sections(sections, platform.major < 6);
    report["_platform_role"] = json!(platform.role);
    Ok(report)
}

fn has_rpc_value(section: &Value) -> bool {
    matches!(section["status"].as_str(), Some("collected" | "partial"))
        && section["value"].is_object()
}

fn complete_build_section(sections: &mut Value, report: &Value) {
    let section = &mut sections["build"];
    if section["status"] == "unavailable" {
        return;
    }
    // A missing or malformed section does not invalidate the independently
    // verified build fields. Do not claim a complete measurement in this case.
    if !has_rpc_value(section) {
        *section = json!({"status":"partial","value":{}});
    }
    let Some(value) = section.get_mut("value").and_then(Value::as_object_mut) else {
        return;
    };
    let fields = [
        ("version", "release"),
        ("build", "build"),
        ("service_pack", "service_pack"),
        ("revision", "revision"),
    ];
    // Never blend two conflicting measurements. A numeric build and its
    // decimal string are equivalent, but the original field type is retained.
    let conflict = fields.iter().any(|&(key, source)| {
        let (Some(seen), Some(top)) = (value.get(key), report.get(source)) else {
            return false;
        };
        !seen.is_null()
            && seen != top
            && !(key == "build" && seen.is_u64() && top.as_str() == Some(seen.to_string().as_str()))
    });
    let conflicting_release = value.get("display_version")
        .and_then(Value::as_str)
        .zip(report.get("display_version").and_then(Value::as_str))
        .is_some_and(|(a, b)| {
            let (a, b) = (a.trim(), b.trim());
            !a.is_empty() && !b.is_empty() && !a.eq_ignore_ascii_case(b)
        });
    if conflict || conflicting_release {
        section["status"] = json!("partial");
        return;
    }
    for (key, source) in fields {
        if let Some(observed) = report.get(source).filter(|v| !v.is_null() && v.as_str() != Some("")) {
            value.entry(key).or_insert_with(|| observed.clone());
        }
    }
}

pub(crate) const RPC_SYSTEM_FILES: [&str; 6] = [
    r"System32\netapi32.dll",
    r"System32\drivers\mrxsmb.sys",
    r"System32\wintrust.dll",
    r"System32\crypt32.dll",
    r"System32\ntoskrnl.exe",
    r"System32\ntdll.dll",
];

fn rpc_file_index(row: &Value) -> Option<usize> {
    let relative = row["relative_path"].as_str()?;
    RPC_SYSTEM_FILES
        .iter()
        .position(|name| name.eq_ignore_ascii_case(relative))
}

fn rpc_file_observation(name: &str, rows: Vec<Value>) -> Value {
    fn bounded(value: &Value, limit: usize) -> Option<&str> {
        let text = value.as_str()?.trim();
        (!text.is_empty() && text.chars().count() <= limit && !text.chars().any(char::is_control))
            .then_some(text)
    }
    let mut missing = json!({"relative_path":name, "path":name, "status":"unreported"});
    let Some(first) = rows.first() else {
        return missing;
    };
    let status = first["status"].as_str().unwrap_or("");
    let path = bounded(&first["path"], 384).unwrap_or("");
    let version = bounded(&first["version"], 160);
    let absolute = path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && path.as_bytes()[1..].starts_with(b":\\")
        && path
            .to_ascii_lowercase()
            .ends_with(&format!("\\{}", name.to_ascii_lowercase()));
    if rows.iter().skip(1).any(|row| row != first)
        || !matches!(
            status,
            "collected" | "absent" | "skipped" | "no_version" | "unavailable" | "unreported"
        )
        || !(absolute || (status == "unreported" && path == name))
        || (status == "collected" && version.is_none())
    {
        missing["observations"] = Value::Array(rows);
        return missing;
    }
    // Preserve provider detail (including a row's failure reason) without
    // treating a version on a failed or absent file as evidence.
    let mut result = first.clone();
    result["relative_path"] = json!(name);
    result["path"] = json!(path);
    if let Some(fields) = result.as_object_mut() {
        if status == "collected" {
            fields.insert("version".into(), json!(version));
        } else {
            fields.remove("version");
        }
        if !matches!(status, "collected" | "no_version")
            || !first["size"].as_i64().is_some_and(|n| n >= 0)
        {
            fields.remove("size");
        }
    }
    result
}

fn normalize_rpc_sample(document: &Value, section: &mut Value) {
    if document["protocol"] != "auditledger-inventory/1"
        || document["registry_only"] == true
        || !has_rpc_value(section)
    {
        return;
    }
    let sample = &mut section["value"];
    let Some(files) = sample["files"].as_array() else {
        return;
    };
    let mut known = sample["source"] == "WMI:CIM_DataFile" && sample["scope"] == "system_sample";
    if sample
        .get("source")
        .is_some_and(|s| s != "WMI:CIM_DataFile")
        || sample.get("scope").is_some_and(|s| {
            !s.is_null() && s.as_str().is_none_or(|v| !v.trim().is_empty() && v != "system_sample")
        })
        || sample
            .get("additional_observations")
            .is_some_and(|s| !s.is_array())
    {
        return;
    }
    // RPC v1 does not echo the plan. Never overwrite an explicit different
    // plan, or infer the provider from an unlabelled, empty file table.
    for source in [document, &*sample] {
        for field in ["system_file_plan", "expected"] {
            if let Some(plan) = source.get(field) {
                if plan != &json!(RPC_SYSTEM_FILES) {
                    return;
                }
                known = true;
            }
        }
    }
    if !known && !files.iter().any(|row| rpc_file_index(row).is_some()) {
        return;
    }
    let mut groups: [Vec<Value>; RPC_SYSTEM_FILES.len()] = std::array::from_fn(|_| Vec::new());
    let mut extra = Vec::new();
    let Value::Array(files) = sample["files"].take() else {
        return;
    };
    for row in files.into_iter().filter(Value::is_object) {
        match rpc_file_index(&row) {
            Some(index) => groups[index].push(row),
            None => extra.push(row),
        }
    }
    // Receipts count files.len() as requested. Unplanned evidence belongs
    // alongside the sample so that it cannot inflate the request count.
    if !extra.is_empty() {
        if let Some(saved) = sample["additional_observations"].as_array_mut() {
            saved.extend(extra);
        } else {
            sample["additional_observations"] = Value::Array(extra);
        }
    }
    sample["files"] = Value::Array(
        RPC_SYSTEM_FILES
            .into_iter()
            .zip(groups)
            .map(|(name, rows)| rpc_file_observation(name, rows))
            .collect(),
    );
    sample["scope"] = json!("system_sample");
    section["status"] = json!("partial");
}

fn rpc_audit_sections(document: &Value, report: &Value) -> Value {
    let mut supplied = document["rpc_sections"].clone();
    let platform = windows_platform::from_report(report);
    let role = platform
        .as_ref()
        .map(|item| item.role.as_str())
        .unwrap_or("unknown");
    if platform.is_some() {
        complete_build_section(&mut supplied, report);
        let accounts = &supplied["local_accounts"];
        if role == "domain_controller"
            && !has_rpc_value(accounts)
            && !matches!(
                accounts["status"].as_str(),
                Some("unavailable" | "not_applicable")
            )
        {
            supplied["local_accounts"] = json!({"status":"not_applicable"});
        }
    }
    if let Some(sample) = supplied.get_mut("system_files") {
        normalize_rpc_sample(document, sample);
    }
    if let Some(sections) = supplied.as_object_mut() {
        normalize_registry_flags(sections, platform.as_ref().is_some_and(|p| p.major < 6), false);
    }
    windows_audit::normalize_tables(&mut supplied, true);
    if let Some(processes) = supplied.get_mut("processes") {
        let status = processes["status"].as_str();
        if matches!(status, Some("partial" | "collected")) {
            if processes["value"]
                .get("total")
                .is_some_and(|total| !total.is_u64())
            {
                processes["status"] = json!("partial");
                processes["value"]["enumeration"] = json!("partial");
            } else {
                let partial = status == Some("partial");
                normalize_processes(processes);
                if partial {
                    processes["status"] = json!("partial");
                }
            }
        }
    }
    windows_audit::complete(&supplied, role, platform.as_ref())
}

pub(crate) fn parse_rpc(
    document: &Value,
    asset: &str,
    expected_hostname: Option<&str>,
) -> Result<Value, AuthError> {
    if !document.get("rpc_sections").is_some_and(Value::is_object) {
        return Err(invalid("Ответ WMI не содержит разделы аудита Windows."));
    }
    let mut report = inventory::windows_report(document)?;
    if document.get("update_scope").and_then(Value::as_str) == Some("wmi_qfe") {
        report["update_scope"] = json!("wmi_qfe");
    }
    let host = report["host"].as_str().unwrap_or("");
    if host.is_empty() {
        return Err(invalid("Имя Windows в снимке не соответствует источнику."));
    }
    let identity = identity(document, host)?;
    if expected_hostname.is_some_and(|expected| !expected_name(expected, host, &identity)) {
        return Err(invalid("Имя Windows в снимке не соответствует источнику."));
    }
    report["node_identity"] = identity;
    let sections = rpc_audit_sections(document, &report);
    let warnings = report["warnings"]
        .as_array_mut()
        .ok_or_else(|| invalid("Некорректные предупреждения Windows."))?;
    if sections.as_object().is_some_and(|rows| {
        rows.values()
            .any(|row| matches!(row["status"].as_str(), Some("partial" | "unavailable")))
    }) {
        warnings.push(json!("windows_audit_incomplete"));
    }
    report["audit"] = json!({"sections": sections, "ports": windows_audit::ports(&sections, asset), "findings": windows_audit::findings(&sections)});
    Ok(report)
}

pub(crate) fn decode_document(raw: &[u8]) -> Result<Value, AuthError> {
    // Signature verification operates on the original bytes. Only decode the BOM here.
    let raw = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    serde_json::from_slice::<crate::applicability::StrictJson>(raw)
        .map(|parsed| parsed.0)
        .map_err(|_| invalid("Ожидается JSON-снимок Windows без повторяющихся полей."))
}

pub(crate) fn parse(
    raw: &[u8],
    asset: &str,
    expected_hostname: Option<&str>,
    file_walk_scope: Option<&str>,
    file_walk_previous: Option<&Value>,
) -> Result<Value, AuthError> {
    parse_document(
        &decode_document(raw)?,
        asset,
        expected_hostname,
        file_walk_scope,
        file_walk_previous,
    )
}

pub(crate) fn parse_document(
    document: &Value,
    asset: &str,
    expected_hostname: Option<&str>,
    file_walk_scope: Option<&str>,
    file_walk_previous: Option<&Value>,
) -> Result<Value, AuthError> {
    if document.get("platform").and_then(Value::as_str) != Some("windows") {
        return Err(invalid("Ожидается JSON-снимок сборщика Windows."));
    }
    let mut report = match document.get("format").and_then(Value::as_str) {
        Some("auditledger-windows-offline/1") => {
            modern(document, file_walk_scope, file_walk_previous)?
        }
        Some("auditledger-windows-legacy/1") => legacy(document)?,
        _ => return Err(invalid("Версия формата снимка Windows не поддерживается.")),
    };
    if let Some(stamp) = document.get("captured_at").filter(|value| !value.is_null()) {
        report["facts_captured_at"] = Value::String(capture_time(stamp)?);
    }
    let host = report["host"].as_str().unwrap_or("");
    if host.is_empty() {
        return Err(invalid("Имя Windows в снимке не соответствует источнику."));
    }
    let identity = identity(document, host)?;
    // A display alias can win on an unbound import, but conflicting explicit
    // names cannot serve as proof of a short-name registration.
    if !netbios_name(expected_hostname).is_empty() {
        let nested = netbios_name(document["inventory"]["netbios_name"].as_str());
        if !nested.is_empty() && identity["netbios_name"] != nested {
            return Err(invalid("Имя Windows в снимке не соответствует источнику."));
        }
    }
    if expected_hostname.is_some_and(|expected| !expected_name(expected, host, &identity)) {
        return Err(invalid("Имя Windows в снимке не соответствует источнику."));
    }
    report["node_identity"] = identity;
    let role = report["_platform_role"]
        .as_str()
        .unwrap_or("unknown")
        .to_owned();
    let mut supplied_sections =
        if document.get("format").and_then(Value::as_str) == Some("auditledger-windows-legacy/1") {
            report["_legacy_sections"].clone()
        } else {
            report["_sections"].clone()
        };
    let platform = windows_platform::from_report(&report);
    if document["format"] == "auditledger-windows-offline/1" {
        windows_audit::normalize_tables(&mut supplied_sections, false);
        if platform.is_some() {
            complete_build_section(&mut supplied_sections, &report);
        }
    }
    let sections = windows_audit::complete(&supplied_sections, &role, platform.as_ref());
    if sections.as_object().is_some_and(|rows| {
        rows.values()
            .any(|row| matches!(row["status"].as_str(), Some("partial" | "unavailable")))
    }) {
        report["warnings"]
            .as_array_mut()
            .ok_or_else(|| invalid("Некорректные предупреждения Windows."))?
            .push(json!("windows_audit_incomplete"));
    }
    report["audit"] = json!({"sections": sections, "ports": windows_audit::ports(&sections, asset), "findings": windows_audit::findings(&sections)});
    if let Some(object) = report.as_object_mut() {
        object.remove("_platform_role");
        object.remove("_legacy_sections");
        object.remove("_sections");
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn modern() -> Value {
        json!({
            "format": "auditledger-windows-offline/1",
            "platform": "windows",
            "captured_at": "2026-12-02T08:00:00+08:00",
            "dns_name": "control-10.lab.test",
            "sections": {
                "password_policy": {"status": "partial", "value": {"values": {"MinimumPasswordLength": 0}}},
                "firewall": {"status": "collected", "value": {"profiles": [{"name": "Public", "enabled": true}]}},
                "tcp": {"status": "collected", "value": {"entries": [{"ip": "0.0.0.0", "port": 445, "pid": 42}]}}
            },
            "inventory": {
                "platform": "windows", "os": "Microsoft Windows 10 Pro", "host": "CONTROL-10",
                "release": "10.0.19045", "build": "19045", "revision": 4000,
                "architecture": "64-bit", "role": "workstation", "product_type": 1,
                "manager": "registry", "updates": ["KB5030000", "KB5030000"],
                "software": [
                    {"name": "Пример", "version": "1.0", "vendor": "Производитель", "source": "registry", "reference": "HKLM\\Example"},
                    {"name": "Пример", "version": "1.0", "vendor": "Производитель", "source": "msi", "reference": "{GUID}"}
                ],
                "software_coverage": {
                    "registry": {"status": "complete", "records": 1},
                    "msi": {"status": "complete", "records": 1}
                }
            }
        })
    }

    fn xp() -> Value {
        json!({
            "format": "auditledger-windows-legacy/1", "platform": "windows", "host": "test-xp",
            "role": "workstation", "architecture": "x86", "os": "Microsoft Windows XP Professional",
            "release": "5.1.2600", "build": "2600", "service_pack": 3,
            "updates": ["KB123456", "KB123456"], "services": [], "local_accounts": [],
            "software": [{"name": "Приложение", "version": "1.2.3", "vendor": "Test vendor",
                "source": "registry", "reference": "SOFTWARE\\Uninstall\\Fixture"}],
            "coverage": {"updates": "collected", "services": "unavailable", "local_accounts": "collected", "registry32": "collected"},
            "software_coverage": {}
        })
    }

    fn parse_fixture(raw: &[u8]) -> Result<Value, crate::auth::AuthError> {
        super::parse(raw, "192.0.2.13", None, None, None)
    }

    // Both readers use this synthetic data, without starting endpoint software.
    fn saved_xp_cases() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/xp-offline-111.json")).unwrap()
    }

    #[test]
    fn xp_offline_archive_roundtrip_sp2_sp3() {
        let cases = saved_xp_cases();
        for sp in [2, 3] {
            for pair in cases["timestamps"].as_array().unwrap() {
                let mut doc = cases["document"].clone();
                doc["service_pack"] = json!(sp);
                doc["captured_at"] = pair[0].clone();
                let plain = serde_json::to_vec(&doc).unwrap();
                let marked = [b"\xef\xbb\xbf".as_slice(), &plain].concat();
                for bytes in [&plain, &marked] {
                    let r = parse_fixture(bytes).unwrap();
                    assert_eq!(r["product"], "Windows XP");
                    assert_eq!(r["architecture"], "x86");
                    assert_eq!(r["service_pack"], sp);
                    assert_eq!(r["host"], doc["host"]);
                    assert_eq!(r["facts_captured_at"], pair[1]);
                    assert_eq!(r["updates"], json!(["KB123456"]));
                    assert_eq!(r["software"][0]["name"], "Учебный пример");
                    let sections = &r["audit"]["sections"];
                    for name in ["servicing", "uac", "disk_protection", "secure_boot"] {
                        assert_eq!(sections[name]["status"], "not_applicable", "{name}");
                    }
                    assert_eq!(sections["defender"]["status"], "unavailable");
                    assert_eq!(sections["services"]["status"], "unavailable");
                }
                assert_eq!(parse_fixture(&plain).unwrap(), parse_fixture(&marked).unwrap());
            }
        }
    }

    #[test]
    fn xp_offline_archive_rejects_invalid_service_pack() {
        let cases = saved_xp_cases();
        let mut doc = cases["document"].clone();
        for sp in cases["invalid_packs"].as_array().unwrap() {
            doc["service_pack"] = sp.clone();
            assert!(parse_fixture(&serde_json::to_vec(&doc).unwrap()).is_err(), "{sp}");
        }
        doc.as_object_mut().unwrap().remove("service_pack");
        assert!(parse_fixture(&serde_json::to_vec(&doc).unwrap()).is_err());
    }

    #[test]
    fn xp_offline_archive_rejects_truncated_ambiguous_or_bad_dates() {
        let cases = saved_xp_cases();
        for sp in [2, 3] {
            let mut doc = cases["document"].clone();
            doc["service_pack"] = json!(sp);
            let plain = doc.to_string();
            let dup = plain.replacen(
                r#""service_pack":"#,
                r#""service_p\u0061ck":1,"service_pack":"#,
                1,
            );
            assert_ne!(dup, plain);
            assert!(parse_fixture(dup.as_bytes()).is_err());
            assert!(parse_fixture(&plain.as_bytes()[..plain.len() - 1]).is_err());
            let twice = [b"\xef\xbb\xbf\xef\xbb\xbf".as_slice(), plain.as_bytes()].concat();
            assert!(parse_fixture(&twice).is_err());
            for timestamp in cases["invalid_dates"].as_array().unwrap() {
                doc["captured_at"] = timestamp.clone();
                assert!(parse_fixture(&serde_json::to_vec(&doc).unwrap()).is_err());
            }
        }
    }

    #[test]
    fn xp_receipt_keeps_explicit_update_status_in_both_formats() {
        for state in ["collected", "partial", "unavailable"] {
            let mut raw = xp();
            raw["coverage"]["updates"] = json!(state);
            raw["updates"] = json!([]);
            let mut nested = raw.clone();
            nested["os_source"] = json!("wmi");
            let offline = json!({"format":"auditledger-windows-offline/1", "platform":"windows",
                "inventory":nested, "sections":{}});
            for doc in [&raw, &offline] {
                let report = parse_fixture(&serde_json::to_vec(doc).unwrap()).unwrap();
                let receipt = crate::inventory::inventory_receipt(&report, "offline");
                assert_eq!(receipt["sections"]["updates"], state, "{}", doc["format"]);
                assert!(report.get("facts_captured_at").is_none());
            }
        }
    }

    #[test]
    fn xp_software_uses_reported_services_and_checks_msi_counts() {
        let mut doc = xp();
        doc["coverage"]["services"] = json!("collected");
        doc["services"] = json!([{"name":"fixture", "display_name":"Example"}]);
        doc["software"].as_array_mut().unwrap().push(json!({
            "name":"Example","source":"services","reference":"fixture"
        }));
        doc["software_coverage"]["msi"] = json!({"status":"complete","records":3});
        let report = parse_fixture(&serde_json::to_vec(&doc).unwrap()).unwrap();
        assert_eq!(report["software_coverage"]["services"]["status"], "complete");
        assert_eq!(report["software_coverage"]["services"]["records"], 1);
        assert_eq!(report["software_coverage"]["msi"]["status"], "partial");
        assert_eq!(report["software_coverage"]["msi"]["records"], 3);
        assert_eq!(report["warnings"].as_array().unwrap().iter()
            .filter(|w| **w == "windows_software_incomplete").count(), 1);
        doc["software_coverage"]["services"] = json!({"status":"unavailable","records":0});
        let report = parse_fixture(&serde_json::to_vec(&doc).unwrap()).unwrap();
        assert_eq!(report["software_coverage"]["services"]["status"], "unavailable");
    }

    #[test]
    fn xp_bad_rows_and_restricted_sources_cannot_look_complete() {
        let mut doc = xp();
        doc["software_coverage"]["msi"] = json!({"status":"complete","records":1});
        doc["software"] = json!([{"source":"msi","name":"Test package","scope":"machine/current-user"}]);
        let report = parse_fixture(&serde_json::to_vec(&doc).unwrap()).unwrap();
        assert_eq!(report["software_coverage"]["msi"]["status"], "partial");
        assert_eq!(report["software_coverage"]["msi"]["scope"], "machine/current-user");
        doc["software"] = json!([{"source":"registry","name":"Test package"}, {"name":"invalid"}]);
        doc["updates"] = json!(["KB1",null]);
        doc["services"] = json!([{"name":"valid"}, {"name":""}]);
        doc["local_accounts"] = json!([{"name":"valid"}, {}]);
        doc["coverage"]["services"] = json!("collected");
        let report = parse_fixture(&serde_json::to_vec(&doc).unwrap()).unwrap();
        let receipt = crate::inventory::inventory_receipt(&report, "offline");
        assert_eq!(report["software"].as_array().unwrap().len(), 1);
        assert_eq!(report["updates"], json!(["KB1"]));
        for field in ["software.registry", "updates", "services", "local_accounts"] {
            assert_eq!(receipt["sections"][field], "partial", "{field}");
        }
        for warning in ["software_rows_invalid","updates_rows_invalid","windows_software_incomplete"] {
            assert!(report["warnings"].as_array().unwrap().contains(&json!(warning)));
        }
    }

    #[test]
    fn xp_unavailable_is_distinct_from_a_valid_empty_list() {
        let mut doc = xp();
        doc.as_object_mut().unwrap().remove("software_coverage");
        doc["software"] = json!([]);
        doc["updates"] = json!([]);
        let report = parse_fixture(&serde_json::to_vec(&doc).unwrap()).unwrap();
        let receipt = crate::inventory::inventory_receipt(&report, "offline");
        assert_eq!(receipt["sections"]["updates"], "collected");
        assert_eq!(receipt["sections"]["software.registry"], "collected");
        assert_eq!(receipt["sections"]["software.msi"], "unavailable");
        assert_eq!(receipt["sections"]["software.appx"], "not_applicable");
        doc["software"] = json!([{"source":"registry","name":""}]);
        doc["updates"] = json!([false]);
        let report = parse_fixture(&serde_json::to_vec(&doc).unwrap()).unwrap();
        let receipt = crate::inventory::inventory_receipt(&report, "offline");
        assert_eq!(receipt["sections"]["updates"], "unavailable");
        assert_eq!(receipt["sections"]["software.registry"], "unavailable");
    }

    #[test]
    fn offline_contract_capture_time_round_trips_on_both_formats() {
        let cases: Value =
            serde_json::from_str(include_str!("../tests/fixtures/snapshot-time.json")).unwrap();
        for mut document in [xp(), modern()] {
            for pair in cases["valid"].as_array().unwrap() {
                document["captured_at"] = pair[0].clone();
                let report = parse_fixture(&serde_json::to_vec(&document).unwrap()).unwrap();
                assert_eq!(report["facts_captured_at"], pair[1], "{}", pair[0]);
            }
            for stamp in cases["invalid"].as_array().unwrap() {
                document["captured_at"] = stamp.clone();
                assert!(
                    parse_fixture(&serde_json::to_vec(&document).unwrap()).is_err(),
                    "{stamp}"
                );
            }
            document["captured_at"] = Value::Null;
            let report = parse_fixture(&serde_json::to_vec(&document).unwrap()).unwrap();
            assert!(report.get("facts_captured_at").is_none());
            document.as_object_mut().unwrap().remove("captured_at");
            let report = parse_fixture(&serde_json::to_vec(&document).unwrap()).unwrap();
            assert!(report.get("facts_captured_at").is_none());
        }
    }

    #[test]
    fn offline_contract_conflicting_aliases_cannot_prove_short_name_registration() {
        let mut document = modern();
        document["netbios_name"] = json!("EXAMPLE-B");
        document["inventory"]["netbios_name"] = json!("CONTROL-10");
        let raw = serde_json::to_vec(&document).unwrap();
        for name in [Some("CONTROL-10"), Some("EXAMPLE-B")] {
            assert!(super::parse(&raw, "192.0.2.13", name, None, None).is_err());
        }
        for name in [None, Some("control-10.lab.test")] {
            let report = super::parse(&raw, "192.0.2.13", name, None, None).unwrap();
            assert_eq!(report["node_identity"]["netbios_name"], "EXAMPLE-B");
        }
        document["netbios_name"] = json!(" control-10 ");
        let report = parse_fixture(&serde_json::to_vec(&document).unwrap()).unwrap();
        assert_eq!(report["node_identity"]["netbios_name"], "CONTROL-10");
    }

    #[test]
    fn offline_contract_rejects_duplicate_metadata_at_any_depth() {
        let raw = modern().to_string();
        for (key, extra) in [
            (r#""captured_at":"#, r#""captured_at":null,"#),
            (r#""host":"#, r#""h\u006fst":"OTHER-HOST","#),
        ] {
            let duplicate = raw.replacen(key, &format!("{extra}{key}"), 1);
            assert_ne!(raw, duplicate);
            assert!(parse_fixture(duplicate.as_bytes()).is_err(), "{key}");
        }
    }

    #[test]
    fn offline_contract_accepts_one_utf8_bom_after_verification() {
        for document in [modern(), xp()] {
            let raw = serde_json::to_vec(&document).unwrap();
            let with_bom = [b"\xef\xbb\xbf".as_slice(), &raw].concat();
            let twice = [b"\xef\xbb\xbf".as_slice(), &with_bom].concat();
            assert_eq!(
                parse_fixture(&raw).unwrap(),
                parse_fixture(&with_bom).unwrap()
            );
            assert!(parse_fixture(&twice).is_err());
        }
    }

    #[test]
    fn parses_modern_windows_without_inventing_missing_evidence() {
        let report = super::parse(
            &serde_json::to_vec(&modern()).unwrap(),
            "192.0.2.13",
            Some("CONTROL-10"),
            None,
            None,
        )
        .unwrap();
        assert_eq!(report["host"], "CONTROL-10");
        assert_eq!(report["facts_captured_at"], "2026-12-02T08:00:00+08:00");
        assert_eq!(report["node_identity"]["dns_name"], "control-10.lab.test");
        assert_eq!(report["node_identity"]["netbios_name"], "CONTROL-10");
        assert_eq!(report["software"].as_array().unwrap().len(), 1);
        assert_eq!(
            report["software"][0]["evidence"].as_array().unwrap().len(),
            2
        );
        assert_eq!(report["updates"], json!(["KB5030000"]));
        assert_eq!(
            report["audit"]["sections"]["password_policy"]["status"],
            "partial"
        );
        assert_eq!(
            report["audit"]["sections"]["defender"]["status"],
            "unavailable"
        );
        assert_eq!(
            report["audit"]["sections"]["local_accounts"]["status"],
            "unavailable"
        );
        assert!(
            report["warnings"]
                .as_array()
                .unwrap()
                .contains(&json!("windows_audit_incomplete"))
        );
        assert!(
            report["audit"]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["title"] == "Минимальная длина пароля равна нулю")
        );
        assert_eq!(report["audit"]["ports"][0]["reachability"], "unconfirmed");
    }

    #[test]
    fn imports_windows_xp_and_marks_newer_controls_not_applicable() {
        let report = super::parse(
            &serde_json::to_vec(&xp()).unwrap(),
            "192.0.2.14",
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(report["host"], "test-xp");
        assert_eq!(report["product"], "Windows XP");
        assert_eq!(report["architecture"], "x86");
        assert_eq!(report["service_pack"], 3);
        assert_eq!(report["updates"], json!(["KB123456"]));
        assert_eq!(
            report["software_coverage"]["appx"]["status"],
            "not_applicable"
        );
        for name in ["servicing", "uac", "disk_protection", "secure_boot"] {
            assert_eq!(
                report["audit"]["sections"][name]["status"], "not_applicable",
                "{name}"
            );
        }
        assert_eq!(
            report["audit"]["sections"]["defender"]["status"],
            "unavailable"
        );
    }

    #[test]
    fn supports_windows_7_8_10_11_and_server_generations() {
        let versions = [
            (
                "6.1.7601",
                "7601",
                "Microsoft Windows 7 Professional",
                "workstation",
                1,
            ),
            (
                "6.3.9600",
                "9600",
                "Microsoft Windows 8.1 Pro",
                "workstation",
                1,
            ),
            (
                "10.0.19045",
                "19045",
                "Microsoft Windows 10 Pro",
                "workstation",
                1,
            ),
            (
                "10.0.22631",
                "22631",
                "Microsoft Windows 11 Pro",
                "workstation",
                1,
            ),
            (
                "5.2.3790",
                "3790",
                "Microsoft Windows Server 2003 R2",
                "server",
                3,
            ),
            (
                "6.0.6002",
                "6002",
                "Microsoft Windows Server 2008",
                "server",
                3,
            ),
            (
                "6.1.7601",
                "7601",
                "Microsoft Windows Server 2008 R2",
                "server",
                3,
            ),
            (
                "6.2.9200",
                "9200",
                "Microsoft Windows Server 2012",
                "server",
                3,
            ),
            (
                "6.3.9600",
                "9600",
                "Microsoft Windows Server 2012 R2",
                "server",
                3,
            ),
            (
                "10.0.14393",
                "14393",
                "Microsoft Windows Server 2016",
                "server",
                3,
            ),
            (
                "10.0.17763",
                "17763",
                "Microsoft Windows Server 2019",
                "server",
                3,
            ),
            (
                "10.0.20348",
                "20348",
                "Microsoft Windows Server 2022",
                "server",
                3,
            ),
            (
                "10.0.26100",
                "26100",
                "Microsoft Windows Server 2025",
                "server",
                3,
            ),
        ];
        for (release, build, os, role, product_type) in versions {
            let mut document = modern();
            document["inventory"]["release"] = json!(release);
            document["inventory"]["build"] = json!(build);
            document["inventory"]["os"] = json!(os);
            document["inventory"]["role"] = json!(role);
            document["inventory"]["product_type"] = json!(product_type);
            let report = super::parse(
                &serde_json::to_vec(&document).unwrap(),
                "192.0.2.13",
                None,
                None,
                None,
            )
            .unwrap_or_else(|error| panic!("{os} ({release}) was rejected: {error:?}"));
            assert_eq!(report["release"], release);
            assert_eq!(report["build"], build);
            if release == "6.1.7601" {
                assert_eq!(
                    report["software_coverage"]["appx"]["status"],
                    "not_applicable"
                );
            }
        }
    }

    #[test]
    fn production_windows10_compatibility_version_uses_collected_product_version() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/windows10-file-version-compatibility.json"
        ))
        .unwrap();
        assert_eq!(fixture["summary"]["tests"], 82);
        assert_eq!(fixture["summary"]["definitions"], 141);
        assert_eq!(fixture["definition_ids"].as_array().unwrap().len(), 141);

        let mut facts = std::collections::BTreeMap::new();
        for test in fixture["tests"].as_array().unwrap() {
            for item in test["production"].as_array().unwrap() {
                let key = (
                    item["filepath"].as_str().unwrap().to_lowercase(),
                    item["version"].as_str().unwrap().to_string(),
                    item["product_version"].as_str().unwrap().to_string(),
                );
                facts.insert(key, item);
            }
        }
        let mut document = modern();
        document["inventory"]["software"] = Value::Array(
            facts
                .values()
                .map(|item| {
                    json!({
                        "name": item["name"], "version": item["version"],
                        "vendor": item["vendor"], "source": "files",
                        "reference": item["filepath"],
                        "product_version": item["product_version"],
                    })
                })
                .collect(),
        );
        let report = super::parse(
            &serde_json::to_vec(&document).unwrap(),
            "192.0.2.10",
            Some("CONTROL-10"),
            None,
            None,
        )
        .unwrap();
        let software = report["software"].as_array().unwrap();
        let expected = facts.len();
        let mut checked = 0;
        for ((path, version, product_version), item) in facts {
            let row = software
                .iter()
                .find(|row| {
                    row["evidence"].as_array().is_some_and(|evidence| {
                        evidence.iter().any(|evidence| {
                            evidence["reference"]
                                .as_str()
                                .is_some_and(|value| value.to_lowercase() == path)
                                && evidence["product_version"] == product_version
                        })
                    })
                })
                .unwrap_or_else(|| panic!("missing normalized fact for {}", item["filepath"]));
            let evidence = row["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .find(|evidence| {
                    evidence["reference"]
                        .as_str()
                        .is_some_and(|value| value.to_lowercase() == path)
                        && evidence["product_version"] == product_version
                })
                .unwrap();
            assert_eq!(
                row["version"], product_version,
                "wrong file version for {path}"
            );
            assert_eq!(
                evidence["file_version"], version,
                "lost FileVersion for {path}"
            );
            checked += 1;
        }
        assert_eq!(checked, expected);
    }

    #[test]
    fn windows_xp_and_7_keep_translated_file_version_semantics() {
        for (release, build, os, architecture) in [
            (
                "5.1.2600",
                "2600",
                "Microsoft Windows XP Professional",
                "x86",
            ),
            (
                "6.1.7601",
                "7601",
                "Microsoft Windows 7 Professional",
                "64-bit",
            ),
        ] {
            let mut document = modern();
            document["inventory"]["release"] = json!(release);
            document["inventory"]["build"] = json!(build);
            document["inventory"]["os"] = json!(os);
            document["inventory"]["architecture"] = json!(architecture);
            document["inventory"]["software"] = json!([{
                "name": "Microsoft Windows", "version": "6.2.19041.6456",
                "vendor": "Microsoft Corporation", "source": "files",
                "reference": r"C:\Windows\System32\ntoskrnl.exe",
                "product_version": "10.0.19041.6456",
            }]);
            let report = super::parse(
                &serde_json::to_vec(&document).unwrap(),
                "192.0.2.10",
                Some("CONTROL-10"),
                None,
                None,
            )
            .unwrap();
            assert_eq!(report["software"][0]["version"], "6.2.19041.6456");
            assert!(
                report["software"][0]["evidence"][0]
                    .get("file_version")
                    .is_none()
            );
        }
    }

    #[test]
    fn windows_file_walk_continuation_preserves_previous_audit_and_software() {
        let stamp = "c".repeat(64);
        let next = json!({"version": 1, "stamp": stamp, "root": 0, "frames": [{"path": "C:\\", "after": "Windows"}, {"path": "C:\\Windows", "after": ""}]});
        let mut initial = modern();
        let name = r"HKEY_LOCAL_MACHINE\SOFTWARE\Example!Version";
        initial["inventory"]["registry_facts"] = json!({
            (name):[{"windows_view":"32_bit", "status":"complete", "type":"reg_sz", "value":"2.0"}]
        });
        initial["inventory"]["software_coverage"]["files"] = json!({
            "status":"partial", "all_local_disks":true, "records":1, "files_seen":2,
            "errors":1, "access_denied":1, "failures_dropped":1,
            "failures":[{"operation":"read_dir", "path":r"C:\Old", "raw_os_error":5}]
        });
        initial["inventory"]["software"] = json!([{"kind": "ignored", "name": "one.exe", "version": "1", "vendor": "Vendor", "source": "files", "reference": "C:\\one.exe"}]);
        initial["inventory"]["file_walk_progress"] = json!({
            "stamp":stamp, "next":next, "stop_reason":"directory_batch",
            "directory_batches":2, "directory_entries_scanned":4096, "elapsed_ms":100,
            "limits":{"directory_entries":4096, "records":512}, "pass_in_run":1
        });
        let first = super::parse(
            &serde_json::to_vec(&initial).unwrap(),
            "192.0.2.13",
            None,
            Some("operation"),
            None,
        )
        .unwrap();
        assert_eq!(first["file_walk"]["passes"], 1);

        let mut continuation = modern();
        continuation["file_walk_only"] = json!(true);
        continuation["inventory"]
            .as_object_mut()
            .unwrap()
            .remove("registry_facts");
        continuation["sections"] = json!({});
        continuation["inventory"]["software_coverage"]["files"] = json!({
            "status":"complete", "all_local_disks":true, "records":1, "files_seen":3, "errors":2,
            "failures_dropped":2,
            "failures":[{"operation":"entry_metadata", "path":r"C:\New\app.exe", "raw_os_error":5}]
        });
        continuation["inventory"]["software"] = json!([{"name": "two.exe", "version": "2", "vendor": "Vendor", "source": "files", "reference": "C:\\two.exe"}]);
        continuation["inventory"]["file_walk_progress"] = json!({
            "stamp":stamp, "resumed":true, "next":null, "stop_reason":"complete",
            "directory_batches":3, "directory_entries_scanned":5000, "elapsed_ms":150,
            "limits":{"directory_entries":2048, "records":256}, "pass_in_run":2
        });
        let second = super::parse(
            &serde_json::to_vec(&continuation).unwrap(),
            "192.0.2.13",
            None,
            Some("operation"),
            Some(&first),
        )
        .unwrap();
        assert_eq!(
            second["registry_facts"],
            initial["inventory"]["registry_facts"]
        );
        assert_eq!(second["registry_facts_inherited"], true);
        assert!(first["facts_captured_at"].is_string());
        assert_eq!(second["registry_facts_at"], first["facts_captured_at"]);
        for latest in [
            json!({}),
            json!({(name):[{"windows_view":"32_bit","status":"unavailable"}]}),
        ] {
            continuation["inventory"]["registry_facts"] = latest.clone();
            let updated = super::parse(
                &serde_json::to_vec(&continuation).unwrap(),
                "192.0.2.13",
                None,
                Some("operation"),
                Some(&first),
            )
            .unwrap();
            assert!(updated.get("registry_facts_inherited").is_none());
            if latest == json!({}) {
                assert!(updated.get("registry_facts").is_none());
            } else {
                assert_eq!(updated["registry_facts"], latest);
            }
        }
        assert_eq!(second["file_walk"]["passes"], 2);
        assert_eq!(
            second["audit"]["sections"]["password_policy"]["status"],
            "partial"
        );
        assert_eq!(second["software_coverage"]["files"]["files_seen"], 5);
        assert_eq!(second["software_coverage"]["files"]["errors"], 3);
        assert_eq!(second["software_coverage"]["files"]["failures_dropped"], 3);
        assert_eq!(
            second["software_coverage"]["files"]["failures"][0]["path"],
            r"C:\Old"
        );
        assert_eq!(
            second["software_coverage"]["files"]["failures"][1]["path"],
            r"C:\New\app.exe"
        );
        assert_eq!(
            second["software_coverage"]["files"]["stop_reasons"],
            json!({"directory_batch":1, "complete":1})
        );
        assert_eq!(second["software_coverage"]["files"]["directory_batches"], 5);
        assert_eq!(
            second["software_coverage"]["files"]["directory_entries_scanned"],
            9096
        );
        assert_eq!(second["software_coverage"]["files"]["elapsed_ms"], 250);
        assert_eq!(
            second["software_coverage"]["files"]["effective_directory_entries"],
            2048
        );
        assert_eq!(
            second["software_coverage"]["files"]["effective_records"],
            256
        );
        assert_eq!(second["software_coverage"]["files"]["pass_in_run"], 2);
        assert_eq!(second["software"].as_array().unwrap().len(), 2);
        assert!(
            super::parse(
                &serde_json::to_vec(&continuation).unwrap(),
                "192.0.2.13",
                None,
                Some("operation"),
                None
            )
            .is_err()
        );
    }

    fn paired_windows_fixture() -> (Value, Value) {
        let doc: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/windows_inventory_equivalence.json"
        )).unwrap();
        let mut rpc = doc["inventory"].clone();
        rpc["protocol"] = json!("auditledger-inventory/1");
        rpc["rpc_sections"] = doc["sections"].clone();
        for key in ["dns_name", "netbios_name"] {
            rpc[key] = doc[key].clone();
        }
        (doc, rpc)
    }

    fn paired_reports(doc: &Value, rpc: &Value) -> [Value; 2] {
        [
            super::parse(&serde_json::to_vec(doc).unwrap(), "192.0.2.44", None, None, None).unwrap(),
            super::parse_rpc(rpc, "192.0.2.44", None).unwrap(),
        ]
    }

    #[test]
    fn nonempty_bad_rows_cannot_become_successful_empty_inventories() {
        let item = json!({"source":"registry","name":"Valid"});
        for (software, updates, state, warning, length) in [
            (Value::Null, Value::Null, "unavailable", "unavailable", 0),
            (json!([null, {"name":"No source"}]), json!([null, " "]), "unavailable", "unavailable", 0),
            (json!([item, false, {"name":"X","source":[]}]), json!(["KB1",42]), "partial", "rows_invalid", 1),
        ] {
            let (mut doc, mut rpc) = paired_windows_fixture();
            for data in [&mut doc["inventory"], &mut rpc] {
                data["software"] = software.clone();
                data["updates"] = updates.clone();
            }
            for report in paired_reports(&doc, &rpc) {
                let receipt = crate::inventory::inventory_receipt(&report, "test");
                for key in ["software", "updates"] {
                    let flag = json!(format!("{key}_{warning}"));
                    assert!(report["warnings"].as_array().unwrap().contains(&flag));
                    assert_eq!(report[key].as_array().unwrap().len(), length);
                }
                assert_eq!(receipt["sections"]["software.registry"], state);
                assert_eq!(receipt["sections"]["updates"], state);
            }
        }
    }

    #[test]
    fn explicit_errors_without_coverage_do_not_make_preserved_rows_authoritative() {
        let (mut doc, mut rpc) = paired_windows_fixture();
        for data in [&mut doc["inventory"], &mut rpc] {
            data.as_object_mut().unwrap().remove("software_coverage");
            data["warnings"] = json!(["updates_unavailable", "software_unavailable"]);
        }
        for report in paired_reports(&doc, &rpc) {
            let receipt = crate::inventory::inventory_receipt(&report, "test");
            assert_eq!(receipt["sections"]["updates"], "unavailable");
            assert_eq!(receipt["sections"]["software"], "unavailable");
            assert!(!report["updates"].as_array().unwrap().is_empty());
            assert!(!report["software"].as_array().unwrap().is_empty());
        }
    }

    #[test]
    fn package_level_limit_downgrades_complete_source_on_both_paths() {
        for (key, scope) in [("msi", "machine/current-user"), ("appx", "current-user")] {
            let (mut doc, mut rpc) = paired_windows_fixture();
            for data in [&mut doc["inventory"], &mut rpc] {
                data["software"] = json!([{"source":key,"scope":scope,"name":"Test"}]);
                data["software_coverage"][key] = json!({"status":"complete","records":1});
            }
            for report in paired_reports(&doc, &rpc) {
                assert_eq!(report["software_coverage"][key],
                           json!({"scope":scope,"status":"partial","records":1}));
            }
        }
    }

    #[test]
    fn application_metadata_and_file_versions_agree_without_unchecked_paths() {
        for (vendor, version, normalized) in [
            ("Microsoft Corporation", "6.2.22631.7", true),
            ("Test", "6.2.22631.7", false),
            ("Microsoft Corporation", "6.2.22000.7", false),
            ("Microsoft Corporation", "6.2.22631.+4", false),
            ("Microsoft Corporation", "6.2.22631.4294967296", false),
        ] {
            let (mut doc, mut rpc) = paired_windows_fixture();
            for data in [&mut doc["inventory"], &mut rpc] {
                data["program_files"] = json!({"directory":"C:\\Test", "directory_x86":"C:\\X\u{7f}Y"});
                data["java_home"] = json!("C:\\J\u{0}ava");
                data["thunderbird_home"] = json!("C:\\Thunderbird");
                data["software"] = json!([{"name":"Test","source":"files","version":version,
                    "vendor":vendor,"reference":"C:\\Test\\file.dll","product_version":"10.0.22631.5"}]);
            }
            for report in paired_reports(&doc, &rpc) {
                assert_eq!(report["program_files"], json!({"directory":"C:\\Test"}));
                assert!(report.get("java_home").is_none());
                assert_eq!(report["thunderbird_home"], "C:\\Thunderbird");
                let row = &report["software"][0];
                assert_eq!(row["version"], if normalized { "10.0.22631.5" } else { version });
                assert_eq!(row["evidence"][0].get("file_version").and_then(Value::as_str),
                           normalized.then_some(version));
            }
        }
    }

    #[test]
    fn both_paths_keep_full_dns_and_reject_incompatible_suffixes() {
        let (mut doc, mut rpc) = paired_windows_fixture();
        for input in [&mut doc, &mut rpc] {
            input.as_object_mut().unwrap().remove("dns_name");
            input.as_object_mut().unwrap().remove("netbios_name");
        }
        doc["inventory"]["host"] = json!("QA-WIN11.Example.Invalid.");
        rpc["host"] = doc["inventory"]["host"].clone();
        for report in paired_reports(&doc, &rpc) {
            assert_eq!(report["node_identity"], json!({"dns_name":"qa-win11.example.invalid","netbios_name":""}));
        }
        assert!(super::parse_rpc(&rpc, "192.0.2.44", Some("QA-WIN11")).is_ok());
        assert!(super::parse_rpc(&rpc, "192.0.2.44", Some("QA-WIN11.other.invalid")).is_err());
        doc["inventory"]["dns_name"] = json!("qa-win11.other.invalid");
        rpc["dns_name"] = doc["inventory"]["dns_name"].clone();
        assert!(super::parse_rpc(&rpc, "192.0.2.44", None).is_err());
        assert!(super::parse(&serde_json::to_vec(&doc).unwrap(), "192.0.2.44", None, None, None).is_err());
    }

    #[test]
    fn contradictory_display_versions_remain_partial_without_header_enrichment() {
        for (value, expected) in [(json!("22H2"),"partial"), (json!(" 23h2 "), "collected"), (Value::Null, "collected")] {
            let (mut doc, mut rpc) = paired_windows_fixture();
            let section = json!({"status":"collected","value":{"display_version":value}});
            doc["sections"]["build"] = section.clone();
            rpc["rpc_sections"]["build"] = section.clone();
            for report in paired_reports(&doc, &rpc) {
                let build = &report["audit"]["sections"]["build"];
                assert_eq!(build["status"], expected);
                assert_eq!(build["value"]["display_version"], value);
                if expected == "partial" {
                    assert_eq!(build["value"], section["value"]);
                }
            }
        }
    }

    #[test]
    fn offline_partial_tables_keep_valid_entries_and_do_not_hide_data_loss() {
        for (name, key) in [
            ("services","entries"), ("local_accounts","accounts"), ("tcp","entries"),
            ("udp","entries"), ("system_files","files"), ("system_files","folders"),
            ("disk_protection","volumes"), ("firewall","profiles"),
        ] {
            let (mut doc, _) = paired_windows_fixture();
            let saved = doc["sections"][name]["value"][key][0].clone();
            assert!(saved.is_object());
            for raw in [Value::Null, json!([null, saved]), json!("broken")] {
                doc["sections"][name] = json!({"status":"collected","value":{(key):raw}});
                let report = super::parse(&serde_json::to_vec(&doc).unwrap(), "192.0.2.44", None, None, None).unwrap();
                let section = &report["audit"]["sections"][name];
                assert_eq!(section["status"], "partial", "{name}.{key}");
                assert_eq!(section["value"][key].as_array().unwrap().len(), usize::from(raw.is_array()));
                assert_eq!(report["audit"]["sections"]["hardware"], doc["sections"]["hardware"]);
            }
        }
    }

    #[test]
    fn blank_rpc_scope_can_only_expand_an_independently_identified_plan() {
        for scope in [Value::Null, json!(""), json!("\t"), json!(" ")] {
            for valid in [true, false] {
                let (_, mut rpc) = paired_windows_fixture();
                let files = if valid {
                    json!([{"relative_path":super::RPC_SYSTEM_FILES[0]}])
                } else { json!([]) };
                rpc["rpc_sections"]["system_files"] = json!({"status":"collected","value":{
                    "source":"WMI:CIM_DataFile","scope":scope,"files":files
                }});
                let report = super::parse_rpc(&rpc, "192.0.2.44", None).unwrap();
                let sample = &report["audit"]["sections"]["system_files"];
                assert_eq!(sample["value"]["files"].as_array().unwrap().len(), if valid { 6 } else { 0 });
                if valid {
                    assert_eq!(sample["status"], "partial");
                }
            }
        }
    }

    #[test]
    fn paired_agent_and_rpc_preserve_all_supplied_sections_and_receipts() {
        let (doc, rpc) = paired_windows_fixture();
        let mut offline = super::parse(&serde_json::to_vec(&doc).unwrap(), "192.0.2.44", Some("QA-WIN11"), None, None).unwrap();
        let agentless = super::parse_rpc(&rpc, "192.0.2.44", Some("QA-WIN11")).unwrap();
        let input = doc["sections"].as_object().unwrap();
        assert_eq!(input.len(), 17);
        let mut receipt = crate::inventory::inventory_receipt(&offline, "offline");
        let other = crate::inventory::inventory_receipt(&agentless, "rpc");
        for (name, source) in input {
            assert_eq!(offline["audit"]["sections"][name], agentless["audit"]["sections"][name], "{name}");
            assert_eq!(receipt["sections"][name], source["status"], "{name}");
        }
        assert_eq!(receipt["system_files"]["requested"], 6);
        assert_eq!(receipt["transport"], "offline");
        assert_eq!(other["transport"], "rpc");
        receipt["transport"] = json!("rpc");
        assert_eq!(receipt, other);
        assert_eq!(offline["collector"], doc["format"]);
        offline.as_object_mut().unwrap().remove("collector");
        assert_eq!(offline, agentless);
    }

    #[test]
    fn rpc_does_not_fill_gaps_from_a_different_collector_or_upgrade_a_partial() {
        let (_, mut input) = paired_windows_fixture();
        input["rpc_sections"].as_object_mut().unwrap().remove("hardware");
        input["rpc_sections"]["remote_desktop"] = json!({"status":"partial","value":{"enabled":false,"nla":false}});
        input["rpc_sections"]["smb"] = json!({"status":"collected","value":{"guest":false}});
        let sections = rpc_sections(&input);
        assert_eq!(sections["hardware"]["status"], "unavailable");
        assert_eq!(sections["remote_desktop"]["status"], "partial");
        assert_eq!(sections["remote_desktop"]["value"]["missing"], json!([]));
        assert_eq!(sections["smb"]["status"], "partial");
        assert_eq!(sections["smb"]["value"]["guest"], false);
        input["rpc_sections"]["smb"]["value"] = json!({});
        assert_eq!(rpc_sections(&input)["smb"]["status"], "unavailable");
    }

    fn rpc_fixture() -> Value {
        let mut document = modern()["inventory"].clone();
        document["service_pack"] = json!(0);
        document["rpc_sections"] = json!({});
        document
    }

    fn rpc_sections(document: &Value) -> Value {
        super::parse_rpc(document, "192.0.2.10", None).unwrap()["audit"]["sections"].clone()
    }

    #[test]
    fn rpc_system_files_keep_observations_without_inflating_requests() {
        let mut data = rpc_fixture();
        let names = super::RPC_SYSTEM_FILES;
        data["protocol"] = json!("auditledger-inventory/1");
        let row = |i: usize, status: &str| {
            json!({
                "relative_path":names[i], "path":format!(r"C:\Windows\{}",names[i]),
                "status":status, "version":"10.0.1.2", "size":1024
            })
        };
        let mut failed = row(2, "unavailable");
        failed["reason"] = json!("access_denied");
        let extra = json!({"relative_path":"other.dll","status":"skipped"});
        data["rpc_sections"]["system_files"] = json!({"status":"collected","reason":"timeout","value":{
            "folders":[{"path":"example"}],
            "files":[row(0,"collected"),row(0,"collected"),row(1,"absent"),failed,
                row(3,"skipped"),row(4,"collected"),row(4,"absent"),extra]
        }});
        let report = super::parse_rpc(&data, "192.0.2.10", None).unwrap();
        let receipt = crate::inventory::inventory_receipt(&report, "rpc");
        assert_eq!(
            receipt["system_files"],
            json!({
                "requested":6, "outcomes":{"collected":1,"absent":1,"unavailable":1,"skipped":1,"unreported":2}
            })
        );
        let section = &report["audit"]["sections"]["system_files"];
        let value = &section["value"];
        assert_eq!(section["status"], "partial");
        assert_eq!(section["reason"], "timeout");
        assert_eq!(value["scope"], "system_sample");
        assert!(value.get("source").is_none());
        assert_eq!(value["folders"][0]["path"], "example");
        assert_eq!(value["additional_observations"], json!([extra]));
        let files = value["files"].as_array().unwrap();
        assert_eq!(files.len(), names.len());
        for (i, status) in [
            "collected",
            "absent",
            "unavailable",
            "skipped",
            "unreported",
            "unreported",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(files[i]["relative_path"], names[i]);
            assert_eq!(files[i]["status"], status);
            assert_eq!(files[i].get("version").is_some(), i == 0);
            assert_eq!(files[i].get("size").is_some(), i == 0);
        }
        assert_eq!(files[0], row(0, "collected"));
        assert_eq!(files[2]["reason"], "access_denied");
        assert_eq!(
            files[4]["observations"],
            json!([row(4, "collected"), row(4, "absent")])
        );
        assert_eq!(
            files[5],
            json!({"status":"unreported","relative_path":names[5],"path":names[5]})
        );
        data["rpc_sections"]["system_files"] = section.clone();
        assert_eq!(rpc_sections(&data)["system_files"], *section);
    }

    #[test]
    fn rpc_does_not_guess_file_plans_or_suppress_unavailability() {
        let mut data = rpc_fixture();
        let sample = json!({"scope":"system_sample","source":"WMI:CIM_DataFile","files":[]});
        let key = "system_files";
        data["rpc_sections"][key] = json!({"status":"partial","value":sample});
        assert_eq!(rpc_sections(&data)[key]["value"], sample);
        data["protocol"] = json!("auditledger-inventory/1");
        let sections = rpc_sections(&data);
        let files = sections[key]["value"]["files"].as_array().unwrap();
        assert_eq!(files.len(), 6);
        assert!(files.iter().all(|row| row["status"] == "unreported"));
        for sample in [
            json!({"files":[]}),
            json!({"scope":"system_sample","source":"other","files":[]}),
            json!({"scope":"other","source":"WMI:CIM_DataFile","files":[]}),
            json!({"scope":"system_sample","source":"WMI:CIM_DataFile","expected":["other"],"files":[]}),
            json!({"scope":"system_sample","source":"WMI:CIM_DataFile"}),
        ] {
            data["rpc_sections"][key]["value"] = sample.clone();
            assert_eq!(rpc_sections(&data)[key]["value"], sample);
        }
        data["rpc_sections"][key]["value"] = sample.clone();
        data["system_file_plan"] = json!([]);
        assert_eq!(rpc_sections(&data)[key]["value"], sample);
        data["system_file_plan"] = json!(super::RPC_SYSTEM_FILES);
        data["registry_only"] = json!(true);
        assert_eq!(rpc_sections(&data)[key]["value"], sample);
        data["registry_only"] = json!(false);
        let error = json!({"status":"unavailable","reason":"access_denied"});
        data["rpc_sections"][key] = error.clone();
        assert_eq!(rpc_sections(&data)[key], error);
    }

    #[test]
    fn rpc_invalid_file_metadata_cannot_claim_a_present_or_absent_file() {
        let names = super::RPC_SYSTEM_FILES;
        let mut data = rpc_fixture();
        data["protocol"] = json!("auditledger-inventory/1");
        data["system_file_plan"] = json!(names);
        data["rpc_sections"]["system_files"] = json!({"status":"partial","value":{"files":[
            {"relative_path":names[0],"path":"wrong","status":"absent"},
            {"relative_path":names[1],"path":format!(r"D:\Win\{}",names[1]),"status":"collected","version":" "},
            {"relative_path":names[2],"path":format!(r"D:\Win\{}",names[2]),"status":"no_version","size":0},
            {"relative_path":names[3],"path":format!(r"D:\Win\{}",names[3]),"status":"no_version","size":false},
            {"relative_path":names[4],"path":format!(r"D:\Win\{}",names[4]),"status":"invalid"},
            {"relative_path":names[5].to_ascii_uppercase(),"path":format!(r"D:\Win\{}",names[5]),"status":"no_version","size":9223372036854775808_u64}
        ]}});
        let sections = rpc_sections(&data);
        let files = &sections["system_files"]["value"]["files"];
        for i in [0usize, 1, 4] {
            assert_eq!(files[i]["status"], "unreported");
            assert_eq!(
                files[i]["observations"][0],
                data["rpc_sections"]["system_files"]["value"]["files"][i]
            );
        }
        assert_eq!(files[2]["size"], 0);
        for i in [3usize, 5] {
            assert_eq!(files[i]["status"], "no_version");
            assert!(files[i].get("size").is_none());
        }
    }

    #[test]
    fn rpc_build_preserves_zeroes_and_does_not_merge_conflicting_measurements() {
        let mut data = rpc_fixture();
        data["revision"] = json!(0);
        let expected =
            json!({"version":"10.0.19045", "build":"19045", "service_pack":0, "revision":0});
        assert_eq!(
            rpc_sections(&data)["build"],
            json!({"status":"partial","value":expected})
        );

        data["rpc_sections"]["build"] = json!({"status":"collected","value":null});
        assert_eq!(
            rpc_sections(&data)["build"],
            json!({"status":"partial","value":expected})
        );
        data["rpc_sections"]["build"] = json!({"status":"partial","value":{"build":19045}});
        let before = data.clone();
        let build = &rpc_sections(&data)["build"];
        assert_eq!(data, before);
        assert_eq!(build["status"], "partial");
        assert_eq!(build["value"]["build"], 19045);
        assert_eq!(build["value"]["service_pack"], 0);
        assert_eq!(build["value"]["revision"], 0);

        for conflict in [
            json!({"build":"19044"}),
            json!({"version":"10.0.19044"}),
            json!({"service_pack":false}),
            json!({"revision":1}),
        ] {
            data["rpc_sections"]["build"] = json!({"status":"collected","value":conflict});
            assert_eq!(
                rpc_sections(&data)["build"],
                json!({"status":"partial","value":conflict})
            );
        }
        data["rpc_sections"]["build"] = json!({"status":"partial","value":{"service_pack":null}});
        assert_eq!(
            rpc_sections(&data)["build"]["value"].get("service_pack"),
            Some(&Value::Null)
        );
        data["rpc_sections"]["build"] = json!({"status":"unavailable","reason":"access_denied"});
        assert_eq!(rpc_sections(&data)["build"], data["rpc_sections"]["build"]);
        data["rpc_sections"] = json!({});
        data["build"] = json!("12345");
        assert_eq!(
            rpc_sections(&data)["build"],
            json!({"status":"unavailable"})
        );
    }

    #[test]
    fn rpc_only_marks_absent_local_accounts_inapplicable_for_verified_controllers() {
        let mut data = rpc_fixture();
        data["os"] = json!("Microsoft Windows Server 2019 Standard");
        data["release"] = json!("10.0.17763");
        data["build"] = json!("17763");
        data["role"] = json!("server");
        data["product_type"] = json!(2);
        assert_eq!(
            rpc_sections(&data)["local_accounts"]["status"],
            "not_applicable"
        );
        for supplied in [
            json!({"status":"not_applicable"}),
            json!({"status":"unavailable","reason":"access_denied"}),
            json!({"status":"partial","value":{"accounts":[]}}),
        ] {
            data["rpc_sections"]["local_accounts"] = supplied.clone();
            assert_eq!(rpc_sections(&data)["local_accounts"], supplied);
        }
        data["rpc_sections"]["local_accounts"] = json!({"status":"not_applicable"});
        data["product_type"] = json!(3);
        assert_eq!(
            rpc_sections(&data)["local_accounts"]["status"],
            "unavailable"
        );
        data["product_type"] = json!(2);
        data["build"] = json!("12345");
        assert_eq!(
            rpc_sections(&data)["local_accounts"]["status"],
            "unavailable"
        );
    }

    #[test]
    fn rpc_distinguishes_malformed_missing_and_empty_top_level_lists() {
        for (field, warning) in [
            ("updates", "updates_unavailable"),
            ("software", "software_unavailable"),
        ] {
            for (rows, expected) in [
                (None, 0),
                (Some(json!([])), 0),
                (Some(Value::Null), 1),
                (Some(json!("damaged")), 1),
                (Some(json!({})), 1),
            ] {
                let mut data = rpc_fixture();
                data.as_object_mut().unwrap().remove(field);
                if let Some(value) = rows {
                    if value.is_object() {
                        data["warnings"] = json!([warning]);
                    }
                    data[field] = value;
                }
                let report = super::parse_rpc(&data, "192.0.2.10", None).unwrap();
                assert_eq!(report[field], json!([]));
                let occurrences = report["warnings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|row| row.as_str() == Some(warning))
                    .count();
                assert_eq!(occurrences, expected, "{field}");
            }
        }
    }

    #[test]
    fn rpc_process_paths_keep_original_scope_and_enumeration_gaps() {
        let mut data = rpc_fixture();
        data["rpc_sections"]["processes"] = json!({
            "status":"collected", "value":{"total":3,"entries":[
                {"pid":0,"path":""},{"pid":4,"path":""},{"pid":99,"path":null}
            ]}
        });
        let rows = &rpc_sections(&data)["processes"];
        assert_eq!(rows["status"], "partial");
        assert_eq!(rows["value"]["enumeration"], "complete");
        assert_eq!(
            rows["value"]["executable_path_not_applicable"],
            json!([0, 4])
        );
        assert_eq!(rows["value"]["missing_executable_path"], json!([99]));
        data["rpc_sections"]["processes"] = json!({
            "status":"partial","value":{"total":1,"entries":[{"pid":4,"path":""}]}
        });
        assert_eq!(rpc_sections(&data)["processes"]["status"], "partial");
        data["rpc_sections"]["processes"] = json!({
            "status":"collected","value":{"total":1,"entries":[null,{"pid":4,"path":""}]}
        });
        let rows = &rpc_sections(&data)["processes"];
        assert_eq!(rows["status"], "partial");
        assert_eq!(rows["value"]["enumeration"], "partial");
        assert_eq!(rows["value"]["entries"].as_array().unwrap().len(), 1);
        for (supplied, expected) in [
            (json!({"total":3}), json!({"total":3})),
            (
                json!({"total":3, "entries":null}),
                json!({
                    "total":3, "entries":[], "enumeration":"partial",
                    "missing_executable_path":[], "executable_path_not_applicable":[]
                }),
            ),
        ] {
            data["rpc_sections"]["processes"] = json!({"status":"collected","value":supplied});
            assert_eq!(
                rpc_sections(&data)["processes"],
                json!({"status":"partial","value":expected})
            );
        }
        for invalid in [Value::Null, json!(true), json!(-1), json!("1")] {
            data["rpc_sections"]["processes"] = json!({
                "status":"collected","value":{"total":invalid,"entries":[{"pid":4}]}
            });
            let rows = &rpc_sections(&data)["processes"];
            assert_eq!(rows["status"], "partial");
            assert_eq!(rows["value"]["enumeration"], "partial");
        }
        data["rpc_sections"]["processes"] = json!({
            "status":"collected","value":{"entries":[null,{"pid":4}]}
        });
        let rows = &rpc_sections(&data)["processes"];
        assert_eq!(rows["status"], "partial");
        assert_eq!(rows["value"], json!({"entries":[{"pid":4}]}));
    }

    #[test]
    fn rpc_response_preserves_inventory_coverage_and_audit_evidence() {
        let document = json!({
            "protocol": "auditledger-inventory/1", "platform": "windows", "host": "WORKSTATION",
            "os": "Microsoft Windows 10 Pro", "os_source": "cim", "release": "10.0.19045",
            "build": "19045", "revision": 4000, "architecture": "64-bit", "product_type": 1,
            "service_pack": 0, "role": "workstation", "manager": "registry",
            "software": [], "updates": ["KB5030000"], "update_scope": "wmi_qfe", "warnings": [],
            "software_coverage": {"registry": {"status": "complete", "records": 0}},
            "rpc_sections": {
                "build": {"status": "partial", "value": {"version": "10.0.19045", "build": "19045", "service_pack": 0}},
                "services": {"status": "collected", "value": {"entries": []}},
                "local_accounts": {"status": "collected", "value": {"accounts": []}},
                "system_files": {"status": "partial", "value": {"scope": "system_sample", "source": "WMI:CIM_DataFile", "files": []}}
            }
        });
        let report = super::parse_rpc(&document, "10.42.0.12", None).unwrap();
        assert_eq!(report["host"], "WORKSTATION");
        assert_eq!(report["update_scope"], "wmi_qfe");
        assert_eq!(report["service_pack"], 0);
        assert_eq!(
            report["audit"]["sections"]["services"]["status"],
            "collected"
        );
        assert_eq!(
            report["audit"]["sections"]["local_accounts"]["status"],
            "collected"
        );
        assert_eq!(
            report["audit"]["sections"]["system_files"]["value"]["source"],
            "WMI:CIM_DataFile"
        );
        assert_eq!(
            report["audit"]["sections"]["defender"]["status"],
            "unavailable"
        );
        assert!(
            report["warnings"]
                .as_array()
                .unwrap()
                .contains(&json!("windows_audit_incomplete"))
        );
        assert!(super::parse_rpc(&document, "10.42.0.12", Some("OTHER")).is_err());
        assert!(super::parse_rpc(&document, "10.42.0.12", Some("WORKSTATION")).is_ok());
    }

    #[test]
    fn registered_netbios_matches_fqdn_without_rewriting_hostname() {
        let fqdn = "DESKTOP-GICC5H1.mshome.net";
        let mut document = modern();
        document["inventory"]["host"] = json!(fqdn);
        document["dns_name"] = json!(fqdn);
        let raw = serde_json::to_vec(&document).unwrap();
        let report =
            super::parse(&raw, "192.168.152.135", Some("DESKTOP-GICC5H1"), None, None).unwrap();
        assert_eq!(report["host"], fqdn);
        assert_eq!(report["node_identity"]["dns_name"], fqdn.to_lowercase());
        assert_eq!(report["node_identity"]["netbios_name"], "");

        document["inventory"]["host"] = json!("OTHER-HOST.mshome.net");
        document["dns_name"] = json!("OTHER-HOST.mshome.net");
        assert!(
            super::parse(
                &serde_json::to_vec(&document).unwrap(),
                "192.168.152.135",
                Some("DESKTOP-GICC5H1"),
                None,
                None
            )
            .is_err()
        );

        document["inventory"]["host"] = json!("DESKTOP-GICC5H1.bad_domain");
        document["dns_name"] = json!("DESKTOP-GICC5H1.bad_domain");
        assert!(
            super::parse(
                &serde_json::to_vec(&document).unwrap(),
                "192.168.152.135",
                Some("DESKTOP-GICC5H1"),
                None,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn unicode_netbios_requires_matching_registration_and_nonempty_host() {
        let mut document = modern();
        document["inventory"]["host"] = json!("IMPAL-ПК");
        document["dns_name"] = json!("");
        let raw = serde_json::to_vec(&document).unwrap();
        let report = super::parse(&raw, "192.168.152.143", Some("IMPAL-ПК"), None, None).unwrap();
        assert_eq!(report["host"], "IMPAL-ПК");
        assert_eq!(report["node_identity"]["dns_name"], "");
        assert_eq!(report["node_identity"]["netbios_name"], "IMPAL-ПК");
        for expected in ["WIN-7S57215OGK5", ""] {
            assert!(
                super::parse(&raw, "192.168.152.143", Some(expected), None, None).is_err(),
                "accepted unexpected registration {expected:?}"
            );
        }

        document["inventory"]["host"] = json!("");
        assert!(
            super::parse(
                &serde_json::to_vec(&document).unwrap(),
                "192.168.152.143",
                Some("IMPAL-ПК"),
                None,
                None
            )
            .is_err()
        );
    }

    fn modern_xp_statuses() -> Value {
        let mut document = modern();
        document["inventory"]["os"] = json!("Microsoft Windows XP Professional");
        document["inventory"]["host"] = json!("XP-TEST");
        document["inventory"]["release"] = json!("5.1.2600");
        document["inventory"]["build"] = json!("2600");
        document["inventory"]["architecture"] = json!("x86");
        document["inventory"]["service_pack"] = json!(3);
        document["sections"] = json!({
            "hardware": {"status": "partial", "value": {
                "manufacturer": "Test vendor", "model": "XP VM", "memory": 1073741824_i64,
                "processors": [{"name": "Test CPU"}], "disks": [{"model": "Test disk"}],
                "interfaces": [{"description": "Test NIC"}]
            }},
            "system_files": {"status": "partial", "value": {
                "scope": "system_sample",
                "expected": ["System32\\netapi32.dll", "System32\\drivers\\mrxsmb.sys"],
                "files": [
                    {"relative_path": "System32\\netapi32.dll", "path": "C:\\Windows\\System32\\netapi32.dll", "version": "5.1.2600.2180"},
                    {"relative_path": "System32\\drivers\\mrxsmb.sys", "path": "C:\\Windows\\System32\\drivers\\mrxsmb.sys", "version": "5.1.2600.2180"}
                ]
            }},
            "smb": {"status": "partial", "value": {"server_sign": false, "client_sign": false}},
            "remote_desktop": {"status": "partial", "value": {"enabled": false, "nla": null}},
            "processes": {"status": "partial", "value": {"total": 4, "entries": [
                {"name": "System Idle Process", "pid": 0, "parent": 0, "path": ""},
                {"name": "System", "pid": 4, "parent": 0, "path": ""},
                {"name": "protected.exe", "pid": 100, "parent": 4, "path": ""},
                {"name": "services.exe", "pid": 101, "parent": 4, "path": "C:\\Windows\\System32\\services.exe"}
            ]}}
        });
        document
    }

    #[test]
    fn incomplete_hardware_and_process_ids_stay_partial_in_a_snapshot() {
        let mut doc = modern_xp_statuses();
        let valid = json!({
            "memory": 2147483648_u64, "processors": [{"name": "CPU"}],
            "disks": [{"size": 1024}], "interfaces": [{"dhcp": false, "addresses": []}]
        });
        let parse = |doc: &Value| -> Value {
            super::parse(&serde_json::to_vec(doc).unwrap(), "192.0.2.14", None, None, None)
                .unwrap()["audit"]["sections"].clone()
        };
        for expected in ["partial", "unavailable", "collected"] {
            doc["sections"]["hardware"] = json!({"status": expected, "value": valid});
            assert_eq!(parse(&doc)["hardware"]["status"], expected);
        }
        for (path, replacement) in [
            ("/memory", Value::Null),
            ("/memory", json!(0)),
            ("/processors", json!([])),
            ("/processors", json!([null])),
            ("/disks/0/size", json!(false)),
            ("/disks/0/size", Value::Null),
            ("/interfaces/0/dhcp", Value::Null),
            ("/interfaces/0/addresses", json!([42])),
        ] {
            let mut value = valid.clone();
            *value.pointer_mut(path).unwrap() = replacement;
            doc["sections"]["hardware"] = json!({"status": "collected", "value": value});
            let section = &parse(&doc)["hardware"];
            assert_eq!(section["status"], "partial", "{path}");
            assert_eq!(section["value"], value);
        }
        for row in [
            Value::Null, json!({"pid": null, "path": "app.exe"}),
            json!({"pid": 4294967296_i64, "path": "app.exe"}),
        ] {
            doc["sections"]["processes"] = json!({"status": "collected", "value": {
                "total": 2, "entries": [row, {"pid": 4, "path": ""}]
            }});
            let process = &parse(&doc)["processes"];
            assert_eq!(process["status"], "partial");
            assert_eq!(process["value"]["enumeration"], "partial");
            assert_eq!(process["value"]["executable_path_not_applicable"], json!([4]));
        }
        for value in [json!({"total": 0}), json!({"total": 0, "entries": null}),
                      json!({"total": 0, "entries": [], "enumeration": "partial"})] {
            doc["sections"]["processes"] = json!({"status": "collected", "value": value});
            assert_eq!(parse(&doc)["processes"]["status"], "partial");
        }
    }

    #[test]
    fn legacy_service_and_account_values_survive_without_invented_defaults() {
        let mut doc = xp();
        doc["coverage"]["services"] = json!("collected");
        doc["services"] = json!([
            {"name":"svc", "identity":"User", "binary":"C:\\Тест\\svc.exe", "pid":0},
            {"name":"other", "identity":false, "binary":{}, "pid":4294967296_u64}
        ]);
        doc["local_accounts"] = json!([
            {"name":"a", "sid":"S-1-5-21-101-102-103-501", "disabled":false, "locked":false,
             "password_required":true, "password_expires":false, "builtin_rid":500},
            {"name":"b", "sid":"wrong-500", "builtin_rid":500, "password_expires_flag":true},
            {"name":"c", "sid":"S-1-5-21-1-2-3-4294967296"},
            {"name":"d", "sid":"S-1-5-21-1-2-+3-500"},
            {"name":"e", "sid":"S-1-5-21-1-2-3-4-500"}
        ]);
        let report = super::parse(&serde_json::to_vec(&doc).unwrap(), "192.0.2.14", None, None, None).unwrap();
        let sections = &report["audit"]["sections"];
        let services = &sections["services"]["value"]["entries"];
        assert_eq!(services[0]["identity"], "User");
        assert_eq!(services[0]["binary"], "C:\\Тест\\svc.exe");
        assert_eq!(services[0]["pid"], 0);
        for field in ["identity", "binary", "pid"] {
            assert_eq!(services[1][field], Value::Null);
        }
        let accounts = &sections["local_accounts"]["value"]["accounts"];
        assert_eq!(accounts[0]["builtin_rid"], 501);
        assert_eq!(accounts[0]["enabled"], true);
        assert_eq!(accounts[0]["locked"], false);
        assert_eq!(accounts[0]["password_required"], true);
        assert_eq!(accounts[0]["password_expires_flag"], false);
        assert_eq!(accounts[1]["password_expires_flag"], true);
        for row in &accounts.as_array().unwrap()[1..] {
            assert_eq!(row["builtin_rid"], Value::Null);
        }
    }

    #[test]
    fn normalizes_modern_xp_statuses_without_hiding_missing_paths_or_audit_gaps() {
        let document = modern_xp_statuses();
        let report = super::parse(
            &serde_json::to_vec(&document).unwrap(),
            "192.0.2.14",
            None,
            None,
            None,
        )
        .unwrap();
        let sections = &report["audit"]["sections"];
        assert_eq!(sections["hardware"]["status"], "partial");
        assert_eq!(sections["system_files"]["status"], "collected");
        assert_eq!(sections["system_files"]["value"]["missing"], json!([]));
        assert_eq!(sections["smb"]["status"], "collected");
        assert_eq!(sections["remote_desktop"]["status"], "collected");
        assert_eq!(sections["remote_desktop"]["value"]["nla"], "not_applicable");
        assert_eq!(sections["processes"]["status"], "partial");
        assert_eq!(sections["processes"]["value"]["enumeration"], "complete");
        assert_eq!(
            sections["processes"]["value"]["missing_executable_path"],
            json!([100])
        );
        assert_eq!(
            sections["processes"]["value"]["executable_path_not_applicable"],
            json!([0, 4])
        );
        assert_eq!(
            sections["processes"]["value"]["entries"][0]["path_status"],
            "not_applicable"
        );
        assert_eq!(
            sections["processes"]["value"]["entries"][2]["path_status"],
            "unavailable"
        );
        assert!(
            report["warnings"]
                .as_array()
                .unwrap()
                .contains(&json!("windows_audit_incomplete"))
        );

        let mut kernel_only = document;
        kernel_only["sections"]["processes"]["value"] = json!({"total": 3, "entries": [
            {"name": "System Idle Process", "pid": 0, "parent": 0, "path": ""},
            {"name": "System", "pid": 4, "parent": 0, "path": ""},
            {"name": "services.exe", "pid": 101, "parent": 4, "path": "C:\\Windows\\System32\\services.exe"}
        ]});
        let report = super::parse(
            &serde_json::to_vec(&kernel_only).unwrap(),
            "192.0.2.14",
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            report["audit"]["sections"]["processes"]["status"],
            "collected"
        );
    }

    #[test]
    fn synchronizes_raw_legacy_xp_scope_smb_and_rdp_statuses() {
        let mut document = xp();
        document["configuration"] = json!({
            "smb": {"server_sign": false, "client_sign": false},
            "remote_desktop": {"enabled": false, "nla": null}
        });
        document["system_files"] = json!([
            {"relative_path": "System32\\netapi32.dll", "path": "C:\\Windows\\System32\\netapi32.dll", "version": "5.1.2600.2180"},
            {"relative_path": "System32\\drivers\\mrxsmb.sys", "path": "C:\\Windows\\System32\\drivers\\mrxsmb.sys", "version": "5.1.2600.2180"}
        ]);
        let report = super::parse(
            &serde_json::to_vec(&document).unwrap(),
            "192.0.2.14",
            None,
            None,
            None,
        )
        .unwrap();
        let sections = &report["audit"]["sections"];
        assert_eq!(sections["system_files"]["status"], "collected");
        assert_eq!(sections["system_files"]["value"]["scope"], "system_sample");
        assert_eq!(sections["system_files"]["value"]["missing"], json!([]));
        assert_eq!(sections["smb"]["status"], "collected");
        assert_eq!(sections["remote_desktop"]["status"], "collected");
        assert_eq!(sections["remote_desktop"]["value"]["nla"], "not_applicable");

        document["system_files"] = json!([
            {"relative_path": "System32\\netapi32.dll", "path": "C:\\Windows\\System32\\netapi32.dll", "version": "5.1.2600.2180"}
        ]);
        document["configuration"]["smb"]["client_sign"] = Value::Null;
        let report = super::parse(
            &serde_json::to_vec(&document).unwrap(),
            "192.0.2.14",
            None,
            None,
            None,
        )
        .unwrap();
        let sections = &report["audit"]["sections"];
        assert_eq!(sections["system_files"]["status"], "partial");
        assert_eq!(
            sections["system_files"]["value"]["missing"],
            json!(["System32\\drivers\\mrxsmb.sys"])
        );
        assert_eq!(sections["smb"]["status"], "partial");
        assert_eq!(sections["smb"]["value"]["missing"], json!(["client_sign"]));
        assert!(
            report["warnings"]
                .as_array()
                .unwrap()
                .contains(&json!("windows_audit_incomplete"))
        );
    }

    #[test]
    fn offline_inventory_keeps_both_legacy_registry_views_and_msi_diagnostics() {
        fn verify(raw: &[u8]) {
            let doc: Value = serde_json::from_slice(raw).unwrap();
            let input = &doc["inventory"];
            let output = super::parse(raw, "", None, None, None).unwrap();
            let pair = |row: &Value| (
                row["source"].as_str().unwrap_or_default().to_owned(),
                row["reference"].as_str().unwrap_or_default().to_owned(),
                row["registry_view"].as_u64(),
            );
            let mut before: Vec<_> = input["software"].as_array().unwrap().iter().map(pair).collect();
            let mut after: Vec<_> = output["software"].as_array().unwrap().iter()
                .flat_map(|row| row["evidence"].as_array().unwrap()).map(pair).collect();
            before.sort_unstable();
            after.sort_unstable();
            // A failure must not print the raw host, file names or registry paths.
            assert!(!before.is_empty() && before == after, "software evidence changed on import");
            let source = &input["software_coverage"]["msi"];
            let saved = &output["software_coverage"]["msi"];
            for field in ["status", "records", "errors", "stage", "failed_operation", "hresult", "fallback", "scope"] {
                assert!(source[field] == saved[field], "MSI field changed on import: {field}");
            }
            if source["status"] == "partial" {
                assert!(output["warnings"].as_array().unwrap().iter()
                    .any(|item| item == "windows_software_incomplete"));
            }
            if let Some(processes) = doc.pointer("/sections/processes/value/entries").and_then(Value::as_array) {
                let saved = &output["audit"]["sections"]["processes"];
                assert_eq!(processes.len(), saved["value"]["entries"].as_array().unwrap().len());
                let missing = processes.iter().filter(|row| {
                    !matches!(row["pid"].as_u64(), Some(0 | 4))
                        && row["path"].as_str().unwrap_or("").trim().is_empty()
                }).count();
                assert_eq!(saved["value"]["missing_executable_path"].as_array().unwrap().len(), missing);
                if missing > 0 {
                    assert_eq!(saved["status"], "partial");
                }
            }
        }
        let mut sample = modern();
        let data = &mut sample["inventory"];
        data["software_coverage"]["msi"] = json!({
            "status":"partial", "records":1, "errors":1, "stage":"ProductsEx",
            "failed_operation":"ProductsEx", "hresult":-2147467259_i64,
            "scope":"machine/current-user", "fallback":"Installer.Products"
        });
        let rows = data["software"].as_array_mut().unwrap();
        rows[0]["registry_view"] = json!(32);
        let mut second = rows[0].clone();
        second["registry_view"] = json!(64);
        rows.push(second);
        verify(&serde_json::to_vec(&sample).unwrap());
        if let Some(path) = std::env::var_os("AUDITLEDGER_QA_XP_SNAPSHOT") {
            let metadata = std::fs::metadata(&path).unwrap();
            assert!(metadata.is_file() && metadata.len() <= 32 * 1024 * 1024);
            verify(&std::fs::read(path).unwrap());
        }
    }

    #[test]
    fn preserves_modern_and_raw_legacy_msi_fallback_diagnostics_and_software_warning() {
        for mut document in [modern(), xp()] {
            let target = if document["format"] == "auditledger-windows-offline/1" {
                &mut document["inventory"]
            } else {
                &mut document
            };
            target["software_coverage"]["msi"] = json!({
                "status": "partial", "records": 1, "errors": 1,
                "stage": "ProductsEx", "failed_operation": "Enumerator", "fallback": "Installer.Products",
                "scope": "machine/current-user", "hresult": -2147024894_i64
            });
            let report = super::parse(
                &serde_json::to_vec(&document).unwrap(),
                "192.0.2.14",
                None,
                None,
                None,
            )
            .unwrap();
            assert_eq!(report["software_coverage"]["msi"]["status"], "partial");
            assert_eq!(report["software_coverage"]["msi"]["stage"], "ProductsEx");
            assert_eq!(report["software_coverage"]["msi"]["failed_operation"], "Enumerator");
            assert_eq!(
                report["software_coverage"]["msi"]["fallback"],
                "Installer.Products"
            );
            assert_eq!(
                report["software_coverage"]["msi"]["scope"],
                "machine/current-user"
            );
            assert_eq!(
                report["software_coverage"]["msi"]["hresult"],
                -2147024894_i64
            );
            assert!(
                report["warnings"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("windows_software_incomplete"))
            );
        }
    }

    #[test]
    fn rejects_identity_time_and_platform_contradictions() {
        let raw = serde_json::to_vec(&modern()).unwrap();
        assert!(super::parse(&raw, "192.0.2.13", Some("OTHER"), None, None).is_err());
        for timestamp in [
            json!(false),
            json!(0),
            json!(""),
            json!([]),
            json!({}),
            json!("2026-12-02T08:00:00"),
        ] {
            let mut document = modern();
            document["captured_at"] = timestamp;
            assert!(
                super::parse(
                    &serde_json::to_vec(&document).unwrap(),
                    "192.0.2.13",
                    None,
                    None,
                    None
                )
                .is_err()
            );
        }
        let mut document = modern();
        document["inventory"]["build"] = json!("19044");
        assert!(
            super::parse(
                &serde_json::to_vec(&document).unwrap(),
                "192.0.2.13",
                None,
                None,
                None
            )
            .is_err()
        );
        let mut legacy = xp();
        legacy["coverage"]
            .as_object_mut()
            .unwrap()
            .remove("registry32");
        assert!(
            super::parse(
                &serde_json::to_vec(&legacy).unwrap(),
                "192.0.2.14",
                None,
                None,
                None
            )
            .is_err()
        );
    }
}
