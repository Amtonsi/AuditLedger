use serde_json::{Map, Value, json};

use crate::auth::AuthError;

fn text(value: &str, limit: usize) -> String {
    value
        .chars()
        .map(|character| {
            if character == ' ' || (!character.is_control() && !character.is_whitespace()) {
                character
            } else {
                ' '
            }
        })
        .collect::<String>()
        .trim()
        .chars()
        .take(limit)
        .collect()
}

fn push_release_fact(report: &mut Value, path: &str, value: &str) {
    let facts = report
        .as_object_mut()
        .expect("report object")
        .entry("release_facts")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .expect("release facts object");
    facts
        .entry(path)
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .expect("release fact list")
        .push(json!(value));
}

pub(crate) fn linux_report(raw: &[u8]) -> Result<Value, AuthError> {
    let mut report = json!({"host": "", "os": "", "release": "", "build": "", "architecture": "",
        "manager": "", "role": "unknown", "warnings": [], "software": [], "updates": []});
    for row in String::from_utf8_lossy(raw).lines() {
        let fields: Vec<&str> = row.split('\t').collect();
        match fields.as_slice() {
            ["pkg", name, version, architecture] => {
                let name = text(name, 320);
                if !name.is_empty() {
                    report["software"].as_array_mut().expect("software list").push(json!({
                        "name": name, "version": text(version, 320), "architecture": text(architecture, 320),
                    }));
                }
            }
            ["release_fact", path, value]
                if matches!(
                    *path,
                    "/etc/os-release"
                        | "/etc/astra_version"
                        | "/etc/astra/build_version"
                        | "/etc/astra/hotfix_version"
                        | "/etc/astra_license"
                ) =>
            {
                push_release_fact(
                    &mut report,
                    path,
                    &value.chars().take(512).collect::<String>(),
                );
            }
            [key, value] => {
                let value = text(value, 320);
                match *key {
                    "host" | "os" | "release" | "architecture" | "manager" => {
                        report[*key] = json!(value)
                    }
                    "PRETTY_NAME" => {
                        report["distribution"] =
                            json!(value.trim_matches(|character| matches!(character, '"' | '\'')))
                    }
                    "VERSION_ID" => {
                        report["distribution_version"] =
                            json!(value.trim_matches(|character| matches!(character, '"' | '\'')));
                        push_release_fact(
                            &mut report,
                            "/etc/os-release",
                            &format!("VERSION_ID={}", value.chars().take(512).collect::<String>()),
                        );
                    }
                    "ID" => {
                        report["distribution_id"] = json!(
                            value
                                .trim_matches(|character| matches!(character, '"' | '\''))
                                .to_lowercase()
                        )
                    }
                    "NAME" => push_release_fact(
                        &mut report,
                        "/etc/os-release",
                        &format!("NAME={}", value.chars().take(512).collect::<String>()),
                    ),
                    "warning" if value == "software_unavailable" => report["warnings"]
                        .as_array_mut()
                        .expect("warnings list")
                        .push(json!(value)),
                    "CPE_NAME" => report["cpe"] = json!(value),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    if report["os"] != "Linux" || report["host"].as_str().unwrap_or("").is_empty() {
        return Err(AuthError::InvalidInput(
            "Ответ SSH не содержит идентификацию Linux.".into(),
        ));
    }
    if report["manager"].as_str().unwrap_or("").is_empty()
        && !report["warnings"].as_array().is_some_and(|warnings| {
            warnings
                .iter()
                .any(|warning| warning == "software_unavailable")
        })
    {
        report["warnings"]
            .as_array_mut()
            .expect("warnings list")
            .push(json!("software_unavailable"));
    }
    Ok(report)
}

fn value_text(value: Option<&Value>, limit: usize) -> String {
    value
        .and_then(Value::as_str)
        .map(|value| text(value, limit))
        .unwrap_or_default()
}

fn unsigned(value: Option<&Value>, maximum: u64) -> Option<u64> {
    value
        .and_then(Value::as_u64)
        .filter(|value| *value <= maximum)
}

fn supported_software_source(value: &str) -> bool {
    matches!(value, "registry" | "user_registry" | "msi" | "appx" | "services" | "files")
}

// Older unmanifested processes may record a compatibility FileVersion on
// Windows 10+. Require a separately recorded product build and keep both.
fn compatibility_version(file: &str, product: &str) -> bool {
    fn parts(value: &str) -> Option<[u32; 4]> {
        let mut parts = value.split('.');
        let mut result = [0; 4];
        for part in &mut result {
            let n = parts.next()?;
            if n.len() > 10 || !n.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *part = n.parse().ok()?;
        }
        parts.next().is_none().then_some(result)
    }
    matches!((parts(file), parts(product)),
        (Some([6, 2, x, _]), Some([10, 0, y, _])) if x == y)
}

pub(crate) fn windows_software(
    rows: Option<&Value>,
    with_sources: bool,
    install_location_capability: bool,
    modern_file_versions: bool,
) -> Vec<Value> {
    let mut software: Vec<Value> = Vec::new();
    let mut identities: std::collections::BTreeMap<
        (String, String, String, String, String),
        usize,
    > = std::collections::BTreeMap::new();
    for item in rows.and_then(Value::as_array).into_iter().flatten() {
        let Some(item) = item.as_object() else {
            continue;
        };
        let name = value_text(item.get("name"), 320);
        if name.is_empty() {
            continue;
        }
        let mut version = value_text(item.get("version"), 160);
        let vendor = value_text(item.get("vendor"), 320);
        let Some(source) = item.get("source").and_then(Value::as_str)
            .filter(|source| supported_software_source(source)) else {
            // Keep legacy flat rows, but retain provenance on rows that have it.
            if !with_sources {
                software.push(json!({"name": name, "version": version, "vendor": vendor}));
            }
            continue;
        };
        let reference = value_text(item.get("reference"), 384);
        let mut evidence = json!({"source": source, "reference": reference});
        if matches!(source, "registry" | "user_registry")
            && matches!(item.get("registry_view").and_then(Value::as_u64), Some(32 | 64))
        {
            evidence["registry_view"] = item["registry_view"].clone();
        }
        let value = value_text(item.get("value"), 384);
        if !value.is_empty() {
            evidence["value"] = json!(value);
        }
        let install_home = value_text(item.get("install_home"), 384);
        if !install_home.is_empty() {
            evidence["install_home"] = json!(install_home);
        }
        let install_location = value_text(item.get("install_location"), 384);
        if source == "registry" && install_location_capability && !install_location.is_empty() {
            evidence["install_location"] = json!(install_location);
        }
        let product_version = value_text(item.get("product_version"), 160);
        if source == "files" && !product_version.is_empty() {
            evidence["product_version"] = json!(product_version);
        }
        let mut file_version = value_text(item.get("file_version"), 160);
        if modern_file_versions
            && source == "files"
            && item.get("vendor").and_then(Value::as_str).is_some_and(|name| name.eq_ignore_ascii_case("Microsoft Corporation"))
            && compatibility_version(
                item.get("version").and_then(Value::as_str).unwrap_or(""),
                item.get("product_version").and_then(Value::as_str).unwrap_or(""),
            )
        {
            if file_version.is_empty() {
                file_version = version;
            }
            version = product_version;
        }
        if source == "files" && !file_version.is_empty() {
            evidence["file_version"] = json!(file_version);
        }
        let arch = value_text(item.get("architecture"), 12).to_lowercase();
        if (matches!(source, "appx" | "files") && matches!(arch.as_str(), "x86" | "x64" | "arm64"))
            || (source == "appx" && arch == "neutral")
        {
            evidence["architecture"] = json!(arch);
        }
        let scope = value_text(item.get("scope"), 192);
        if !scope.is_empty() {
            evidence["scope"] = json!(scope);
        }
        if source == "appx" {
            if let Some(registrations) =
                unsigned(item.get("registrations"), u64::MAX).filter(|value| *value > 0)
            {
                evidence["registrations"] = json!(registrations);
            }
        }
        let kind = match source {
            "appx" if item.get("framework").and_then(Value::as_bool) == Some(true) => "framework",
            "appx" => "appx",
            "services" => "service",
            "files" => "file",
            _ => "application",
        };
        let extra = if matches!(kind, "appx" | "framework" | "service") {
            reference.to_lowercase()
        } else {
            String::new()
        };
        let identity = (
            kind.into(),
            name.to_lowercase(),
            version.to_lowercase(),
            vendor.to_lowercase(),
            extra,
        );
        if let Some(index) = identities.get(&identity).copied() {
            let entries = software[index]["evidence"]
                .as_array_mut()
                .expect("evidence list");
            if !entries.contains(&evidence) {
                entries.push(evidence);
            }
        } else {
            identities.insert(identity, software.len());
            software.push(json!({"name": name, "version": version, "vendor": vendor, "kind": kind, "evidence": [evidence]}));
        }
    }
    software
}

fn windows_file_failure(value: &Value) -> Option<Value> {
    let failure = value.as_object()?;
    if failure.len() != 3 {
        return None;
    }
    let operation = failure.get("operation")?.as_str()?;
    if !matches!(
        operation,
        "directory_metadata"
            | "directory_required"
            | "read_dir"
            | "read_dir_entry"
            | "entry_metadata"
            | "depth_limit"
            | "path_limit"
            | "evidence_open"
            | "version_info_size"
            | "version_info_read"
    ) {
        return None;
    }
    let path = failure.get("path")?.as_str()?;
    if !crate::file_inventory::local_path(path) {
        return None;
    }
    let code = failure.get("raw_os_error")?;
    if !code.is_null()
        && !code
            .as_i64()
            .is_some_and(|code| i32::try_from(code).is_ok())
    {
        return None;
    }
    Some(json!({"operation":operation, "path":path, "raw_os_error":code}))
}

const MSI_OPERATIONS: &[&str] = &[
    "CreateObject",
    "ProductsEx",
    "Enumerator",
    "Product",
    "MsiEnumProductsExW",
];

// Legacy reports keep per-context MSI counts separate from the global totals.
// Retain only bounded counters and known failure codes, never provider text.
fn preserve_msi_contexts(target: &mut Value, supplied: Option<&Value>) {
    let Some(raw) = supplied.and_then(Value::as_object) else {
        return;
    };
    let mut contexts = Map::new();
    for name in ["machine", "users"] {
        let Some(item) = raw.get(name) else {
            continue;
        };
        let mut context = json!({});
        let status = item.get("status").and_then(Value::as_str);
        if matches!(status, Some("complete" | "partial" | "unavailable")) {
            context["status"] = item["status"].clone();
        }
        let mut invalid = false;
        for key in [
            "query_ok",
            "query_errors",
            "enumerated",
            "records",
            "errors",
        ] {
            if let Some(count) = unsigned(item.get(key), MAX_SOFTWARE) {
                context[key] = json!(count);
            } else if item.get(key).is_some() {
                invalid = true;
            }
        }
        if item
            .get("failed_operation")
            .and_then(Value::as_str)
            .is_some_and(|op| MSI_OPERATIONS.contains(&op))
        {
            context["failed_operation"] = item["failed_operation"].clone();
        }
        if let Some(code) = item
            .get("hresult")
            .and_then(Value::as_i64)
            .filter(|code| (i32::MIN as i64..=u32::MAX as i64).contains(code))
        {
            context["hresult"] = json!(code);
        }
        if status == Some("complete")
            && (invalid
                || context["query_errors"].as_u64().is_some_and(|n| n > 0)
                || context["errors"].as_u64().is_some_and(|n| n > 0)
                || context.get("failed_operation").is_some()
                || context["hresult"].as_i64().is_some_and(|n| n != 0))
        {
            context["status"] = json!("partial");
        }
        if context["status"] != "complete" && target["status"] == "complete" {
            target["status"] = json!("partial");
        }
        if context.as_object().is_some_and(|row| !row.is_empty()) {
            contexts.insert(name.to_owned(), context);
        }
    }
    if !contexts.is_empty() {
        target["contexts"] = Value::Object(contexts);
    }
}

fn preserve_msi_diagnostics(target: &mut Value, supplied: &serde_json::Map<String, Value>) {
    if !matches!(
        supplied.get("status").and_then(Value::as_str),
        Some("partial" | "unavailable")
    ) && target["status"] != "partial" {
        return;
    }
    for (field, allowed) in [
        ("stage", &["CreateObject", "ProductsEx"][..]),
        ("failed_operation", MSI_OPERATIONS),
        (
            "fallback",
            &[
                "Installer.Products",
                "Installer.ProductsEx",
                "MsiEnumProductsExW",
            ][..],
        ),
        ("scope", &["machine/current-user"][..]),
    ] {
        if supplied
            .get(field)
            .and_then(Value::as_str)
            .is_some_and(|value| allowed.contains(&value))
        {
            target[field] = supplied[field].clone();
        }
    }
    if let Some(code) = supplied.get("native_status").and_then(Value::as_u64)
        .filter(|&code| code > 0 && code <= u32::MAX as u64)
    {
        target["native_status"] = json!(code);
    }
    if supplied
        .get("hresult")
        .and_then(Value::as_i64)
        .is_some_and(|value| value >= i32::MIN as i64 && value <= u32::MAX as i64)
    {
        target["hresult"] = supplied["hresult"].clone();
    }
}

fn windows_msi_failure(value: &Value) -> Option<Value> {
    let failure = value.as_object()?;
    if failure.len() != 2 {
        return None;
    }
    let property = failure.get("property")?.as_str()?;
    if !matches!(
        property,
        "InstallState" | "InstalledProductName" | "VersionString" | "Publisher"
    ) {
        return None;
    }
    let native_status = failure.get("native_status")?.as_u64()?;
    if native_status > u32::MAX as u64 {
        return None;
    }
    Some(json!({"property":property, "native_status":native_status}))
}

// The PowerShell metadata reader accepts printable ASCII and BMP letters and
// numbers. The byte limit includes the optional trailing Node.js separator.
fn application_directory(value: &str, nodejs: bool) -> bool {
    if !(4..=384).contains(&value.len()) {
        return false;
    }
    let path = if nodejs {
        value.strip_suffix('\\').unwrap_or(value)
    } else {
        value
    };
    let bytes = path.as_bytes();
    bytes.len() >= 4
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && path[3..].split('\\').all(|part| {
            !part.is_empty()
                && !part.ends_with(['.', ' '])
                && part.chars().all(|ch| match ch {
                    ':' | '/' | '*' | '?' | '"' | '<' | '>' | '|' => false,
                    ' '..='~' => true,
                    _ => ch <= '\u{ffff}' && ch.is_alphanumeric(),
                })
        })
}

fn firefox_registry_root(value: &Value, hive: &str) -> Option<Value> {
    let root = value.as_object()?;
    if root.len() != 3 || root.get("hive")? != hive {
        return None;
    }
    let key = root.get("key")?.as_str()?;
    let path = root.get("value")?.as_str()?;
    let suffix = if hive == "HKEY_LOCAL_MACHINE" {
        key.strip_prefix(r"Software\Mozilla\Mozilla Firefox\")?
    } else {
        key.split_once('\\')?
            .1
            .strip_prefix(r"Software\Mozilla\Mozilla Firefox\")?
    };
    if key.len() > 384
        || !key.is_ascii()
        || suffix.is_empty()
        || suffix.contains(['\\', '/'])
        || key.chars().any(char::is_control)
        || !application_directory(path, false)
    {
        return None;
    }
    Some(json!({"hive":hive, "key":key, "value":path}))
}

fn nodejs_registry_root(value: &Value) -> Option<Value> {
    let root = value.as_object()?;
    if root.len() != 3
        || root.get("hive")? != "HKEY_LOCAL_MACHINE"
        || !root.get("key")?
            .as_str()
            .is_some_and(|key| key.eq_ignore_ascii_case(r"SOFTWARE\Node.js"))
    {
        return None;
    }
    if !application_directory(root.get("value")?.as_str()?, true) {
        return None;
    }
    Some(json!({"hive":"HKEY_LOCAL_MACHINE", "key":r"SOFTWARE\Node.js", "value":root["value"]}))
}

fn nodejs_home_facts(value: Option<&Value>) -> Option<Value> {
    let fact = value?.as_object()?;
    if fact.len() != 3
        || !matches!(
            fact.get("status")?.as_str(),
            Some("complete" | "partial" | "error" | "unavailable")
        )
    {
        return None;
    }
    let mut normalized = Map::new();
    for field in ["native", "wow64"] {
        let value = fact.get(field)?;
        normalized.insert(
            field.into(),
            if value.is_null() {
                Value::Null
            } else {
                nodejs_registry_root(value)?
            },
        );
    }
    normalized.insert("status".into(), fact["status"].clone());
    Some(Value::Object(normalized))
}

fn nodejs_package_facts(value: Option<&Value>) -> Option<Value> {
    let fact = value?.as_object()?;
    (fact.len() == 1
        && matches!(
            fact.get("status")?.as_str(),
            Some("complete" | "partial" | "error" | "unavailable")
        ))
    .then(|| json!({"status":fact["status"]}))
}

// The agent records both registry views. Built-in and catalog-derived
// requests can overlap. Conflicting observations must not establish absence.
pub(crate) fn registry_facts(value: Option<&Value>) -> Option<Value> {
    let source = value?.as_object().filter(|rows| rows.len() <= 4096)?;
    let mut output = Map::new();
    for (reference, rows) in source {
        let Some(path) = reference.strip_prefix("HKEY_LOCAL_MACHINE\\") else {
            continue;
        };
        if path.is_empty() || path.len() > 2048 || path.chars().any(char::is_control) {
            continue;
        }
        let Some(rows) = rows.as_array().filter(|rows| rows.len() <= 8) else {
            continue;
        };
        let mut views: Vec<Value> = Vec::new();
        for row in rows {
            let Some(view @ ("32_bit" | "64_bit")) = row["windows_view"].as_str() else {
                continue;
            };
            let unavailable = || json!({"windows_view":view,"status":"unavailable"});
            let fact = match (row["status"].as_str(), row.get("type"), row.get("value")) {
                (Some("absent"), None, None) => json!({"windows_view":view,"status":"absent"}),
                (Some("complete"), None, None) if !path.contains('!') => {
                    json!({"windows_view":view,"status":"complete"})
                }
                (Some("complete"), Some(kind), Some(Value::String(text)))
                    if path.contains('!')
                        && match kind.as_str() {
                            Some("reg_sz" | "reg_expand_sz") => text.len() <= 32768 && !text.contains('\0'),
                            Some("reg_dword") => text.parse::<u32>().is_ok(),
                            _ => false,
                        } =>
                {
                    json!({"windows_view":view,"status":"complete","type":kind,"value":text})
                }
                _ => unavailable(),
            };
            if let Some(old) = views.iter_mut().find(|old| old["windows_view"] == view) {
                if *old != fact {
                    *old = unavailable();
                }
            } else {
                views.push(fact);
            }
        }
        if !views.is_empty() {
            output.insert(reference.clone(), Value::Array(views));
        }
    }
    (!output.is_empty()).then_some(Value::Object(output))
}

fn firefox_home_facts(value: Option<&Value>) -> Option<Value> {
    let fact = value?.as_object()?;
    if fact.len() != 4 || fact.get("status")? != "complete" {
        return None;
    }
    let mut normalized = Map::new();
    for field in ["native", "wow64"] {
        let value = fact.get(field)?;
        normalized.insert(
            field.into(),
            if value.is_null() {
                Value::Null
            } else {
                firefox_registry_root(value, "HKEY_LOCAL_MACHINE")?
            },
        );
    }
    let users = fact.get("users")?.as_array()?;
    if users.len() > 32 {
        return None;
    }
    let mut saved = Vec::new();
    for value in users {
        saved.push(firefox_registry_root(value, "HKEY_USERS")?);
    }
    normalized.insert("users".into(), Value::Array(saved));
    normalized.insert("status".into(), json!("complete"));
    Some(Value::Object(normalized))
}

// Match the Windows inventory limit in managed_inventory.py. File counts
// represent the walk, not just the subset of files retained as evidence.
const MAX_SOFTWARE: u64 = 32_768;

pub(crate) fn windows_coverage(
    raw: Option<&Value>,
    platform: Option<&crate::windows_platform::Platform>,
) -> Value {
    let raw = raw.and_then(Value::as_object).cloned().unwrap_or_default();
    let mut coverage = serde_json::Map::new();
    for source in [
        "registry",
        "user_registry",
        "msi",
        "appx",
        "services",
        "files",
    ] {
        let item = raw
            .get(source)
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if source == "appx"
            && platform.is_some_and(|platform| (platform.major, platform.minor) < (6, 2))
            && item.get("records").and_then(Value::as_u64).unwrap_or(0) == 0
        {
            coverage.insert(
                source.into(),
                json!({"status": "not_applicable", "records": 0}),
            );
            continue;
        }
        let mut status = item
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unavailable");
        if !matches!(
            status,
            "complete" | "partial" | "unavailable" | "not_configured"
        ) || (status == "not_configured" && source != "files")
        {
            status = "unavailable";
        }
        let mut section = json!({"status": status, "records": 0});
        for field in [
            "records",
            "errors",
            "profiles",
            "profiles_unloaded",
            "profiles_offline_read",
        ] {
            let maximum = if source == "files" && matches!(field, "records" | "errors") {
                i64::MAX as u64
            } else {
                MAX_SOFTWARE
            };
            if let Some(value) = unsigned(item.get(field), maximum) {
                section[field] = json!(value);
            } else if item.contains_key(field) && status == "complete" {
                // Omitted counters are compatible with older reports. Invalid ones are not.
                section["status"] = json!("partial");
            }
        }
        if item.get("limited").and_then(Value::as_bool) == Some(true) {
            section["limited"] = json!(true);
        }
        if source == "appx" && item.get("scope").and_then(Value::as_str) == Some("current-user")
            && matches!(section["status"].as_str(), Some("complete" | "partial"))
        {
            section["scope"] = json!("current-user");
            section["status"] = json!("partial");
        }
        let has_failures = matches!(source, "msi" | "files")
            && (item.get("failures_dropped").and_then(Value::as_u64).is_some_and(|n| n > 0)
                || item.get("failures").and_then(Value::as_array).is_some_and(|r| !r.is_empty()));
        let restricted_msi = source == "msi"
            && (item.get("scope").and_then(Value::as_str) == Some("machine/current-user")
                || unsigned(item.get("native_status"), u32::MAX as u64).is_some_and(|n| n > 0));
        if status == "complete"
            && (section["limited"] == true
                || section["errors"].as_u64().is_some_and(|n| n > 0)
                || section["profiles_unloaded"].as_u64().is_some_and(|n| n > 0)
                || has_failures
                || restricted_msi)
        {
            section["status"] = json!("partial");
        }
        if source == "msi" {
            preserve_msi_contexts(&mut section, item.get("contexts"));
            preserve_msi_diagnostics(&mut section, &item);
            let mut overflow = 0_u64;
            if let Some(failures) = item.get("failures").and_then(Value::as_array) {
                section["failures"] = Value::Array(
                    failures
                        .iter()
                        .take(32)
                        .filter_map(windows_msi_failure)
                        .collect(),
                );
                overflow = failures.len().saturating_sub(32) as u64;
            }
            let dropped = unsigned(item.get("failures_dropped"), u32::MAX as u64);
            if let Some(dropped) = dropped {
                section["failures_dropped"] =
                    json!(dropped.saturating_add(overflow).min(u32::MAX as u64));
            } else if overflow > 0 {
                section["failures_dropped"] = json!(overflow);
            }
        }
        if source == "files" {
            let mut overflow = 0_u64;
            if let Some(failures) = item.get("failures").and_then(Value::as_array) {
                section["failures"] = Value::Array(
                    failures
                        .iter()
                        .take(64)
                        .filter_map(windows_file_failure)
                        .collect(),
                );
                overflow = failures.len().saturating_sub(64) as u64;
            }
            let dropped = unsigned(item.get("failures_dropped"), i64::MAX as u64);
            if let Some(dropped) = dropped {
                section["failures_dropped"] =
                    json!(dropped.saturating_add(overflow).min(i64::MAX as u64));
            } else if overflow > 0 {
                section["failures_dropped"] = json!(overflow);
            }
            if let Some(roots) = item.get("roots").and_then(Value::as_array) {
                section["roots"] = Value::Array(
                    roots
                        .iter()
                        .take(26)
                        .filter_map(|value| {
                            let path = value_text(Some(value), 235);
                            if path.is_empty() {
                                None
                            } else {
                                Some(json!(path))
                            }
                        })
                        .collect(),
                );
            }
            let scope = item.get("scope").and_then(Value::as_str);
            if matches!(scope, Some("drive_roots" | "wmi_directories")) {
                section["scope"] = item["scope"].clone();
            }
            if scope == Some("drive_roots")
                && section["status"] == "complete"
                && section["roots"].as_array().is_none_or(Vec::is_empty)
            {
                section["status"] = json!("partial");
            }
            if scope == Some("wmi_directories") {
                let supplied = item.get("directories").and_then(Value::as_array);
                let directories: Vec<_> = supplied
                    .into_iter()
                    .flatten()
                    .take(2)
                    .filter_map(|entry| {
                        let path = entry.get("path")?.as_str()?;
                        let status = entry.get("status")?.as_str()?;
                        if !crate::file_inventory::local_path(path)
                            || !matches!(
                                status,
                                "collected" | "partial" | "unavailable" | "skipped"
                            )
                        {
                            return None;
                        }
                        let records = entry.get("records")?.as_u64()?;
                        Some(json!({"path":path,"status":status,"records":records}))
                    })
                    .collect();
                if section["status"] == "complete"
                    && (directories.len() != 2
                        || supplied.is_none_or(|rows| rows.len() != 2)
                        || directories
                            .iter()
                            .any(|entry| entry["status"] != "collected"))
                {
                    section["status"] = json!("partial");
                }
                section["directories"] = Value::Array(directories);
            }
            if item.get("all_local_disks").and_then(Value::as_bool) == Some(true) {
                section["all_local_disks"] = json!(true);
                for field in [
                    "files_seen",
                    "directories_seen",
                    "binaries_seen",
                    "reparse_skipped",
                ] {
                    if let Some(value) = item.get(field).and_then(Value::as_u64) {
                        section[field] = json!(value);
                    }
                }
            }
            if let Some(denied) =
                item.get("access_denied")
                    .and_then(Value::as_u64)
                    .filter(|denied| {
                        *denied <= section.get("errors").and_then(Value::as_u64).unwrap_or(0)
                    })
            {
                section["access_denied"] = json!(denied);
            }
        }
        if source == "registry"
            && item
                .get("capabilities")
                .and_then(Value::as_array)
                .is_some_and(|capabilities| {
                    capabilities
                        .iter()
                        .any(|capability| capability.as_str() == Some("install_location"))
                })
        {
            section["capabilities"] = json!(["install_location"]);
        }
        coverage.insert(source.into(), section);
    }
    Value::Object(coverage)
}

fn textfilecontent_facts(data: &Value) -> Option<Value> {
    let rows = data.as_object()?;
    let mut result = Map::new();
    for (path, row) in rows.iter().take(128) {
        if !(4..=384).contains(&path.len())
            || !path.is_ascii()
            || path.as_bytes()[1] != b':'
            || path.as_bytes()[2] != b'\\'
            || !path.as_bytes()[0].is_ascii_alphabetic()
            || path.chars().any(|character| character.is_control())
        {
            continue;
        }
        let status = row["status"].as_str().unwrap_or("");
        let mut normalized = Map::new();
        match status {
            "complete" => {
                let Some(lines) = row["lines"].as_array().filter(|lines| lines.len() <= 8192)
                else {
                    continue;
                };
                if lines.iter().any(|line| {
                    line.as_str()
                        .is_none_or(|line| line.len() > 4 * 1024 * 1024)
                }) {
                    continue;
                }
                normalized.insert("status".into(), json!("complete"));
                normalized.insert("lines".into(), row["lines"].clone());
            }
            "unavailable" | "absent" => {
                normalized.insert("status".into(), json!(status));
                if let Some(reason) = row["reason"].as_str().filter(|reason| reason.len() <= 80) {
                    normalized.insert("reason".into(), json!(reason));
                }
            }
            _ => continue,
        }
        result.insert(path.clone(), Value::Object(normalized));
    }
    (!result.is_empty()).then(|| Value::Object(result))
}

fn check_input_rows(
    data: &Map<String, Value>,
    report: &mut Value,
    key: &str,
    usable: impl Fn(&Value) -> bool,
) {
    let Some(source) = data.get(key) else {
        // Older collectors can omit an entire optional list.
        return;
    };
    let valid = if let Some(items) = source.as_array() {
        let n = items.iter().filter(|row| usable(row)).count();
        if n == items.len() {
            return;
        }
        n
    } else {
        0
    };
    let warning = format!("{key}_{}", if valid == 0 { "unavailable" } else { "rows_invalid" });
    let warnings = report["warnings"].as_array_mut().unwrap();
    if !warnings.iter().any(|w| w == warning.as_str()) {
        warnings.push(json!(warning));
    }
}

fn restrict_incomplete_software(data: &Map<String, Value>, report: &mut Value, input: &Value) {
    let warnings = report["warnings"].as_array().unwrap();
    let msi_limited = warnings.iter().any(|w| w == "msi_ex_unavailable");
    let failed = warnings.iter().any(|w| w == "software_unavailable");
    let partial = warnings.iter().any(|w| w == "software_truncated" || w == "software_rows_invalid");
    let empty = report["software"].as_array().is_none_or(Vec::is_empty);
    let Some(sources) = report["software_coverage"].as_object_mut() else {
        return;
    };
    // Count before grouping. An omitted list supplies no rows to support
    // a positive count. Older sources may omit the count itself.
    let rows = data.get("software").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    if input.is_object() {
        let mut counts = std::collections::BTreeMap::new();
        for row in rows {
            if value_text(row.get("name"), 320).is_empty() {
                continue;
            }
            if let Some(source) = row["source"].as_str().filter(|s| supported_software_source(s)) {
                *counts.entry(source).or_insert(0_u64) += 1;
            }
        }
        for (name, source) in sources.iter_mut() {
            if !matches!(source["status"].as_str(), Some("complete" | "partial")) {
                continue;
            }
            let count = counts.get(name.as_str()).copied().unwrap_or(0);
            if count > 0
                && input[name.as_str()].get("records").is_none()
                && (name == "files" || count <= MAX_SOFTWARE)
            {
                source["records"] = json!(count);
                source["records_source"] = json!("observed_rows");
            } else if source["records"].as_u64() != Some(count) {
                source["status"] = json!("partial");
            }
        }
    }
    if msi_limited {
        if let Some(source) = sources.get_mut("msi").filter(|s| s["status"] == "complete") {
            source["status"] = json!("partial");
        }
    }
    if failed || partial {
        for source in sources.values_mut() {
            if failed && empty && matches!(source["status"].as_str(), Some("complete" | "partial")) {
                source["status"] = json!("unavailable");
            } else if source["status"] == "complete" {
                source["status"] = json!("partial");
            }
        }
    }
    for item in rows {
        let (key, scope) = match item["source"].as_str() {
            Some("appx") => ("appx", "current-user"),
            Some("msi") => ("msi", "machine/current-user"),
            _ => continue,
        };
        if item["scope"] != scope || value_text(item.get("name"), 320).is_empty() {
            continue;
        }
        if let Some(source) = sources.get_mut(key).filter(|s| {
            matches!(s["status"].as_str(), Some("complete" | "partial"))
        }) {
            source["status"] = json!("partial");
            source["scope"] = json!(scope);
        }
    }
}

pub(crate) fn check_windows_lists(
    data: &Map<String, Value>,
    report: &mut Value,
    with_sources: bool,
) {
    let mut warnings = Vec::new();
    for warning in data.get("warnings").and_then(Value::as_array).into_iter().flatten() {
        if matches!(
            warning.as_str(),
            Some("software_unavailable" | "updates_unavailable" | "software_truncated"
                | "updates_truncated" | "software_rows_invalid" | "updates_rows_invalid" | "msi_ex_unavailable")
        ) && !warnings.contains(warning) {
            warnings.push(warning.clone());
        }
    }
    // WSH exports carry an explicit update state even without os_source.
    // Preserve it in both flat and nested snapshots; an empty list is not a status.
    if data.get("format").and_then(Value::as_str) == Some("auditledger-windows-legacy/1") {
        if let Some(status @ ("collected" | "partial" | "unavailable")) = data
            .get("coverage")
            .and_then(|v| v.get("updates"))
            .and_then(Value::as_str)
        {
            report["coverage"]["updates"] = json!(status);
            if status == "unavailable" && !warnings.iter().any(|w| w == "updates_unavailable") {
                warnings.push(json!("updates_unavailable"));
            }
        }
    }
    report["warnings"] = Value::Array(warnings);
    check_input_rows(data, report, "updates", |row| {
        !value_text(Some(row), 80).is_empty()
    });
    check_input_rows(data, report, "software", |row| {
        !value_text(row.get("name"), 320).is_empty()
            && (!with_sources || row["source"].as_str().is_some_and(supported_software_source))
    });
}

pub(crate) fn apply_software_coverage(
    data: &Map<String, Value>,
    report: &mut Value,
    input: &Value,
    platform: Option<&crate::windows_platform::Platform>,
) {
    report["software_coverage"] = windows_coverage(Some(input), platform);
    restrict_incomplete_software(data, report, input);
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

pub(crate) fn windows_report(data: &Value) -> Result<Value, AuthError> {
    let Some(data) = data
        .as_object()
        .filter(|data| data.get("platform").and_then(Value::as_str) == Some("windows"))
    else {
        return Err(AuthError::InvalidInput(
            "Ответ Windows не содержит идентификацию ОС.".into(),
        ));
    };
    let os = value_text(data.get("os"), 320);
    if os.is_empty() {
        return Err(AuthError::InvalidInput(
            "Ответ Windows не содержит идентификацию ОС.".into(),
        ));
    }
    let mut report = json!({});
    for field in ["host", "os", "release", "build", "architecture", "manager"] {
        report[field] = json!(value_text(data.get(field), 320));
    }
    if data
        .get("os_source")
        .and_then(Value::as_str)
        .is_some_and(|source| matches!(source, "cim" | "wmi" | "registry"))
    {
        report["os_source"] = data["os_source"].clone();
    }
    report["role"] = json!(
        data.get("role")
            .and_then(Value::as_str)
            .filter(|role| matches!(*role, "workstation" | "server"))
            .unwrap_or("unknown")
    );
    for (field, maximum) in [
        ("product_type", 3),
        ("service_pack", 3),
        ("revision", u32::MAX as u64),
    ] {
        if let Some(value) = unsigned(data.get(field), maximum) {
            report[field] = json!(value);
        }
    }
    let installation = value_text(data.get("installation_type"), 64);
    if !installation.is_empty() {
        report["installation_type"] = json!(installation);
    }
    let display = value_text(data.get("display_version"), 32);
    if !display.is_empty() {
        report["display_version"] = json!(display);
    }
    let with_sources = data.contains_key("software_coverage");
    check_windows_lists(data, &mut report, with_sources);
    let updates: std::collections::BTreeSet<String> = data
        .get("updates")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|value| {
            let value = value_text(Some(value), 80);
            if value.is_empty() { None } else { Some(value) }
        })
        .collect();
    if updates.len() > 4096 && !report["warnings"].as_array().unwrap().iter().any(|v| v == "updates_truncated") {
        report["warnings"]
            .as_array_mut()
            .unwrap()
            .push(json!("updates_truncated"));
    }
    report["updates"] = Value::Array(updates.into_iter().take(4096).map(Value::String).collect());
    let install_location_capability = data
        .get("software_coverage")
        .and_then(|coverage| coverage.get("registry"))
        .and_then(|registry| registry.get("capabilities"))
        .and_then(Value::as_array)
        .is_some_and(|capabilities| {
            capabilities
                .iter()
                .any(|capability| capability.as_str() == Some("install_location"))
        });
    report["software"] = Value::Array(windows_software(
        data.get("software"),
        with_sources,
        install_location_capability,
        report["release"].as_str().is_some_and(|value| value.starts_with("10.0.")),
    ));
    if with_sources {
        let platform = crate::windows_platform::from_report(&report);
        apply_software_coverage(data, &mut report, &data["software_coverage"], platform.as_ref());
    }
    if let Some(facts) = registry_facts(data.get("registry_facts")) {
        report["registry_facts"] = facts;
    }
    if let Some(files) = data.get("program_files").and_then(Value::as_object) {
        let mut normalized = Map::new();
        for field in ["directory", "directory_x86"] {
            if let Some(value) = files
                .get(field)
                .and_then(Value::as_str)
                .filter(|value| (4..=384).contains(&value.len()) && !value.chars().any(char::is_control))
            {
                normalized.insert(field.into(), json!(value));
            }
        }
        if !normalized.is_empty() {
            report["program_files"] = Value::Object(normalized);
        }
    }
    if let Some(value) = data
        .get("java_home")
        .and_then(Value::as_str)
        .filter(|value| (4..=384).contains(&value.len()) && !value.chars().any(char::is_control))
    {
        report["java_home"] = json!(value);
    }
    if let Some(value) = data
        .get("thunderbird_home")
        .and_then(Value::as_str)
        .filter(|value| (4..=384).contains(&value.len()) && !value.chars().any(char::is_control))
    {
        report["thunderbird_home"] = json!(value);
    }
    if let Some(fact) = firefox_home_facts(data.get("firefox_home")) {
        report["firefox_home"] = fact;
    }
    if let Some(fact) = nodejs_home_facts(data.get("nodejs_home")) {
        report["nodejs_home"] = fact;
    }
    if let Some(fact) = nodejs_package_facts(data.get("nodejs_packages")) {
        report["nodejs_packages"] = fact;
    }
    if let Some(facts) = data
        .get("textfilecontent54")
        .and_then(textfilecontent_facts)
    {
        report["textfilecontent54"] = facts;
    }
    Ok(report)
}

pub(crate) fn inventory_receipt(report: &Value, transport: &str) -> Value {
    let warnings: std::collections::BTreeSet<&str> = report
        .get("warnings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let mut sections = json!({"system": "collected"});
    if let Some(coverage) = report.get("software_coverage").and_then(Value::as_object) {
        for (name, row) in coverage {
            let status = row
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unavailable");
            sections[format!("software.{name}")] = json!(if status == "complete" {
                "collected"
            } else {
                status
            });
        }
    } else if report.get("software").is_some() {
        sections["software"] = json!(if warnings.contains("software_unavailable") {
            "unavailable"
        } else if warnings.contains("software_truncated") || warnings.contains("software_rows_invalid") {
            "partial"
        } else {
            "collected"
        });
    }
    if let Some(audit) = report.pointer("/audit/sections").and_then(Value::as_object) {
        for (name, row) in audit {
            sections[name] = row
                .get("status")
                .cloned()
                .unwrap_or_else(|| json!("unavailable"));
        }
    }
    if let Some(smb) = report.get("smb_file_search") {
        let status = smb
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unavailable");
        sections["files.smb"] = json!(match status {
            "complete" => "collected",
            "partial" => "partial",
            other => other,
        });
    }
    if let Some(registry) = report.get("wmi_registry") {
        let status = registry
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unavailable");
        sections["registry.wmi"] = json!(if status == "complete" {
            "collected"
        } else {
            status
        });
    }
    let updates = report.pointer("/coverage/updates").and_then(Value::as_str)
        .filter(|v| matches!(*v, "collected" | "partial" | "unavailable"));
    if report.get("updates").is_some() && (report.get("os_source").is_some() || updates.is_some()) {
        sections["updates"] = json!(if updates == Some("unavailable") || warnings.contains("updates_unavailable") {
            "unavailable"
        } else if updates == Some("partial") || warnings.contains("updates_truncated")
            || warnings.contains("updates_rows_invalid")
            || report.get("update_scope").and_then(Value::as_str) == Some("wmi_qfe")
        {
            "partial"
        } else {
            "collected"
        });
    }
    let mut receipt = json!({"protocol": "auditledger-inventory/1", "transport": transport, "sections": sections});
    let sample = report
        .pointer("/audit/sections/system_files/value")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if sample.get("scope").and_then(Value::as_str) == Some("system_sample") {
        let files = sample
            .get("files")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut outcomes = serde_json::Map::new();
        for row in &files {
            let status = row
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unreported");
            let count = outcomes.get(status).and_then(Value::as_u64).unwrap_or(0) + 1;
            outcomes.insert(status.into(), json!(count));
        }
        receipt["system_files"] = json!({"requested": files.len(), "outcomes": outcomes});
    }
    receipt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_preserves_explicit_sources_without_inventing_a_missing_summary() {
        let legacy = json!({"name":"Older","version":"2","vendor":"Vendor"});
        let report = windows_report(&json!({
            "platform":"windows","os":"Windows 11","software":[
                {"source":"registry","name":"Product","version":"1","reference":"Key",
                    "registry_view":64,"install_location":r"C:\NotCertified"},
                legacy,
                {"source":"files","name":"Program","reference":r"C:\Example\Program",
                    "version":"1","file_version":"1.2","product_version":"1.0"},
                {"name":"Unknown source","source":[],"reference":"drop"}
            ]
        }))
        .unwrap();
        let rows = &report["software"];
        assert_eq!(
            rows[0]["evidence"],
            json!([{"source":"registry","reference":"Key","registry_view":64}])
        );
        assert_eq!(rows[1], legacy);
        assert_eq!(
            rows[2]["evidence"],
            json!([{"source":"files","reference":r"C:\Example\Program",
            "file_version":"1.2","product_version":"1.0"}])
        );
        assert_eq!(
            rows[3],
            json!({"name":"Unknown source","version":"","vendor":""})
        );
        assert!(report.get("software_coverage").is_none());
        assert!(
            inventory_receipt(&report, "rpc")["sections"]
                .get("software.registry")
                .is_none()
        );
    }

    #[test]
    fn empty_optional_file_version_cannot_erase_a_reported_compatibility_version() {
        for value in [
            Value::Null,
            json!(""),
            json!("  "),
            json!(false),
            json!({}),
            json!("6.2.22631.8"),
        ] {
            let report = windows_report(&json!({"platform":"windows","os":"Windows 11","release":"10.0.22631",
                "software":[{"source":"files","name":"Program","reference":r"C:\Example\Program",
                    "vendor":"Microsoft Corporation","version":"6.2.22631.7","product_version":"10.0.22631.5",
                    "file_version":value}],"software_coverage":{"files":{"status":"complete","records":1}}})).unwrap();
            let row = &report["software"][0];
            assert_eq!(row["version"], "10.0.22631.5");
            let expected = if value == "6.2.22631.8" {
                "6.2.22631.8"
            } else {
                "6.2.22631.7"
            };
            assert_eq!(row["evidence"][0]["file_version"], expected);
        }
    }

    #[test]
    fn windows_coverage_keeps_rootless_file_observations_and_declares_limited_scope() {
        let directory = json!({"path":r"C:\Example\Archive","status":"collected","records":1});
        let mut extra = directory.clone();
        extra["unrecognized"] = json!("not retained");
        let raw = json!({"files":{"status":"complete","scope":"wmi_directories","records":1,
            "directories":[extra, {"path":r"C:\Example\..\Invalid","status":"collected","records":0}]}});
        assert_eq!(
            windows_coverage(Some(&raw), None)["files"],
            json!({"status":"partial","scope":"wmi_directories","records":1,"directories":[directory]})
        );
        let roots = json!({"files":{"status":"complete","scope":"drive_roots","records":0}});
        assert_eq!(
            windows_coverage(Some(&roots), None)["files"],
            json!({"status":"partial","scope":"drive_roots","records":0})
        );
        let counters = json!({"files":{"status":"partial","records":0,"errors":3,
            "access_denied":2,"all_local_disks":true,"files_seen":18,"directories_seen":4,
            "binaries_seen":0,"reparse_skipped":1}});
        assert_eq!(
            windows_coverage(Some(&counters), None)["files"],
            counters["files"]
        );
    }

    #[test]
    fn windows_coverage_does_not_drop_large_counts_or_certify_invalid_counters() {
        for count in [12_000_u64, 12_001, 32_768] {
            let raw = json!({"registry":{"status":"partial","records":count,"errors":count}});
            assert_eq!(
                windows_coverage(Some(&raw), None)["registry"],
                raw["registry"]
            );
        }
        for (field, value) in [
            ("records", json!(true)),
            ("records", json!("1")),
            ("records", json!(1.0)),
            ("records", Value::Null),
            ("errors", json!(-1)),
            ("errors", json!(32769)),
            ("profiles_unloaded", json!(true)),
        ] {
            let mut raw = json!({"registry":{"status":"complete","records":1},
                "services":{"status":"complete","records":0}});
            raw["registry"][field] = value;
            let coverage = windows_coverage(Some(&raw), None);
            assert_eq!(coverage["registry"]["status"], "partial", "{field}");
            assert_eq!(coverage["services"], raw["services"]);
        }
    }

    #[test]
    fn missing_counts_use_input_observations_without_correcting_contradictory_claims() {
        let mut raw = json!({"platform":"windows", "os":"Windows 11",
            "software":[{"name":"Example","source":"registry","reference":"A"},
                {"name":"Example","source":"registry","reference":"B"}],
            "software_coverage":{"registry":{"status":"complete"}}});
        let report = windows_report(&raw).unwrap();
        assert_eq!(report["software"].as_array().unwrap().len(), 1);
        assert_eq!(
            report["software"][0]["evidence"].as_array().unwrap().len(),
            2
        );
        assert_eq!(
            report["software_coverage"]["registry"],
            json!({"status":"complete","records":2,"records_source":"observed_rows"})
        );
        raw["software_coverage"]["registry"]["records"] = json!(0);
        let limited = windows_report(&raw).unwrap();
        assert_eq!(
            limited["software_coverage"]["registry"],
            json!({"status":"partial","records":0})
        );
    }

    #[test]
    fn partial_sources_without_counts_keep_observed_rows_and_their_scope() {
        for source in [
            "registry",
            "msi",
            "services",
            "files",
            "user_registry",
            "appx",
        ] {
            let mut raw = json!({"platform":"windows","os":"Windows 11","software_coverage":{},
                "software":[{"name":"Sample","source":source,"reference":"A"},
                    {"name":"Sample","source":source,"reference":"B"}]});
            raw["software_coverage"][source] = json!({"status":"partial","limited":true});
            let report = windows_report(&raw).unwrap();
            let info = &report["software_coverage"][source];
            assert_eq!(info["records"], 2, "{source}");
            assert_eq!(info["records_source"], "observed_rows", "{source}");
            assert_eq!(info["status"], "partial");
            assert_eq!(info["limited"], true);
            raw["software_coverage"][source]["records"] = json!(0);
            let declared = windows_report(&raw).unwrap();
            assert_eq!(
                declared["software_coverage"][source],
                raw["software_coverage"][source]
            );
        }
    }

    #[test]
    fn msi_contexts_keep_only_typed_machine_and_user_counters() {
        let machine = json!({"status":"complete","query_ok":1,"query_errors":0,
            "enumerated":2,"records":2,"errors":0});
        let users = json!({"status":"unavailable","query_ok":0,"query_errors":1,
            "enumerated":0,"records":0,"errors":1,"failed_operation":"ProductsEx",
            "hresult":-2147467259_i64});
        let mut source = json!({"status":"partial","records":2,
            "contexts":{"machine":machine,"users":users,"unrecognized":{"records":8}}});
        source["contexts"]["users"]["message"] = json!("private-detail");
        for (before, after) in [
            ("partial", "partial"),
            ("complete", "partial"),
            ("unavailable", "unavailable"),
        ] {
            source["status"] = json!(before);
            let raw = json!({"msi":source});
            let parsed = windows_coverage(Some(&raw), None);
            assert_eq!(
                parsed["msi"],
                json!({"status":after,"records":2,
                "contexts":{"machine":machine,"users":users}})
            );
        }
        let raw = json!({"msi":{"status":"complete","records":0,"contexts":{
            "users":{"status":"complete","records":false,"errors":-1,"query_ok":0.0,
                "query_errors":"0","enumerated":32769,"failed_operation":"private-detail",
                "hresult":4294967296_u64},
            "machine":{"status":"complete","query_errors":1}
        }}});
        let parsed = windows_coverage(Some(&raw), None);
        assert_eq!(parsed["msi"]["status"], "partial");
        assert_eq!(
            parsed["msi"]["contexts"],
            json!({
                "users":{"status":"partial"}, "machine":{"status":"partial","query_errors":1}
            })
        );
    }

    #[test]
    fn incomplete_sources_cannot_assert_full_coverage() {
        for (source, restrictions) in [
            ("registry", json!({"limited":true})),
            ("user_registry", json!({"profiles_unloaded":1})),
            ("services", json!({"errors":1})),
            ("registry", json!({"records":4})),
            ("registry", json!({"records":0})),
            ("msi", json!({"native_status":5})),
            ("files", json!({"failures_dropped":1})),
            ("msi", json!({"errors":1,"failed_operation":"ProductsEx"})),
        ] {
            let mut data = json!({
                "platform":"windows","os":"Windows 11","release":"10.0.26000",
                "software":[{"name":"Observed","source":source}],
                "software_coverage":{"appx":{"status":"complete","records":0}}
            });
            let mut entry = json!({"status":"complete","records":1});
            entry.as_object_mut().unwrap().extend(restrictions.as_object().unwrap().clone());
            data["software_coverage"][source] = entry.clone();
            let report = windows_report(&data).unwrap();
            let checked = &report["software_coverage"][source];
            assert_eq!(checked["status"], "partial", "{source} {entry}");
            assert_eq!(checked["records"], entry["records"]);
            assert_eq!(checked["failed_operation"], entry["failed_operation"]);
            assert_eq!(report["software_coverage"]["appx"]["status"], "complete");
        }
    }

    #[test]
    fn source_record_count_precedes_grouping_and_allows_missing_optional_fields() {
        let mut data = json!({
            "platform":"windows","os":"Windows 11",
            "software":[
                {"name":"Same","source":"registry","reference":"First"},
                {"name":"Same","source":"registry","reference":"Second"}
            ],
            "software_coverage":{"registry":{"status":"complete"}},
        });
        for (count, expected) in [(None, "complete"), (Some(2), "complete"), (Some(1), "partial")] {
            if let Some(value) = count {
                data["software_coverage"]["registry"]["records"] = json!(value);
            }
            let report = windows_report(&data).unwrap();
            assert_eq!(report["software_coverage"]["registry"]["status"], expected);
            assert_eq!(report["software"].as_array().unwrap().len(), 1);
            assert_eq!(report["software"][0]["evidence"].as_array().unwrap().len(), 2);
        }
    }

    #[test]
    fn omitted_software_limits_only_sources_claiming_positive_counts() {
        let data = json!({
            "platform":"windows","os":"Windows 11",
            "software_coverage":{
                "registry":{"status":"complete","records":0},
                "user_registry":{"status":"complete"},
                "appx":{"status":"complete","records":1},
                "msi":{"status":"partial","records":2},
                "services":{"status":"unavailable","records":3},
                "files":{"status":"not_configured"}
            }
        });
        let report = windows_report(&data).unwrap();
        let coverage = &report["software_coverage"];
        assert_eq!(report["software"], json!([]));
        assert_eq!(coverage["appx"]["status"], "partial");
        assert_eq!(coverage["appx"]["records"], 1);
        for key in ["registry", "user_registry", "msi", "services", "files"] {
            assert_eq!(coverage[key]["status"], data["software_coverage"][key]["status"]);
        }
        assert_eq!(report["warnings"], json!(["windows_software_incomplete"]));
    }

    #[test]
    fn omitted_software_only_warns_when_counts_conflict() {
        let mut data = json!({"platform":"windows","os":"Windows 11","software_coverage":{}});
        for key in ["registry", "user_registry", "msi", "appx", "services", "files"] {
            data["software_coverage"][key] = json!({"status":"complete","records":0});
        }
        for (count, expected) in [(0, json!([])), (1, json!(["windows_software_incomplete"]))] {
            data["software_coverage"]["appx"]["records"] = json!(count);
            assert_eq!(windows_report(&data).unwrap()["warnings"], expected);
        }
    }

    #[test]
    fn extended_msi_warning_survives_import_and_restricts_only_msi() {
        for (before, after) in [
            ("complete", "partial"),
            ("partial", "partial"),
            ("unavailable", "unavailable"),
        ] {
            let report = windows_report(&json!({
                "platform":"windows","os":"Windows 11","software":[],"updates":[],
                "warnings":["msi_ex_unavailable","PRIVATE_MSI_TEXT","msi_ex_unavailable"],
                "software_coverage":{
                    "registry":{"status":"complete","records":0},
                    "msi":{"status":before,"records":0}
                }
            }))
            .unwrap();
            assert_eq!(
                report["warnings"],
                json!(["msi_ex_unavailable", "windows_software_incomplete"])
            );
            assert_eq!(report["software_coverage"]["msi"]["status"], after);
            assert_eq!(report["software_coverage"]["registry"]["status"], "complete");
        }
    }

    #[test]
    fn user_scoped_sources_preserve_their_limits_and_typed_diagnostic() {
        let raw = json!({
            "appx":{"status":"complete","records":3,"errors":1,"scope":"current-user"},
            "msi":{"status":"partial","records":5,"errors":1,"native_status":5,
                "fallback":"MsiEnumProductsExW","failed_operation":"MsiEnumProductsExW","scope":"machine/current-user"}
        });
        let coverage = windows_coverage(Some(&raw), None);
        assert_eq!(coverage["msi"], raw["msi"]);
        assert_eq!(coverage["appx"]["scope"], "current-user");
        assert_eq!(coverage["appx"]["status"], "partial");
        let com = json!({"msi":{"status":"complete","scope":"machine/current-user","records":2,
            "fallback":"Installer.ProductsEx","failed_operation":"ProductsEx","hresult":-2147467259_i64}});
        let mut expected = com["msi"].clone();
        expected["status"] = json!("partial");
        assert_eq!(windows_coverage(Some(&com), None)["msi"], expected);
        let products = windows_software(Some(&json!([
            {"name":"Example","reference":"N","source":"appx","architecture":"neutral","scope":"current-user"}
        ])), true, false, true);
        assert_eq!(products[0]["evidence"][0]["architecture"], "neutral");
        assert_eq!(products[0]["evidence"][0]["scope"], "current-user");
        assert!(products[0]["evidence"][0].get("registrations").is_none());
        for invalid in [json!(0), json!(false), json!(4294967296_u64), json!("private")] {
            let mut input = raw.clone();
            input["msi"]["native_status"] = invalid;
            assert!(windows_coverage(Some(&input), None)["msi"].get("native_status").is_none());
        }
    }

    #[test]
    fn windows_software_preserves_nonempty_scalar_value_in_evidence() {
        let rows = json!([
            {"name":"SystemRoot", "source":"registry", "reference":r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "value":r"C:\Windows"},
            {"name":"EmptyScalar", "source":"registry", "reference":"EmptyScalar", "value":""}
        ]);
        let software = windows_software(Some(&rows), true, false, false);
        assert_eq!(software[0]["evidence"][0]["value"], r"C:\Windows");
        assert!(software[1]["evidence"][0].get("value").is_none());
    }

    #[test]
    fn inventory_receipt_preserves_actual_collection_coverage() {
        let report = json!({
            "warnings": ["updates_unavailable"], "os_source": "cim", "updates": ["KB1"],
            "software_coverage": {"registry": {"status": "complete"}, "files": {"status": "partial"}},
            "audit": {"sections": {"build": {"status": "partial"}, "firewall": {"status": "unavailable"},
                "system_files": {"status": "partial", "value": {"scope": "system_sample", "files": [{"status": "collected"}, {"status": "absent"}]}}}}
        });
        let receipt = inventory_receipt(&report, "agent");
        assert_eq!(receipt["protocol"], "auditledger-inventory/1");
        assert_eq!(receipt["transport"], "agent");
        assert_eq!(receipt["sections"]["system"], "collected");
        assert_eq!(receipt["sections"]["software.registry"], "collected");
        assert_eq!(receipt["sections"]["software.files"], "partial");
        assert_eq!(receipt["sections"]["updates"], "unavailable");
        assert_eq!(receipt["sections"]["firewall"], "unavailable");
        assert_eq!(receipt["system_files"]["requested"], 2);
        assert_eq!(receipt["system_files"]["outcomes"]["collected"], 1);
        assert_eq!(receipt["system_files"]["outcomes"]["absent"], 1);
    }

    #[test]
    fn windows_report_preserves_only_unambiguous_registry_views() {
        let php = r"HKEY_LOCAL_MACHINE\SOFTWARE\PHP!Version";
        let defender = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender";
        let dword = r"HKEY_LOCAL_MACHINE\SOFTWARE\Example!Install";
        let report = windows_report(&json!({
            "platform":"windows", "os":"Windows 10",
            "registry_facts":{
                (php):[
                    {"windows_view":"32_bit","status":"complete","type":"reg_sz","value":"8.4.27"},
                    {"windows_view":"32_bit","status":"complete","type":"reg_sz","value":"8.4.27"},
                    {"windows_view":"64_bit","status":"absent"}
                ],
                (defender):[
                    {"windows_view":"64_bit","status":"complete"},
                    {"windows_view":"32_bit","status":"absent"},
                    {"windows_view":"32_bit","status":"complete"}
                ],
                (dword):[
                    {"windows_view":"32_bit","status":"complete","type":"reg_dword","value":"1"},
                    {"windows_view":"64_bit","status":"complete","type":"reg_dword","value":"-1"}
                ],
                "HKEY_CURRENT_USER\\X":[{"windows_view":"64_bit","status":"absent"}]
            }
        }))
        .unwrap();
        let facts = &report["registry_facts"];
        assert_eq!(facts.as_object().unwrap().len(), 3);
        assert_eq!(facts[php].as_array().unwrap().len(), 2);
        assert_eq!(facts[php][0]["value"], "8.4.27");
        assert_eq!(facts[php][1]["status"], "absent");
        assert_eq!(facts[defender][0]["status"], "complete");
        assert_eq!(facts[defender][1]["status"], "unavailable");
        assert_eq!(facts[dword][0]["value"], "1");
        assert_eq!(facts[dword][1]["status"], "unavailable");
    }

    #[test]
    fn windows_report_preserves_valid_textfilecontent_facts() {
        let path = r"C:\Program Files\WindowsApps\App\sqlite3.dll";
        let report = windows_report(&json!({
            "platform":"windows", "host":"example", "os":"Windows 10", "release":"10.0.19045",
            "build":"19045", "architecture":"64-bit",
            "program_files":{"directory":r"C:\Program Files", "directory_x86":r"C:\Program Files (x86)"},
            "software":[{"name":"ManageEngine", "version":"16424", "source":"registry",
                "reference":r"SOFTWARE\AdventNet\ManageEngine Applications Manager",
                "install_home":r"D:\ManageEngine"},
                {"name":"Thunderbird", "version":"115.6", "source":"files",
                "reference":r"C:\Thunderbird\thunderbird.exe", "product_version":"115.6"}],
            "software_coverage":{"registry":{"status":"complete"}},
            "java_home":r"D:\GraalVM", "thunderbird_home":r"C:\Thunderbird",
            "textfilecontent54":{
                path:{"status":"complete", "lines":["SQLite version 3.41.0"]},
                r"C:\Program Files\Denied\sqlite3.dll":{"status":"unavailable", "reason":"access_denied"}
            }
        }))
        .unwrap();
        assert_eq!(report["program_files"]["directory"], r"C:\Program Files");
        assert_eq!(report["java_home"], r"D:\GraalVM");
        assert_eq!(report["thunderbird_home"], r"C:\Thunderbird");
        assert_eq!(
            report["software"][1]["evidence"][0]["product_version"],
            "115.6"
        );
        assert_eq!(
            report["software"][0]["evidence"][0]["install_home"],
            r"D:\ManageEngine"
        );
        assert_eq!(
            report["textfilecontent54"][path]["lines"][0],
            "SQLite version 3.41.0"
        );
        assert_eq!(
            report["textfilecontent54"][r"C:\Program Files\Denied\sqlite3.dll"]["status"],
            "unavailable"
        );
    }

    #[test]
    fn windows_report_preserves_nodejs_facts_and_noncomplete_statuses() {
        for (home_status, package_status, native_present) in [
            ("complete", "complete", true),
            ("partial", "error", true),
            ("error", "partial", false),
            ("unavailable", "unavailable", false),
        ] {
            let native = if native_present {
                json!({"hive":"HKEY_LOCAL_MACHINE", "key":r"SOFTWARE\Node.js", "value":r"C:\Nodejs\"})
            } else {
                Value::Null
            };
            let wow64 = if home_status == "complete" {
                json!({"hive":"HKEY_LOCAL_MACHINE", "key":r"SOFTWARE\Node.js", "value":r"D:\Nodejs32\"})
            } else {
                Value::Null
            };
            let report = windows_report(&json!({
                "platform":"windows", "host":"example", "os":"Windows 10", "release":"10.0.19045",
                "build":"19045", "architecture":"64-bit", "software":[],
                "software_coverage":{"registry":{"status":"complete"}},
                "nodejs_home":{"status":home_status, "native":native, "wow64":wow64},
                "nodejs_packages":{"status":package_status}
            }))
            .unwrap();
            assert_eq!(report["nodejs_home"]["status"], home_status);
            assert_eq!(report["nodejs_packages"]["status"], package_status);
            assert_eq!(
                report["nodejs_home"]["native"]["value"].as_str(),
                native_present.then_some(r"C:\Nodejs\")
            );
            assert_eq!(
                report["nodejs_home"]["wow64"]["value"].as_str(),
                (home_status == "complete").then_some(r"D:\Nodejs32\")
            );
        }
    }

    #[test]
    fn application_metadata_requires_matching_keys_not_just_the_field_count() {
        let mut source = json!({
            "platform":"windows","os":"Windows 11","software":[],"updates":[],
            "nodejs_packages":{"other":"complete"},
            "nodejs_home":{"status":"complete","native":null,"other":null},
            "firefox_home":{"status":"complete","native":null,"wow64":null,"other":[]}
        });
        for broken in [
            json!({"other":"HKEY_LOCAL_MACHINE","key":r"SOFTWARE\Node.js","value":r"C:\Example"}),
            json!({"hive":"HKEY_LOCAL_MACHINE","other":r"SOFTWARE\Node.js","value":r"C:\Example"}),
            json!({"hive":"HKEY_LOCAL_MACHINE","key":r"SOFTWARE\Node.js","other":r"C:\Example"}),
        ] {
            let report = windows_report(&source).unwrap();
            for key in ["nodejs_packages","nodejs_home","firefox_home"] {
                assert!(report.get(key).is_none());
            }
            assert!(nodejs_registry_root(&broken).is_none());
            assert!(firefox_registry_root(&broken, "HKEY_LOCAL_MACHINE").is_none());
            source["nodejs_home"] = json!({"status":"complete","native":broken,"wow64":null});
            source["firefox_home"] = json!({"status":"complete","native":broken,"wow64":null,"users":[]});
        }
    }

    #[test]
    fn unicode_application_paths_survive_without_accepting_unsafe_components() {
        let boundary = format!("D:\\{}x", "я".repeat(190));
        assert_eq!(boundary.len(), 384);
        let user = json!({
            "hive": "HKEY_USERS", "key": r"Example\Software\Mozilla\Mozilla Firefox\1.0",
            "value": r"D:\Профили\Алиса\Браузер"
        });
        let firefox = json!({
            "status": "complete",
            "native": {"hive":"HKEY_LOCAL_MACHINE", "key":r"Software\Mozilla\Mozilla Firefox\1.0",
                       "value":r"C:\Программы\Браузер"},
            "wow64": {"hive":"HKEY_LOCAL_MACHINE", "key":r"Software\Mozilla\Mozilla Firefox\1.0",
                      "value":boundary},
            "users": [user]
        });
        let node = json!({
            "status": "complete",
            "native": {"hive":"HKEY_LOCAL_MACHINE", "key":r"SOFTWARE\Node.js", "value":"D:\\Программы\\Node\\"},
            "wow64": {"hive":"HKEY_LOCAL_MACHINE", "key":r"SOFTWARE\Node.js", "value":boundary}
        });
        assert_eq!(firefox_home_facts(Some(&firefox)), Some(firefox.clone()));
        assert_eq!(nodejs_home_facts(Some(&node)), Some(node.clone()));
        let too_long = format!("{boundary}\\");
        for path in [
            too_long.as_str(),
            r"C:\Мои\..\Node",
            r"C:\Мои/../Node",
            r"C:\Мои\Node:ads",
            r"\\host\Мои\Node",
            r"C:\Мои\\Node",
            r"C:\Мои\Node\\",
            "D:\\Мои\\\u{85}Node",
            "D:\\Мои\\\u{202e}Node",
            "D:\\Мои\\N\0ode",
            "D:\\Мои\\Node.",
        ] {
            let mut invalid = firefox.clone();
            invalid["users"][0]["value"] = json!(path);
            assert!(firefox_home_facts(Some(&invalid)).is_none());
            let mut invalid = node.clone();
            invalid["wow64"]["value"] = json!(path);
            assert!(nodejs_home_facts(Some(&invalid)).is_none());
        }
    }

    #[test]
    fn firefox_home_normalization_rejects_malformed_or_unavailable_facts() {
        let valid = json!({
            "status":"complete",
            "native":{"hive":"HKEY_LOCAL_MACHINE", "key":r"Software\Mozilla\Mozilla Firefox\120.0", "value":r"C:\Firefox"},
            "wow64":null,
            "users":[{"hive":"HKEY_USERS", "key":r"S-1-5-21-1\Software\Mozilla\Mozilla Firefox\120.0", "value":r"D:\Firefox"}]
        });
        let normalized = firefox_home_facts(Some(&valid)).unwrap();
        assert_eq!(
            normalized["native"]["key"],
            r"Software\Mozilla\Mozilla Firefox\120.0"
        );
        assert_eq!(normalized["users"][0]["hive"], "HKEY_USERS");
        for invalid in [
            json!(null),
            json!([]),
            json!({"status":"unavailable", "native":null, "wow64":null, "users":null}),
            json!({"status":"complete", "native":null, "wow64":null, "users":null}),
            json!({"status":"complete", "native":null, "wow64":null, "users":[], "extra":true}),
            json!({"status":"complete", "native":{"hive":"HKEY_LOCAL_MACHINE", "key":r"Software\Other\Firefox\120.0", "value":r"C:\Firefox"}, "wow64":null, "users":[]}),
            json!({"status":"complete", "native":{"hive":"HKEY_LOCAL_MACHINE", "key":r"Software\Mozilla\Mozilla Firefox\120.0", "value":"relative"}, "wow64":null, "users":[]}),
        ] {
            assert!(firefox_home_facts(Some(&invalid)).is_none(), "{invalid}");
        }
        let mut excessive = valid.clone();
        excessive["users"] = json!(vec![valid["users"][0].clone(); 33]);
        assert!(firefox_home_facts(Some(&excessive)).is_none());
    }

    #[test]
    fn windows_coverage_accepts_only_structured_walk_failures() {
        let valid = json!([
            {"operation":"read_dir", "path":r"C:\Denied", "raw_os_error":5},
            {"operation":"depth_limit", "path":r"C:\Deep", "raw_os_error":null}
        ]);
        let coverage = windows_coverage(
            Some(
                &json!({"files":{"status":"partial", "errors":7, "access_denied":1,
                "failures":valid, "failures_dropped":3}}),
            ),
            None,
        );
        assert_eq!(coverage["files"]["failures"], valid);
        assert_eq!(coverage["files"]["failures_dropped"], 3);
        assert_eq!(coverage["files"]["errors"], 7);
        assert_eq!(coverage["files"]["access_denied"], 1);

        for invalid in [
            json!({"operation":"format_debug", "path":r"C:\Denied", "raw_os_error":5}),
            json!({"operation":"read_dir", "path":"relative\\file.exe", "raw_os_error":5}),
            json!({"operation":"read_dir", "path":r"C:\Denied", "raw_os_error":5, "message":"secret"}),
            json!({"operation":"read_dir", "path":r"C:\Denied", "raw_os_error":"5"}),
            json!({"operation":"read_dir", "path":r"C:\Denied", "raw_os_error":5.0}),
            json!({"operation":"read_dir", "path":r"C:\Denied", "raw_os_error":5, "Debug":"secret"}),
        ] {
            let coverage = windows_coverage(
                Some(&json!({"files":{"status":"partial", "errors":1, "failures":[invalid]}})),
                None,
            );
            assert_eq!(coverage["files"]["failures"], json!([]));
            assert_eq!(coverage["files"]["errors"], 1);
        }
    }

    #[test]
    fn windows_coverage_caps_each_failure_pass_and_accepts_old_agents() {
        let failures = (0..70)
            .map(|index| {
                json!({"operation":"entry_metadata", "path":format!(r"C:\file-{index}.exe"), "raw_os_error":5})
            })
            .collect::<Vec<_>>();
        let coverage = windows_coverage(
            Some(&json!({"files":{"status":"partial", "errors":72,
                "failures":failures, "failures_dropped":2}})),
            None,
        );
        assert_eq!(coverage["files"]["failures"].as_array().unwrap().len(), 64);
        assert_eq!(coverage["files"]["failures_dropped"], 8);
        assert_eq!(coverage["files"]["errors"], 72);

        let old = windows_coverage(
            Some(&json!({"files":{"status":"complete", "all_local_disks":true, "errors":0}})),
            None,
        );
        assert!(old["files"].get("failures").is_none());
        assert!(old["files"].get("failures_dropped").is_none());
    }

    #[test]
    fn windows_coverage_accepts_only_sanitized_msi_property_failures() {
        let valid = json!([
            {"property":"InstallState", "native_status":87},
            {"property":"InstalledProductName", "native_status":1605},
            {"property":"VersionString", "native_status":5},
            {"property":"Publisher", "native_status":234}
        ]);
        let coverage = windows_coverage(
            Some(
                &json!({"msi":{"status":"unavailable", "records":0, "errors":6,
                "failures":valid, "failures_dropped":2}}),
            ),
            None,
        );
        assert_eq!(coverage["msi"]["failures"], valid);
        assert_eq!(coverage["msi"]["failures_dropped"], 2);
        assert_eq!(coverage["msi"]["errors"], 6);
        assert_eq!(coverage["msi"]["status"], "unavailable");

        for invalid in [
            json!({"property":"ProductCode", "native_status":87}),
            json!({"property":"InstallState", "native_status":"87"}),
            json!({"property":"InstallState", "native_status":87.0}),
            json!({"property":"InstallState", "native_status":u64::from(u32::MAX) + 1}),
            json!({"property":"InstallState", "native_status":87, "message":"secret"}),
            json!({"property":"InstallState", "native_status":87, "product_code":"{secret}"}),
        ] {
            let coverage = windows_coverage(
                Some(&json!({"msi":{"status":"partial", "records":1, "errors":1,
                    "failures":[invalid]}})),
                None,
            );
            assert_eq!(coverage["msi"]["failures"], json!([]));
            assert_eq!(coverage["msi"]["errors"], 1);
            assert_eq!(coverage["msi"]["status"], "partial");
            assert!(!coverage["msi"].to_string().contains("secret"));
        }
    }

    #[test]
    fn windows_coverage_caps_msi_failures_and_accepts_old_agents() {
        let failures = (0..40)
            .map(|_| json!({"property":"InstallState", "native_status":87}))
            .collect::<Vec<_>>();
        let coverage = windows_coverage(
            Some(
                &json!({"msi":{"status":"unavailable", "records":0, "errors":40,
                "failures":failures, "failures_dropped":2}}),
            ),
            None,
        );
        assert_eq!(coverage["msi"]["failures"].as_array().unwrap().len(), 32);
        assert_eq!(coverage["msi"]["failures_dropped"], 10);
        assert_eq!(coverage["msi"]["errors"], 40);

        let old = windows_coverage(
            Some(&json!({"msi":{"status":"complete", "records":6, "errors":0}})),
            None,
        );
        assert!(old["msi"].get("failures").is_none());
        assert!(old["msi"].get("failures_dropped").is_none());
    }

    #[test]
    fn normalizes_linux_inventory_without_inventing_missing_coverage() {
        let raw = b"host\tvm01\nos\tLinux\nrelease\t6.1.0-37-amd64\narchitecture\tx86_64\nPRETTY_NAME\t\"Debian GNU/Linux 12 (bookworm)\"\nVERSION_ID\t\"12\"\nID\tdebian\nNAME\t\"Debian GNU/Linux\"\nmanager\tdpkg\npkg\topenssl\t3.0.17-1~deb12u2\tamd64\nrelease_fact\t/etc/astra_version\t1.8.1\n";
        let report = linux_report(raw).unwrap();
        assert_eq!(report["host"], "vm01");
        assert_eq!(report["distribution"], "Debian GNU/Linux 12 (bookworm)");
        assert_eq!(report["distribution_version"], "12");
        assert_eq!(report["distribution_id"], "debian");
        assert_eq!(report["software"][0]["name"], "openssl");
        assert_eq!(report["release_facts"]["/etc/astra_version"][0], "1.8.1");
        assert_eq!(
            report["release_facts"]["/etc/os-release"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(report["warnings"], serde_json::json!([]));

        let missing = linux_report(b"host\tvm01\nos\tLinux\n").unwrap();
        assert_eq!(
            missing["warnings"],
            serde_json::json!(["software_unavailable"])
        );
        assert!(linux_report(b"host\tvm01\nos\tWindows\n").is_err());
    }
}
