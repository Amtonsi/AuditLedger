use std::collections::{BTreeMap, BTreeSet};

use postgres::GenericClient;
use serde_json::{Map, Value, json};

use crate::{auth::AuthError, windows_audit, windows_legacy_oval, windows_platform};

pub(crate) type Version = [u64; 4];
type Targets = BTreeMap<String, BTreeMap<(String, Version), Value>>;

const WINDOWS_PRODUCT: &str = "Windows 10 Version 22H2";
const DOTNET_PRODUCT: &str = "Microsoft .NET Framework 4.8";
const WINDOWS_PLATFORM_EXCLUSIONS: &[(&str, &str, &str, &str)] = &[
    (
        "CVE-2025-21402",
        "microsoft onenote",
        "Матрица применимости Microsoft перечисляет только OneNote и Office для macOS.",
        "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2025-Jan",
    ),
    (
        "CVE-2025-29822",
        "microsoft onenote",
        "Диапазон Microsoft OneNote в записи CVE относится к macOS. Для OneNote 2016 указаны отдельные условия.",
        "https://www.cve.org/CVERecord?id=CVE-2025-29822",
    ),
];
const PRODUCT_ALIASES: &[(&str, &str)] = &[
    ("microsoft edge (chromium-based)", "microsoft edge"),
    ("microsoft edge webview2", "microsoft edge webview2 runtime"),
    (
        "среда выполнения microsoft edge webview2 runtime",
        "microsoft edge webview2 runtime",
    ),
    ("onedrive for windows", "microsoft onedrive"),
    ("onedrive", "microsoft onedrive"),
    ("wazuh windows agent", "wazuh agent"),
    ("wazuh for windows", "wazuh agent"),
    ("wazuh-agent", "wazuh agent"),
    ("microsoft.windows.photos", "microsoft photos"),
];
const VENDOR_ALIASES: &[(&str, &str)] = &[
    ("microsoft corporation", "microsoft"),
    ("microsoft corp", "microsoft"),
    ("корпорация майкрософт", "microsoft"),
    ("broadcom inc", "vmware"),
    ("broadcom", "vmware"),
    ("vmware inc", "vmware"),
    ("wazuh inc", "wazuh"),
    ("7-zip", "igor pavlov"),
    ("игорь павлов", "igor pavlov"),
    ("павлов игорь", "igor pavlov"),
    ("ipavlov", "igor pavlov"),
    ("sqlite development team", "sqlite"),
    ("hipp wyrick company inc", "sqlite"),
    ("hipp wyrick & company inc", "sqlite"),
];

fn text(value: Option<&Value>) -> &str {
    value.and_then(Value::as_str).unwrap_or("")
}
fn string<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(value)) => value.as_f64() != Some(0.0),
        Some(Value::String(value)) => !value.is_empty(),
        Some(Value::Array(value)) => !value.is_empty(),
        Some(Value::Object(value)) => !value.is_empty(),
    }
}

pub(crate) fn product_key(value: &str) -> String {
    let name = value.trim().to_lowercase();
    PRODUCT_ALIASES
        .iter()
        .find_map(|(alias, product)| (*alias == name).then(|| (*product).into()))
        .unwrap_or(name)
}

pub(crate) fn bdu_product(value: &str) -> String {
    let name = product_key(value);
    if matches!(
        name.as_str(),
        "windows 10"
            | "microsoft windows 10"
            | "windows 10 22h2"
            | "microsoft windows 10 22h2"
            | "windows 10 version 22h2"
            | "windows 10 version 22h2 for x64-based systems"
    ) {
        WINDOWS_PRODUCT.to_lowercase()
    } else {
        name
    }
}

pub(crate) fn publisher(value: &str) -> String {
    let name = value
        .replace(',', "")
        .trim()
        .trim_end_matches('.')
        .to_lowercase();
    if matches!(
        name.as_str(),
        "cn=microsoft corporation o=microsoft corporation l=redmond s=washington c=us"
            | "cn=microsoft windows o=microsoft corporation l=redmond s=washington c=us"
    ) {
        return "microsoft".into();
    }
    VENDOR_ALIASES
        .iter()
        .find_map(|(alias, vendor)| (*alias == name).then(|| (*vendor).into()))
        .unwrap_or(name)
}

pub(crate) fn bdu_publisher(value: &str) -> String {
    let name = publisher(value);
    if matches!(name.as_str(), "microsoft corp" | "майкрософт") {
        "microsoft".into()
    } else {
        name
    }
}

pub(crate) fn versions(value: &str) -> Option<Version> {
    let mut result = [0; 4];
    let parts: Vec<_> = value.split('.').collect();
    if !(2..=4).contains(&parts.len())
        || parts.iter().any(|part| {
            part.is_empty() || part.len() > 10 || !part.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        return None;
    }
    for (target, part) in result.iter_mut().zip(parts) {
        *target = part.parse().ok()?;
    }
    Some(result)
}

pub(crate) fn product_version(value: &str) -> Option<Version> {
    let mut raw = value.trim();
    if raw.starts_with(['v', 'V']) {
        raw = &raw[1..];
    }
    if let Some((prefix, suffix)) = raw.split_once(" build-") {
        if suffix.bytes().all(|byte| byte.is_ascii_digit()) && !suffix.is_empty() {
            raw = prefix;
        }
    }
    if let Some((prefix, suffix)) = raw.split_once('+') {
        if !suffix.is_empty()
            && suffix.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            raw = prefix;
        }
    }
    versions(raw)
}

fn observed_version(value: Option<&Value>) -> Option<Version> {
    product_version(value.and_then(Value::as_str).unwrap_or(""))
        .filter(|version| version.iter().any(|part| *part != 0))
}

fn version_text(version: Version) -> String {
    version
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

pub(crate) fn platform_architecture(value: &str) -> Option<&'static str> {
    let value = value.trim().to_lowercase();
    match value.as_str() {
        "x86" | "32-bit" | "32-bit systems" | "32-разрядная" => Some("x86"),
        "x64" | "amd64" | "64-bit" | "x64-based systems" | "64-разрядная" => Some("x64"),
        "arm64" | "arm64-based systems" => Some("arm64"),
        _ if value.contains("windows") => ["arm64", "amd64", "x64", "x86", "32-bit", "64-bit"]
            .into_iter()
            .find(|token| {
                value
                    .split(|ch: char| !(ch.is_alphanumeric() || ch == '-'))
                    .any(|part| part == *token)
            })
            .map(|token| match token {
                "arm64" => "arm64",
                "amd64" | "x64" | "64-bit" => "x64",
                _ => "x86",
            }),
        _ => None,
    }
}

fn evidence_architecture(entry: &Value) -> Option<&str> {
    if let Some(architecture) = entry
        .get("architecture")
        .and_then(Value::as_str)
        .filter(|value| matches!(*value, "x86" | "x64" | "arm64"))
    {
        return Some(architecture);
    }
    if entry.get("source").and_then(Value::as_str) == Some("appx") {
        let parts: Vec<_> = string(entry, "reference").split('_').collect();
        if parts.len() == 5
            && product_version(parts[1])
                .is_some_and(|version| version.iter().any(|part| *part != 0))
        {
            return match parts[2].to_lowercase().as_str() {
                "x86" => Some("x86"),
                "x64" => Some("x64"),
                "arm64" => Some("arm64"),
                _ => None,
            };
        }
    }
    None
}

fn application_architectures(item: &Value) -> BTreeSet<String> {
    item.get("evidence")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| evidence_architecture(entry).map(str::to_owned))
        .collect()
}

fn norm_path(path: &str) -> String {
    let normalized = path.replace('/', "\\");
    let mut output = Vec::new();
    for part in normalized.split('\\') {
        match part {
            "" if !output.is_empty() => {}
            "." => {}
            ".." => {
                output.pop();
            }
            _ => output.push(part),
        }
    }
    output.join("\\").to_lowercase()
}

fn base_name(path: &str) -> String {
    norm_path(path).rsplit('\\').next().unwrap_or("").to_owned()
}

fn cached_binary(path: &str) -> bool {
    let folders: Vec<_> = norm_path(path).split('\\').map(str::to_owned).collect();
    if folders.iter().any(|part| {
        matches!(
            part.as_str(),
            "windows.old" | "softwaredistribution" | "package cache"
        )
    }) {
        return true;
    }
    folders.windows(2).any(|parts| matches!(parts, [first, second] if first == "windows" && matches!(second.as_str(), "winsxs" | "installer" | "servicing")))
}

fn standalone_executable(path: &str) -> bool {
    let normalized = norm_path(path);
    let bytes = normalized.as_bytes();
    if bytes.len() < 4
        || bytes[1] != b':'
        || bytes[2] != b'\\'
        || !bytes[0].is_ascii_alphabetic()
        || cached_binary(&normalized)
    {
        return false;
    }
    let parts: Vec<_> = normalized.split('\\').collect();
    let directories: BTreeSet<_> = parts[..parts.len().saturating_sub(1)]
        .iter()
        .copied()
        .collect();
    let filename = parts.last().copied().unwrap_or("");
    let (name, extension) = filename.rsplit_once('.').unwrap_or((filename, ""));
    if !matches!(extension, "exe" | "com" | "scr")
        || directories.contains("windows")
        || directories.contains("windowsapps")
    {
        return false;
    }
    let maintenance = |part: &str| {
        let lower = part.to_lowercase();
        let prefix = ["setup", "update", "updater", "updateservice", "installer"]
            .into_iter()
            .find(|prefix| lower.starts_with(prefix));
        prefix.is_some_and(|prefix| {
            lower[prefix.len()..]
                .trim_start_matches(['-', '_'])
                .split('.')
                .all(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
        })
    };
    !directories.iter().any(|part| maintenance(part)) && !maintenance(name)
}

fn catalog_file_evidence(product: &str, entry: &Value) -> bool {
    let path = string(entry, "reference");
    if cached_binary(path) {
        return false;
    }
    let filename = base_name(path);
    match product {
        "microsoft edge" => filename == "msedge.exe",
        "microsoft sql server" => filename == "sqlservr.exe",
        "sqlite" => filename != "winsqlite3.dll",
        _ => true,
    }
}

const VERIFIED_PROCESS_COMPONENTS: &[(&str, &str)] = &[("CVE-2026-123918", "vgauthservice.exe")];
const SQLITE_EXCLUSIONS: &[&str] = &["CVE-2022-21227", "CVE-2026-51303"];
const SEVEN_ZIP_ALONE_EXCLUSIONS: &[&str] = &[
    "CVE-2023-40481",
    "CVE-2026-104086",
    "CVE-2026-130067",
    "CVE-2026-58052",
];

pub(crate) fn component_evidence(item: &Value, identifiers: &[String]) -> Option<Value> {
    let name = product_key(string(item, "name"));
    let vendor = publisher(string(item, "vendor"));
    if name == "vmware tools"
        && !identifiers.is_empty()
        && identifiers.iter().all(|code| {
            VERIFIED_PROCESS_COMPONENTS
                .iter()
                .any(|(known, _)| known == code)
        })
    {
        let executables: BTreeSet<_> = identifiers
            .iter()
            .filter_map(|code| {
                VERIFIED_PROCESS_COMPONENTS
                    .iter()
                    .find_map(|(known, executable)| (known == code).then_some(*executable))
            })
            .collect();
        let mut item = item.clone();
        let evidence = item
            .get("evidence")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if evidence.is_empty() {
            return Some(item);
        }
        let proven: Vec<_> = evidence
            .into_iter()
            .filter(|entry| {
                string(entry, "source") != "files"
                    || executables.contains(base_name(string(entry, "reference")).as_str())
            })
            .collect();
        if proven.is_empty() {
            return None;
        }
        item["evidence"] = json!(proven);
        return Some(item);
    }
    if name == "sqlite"
        && !identifiers.is_empty()
        && identifiers
            .iter()
            .all(|code| SQLITE_EXCLUSIONS.contains(&code.as_str()))
    {
        return None;
    }
    let excluded: BTreeSet<&str> =
        if name == "sqlite" && identifiers.len() == 1 && identifiers[0] == "CVE-2026-119586" {
            ["sqlite3.dll", "winsqlite3.dll"].into_iter().collect()
        } else if name == "7-zip"
            && vendor == "igor pavlov"
            && !identifiers.is_empty()
            && identifiers
                .iter()
                .all(|code| SEVEN_ZIP_ALONE_EXCLUSIONS.contains(&code.as_str()))
        {
            ["7za.exe"].into_iter().collect()
        } else {
            return Some(item.clone());
        };
    let evidence: Vec<_> = item
        .get("evidence")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| {
            string(entry, "source") != "files"
                || !excluded.contains(base_name(string(entry, "reference")).as_str())
        })
        .cloned()
        .collect();
    if evidence.is_empty() {
        None
    } else {
        let mut item = item.clone();
        item["evidence"] = json!(evidence);
        Some(item)
    }
}

fn platform_names(report: &Value, platform: &windows_platform::Platform) -> BTreeSet<String> {
    let mut names = BTreeSet::from([
        platform.product().to_lowercase(),
        platform.family.to_lowercase(),
    ]);
    if !platform.release_label.is_empty() {
        names.insert(format!("{} {}", platform.family, platform.release_label).to_lowercase());
    }
    if platform.family == "Windows XP Professional x64" {
        names.insert("windows xp professional x64 edition".into());
    }
    if let Some(service_pack) = report
        .get("service_pack")
        .and_then(Value::as_u64)
        .filter(|value| (1..=3).contains(value))
    {
        for name in names.clone() {
            names.insert(format!("{name} service pack {service_pack}"));
            names.insert(format!("{name} sp{service_pack}"));
        }
    }
    if string(report, "installation_type").eq_ignore_ascii_case("server core") {
        for name in names.clone() {
            names.insert(format!("{name} (server core installation)"));
        }
    }
    let architectures: &[&str] = match platform.architecture.as_str() {
        "x86" => &["32-bit Systems", "x86"],
        "x64" => &["x64-based Systems", "x64"],
        "arm64" => &["ARM64-based Systems", "ARM64"],
        _ => &["Itanium-based Systems"],
    };
    for name in names.clone() {
        for architecture in architectures {
            names.insert(format!("{name} for {architecture}").to_lowercase());
        }
    }
    names
}

pub(crate) fn installed_version(
    report: &Value,
    platform: &windows_platform::Platform,
) -> Option<Version> {
    let mut installed = versions(report.get("release").and_then(Value::as_str)?)?;
    installed[2] = report
        .get("build")
        .and_then(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .or_else(|| value.as_u64().map(|value| value.to_string()))
        })?
        .parse()
        .ok()?;
    let revision = report
        .get("revision")
        .or_else(|| report.pointer("/audit/sections/build/value/revision"))?
        .as_u64()?;
    if revision >= 2u64.pow(32)
        || installed[0] != u64::from(platform.major)
        || installed[1] != u64::from(platform.minor)
    {
        return None;
    }
    installed[3] = revision;
    Some(installed)
}

pub(crate) fn application_targets(report: &Value) -> Targets {
    let mut targets = Targets::new();
    let platform = windows_platform::from_report(report);
    let mut system_names = BTreeSet::from([
        WINDOWS_PRODUCT.to_lowercase(),
        format!("{WINDOWS_PRODUCT} for x64-based Systems").to_lowercase(),
        DOTNET_PRODUCT.to_lowercase(),
    ]);
    if let Some(platform) = &platform {
        system_names.extend(platform_names(report, platform));
    }
    let software = report
        .get("software")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let registered: BTreeSet<_> = software
        .iter()
        .filter(|item| {
            matches!(string(item, "kind"), "application" | "appx")
                && observed_version(item.get("version")).is_some()
        })
        .map(|item| {
            (
                product_key(string(item, "name")),
                publisher(string(item, "vendor")),
            )
        })
        .collect();
    for original in software {
        let name = product_key(string(&original, "name"));
        let vendor = publisher(string(&original, "vendor"));
        let Some(version) = observed_version(original.get("version")) else {
            continue;
        };
        if name.is_empty()
            || vendor.is_empty()
            || system_names.contains(&name)
            || string(&original, "kind") == "service"
            || name.contains("windows")
                && (name.contains("operating system") || name.contains("операционная система"))
        {
            continue;
        }
        let mut item = original.clone();
        if string(&item, "kind") == "file" {
            let sources = item
                .get("evidence")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut evidence: Vec<_> = sources
                .iter()
                .filter(|entry| catalog_file_evidence(&name, entry))
                .cloned()
                .collect();
            if registered.contains(&(name.clone(), vendor.clone())) {
                evidence.retain(|entry| standalone_executable(string(entry, "reference")));
            }
            if (!sources.is_empty()
                || registered.contains(&(name.clone(), vendor.clone()))
                || name == "microsoft edge")
                && evidence.is_empty()
            {
                continue;
            }
            item["evidence"] = json!(evidence);
        }
        let key = (vendor, version);
        let versions = targets.entry(name.clone()).or_default();
        if let Some(current) = versions.get(&key) {
            let (current, extra_item) =
                if string(current, "kind") == "file" && string(&item, "kind") != "file" {
                    (item.clone(), current.clone())
                } else {
                    (current.clone(), item.clone())
                };
            let mut merged = current.clone();
            let mut existing = merged
                .get("evidence")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for entry in extra_item
                .get("evidence")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if (evidence_architecture(entry).is_some()
                    || matches!(name.as_str(), "7-zip" | "sqlite"))
                    && !existing.contains(entry)
                {
                    existing.push(entry.clone());
                }
            }
            if existing
                != current
                    .get("evidence")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
            {
                merged["evidence"] = json!(existing);
                versions.insert(key, merged);
            }
        } else {
            versions.insert(key, item);
        }
    }
    targets
}

pub(crate) fn catalog_names(report: &Value) -> BTreeSet<String> {
    let mut names: BTreeSet<_> = application_targets(report).into_keys().collect();
    if let Some(platform) = windows_platform::from_report(report) {
        names.extend(platform_names(report, &platform));
        if platform.product() == WINDOWS_PRODUCT {
            names.insert(DOTNET_PRODUCT.to_lowercase());
        }
    }
    for (alias, product) in PRODUCT_ALIASES {
        if names.contains(*product) {
            names.insert((*alias).into());
        }
    }
    names
}

fn catalog_error(error: postgres::Error) -> AuthError {
    if error
        .code()
        .is_some_and(|code| matches!(code.code(), "57014" | "55P03"))
    {
        AuthError::CatalogReadTimeout
    } else {
        error.into()
    }
}

fn catalog_savepoint<C: GenericClient, T>(
    db: &mut C,
    name: &str,
    read: impl FnOnce(&mut C) -> Result<T, AuthError>,
) -> Result<Option<T>, AuthError> {
    db.batch_execute(&format!("SAVEPOINT {name}"))?;
    match read(db) {
        Ok(value) => {
            db.batch_execute(&format!("RELEASE SAVEPOINT {name}"))?;
            Ok(Some(value))
        }
        Err(AuthError::CatalogReadTimeout) => {
            db.batch_execute(&format!("ROLLBACK TO SAVEPOINT {name}"))?;
            db.batch_execute(&format!("RELEASE SAVEPOINT {name}"))?;
            Ok(None)
        }
        Err(error) => {
            db.batch_execute(&format!("ROLLBACK TO SAVEPOINT {name}"))?;
            db.batch_execute(&format!("RELEASE SAVEPOINT {name}"))?;
            Err(error)
        }
    }
}

fn warning(report: &mut Value, code: &str) {
    if !report.get("warnings").is_some_and(Value::is_array) {
        report["warnings"] = json!([]);
    }
    let warnings = report["warnings"]
        .as_array_mut()
        .expect("warnings initialized");
    if !warnings.iter().any(|value| value.as_str() == Some(code)) {
        warnings.push(json!(code));
    }
}

fn has_warning(report: &Value, code: &str) -> bool {
    report
        .get("warnings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|value| value.as_str() == Some(code))
}

pub(crate) fn active_catalog_ids(db: &mut impl GenericClient) -> Result<Value, AuthError> {
    Ok(db
        .query_one(
            "SELECT coalesce(jsonb_object_agg(name, active_revision::text), '{}'::jsonb)
        FROM catalog_sources WHERE name IN ('bdu', 'bda', 'cve') AND active_revision IS NOT NULL",
            &[],
        )?
        .get(0))
}

pub(crate) fn catalog_revisions(
    db: &mut impl GenericClient,
    selected: Option<&Value>,
) -> Result<Value, AuthError> {
    let active = selected.is_none();
    let empty = json!({});
    let selected = selected.unwrap_or(&empty);
    let cve = selected.get("cve").and_then(Value::as_str);
    let bdu = selected.get("bdu").and_then(Value::as_str);
    let rows = db.query("SELECT s.name, r.id::text, r.coverage, r.record_count, r.content_sha256, r.revision_label
        FROM catalog_sources s JOIN catalog_revisions r ON r.source = s.name
          AND r.id = CASE WHEN $1 THEN s.active_revision WHEN s.name = 'cve' THEN $2::text::uuid ELSE $3::text::uuid END
        WHERE s.name IN ('cve', 'bdu')", &[&active, &cve, &bdu]).map_err(catalog_error)?;
    let mut result = Map::new();
    for row in rows {
        let name = row.get::<_, String>(0);
        result.insert(name.clone(), json!({"name":name, "id":row.get::<_, String>(1), "coverage":row.get::<_, String>(2),
            "record_count":row.get::<_, i32>(3), "content_sha256":row.get::<_, String>(4), "revision_label":row.get::<_, String>(5)}));
    }
    Ok(Value::Object(result))
}

pub(crate) fn published_catalog(
    db: &mut impl GenericClient,
    revisions: &Value,
    names: &BTreeSet<String>,
) -> Result<Vec<Value>, AuthError> {
    let Some(revision) = revisions
        .get("cve")
        .and_then(|row| row.get("id"))
        .and_then(Value::as_str)
    else {
        return Ok(Vec::new());
    };
    let names: Vec<_> = names.iter().cloned().collect();
    Ok(db.query("WITH hits AS MATERIALIZED (
            SELECT DISTINCT revision_id, external_id FROM catalog_cve_product_names
            WHERE revision_id = $1::text::uuid AND product = ANY($2::text[])
        ) SELECT hits.external_id, record.normalized->'containers' AS containers
        FROM hits JOIN LATERAL (SELECT normalized FROM catalog_records
            WHERE revision_id = hits.revision_id AND external_id = hits.external_id AND normalized->>'state' = 'PUBLISHED' OFFSET 0
        ) AS record ON true", &[&revision, &names]).map_err(catalog_error)?.into_iter().map(|row|
        json!({"external_id":row.get::<_, String>(0), "containers":row.get::<_, Value>(1)})).collect())
}

fn application_range(
    affected: &Value,
    version: Version,
    wanted: &str,
    architectures: &BTreeSet<String>,
) -> Option<Value> {
    let platforms: Vec<_> = affected
        .get("platforms")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|value| text(Some(value)).trim().to_lowercase())
        .collect();
    let allowed: BTreeSet<_> = platforms
        .iter()
        .filter_map(|value| platform_architecture(value).map(str::to_owned))
        .collect();
    let unrestricted = platforms.is_empty()
        || platforms.iter().any(|value| {
            value.contains("windows") && platform_architecture(value).is_none()
                || matches!(value.as_str(), "all" | "any" | "not applicable")
        });
    let applicable: BTreeSet<_> = architectures.intersection(&allowed).cloned().collect();
    if !unrestricted && applicable.is_empty() {
        return None;
    }
    let mut found = Vec::new();
    for row in affected
        .get("versions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if row
            .get("versionType")
            .and_then(Value::as_str)
            .is_some_and(|kind| !matches!(kind, "semver" | "custom"))
        {
            continue;
        }
        let mut raw_lower = row
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let mut narrowed = if unrestricted {
            BTreeSet::new()
        } else {
            applicable.clone()
        };
        let trimmed = raw_lower.trim();
        if let Some(open) = trimmed.rfind('(').filter(|_| trimmed.ends_with(')')) {
            let variant = trimmed[open + 1..trimmed.len() - 1].to_lowercase();
            if matches!(variant.as_str(), "x86" | "x64" | "arm64")
                && product_version(trimmed[..open].trim()).is_some()
            {
                if !architectures.contains(&variant)
                    || !unrestricted && !applicable.contains(&variant)
                {
                    continue;
                }
                narrowed = BTreeSet::from([variant]);
                raw_lower = trimmed[..open].trim().to_owned();
            }
        }
        let mut lower = product_version(&raw_lower);
        let mut raw_upper = row
            .get("lessThan")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .or_else(|| row.get("lessThanOrEqual").and_then(Value::as_str))
            .unwrap_or("")
            .to_owned();
        let mut inclusive = row.get("lessThanOrEqual").is_some();
        if raw_upper.is_empty() {
            let bound = raw_lower.trim();
            let (prefix, inclusive_bound) = if let Some(value) = bound.strip_prefix("<=") {
                (value, true)
            } else if let Some(value) = bound.strip_prefix('<') {
                (value, false)
            } else {
                ("", false)
            };
            if !prefix.is_empty() && product_version(prefix.trim()).is_some() {
                inclusive = inclusive_bound;
                raw_upper = prefix.trim().into();
                raw_lower = "0".into();
                lower = Some([0; 4]);
            }
        }
        if !raw_upper.is_empty() {
            if raw_lower == "0" {
                lower = Some([0; 4]);
            }
            let upper = product_version(&raw_upper);
            if lower.is_none() && product_key(string(affected, "product")) == "vmware tools" {
                let wildcard = raw_lower.to_lowercase();
                let parts: Vec<_> = wildcard.split('.').collect();
                if matches!(parts.as_slice(), [major, "x", "x"] | [major, "x", "x", "x"] if major.bytes().all(|byte| byte.is_ascii_digit()))
                {
                    lower = Some([parts[0].parse().ok()?, 0, 0, 0]);
                    if version[0] != lower?[0] {
                        continue;
                    }
                }
            }
            let (Some(lower), Some(upper)) = (lower, upper) else {
                continue;
            };
            if version < lower || version > upper || version == upper && !inclusive {
                continue;
            }
        } else if lower != Some(version) {
            continue;
        }
        let mut latest: Option<(Version, &str)> = None;
        for change in row
            .get("changes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let point = product_version(change.get("at").and_then(Value::as_str).unwrap_or(""));
            let Some(point) = point else { return None };
            if point <= version {
                latest = Some((
                    point,
                    change.get("status").and_then(Value::as_str).unwrap_or(""),
                ));
            }
        }
        let state = latest
            .map(|(_, state)| state)
            .unwrap_or_else(|| row.get("status").and_then(Value::as_str).unwrap_or(""));
        if state != wanted {
            return None;
        }
        let mut rule = json!({"from":raw_lower, "until":if raw_upper.is_empty() { &raw_lower } else { &raw_upper },
            "inclusive":inclusive || raw_upper.is_empty(), "exact":raw_upper.is_empty()});
        if !narrowed.is_empty() {
            rule["architectures"] = json!(narrowed);
        }
        found.push(rule);
    }
    found.into_iter().next()
}

fn application_bounds(
    affected: &Value,
    version: Version,
    architectures: &BTreeSet<String>,
    exceptions: &[Value],
) -> Vec<Value> {
    let generic = application_range(affected, version, "affected", &BTreeSet::new());
    if generic.is_some()
        && exceptions
            .iter()
            .any(|row| application_range(row, version, "unaffected", &BTreeSet::new()).is_some())
    {
        return Vec::new();
    }
    let mut variants = Vec::new();
    for architecture in architectures {
        let selected = BTreeSet::from([architecture.clone()]);
        if let Some(mut bound) = application_range(affected, version, "affected", &selected) {
            if exceptions
                .iter()
                .any(|row| application_range(row, version, "unaffected", &selected).is_some())
            {
                continue;
            }
            bound["architectures"] = json!([architecture]);
            variants.push(bound);
        }
    }
    if generic.is_some() && variants.len() == architectures.len() {
        return vec![generic.unwrap()];
    }
    variants
}

fn version_evidence(item: &Value) -> Vec<Value> {
    let mut evidence = BTreeMap::<(String, Option<String>), Value>::new();
    for entry in item
        .get("evidence")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let source = string(entry, "source");
        if source.is_empty() {
            continue;
        }
        let architecture = evidence_architecture(entry).map(str::to_owned);
        let mut row = entry.clone();
        row["version"] = item["version"].clone();
        if let Some(architecture) = &architecture {
            row["architecture"] = json!(architecture);
        }
        let key = (source.into(), architecture);
        if evidence.get(&key).is_none_or(|prior| {
            truthy(prior.get("previous_pass")) && !truthy(row.get("previous_pass"))
        }) {
            evidence.insert(key, row);
        }
    }
    evidence.into_values().collect()
}

fn application_assignment(
    item: &Value,
    appx_paths: &BTreeSet<String>,
    affected: &Value,
    cna: &Value,
) -> Value {
    let kind = string(item, "kind");
    let evidence = item
        .get("evidence")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut basis = "installed_package";
    if kind == "file"
        || !evidence.is_empty()
            && evidence
                .iter()
                .all(|entry| string(entry, "source") == "files")
    {
        basis = "observed_file";
        if evidence.iter().any(|entry| {
            norm_path(string(entry, "reference"))
                .split('\\')
                .any(|segment| appx_paths.contains(segment))
        }) {
            basis = "registered_appx_binary";
        }
    }
    json!({"basis":basis, "conditional":truthy(cna.get("configurations")) || truthy(affected.get("modules"))
        || truthy(affected.get("programRoutines")) || truthy(affected.get("programFiles")) || product_key(string(item, "name")) == "sqlite"})
}

pub(crate) fn finding_applicability(item: &Value) -> Value {
    let evidence = item
        .get("version_evidence")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let basis = item
        .pointer("/assignment/basis")
        .and_then(Value::as_str)
        .unwrap_or("");
    let (status, reason) = if !evidence.is_empty()
        && evidence
            .iter()
            .all(|entry| truthy(entry.get("previous_pass")))
    {
        (
            "probable",
            "Версия наблюдалась в предыдущем проходе. Нужна актуальная версия файла.",
        )
    } else if truthy(item.get("oval_id")) {
        (
            "confirmed",
            "Правило OVAL подтвердило применимость по контрольным фактам.",
        )
    } else if item
        .pointer("/assignment/conditional")
        .and_then(Value::as_bool)
        == Some(true)
    {
        (
            "probable",
            "Версия соответствует правилу. Требуется проверка дополнительных условий поставщика.",
        )
    } else if basis == "observed_file" {
        (
            "probable",
            "Предварительное совпадение по метаданным файла. Нужен дополнительный факт о компоненте.",
        )
    } else if matches!(
        basis,
        "windows_build"
            | "installed_package"
            | "registered_appx_binary"
            | "system_file"
            | "observed_file"
    ) && truthy(item.get("range"))
        && truthy(item.get("version"))
    {
        (
            "confirmed",
            "Наблюдаемая версия соответствует проверенному условию каталога для этого продукта.",
        )
    } else {
        (
            "insufficient",
            "Для решения о применимости нужны проверенные версия и условие правила.",
        )
    };
    json!({"status":status, "reason":reason})
}

fn severity(score: f64) -> &'static str {
    if score >= 9.0 {
        "critical"
    } else if score >= 7.0 {
        "high"
    } else if score >= 4.0 {
        "medium"
    } else if score > 0.0 {
        "low"
    } else {
        "info"
    }
}

fn cve_text(rows: Option<&Value>) -> String {
    let rows: Vec<_> = rows
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|row| row.is_object() && truthy(row.get("value")))
        .collect();
    let preferred = rows
        .iter()
        .find(|row| string(row, "lang").to_lowercase().starts_with("ru"))
        .or_else(|| {
            rows.iter()
                .find(|row| string(row, "lang").to_lowercase().starts_with("en"))
        });
    preferred
        .or_else(|| rows.first())
        .map(|row| string(row, "value").to_owned())
        .unwrap_or_default()
}

fn advisory_links(cna: &Value) -> Vec<String> {
    let mut links = Vec::new();
    for item in cna
        .get("references")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let url = string(item, "url");
        let Ok(parsed) = url.parse::<axum::http::Uri>() else {
            continue;
        };
        if parsed.scheme_str() != Some("https") {
            continue;
        }
        let Some(authority) = parsed.authority() else {
            continue;
        };
        if authority.as_str().contains('@') {
            continue;
        }
        let host = authority.host();
        let vendor_source = host == "msrc.microsoft.com"
            || host == "support.broadcom.com" && parsed.path().contains("/SecurityAdvisories/");
        if item
            .get("tags")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|tag| tag == "vendor-advisory")
            || vendor_source
        {
            if !links.iter().any(|link| link == url) {
                links.push(url.into());
            }
        }
    }
    links
}

fn remediation(item: &Value) -> String {
    if !string(item, "solution").is_empty() {
        return string(item, "solution").into();
    }
    let bound = item.get("range").cloned().unwrap_or_else(|| json!({}));
    let mut action = if string(item, "product") == WINDOWS_PRODUCT {
        "Установите исправление Windows из бюллетеня этой CVE, завершите перезагрузку и проверьте рабочую сборку.".to_owned()
    } else {
        "Установите исправление поставщика для этой CVE и повторите проверку версии приложения."
            .to_owned()
    };
    if !truthy(bound.get("variants"))
        && bound.get("inclusive").and_then(Value::as_bool) == Some(false)
        && !truthy(bound.get("exact"))
    {
        action += &format!(
            " Граница затронутого диапазона {} исключена. Сверьте целевую версию с бюллетенем.",
            string(&bound, "until")
        );
    } else {
        action += " Целевую исправленную версию сверяйте по бюллетеню поставщика.";
    }
    action
}

fn valid_cve(value: &str) -> bool {
    let Some(suffix) = value.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, number)) = suffix.split_once('-') else {
        return false;
    };
    year.len() == 4
        && (4..=19).contains(&number.len())
        && year
            .bytes()
            .chain(number.bytes())
            .all(|byte| byte.is_ascii_digit())
}

fn windows_version_rows<'a>(
    affected: &'a Value,
    platform: &windows_platform::Platform,
    names: &BTreeSet<String>,
) -> Vec<&'a Value> {
    if !names.contains(&string(affected, "product").trim().to_lowercase())
        || publisher(string(affected, "vendor")) != "microsoft"
    {
        return Vec::new();
    }
    let platforms: Vec<_> = affected
        .get("platforms")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|value| text(Some(value)).trim().to_lowercase())
        .collect();
    if !platforms.is_empty()
        && !platforms.iter().any(|label| {
            names.contains(label)
                || matches!(label.as_str(), "windows" | "microsoft windows")
                || platform_architecture(label) == Some(platform.architecture.as_str())
        })
    {
        return Vec::new();
    }
    let arches: BTreeSet<_> = platforms
        .iter()
        .filter_map(|label| platform_architecture(label))
        .collect();
    if !arches.is_empty() && !arches.contains(platform.architecture.as_str()) {
        return Vec::new();
    }
    affected
        .get("versions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .collect()
}

fn version_rules(rows: Vec<&Value>, installed: Version) -> Vec<(String, u8, Value, bool)> {
    let mut result = Vec::new();
    for row in rows {
        let from = string(row, "version");
        let Some(lower) = versions(from) else {
            continue;
        };
        let base_status = row
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let until = row
            .get("lessThan")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .or_else(|| row.get("lessThanOrEqual").and_then(Value::as_str));
        let Some(until) = until else {
            if lower == installed {
                result.push((
                    base_status.into(),
                    2,
                    json!({"from":from,"until":from,"inclusive":true,"exact":true}),
                    false,
                ));
            }
            continue;
        };
        let Some(upper) = versions(until) else {
            continue;
        };
        let inclusive = row.get("lessThanOrEqual").is_some();
        if upper[..3] != installed[..3]
            || installed < lower
            || installed > upper
            || installed == upper && !inclusive
        {
            continue;
        }
        let mut changes = BTreeMap::<Version, (&str, &str)>::new();
        let mut invalid = false;
        if let Some(transitions) = row.get("changes") {
            let Some(transitions) = transitions.as_array() else {
                result.push((
                    "unknown".into(),
                    1,
                    json!({"from":from,"until":until,"inclusive":inclusive}),
                    true,
                ));
                continue;
            };
            for change in transitions {
                let at_text = change.get("at").and_then(Value::as_str);
                let status = change
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let at = at_text
                    .and_then(versions)
                    .filter(|at| lower <= *at && (*at < upper || inclusive && *at == upper));
                if at.is_none()
                    || !matches!(status, "affected" | "unaffected" | "unknown")
                    || at
                        .and_then(|at| changes.get(&at))
                        .is_some_and(|(_, previous)| *previous != status)
                {
                    invalid = true;
                    break;
                }
                changes.insert(at.unwrap(), (at_text.unwrap(), status));
            }
        }
        if invalid {
            result.push((
                "unknown".into(),
                1,
                json!({"from":from,"until":until,"inclusive":inclusive}),
                true,
            ));
            continue;
        }
        changes.entry(lower).or_insert((from, base_status));
        let Some((at, (start, status))) = changes
            .range(..=installed)
            .next_back()
            .map(|(at, value)| (*at, *value))
        else {
            continue;
        };
        let later = changes
            .range((std::ops::Bound::Excluded(at), std::ops::Bound::Unbounded))
            .next();
        result.push((
            status.into(),
            1,
            json!({"from":start, "until":later.map_or(until, |(_, (value, _))| *value),
            "inclusive":inclusive && later.is_none()}),
            truthy(row.get("changes")),
        ));
    }
    result
}

fn rule_choice(rules: &[(String, u8, Value, bool)]) -> Option<(String, u8, Value, bool)> {
    let precision = rules.iter().map(|rule| rule.1).max()?;
    let specific: Vec<_> = rules
        .iter()
        .filter(|rule| rule.1 == precision)
        .cloned()
        .collect();
    let statuses: BTreeSet<_> = specific.iter().map(|rule| rule.0.clone()).collect();
    (statuses.len() == 1).then(|| specific[0].clone())
}

fn details(identifier: &str, cna: &Value) -> Value {
    let score = cna
        .get("metrics")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|metric| metric.as_object().into_iter().flatten())
        .filter(|(key, _)| key.starts_with("cvssV"))
        .filter_map(|(_, value)| value.get("baseScore").and_then(Value::as_f64))
        .filter(|score| (0.0..=10.0).contains(score))
        .fold(0.0, f64::max);
    json!({"id":identifier, "title":string(cna,"title"), "score":score, "severity":severity(score),
        "description":cve_text(cna.get("descriptions")), "solution":cve_text(cna.get("solutions")),
        "workaround":cve_text(cna.get("workarounds")), "advisories":advisory_links(cna)})
}

fn merge_details(target: &mut Value, details: &Value) {
    if let Some(target) = target.as_object_mut() {
        for (key, value) in details.as_object().into_iter().flatten() {
            target.insert(key.clone(), value.clone());
        }
    }
}

fn evaluate_catalog(
    report: &Value,
    rows: &[Value],
) -> (Vec<Value>, Vec<Value>, BTreeSet<(String, String)>) {
    let platform = windows_platform::from_report(report);
    let installed = platform
        .as_ref()
        .and_then(|platform| installed_version(report, platform));
    let current = installed.map(version_text);
    let applications = application_targets(report);
    let appx_paths: BTreeSet<_> = report
        .get("software")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|row| string(row, "kind") == "appx")
        .flat_map(|row| {
            row.get("evidence")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter(|entry| {
            entry
                .get("registrations")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0
        })
        .map(|entry| string(entry, "reference").to_lowercase())
        .collect();
    let names = platform
        .as_ref()
        .map(|platform| platform_names(report, platform))
        .unwrap_or_default();
    let sections = report
        .pointer("/audit/sections")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let files = windows_audit::section_value(&sections, "system_files")
        .and_then(|value| value.get("files"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let dotnet: Vec<_> = files
        .iter()
        .filter(|file| string(file, "name").eq_ignore_ascii_case("system.data.dll"))
        .filter_map(|file| {
            versions(string(file, "version").split(' ').next().unwrap_or(""))
                .map(|version| (version, file))
        })
        .collect();
    let mut results = BTreeMap::<(String, String, Version), Value>::new();
    let mut review = Vec::new();
    let mut available = BTreeSet::new();
    for record in rows {
        let identifier = string(record, "external_id");
        if !valid_cve(identifier) {
            continue;
        }
        let cna = record
            .get("containers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|entry| string(entry, "origin") == "cna")
            .map(|entry| entry.get("data").cloned().unwrap_or_else(|| json!({})))
            .unwrap_or_else(|| json!({}));
        let excluded_product = WINDOWS_PLATFORM_EXCLUSIONS
            .iter()
            .find(|(known, _, _, _)| *known == identifier)
            .map(|(_, product, _, _)| *product);
        let affected_rows = cna
            .get("affected")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|affected| {
                Some(product_key(string(affected, "product")).as_str()) != excluded_product
            })
            .cloned()
            .collect::<Vec<_>>();
        for affected in &affected_rows {
            available.insert((
                product_key(string(affected, "product")),
                publisher(string(affected, "vendor")),
            ));
        }
        let detail = details(identifier, &cna);
        if let (Some(platform), Some(installed), Some(current)) = (&platform, installed, &current) {
            let mut applicable = Vec::new();
            for affected in &affected_rows {
                for rule in
                    version_rules(windows_version_rows(affected, platform, &names), installed)
                {
                    applicable.push((rule, affected));
                }
            }
            let choice = rule_choice(
                &applicable
                    .iter()
                    .map(|(rule, _)| rule.clone())
                    .collect::<Vec<_>>(),
            );
            let selected = choice.as_ref().and_then(|choice| {
                applicable
                    .iter()
                    .find(|(rule, _)| rule == choice)
                    .map(|(_, affected)| *affected)
            });
            let condition = truthy(cna.get("configurations"))
                || selected.is_some_and(|affected| {
                    ["modules", "programFiles", "programRoutines"]
                        .iter()
                        .any(|field| truthy(affected.get(field)))
                });
            if let Some(choice) = choice.clone().filter(|choice| choice.0 == "affected") {
                let mut item = json!({"scope":"os", "product":platform.product(), "vendor":"microsoft", "version":current,
                    "range":choice.2, "evidence":"Сборка и архитектура Windows",
                    "version_evidence":[{"source":"windows_build","reference":string(report,"architecture"),"version":current}],
                    "assignment":{"basis":"windows_build","conditional":condition}});
                merge_details(&mut item, &detail);
                results.insert((identifier.into(), platform.product(), installed), item);
            } else if !applicable.is_empty() {
                let excluded = choice
                    .as_ref()
                    .is_some_and(|choice| choice.0 == "unaffected")
                    && !condition;
                review.push(json!({"id":identifier,"source":"cve","product":platform.product(),"scope":"os","vendor":"microsoft",
                    "version":current,"status":if excluded {"not_applicable"} else {"insufficient"},
                    "reason":if excluded {"Запись производителя явно исключает наблюдаемую сборку."} else {"Условия в записи производителя противоречивы или неполны."},
                    "criteria":applicable.iter().map(|(rule,_)| rule.2.clone()).collect::<Vec<_>>(),"advisories":detail["advisories"]}));
            }
        }
        let mut by_product = BTreeMap::<(String, String), Vec<Value>>::new();
        for affected in &affected_rows {
            by_product
                .entry((
                    product_key(string(affected, "product")),
                    publisher(string(affected, "vendor")),
                ))
                .or_default()
                .push(affected.clone());
        }
        for affected in affected_rows {
            let product = product_key(string(&affected, "product"));
            let vendor = publisher(string(&affected, "vendor"));
            let dotnet_platform = platform.as_ref().is_some_and(|platform| {
                installed.is_some()
                    && platform.product() == WINDOWS_PRODUCT
                    && platform.architecture == "x64"
            });
            if identifier == "CVE-2022-41064"
                && dotnet_platform
                && vendor == "microsoft"
                && product == DOTNET_PRODUCT.to_lowercase()
                && !dotnet.is_empty()
                && affected
                    .get("platforms")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .any(|name| {
                        let name = name.to_lowercase();
                        name.contains("windows 10") && name.contains("22h2")
                    })
            {
                for (found, file) in &dotnet {
                    let path = if string(file, "path").is_empty() {
                        string(file, "name")
                    } else {
                        string(file, "path")
                    };
                    let folders: Vec<_> = norm_path(path).split('\\').map(str::to_owned).collect();
                    let architecture = if folders.iter().any(|folder| folder == "framework64") {
                        Some("x64")
                    } else if folders.iter().any(|folder| folder == "framework") {
                        Some("x86")
                    } else {
                        None
                    };
                    let architectures: BTreeSet<String> =
                        architecture.into_iter().map(str::to_owned).collect();
                    let Some(rule) =
                        application_range(&affected, *found, "affected", &architectures)
                    else {
                        continue;
                    };
                    let mut evidence =
                        json!({"source":"files","reference":path,"version":string(file,"version")});
                    if let Some(architecture) = architecture {
                        evidence["architecture"] = json!(architecture);
                    }
                    let mut result = json!({"scope":"application","product":DOTNET_PRODUCT,"vendor":vendor,
                        "version":version_text(*found),"range":rule,"evidence":"System.Data.dll на Windows 10 22H2",
                        "version_evidence":[evidence],
                        "assignment":{"basis":"system_file","conditional":truthy(cna.get("configurations"))}});
                    merge_details(&mut result, &detail);
                    results.insert(
                        (identifier.into(), DOTNET_PRODUCT.to_lowercase(), *found),
                        result,
                    );
                }
            }
            for ((candidate_vendor, candidate_version), original) in
                applications.get(&product).into_iter().flatten()
            {
                if candidate_vendor != &vendor {
                    continue;
                }
                let Some(item) = (if matches!(product.as_str(), "7-zip" | "sqlite") {
                    component_evidence(original, &[identifier.into()])
                } else {
                    Some(original.clone())
                }) else {
                    continue;
                };
                let key = (identifier.into(), product.clone(), *candidate_version);
                if results
                    .get(&key)
                    .is_some_and(|previous| previous["range"].get("architectures").is_none())
                {
                    continue;
                }
                let architectures = application_architectures(&item);
                let exceptions = by_product
                    .get(&(product.clone(), vendor.clone()))
                    .cloned()
                    .unwrap_or_default();
                let mut bounds =
                    application_bounds(&affected, *candidate_version, &architectures, &exceptions);
                if bounds.is_empty() {
                    continue;
                }
                let mut item = item;
                let mut rule = bounds[0].clone();
                if rule.get("architectures").is_some() {
                    if let Some(previous) = results.get(&key) {
                        let prior = &previous["range"];
                        let mut merged = prior
                            .get("variants")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_else(|| vec![prior.clone()]);
                        for bound in bounds {
                            if !merged.contains(&bound) {
                                merged.push(bound);
                            }
                        }
                        bounds = merged;
                    }
                    let eligible: BTreeSet<_> = bounds
                        .iter()
                        .flat_map(|bound| {
                            bound
                                .get("architectures")
                                .and_then(Value::as_array)
                                .into_iter()
                                .flatten()
                        })
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect();
                    rule = bounds[0].clone();
                    rule["architectures"] = json!(eligible);
                    if bounds.len() > 1 {
                        rule["variants"] = json!(bounds);
                    }
                    item["evidence"] = json!(
                        item.get("evidence")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter(|entry| evidence_architecture(entry)
                                .is_some_and(|arch| eligible.contains(arch)))
                            .cloned()
                            .collect::<Vec<_>>()
                    );
                }
                let mut result = json!({"scope":"application","product":string(&item,"name"),"vendor":vendor,
                    "version":string(&item,"version"),"range":rule,
                    "evidence":item.get("evidence").and_then(Value::as_array).into_iter().flatten().map(|entry|string(entry,"source")).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(", "),
                    "version_evidence":version_evidence(&item),"assignment":application_assignment(&item,&appx_paths,&affected,&cna)});
                merge_details(&mut result, &detail);
                results.insert(key, result);
            }
        }
    }
    let mut matches: Vec<_> = results
        .into_values()
        .map(|mut item| {
            item["remediation"] = json!(remediation(&item));
            item["applicability"] = finding_applicability(&item);
            item
        })
        .collect();
    matches.sort_by(|left, right| {
        right["score"]
            .as_f64()
            .unwrap_or(0.0)
            .total_cmp(&left["score"].as_f64().unwrap_or(0.0))
            .then_with(|| string(left, "product").cmp(string(right, "product")))
            .then_with(|| string(left, "id").cmp(string(right, "id")))
    });
    (matches, review, available)
}

fn version_disagreements(report: &Value) -> Vec<Value> {
    let mut products = BTreeMap::<(String, String), BTreeMap<(Version, String), Value>>::new();
    for item in report
        .get("software")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(version) = observed_version(item.get("version")) else {
            continue;
        };
        let vendor = publisher(string(item, "vendor"));
        if vendor.is_empty() || !matches!(string(item, "kind"), "application" | "appx" | "file") {
            continue;
        }
        let evidence: Vec<_> = version_evidence(item)
            .into_iter()
            .filter(|row| {
                string(row, "source") != "files"
                    || !string(row, "reference").is_empty()
                        && !cached_binary(string(row, "reference"))
            })
            .collect();
        let key = (product_key(string(item, "name")), vendor);
        for row in evidence {
            products
                .entry(key.clone())
                .or_default()
                .entry((version, string(&row, "source").into()))
                .or_insert(row);
        }
    }
    products.into_iter().filter(|(_, observations)| {
        let versions: BTreeSet<_> = observations.keys().map(|(version,_)| *version).collect();
        let sources: BTreeSet<_> = observations.keys().map(|(_,source)| source).collect();
        versions.len() > 1 && sources.len() > 1
    }).map(|((product,vendor), observations)| json!({"product":product,"vendor":vendor,"observations":observations.into_values().collect::<Vec<_>>()})).collect()
}

fn coverage_and_processes(
    report: &Value,
    matches: &[Value],
    available: &BTreeSet<(String, String)>,
) -> (Vec<Value>, Vec<Value>) {
    let mut by_target = BTreeMap::<(String, String, Version), Vec<&Value>>::new();
    for item in matches
        .iter()
        .filter(|item| string(item, "scope") == "application")
    {
        if let Some(version) = product_version(string(item, "version")) {
            by_target
                .entry((
                    product_key(string(item, "product")),
                    string(item, "vendor").into(),
                    version,
                ))
                .or_default()
                .push(item);
        }
    }
    let targets = application_targets(report);
    let mut applications = Vec::new();
    for (name, versions) in &targets {
        for ((vendor, version), item) in versions {
            let empty = Vec::new();
            let rows = by_target
                .get(&(name.clone(), vendor.clone(), *version))
                .unwrap_or(&empty);
            let identifiers: BTreeSet<_> = rows.iter().map(|row| string(row, "id")).collect();
            applications.push(json!({"name":string(item,"name"),"vendor":string(item,"vendor"),"version":string(item,"version"),
                "ids":identifiers,"status":if !rows.is_empty(){"matched"}else if available.contains(&(name.clone(),vendor.clone())){"no_match"}else{"no_catalog"},
                "bdu_ids":rows.iter().flat_map(|row|row.get("bdu_ids").and_then(Value::as_array).into_iter().flatten()).filter_map(Value::as_str).collect::<BTreeSet<_>>()}));
        }
    }
    for ((name, vendor, version), rows) in &by_target {
        if !rows.is_empty()
            && !targets
                .get(name)
                .is_some_and(|versions| versions.contains_key(&(vendor.clone(), *version)))
        {
            let first = rows[0];
            applications.push(json!({"name":string(first,"product"),"vendor":vendor,"version":string(first,"version"),
                "ids":rows.iter().map(|row|string(row,"id")).collect::<BTreeSet<_>>(),"status":"matched",
                "bdu_ids":rows.iter().flat_map(|row|row.get("bdu_ids").and_then(Value::as_array).into_iter().flatten()).filter_map(Value::as_str).collect::<BTreeSet<_>>()}));
        }
    }
    for item in report
        .get("software")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if string(item, "kind") == "application"
            && (publisher(string(item, "vendor")).is_empty()
                || observed_version(item.get("version")).is_none())
        {
            applications.push(json!({"name":string(item,"name"),"vendor":string(item,"vendor"),"version":string(item,"version"),"ids":[],"status":"unverified"}));
        }
    }
    let mut software_by_path = BTreeMap::new();
    for item in report
        .get("software")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|item| string(item, "kind") == "file")
    {
        for evidence in item
            .get("evidence")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if !string(evidence, "reference").is_empty() {
                software_by_path.insert(norm_path(string(evidence, "reference")), item);
            }
        }
    }
    let empty = Map::new();
    let sections = report
        .pointer("/audit/sections")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let mut processes = Vec::new();
    for row in windows_audit::section_value(&sections, "processes")
        .and_then(|value| value.get("entries"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let path = string(row, "path");
        let item = software_by_path
            .get(&norm_path(path))
            .copied()
            .unwrap_or(&Value::Null);
        let name = product_key(if !string(row, "product").is_empty() {
            string(row, "product")
        } else {
            string(item, "name")
        });
        let vendor = publisher(if !string(row, "vendor").is_empty() {
            string(row, "vendor")
        } else {
            string(item, "vendor")
        });
        let version =
            observed_version(row.get("version")).or_else(|| observed_version(item.get("version")));
        let architecture = item
            .get("evidence")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|entry| norm_path(string(entry, "reference")) == norm_path(path))
            .and_then(|entry| evidence_architecture(entry));
        let subject = if path.is_empty() {
            Value::Null
        } else {
            json!({"name":if !string(row,"product").is_empty(){string(row,"product")}else{string(item,"name")},
            "vendor":if !string(row,"vendor").is_empty(){string(row,"vendor")}else{string(item,"vendor")},"evidence":[{"source":"files","reference":path}]})
        };
        let ids: BTreeSet<String> = version
            .map(|version| {
                by_target
                    .get(&(name.clone(), vendor.clone(), version))
                    .into_iter()
                    .flatten()
                    .filter(|finding| {
                        let architectures = finding
                            .get("range")
                            .and_then(|range| range.get("architectures"))
                            .and_then(Value::as_array);
                        (architectures.is_none_or(|rows| {
                            architecture.is_some_and(|arch| rows.contains(&json!(arch)))
                        })) && (subject.is_null()
                            || component_evidence(&subject, &[string(finding, "id").into()])
                                .is_some())
                    })
                    .map(|finding| string(finding, "id").into())
                    .collect()
            })
            .unwrap_or_default();
        let filename = base_name(path);
        let component_ids: BTreeSet<_> = ids
            .iter()
            .filter(|id| {
                VERIFIED_PROCESS_COMPONENTS
                    .iter()
                    .any(|(known, file)| known == id && *file == filename)
            })
            .cloned()
            .collect();
        let status = if !ids.is_empty() {
            "matched"
        } else if available.contains(&(name.clone(), vendor.clone()))
            && version.is_some_and(|version| {
                targets
                    .get(&name)
                    .is_some_and(|targets| targets.contains_key(&(vendor.clone(), version)))
            })
        {
            "no_match"
        } else if vendor == "microsoft"
            && (name.contains("operating system") || name.contains("операционная система"))
        {
            "system"
        } else {
            "unverified"
        };
        let mut result = row.clone();
        result["cve_ids"] = json!(ids);
        result["component_cve_ids"] = json!(component_ids);
        result["catalog_status"] = json!(status);
        if let Some(architecture) = architecture {
            result["architecture"] = json!(architecture);
        }
        processes.push(result);
    }
    let _ = empty;
    (applications, processes)
}

pub(crate) fn assess(
    db: &mut impl GenericClient,
    report: &mut Value,
    revisions: Value,
    records: Vec<Value>,
    cards: Vec<Value>,
    topology: Option<&Value>,
) -> Result<(), AuthError> {
    let assessed_bdu = evaluate_bdu(report, &cards);
    let (mut matches, mut review, mut available) = evaluate_catalog(report, &records);
    for card in &cards {
        for (key, _) in product_fields(card) {
            available.insert(key);
        }
    }
    let sections = report
        .pointer("/audit/sections")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let files = windows_audit::section_value(&sections, "system_files")
        .and_then(|value| value.get("files"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let (oval_report, oval_matches) = windows_legacy_oval::evaluate(report, &files)?;
    if let Some(oval_report) = oval_report {
        report["audit"]["legacy_oval"] = oval_report;
        windows_legacy_oval::merge_findings(&mut matches, oval_matches);
    }
    let ids: BTreeSet<_> = matches
        .iter()
        .map(|item| string(item, "id").to_owned())
        .collect();
    let aliases = catalog_savepoint(db, "audit_bdu_aliases", |db| {
        bdu_aliases(db, &revisions, &ids)
    })?
    .unwrap_or_else(|| {
        warning(report, "windows_bdu_unavailable");
        BTreeMap::new()
    });
    let mut represented = BTreeSet::new();
    for item in &mut matches {
        let references = aliases.get(string(item, "id")).cloned().unwrap_or_default();
        let (qualified, rejected) = qualify_bdu(&references, item, &assessed_bdu);
        item["bdu_basis"] = json!(
            qualified
                .iter()
                .map(|(id, basis)| (id.clone(), json!(basis)))
                .collect::<Map<String, Value>>()
        );
        item["bdu_ids"] = json!(qualified.iter().map(|(id, _)| id).collect::<Vec<_>>());
        item["bdu_rejected"] = json!(rejected);
        item["source"] = json!(if qualified.is_empty() { "cve" } else { "bdu" });
        let key = product_version(string(item, "version")).map(|version| {
            (
                bdu_product(string(item, "product")),
                bdu_publisher(string(item, "vendor")),
                version,
            )
        });
        if !qualified.is_empty() {
            let mut restricted = Map::new();
            if let Some(key) = &key {
                for (code, _) in &qualified {
                    if let Some(opinion) = assessed_bdu
                        .get(code)
                        .and_then(|(_, opinions)| opinions.get(key))
                    {
                        let architectures = criterion_architectures(&opinion.criteria);
                        if !architectures.is_empty() {
                            restricted.insert(code.clone(), json!(architectures));
                        }
                    }
                }
            }
            if !restricted.is_empty() {
                item["bdu_architectures"] = Value::Object(restricted);
            }
            let primary = qualified
                .iter()
                .find(|(_, basis)| *basis == "direct")
                .unwrap_or(&qualified[0])
                .0
                .clone();
            if let (Some(key), Some((card, opinions))) = (&key, assessed_bdu.get(&primary)) {
                if let Some(opinion) = opinions.get(key) {
                    item["primary_bdu"] = json!({"id":primary,"title":card.get("title"),"description":card.get("description"),
                        "solution":card.get("solution"),"version_criterion":string(&opinion.criteria,"version"),
                        "platform_criterion":string(&opinion.criteria,"platform")});
                }
            }
        }
        if let Some(key) = key {
            for (identifier, _) in qualified {
                represented.insert((identifier, key.0.clone(), key.1.clone(), key.2));
            }
        }
        item["applicability"] = finding_applicability(item);
    }
    let mut only = bdu_only(&assessed_bdu, &represented);
    let dispositions: BTreeMap<_, _> = review
        .iter()
        .map(|item| (string(item, "id"), string(item, "status")))
        .collect();
    for item in matches.iter_mut().chain(only.iter_mut()) {
        let aliases_to_check =
            if string(item, "source") == "bdu" && string(item, "id").starts_with("BDU:") {
                item.get("referenced_cves")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
            } else {
                vec![string(item, "id")]
            };
        if string(item, "scope") == "os"
            && !aliases_to_check.is_empty()
            && aliases_to_check
                .iter()
                .all(|code| dispositions.contains_key(code))
        {
            item["applicability"] = json!({"status":"insufficient","reason":"Источники расходятся по наблюдаемой сборке Windows. Требуется сверка с бюллетенем производителя."});
        }
    }
    review.extend(unresolved_bdu(&assessed_bdu, &represented));
    let (mut applications, processes) = coverage_and_processes(report, &matches, &available);
    for finding in only
        .iter()
        .filter(|item| string(item, "scope") == "application")
    {
        let key = product_version(string(finding, "version")).map(|version| {
            (
                bdu_product(string(finding, "product")),
                bdu_publisher(string(finding, "vendor")),
                version,
            )
        });
        if let Some(key) = key {
            if let Some(row) = applications.iter_mut().find(|row| {
                product_version(string(row, "version")).is_some_and(|version| {
                    (
                        bdu_product(string(row, "name")),
                        bdu_publisher(string(row, "vendor")),
                        version,
                    ) == key
                })
            }) {
                let mut ids = row
                    .get("bdu_ids")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<BTreeSet<_>>();
                ids.insert(string(finding, "id").into());
                row["bdu_ids"] = json!(ids);
                row["status"] = json!("matched");
            }
        }
    }
    let mut applicability_counts = BTreeMap::<String, u64>::new();
    for item in matches.iter().chain(only.iter()) {
        *applicability_counts
            .entry(
                item.pointer("/applicability/status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .into(),
            )
            .or_default() += 1;
    }
    for item in &review {
        *applicability_counts
            .entry(string(item, "status").into())
            .or_default() += 1;
    }
    let platform = windows_platform::from_report(report);
    let usable_revisions: Map<String, Value> = revisions
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(name, _)| !has_warning(report, &format!("windows_{name}_unavailable")))
        .map(|(name, revision)| (name.clone(), revision.clone()))
        .collect();
    let system_status = if usable_revisions.is_empty() {
        "catalog_unavailable"
    } else if platform.is_none() {
        "platform_unidentified"
    } else if platform
        .as_ref()
        .and_then(|platform| installed_version(report, platform))
        .is_some()
    {
        "explicit_rules_only"
    } else {
        "insufficient_version_evidence"
    };
    let system_note = match system_status {
        "catalog_unavailable" => "Редакции БДУ и CVE для проверки системы недоступны.",
        "platform_unidentified" => {
            "AuditLedger не связал сведения о Windows с профилем системной оценки."
        }
        "insufficient_version_evidence" => {
            "Для оценки системных уязвимостей по версиям не хватает точной ревизии Windows."
        }
        _ => {
            "Системные уязвимости проверены по явным условиям версии и платформы доступных правил."
        }
    };
    let record_ids: BTreeSet<_> = records
        .iter()
        .map(|record| string(record, "external_id"))
        .collect();
    let target_names = application_targets(report);
    let platform_exclusions: Vec<_> = WINDOWS_PLATFORM_EXCLUSIONS
        .iter()
        .filter(|(identifier, product, _, _)| {
            record_ids.contains(identifier) && target_names.contains_key(*product)
        })
        .map(|(identifier, product, reason, source)| {
            json!({
                "id":identifier, "product":product, "reason":reason, "source":source
            })
        })
        .collect();
    report["audit"]["catalogs"] = revisions.clone();
    report["audit"]["vulnerability_matches"] = json!(matches);
    report["audit"]["bdu_only"] = json!(only);
    report["audit"]["applicability_review"] = json!(review);
    report["audit"]["applicability_counts"] = json!(applicability_counts);
    report["audit"]["os_catalog_status"] = json!(system_status);
    report["audit"]["os_catalog_note"] = json!(system_note);
    report["audit"]["platform_exclusions"] = json!(platform_exclusions);
    report["audit"]["version_disagreements"] = json!(version_disagreements(report));
    report["audit"]["application_assessment"] = json!(applications);
    report["audit"]["process_assessment"] = json!(processes);
    report["audit"]["topology"] = topology.cloned().unwrap_or_else(|| json!({}));
    report["audit"]["catalog_status"] = json!(if revisions.get("cve").is_some()
        && !has_warning(report, "windows_cve_unavailable")
    {
        "evaluated"
    } else {
        "unavailable"
    });
    Ok(())
}

pub(crate) fn read_and_assess(
    db: &mut impl GenericClient,
    report: &mut Value,
    selected: Option<&Value>,
) -> Result<(), AuthError> {
    read_and_assess_with_topology(db, report, selected, None)
}

pub(crate) fn read_and_assess_with_topology(
    db: &mut impl GenericClient,
    report: &mut Value,
    selected: Option<&Value>,
    topology: Option<&Value>,
) -> Result<(), AuthError> {
    let names = catalog_names(report);
    let bdu_names = selected_bdu_names(report);
    let revisions = match catalog_savepoint(db, "audit_catalog_revisions", |db| {
        catalog_revisions(db, selected)
    })? {
        Some(revisions) => revisions,
        None => {
            warning(report, "windows_bdu_unavailable");
            warning(report, "windows_cve_unavailable");
            json!({})
        }
    };
    let cards = match catalog_savepoint(db, "audit_bdu_cards", |db| {
        bdu_cards(db, &revisions, &bdu_names)
    })? {
        Some(cards) => cards,
        None => {
            warning(report, "windows_bdu_unavailable");
            Vec::new()
        }
    };
    let records = match catalog_savepoint(db, "audit_cve_records", |db| {
        published_catalog(db, &revisions, &names)
    })? {
        Some(records) => records,
        None => {
            warning(report, "windows_cve_unavailable");
            Vec::new()
        }
    };
    assess(db, report, revisions, records, cards, topology)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Value {
        json!({"platform":"windows","host":"CONTROL-10","release":"10.0.19045","build":"19045","revision":4000,
            "architecture":"64-bit","role":"workstation","product_type":1,"os":"Microsoft Windows 10 Pro",
            "software":[{"name":"ExampleServer","version":"2.4.4","vendor":"Example Labs","kind":"application","evidence":[{"source":"registry","reference":"ExampleServer"}]}],
            "audit":{"sections":{"system_files":{"status":"unavailable"}}}})
    }

    #[test]
    fn matches_application_version_and_records_applicability() {
        let records = vec![json!({
            "external_id":"CVE-2099-0001",
            "containers":[{"origin":"cna", "data":{
                "affected":[{"vendor":"Example Labs", "product":"ExampleServer", "platforms":["windows"], "defaultStatus":"unaffected",
                    "versions":[{"version":"2.4.0", "lessThanOrEqual":"2.4.6", "versionType":"semver", "status":"affected"}]}]
            }}]
        })];
        let (matches, review, _) = evaluate_catalog(&report(), &records);
        assert!(review.is_empty());
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["applicability"]["status"], "confirmed");
        assert_eq!(matches[0]["assignment"]["basis"], "installed_package");
        let outside = json!({"version":"2.4.7","lessThan":"2.4.8","status":"affected"});
        assert!(
            application_range(
                &json!({"versions":[outside]}),
                [2, 4, 7, 0],
                "affected",
                &BTreeSet::new()
            )
            .is_some()
        );
    }

    #[test]
    fn evaluates_system_data_dll_for_the_special_dotnet_cve() {
        let mut report = report();
        report["audit"]["sections"]["system_files"] = json!({"value":{"files":[{
            "name":"System.Data.dll",
            "path":"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Data.dll",
            "version":"4.8.9037.0"
        }]}});
        let records = vec![json!({
            "external_id":"CVE-2022-41064",
            "containers":[{"origin":"cna","data":{"affected":[{
                "vendor":"Microsoft Corporation","product":"Microsoft .NET Framework 4.8",
                "platforms":["Windows 10 Version 22H2 for x64-based Systems"],"defaultStatus":"unaffected",
                "versions":[{"version":"4.8.9000.0","lessThan":"4.8.9100.0","status":"affected"}]
            }]}}]
        })];
        let (matches, _, _) = evaluate_catalog(&report, &records);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["product"], DOTNET_PRODUCT);
        assert_eq!(matches[0]["version"], "4.8.9037.0");
        assert_eq!(matches[0]["assignment"]["basis"], "system_file");
        assert_eq!(matches[0]["version_evidence"][0]["architecture"], "x64");
    }

    #[test]
    fn excludes_verified_macos_only_product_ranges_from_windows_evaluation() {
        let mut report = report();
        report["software"] = json!([{
            "name":"Microsoft OneNote","version":"16.0.1","vendor":"Microsoft Corporation",
            "kind":"application","evidence":[{"source":"registry","reference":"OneNote"}]
        }]);
        let records = vec![json!({
            "external_id":"CVE-2025-29822",
            "containers":[{"origin":"cna","data":{"affected":[{
                "vendor":"Microsoft Corporation","product":"Microsoft OneNote","platforms":["macOS"],
                "defaultStatus":"unaffected",
                "versions":[{"version":"16.0.0","lessThan":"16.0.2","status":"affected"}]
            }]}}]
        })];
        let (matches, _, available) = evaluate_catalog(&report, &records);
        assert!(matches.is_empty(), "{matches:?}");
        assert!(!available.contains(&("microsoft onenote".into(), "microsoft".into())));
    }

    #[test]
    fn rejects_invalid_lower_bdu_bound_instead_of_treating_it_as_zero() {
        assert_eq!(
            bdu_bounds(
                "от 99999999999.0 до 2.4.6 включительно",
                [2, 4, 4, 0],
                false
            ),
            Some(false),
        );
    }

    #[test]
    fn conflicting_windows_transitions_do_not_confirm_a_finding() {
        let platform = windows_platform::from_report(&report()).unwrap();
        let names = platform_names(&report(), &platform);
        let affected = json!({"vendor":"Microsoft Corporation","product":"Windows 10 Version 22H2","platforms":["x64"],
            "versions":[{"version":"10.0.19045.0","lessThanOrEqual":"10.0.19045.5000","status":"affected",
                "changes":[{"at":"10.0.19045.4000","status":"affected"},{"at":"10.0.19045.4000","status":"unaffected"}]}]});
        let rules = version_rules(
            windows_version_rows(&affected, &platform, &names),
            [10, 0, 19045, 4000],
        );
        assert_eq!(rules[0].0, "unknown");
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn catalog_read_timeouts_degrade_to_explicit_warnings() {
        fn run(table: &str, selected: Option<Value>) -> Value {
            let mut database = crate::db::connect_from_environment().unwrap();
            let mut blocker = crate::db::connect_from_environment().unwrap();
            let mut lock = blocker.transaction().unwrap();
            lock.batch_execute(&format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
                .unwrap();
            let mut transaction = database.transaction().unwrap();
            transaction
                .batch_execute("SET LOCAL lock_timeout = '20ms'")
                .unwrap();
            let mut report = report();
            report["warnings"] = json!([]);
            read_and_assess(&mut transaction, &mut report, selected.as_ref()).unwrap();
            lock.rollback().unwrap();
            transaction.rollback().unwrap();
            report
        }
        fn warnings(report: &Value) -> BTreeSet<String> {
            report["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        }

        let revisions =
            active_catalog_ids(&mut crate::db::connect_from_environment().unwrap()).unwrap();
        let both = run("catalog_sources", None);
        assert_eq!(
            warnings(&both),
            BTreeSet::from([
                "windows_bdu_unavailable".into(),
                "windows_cve_unavailable".into()
            ])
        );
        let bdu = run("catalog_records", Some(json!({"bdu":revisions["bdu"]})));
        assert_eq!(
            warnings(&bdu),
            BTreeSet::from(["windows_bdu_unavailable".into()])
        );
        let cve = run("catalog_records", Some(json!({"cve":revisions["cve"]})));
        assert_eq!(
            warnings(&cve),
            BTreeSet::from(["windows_cve_unavailable".into()])
        );
        assert_eq!(cve["audit"]["catalog_status"], "unavailable");

        let mut database = crate::db::connect_from_environment().unwrap();
        let mut transaction = database.transaction().unwrap();
        let mut report = report();
        assert!(
            read_and_assess(
                &mut transaction,
                &mut report,
                Some(&json!({"cve":"not-a-uuid"}))
            )
            .is_err()
        );
        transaction.rollback().unwrap();
    }
}

#[derive(Clone)]
struct Opinion {
    decision: &'static str,
    criteria: Value,
    item: Value,
}
type OpinionKey = (String, String, Version);
type AssessedBdu = BTreeMap<String, (Value, BTreeMap<OpinionKey, Opinion>)>;

fn valid_bdu(value: &str) -> bool {
    let Some(number) = value.strip_prefix("BDU:") else {
        return false;
    };
    let Some((year, number)) = number.split_once('-') else {
        return false;
    };
    year.len() == 4
        && !number.is_empty()
        && year
            .bytes()
            .chain(number.bytes())
            .all(|byte| byte.is_ascii_digit())
}

fn selected_bdu_names(report: &Value) -> BTreeSet<String> {
    let mut names = catalog_names(report);
    if let Some(platform) = windows_platform::from_report(report) {
        for name in platform_names(report, &platform) {
            names.insert(format!("microsoft {name}"));
        }
        if platform.product() == WINDOWS_PRODUCT {
            names.extend(
                [
                    "windows 10",
                    "microsoft windows 10",
                    "windows 10 22h2",
                    "microsoft windows 10 22h2",
                    "windows 10 version 22h2",
                    "windows 10 version 22h2 for x64-based systems",
                ]
                .into_iter()
                .map(str::to_owned),
            );
        }
    }
    names
}

fn bdu_cards(
    db: &mut impl GenericClient,
    revisions: &Value,
    names: &BTreeSet<String>,
) -> Result<Vec<Value>, AuthError> {
    let Some(revision) = revisions
        .get("bdu")
        .and_then(|row| row.get("id"))
        .and_then(Value::as_str)
    else {
        return Ok(Vec::new());
    };
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let names: Vec<_> = names.iter().cloned().collect();
    Ok(db.query(r#"SELECT external_id, normalized->>'title' AS title,
            jsonb_path_query_array(normalized, '$.fields[*] ? (@.name == "vulnerable_software").children[*]') AS products,
            normalized->'cve_ids' AS cve_ids,
            jsonb_path_query_first(normalized, '$.fields[*] ? (@.name == "description").text') AS description,
            jsonb_path_query_first(normalized, '$.fields[*] ? (@.name == "solution").text') AS solution,
            jsonb_path_query_first(normalized, '$.fields[*] ? (@.name == "severity").text') AS level
        FROM catalog_records WHERE revision_id = $1::text::uuid AND kind = 'vulnerability'
          AND catalog_bdu_products(normalized) && $2::text[] ORDER BY external_id"#,
        &[&revision, &names]).map_err(catalog_error)?.into_iter().map(|row|json!({
        "external_id":row.get::<_,String>(0),"title":row.get::<_,Option<String>>(1),"products":row.get::<_,Value>(2),
        "cve_ids":row.get::<_,Option<Value>>(3),"description":row.get::<_,Option<Value>>(4),
        "solution":row.get::<_,Option<Value>>(5),"level":row.get::<_,Option<Value>>(6)
    })).collect())
}

fn bdu_aliases(
    db: &mut impl GenericClient,
    revisions: &Value,
    ids: &BTreeSet<String>,
) -> Result<BTreeMap<String, Vec<String>>, AuthError> {
    let Some(revision) = revisions
        .get("bdu")
        .and_then(|row| row.get("id"))
        .and_then(Value::as_str)
    else {
        return Ok(BTreeMap::new());
    };
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let ids: Vec<_> = ids.iter().cloned().collect();
    let rows = db.query(r#"SELECT r.external_id, link.ref #>> '{}' AS ref
        FROM catalog_records r CROSS JOIN LATERAL jsonb_path_query(r.normalized,
            '$.fields[*] ? (@.name == "identifiers").children[*] ? (@.name == "identifier" && @.attributes.type == "CVE").text') link(ref)
        WHERE r.revision_id = $1::text::uuid AND link.ref #>> '{}' = ANY($2::text[])"#,&[&revision,&ids]).map_err(catalog_error)?;
    let mut result = BTreeMap::<String, Vec<String>>::new();
    for row in rows {
        result
            .entry(row.get::<_, String>(1))
            .or_default()
            .push(row.get::<_, String>(0));
    }
    Ok(result)
}

fn product_fields(card: &Value) -> Vec<((String, String), Value)> {
    let mut result = Vec::new();
    for entry in card
        .get("products")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let mut row = Map::new();
        for field in entry
            .get("children")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(name) = field.get("name").and_then(Value::as_str) {
                row.insert(
                    name.into(),
                    field.get("text").cloned().unwrap_or_else(|| json!("")),
                );
            }
        }
        let name = row.get("name").and_then(Value::as_str).unwrap_or("");
        let vendor = row.get("vendor").and_then(Value::as_str).unwrap_or("");
        if !name.is_empty() && !vendor.is_empty() {
            result.push((
                (bdu_product(name), bdu_publisher(vendor)),
                Value::Object(row),
            ));
        }
    }
    result
}

fn criterion_architectures(criteria: &Value) -> BTreeSet<String> {
    let empty = Vec::new();
    let variants = criteria
        .get("alternatives")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let variants: Vec<_> = if variants.is_empty() {
        vec![criteria]
    } else {
        variants.iter().collect()
    };
    let mut result = BTreeSet::new();
    for row in variants {
        let Some(architecture) = platform_architecture(string(row, "platform")) else {
            return BTreeSet::new();
        };
        result.insert(architecture.into());
    }
    result
}

fn usable_platform(
    value: &str,
    system: bool,
    architecture: &str,
    application_architectures: &BTreeSet<String>,
) -> Option<bool> {
    let value = value.trim().to_lowercase();
    if matches!(
        value.as_str(),
        "" | "-" | "не указана" | "windows" | "microsoft windows"
    ) {
        return Some(true);
    }
    if let Some(required) = platform_architecture(&value) {
        if !system {
            return (!application_architectures.is_empty())
                .then(|| application_architectures.contains(required));
        }
        return Some(platform_architecture(architecture) == Some(required));
    }
    if ["mac", "linux", "android", "ios"]
        .iter()
        .any(|token| value.contains(token))
    {
        return Some(false);
    }
    None
}

fn bdu_bounds(raw: &str, installed: Version, system: bool) -> Option<bool> {
    use std::sync::OnceLock;
    static UPPER: OnceLock<fancy_regex::Regex> = OnceLock::new();
    let upper = UPPER.get_or_init(||fancy_regex::Regex::new(r"(?:(?:от\s+([0-9]+(?:\.[0-9]+){1,3})\s+)?до\s+|<\s*)([0-9]+(?:\.[0-9]+){1,3})(?:\s+(включительно|не включая)|\s*\((не включая)\))?").unwrap());
    let raw = raw.trim().to_lowercase();
    if let Ok(Some(found)) = upper.captures(&raw) {
        if found.get(0).is_none_or(|found| found.as_str() != raw) {
            return None;
        }
        let lower = match found.get(1) {
            Some(value) => {
                let Some(parsed) = versions(value.as_str()) else {
                    return Some(false);
                };
                parsed
            }
            None => [0; 4],
        };
        let Some(parsed) = found.get(2).and_then(|value| versions(value.as_str())) else {
            return Some(false);
        };
        if system && parsed[..3] != installed[..3] {
            return Some(false);
        }
        let inclusive = found
            .get(3)
            .is_some_and(|value| value.as_str() == "включительно");
        return Some(
            lower <= installed && (installed < parsed || inclusive && installed == parsed),
        );
    }
    versions(&raw).map(|exact| exact == installed)
}

fn bdu_targets(report: &Value) -> Targets {
    let mut result = application_targets(report);
    let Some(platform) = windows_platform::from_report(report) else {
        return result;
    };
    let Some(version) = installed_version(report, &platform) else {
        return result;
    };
    let current = version_text(version);
    let subject = json!({"name":platform.product(),"version":current,"kind":"system",
        "evidence":[{"source":"windows_build","reference":platform.architecture}]});
    for name in platform_names(report, &platform) {
        result
            .entry(name.clone())
            .or_default()
            .insert(("microsoft".into(), version), subject.clone());
        result
            .entry(format!("microsoft {name}"))
            .or_default()
            .insert(("microsoft".into(), version), subject.clone());
    }
    if platform.product() == WINDOWS_PRODUCT && platform.architecture == "x64" {
        let sections = report
            .pointer("/audit/sections")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let files = windows_audit::section_value(&sections, "system_files")
            .and_then(|value| value.get("files"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut framework = BTreeMap::new();
        for item in files
            .iter()
            .filter(|item| string(item, "name").eq_ignore_ascii_case("system.data.dll"))
        {
            let raw = string(item, "version").split(' ').next().unwrap_or("");
            if let Some(found) = versions(raw) {
                framework.insert(
                    ("microsoft".into(), found),
                    json!({"name":DOTNET_PRODUCT,"version":raw,"kind":"system_file"}),
                );
            }
        }
        if !framework.is_empty() {
            result.insert(DOTNET_PRODUCT.to_lowercase(), framework);
        }
    }
    result
}

fn evaluate_bdu(report: &Value, records: &[Value]) -> AssessedBdu {
    let subjects = bdu_targets(report);
    let architecture = string(report, "architecture");
    let mut evaluated = AssessedBdu::new();
    for card in records {
        let identifier = string(card, "external_id");
        if !valid_bdu(identifier) {
            continue;
        }
        let mut opinions = BTreeMap::<OpinionKey, Opinion>::new();
        for ((name, vendor), criteria) in product_fields(card) {
            for ((candidate_vendor, version), installed) in
                subjects.get(&name).into_iter().flatten()
            {
                if &vendor != candidate_vendor {
                    continue;
                }
                let identifiers = card
                    .get("cve_ids")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                let installed = if matches!(name.as_str(), "7-zip" | "sqlite") {
                    let Some(installed) = component_evidence(installed, &identifiers) else {
                        continue;
                    };
                    installed
                } else {
                    installed.clone()
                };
                let kind = installed
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("application");
                let system = kind == "system";
                let platform = usable_platform(
                    string(&criteria, "platform"),
                    system,
                    architecture,
                    &application_architectures(&installed),
                );
                let version_match = bdu_bounds(string(&criteria, "version"), *version, system);
                let key = (
                    if system {
                        bdu_product(string(&installed, "name"))
                    } else {
                        name.clone()
                    },
                    vendor.clone(),
                    *version,
                );
                let prior = opinions.get(&key).cloned();
                if platform == Some(true) && version_match == Some(true) && kind != "system_file" {
                    let mut matched = criteria.clone();
                    if let Some(prior) = &prior {
                        if prior.decision == "direct" && criteria != prior.criteria {
                            let mut alternatives = prior
                                .criteria
                                .get("alternatives")
                                .and_then(Value::as_array)
                                .cloned()
                                .unwrap_or_else(|| vec![prior.criteria.clone()]);
                            if !alternatives.contains(&criteria) {
                                alternatives.push(criteria.clone())
                            }
                            matched = alternatives[0].clone();
                            matched["alternatives"] = json!(alternatives);
                        }
                    }
                    opinions.insert(
                        key,
                        Opinion {
                            decision: "direct",
                            criteria: matched,
                            item: installed,
                        },
                    );
                } else if platform == Some(false) || version_match == Some(false) {
                    if prior.is_none() {
                        opinions.insert(
                            key,
                            Opinion {
                                decision: "excluded",
                                criteria: criteria.clone(),
                                item: installed,
                            },
                        );
                    }
                } else if prior
                    .as_ref()
                    .is_none_or(|prior| prior.decision == "excluded")
                {
                    opinions.insert(
                        key,
                        Opinion {
                            decision: "correlation",
                            criteria: criteria.clone(),
                            item: installed,
                        },
                    );
                }
            }
        }
        evaluated.insert(identifier.into(), (card.clone(), opinions));
    }
    evaluated
}

fn qualify_bdu(
    references: &[String],
    item: &Value,
    assessed: &AssessedBdu,
) -> (Vec<(String, &'static str)>, Vec<String>) {
    let key = product_version(string(item, "version")).map(|version| {
        (
            bdu_product(string(item, "product")),
            bdu_publisher(string(item, "vendor")),
            version,
        )
    });
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    for identifier in references {
        let opinion = assessed
            .get(identifier)
            .and_then(|(_, opinions)| key.as_ref().and_then(|key| opinions.get(key)));
        let required = opinion
            .map(|opinion| criterion_architectures(&opinion.criteria))
            .unwrap_or_default();
        let architectures: BTreeSet<_> = item
            .pointer("/range/architectures")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let incompatible = !required.is_empty()
            && !architectures.is_empty()
            && required
                .iter()
                .any(|arch| !architectures.contains(arch.as_str()));
        if let Some(opinion) = opinion {
            if opinion.decision == "excluded" || incompatible {
                rejected.push(identifier.clone())
            } else {
                accepted.push((identifier.clone(), opinion.decision))
            }
        } else {
            rejected.push(identifier.clone())
        }
    }
    (accepted, rejected)
}

fn unresolved_bdu(
    assessed: &AssessedBdu,
    represented: &BTreeSet<(String, String, String, Version)>,
) -> Vec<Value> {
    let mut result = Vec::new();
    for (identifier, (_, opinions)) in assessed {
        for ((name, vendor, version), opinion) in opinions {
            if opinion.decision != "correlation"
                || represented.contains(&(
                    identifier.clone(),
                    name.clone(),
                    vendor.clone(),
                    *version,
                ))
            {
                continue;
            }
            result.push(json!({"id":identifier,"source":"bdu","product":string(&opinion.item,"name"),"version":string(&opinion.item,"version"),
                "vendor":vendor,"scope":if string(&opinion.item,"kind")=="system"{"os"}else{"application"},"status":"insufficient",
                "criteria":[opinion.criteria],"reason":"Критерии версии или платформы БДУ требуют уточнения."}));
        }
    }
    result
}

fn bdu_only(
    assessed: &AssessedBdu,
    represented: &BTreeSet<(String, String, String, Version)>,
) -> Vec<Value> {
    let mut result = Vec::new();
    for (identifier, (card, opinions)) in assessed {
        for ((name, vendor, version), opinion) in opinions {
            if opinion.decision != "direct"
                || represented.contains(&(
                    identifier.clone(),
                    name.clone(),
                    vendor.clone(),
                    *version,
                ))
            {
                continue;
            }
            let item = &opinion.item;
            let scope = if string(item, "kind") == "system" {
                "os"
            } else {
                "application"
            };
            let required = if scope == "application" {
                criterion_architectures(&opinion.criteria)
            } else {
                BTreeSet::new()
            };
            let mut version_range = json!({"from":string(&opinion.criteria,"version"),"until":string(&opinion.criteria,"version"),
                "inclusive":true,"raw":string(&opinion.criteria,"version")});
            let mut item = item.clone();
            if !required.is_empty() {
                version_range["architectures"] = json!(required);
                item["evidence"] = json!(
                    item.get("evidence")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter(|entry| evidence_architecture(entry)
                            .is_some_and(|arch| required.contains(arch)))
                        .cloned()
                        .collect::<Vec<_>>()
                );
            }
            if let Some(alternatives) = opinion
                .criteria
                .get("alternatives")
                .and_then(Value::as_array)
            {
                let variants: Vec<_> = alternatives
                    .iter()
                    .map(|alternative| {
                        let raw = string(alternative, "version");
                        let mut variant =
                            json!({"from":raw,"until":raw,"inclusive":true,"raw":raw});
                        if let Some(architecture) =
                            platform_architecture(string(alternative, "platform"))
                        {
                            variant["architectures"] = json!([architecture]);
                        }
                        variant
                    })
                    .collect();
                version_range["variants"] = json!(variants);
            }
            let evidence = item
                .get("evidence")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let file_only = string(&item, "kind") == "file"
                || !evidence.is_empty()
                    && evidence
                        .iter()
                        .all(|entry| string(entry, "source") == "files");
            let level = card
                .get("level")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_lowercase();
            let severity = [
                ("critical", "критический"),
                ("high", "высокий"),
                ("medium", "средний"),
                ("low", "низкий"),
            ]
            .into_iter()
            .find_map(|(key, label)| level.starts_with(label).then_some(key))
            .unwrap_or("info");
            let references = card
                .get("cve_ids")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|cve| valid_cve(cve))
                .collect::<Vec<_>>();
            let mut finding = json!({"id":identifier,"bdu_ids":[identifier],"referenced_cves":references,"source":"bdu",
                "bdu_basis":{identifier:"direct"},"product":string(&item,"name"),"scope":scope,"vendor":vendor,"version":string(&item,"version"),
                "title":card.get("title").and_then(Value::as_str).filter(|title|!title.is_empty()).unwrap_or(identifier),"severity":severity,"score":0,
                "description":card.get("description").and_then(Value::as_str).or_else(||card.get("title").and_then(Value::as_str)).unwrap_or(""),
                "range":version_range,"assignment":{"basis":if scope=="os"{"windows_build"}else if file_only{"observed_file"}else{"installed_package"},
                    "conditional":name=="sqlite"},"evidence":"Продукт, издатель, платформа и версия соответствуют критериям карточки БДУ.",
                "version_evidence":version_evidence(&item),
                "remediation":card.get("solution").and_then(Value::as_str).filter(|value|!value.is_empty()).unwrap_or("Примените меры из карточки БДУ и повторите проверку.")});
            finding["applicability"] = finding_applicability(&finding);
            result.push(finding);
        }
    }
    result
}
