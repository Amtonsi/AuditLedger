use crate::{auth::AuthError, canonical, file_inventory};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

const FORMAT: &str = "auditledger-windows-delta/1";
// Предел совпадает с file inventory и не допускает неограниченный рост manifest.
const MAX_FILES: usize = 32_768;

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn digest(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str).filter(|value| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    })
}

fn normalized_path(value: &str) -> Option<String> {
    file_inventory::local_path(value).then(|| value.replace('/', "\\").to_lowercase())
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Fingerprint {
    path: String,
    size: u64,
    mtime: String,
    sha256: String,
}

impl Fingerprint {
    fn parse(value: &Value, manifest: bool) -> Result<Self, AuthError> {
        let object = value
            .as_object()
            .ok_or_else(|| invalid("File fingerprint must be an object."))?;
        let path = object
            .get("path")
            .and_then(Value::as_str)
            .and_then(normalized_path)
            .ok_or_else(|| invalid("Invalid file path in fingerprint."))?;
        let size = object
            .get("size")
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid("Invalid file size in fingerprint."))?;
        let mtime_key = if manifest || object.contains_key("mtime") {
            "mtime"
        } else {
            "modified"
        };
        let mtime = object
            .get(mtime_key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty() && value.len() <= 64)
            .ok_or_else(|| invalid("Invalid file mtime in fingerprint."))?
            .to_owned();
        let sha256 = digest(object.get("sha256"))
            .ok_or_else(|| invalid("Invalid file content digest."))?
            .to_owned();
        Ok(Self {
            path,
            size,
            mtime,
            sha256,
        })
    }
}

fn collect_files(
    value: &Value,
    files: &mut BTreeMap<String, Fingerprint>,
) -> Result<(), AuthError> {
    match value {
        Value::Object(object) => {
            let has_fingerprint = object.contains_key("path")
                && object.contains_key("size")
                && object.contains_key("sha256")
                && (object.contains_key("modified") || object.contains_key("mtime"));
            if has_fingerprint {
                let fingerprint = Fingerprint::parse(value, false)?;
                if files.len() >= MAX_FILES && !files.contains_key(&fingerprint.path) {
                    return Err(invalid("Too many file fingerprints."));
                }
                if let Some(previous) = files.get(&fingerprint.path) {
                    if previous != &fingerprint {
                        return Err(invalid("Conflicting fingerprints for one file path."));
                    }
                } else {
                    files.insert(fingerprint.path.clone(), fingerprint);
                }
            }
            for child in object.values() {
                collect_files(child, files)?;
            }
        }
        Value::Array(rows) => {
            for row in rows {
                collect_files(row, files)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn snapshot_reference(value: &Value) -> Result<(String, String), AuthError> {
    let object = value
        .as_object()
        .filter(|object| object.len() == 2)
        .ok_or_else(|| invalid("Invalid snapshot reference."))?;
    let id = object
        .get("snapshot_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .ok_or_else(|| invalid("Invalid snapshot identifier."))?;
    let sha256 = digest(object.get("sha256")).ok_or_else(|| invalid("Invalid snapshot digest."))?;
    Ok((id.to_owned(), sha256.to_owned()))
}

fn merge_patch(target: &mut Value, patch: &Value) {
    let Some(patch_object) = patch.as_object() else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(Map::new());
    }
    let target = target.as_object_mut().expect("object target");
    for (key, value) in patch_object {
        if value.is_null() {
            target.remove(key);
        } else {
            merge_patch(target.entry(key.clone()).or_insert(Value::Null), value);
        }
    }
}

fn os_build(report: &Value) -> Result<String, AuthError> {
    let release = report
        .get("release")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid("Missing OS release."))?;
    let build = report
        .get("build")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid("Missing OS build."))?;
    let revision = report
        .get("revision")
        .map(|value| match value {
            Value::String(value) => Some(value.clone()),
            Value::Number(value) => Some(value.to_string()),
            _ => None,
        })
        .flatten()
        .unwrap_or_default();
    Ok(format!("{release}/{build}/{revision}"))
}

fn base_scope(base: &Value) -> Option<&str> {
    base.pointer("/fact_reuse/operation_scope")
        .and_then(Value::as_str)
        .or_else(|| base.pointer("/file_walk/scope").and_then(Value::as_str))
}

/// Восстанавливает полный нормализованный отчёт из дельты и аутентифицированного базового отчёта.
/// Неизменённые записи должны ссылаться именно на эту базу; новые и изменённые записи должны
/// присутствовать со своими новыми отпечатками в патче слияния и в восстановленном отчёте.
pub(crate) fn reconstruct(
    document: &Value,
    base: &Value,
    expected_scope: &str,
) -> Result<Value, AuthError> {
    let object = document
        .as_object()
        .filter(|object| object.len() == 7)
        .ok_or_else(|| invalid("Invalid delta document."))?;
    if document.get("format").and_then(Value::as_str) != Some(FORMAT) || expected_scope.is_empty() {
        return Err(invalid("Unsupported delta format or operation scope."));
    }
    let (snapshot_id, snapshot_sha256) = snapshot_reference(
        object
            .get("base")
            .ok_or_else(|| invalid("Missing base snapshot reference."))?,
    )?;
    if canonical::digest(base) != snapshot_sha256 {
        return Err(invalid("Base snapshot digest mismatch."));
    }
    if object.get("operation_scope").and_then(Value::as_str) != Some(expected_scope)
        || base_scope(base) != Some(expected_scope)
    {
        return Err(invalid("Operation scope mismatch."));
    }
    let platform = base
        .get("platform")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Missing base platform."))?;
    if object.get("platform").and_then(Value::as_str) != Some(platform)
        || object.get("os_build").and_then(Value::as_str) != Some(os_build(base)?.as_str())
    {
        return Err(invalid("Platform or OS build mismatch."));
    }

    let mut base_files = BTreeMap::new();
    collect_files(base, &mut base_files)?;
    let manifest = object
        .get("files")
        .and_then(Value::as_array)
        .filter(|files| files.len() <= MAX_FILES)
        .ok_or_else(|| invalid("Invalid delta file manifest."))?;
    let patch = object
        .get("patch")
        .filter(|patch| patch.is_object())
        .ok_or_else(|| invalid("Delta patch must be an object."))?;
    let mut patch_files = BTreeMap::new();
    collect_files(patch, &mut patch_files)?;
    let mut expected = BTreeMap::new();
    let mut reused = Vec::new();
    for row in manifest {
        let fingerprint = Fingerprint::parse(row, true)?;
        if expected
            .insert(fingerprint.path.clone(), fingerprint.clone())
            .is_some()
        {
            return Err(invalid("Duplicate file path in delta manifest."));
        }
        if let Some(reference) = row.get("reused_from") {
            if snapshot_reference(reference)? != (snapshot_id.clone(), snapshot_sha256.clone())
                || base_files.get(&fingerprint.path) != Some(&fingerprint)
            {
                return Err(invalid("Unchanged file does not match its snapshot."));
            }
            reused.push(json!({
                "path": fingerprint.path,
                "sha256": fingerprint.sha256,
                "snapshot_id": snapshot_id,
                "snapshot_sha256": snapshot_sha256,
            }));
        } else if patch_files.get(&fingerprint.path) != Some(&fingerprint) {
            return Err(invalid(
                "Manifest entry lacks a snapshot reference or exact patch evidence.",
            ));
        }
    }

    let mut report = base.clone();
    merge_patch(&mut report, patch);
    if report.get("platform") != object.get("platform")
        || os_build(&report)? != object.get("os_build").and_then(Value::as_str).unwrap_or("")
        || report.pointer("/file_walk/scope").and_then(Value::as_str) != Some(expected_scope)
    {
        return Err(invalid("Delta patch changes protected report fields."));
    }
    if !report.get("warnings").is_some_and(Value::is_array) {
        return Err(invalid("Report warnings must be an array."));
    }
    let mut actual = BTreeMap::new();
    collect_files(&report, &mut actual)?;
    if actual != expected {
        return Err(invalid(
            "New or changed file evidence is missing from the delta patch.",
        ));
    }
    report["fact_reuse"] = json!({
        "operation_scope": expected_scope,
        "base": {"snapshot_id": snapshot_id, "sha256": snapshot_sha256},
        "files": reused,
    });
    Ok(report)
}

pub(crate) fn external_reference(snapshot_id: &str, full_report: &Value) -> Value {
    json!({"snapshot_id": snapshot_id, "sha256": canonical::digest(full_report)})
}

pub(crate) fn flatten_continuation(
    incoming: &Value,
    previous_delta: &Value,
    previous_full: &Value,
    expected_scope: &str,
) -> Result<Value, AuthError> {
    if previous_delta.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err(invalid("Previous continuation is not a delta."));
    }
    // Проверяем текущую дельту и все её новые доказательства перед сжатием.
    let _ = reconstruct(incoming, previous_full, expected_scope)?;
    let mut flattened = previous_delta.clone();
    let base = previous_delta
        .get("base")
        .cloned()
        .ok_or_else(|| invalid("Missing original snapshot reference."))?;
    let (base_id, base_sha256) = snapshot_reference(&base)?;
    let mut patch = previous_delta
        .get("patch")
        .cloned()
        .filter(|patch| patch.is_object())
        .ok_or_else(|| invalid("Invalid previous continuation patch."))?;
    merge_patch(
        &mut patch,
        incoming
            .get("patch")
            .filter(|patch| patch.is_object())
            .ok_or_else(|| invalid("Invalid continuation patch."))?,
    );
    flattened["patch"] = patch;
    let mut files = incoming
        .get("files")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| invalid("Missing continuation file manifest."))?;
    let previous_files = previous_delta
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("Missing previous continuation file manifest."))?;
    for file in &mut files {
        if file.get("reused_from").is_some() {
            let path = file
                .get("path")
                .and_then(Value::as_str)
                .and_then(normalized_path)
                .ok_or_else(|| invalid("Invalid continuation file path."))?;
            let reused_original = previous_files.iter().any(|previous| {
                previous.get("reused_from").is_some()
                    && previous
                        .get("path")
                        .and_then(Value::as_str)
                        .and_then(normalized_path)
                        == Some(path.clone())
            });
            if reused_original {
                file["reused_from"] = json!({"snapshot_id": base_id, "sha256": base_sha256});
            } else if let Some(object) = file.as_object_mut() {
                // Файл, изменённый более ранней дельтой, не является доказательством из исходного снимка.
                object.remove("reused_from");
            }
        }
    }
    flattened["files"] = Value::Array(files);
    Ok(flattened)
}

pub(crate) fn is_delta(value: &Value) -> bool {
    value.get("format").and_then(Value::as_str) == Some(FORMAT)
}

/// Открывает либо полный ожидающий обработки отчёт старого формата, либо компактную дельту, сохранённую для управляемого снимка.
pub(crate) fn open_stored(
    db: &mut impl postgres::GenericClient,
    project: &str,
    operation: &str,
    asset: &str,
    stored: &Value,
    stored_digest: &str,
) -> Result<Value, AuthError> {
    let document = crate::snapshot_storage::open(stored, project, operation, asset, stored_digest)?;
    if !is_delta(&document) {
        return Ok(document);
    }
    let (snapshot, sha256) = snapshot_reference(
        document
            .get("base")
            .ok_or_else(|| invalid("Missing stored delta base."))?,
    )?;
    let saved = db
        .query_opt(
            "SELECT operation_id::text, report, sha256 FROM managed_inventory_snapshots
             WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND asset = $3::text::inet
               AND platform = 'windows' AND origin_snapshot_id IS NULL",
            &[&project, &snapshot, &asset],
        )?
        .ok_or_else(|| invalid("Stored delta base snapshot was not found."))?;
    if saved.get::<_, String>(2) != sha256 {
        return Err(invalid("Stored delta base digest mismatch."));
    }
    let original_operation = saved.get::<_, String>(0);
    let base = crate::snapshot_storage::open(
        &saved.get::<_, Value>(1),
        project,
        &original_operation,
        asset,
        &sha256,
    )?;
    let scope = document
        .get("operation_scope")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Stored delta has no operation scope."))?;
    reconstruct(&document, &base, scope)
}

// Тесты восстановления дельт на основе снимков.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn file(path: &str, hash: char) -> Value {
        json!({
            "path": path,
            "size": 42,
            "modified": "2026-12-01T00:00:00Z",
            "sha256": hash.to_string().repeat(64),
            "version": "1.2.3.4",
            "evidence": {"collector": "test", "content": hash.to_string()}
        })
    }

    fn base() -> Value {
        json!({
            "platform": "windows",
            "release": "10.0.19045",
            "build": "19045",
            "revision": 4000,
            "host": "NODE",
            "facts_captured_at": "2026-12-01T00:00:00Z",
            "audit": {"sections": {
                "password_policy": {"status": "collected", "value": {"minimum": 12}},
                "system_files": {"status": "collected", "value": {"files": [file(r"C:\Apps\a.exe", 'a')]}}
            }},
            "software": [{"kind": "file", "name": "A", "evidence": [{"reference": r"C:\Apps\a.exe", "product_version": "1.2.3.4"}]}],
            "warnings": [],
            "file_walk": {"scope": "scope-a", "cursor": null, "passes": 1}
        })
    }

    fn reference(id: &str, digest: &str) -> Value {
        json!({"snapshot_id": id, "sha256": digest})
    }

    fn manifest(path: &str, hash: char, reused: Option<Value>) -> Value {
        let mut value = json!({
            "path": path,
            "size": 42,
            "mtime": "2026-12-01T00:00:00Z",
            "sha256": hash.to_string().repeat(64)
        });
        if let Some(reused) = reused {
            value["reused_from"] = reused;
        }
        value
    }

    fn delta(_base: &Value, id: &str, digest: &str, files: Vec<Value>, patch: Value) -> Value {
        json!({
            "format": "auditledger-windows-delta/1",
            "base": reference(id, digest),
            "operation_scope": "scope-a",
            "platform": "windows",
            "os_build": "10.0.19045/19045/4000",
            "files": files,
            "patch": patch
        })
    }

    #[test]
    fn unchanged_file_reuses_prior_snapshot_without_losing_evidence() {
        let base = base();
        let digest = crate::canonical::digest(&base);
        let document = delta(
            &base,
            "snapshot-1",
            &digest,
            vec![manifest(
                r"C:\Apps\a.exe",
                'a',
                Some(reference("snapshot-1", &digest)),
            )],
            json!({"facts_captured_at": "2026-12-02T00:00:00Z"}),
        );
        let report = super::reconstruct(&document, &base, "scope-a").unwrap();
        assert_eq!(
            report["audit"]["sections"]["system_files"]["value"]["files"][0],
            file(r"C:\Apps\a.exe", 'a')
        );
        assert_eq!(
            report["audit"]["sections"]["password_policy"]["value"]["minimum"],
            12
        );
        assert_eq!(report["software"], base["software"]);
        assert_eq!(
            report["fact_reuse"]["files"][0]["snapshot_id"],
            "snapshot-1"
        );
        assert_eq!(report["fact_reuse"]["files"][0]["snapshot_sha256"], digest);
    }

    #[test]
    fn changed_content_requires_new_evidence_and_invalidates_reuse() {
        let base = base();
        let digest = crate::canonical::digest(&base);
        let files = vec![manifest(r"C:\Apps\a.exe", 'b', None)];
        let document = delta(&base, "snapshot-1", &digest, files.clone(), json!({}));
        assert!(super::reconstruct(&document, &base, "scope-a").is_err());

        let document = delta(
            &base,
            "snapshot-1",
            &digest,
            files,
            json!({"audit": {"sections": {"system_files": {"value": {"files": [file(r"C:\Apps\a.exe", 'b')]}}}}}),
        );
        let report = super::reconstruct(&document, &base, "scope-a").unwrap();
        assert_eq!(
            report["audit"]["sections"]["system_files"]["value"]["files"][0]["sha256"],
            "b".repeat(64)
        );
        assert_eq!(report["fact_reuse"]["files"].as_array().unwrap().len(), 0);
        assert_eq!(
            report["audit"]["sections"]["password_policy"]["value"]["minimum"],
            12
        );
    }

    #[test]
    fn new_file_cannot_be_omitted_from_delta_patch() {
        let base = base();
        let digest = crate::canonical::digest(&base);
        let new_path = r"C:\Apps\new.exe";
        let files = vec![
            manifest(
                r"C:\Apps\a.exe",
                'a',
                Some(reference("snapshot-1", &digest)),
            ),
            manifest(new_path, 'c', None),
        ];
        let document = delta(&base, "snapshot-1", &digest, files.clone(), json!({}));
        assert!(super::reconstruct(&document, &base, "scope-a").is_err());

        let document = delta(
            &base,
            "snapshot-1",
            &digest,
            files,
            json!({"audit": {"sections": {"system_files": {"value": {"files": [file(r"C:\Apps\a.exe", 'a'), file(new_path, 'c')]}}}}}),
        );
        let report = super::reconstruct(&document, &base, "scope-a").unwrap();
        assert_eq!(
            report["audit"]["sections"]["system_files"]["value"]["files"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn operation_scope_platform_and_os_build_are_not_mixed() {
        let base = base();
        let digest = crate::canonical::digest(&base);
        let files = vec![manifest(
            r"C:\Apps\a.exe",
            'a',
            Some(reference("snapshot-1", &digest)),
        )];
        let document = delta(&base, "snapshot-1", &digest, files.clone(), json!({}));
        assert!(super::reconstruct(&document, &base, "scope-b").is_err());

        let mut other_build = document.clone();
        other_build["os_build"] = json!("10.0.22631/22631/4000");
        assert!(super::reconstruct(&other_build, &base, "scope-a").is_err());

        let mut other_platform = document;
        other_platform["platform"] = json!("linux");
        assert!(super::reconstruct(&other_platform, &base, "scope-a").is_err());
    }

    #[test]
    fn continuation_delta_reconstructs_a_complete_report() {
        let base = base();
        let digest = crate::canonical::digest(&base);
        let cursor = json!({"version": 1, "stamp": "c".repeat(64), "root": 0, "frames": [{"path": r"C:\", "after": ""}]});
        let document = delta(
            &base,
            "snapshot-1",
            &digest,
            vec![manifest(
                r"C:\Apps\a.exe",
                'a',
                Some(reference("snapshot-1", &digest)),
            )],
            json!({"facts_captured_at": "2026-12-02T00:00:00Z", "file_walk": {"scope": "scope-a", "cursor": cursor, "passes": 2}}),
        );
        let pending = super::reconstruct(&document, &base, "scope-a").unwrap();
        assert_eq!(pending["file_walk"]["passes"], 2);
        assert_eq!(pending["software"], base["software"]);

        let pending_digest = crate::canonical::digest(&pending);
        let final_delta = delta(
            &pending,
            "snapshot-1",
            &pending_digest,
            vec![manifest(
                r"C:\Apps\a.exe",
                'a',
                Some(reference("snapshot-1", &pending_digest)),
            )],
            json!({"facts_captured_at": "2026-12-02T00:05:00Z", "file_walk": {"scope": "scope-a", "cursor": null, "passes": 3}}),
        );
        let report = super::reconstruct(&final_delta, &pending, "scope-a").unwrap();
        assert_eq!(report["file_walk"]["cursor"], Value::Null);
        assert_eq!(report["file_walk"]["passes"], 3);
        assert_eq!(report["audit"], base["audit"]);
        assert_eq!(report["software"], base["software"]);
        assert_eq!(
            report["fact_reuse"]["files"][0]["snapshot_id"],
            "snapshot-1"
        );
    }

    #[test]
    fn continuation_storage_flattens_delta_against_original_snapshot() {
        let base = base();
        let base_digest = crate::canonical::digest(&base);
        let first = delta(
            &base,
            "snapshot-1",
            &base_digest,
            vec![manifest(
                r"C:\Apps\a.exe",
                'a',
                Some(reference("snapshot-1", &base_digest)),
            )],
            json!({"facts_captured_at": "2026-12-02T00:00:00Z", "file_walk": {"scope": "scope-a", "cursor": {"next": 1}, "passes": 2}}),
        );
        let pending = super::reconstruct(&first, &base, "scope-a").unwrap();
        let pending_digest = crate::canonical::digest(&pending);
        let second = delta(
            &pending,
            "snapshot-1",
            &pending_digest,
            vec![manifest(
                r"C:\Apps\a.exe",
                'a',
                Some(reference("snapshot-1", &pending_digest)),
            )],
            json!({"facts_captured_at": "2026-12-02T00:05:00Z", "file_walk": {"scope": "scope-a", "cursor": null, "passes": 3}}),
        );
        let flattened = super::flatten_continuation(&second, &first, &pending, "scope-a").unwrap();
        assert_eq!(flattened["base"]["sha256"], base_digest);
        assert_eq!(
            flattened["patch"]["facts_captured_at"],
            "2026-12-02T00:05:00Z"
        );
        assert_eq!(flattened["patch"]["file_walk"]["passes"], 3);
        let report = super::reconstruct(&flattened, &base, "scope-a").unwrap();
        assert_eq!(report["file_walk"]["cursor"], Value::Null);
        assert_eq!(report["audit"], base["audit"]);
        assert_eq!(report["software"], base["software"]);
        assert!(
            serde_json::to_vec(&flattened).unwrap().len()
                < serde_json::to_vec(&report).unwrap().len()
        );
    }

    #[test]
    fn continuation_keeps_changed_file_evidence_in_accumulated_patch() {
        let base = base();
        let base_digest = crate::canonical::digest(&base);
        let first = delta(
            &base,
            "snapshot-1",
            &base_digest,
            vec![manifest(r"C:\Apps\a.exe", 'b', None)],
            json!({"audit": {"sections": {"system_files": {"value": {"files": [file(r"C:\Apps\a.exe", 'b')]}}}}}),
        );
        let pending = super::reconstruct(&first, &base, "scope-a").unwrap();
        let pending_digest = crate::canonical::digest(&pending);
        let second = delta(
            &pending,
            "snapshot-1",
            &pending_digest,
            vec![manifest(
                r"C:\Apps\a.exe",
                'b',
                Some(reference("snapshot-1", &pending_digest)),
            )],
            json!({"file_walk": {"scope": "scope-a", "cursor": null, "passes": 2}}),
        );
        let flattened = super::flatten_continuation(&second, &first, &pending, "scope-a").unwrap();
        assert!(flattened["files"][0].get("reused_from").is_none());
        let report = super::reconstruct(&flattened, &base, "scope-a").unwrap();
        assert_eq!(
            report["audit"]["sections"]["system_files"]["value"]["files"][0]["sha256"],
            "b".repeat(64)
        );
        assert_eq!(report["file_walk"]["passes"], 2);
    }

    #[test]
    fn continuation_reference_uses_full_report_digest_not_stored_delta_digest() {
        let base = base();
        let base_digest = crate::canonical::digest(&base);
        let first = delta(
            &base,
            "snapshot-1",
            &base_digest,
            vec![manifest(
                r"C:\Apps\a.exe",
                'a',
                Some(reference("snapshot-1", &base_digest)),
            )],
            json!({"facts_captured_at": "2026-12-02T00:00:00Z"}),
        );
        let pending = super::reconstruct(&first, &base, "scope-a").unwrap();
        let stored_digest = crate::canonical::digest(&first);
        let full_digest = crate::canonical::digest(&pending);
        assert_ne!(stored_digest, full_digest);
        let advertised = super::external_reference("snapshot-1", &pending);
        assert_eq!(advertised["sha256"], full_digest);
        assert_ne!(advertised["sha256"], stored_digest);
    }

    #[test]
    fn duplicate_paths_and_digest_mismatch_are_rejected() {
        let base = base();
        let digest = crate::canonical::digest(&base);
        let reused = Some(reference("snapshot-1", &digest));
        let document = delta(
            &base,
            "snapshot-1",
            &digest,
            vec![
                manifest(r"C:\Apps\a.exe", 'a', reused.clone()),
                manifest(r"c:\\apps\A.EXE", 'a', reused),
            ],
            json!({}),
        );
        assert!(super::reconstruct(&document, &base, "scope-a").is_err());

        let document = delta(
            &base,
            "snapshot-1",
            &"0".repeat(64),
            vec![manifest(
                r"C:\Apps\a.exe",
                'a',
                Some(reference("snapshot-1", &"0".repeat(64))),
            )],
            json!({}),
        );
        assert!(super::reconstruct(&document, &base, "scope-a").is_err());
    }

    #[test]
    fn patch_cannot_change_platform_release_build_or_revision() {
        let base = base();
        let digest = crate::canonical::digest(&base);
        for (field, value) in [
            ("platform", json!("linux")),
            ("release", json!("10.0.22631")),
            ("build", json!("22631")),
            ("revision", json!(4001)),
        ] {
            let document = delta(
                &base,
                "snapshot-1",
                &digest,
                vec![manifest(
                    r"C:\Apps\a.exe",
                    'a',
                    Some(reference("snapshot-1", &digest)),
                )],
                json!({field: value}),
            );
            assert!(
                super::reconstruct(&document, &base, "scope-a").is_err(),
                "protected field {field} changed"
            );
        }
    }

    #[test]
    fn patch_cannot_change_file_walk_operation_scope() {
        let base = base();
        let digest = crate::canonical::digest(&base);
        let document = delta(
            &base,
            "snapshot-1",
            &digest,
            vec![manifest(
                r"C:\Apps\a.exe",
                'a',
                Some(reference("snapshot-1", &digest)),
            )],
            json!({"file_walk": {"scope": "scope-b"}}),
        );
        assert!(super::reconstruct(&document, &base, "scope-a").is_err());
    }

    #[test]
    fn unchanged_fingerprint_requires_reference_or_exact_patch_evidence() {
        let base = base();
        let digest = crate::canonical::digest(&base);
        let unproven = delta(
            &base,
            "snapshot-1",
            &digest,
            vec![manifest(r"C:\Apps\a.exe", 'a', None)],
            json!({}),
        );
        assert!(super::reconstruct(&unproven, &base, "scope-a").is_err());

        let changed = delta(
            &base,
            "snapshot-1",
            &digest,
            vec![manifest(r"C:\Apps\a.exe", 'b', None)],
            json!({"audit": {"sections": {"system_files": {"value": {"files": [file(r"C:\Apps\a.exe", 'b')]}}}}}),
        );
        let report = super::reconstruct(&changed, &base, "scope-a").unwrap();
        assert_eq!(
            report["audit"]["sections"]["system_files"]["value"]["files"][0]["sha256"],
            "b".repeat(64)
        );
    }

    #[test]
    fn delta_rejects_non_array_warnings_without_panicking() {
        let base = base();
        let digest = crate::canonical::digest(&base);
        let document = delta(
            &base,
            "snapshot-1",
            &digest,
            vec![manifest(
                r"C:\Apps\a.exe",
                'a',
                Some(reference("snapshot-1", &digest)),
            )],
            json!({"warnings": null}),
        );
        let outcome = std::panic::catch_unwind(|| super::reconstruct(&document, &base, "scope-a"));
        assert!(outcome.is_ok(), "delta validation must not panic");
        assert!(outcome.unwrap().is_err(), "warnings=null must be rejected");
    }

    #[test]
    fn incomplete_or_noncanonical_fingerprints_are_not_reusable() {
        let base = base();
        let digest = crate::canonical::digest(&base);
        for mutate in ["size", "mtime", "sha256"] {
            let mut item = manifest(
                r"C:\Apps\a.exe",
                'a',
                Some(reference("snapshot-1", &digest)),
            );
            item[mutate] = Value::Null;
            let document = delta(&base, "snapshot-1", &digest, vec![item], json!({}));
            assert!(
                super::reconstruct(&document, &base, "scope-a").is_err(),
                "{mutate}"
            );
        }
        let document = delta(
            &base,
            "snapshot-1",
            &digest,
            vec![manifest(
                r"C:\Apps\a.exe",
                'A',
                Some(reference("snapshot-1", &digest)),
            )],
            json!({}),
        );
        assert!(super::reconstruct(&document, &base, "scope-a").is_err());
    }

    #[test]
    fn delta_reuses_more_than_legacy_file_limit_with_complete_evidence() {
        const TOTAL: usize = 12_001;
        let mut base = base();
        base["audit"]["sections"]["system_files"]["value"]["files"] = (0..TOTAL)
            .map(|index| file(&format!(r"C:\Apps\{index:05}.exe"), 'a'))
            .collect::<Vec<_>>()
            .into();
        let digest = crate::canonical::digest(&base);
        let manifest = (0..TOTAL)
            .map(|index| {
                manifest(
                    &format!(r"C:\Apps\{index:05}.exe"),
                    'a',
                    Some(reference("snapshot-1", &digest)),
                )
            })
            .collect::<Vec<_>>();
        let document = delta(&base, "snapshot-1", &digest, manifest, json!({}));
        let outcome = super::reconstruct(&document, &base, "scope-a");
        assert!(outcome.is_ok(), "large delta rejected: {outcome:?}");
        let report = outcome.unwrap();
        let retained = report["audit"]["sections"]["system_files"]["value"]["files"]
            .as_array()
            .unwrap();
        assert_eq!(retained.len(), TOTAL);
        let unique = retained
            .iter()
            .map(|row| row["path"].as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), TOTAL);
        let reused = report["fact_reuse"]["files"].as_array().unwrap();
        assert_eq!(reused.len(), TOTAL);
        assert!(reused.iter().all(|row| {
            row["sha256"] == "a".repeat(64)
                && row["snapshot_id"] == "snapshot-1"
                && row["snapshot_sha256"] == digest
        }));
    }

    #[test]
    fn delta_file_fingerprint_cap_remains_fail_closed() {
        let mut base = base();
        base["audit"]["sections"]["system_files"]["value"]["files"] = (0..32_769)
            .map(|index| file(&format!(r"C:\Apps\{index:05}.exe"), 'a'))
            .collect::<Vec<_>>()
            .into();
        let mut files = std::collections::BTreeMap::new();
        let outcome = super::collect_files(&base, &mut files);
        assert!(outcome.is_err(), "overflow must be rejected");
        assert_eq!(files.len(), 32_768);
    }
}
