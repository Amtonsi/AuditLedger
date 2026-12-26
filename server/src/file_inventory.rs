use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

// Единый конечный предел оставляет запас выше 19 240 agent-side path records.
const MAX_FILE_EVIDENCE: usize = 32_768;

fn local_name(value: &str) -> bool {
    let count = value.encode_utf16().count();
    if count == 0
        || count > 255
        || value.ends_with([' ', '.'])
        || value
            .chars()
            .any(|ch| ch.is_control() || "\\/:*?\"<>|".contains(ch))
    {
        return false;
    }
    let upper = value.to_uppercase();
    let stem = upper.split('.').next().unwrap_or("");
    !matches!(
        stem,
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
            | "COM¹"
            | "COM²"
            | "COM³"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT¹"
            | "LPT²"
            | "LPT³"
    )
}

pub(crate) fn local_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    value.encode_utf16().count() <= 384
        && bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && (value.len() == 3 || value[3..].split('\\').all(local_name))
}

fn dirname(path: &str) -> &str {
    if path.len() == 3 {
        return path;
    }
    match path.rfind('\\') {
        Some(2) => &path[..3],
        Some(index) => &path[..index],
        None => "",
    }
}
fn basename(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or("")
}
fn normcase(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}
fn hex64(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str).filter(|value| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    })
}

pub(crate) fn validated_cursor(value: &Value) -> Option<Value> {
    let cursor = value.as_object()?;
    if cursor.len() != 4
        || cursor.get("version").and_then(Value::as_u64) != Some(1)
        || hex64(cursor.get("stamp")).is_none()
        || cursor
            .get("root")
            .and_then(Value::as_u64)
            .is_none_or(|root| root >= 26)
    {
        return None;
    }
    let frames = cursor.get("frames")?.as_array()?;
    if frames.is_empty() || frames.len() > 128 {
        return None;
    }
    let mut parent: Option<&Value> = None;
    for frame in frames {
        let Some(frame_object) = frame.as_object() else {
            return None;
        };
        if frame_object.len() != 2 {
            return None;
        }
        let path = frame_object.get("path")?.as_str()?;
        let after = frame_object.get("after")?.as_str()?;
        if !local_path(path) || (!after.is_empty() && !local_name(after)) {
            return None;
        }
        if let Some(parent) = parent {
            if dirname(path) != parent.get("path")?.as_str()?
                || basename(path) != parent.get("after")?.as_str()?
            {
                return None;
            }
        } else if path.len() != 3 {
            return None;
        }
        parent = Some(frame);
    }
    Some(value.clone())
}

fn identity(row: &Value) -> (String, String, String) {
    (
        row.get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase(),
        row.get("version")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase(),
        row.get("vendor")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase(),
    )
}

fn keep_previous_files(report: &mut Value, previous: &Value, started_at: &str) -> bool {
    // Only the new pass supersedes a path. Distinct observations at an
    // untouched path must survive together, even across multiple passes.
    let mut current_paths = BTreeSet::new();
    let mut carried = BTreeSet::new();
    let mut count = 0;
    let mut rows = BTreeMap::new();
    for (index, row) in report["software"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .filter(|(_, row)| row["kind"] == "file")
    {
        rows.insert(identity(row), index);
        for item in row["evidence"].as_array().into_iter().flatten() {
            count += 1;
            if let Some(path) = item["reference"].as_str() {
                current_paths.insert(normcase(path));
            }
        }
    }
    for old in previous
        .get("software")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|row| row["kind"] == "file")
    {
        let key = identity(old);
        // Create a new row only after at least one observation survives.
        let (index, mut pending_key) = match rows.get(&key).copied() {
            Some(index) => (index, None),
            None => (report["software"].as_array().map_or(0, Vec::len), Some(key)),
        };
        for item in old
            .get("evidence")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(path) = item
                .get("reference")
                .and_then(Value::as_str)
                .filter(|path| local_path(path))
            else {
                continue;
            };
            let path = normcase(path);
            if current_paths.contains(&path) {
                continue;
            }
            let mut detail = item.clone();
            let fields = detail.as_object_mut().expect("file evidence with reference");
            for field in ["reference", "observed_at", "previous_pass"] {
                fields.remove(field);
            }
            if !carried.insert((index, path, crate::canonical::encode(&detail))) {
                continue;
            }
            if count >= MAX_FILE_EVIDENCE {
                return true;
            }
            if let Some(key) = pending_key.take() {
                let mut target = old.clone();
                target["evidence"] = json!([]);
                report["software"]
                    .as_array_mut()
                    .expect("software list")
                    .push(target);
                rows.insert(key, index);
            }
            let mut item = item.clone();
            if item
                .get("observed_at")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
            {
                item["observed_at"] = json!(started_at);
            }
            item["previous_pass"] = json!(true);
            report["software"][index]["evidence"]
                .as_array_mut()
                .expect("evidence list")
                .push(item);
            count += 1;
        }
    }
    false
}

fn count(value: Option<&Value>) -> Option<u64> {
    value
        .and_then(Value::as_u64)
        .filter(|value| *value <= i64::MAX as u64)
}

fn merge_failures(files: &mut Value, old: &Value) {
    let previous = old
        .get("failures")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let current = files
        .get("failures")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut overflow = 0_usize;
    if old.get("failures").is_some() || files.get("failures").is_some() {
        let mut retained = previous;
        retained.extend(current);
        overflow = retained.len().saturating_sub(4096);
        retained.truncate(4096);
        files["failures"] = Value::Array(retained);
    }
    let previous = count(old.get("failures_dropped"));
    let current = count(files.get("failures_dropped"));
    if previous.is_some() || current.is_some() || overflow > 0 {
        files["failures_dropped"] = json!(
            previous
                .unwrap_or(0)
                .saturating_add(current.unwrap_or(0))
                .saturating_add(overflow as u64)
                .min(i64::MAX as u64)
        );
    }
}

fn merge_progress_metrics(
    files: &mut Value,
    progress: &serde_json::Map<String, Value>,
    old: &Value,
) {
    for field in [
        "directory_batches",
        "directory_entries_scanned",
        "elapsed_ms",
    ] {
        let current = count(progress.get(field));
        let previous = count(old.get(field));
        if current.is_some() || previous.is_some() {
            files[field] = json!(
                current
                    .unwrap_or(0)
                    .saturating_add(previous.unwrap_or(0))
                    .min(i64::MAX as u64)
            );
        }
    }
    for (field, limit) in [
        ("effective_directory_entries", Some("directory_entries")),
        ("effective_records", Some("records")),
        ("pass_in_run", None),
    ] {
        let mut current = count(progress.get(field));
        if current.is_none() {
            if let Some(limit) = limit {
                current = count(
                    progress
                        .get("limits")
                        .and_then(Value::as_object)
                        .and_then(|limits| limits.get(limit)),
                );
            }
        }
        if let Some(value) = current.or_else(|| count(old.get(field))) {
            files[field] = json!(value);
        }
    }
    let old_reasons = old.get("stop_reasons").and_then(Value::as_object);
    let mut reasons = serde_json::Map::new();
    for reason in [
        "complete",
        "deadline",
        "directory_batch",
        "record_count",
        "record_bytes",
    ] {
        if let Some(value) = old_reasons
            .and_then(|rows| rows.get(reason))
            .and_then(Value::as_u64)
            .filter(|value| *value > 0 && *value <= i64::MAX as u64)
        {
            reasons.insert(reason.into(), json!(value));
        }
    }
    if let Some(reason) = progress
        .get("stop_reason")
        .and_then(Value::as_str)
        .filter(|reason| {
            matches!(
                *reason,
                "complete" | "deadline" | "directory_batch" | "record_count" | "record_bytes"
            )
        })
    {
        let value = reasons
            .get(reason)
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .saturating_add(1)
            .min(i64::MAX as u64);
        reasons.insert(reason.into(), json!(value));
        files["stop_reason"] = json!(reason);
    } else if let Some(reason) = old
        .get("stop_reason")
        .and_then(Value::as_str)
        .filter(|reason| {
            matches!(
                *reason,
                "complete" | "deadline" | "directory_batch" | "record_count" | "record_bytes"
            )
        })
    {
        files["stop_reason"] = json!(reason);
    }
    if !reasons.is_empty() || old_reasons.is_some() {
        files["stop_reasons"] = Value::Object(reasons);
    }
}

pub(crate) fn apply_pass(
    report: &mut Value,
    progress: &Value,
    previous: Option<&Value>,
    scope: &str,
    timestamp: &str,
) {
    if report
        .pointer("/software_coverage/files/all_local_disks")
        .and_then(Value::as_bool)
        != Some(true)
    {
        return;
    }
    let Some(progress) = progress.as_object() else {
        return;
    };
    let Some(stamp) = hex64(progress.get("stamp")).map(str::to_owned) else {
        return;
    };
    let checkpoint = progress.get("next");
    let mut cursor = checkpoint
        .and_then(validated_cursor)
        .filter(|cursor| cursor["stamp"].as_str() == Some(&stamp));
    if checkpoint.is_some() && !checkpoint.is_some_and(Value::is_null) && cursor.is_none() {
        report["software_coverage"]["files"]["status"] = json!("partial");
        report["software_coverage"]["files"]["limited"] = json!(true);
    }
    let empty = json!({});
    let prior = previous
        .and_then(|report| report.get("file_walk"))
        .unwrap_or(&empty);
    let resumed = progress.get("resumed").and_then(Value::as_bool) == Some(true)
        && prior.get("scope").and_then(Value::as_str) == Some(scope)
        && prior.get("cursor").and_then(validated_cursor).is_some()
        && prior.pointer("/cursor/stamp").and_then(Value::as_str) == Some(&stamp);
    if progress.get("resumed").and_then(Value::as_bool) == Some(true) && !resumed {
        report["software_coverage"]["files"]["status"] = json!("partial");
        report["software_coverage"]["files"]["limited"] = json!(true);
        cursor = None;
    }
    let started_at = if resumed {
        prior
            .get("started_at")
            .and_then(Value::as_str)
            .unwrap_or(timestamp)
            .to_owned()
    } else {
        timestamp.to_owned()
    };
    let passes = if resumed {
        prior.get("passes").and_then(Value::as_u64).unwrap_or(0) + 1
    } else {
        1
    };
    let files = &mut report["software_coverage"]["files"];
    files["passes"] = json!(passes);
    files["resumed"] = json!(resumed);
    files["started_at"] = json!(started_at);
    files["observed_at"] = json!(timestamp);
    files["continuation_pending"] = json!(cursor.is_some());
    let old_files = if resumed {
        previous
            .and_then(|report| report.pointer("/software_coverage/files"))
            .cloned()
            .unwrap_or_else(|| json!({}))
    } else {
        json!({})
    };
    merge_failures(files, &old_files);
    merge_progress_metrics(files, progress, &old_files);
    for item in report["software"]
        .as_array_mut()
        .into_iter()
        .flatten()
        .filter(|row| row["kind"] == "file")
        .flat_map(|row| row["evidence"].as_array_mut().into_iter().flatten())
    {
        item["observed_at"] = json!(timestamp);
    }
    if resumed {
        if let Some(previous) = previous {
            let old = &previous["software_coverage"]["files"];
            for field in [
                "files_seen",
                "directories_seen",
                "binaries_seen",
                "reparse_skipped",
                "errors",
                "access_denied",
            ] {
                let value = report
                    .pointer(&format!("/software_coverage/files/{field}"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .saturating_add(old.get(field).and_then(Value::as_u64).unwrap_or(0));
                report["software_coverage"]["files"][field] = json!(value);
            }
            for field in ["program_files", "textfilecontent54"] {
                if let Some(preserved) = previous.get(field).and_then(Value::as_object) {
                    let mut merged = preserved.clone();
                    if let Some(current) = report.get(field).and_then(Value::as_object) {
                        merged.extend(current.clone());
                    }
                    report[field] = Value::Object(merged);
                }
            }
            if keep_previous_files(report, previous, &started_at)
                || old.get("records_limited").and_then(Value::as_bool) == Some(true)
            {
                report["software_coverage"]["files"]["records_limited"] = json!(true);
            }
        }
        if report
            .pointer("/software_coverage/files/errors")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            > 0
            || report
                .pointer("/software_coverage/files/records_limited")
                .and_then(Value::as_bool)
                == Some(true)
        {
            report["software_coverage"]["files"]["status"] = json!("partial");
        }
        if report
            .pointer("/software_coverage/files/records_limited")
            .and_then(Value::as_bool)
            == Some(true)
        {
            report["software_coverage"]["files"]["limited"] = json!(true);
        }
    }
    if let Some(cursor) = &cursor {
        report["software_coverage"]["files"]["status"] = json!("partial");
        report["software_coverage"]["files"]["limited"] = json!(true);
        report["software_coverage"]["files"]["continuation_directory"] = cursor["frames"]
            .as_array()
            .and_then(|frames| frames.last())
            .map(|frame| frame["path"].clone())
            .unwrap_or(Value::Null);
    }
    let records = report["software"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["kind"] == "file")
        .map(|row| row["evidence"].as_array().map_or(0, Vec::len))
        .sum::<usize>();
    report["software_coverage"]["files"]["records"] = json!(records);
    report["file_walk"] =
        json!({"cursor": cursor, "scope": scope, "started_at": started_at, "passes": passes});
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    fn cursor(stamp: &str) -> serde_json::Value {
        json!({"version": 1, "stamp": stamp, "root": 0, "frames": [
            {"path": "C:\\", "after": "Windows"}, {"path": "C:\\Windows", "after": ""}
        ]})
    }

    #[test]
    fn validates_only_bounded_windows_cursor_chains() {
        let stamp = "a".repeat(64);
        assert!(super::validated_cursor(&cursor(&stamp)).is_some());
        for changed in [
            json!({}),
            json!({"version": 2, "stamp": stamp, "root": 0, "frames": []}),
            json!({"version": 1, "stamp": "bad", "root": 0, "frames": [{"path": "C:\\", "after": ""}]}),
            json!({"version": 1, "stamp": stamp, "root": 26, "frames": [{"path": "C:\\", "after": ""}]}),
            json!({"version": 1, "stamp": stamp, "root": 0, "frames": [{"path": "..\\bad", "after": ""}]}),
        ] {
            assert!(
                super::validated_cursor(&changed).is_none(),
                "accepted {changed}"
            );
        }
    }

    #[test]
    fn cursor_uses_utf16_units_for_cyrillic_paths() {
        let stamp = "a".repeat(64);
        let name = "я".repeat(191);
        let value = json!({"version":1, "stamp":stamp, "root":0, "frames":[
            {"path":"C:\\", "after":name},
            {"path":format!("C:\\{name}"), "after":""}
        ]});
        assert_eq!(super::validated_cursor(&value), Some(value));
        let too_many_units = format!("C:\\{}\\{}", "😀".repeat(120), "😀".repeat(120));
        assert!(!super::local_path(&too_many_units));
    }

    #[test]
    fn merges_walk_diagnostics_and_metrics_across_passes() {
        let stamp = "b".repeat(64);
        let mut first = json!({
            "software": [],
            "software_coverage": {"files": {
                "status":"partial", "all_local_disks":true, "errors":1, "access_denied":1,
                "failures":[{"operation":"read_dir", "path":r"C:\Old", "raw_os_error":5}],
                "failures_dropped":1
            }}
        });
        super::apply_pass(
            &mut first,
            &json!({"stamp":stamp, "next":cursor(&stamp), "stop_reason":"directory_batch",
                "directory_batches":2, "directory_entries_scanned":4096, "elapsed_ms":100,
                "limits":{"directory_entries":4096, "records":512}, "pass_in_run":1}),
            None,
            "operation",
            "2026-12-12T08:00:00+00:00",
        );
        let mut second = json!({
            "software": [],
            "software_coverage": {"files": {
                "status":"complete", "all_local_disks":true, "errors":2,
                "failures":[{"operation":"entry_metadata", "path":r"C:\New\app.exe", "raw_os_error":5}],
                "failures_dropped":2
            }}
        });
        super::apply_pass(
            &mut second,
            &json!({"stamp":stamp, "resumed":true, "next":null, "stop_reason":"deadline",
                "directory_batches":3, "directory_entries_scanned":5000, "elapsed_ms":150,
                "limits":{"directory_entries":2048, "records":256}, "pass_in_run":2}),
            Some(&first),
            "operation",
            "2026-12-12T08:10:00+00:00",
        );
        let files = &second["software_coverage"]["files"];
        assert_eq!(files["failures"][0]["path"], r"C:\Old");
        assert_eq!(files["failures"][1]["path"], r"C:\New\app.exe");
        assert_eq!(files["errors"], 3);
        assert_eq!(files["access_denied"], 1);
        assert_eq!(files["failures_dropped"], 3);
        assert_eq!(files["stop_reason"], "deadline");
        assert_eq!(
            files["stop_reasons"],
            json!({"directory_batch":1, "deadline":1})
        );
        assert_eq!(files["directory_batches"], 5);
        assert_eq!(files["directory_entries_scanned"], 9096);
        assert_eq!(files["elapsed_ms"], 250);
        assert_eq!(files["effective_directory_entries"], 2048);
        assert_eq!(files["effective_records"], 256);
        assert_eq!(files["pass_in_run"], 2);
    }

    #[test]
    fn walk_failure_history_is_capped_at_4096() {
        let stamp = "b".repeat(64);
        let previous = (0..4090)
            .map(|index| json!({"operation":"read_dir", "path":format!(r"C:\old-{index}.exe"), "raw_os_error":5}))
            .collect::<Vec<_>>();
        let mut first = json!({
            "software": [], "software_coverage": {"files": {
                "status":"partial", "all_local_disks":true, "errors":7,
                "failures":previous.clone(), "failures_dropped":3
            }}
        });
        super::apply_pass(
            &mut first,
            &json!({"stamp":stamp, "next":cursor(&stamp)}),
            None,
            "operation",
            "2026-12-12T08:00:00+00:00",
        );
        let current = (0..20)
            .map(|index| json!({"operation":"entry_metadata", "path":format!(r"C:\new-{index}.exe"), "raw_os_error":5}))
            .collect::<Vec<_>>();
        let mut second = json!({
            "software": [], "software_coverage": {"files": {
                "status":"complete", "all_local_disks":true, "errors":11,
                "failures":current.clone(), "failures_dropped":5
            }}
        });
        super::apply_pass(
            &mut second,
            &json!({"stamp":stamp, "resumed":true, "next":null}),
            Some(&first),
            "operation",
            "2026-12-12T08:10:00+00:00",
        );
        let files = &second["software_coverage"]["files"];
        let merged = files["failures"].as_array().unwrap();
        assert_eq!(merged.len(), 4096);
        assert_eq!(&merged[..4090], &previous[..]);
        assert_eq!(&merged[4090..], &current[..6]);
        assert_eq!(files["failures_dropped"], 22);
        assert_eq!(files["errors"], 18);
    }

    #[test]
    fn applies_and_resumes_file_walk_without_losing_previous_evidence() {
        let stamp = "b".repeat(64);
        let mut first = json!({
            "software": [{"kind": "file", "name": "one.exe", "version": "1", "vendor": "Vendor", "evidence": [{"source": "files", "reference": "C:\\one.exe"}]}],
            "software_coverage": {"files": {"status": "partial", "all_local_disks": true, "files_seen": 2, "errors": 0}}
        });
        super::apply_pass(
            &mut first,
            &json!({"stamp": stamp, "next": cursor(&stamp)}),
            None,
            "operation",
            "2026-12-12T08:00:00+00:00",
        );
        assert_eq!(first["file_walk"]["passes"], 1);
        assert_eq!(first["file_walk"]["scope"], "operation");
        assert_eq!(
            first["software_coverage"]["files"]["continuation_pending"],
            true
        );
        assert_eq!(
            first["software"][0]["evidence"][0]["observed_at"],
            "2026-12-12T08:00:00+00:00"
        );
        first["program_files"] = json!({"directory":r"C:\Program Files"});
        first["textfilecontent54"] = json!({
            r"C:\Program Files\App\sqlite3.dll":{"status":"complete", "lines":["3.41.0"]}
        });

        let mut second = json!({
            "software": [{"kind": "file", "name": "two.exe", "version": "2", "vendor": "Vendor", "evidence": [{"source": "files", "reference": "C:\\two.exe"}]}],
            "software_coverage": {"files": {"status": "complete", "all_local_disks": true, "files_seen": 3, "errors": 0}}
        });
        super::apply_pass(
            &mut second,
            &json!({"stamp": stamp, "resumed": true, "next": null}),
            Some(&first),
            "operation",
            "2026-12-12T08:10:00+00:00",
        );
        assert_eq!(second["file_walk"]["passes"], 2);
        assert_eq!(
            second["file_walk"]["started_at"],
            first["file_walk"]["started_at"]
        );
        assert_eq!(second["software_coverage"]["files"]["files_seen"], 5);
        assert_eq!(second["software_coverage"]["files"]["records"], 2);
        assert_eq!(second["software"].as_array().unwrap().len(), 2);
        assert_eq!(second["program_files"]["directory"], r"C:\Program Files");
        assert_eq!(
            second["textfilecontent54"][r"C:\Program Files\App\sqlite3.dll"]["lines"][0],
            "3.41.0"
        );
        assert!(second["software"].as_array().unwrap().iter().any(|row| {
            row["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["previous_pass"] == true)
        }));
        assert_eq!(second["file_walk"]["cursor"], serde_json::Value::Null);
    }

    #[test]
    fn continuation_preserves_distinct_observations_until_the_path_is_revisited() {
        let old = json!({"software":[
            {"kind":"file","name":"Example","version":"1","evidence":[
                {"source":"files","reference":r"C:\Apps\old.exe","file_version":"4.2 Build 3","observed_at":"first"},
                {"source":"files","reference":r"C:\Apps\old.exe","file_version":"4.2 Build 4"},
                {"source":"files","reference":r"c:\apps\OLD.exe","file_version":"4.2 Build 3","previous_pass":true}
            ]},
            {"kind":"file","name":"Example","version":"2","evidence":[
                {"source":"files","reference":r"C:\Apps\old.exe","file_version":"4.2 Build 3"}
            ]}
        ]});
        let mut current = json!({"software":[
            {"kind":"file","name":"Example","version":"1","evidence":[
                {"source":"files","reference":r"C:\Apps\new.exe"}
            ]}
        ]});
        assert!(!super::keep_previous_files(&mut current, &old, "start"));
        let rows = current["software"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        let one = rows[0]["evidence"].as_array().unwrap();
        assert_eq!(one.len(), 3);
        assert_eq!(one[1]["file_version"], "4.2 Build 3");
        assert_eq!(one[1]["observed_at"], "first");
        assert_eq!(one[2]["file_version"], "4.2 Build 4");
        assert_eq!(one[2]["observed_at"], "start");
        assert_eq!(rows[1]["version"], "2");
        assert_eq!(rows[1]["evidence"][0]["previous_pass"], true);
        let mut next = json!({"software":[
            {"kind":"file","name":"Changed","version":"3","evidence":[
                {"source":"files","reference":r"c:\apps\OLD.exe"}
            ]}
        ]});
        assert!(!super::keep_previous_files(&mut next, &current, "start"));
        let rows = next["software"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1]["evidence"].as_array().unwrap().len(), 1);
        assert_eq!(rows[1]["evidence"][0]["reference"], r"C:\Apps\new.exe");
    }

    fn resumed_evidence(count: usize) -> serde_json::Value {
        let stamp = "b".repeat(64);
        let evidence = (0..count)
            .map(|index| {
                json!({"source":"files", "reference":format!(r"C:\Apps\{index:05}.exe")})
            })
            .collect::<Vec<_>>();
        let mut first = json!({
            "software": [{"kind":"file", "name":"Synthetic", "version":"1", "vendor":"Vendor", "evidence":evidence}],
            "software_coverage": {"files": {"status":"partial", "all_local_disks":true, "errors":0}}
        });
        super::apply_pass(
            &mut first,
            &json!({"stamp":stamp, "next":cursor(&stamp)}),
            None,
            "operation",
            "2026-12-12T08:00:00+00:00",
        );
        let mut second = json!({
            "software": [],
            "software_coverage": {"files": {"status":"complete", "all_local_disks":true, "errors":0}}
        });
        super::apply_pass(
            &mut second,
            &json!({"stamp":stamp, "resumed":true, "next":null}),
            Some(&first),
            "operation",
            "2026-12-12T08:10:00+00:00",
        );
        second
    }

    #[test]
    fn continuation_accepts_more_than_legacy_file_evidence_limit() {
        let report = resumed_evidence(12_001);
        let files = &report["software_coverage"]["files"];
        assert_eq!(files["records"], 12_001);
        assert_eq!(files["status"], "complete");
        assert_ne!(files["limited"], true);
        assert_ne!(files["records_limited"], true);
        let rows = report["software"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        let evidence = rows[0]["evidence"].as_array().unwrap();
        assert_eq!(evidence.len(), 12_001);
        let unique = evidence
            .iter()
            .map(|item| item["reference"].as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), 12_001);
        assert!(evidence[12_000]["previous_pass"].as_bool().unwrap());
        assert_eq!(
            evidence[12_000]["observed_at"],
            "2026-12-12T08:00:00+00:00"
        );
    }

    #[test]
    fn continuation_file_evidence_cap_remains_fail_closed() {
        let mut report = resumed_evidence(32_769);
        let files = &report["software_coverage"]["files"];
        assert_eq!(files["records"], 32_768);
        assert_eq!(files["status"], "partial");
        assert_eq!(files["limited"], true);
        assert_eq!(files["records_limited"], true);
        assert_eq!(
            report["software"][0]["evidence"]
                .as_array()
                .unwrap()
                .len(),
            32_768
        );
        // A second observation at the same path still occupies a slot.
        let evidence = report["software"][0]["evidence"].as_array_mut().unwrap();
        evidence[1]["reference"] = evidence[0]["reference"].clone();
        evidence[1]["file_version"] = json!("2");
        let old = json!({"software":[{"kind":"file","name":"Other","evidence":[
            {"source":"files","reference":r"C:\Apps\extra.exe"}
        ]}]});
        assert!(super::keep_previous_files(&mut report, &old, "start"));
        assert_eq!(report["software"].as_array().unwrap().len(), 1);
    }
}
