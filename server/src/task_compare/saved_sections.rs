//! Validate only the shapes used in a saved comparison. An absent optional
//! section and an unreadable section must not produce the same message.
use serde_json::{Value, json};

fn optional_text(row: &Value, names: &[&str]) -> bool {
    names
        .iter()
        .all(|name| row[*name].is_null() || row[*name].is_string())
}

fn readable_finding(row: &Value) -> bool {
    let opinion = &row["applicability"];
    let version = &row["version"];
    row["id"].as_str().is_some_and(|id| !id.is_empty())
        && (version.is_null() || version.is_string() || version.is_i64() || version.is_u64())
        && optional_text(row, &["scope", "vendor", "product", "status", "reason"])
        && row.get("bdu_ids").is_none_or(|ids| {
            ids.as_array()
                .is_some_and(|codes| codes.iter().all(Value::is_string))
        })
        && (opinion.is_null()
            || (opinion.is_object() && optional_text(opinion, &["status", "reason"])))
}

pub(super) fn damaged_audit(report: &Value) -> bool {
    let Some(audit) = report.get("audit") else {
        return false;
    };
    if !audit.is_object() {
        return true;
    }
    if let Some(catalogs) = audit.get("catalogs") {
        let Some(entries) = catalogs.as_object() else {
            return true;
        };
        if entries.values().any(|row| {
            let id = &row["id"];
            !row.is_object()
                || !optional_text(row, &["content_sha256"])
                || !(id.is_null() || id.is_string() || id.is_i64() || id.is_u64())
        }) {
            return true;
        }
    }
    ["vulnerability_matches", "bdu_only", "applicability_review"]
        .iter()
        .any(|name| {
            audit.get(*name).is_some_and(|v| {
                v.as_array()
                    .is_none_or(|rows| !rows.iter().all(readable_finding))
            })
        })
}

pub(super) fn oval_issue(report: &Value) -> Option<Value> {
    let section = &report["windows_oval"];
    if section.is_null() {
        None
    } else if section.is_object() {
        crate::oval_compare::recorded_incomplete(section)
    } else {
        Some(json!({"declared":null, "observed":0, "invalid_rows":true, "invalid_section":true}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broken_sections_are_reported_without_copying_their_contents() {
        for broken in [
            json!("private"),
            json!(false),
            json!(0),
            json!([]),
            json!([{"name":"private"}]),
        ] {
            let issue = oval_issue(&json!({"windows_oval":broken})).unwrap();
            assert_eq!(
                issue,
                json!({"declared":null,"observed":0,"invalid_rows":true,"invalid_section":true})
            );
        }
        for broken in [
            Value::Null,
            json!("private"),
            json!({"catalogs":[]}),
            json!({"catalogs":{"test":true}}),
            json!({"applicability_review":[42]}),
            json!({"bdu_only":null}),
            json!({"vulnerability_matches":{"name":"private"}}),
            json!({"vulnerability_matches":[null,{"id":["private"]}]}),
            json!({"bdu_only":[{"id":"test","bdu_ids":{"name":"private"},"scope":[]}]}),
            json!({"vulnerability_matches":[{"id":"test","applicability":["private"]}]}),
            json!({"catalogs":{"test":{"content_sha256":["private"]}}}),
        ] {
            let report = json!({"audit":broken, "windows_oval":{"results":[]}});
            assert!(damaged_audit(&report));
            assert!(oval_issue(&report).is_none());
        }
        for valid in [
            json!({}),
            json!({"audit":{},"windows_oval":null}),
            json!({"audit":{"catalogs":{"test":{"id":"sample"}},"bdu_only":[{"id":"sample","bdu_ids":[]}]}}),
        ] {
            assert!(!damaged_audit(&valid));
            assert!(oval_issue(&valid).is_none());
        }
    }
}
