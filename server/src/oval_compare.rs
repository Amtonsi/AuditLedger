use std::collections::{BTreeMap, BTreeSet};

use chrono::DateTime;
use serde_json::{Value, json};

const ORDER: &[&str] = &[
    "introduced",
    "persistent",
    "resolved",
    "inconclusive",
    "clear",
    "not_applicable",
];

fn by_definition(report: &Value) -> BTreeMap<(String, String), BTreeMap<String, Value>> {
    let mut grouped = BTreeMap::<(String, String), BTreeMap<String, Value>>::new();
    for row in report["results"].as_array().into_iter().flatten() {
        if !crate::oval::is_vulnerability(row) {
            continue;
        }
        let key = (
            row["id"].as_str().unwrap_or("").to_owned(),
            row["instance"].as_str().unwrap_or("").to_owned(),
        );
        grouped.entry(key).or_default().insert(
            row["version"].as_str().unwrap_or("").to_owned(),
            row.clone(),
        );
    }
    grouped
}

fn pairs(
    older: &BTreeMap<String, Value>,
    newer: &BTreeMap<String, Value>,
) -> Vec<(Option<Value>, Option<Value>, &'static str)> {
    let mut result = Vec::new();
    let old_keys = older.keys().collect::<BTreeSet<_>>();
    let new_keys = newer.keys().collect::<BTreeSet<_>>();
    for version in old_keys.intersection(&new_keys) {
        result.push((
            older.get(*version).cloned(),
            newer.get(*version).cloned(),
            "",
        ));
    }
    let left = old_keys.difference(&new_keys).copied().collect::<Vec<_>>();
    let right = new_keys.difference(&old_keys).copied().collect::<Vec<_>>();
    if left.len() == 1 && right.len() == 1 {
        result.push((
            older.get(left[0]).cloned(),
            newer.get(right[0]).cloned(),
            "version",
        ));
    } else {
        for version in &left {
            result.push((
                older.get(*version).cloned(),
                None,
                if right.is_empty() {
                    "missing"
                } else {
                    "ambiguous"
                },
            ));
        }
        for version in &right {
            result.push((
                None,
                newer.get(*version).cloned(),
                if left.is_empty() {
                    "missing"
                } else {
                    "ambiguous"
                },
            ));
        }
    }
    result
}

fn evidence_time(report: &Value) -> Option<DateTime<chrono::FixedOffset>> {
    let evaluation = &report["evaluation"];
    let stamp = if evaluation.get("facts_sha256").is_some() {
        evaluation["facts_at"].as_str()
    } else {
        report["completed_at"].as_str()
    };
    DateTime::parse_from_rfc3339(stamp?).ok()
}

pub(crate) fn compare(baseline: &Value, current: &Value) -> (Vec<Value>, BTreeMap<String, u64>) {
    let older = by_definition(baseline);
    let newer = by_definition(current);
    let reversed = match (evidence_time(baseline), evidence_time(current)) {
        (Some(first), Some(second)) => second < first,
        _ => false,
    };
    let first_rules = baseline["evaluation"]["definitions_sha256"]
        .as_str()
        .unwrap_or("");
    let second_rules = current["evaluation"]["definitions_sha256"]
        .as_str()
        .unwrap_or("");
    let changed_rules =
        !first_rules.is_empty() && !second_rules.is_empty() && first_rules != second_rules;
    // A targeted recheck can add evidence to the same original snapshot.
    let same_snapshot = baseline["evaluation"]["facts_sha256"]
        .as_str()
        .zip(current["evaluation"]["facts_sha256"].as_str())
        .is_some_and(|(left, right)| {
            left.len() == 64
                && left.bytes().all(|byte| byte.is_ascii_hexdigit())
                && left.eq_ignore_ascii_case(right)
        });
    let change_reason = if reversed {
        Some("chronology")
    } else if changed_rules {
        Some("catalogs")
    } else if same_snapshot {
        Some("same_snapshot")
    } else {
        None
    };
    let keys = older
        .keys()
        .chain(newer.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let empty = BTreeMap::new();
    let mut rows = Vec::new();
    for (identifier, instance) in keys {
        for (before, after, mut reason) in pairs(
            older
                .get(&(identifier.clone(), instance.clone()))
                .unwrap_or(&empty),
            newer
                .get(&(identifier.clone(), instance.clone()))
                .unwrap_or(&empty),
        ) {
            let mut status = "inconclusive";
            if reason.is_empty() {
                let outcomes = (
                    before
                        .as_ref()
                        .and_then(|row| row["result"].as_str())
                        .unwrap_or(""),
                    after
                        .as_ref()
                        .and_then(|row| row["result"].as_str())
                        .unwrap_or(""),
                );
                status = match outcomes {
                    ("false", "true") => "introduced",
                    ("true", "true") => "persistent",
                    ("true", "false") => "resolved",
                    ("false", "false") => "clear",
                    ("not applicable", "not applicable") => "not_applicable",
                    _ => "inconclusive",
                };
                if status == "inconclusive" {
                    reason = "result";
                } else if matches!(status, "introduced" | "resolved") {
                    if let Some(uncertainty) = change_reason {
                        status = "inconclusive";
                        reason = uncertainty;
                    }
                }
            }
            let related = [after.as_ref(), before.as_ref()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            let title = related
                .iter()
                .filter_map(|item| item["title"].as_str())
                .find(|title| !title.is_empty())
                .unwrap_or("");
            let references = related
                .iter()
                .flat_map(|item| item["references"].as_array().into_iter().flatten())
                .filter_map(Value::as_str)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            rows.push(json!({"id": identifier, "instance": instance, "before": before, "after": after,
                             "title": title, "references": references, "status": status, "reason": reason}));
        }
    }
    rows.sort_by_key(|row| {
        ORDER
            .iter()
            .position(|status| Some(*status) == row["status"].as_str())
            .unwrap_or(ORDER.len())
    });
    let mut counts = BTreeMap::new();
    for row in &rows {
        *counts
            .entry(row["status"].as_str().unwrap_or("").to_owned())
            .or_default() += 1;
    }
    (rows, counts)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn row(id: &str, version: &str, instance: &str, result: &str) -> Value {
        json!({"id": id, "version": version, "instance": instance, "result": result,
               "title": format!("Rule {id}"), "references": ["CVE-2099-0001"]})
    }

    fn report(results: Vec<Value>) -> Value {
        json!({"results": results, "completed_at": "2025-01-02T00:00:00Z"})
    }

    #[test]
    fn changed_definition_catalogs_never_confirm_introduced_or_resolved() {
        let mut baseline = report(vec![row("oval:example:def:1", "3", "1", "true")]);
        let mut current = report(vec![row("oval:example:def:1", "3", "1", "false")]);
        baseline["evaluation"] = json!({"definitions_sha256": "a".repeat(64)});
        current["evaluation"] = json!({"definitions_sha256": "b".repeat(64)});
        let (rows, counts) = super::compare(&baseline, &current);
        assert_eq!(rows[0]["status"], "inconclusive");
        assert_eq!(rows[0]["reason"], "catalogs");
        assert_eq!(counts.get("resolved"), None);
    }

    #[test]
    fn reassessing_the_same_facts_cannot_confirm_a_change_on_the_node() {
        let mut old = report(vec![
            row("oval:example:def:1", "3", "1", "true"),
            row("oval:example:def:2", "1", "1", "false"),
        ]);
        let mut new = old.clone();
        new["results"][0]["result"] = json!("false");
        old["evaluation"] = json!({"facts_sha256": "ab".repeat(32), "definitions_sha256": "c".repeat(64)});
        new["evaluation"] = json!({"facts_sha256": "AB".repeat(32), "definitions_sha256": "c".repeat(64)});
        for targeted in [false, true] {
            if targeted {
                new["evaluation"]["mode"] = json!("windows-targeted");
                new["evaluation"]["targeted"] = json!({"evidence_sha256": "d".repeat(64)});
            }
            for (before, after) in [(&old, &new), (&new, &old)] {
                let (rows, counts) = super::compare(before, after);
                assert_eq!(rows[0]["status"], "inconclusive");
                assert_eq!(rows[0]["reason"], "same_snapshot");
                assert_eq!(counts["inconclusive"], 1);
                assert_eq!(counts["clear"], 1);
                assert!(!counts.contains_key("resolved") && !counts.contains_key("introduced"));
            }
        }
        new["evaluation"]["definitions_sha256"] = json!("d".repeat(64));
        assert_eq!(super::compare(&old, &new).0[0]["reason"], "catalogs");
    }

    #[test]
    fn preserves_versions_instances_missing_and_inconclusive_results() {
        let baseline = report(vec![
            row("oval:example:def:1", "3", "1", "true"),
            row("oval:example:def:2", "1", "1", "false"),
            row("oval:example:def:3", "1", "1", "unknown"),
            row("oval:example:def:4", "1", "1", "error"),
            row("oval:example:def:5", "1", "1", "not evaluated"),
            row("oval:example:def:6", "1", "1", "not applicable"),
        ]);
        let current = report(vec![
            row("oval:example:def:1", "3", "1", "false"),
            row("oval:example:def:2", "1", "1", "true"),
            row("oval:example:def:3", "1", "1", "true"),
            row("oval:example:def:4", "2", "1", "false"),
            row("oval:example:def:5", "1", "2", "false"),
            row("oval:example:def:6", "1", "1", "not applicable"),
        ]);
        let (rows, counts) = super::compare(&baseline, &current);
        assert_eq!(counts["introduced"], 1);
        assert_eq!(counts["resolved"], 1);
        assert_eq!(counts["inconclusive"], 4);
        assert_eq!(counts["not_applicable"], 1);
        let changed = rows
            .iter()
            .find(|item| item["id"] == "oval:example:def:4")
            .unwrap();
        assert_eq!(
            (
                changed["before"]["version"].as_str(),
                changed["after"]["version"].as_str(),
                changed["reason"].as_str()
            ),
            (Some("1"), Some("2"), Some("version"))
        );
        let instances = rows
            .iter()
            .filter(|item| item["id"] == "oval:example:def:5")
            .collect::<Vec<_>>();
        assert_eq!(instances.len(), 2);
        assert!(instances.iter().all(|item| item["reason"] == "missing"));
    }

    #[test]
    fn context_rows_cannot_resolve_or_introduce_findings() {
        for class in ["inventory", "miscellaneous", "unclassified"] {
            let mut before = row("oval:example:def:1", "1", "1", "true");
            before["class"] = json!(class);
            let mut after = before.clone();
            after["result"] = json!("false");
            let (changes, counts) = super::compare(&report(vec![before]), &report(vec![after]));
            assert!(changes.is_empty());
            assert_eq!(counts.values().sum::<u64>(), 0);
        }
    }

    #[test]
    fn fact_collection_time_controls_chronology() {
        let mut baseline = report(vec![row("oval:example:def:1", "3", "1", "true")]);
        let mut current = report(vec![row("oval:example:def:1", "3", "1", "false")]);
        baseline["completed_at"] = json!("2025-01-02T00:00:00Z");
        baseline["evaluation"] =
            json!({"facts_at": "2025-01-01T10:00:00+08:00", "facts_sha256": "a".repeat(64)});
        current["completed_at"] = json!("2025-01-03T00:00:00Z");
        current["evaluation"] =
            json!({"facts_at": "2025-01-01T01:00:00Z", "facts_sha256": "b".repeat(64)});
        let (rows, _) = super::compare(&baseline, &current);
        assert_eq!(
            (rows[0]["status"].as_str(), rows[0]["reason"].as_str()),
            (Some("inconclusive"), Some("chronology"))
        );
        current["evaluation"]["facts_at"] = json!("2025-01-01T03:00:00Z");
        let (_, counts) = super::compare(&baseline, &current);
        assert_eq!(counts["resolved"], 1);
    }
}
