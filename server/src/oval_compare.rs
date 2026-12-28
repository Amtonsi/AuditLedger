use std::collections::{BTreeMap, BTreeSet};

use chrono::DateTime;
use serde_json::{Value, json};

mod quality;
pub(crate) use quality::AnswerQuality;

const ORDER: &[&str] = &[
    "introduced",
    "persistent",
    "resolved",
    "inconclusive",
    "clear",
    "not_applicable",
];

// A display number is only unique in the current merged document. Use the
// original variable_instance and profile when comparing combined documents.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Origin<'a> {
    id: &'a str,
    instance: &'a str,
    profile: &'a str,
    valid: bool,
}

type Versions<'a> = BTreeMap<&'a str, Vec<&'a Value>>;
type Pair<'a> = (Option<&'a Value>, Option<&'a Value>, &'static str);

/// A broken report is one diagnostic, even with no rows or several profiles.
pub(crate) fn recorded_incomplete(report: &Value) -> Option<Value> {
    let mut observed = 0;
    let mut invalid_rows = false;
    for field in ["results", "policy_results"] {
        if let Some(rows) = report.get(field) {
            if let Some(items) = rows.as_array() {
                observed += items.len();
            } else {
                invalid_rows = true;
            }
        }
    }
    let declared = report["total"].as_u64();
    if !invalid_rows && (report.get("total").is_none() || declared == Some(observed as u64)) {
        return None;
    }
    Some(json!({"declared":declared, "observed":observed, "invalid_rows":invalid_rows}))
}

fn complete_results(report: &Value) -> bool {
    recorded_incomplete(report).is_none()
}

pub(crate) fn host_matches(report: &Value, expected: &str) -> bool {
    // A legacy snapshot may omit its embedded hostname. An explicit name
    // cannot override the identity of the snapshot that owns the report.
    report.get("host").is_none_or(|v| {
        v.as_str().is_some_and(|value| {
            let host = value.trim().trim_end_matches('.');
            !host.is_empty()
                && host.to_lowercase() == expected.trim().trim_end_matches('.').to_lowercase()
        })
    })
}

fn compatible_hosts(baseline: &Value, current: &Value) -> bool {
    match (baseline.get("host"), current.get("host")) {
        (Some(_), Some(name)) => name.as_str().is_some_and(|v| host_matches(baseline, v)),
        _ => true,
    }
}

type Definitions<'a> = BTreeMap<Origin<'a>, Versions<'a>>;
type ContextKeys<'a> = BTreeSet<(Origin<'a>, &'a str)>;

fn by_definition(report: &Value) -> (Definitions<'_>, ContextKeys<'_>) {
    let combined =
        report["evaluation"].get("parts").is_some()
            || report["results_sha256"].is_object()
            || ["results", "policy_results"].iter().any(|field| {
                report[*field].as_array().into_iter().flatten().any(|r| {
                    r.get("source_profile").is_some() || r.get("source_instance").is_some()
                })
            });
    let mut grouped = BTreeMap::new();
    let mut context = ContextKeys::new();
    for (field, row) in ["results", "policy_results"].into_iter().flat_map(|field| {
        report[field]
            .as_array()
            .into_iter()
            .flatten()
            .map(move |row| (field, row))
    }) {
        let (Some(id), Some(version)) = (row["id"].as_str(), row["version"].as_str()) else {
            continue;
        };
        let mut key = Origin {
            id,
            instance: row["instance"].as_str().unwrap_or(""),
            profile: "",
            valid: row["instance"].is_string(),
        };
        if combined {
            let profile = row["source_profile"].as_str().unwrap_or("");
            let instance = row["source_instance"].as_str().unwrap_or("");
            if crate::oval_profiles::profile_name(profile) && crate::oval::positive(instance) {
                key.profile = profile;
                key.instance = instance;
                key.valid = true;
            } else {
                key.valid = false;
            }
        }
        if field != "results" || !crate::oval::is_vulnerability(row) {
            context.insert((key, version));
            continue;
        }
        grouped
            .entry(key)
            .or_insert_with(Versions::new)
            .entry(version)
            .or_default()
            .push(row);
    }
    (grouped, context)
}

fn pairs<'a>(older: &Versions<'a>, newer: &Versions<'a>, origin_error: bool) -> Vec<Pair<'a>> {
    let mut result = Vec::new();
    let mut left = Vec::new();
    let mut right = Vec::new();
    let versions = older
        .keys()
        .chain(newer.keys())
        .copied()
        .collect::<BTreeSet<_>>();
    for version in versions {
        let a = older.get(version).map(Vec::as_slice).unwrap_or_default();
        let b = newer.get(version).map(Vec::as_slice).unwrap_or_default();
        if origin_error || a.len() > 1 || b.len() > 1 {
            // Do not choose a winner based on input order, even for identical duplicates.
            let reason = if origin_error { "origin" } else { "duplicate" };
            result.extend(a.iter().map(|&v| (Some(v), None, reason)));
            result.extend(b.iter().map(|&v| (None, Some(v), reason)));
        } else if let (Some(&before), Some(&after)) = (a.first(), b.first()) {
            result.push((Some(before), Some(after), ""));
        } else {
            left.extend_from_slice(a);
            right.extend_from_slice(b);
        }
    }
    if left.len() == 1 && right.len() == 1 {
        result.push((left.pop(), right.pop(), "version"));
    } else {
        let reason = if left.is_empty() || right.is_empty() {
            "missing"
        } else {
            "ambiguous"
        };
        result.extend(left.into_iter().map(|v| (Some(v), None, reason)));
        result.extend(right.into_iter().map(|v| (None, Some(v), reason)));
    }
    result
}

fn digest(value: &Value) -> Option<&str> {
    value
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[derive(Clone, Copy)]
struct Revision<'a> {
    rules: &'a str,
    output: Option<&'a str>,
}

fn revisions(report: &Value) -> BTreeMap<&str, Option<Revision<'_>>> {
    let mut result = BTreeMap::new();
    for part in report["evaluation"]["parts"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let Some(name) = part["profile"].as_str() else {
            continue;
        };
        let output = digest(&part["results_sha256"]);
        let bad_signature = part
            .get("signature")
            .is_some_and(|s| s["profile"].as_str() != Some(name));
        let bad_output = (part.get("results_sha256").is_some() && output.is_none())
            || report.get("results_sha256").is_some_and(|declared| {
                !output
                    .zip(digest(&declared[name]))
                    .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
            });
        let revision = digest(&part["rules_sha256"])
            .filter(|_| !bad_signature && !bad_output)
            .map(|rules| Revision { rules, output });
        // Repeated declarations are ambiguous, even when the last digest matches.
        result
            .entry(name)
            .and_modify(|v| *v = None)
            .or_insert(revision);
    }
    result
}

fn compatible_revisions(baseline: &Value, current: &Value) -> bool {
    if [baseline, current]
        .iter()
        .any(|r| r.get("evaluation").is_some_and(|e| !e.is_object()))
    {
        return false;
    }
    match (
        baseline["evaluation"].get("definitions_sha256"),
        current["evaluation"].get("definitions_sha256"),
    ) {
        (None, None) => true, // Legacy standalone XML reports can omit the catalog digest.
        (Some(a), Some(b)) => digest(a)
            .zip(digest(b))
            .is_some_and(|(x, y)| x.eq_ignore_ascii_case(y)),
        _ => false,
    }
}

fn origins<'a>(
    grouped: &BTreeMap<Origin<'a>, Versions<'a>>,
) -> BTreeMap<&'a str, BTreeSet<Option<&'a str>>> {
    let mut by_id = BTreeMap::new();
    for key in grouped.keys() {
        by_id
            .entry(key.id)
            .or_insert_with(BTreeSet::new)
            .insert(key.valid.then_some(key.profile));
    }
    by_id
}

fn profile_revisions(
    first: Option<&Option<Revision<'_>>>,
    second: Option<&Option<Revision<'_>>>,
) -> (bool, bool) {
    match (first, second) {
        (Some(Some(a)), Some(Some(b))) => (
            a.rules.eq_ignore_ascii_case(b.rules),
            a.output
                .zip(b.output)
                .is_some_and(|(x, y)| x.eq_ignore_ascii_case(y)),
        ),
        _ => (false, false),
    }
}

// A stored Windows report contains both ordinary answers and policy answers.
// Keep exactly one small index entry per source key, never a copy of its test data.
type AnswerKey<'a> = (&'a str, &'a str, &'a str, &'a str);
type Answers<'a> = BTreeMap<AnswerKey<'a>, Option<(&'a str, &'a str)>>;

fn recorded_index(report: &Value) -> (BTreeMap<&str, usize>, Answers<'_>) {
    let mut counts = BTreeMap::new();
    let mut unique = Answers::new();
    for field in ["results", "policy_results"] {
        for row in report[field].as_array().into_iter().flatten() {
            let profile = row["source_profile"]
                .as_str()
                .filter(|name| crate::oval_profiles::profile_name(name))
                .unwrap_or("");
            *counts.entry(profile).or_default() += 1;
            let id = row["id"].as_str().unwrap_or("");
            let instance = row["source_instance"].as_str().unwrap_or("");
            let version = row["version"].as_str().unwrap_or("");
            if profile.is_empty()
                || !crate::oval::valid_id(id, "def")
                || !crate::oval::positive(instance)
                || !crate::oval::positive(version)
            {
                continue;
            }
            let kind = row
                .get("class")
                .map_or("vulnerability", |v| v.as_str().unwrap_or(""));
            let answer = row["result"].as_str().unwrap_or("");
            let valid = !kind.is_empty()
                && matches!(kind, "patch" | "compliance") == (field == "policy_results")
                && crate::oval::RESULTS.contains(&answer);
            unique
                .entry((profile, id, instance, version))
                .and_modify(|v| *v = None)
                .or_insert(valid.then_some((kind, answer)));
        }
    }
    if !complete_results(report) {
        unique.clear();
    }
    (counts, unique)
}

#[derive(Default)]
struct RecordedCounts {
    matched: usize,
    changed: usize,
    opposite: usize,
    unresolved: usize,
}

/// Count saved answers independently of BDU/CVE findings. Unpaired rows include
/// missing origins, ambiguous keys, invalid declarations and changed rules.
pub(crate) fn recorded_summary(
    asset: &str,
    baseline: &Value,
    current: &Value,
    comparable: bool,
    quality: &mut AnswerQuality,
) -> Vec<Value> {
    let (before, left) = recorded_index(baseline);
    let (after, right) = recorded_index(current);
    let first = revisions(baseline);
    let second = revisions(current);
    let mut counts = BTreeMap::new();
    for &name in before.keys().chain(after.keys()) {
        counts.entry(name).or_insert_with(RecordedCounts::default);
    }
    // Give each excluded input row a single reason, even for broken reports.
    let blocked = if !complete_results(baseline) || !complete_results(current) {
        Some("incomplete")
    } else if before.is_empty() || after.is_empty() {
        Some("missing")
    } else if !comparable || !compatible_hosts(baseline, current) {
        Some("context")
    } else if !compatible_revisions(baseline, current) {
        Some("catalog")
    } else {
        None
    };
    let a_total: usize = before.values().sum();
    let b_total: usize = after.values().sum();
    if let Some(reason) = blocked {
        quality.exclude(reason, a_total, b_total);
    } else {
        let valid_left = left.values().flatten().count();
        let valid_right = right.values().flatten().count();
        quality.exclude("invalid", a_total - valid_left, b_total - valid_right);
        let mut shared_keys = 0;
        for (key, old) in left {
            let (Some((old_kind, a)), Some(&Some((new_kind, b)))) = (old, right.get(&key)) else {
                continue;
            };
            let (same_rules, same_output) = profile_revisions(first.get(key.0), second.get(key.0));
            shared_keys += 1;
            if old_kind != new_kind {
                quality.exclude("class", 1, 1);
                continue;
            }
            if !same_rules {
                quality.exclude("profile", 1, 1);
                continue;
            }
            if a != b && same_output {
                quality.exclude("conflict", 1, 1);
                continue;
            }
            quality.record(a, b);
            let row = counts
                .get_mut(key.0)
                .expect("the index contains only counted profiles");
            row.matched += 1;
            row.changed += usize::from(a != b);
            row.opposite += usize::from(matches!((a, b), ("true", "false") | ("false", "true")));
            row.unresolved +=
                usize::from(!matches!(a, "true" | "false") || !matches!(b, "true" | "false"));
        }
        quality.exclude(
            "unmatched",
            valid_left - shared_keys,
            valid_right - shared_keys,
        );
    }
    counts
        .into_iter()
        .map(|(name, row)| {
            let a = before.get(name).copied().unwrap_or(0);
            let b = after.get(name).copied().unwrap_or(0);
            json!({"asset":asset, "profile":name, "before":a, "after":b, "matched":row.matched,
               "changed":row.changed, "opposite":row.opposite, "unresolved":row.unresolved,
               "unpaired_before":a-row.matched, "unpaired_after":b-row.matched})
        })
        .collect()
}

// Compare the offset-aware whole second, leap-second position, and the
// original decimal digits. Removing only trailing zeroes gives exact lexical
// ordering at any precision, including beyond chrono's nanosecond limit.
fn evidence_time(report: &Value) -> Option<(DateTime<chrono::FixedOffset>, bool, &str)> {
    use chrono::Datelike;

    let evaluation = &report["evaluation"];
    let stamp = if evaluation.get("facts_at").is_some() || evaluation.get("facts_sha256").is_some()
    {
        evaluation["facts_at"].as_str()
    } else {
        report["completed_at"].as_str()
    }?;
    let head = stamp.get(..19)?;
    if head.starts_with("0000") || !matches!(head.as_bytes()[10], b'T' | b't') {
        return None;
    }
    let suffix = &stamp[19..];
    let (fraction, zone) = if let Some(rest) = suffix.strip_prefix('.') {
        let n = rest.bytes().position(|b| !b.is_ascii_digit())?;
        if n == 0 {
            return None;
        }
        rest.split_at(n)
    } else {
        ("", suffix)
    };
    if !matches!(
        zone.as_bytes(),
        [b'Z' | b'z']
            | [
                b'+' | b'-',
                b'0'..=b'2',
                b'0'..=b'9',
                b':',
                b'0'..=b'5',
                b'0'..=b'9'
            ]
    ) {
        return None;
    }
    let leap = head.ends_with(":60");
    let mut whole = [head, zone].concat();
    whole.make_ascii_uppercase();
    if leap {
        whole.replace_range(17..19, "59");
    }
    let time = DateTime::parse_from_rfc3339(&whole).ok()?;
    if leap
        && (time.timestamp().rem_euclid(86_400) != 86_399
            || time.naive_utc().date().succ_opt()?.day() != 1)
    {
        return None;
    }
    Some((time, leap, fraction.trim_end_matches('0')))
}

pub(crate) fn compare(baseline: &Value, current: &Value) -> (Vec<Value>, BTreeMap<String, u64>) {
    let (older, old_context) = by_definition(baseline);
    let (newer, new_context) = by_definition(current);
    let complete = complete_results(baseline) && complete_results(current);
    let same_host = compatible_hosts(baseline, current);
    let reversed = match (evidence_time(baseline), evidence_time(current)) {
        (Some(first), Some(second)) => second < first,
        _ => false,
    };
    let changed_rules = !compatible_revisions(baseline, current);
    // A targeted recheck can add evidence to the same original snapshot.
    let same_snapshot = baseline["evaluation"]["facts_sha256"]
        .as_str()
        .zip(current["evaluation"]["facts_sha256"].as_str())
        .is_some_and(|(left, right)| {
            left.len() == 64
                && left.bytes().all(|byte| byte.is_ascii_hexdigit())
                && left.eq_ignore_ascii_case(right)
        });
    let first_parts = revisions(baseline);
    let second_parts = revisions(current);
    let first_keys = origins(&older);
    let second_keys = origins(&newer);
    let keys = older
        .keys()
        .chain(newer.keys())
        .copied()
        .collect::<BTreeSet<_>>();
    let empty = BTreeMap::new();
    let mut rows = Vec::new();
    for key in keys {
        let origin_error = !key.valid
            || [&first_keys, &second_keys].iter().any(|index| {
                index
                    .get(key.id)
                    .is_some_and(|profiles| !profiles.contains(&Some(key.profile)))
            });
        let (same_rules, same_output) =
            profile_revisions(first_parts.get(key.profile), second_parts.get(key.profile));
        let incompatible = !key.profile.is_empty() && !same_rules;
        for (before, after, mut reason) in pairs(
            older.get(&key).unwrap_or(&empty),
            newer.get(&key).unwrap_or(&empty),
            origin_error,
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
                let candidate = match outcomes {
                    ("false", "true") => "introduced",
                    ("true", "true") => "persistent",
                    ("true", "false") => "resolved",
                    ("false", "false") => "clear",
                    ("not applicable", "not applicable") => "not_applicable",
                    _ => "inconclusive",
                };
                let changed = matches!(candidate, "introduced" | "resolved");
                let version = before.and_then(|row| row["version"].as_str()).unwrap_or("");
                if !complete {
                    reason = "incomplete";
                } else if !same_host {
                    reason = "host";
                // Standalone assessments may carry an opaque internal identifier.
                } else if key.id.trim().is_empty()
                    || (!key.profile.is_empty() && !crate::oval::valid_id(key.id, "def"))
                    || !crate::oval::positive(key.instance)
                    || !crate::oval::positive(version)
                {
                    reason = "invalid";
                } else if old_context.contains(&(key, version))
                    || new_context.contains(&(key, version))
                {
                    reason = "duplicate";
                } else if incompatible {
                    reason = "catalogs";
                } else if !key.profile.is_empty() && same_output && outcomes.0 != outcomes.1 {
                    reason = "conflict";
                } else if candidate == "inconclusive" {
                    reason = "result";
                } else if changed && reversed {
                    reason = "chronology";
                } else if changed_rules {
                    reason = "catalogs";
                } else if changed && same_snapshot {
                    reason = "same_snapshot";
                } else {
                    status = candidate;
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
            let mut item = json!({"id": key.id, "instance": key.instance, "before": before, "after": after,
                                  "title": title, "references": references, "status": status, "reason": reason});
            if !key.profile.is_empty() {
                item["source_profile"] = json!(key.profile);
            }
            rows.push(item);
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

    fn profiled(profile: &str, display: &str, result: &str) -> Value {
        let mut value = row("oval:fixture:def:1", "1", display, result);
        value["source_profile"] = json!(profile);
        value["source_instance"] = json!("1");
        value
    }

    fn combined(rows: Vec<Value>) -> Value {
        let mut value = report(rows);
        value["evaluation"] = json!({"parts": [
            {"profile":"alpha", "rules_sha256":"a".repeat(64)},
            {"profile":"beta", "rules_sha256":"b".repeat(64)},
        ]});
        value
    }

    #[test]
    fn quality_counts_all_ordered_transitions_without_exposing_row_data() {
        let mut before = Vec::new();
        let mut after = Vec::new();
        for (i, a) in crate::oval::RESULTS.iter().enumerate() {
            for (j, b) in crate::oval::RESULTS.iter().enumerate() {
                for _ in 0..=(6 * i + j) {
                    let id = format!("oval:fixture:def:{}", before.len() + 1);
                    let mut row = profiled("alpha", "1", a);
                    row["id"] = json!(id);
                    before.push(row.clone());
                    row["result"] = json!(b);
                    after.push(row);
                }
            }
        }
        after.reverse();
        let mut quality = super::AnswerQuality::default();
        let rows = super::recorded_summary(
            "host",
            &combined(before),
            &combined(after),
            true,
            &mut quality,
        );
        let summary = quality.summary();
        assert_eq!(summary["matched"], 666);
        assert_eq!(summary["changed"], rows[0]["changed"]);
        assert_eq!(summary["opposite"], 9);
        assert_eq!(summary["to_unknown"], 12);
        assert_eq!(summary["same_unknown"], 15);
        assert_eq!(summary["excluded"], json!([]));
        for (i, row) in summary["matrix"].as_array().unwrap().iter().enumerate() {
            assert_eq!(row["state"], summary["columns"][i]);
            for j in 0..6 {
                assert_eq!(row["cells"][j], 6 * i + j + 1);
            }
        }
        assert!(!summary.to_string().contains("fixture"));
    }

    #[test]
    fn quality_exclusions_are_counted_once_per_side_and_keep_valid_pairs() {
        let a = profiled("alpha", "1", "unknown");
        let b = profiled("beta", "2", "false");
        let old = combined(vec![a.clone(), a.clone(), b.clone()]);
        let new = combined(vec![a, b]);
        let mut quality = super::AnswerQuality::default();
        let rows = super::recorded_summary("x", &old, &new, true, &mut quality);
        let q = quality.summary();
        assert_eq!(q["matched"], 1);
        assert_eq!(q["excluded"][0]["code"], "invalid");
        assert_eq!(q["excluded"][1]["code"], "unmatched");
        assert_eq!(q["excluded"][0]["before"], 2);
        assert_eq!(q["excluded"][1]["after"], 1);
        for side in ["before", "after"] {
            let total: u64 = q["excluded"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r[side].as_u64().unwrap())
                .sum();
            assert_eq!(
                total,
                rows.iter()
                    .map(|r| r[format!("unpaired_{side}")].as_u64().unwrap())
                    .sum::<u64>()
            );
        }
    }

    #[test]
    fn quality_explains_incompatible_reports_without_assigning_a_verdict() {
        let a = combined(vec![profiled("alpha", "1", "true")]);
        for code in [
            "incomplete",
            "missing",
            "context",
            "catalog",
            "class",
            "profile",
            "conflict",
        ] {
            let mut old = a.clone();
            let mut next = combined(vec![profiled("alpha", "1", "false")]);
            match code {
                "incomplete" => next["total"] = json!(2),
                "missing" => next["results"] = json!([]),
                "context" => (),
                "catalog" => next["evaluation"]["definitions_sha256"] = json!("b".repeat(64)),
                "class" => next["results"][0]["class"] = json!("inventory"),
                "profile" => next["evaluation"]["parts"][0]["rules_sha256"] = json!("c".repeat(64)),
                "conflict" => {
                    for r in [&mut old, &mut next] {
                        r["evaluation"]["parts"][0]["results_sha256"] = json!("d".repeat(64));
                    }
                }
                _ => unreachable!(),
            }
            let mut quality = super::AnswerQuality::default();
            super::recorded_summary("x", &old, &next, code != "context", &mut quality);
            let summary = quality.summary();
            assert_eq!(summary["matched"], 0);
            assert_eq!(summary["excluded"].as_array().unwrap().len(), 1);
            assert_eq!(summary["excluded"][0]["code"], code);
            assert_eq!(summary["excluded"][0]["before"], 1);
            assert_eq!(
                summary["excluded"][0]["after"],
                usize::from(code != "missing")
            );
        }
    }

    #[test]
    fn recorded_cross_class_conflict_is_limited_to_the_original_source() {
        for (field, kind) in [("policy_results", "patch"), ("results", "inventory")] {
            let mut a = combined(vec![
                profiled("alpha", "1", "true"),
                profiled("beta", "2", "true"),
            ]);
            let b = combined(vec![
                profiled("alpha", "1", "false"),
                profiled("beta", "2", "false"),
            ]);
            a["policy_results"] = json!([]);
            let mut extra = profiled("alpha", "3", "false");
            extra["class"] = json!(kind);
            a[field].as_array_mut().unwrap().push(extra);
            for (first, second, expected) in [(&a, &b, "resolved"), (&b, &a, "introduced")] {
                let (rows, counts) = super::compare(first, second);
                assert_eq!(rows.len(), 2);
                assert_eq!(counts[expected], 1);
                assert_eq!(counts["inconclusive"], 1);
                assert_eq!(rows[0]["source_profile"], "beta");
                assert_eq!(rows[1]["source_profile"], "alpha");
                assert_eq!(rows[1]["reason"], "duplicate");
            }
        }
    }

    #[test]
    fn recorded_incomplete_distinguishes_counts_from_missing_or_empty_reports() {
        let item = json!({"id":"oval:fixture:def:2","class":"inventory","result":"unknown",
            "source_profile":"alpha","version":"1","instance":"2","source_instance":"1"});
        for complete in [
            Value::Null,
            json!({}),
            json!({"total":0,"results":[]}),
            json!({"results":[item]}),
            json!({"results":[item], "policy_results":[], "total":1}),
        ] {
            assert!(super::recorded_incomplete(&complete).is_none());
        }
        for total in [json!(true), json!(1.0), json!(-1), json!("1"), Value::Null] {
            let report = json!({"total":total, "results":[item]});
            assert_eq!(
                super::recorded_incomplete(&report),
                Some(json!({"declared":null, "observed":1, "invalid_rows":false}))
            );
        }
        let malformed =
            json!({"results":[item], "policy_results":{"ignored":"private"}, "total":1});
        assert_eq!(
            super::recorded_incomplete(&malformed),
            Some(json!({"declared":1, "observed":1, "invalid_rows":true}))
        );
        let empty = json!({"results":[], "total":3});
        assert_eq!(
            super::recorded_incomplete(&empty),
            Some(json!({"declared":3, "observed":0, "invalid_rows":false}))
        );
        assert!(
            super::recorded_summary("sample", &empty, &empty, true, &mut Default::default())
                .is_empty()
        );
    }

    #[test]
    fn recorded_inconsistent_totals_and_hostnames_never_confirm_changes() {
        let mut a = combined(vec![profiled("alpha", "1", "true")]);
        let mut b = combined(vec![profiled("alpha", "2", "false")]);
        a["host"] = json!("one.example");
        b["host"] = json!("ONE.example.");
        assert_eq!(super::compare(&a, &b).1["resolved"], 1);
        for (field, value, reason) in [
            ("total", json!(123), "incomplete"),
            ("total", json!(true), "incomplete"),
            ("total", json!(1.0), "incomplete"),
            ("policy_results", json!({}), "incomplete"),
            ("host", json!("other.example"), "host"),
        ] {
            let mut wrong = a.clone();
            wrong[field] = value;
            for (first, second) in [(&wrong, &b), (&b, &wrong)] {
                let (rows, counts) = super::compare(first, second);
                assert_eq!(counts["inconclusive"], 1);
                assert_eq!(rows[0]["reason"], reason);
                assert_eq!(
                    super::recorded_summary("test", first, second, true, &mut Default::default())
                        [0]["matched"],
                    0
                );
            }
        }
    }

    #[test]
    fn recorded_malformed_keys_and_answers_do_not_confirm_or_break_a_report() {
        for (field, value) in [
            ("id", json!("invalid")),
            ("version", json!("0")),
            ("version", json!("01")),
            ("result", json!([])),
            ("result", Value::Null),
            ("result", json!({})),
        ] {
            let mut a = combined(vec![profiled("alpha", "1", "true")]);
            let mut b = combined(vec![profiled("alpha", "1", "false")]);
            for report in [&mut a, &mut b] {
                let row = &mut report["results"][0];
                row[field] = value.clone();
                row.as_object_mut().unwrap().remove("title");
                row.as_object_mut().unwrap().remove("references");
            }
            let (rows, counts) = super::compare(&a, &b);
            assert_eq!(counts["inconclusive"], 1);
            assert_eq!(rows[0]["title"], "");
            assert_eq!(rows[0]["references"], json!([]));
            assert_eq!(
                super::recorded_summary("sample", &a, &b, true, &mut Default::default())[0]["matched"],
                0
            );
        }
    }

    #[test]
    fn recorded_profiles_keep_their_origin_when_display_numbers_change() {
        let first = combined(vec![
            profiled("alpha", "1", "false"),
            profiled("beta", "2", "true"),
        ]);
        let mut second = combined(vec![
            profiled("beta", "1", "true"),
            profiled("alpha", "2", "false"),
        ]);
        second["evaluation"]["parts"]
            .as_array_mut()
            .unwrap()
            .reverse();
        let (rows, counts) = super::compare(&first, &second);
        assert_eq!(counts.get("persistent"), Some(&1));
        assert_eq!(counts.get("clear"), Some(&1));
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["source_profile"], "beta");
        assert_eq!(rows[0]["instance"], "1");
        assert_eq!(rows[0]["before"]["instance"], "2");
        assert_eq!(rows[0]["after"]["instance"], "1");
    }

    #[test]
    fn recorded_changes_check_the_rules_for_each_profile_independently() {
        let mut old = combined(vec![
            profiled("alpha", "3", "true"),
            profiled("beta", "2", "false"),
        ]);
        let mut new = combined(vec![
            profiled("alpha", "4", "false"),
            profiled("beta", "2", "true"),
        ]);
        old["results"][0]["source_instance"] = json!("7");
        new["results"][0]["source_instance"] = json!("7");
        new["evaluation"]["parts"][0]["rules_sha256"] = json!("d".repeat(64));
        new["evaluation"]["parts"][1]["rules_sha256"] = json!("B".repeat(64));
        let (rows, counts) = super::compare(&old, &new);
        assert_eq!(counts.get("introduced"), Some(&1));
        assert_eq!(counts.get("inconclusive"), Some(&1));
        assert_eq!(rows[0]["source_profile"], "beta");
        assert_eq!(rows[1]["reason"], "catalogs");
        assert_eq!(rows[1]["instance"], "7");
    }

    #[test]
    fn recorded_collisions_never_silently_replace_a_result() {
        let current = combined(vec![profiled("alpha", "1", "false")]);
        for order in [["true", "false"], ["false", "true"], ["true", "true"]] {
            let older = combined(vec![
                profiled("alpha", "1", order[0]),
                profiled("alpha", "2", order[1]),
            ]);
            for (before, after) in [(&older, &current), (&current, &older)] {
                let (rows, counts) = super::compare(before, after);
                assert_eq!(counts.get("inconclusive"), Some(&3));
                assert_eq!(rows.len(), 3);
                assert!(rows.iter().all(|r| r["reason"] == "duplicate"));
                assert!(
                    rows.iter()
                        .all(|r| r["before"].is_null() != r["after"].is_null())
                );
            }
        }
    }

    #[test]
    fn recorded_different_or_partial_origins_are_not_a_match() {
        let old = combined(vec![profiled("alpha", "1", "true")]);
        for new in [
            combined(vec![profiled("beta", "1", "false")]),
            report(vec![row("oval:fixture:def:1", "1", "1", "false")]),
        ] {
            let (rows, counts) = super::compare(&old, &new);
            assert_eq!(counts.get("inconclusive"), Some(&2));
            assert!(rows.iter().all(|r| r["reason"] == "origin"));
        }
        for (field, bad) in [
            ("source_profile", Value::Null),
            ("source_profile", json!(" alpha ")),
            ("source_instance", Value::Null),
            ("source_instance", json!("0")),
            ("source_instance", json!(1)),
        ] {
            let mut one = old.clone();
            one["results"][0][field] = bad;
            let mut two = one.clone();
            two["results"][0]["result"] = json!("false");
            let (rows, counts) = super::compare(&one, &two);
            assert_eq!(counts.get("inconclusive"), Some(&2));
            assert!(rows.iter().all(|r| r["reason"] == "origin"));
        }
    }

    #[test]
    fn recorded_profile_revision_must_be_unique_and_valid() {
        let old = combined(vec![profiled("alpha", "1", "true")]);
        let part = &old["evaluation"]["parts"][0];
        for parts in [
            Value::Null,
            json!([]),
            json!([{}]),
            json!([part, part]),
            json!([{"profile":"alpha", "rules_sha256":"bad"}]),
        ] {
            let mut new = combined(vec![profiled("alpha", "1", "false")]);
            new["evaluation"]["parts"] = parts;
            let (rows, _) = super::compare(&old, &new);
            assert_eq!(rows[0]["reason"], "catalogs");
        }
    }

    #[test]
    fn recorded_facts_time_precedes_the_export_time_without_a_digest() {
        let mut old = combined(vec![profiled("alpha", "1", "true")]);
        let mut new = combined(vec![profiled("alpha", "1", "false")]);
        old["evaluation"]["facts_at"] = json!("2026-10-02T14:00:00+04:00");
        new["evaluation"]["facts_at"] = json!("2026-10-02T09:50:00Z");
        assert_eq!(super::compare(&old, &new).0[0]["reason"], "chronology");
        let mut old = report(vec![row("oval:fixture:def:1", "1", "1", "true")]);
        let mut new = report(vec![row("oval:fixture:def:1", "1", "1", "false")]);
        old["evaluation"] = json!({"definitions_sha256": "a".repeat(64)});
        new["evaluation"] = json!({"definitions_sha256": "A".repeat(64)});
        assert_eq!(super::compare(&old, &new).0[0]["status"], "resolved");
    }

    #[test]
    fn recorded_origin_does_not_disappear_with_a_missing_parts_list() {
        let unmarked = row("oval:fixture:def:1", "1", "2", "true");
        let new = report(vec![row("oval:fixture:def:1", "1", "2", "false")]);
        let mut by_digest = report(vec![unmarked.clone()]);
        by_digest["results_sha256"] = json!({"alpha":"a".repeat(64)});
        let mut by_policy = report(vec![unmarked.clone()]);
        by_policy["policy_results"] = json!([profiled("alpha", "1", "true")]);
        for old in [
            by_digest,
            by_policy,
            report(vec![profiled("alpha", "1", "true"), unmarked]),
            combined(vec![profiled("alpha", "2", "true")]),
        ] {
            let (rows, counts) = super::compare(&old, &new);
            assert!(!counts.contains_key("resolved"));
            assert_eq!(rows.len(), old["results"].as_array().unwrap().len() + 1);
            assert!(rows.iter().all(|r| r["reason"] == "origin"));
        }
    }

    #[test]
    fn recorded_incompatible_or_broken_declarations_are_inconclusive() {
        for (a, b) in [
            (json!({"definitions_sha256":"a".repeat(64)}), json!({})),
            (
                json!({"definitions_sha256":"x"}),
                json!({"definitions_sha256":"x"}),
            ),
            (
                json!({"definitions_sha256":"a".repeat(64)}),
                json!({"definitions_sha256":123}),
            ),
            (Value::Null, json!({})),
        ] {
            let mut old = report(vec![row("oval:fixture:def:1", "1", "1", "true")]);
            let mut new = report(vec![row("oval:fixture:def:1", "1", "1", "false")]);
            old["evaluation"] = a;
            new["evaluation"] = b;
            assert_eq!(super::compare(&old, &new).0[0]["reason"], "catalogs");
        }
        for outcome in ["true", "false"] {
            let old = combined(vec![profiled("alpha", "1", "true")]);
            let new = combined(vec![profiled("alpha", "1", outcome)]);
            let alpha = &new["evaluation"]["parts"][0];
            let mut unsupported = new.clone();
            unsupported["evaluation"]["parts"] = json!([new["evaluation"]["parts"][1]]);
            let mut repeated = new.clone();
            repeated["evaluation"]["parts"] = json!([alpha, alpha]);
            let mut conflict = new.clone();
            conflict["evaluation"]["parts"][0]["signature"] = json!({"profile":"beta"});
            let mut digest = new.clone();
            digest["results_sha256"] = json!({"alpha":"d".repeat(64)});
            digest["evaluation"]["parts"][0]["results_sha256"] = json!("e".repeat(64));
            for value in [unsupported, repeated, conflict, digest] {
                let (rows, counts) = super::compare(&old, &value);
                assert_eq!(counts.get("inconclusive"), Some(&1));
                assert_eq!(rows[0]["reason"], "catalogs");
            }
        }
    }

    #[test]
    fn recorded_identical_result_digests_cannot_explain_different_outcomes() {
        let mut old = combined(vec![profiled("alpha", "1", "true")]);
        let mut new = combined(vec![profiled("alpha", "1", "false")]);
        for (report, digit) in [(&mut old, "c"), (&mut new, "C")] {
            report["results_sha256"] = json!({"alpha":digit.repeat(64)});
            report["evaluation"]["parts"][0]["results_sha256"] = json!(digit.repeat(64));
        }
        let (changes, counts) = super::compare(&old, &new);
        assert_eq!(counts.get("inconclusive"), Some(&1));
        assert_eq!(changes[0]["reason"], "conflict");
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
        old["evaluation"] =
            json!({"facts_sha256": "ab".repeat(32), "definitions_sha256": "c".repeat(64)});
        new["evaluation"] =
            json!({"facts_sha256": "AB".repeat(32), "definitions_sha256": "c".repeat(64)});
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
    fn recorded_chronology_preserves_arbitrary_decimal_precision() {
        let long = format!("2026-01-01T00:00:10.{}", "0".repeat(5000));
        let a = format!("{long}1Z");
        let b = format!("{long}2Z");
        for (earlier, later) in [
            ("2026-01-01T00:00:10Z", "2026-01-01T00:00:10.0000001Z"),
            ("2026-01-01T00:00:10Z", "2026-01-01T00:00:10.0000000001Z"),
            (
                "2026-01-01T00:00:10.1234567891Z",
                "2025-12-31t16:00:10.1234567892-08:00",
            ),
            (
                "2026-01-01T00:00:10.12z",
                "2026-01-01T05:30:10.1200000000000001+05:30",
            ),
            ("2026-01-01T00:00:10Z", "2026-01-01t00:00:11z"),
            (a.as_str(), b.as_str()),
            (
                "2016-12-31T23:59:59.9999999999Z",
                "2017-01-01T00:59:60+01:00",
            ),
            ("2016-12-31T23:59:60.9Z", "2017-01-01T00:00:00Z"),
        ] {
            for legacy in [true, false] {
                let recorded = |stamp: &str, result: &str| {
                    if legacy {
                        let mut value = report(vec![row("oval:fixture:def:1", "1", "1", result)]);
                        value["completed_at"] = json!(stamp);
                        value
                    } else {
                        let mut value = combined(vec![profiled("alpha", "1", result)]);
                        value["evaluation"]["facts_at"] = json!(stamp);
                        value
                    }
                };
                let old = recorded(later, "true");
                let new = recorded(earlier, "false");
                let (rows, counts) = super::compare(&old, &new);
                assert_eq!(counts.get("inconclusive"), Some(&1));
                assert_eq!(rows[0]["reason"], "chronology");
                assert_eq!(super::compare(&new, &old).1.get("introduced"), Some(&1));
            }
        }
    }

    #[test]
    fn recorded_times_accept_padding_and_require_a_valid_offset() {
        for (a, b) in [
            (
                "2026-01-01T00:00:00.1Z",
                "2025-12-31t20:30:00.100000000000-03:30",
            ),
            ("2026-01-01T00:00:00Z", "2026-01-01t00:00:00.00000000z"),
        ] {
            let first = json!({"completed_at": a});
            let second = json!({"completed_at": b});
            assert!(super::evidence_time(&first).is_some());
            assert_eq!(super::evidence_time(&first), super::evidence_time(&second));
        }
        for invalid in [
            "",
            "2026-01-01T20:20:00",
            "2026-01-01 20:20:00Z",
            "2026-01-01T20:20:00.1+01:60",
            "2026-01-01T20:20:00,1Z",
            "2026-01-01T20:20:00.Z",
            "2026-01-01T20:20:00+0100",
            "2026-01-01T20:20:60Z",
            "2026-02-29T00:00:00Z",
        ] {
            assert!(super::evidence_time(&json!({"completed_at": invalid})).is_none());
        }
        for meta in [
            json!({"facts_at": null}),
            json!({"facts_sha256": "a".repeat(64)}),
        ] {
            let value = json!({"completed_at":"2026-01-01T00:00:00Z", "evaluation":meta});
            assert!(super::evidence_time(&value).is_none());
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
