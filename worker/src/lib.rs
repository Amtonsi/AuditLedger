use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

mod windows_ranges;

pub const PROTOCOL: u8 = 1;
pub const ENGINE: &str = env!("CARGO_PKG_VERSION");
pub const MAX_BODY: u64 = 262_144;

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Platform {
    Windows,
    Linux,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(untagged)]
enum Scalar {
    Bool(bool),
    Integer(i64),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FactState {
    Observed,
    Unavailable,
    Denied,
    Error,
}

#[derive(Debug, Deserialize)]
struct Fact {
    state: FactState,
    value: Option<Scalar>,
}

#[derive(Debug, Deserialize)]
struct Snapshot {
    schema_version: u8,
    platform: Platform,
    facts: BTreeMap<String, Fact>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operator {
    Equal,
    NotEqual,
}

#[derive(Debug, Deserialize)]
struct Rule {
    id: String,
    platforms: Vec<Platform>,
    fact: String,
    operator: Operator,
    expected: Scalar,
}

#[derive(Debug, Deserialize)]
pub struct Input {
    rules: Vec<Rule>,
    disabled: BTreeSet<String>,
    snapshot: Snapshot,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Detected,
    NotDetected,
    NotApplicable,
    Unknown,
    Error,
    Skipped,
}

#[derive(Debug, Serialize)]
pub struct Evaluation<'a> {
    rule_id: &'a str,
    status: Status,
    reason: &'static str,
}

fn outcome(rule: &Rule, facts: &Snapshot, disabled: &BTreeSet<String>) -> (Status, &'static str) {
    if disabled.contains(&rule.id) {
        return (Status::Skipped, "rule_disabled");
    }
    if !rule.platforms.contains(&facts.platform) {
        return (Status::NotApplicable, "platform_mismatch");
    }
    let Some(fact) = facts.facts.get(&rule.fact) else {
        return (Status::Unknown, "missing_fact");
    };
    match (&fact.state, fact.value) {
        (FactState::Observed, Some(actual))
            if std::mem::discriminant(&actual) == std::mem::discriminant(&rule.expected) =>
        {
            let issue = match rule.operator {
                Operator::Equal => actual == rule.expected,
                Operator::NotEqual => actual != rule.expected,
            };
            if issue {
                (Status::Detected, "condition_met")
            } else {
                (Status::NotDetected, "condition_not_met")
            }
        }
        (FactState::Observed | FactState::Error, _) => (Status::Error, "collection_error"),
        (FactState::Unavailable, _) => (Status::Unknown, "fact_unavailable"),
        (FactState::Denied, _) => (Status::Unknown, "fact_denied"),
    }
}

pub fn evaluate(input: &Input) -> Result<Vec<Evaluation<'_>>, &'static str> {
    let unique_ids: BTreeSet<_> = input.rules.iter().map(|rule| &rule.id).collect();
    if input.snapshot.schema_version != 1
        || input.rules.is_empty()
        || input.rules.len() > 200
        || input.rules.len() != unique_ids.len()
        || input.snapshot.facts.len() > 5
    {
        return Err("Unsupported assessment input");
    }
    Ok(input
        .rules
        .iter()
        .map(|rule| {
            let (status, reason) = outcome(rule, &input.snapshot, &input.disabled);
            Evaluation {
                rule_id: &rule.id,
                status,
                reason,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn all_result_states() {
        let rule = &serde_json::from_str::<Value>(include_str!("../../checks/core.json")).unwrap()
            ["rules"][0];
        let cases = [
            (
                "windows",
                false,
                json!({"state":"observed","value":false}),
                Status::Detected,
            ),
            (
                "windows",
                false,
                json!({"state":"observed","value":true}),
                Status::NotDetected,
            ),
            ("linux", false, Value::Null, Status::NotApplicable),
            ("windows", false, json!({"state":"denied"}), Status::Unknown),
            ("windows", false, Value::Null, Status::Unknown),
            ("windows", false, json!({"state":"error"}), Status::Error),
            (
                "windows",
                false,
                json!({"state":"observed","value":0}),
                Status::Error,
            ),
            ("windows", true, Value::Null, Status::Skipped),
        ];
        for (platform, disabled, fact, status) in cases {
            let facts = if fact.is_null() {
                json!({})
            } else {
                json!({"windows.firewall.domain":fact})
            };
            let input: Input = serde_json::from_value(json!({
                "rules": [rule],
                "disabled": if disabled { vec!["WIN-FW-DOMAIN"] } else { vec![] },
                "snapshot":{"schema_version":1, "platform":platform,"facts":facts}
            }))
            .unwrap();
            assert_eq!(evaluate(&input).unwrap()[0].status, status);
        }
    }

    #[test]
    fn built_in_examples_execute() {
        let pack: Value = serde_json::from_str(include_str!("../../checks/core.json")).unwrap();
        for rule in pack["rules"].as_array().unwrap() {
            for example in rule["examples"].as_array().unwrap() {
                let fact = rule["fact"].as_str().unwrap();
                let facts = if example["actual"].is_null() {
                    json!({})
                } else {
                    json!({(fact): {"state": "observed", "value": example["actual"]}})
                };
                let input: Input = serde_json::from_value(json!({
                    "rules": [rule], "disabled": [],
                    "snapshot": {"schema_version":1,"platform":rule["platforms"][0],"facts":facts}
                }))
                .unwrap();
                let outcome = serde_json::to_value(&evaluate(&input).unwrap()[0]).unwrap();
                assert_eq!(outcome["status"], example["status"], "{}", rule["id"]);
            }
        }
    }
}
