use std::collections::BTreeMap;

use chrono::{DateTime, FixedOffset, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::AuthError;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Platform {
    Windows,
    Linux,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
enum Collector {
    #[serde(rename = "auditledger-local/1")]
    Local,
    #[serde(rename = "synthetic-test/1")]
    Synthetic,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum State {
    Observed,
    Unavailable,
    Denied,
    Error,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Fact {
    state: State,
    value: Option<Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    schema_version: u8,
    platform: Platform,
    collector: Collector,
    captured_at: String,
    os_release: String,
    architecture: String,
    #[serde(deserialize_with = "unique_facts")]
    facts: BTreeMap<String, Fact>,
}

// Ordinary map deserialization overwrites an earlier field with the same
// decoded name. Check the raw object before constructing either input form.
fn unique_facts<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, Fact>, D::Error> {
    let value = crate::applicability::StrictJson::deserialize(deserializer)?.0;
    serde_json::from_value(value).map_err(serde::de::Error::custom)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunInput {
    pub asset_id: String,
    pub snapshot: Snapshot,
    #[serde(default)]
    pub disabled: Vec<String>,
}

impl Snapshot {
    pub(crate) fn synthetic(&self) -> bool {
        matches!(self.collector, Collector::Synthetic)
    }

    pub(crate) fn validate(&mut self) -> Result<(), AuthError> {
        if self.schema_version != 1
            || !machine_label(&self.os_release, 100, b"._ +()-")
            || !machine_label(&self.architecture, 32, b"._-")
            || self.facts.len() > 5
        {
            return Err(invalid("Неверный формат снимка."));
        }
        let parsed = DateTime::<FixedOffset>::parse_from_rfc3339(&self.captured_at)
            .map_err(|_| invalid("Укажите время сбора с часовым поясом."))?;
        if parsed > Utc::now() + chrono::Duration::minutes(5) {
            return Err(invalid("Время сбора снимка находится в будущем."));
        }
        self.captured_at = parsed.to_rfc3339_opts(
            if parsed.timestamp_subsec_micros() == 0 {
                SecondsFormat::Secs
            } else {
                SecondsFormat::Micros
            },
            true,
        );
        for (key, fact) in &self.facts {
            let valid_key = match self.platform {
                Platform::Windows => matches!(
                    key.as_str(),
                    "windows.firewall.domain"
                        | "windows.firewall.private"
                        | "windows.firewall.public"
                ),
                Platform::Linux => matches!(key.as_str(), "linux.aslr" | "linux.ipv4_forwarding"),
            };
            if !valid_key
                || (fact.state == State::Observed)
                    != fact.value.as_ref().is_some_and(|value| !value.is_null())
            {
                return Err(invalid(
                    "Факт снимка несовместим с платформой или состоянием.",
                ));
            }
            if fact.state == State::Observed {
                let valid_value = match (key.as_str(), self.platform) {
                    (_, Platform::Windows) => {
                        fact.value.as_ref().and_then(Value::as_bool).is_some()
                    }
                    ("linux.aslr", Platform::Linux) => {
                        matches!(fact.value.as_ref().and_then(Value::as_i64), Some(0..=2))
                    }
                    (_, Platform::Linux) => {
                        matches!(fact.value.as_ref().and_then(Value::as_i64), Some(0..=1))
                    }
                };
                if !valid_value {
                    return Err(invalid("Неверное значение факта в снимке."));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn captured_at(&self) -> &str {
        &self.captured_at
    }
}

fn machine_label(value: &str, max: usize, symbols: &[u8]) -> bool {
    (1..=max).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || symbols.contains(&byte))
}

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example(fields: &str) -> String {
        format!(
            r#"{{"schema_version":1,"platform":"windows","collector":"synthetic-test/1",
                "captured_at":"2000-01-01T12:00:00Z","os_release":"Sample",
                "architecture":"example","facts":{{{fields}}}}}"#
        )
    }

    #[test]
    fn file_and_wrapped_json_do_not_overwrite_duplicate_names() {
        for fields in [
            r#""item":{"state":"error"},"item":{"state":"denied"}"#,
            r#""item":{"state":"error"},"it\u0065m":{"state":"error"}"#,
            r#""item":{"state":"error","state":"denied"}"#,
        ] {
            let file = example(fields);
            assert!(serde_json::from_str::<Snapshot>(&file).is_err());
            let wrapped = format!(r#"{{"asset_id":"example","snapshot":{file}}}"#);
            assert!(serde_json::from_str::<RunInput>(&wrapped).is_err());
        }
    }

    #[test]
    fn distinct_plain_values_survive_decoding() {
        let doc = example(
            r#""one":{"state":"observed","value":false},"two":{"state":"observed","value":0}"#,
        );
        let parsed: Snapshot = serde_json::from_str(&doc).unwrap();
        assert_eq!(parsed.facts.len(), 2);
        assert_eq!(parsed.facts["one"].value, Some(Value::Bool(false)));
        assert_eq!(parsed.facts["two"].value, Some(Value::from(0)));
        let empty: Snapshot = serde_json::from_str(&example("")).unwrap();
        assert!(empty.facts.is_empty());
    }
}
