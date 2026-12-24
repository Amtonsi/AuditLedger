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
    facts: BTreeMap<String, Fact>,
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
