use std::{collections::BTreeSet, net::IpAddr};

use ipnet::IpNet;
use postgres::GenericClient;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{auth::AuthError, canonical, network, projects, sessions::Session};

pub(crate) const VERSION: i32 = 1;
pub(crate) const MAX_POLICY: usize = 64 * 1024;
pub(crate) const EXAMPLE_LOG: &[u8] = br#"{"id.orig_h":"192.0.2.10","id.resp_h":"192.0.2.80","id.resp_p":8443,"proto":"tcp","conn_state":"SF","history":"ShADadfF"}
{"id.orig_h":"192.0.2.10","id.resp_h":"192.0.2.80","id.resp_p":443,"proto":"tcp","conn_state":"S1","history":"ShADad"}
{"id.orig_h":"192.0.2.10","id.resp_h":"192.0.2.80","id.resp_p":8080,"proto":"tcp","conn_state":"S0","history":"S"}
"#;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    name: String,
    src: String,
    dst: String,
    dst_port: Option<u16>,
    expected: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema_version: i32,
    name: String,
    rules: Vec<Rule>,
}

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= 100
        && value.trim() == value
        && !value.chars().any(|ch| ch <= '\u{1f}' || ch == '\u{7f}')
}

fn parsed_network(value: &str) -> Result<IpNet, AuthError> {
    if value.len() > 64 || value.contains('%') {
        return Err(invalid("Укажите IPv4, IPv6 или подсеть в формате CIDR."));
    }
    value
        .parse()
        .map_err(|_| invalid("Укажите IPv4, IPv6 или подсеть в формате CIDR."))
}

fn overlaps(left: IpNet, right: IpNet) -> bool {
    left.contains(&right.network()) || right.contains(&left.network())
}

fn validate(policy: &Policy) -> Result<(), AuthError> {
    if policy.schema_version != 1
        || !valid_label(&policy.name)
        || !(1..=48).contains(&policy.rules.len())
    {
        return Err(invalid(
            "Проверьте версию, название и количество правил политики.",
        ));
    }
    let mut names = BTreeSet::new();
    let mut parsed: Vec<(&Rule, IpNet, IpNet)> = Vec::new();
    for rule in &policy.rules {
        if !valid_label(&rule.name) || !names.insert(&rule.name) {
            return Err(invalid("Названия правил должны различаться."));
        }
        if rule.dst_port == Some(0) || !matches!(rule.expected.as_str(), "allow" | "deny") {
            return Err(invalid("Проверьте порт и ожидаемый результат правила."));
        }
        let src = parsed_network(&rule.src)?;
        let dst = parsed_network(&rule.dst)?;
        if src.addr().is_ipv4() != dst.addr().is_ipv4() {
            return Err(invalid(
                "Адреса источника и получателя должны быть из одного семейства.",
            ));
        }
        for (previous, old_src, old_dst) in &parsed {
            if previous.expected != rule.expected
                && overlaps(*old_src, src)
                && overlaps(*old_dst, dst)
                && (previous.dst_port.is_none()
                    || rule.dst_port.is_none()
                    || previous.dst_port == rule.dst_port)
            {
                return Err(invalid(
                    "Разрешение и запрет пересекаются. Уточните сети или порт.",
                ));
            }
        }
        parsed.push((rule, src, dst));
    }
    Ok(())
}

pub(crate) fn parse(data: &[u8]) -> Result<Value, AuthError> {
    if data.is_empty() || data.len() > MAX_POLICY {
        return Err(invalid("Файл политики пуст или превышает 64 КиБ."));
    }
    let text =
        std::str::from_utf8(data).map_err(|_| invalid("Не удалось прочитать JSON политики."))?;
    let policy: Policy = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|_| invalid("Не удалось прочитать JSON политики."))?;
    validate(&policy)?;
    serde_json::to_value(policy).map_err(|_| AuthError::Unavailable)
}

pub(crate) fn example_policy() -> Value {
    json!({"schema_version": 1, "name": "Граница рабочих станций и серверов", "rules": [
        {"name": "Изоляция серверного сервиса", "src": "192.0.2.0/26", "dst": "192.0.2.64/26", "dst_port": 8443, "expected": "deny"},
        {"name": "Разрешённое соединение с приложением", "src": "192.0.2.0/26", "dst": "192.0.2.64/26", "dst_port": 443, "expected": "allow"},
        {"name": "Изоляция служебного порта", "src": "192.0.2.0/26", "dst": "192.0.2.64/26", "dst_port": 8080, "expected": "deny"},
    ]})
}

pub(crate) fn evaluate(policy: &Value, evidence: &Value) -> Value {
    let established = evidence
        .get("established")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let flows: Vec<_> = established
        .iter()
        .filter_map(|record| {
            Some((
                record["src"].as_str()?.parse::<IpAddr>().ok()?,
                record["dst"].as_str()?.parse::<IpAddr>().ok()?,
                record,
            ))
        })
        .collect();
    let mut outcomes = Vec::new();
    for rule in policy["rules"].as_array().into_iter().flatten() {
        let (Ok(src), Ok(dst)) = (
            parsed_network(rule["src"].as_str().unwrap_or("")),
            parsed_network(rule["dst"].as_str().unwrap_or("")),
        ) else {
            continue;
        };
        let port = rule["dst_port"].as_u64();
        let matching: Vec<_> = flows
            .iter()
            .filter(|(source, target, record)| {
                src.contains(source)
                    && dst.contains(target)
                    && port.is_none_or(|port| record["port"].as_u64() == Some(port))
            })
            .map(|(_, _, record)| (*record).clone())
            .collect();
        let (status, reason) = if matching.is_empty() {
            (
                "unknown",
                if evidence.is_null() {
                    "no_directional_evidence"
                } else {
                    "no_match"
                },
            )
        } else if rule["expected"] == "deny" {
            ("violation", "established_under_deny")
        } else {
            ("observed", "established_under_allow")
        };
        outcomes.push(json!({"status": status, "reason": reason, "count": matching.len(), "samples": matching.into_iter().take(8).collect::<Vec<_>>() }));
    }
    json!({"log_rows": evidence.get("rows").cloned().unwrap_or(Value::Null), "established_rows": established.len(), "outcomes": outcomes})
}

pub(crate) fn assess(
    user: &Session,
    project: &str,
    observation: &str,
    data: &[u8],
) -> Result<String, AuthError> {
    let policy = parse(data)?;
    let mut db = crate::db::connect_from_environment()?;
    let mut tx = db.transaction()?;
    projects::access(&mut tx, user, project, &["administrator", "operator"])?;
    let training: bool = tx
        .query_one(
            "SELECT training FROM projects WHERE id = $1::text::uuid",
            &[&project],
        )?
        .get(0);
    if training {
        return Err(invalid("Для проверки политики выберите рабочий проект."));
    }
    let row = tx
        .query_opt(
            "SELECT summary->'tcp_evidence' FROM network_observations
        WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND source = 'zeek-conn'",
            &[&project, &observation],
        )?
        .ok_or(AuthError::NotFound("Журнал Zeek не найден в проекте."))?;
    let evidence: Value = row.get(0);
    let results = evaluate(&policy, &evidence);
    let policy_sha = format!("{:x}", Sha256::digest(data));
    let evidence_sha = canonical::digest(&evidence);
    let saved = tx.query_opt("INSERT INTO segmentation_reports(project_id, observation_id, policy_sha256, evidence_sha256,
        evaluator_version, submitter, policy, results) VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5, $6::text::uuid, $7, $8)
        ON CONFLICT (project_id, observation_id, policy_sha256, evidence_sha256, evaluator_version) DO NOTHING RETURNING id::text",
        &[&project, &observation, &policy_sha, &evidence_sha, &VERSION, &user.id, &policy, &results])?;
    let id = if let Some(row) = saved {
        let id: String = row.get(0);
        tx.execute(
            "INSERT INTO audit_events(project_id, user_id, event, object_id)
            VALUES ($1::text::uuid, $2::text::uuid, 'segmentation_report_created', $3::text::uuid)",
            &[&project, &user.id, &id],
        )?;
        id
    } else {
        tx.query_one("SELECT id::text FROM segmentation_reports WHERE project_id = $1::text::uuid AND observation_id = $2::text::uuid
            AND policy_sha256 = $3 AND evidence_sha256 = $4 AND evaluator_version = $5",
            &[&project, &observation, &policy_sha, &evidence_sha, &VERSION])?.get(0)
    };
    tx.commit()?;
    Ok(id)
}

pub(crate) fn observations(
    db: &mut impl GenericClient,
    project: &str,
) -> Result<Vec<Value>, AuthError> {
    Ok(db.query("SELECT id::text, sha256, to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'), summary ? 'tcp_evidence'
        FROM network_observations WHERE project_id = $1::text::uuid AND source = 'zeek-conn'
        ORDER BY created_at DESC, id LIMIT 20", &[&project])?.into_iter().map(|row| json!({
        "id": row.get::<_, &str>(0), "sha256": row.get::<_, &str>(1), "created_at": row.get::<_, &str>(2), "has_evidence": row.get::<_, bool>(3),
    })).collect())
}

pub(crate) fn demo() -> Result<Value, AuthError> {
    let policy = example_policy();
    let parsed = network::parse_report("zeek-conn", EXAMPLE_LOG)?;
    Ok(
        json!({"policy": policy, "results": evaluate(&policy, &parsed["tcp_evidence"]), "demo": true}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_example_and_rejects_overlap() {
        let selected = demo().unwrap();
        assert_eq!(selected["results"]["outcomes"][0]["status"], "violation");
        assert_eq!(selected["results"]["outcomes"][1]["status"], "observed");
        assert_eq!(selected["results"]["outcomes"][2]["status"], "unknown");
        let overlap = json!({"schema_version": 1, "name": "Конфликт", "rules": [
            {"name": "allow", "src": "192.0.2.0/24", "dst": "192.0.2.0/24", "expected": "allow"},
            {"name": "deny", "src": "192.0.2.0/25", "dst": "192.0.2.0/25", "expected": "deny"},
        ]});
        assert!(parse(overlap.to_string().as_bytes()).is_err());
    }
}
