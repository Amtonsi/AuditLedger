use std::{collections::BTreeMap, fmt::Write as _, path::Path};

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signer as _, SigningKey, pkcs8::DecodePrivateKey};
use postgres::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{auth::AuthError, canonical, snapshot_storage};

pub(crate) const MAX_PACKAGE: usize = 8 * 1024 * 1024;
const MAX_FINDINGS: usize = 24_000;

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}
fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

fn clean(value: &str, single_line: bool) -> String {
    let cleaned = value
        .chars()
        .map(|character| match character {
            '\u{0}'..='\u{8}'
            | '\u{b}'
            | '\u{c}'
            | '\u{e}'..='\u{1f}'
            | '\u{fffe}'
            | '\u{ffff}' => '\u{fffd}',
            other => other,
        })
        .collect::<String>();
    let cleaned = if single_line {
        cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
    } else {
        cleaned
    };
    cleaned
        .chars()
        .take(if single_line { 160 } else { 640 })
        .collect()
}

fn escaped(value: &str) -> String {
    clean(value, false)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Finding {
    pub identifier: String,
    pub status: String,
    pub kind: String,
    pub title: String,
    pub references: Vec<String>,
    pub detail: String,
    pub version: String,
    pub instance: String,
}

impl Finding {
    fn new(identifier: String, status: String, kind: &str) -> Self {
        Self {
            identifier,
            status,
            kind: kind.into(),
            title: String::new(),
            references: Vec::new(),
            detail: String::new(),
            version: String::new(),
            instance: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Node {
    pub asset: String,
    pub source: String,
    pub source_key: String,
    pub kind: String,
    pub platform: Option<String>,
    pub status: i32,
    pub imported: bool,
    pub evaluated: bool,
    pub report_id: Option<String>,
    pub input_sha256: Option<String>,
    pub message: String,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Report {
    pub origin_project: String,
    pub run: String,
    pub title: String,
    pub scope: String,
    pub started: DateTime<Utc>,
    pub finished: DateTime<Utc>,
    pub catalogs: BTreeMap<String, String>,
    pub nodes: Vec<Node>,
}

impl Report {
    pub(crate) fn counts(&self) -> BTreeMap<&'static str, usize> {
        BTreeMap::from([
            ("nodes", self.nodes.len()),
            (
                "received",
                self.nodes
                    .iter()
                    .filter(|node| node.report_id.is_some())
                    .count(),
            ),
            (
                "failed",
                self.nodes
                    .iter()
                    .filter(|node| node.report_id.is_none())
                    .count(),
            ),
            (
                "findings",
                self.nodes.iter().map(|node| node.findings.len()).sum(),
            ),
        ])
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SiemTemplate {
    pub id: String,
    pub name: String,
    pub selection: String,
    pub titles: bool,
    pub references_enabled: bool,
    pub diagnostics: bool,
    pub policies: bool,
}

fn references(value: &Value, primary: Option<&str>, identifier: &str) -> Vec<String> {
    let mut result = Vec::new();
    if let Some(values) = value.as_array() {
        for reference in values.iter().filter_map(Value::as_str) {
            let reference = clean(reference, true);
            if !reference.is_empty() && !result.contains(&reference) {
                result.push(reference);
            }
        }
    }
    for reference in [primary, Some(identifier)].into_iter().flatten() {
        let reference = clean(reference, true);
        if !reference.is_empty() && !result.contains(&reference) {
            result.push(reference);
        }
    }
    result.truncate(16);
    result
}

fn finding_rows(origin: &str, evidence: &Value) -> Vec<Finding> {
    let mut findings = Vec::new();
    match origin {
        "windows-snapshot" => {
            let audit = evidence
                .get("report")
                .and_then(|report| report.get("audit"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            for key in ["vulnerability_matches", "bdu_only", "applicability_review"] {
                for item in audit
                    .get(key)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let assessment = item.get("applicability").unwrap_or(item);
                    let identifier = text(item.get("id").unwrap_or(&Value::Null)).to_owned();
                    let status = match text(assessment.get("status").unwrap_or(&Value::Null)) {
                        "confirmed" => "affected",
                        "not_applicable" => "not applicable",
                        _ => "unknown",
                    };
                    let mut finding =
                        Finding::new(identifier.clone(), status.into(), "vulnerability");
                    finding.title = clean(
                        item.get("title")
                            .or_else(|| item.get("product"))
                            .map(text)
                            .unwrap_or(""),
                        false,
                    );
                    let primary = item
                        .get("primary_bdu")
                        .and_then(|value| value.get("id"))
                        .and_then(Value::as_str);
                    finding.references = references(&Value::Null, primary, &identifier);
                    finding.detail = clean(assessment.get("reason").map(text).unwrap_or(""), false);
                    finding.version = clean(item.get("version").map(text).unwrap_or(""), true);
                    findings.push(finding);
                }
            }
        }
        "inventory" => {
            for result in evidence
                .get("results")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let identifier = text(result.get("reference").unwrap_or(&Value::Null)).to_owned();
                let mut finding = Finding::new(
                    identifier.clone(),
                    text(result.get("status").unwrap_or(&Value::Null)).into(),
                    "applicability",
                );
                finding.references = references(&Value::Null, None, &identifier);
                finding.detail = clean(result.get("reason").map(text).unwrap_or(""), false);
                findings.push(finding);
            }
        }
        _ => {
            let report = evidence.get("report").cloned().unwrap_or_else(|| json!({}));
            for key in ["results", "policy_results"] {
                for entry in report
                    .get(key)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let mut finding = Finding::new(
                        text(entry.get("id").unwrap_or(&Value::Null)).into(),
                        text(entry.get("result").unwrap_or(&Value::Null)).into(),
                        entry
                            .get("class")
                            .and_then(Value::as_str)
                            .unwrap_or("vulnerability"),
                    );
                    finding.title = clean(entry.get("title").map(text).unwrap_or(""), false);
                    finding.references =
                        references(entry.get("references").unwrap_or(&Value::Null), None, "");
                    finding.version = entry
                        .get("version")
                        .map(|value| match value {
                            Value::String(value) => value.clone(),
                            _ => value.to_string(),
                        })
                        .unwrap_or_default();
                    finding.instance = entry
                        .get("instance")
                        .map(|value| match value {
                            Value::String(value) => value.clone(),
                            _ => value.to_string(),
                        })
                        .unwrap_or_default();
                    findings.push(finding);
                }
            }
        }
    }
    findings
}

pub(crate) fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.char_indices().all(|(index, character)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                character == '-'
            } else {
                character.is_ascii_hexdigit()
            }
        })
}

fn report_reference(project: &str, entry: &Value) -> Result<(String, Option<String>), AuthError> {
    let origin = text(entry.get("origin").unwrap_or(&Value::Null));
    let (route, parameter, group) = match origin {
        "windows-snapshot" => ("managed-inventory", "report", "windows"),
        "inventory" => ("applicability", "report_id", "inventory"),
        "oval-results" | "oval-syschar" => ("node-reports", "report_id", "oval"),
        _ => return Err(invalid("Неизвестный формат сохранённой оценки узла.")),
    };
    let link = text(entry.get("link").unwrap_or(&Value::Null));
    if link.is_empty() {
        return Ok((group.into(), None));
    }
    let prefix = format!("/projects/{project}/network/{route}?{parameter}=");
    let identifier = link
        .strip_prefix(&prefix)
        .filter(|identifier| valid_uuid(identifier))
        .ok_or_else(|| invalid("Ссылка на сохранённую оценку узла недействительна."))?;
    Ok((group.into(), Some(identifier.into())))
}

struct Evidence {
    asset: String,
    platform: Option<String>,
    digest: String,
    body: Value,
}

fn evidence(
    database: &mut Client,
    project: &str,
    operation: &str,
    origin: &str,
    report: &str,
) -> Result<Option<Evidence>, AuthError> {
    match origin {
        "inventory" => {
            let row = database.query_opt("SELECT asset, input_sha256, results, inventory #>> '{import_source,platform}'
                FROM applicability_reports WHERE project_id = $1::text::uuid AND id = $2::text::uuid", &[&project, &report])?;
            Ok(row.map(|row| Evidence {
                asset: row.get(0),
                platform: row.get(3),
                digest: row.get(1),
                body: json!({"results":row.get::<_, Value>(2)}),
            }))
        }
        "oval-results" | "oval-syschar" => {
            let row = database.query_opt(
                "SELECT asset, input_sha256, report, platform FROM oval_reports
                WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
                &[&project, &report],
            )?;
            Ok(row.map(|row| Evidence {
                asset: row.get(0),
                platform: row.get(3),
                digest: row.get(1),
                body: json!({"report":row.get::<_, Value>(2)}),
            }))
        }
        "windows-snapshot" => {
            let Some(row) = database.query_opt("SELECT host(asset), report, sha256, platform FROM managed_inventory_snapshots
                WHERE project_id = $1::text::uuid AND operation_id = $2::text::uuid AND id = $3::text::uuid",
                &[&project, &operation, &report])? else { return Ok(None) };
            let asset = row.get::<_, String>(0);
            let digest = row.get::<_, String>(2);
            let opened = snapshot_storage::open(
                &row.get::<_, Value>(1),
                project,
                operation,
                &asset,
                &digest,
            )?;
            Ok(Some(Evidence {
                asset,
                platform: row.get(3),
                digest,
                body: json!({"report":opened}),
            }))
        }
        _ => Err(invalid("Неизвестный формат сохранённой оценки узла.")),
    }
}

pub(crate) fn local_report(
    database: &mut Client,
    project: &str,
    run: &str,
) -> Result<Report, AuthError> {
    let saved = database.query_opt("SELECT payload, result, started_at, finished_at FROM server_operations
        WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND status = 'completed' AND result ? 'stages'",
        &[&project, &run])?.ok_or(AuthError::NotFound("Сводный отчёт запуска не найден."))?;
    let payload = saved.get::<_, Value>(0);
    let result = saved.get::<_, Value>(1);
    let outcomes = result
        .get("outcomes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if outcomes.len() > 128 {
        return Err(invalid(
            "Отчёт превышает лимит узлов. Сузьте область задания.",
        ));
    }
    let mut nodes = Vec::new();
    let mut count = 0usize;
    for entry in &outcomes {
        let origin = text(entry.get("origin").unwrap_or(&Value::Null));
        let (_, identifier) = report_reference(project, entry)?;
        let asset = clean(entry.get("asset").map(text).unwrap_or(""), true);
        let evidence = identifier
            .as_deref()
            .map(|id| {
                evidence(database, project, run, origin, id).and_then(|found| {
                    found.ok_or_else(|| invalid("Сохранённая оценка узла недоступна для экспорта."))
                })
            })
            .transpose()?;
        if evidence.as_ref().is_some_and(|found| found.asset != asset) {
            return Err(invalid("Сохранённая оценка узла недоступна для экспорта."));
        }
        let findings = evidence
            .as_ref()
            .map(|found| finding_rows(origin, &found.body))
            .unwrap_or_default();
        count = count.saturating_add(findings.len());
        if count > MAX_FINDINGS {
            return Err(invalid(
                "Отчёт превышает лимит результатов. Сузьте область задания.",
            ));
        }
        nodes.push(Node {
            asset,
            source: clean(entry.get("source").map(text).unwrap_or(""), true),
            source_key: clean(entry.get("source_key").map(text).unwrap_or(""), true),
            kind: if origin == "windows-snapshot" {
                "inventory".into()
            } else {
                origin.into()
            },
            platform: evidence.as_ref().and_then(|found| found.platform.clone()),
            status: entry.get("status").and_then(Value::as_i64).unwrap_or(500) as i32,
            imported: entry
                .get("imported")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            evaluated: entry
                .get("evaluated")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            report_id: identifier,
            input_sha256: evidence.as_ref().map(|found| found.digest.clone()),
            message: clean(entry.get("message").map(text).unwrap_or(""), false),
            findings,
        });
    }
    let catalogs = result
        .get("catalogs")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(name, revision)| {
            revision
                .as_str()
                .map(|revision| (name.clone(), revision.into()))
        })
        .collect();
    Ok(Report {
        origin_project: project.into(),
        run: run.into(),
        title: clean(
            payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("Снимки из папки"),
            true,
        ),
        scope: clean(
            &payload
                .get("scope")
                .and_then(Value::as_str)
                .filter(|scope| !scope.is_empty())
                .map(str::to_owned)
                .or_else(|| {
                    payload
                        .get("folder")
                        .and_then(Value::as_str)
                        .map(|folder| format!("Папка «{folder}»"))
                })
                .unwrap_or_default(),
            true,
        ),
        started: saved
            .get::<_, Option<DateTime<Utc>>>(2)
            .ok_or(AuthError::Unavailable)?,
        finished: saved
            .get::<_, Option<DateTime<Utc>>>(3)
            .ok_or(AuthError::Unavailable)?,
        catalogs,
        nodes,
    })
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Envelope {
    pub version: String,
    pub report: Report,
    pub public_key: String,
    pub signature: String,
    #[serde(skip)]
    signed_body: Vec<u8>,
}

fn valid_text(value: &str, maximum: usize, single_line: bool) -> bool {
    value.chars().count() <= maximum && !value.chars().any(|character| {
        character == '\u{7f}'
            || matches!(character, '\u{fffe}' | '\u{ffff}')
            || (single_line && character <= '\u{1f}')
            || (!single_line
                && matches!(character, '\u{0}'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}'))
    })
}

fn hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_report(report: &Report) -> Result<(), AuthError> {
    let malformed = || invalid("Файл не соответствует формату пакета AuditLedger.");
    if !valid_uuid(&report.origin_project)
        || !valid_uuid(&report.run)
        || !valid_text(&report.title, 160, true)
        || !valid_text(&report.scope, 160, true)
        || report.started > report.finished
        || report.nodes.len() > 128
        || report.catalogs.iter().any(|(name, revision)| {
            !matches!(name.as_str(), "bdu" | "bda" | "cve") || !valid_uuid(revision)
        })
    {
        return Err(malformed());
    }
    let mut findings_count = 0usize;
    for node in &report.nodes {
        if !valid_text(&node.asset, 160, true)
            || !valid_text(&node.source, 160, true)
            || !valid_text(&node.source_key, 160, true)
            || !valid_text(&node.message, 640, false)
            || !matches!(
                node.kind.as_str(),
                "inventory" | "oval-results" | "oval-syschar"
            )
            || !matches!(node.platform.as_deref(), None | Some("windows" | "linux"))
            || !(100..=599).contains(&node.status)
            || node.report_id.as_deref().is_some_and(|id| !valid_uuid(id))
            || node
                .input_sha256
                .as_deref()
                .is_some_and(|digest| !hex_digest(digest))
            || node.report_id.is_some() != node.input_sha256.is_some()
            || (node.report_id.is_some() && (!node.imported || node.status != 200))
            || (node.report_id.is_none() && (!node.findings.is_empty() || node.evaluated))
        {
            return Err(malformed());
        }
        findings_count = findings_count.saturating_add(node.findings.len());
        if findings_count > MAX_FINDINGS {
            return Err(malformed());
        }
        for finding in &node.findings {
            if !valid_text(&finding.identifier, 160, true)
                || !valid_text(&finding.title, 640, false)
                || !valid_text(&finding.detail, 640, false)
                || !valid_text(&finding.version, 160, true)
                || !valid_text(&finding.instance, 160, true)
                || finding.references.len() > 16
                || finding
                    .references
                    .iter()
                    .any(|reference| !valid_text(reference, 160, true))
                || !matches!(
                    finding.kind.as_str(),
                    "vulnerability" | "applicability" | "patch" | "compliance"
                )
                || !matches!(
                    finding.status.as_str(),
                    "affected"
                        | "unaffected"
                        | "true"
                        | "false"
                        | "unknown"
                        | "error"
                        | "not evaluated"
                        | "not applicable"
                )
            {
                return Err(malformed());
            }
        }
    }
    Ok(())
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect()
}

pub(crate) fn decode(data: &[u8]) -> Result<Envelope, AuthError> {
    if data.is_empty() || data.len() > MAX_PACKAGE {
        return Err(invalid("Выберите файл пакета размером до 8 МиБ."));
    }
    let crate::applicability::StrictJson(value) = serde_json::from_slice(data)
        .map_err(|_| invalid("Файл не соответствует формату пакета AuditLedger."))?;
    let signed_body =
        canonical::encode(&json!({"version":value.get("version"), "report":value.get("report")}));
    let mut envelope: Envelope = serde_json::from_value(value)
        .map_err(|_| invalid("Файл не соответствует формату пакета AuditLedger."))?;
    envelope.signed_body = signed_body;
    if envelope.version != "auditledger-consolidation-v1"
        || !hex_digest(&envelope.public_key)
        || envelope.signature.len() != 128
        || !envelope
            .signature
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("Файл не соответствует формату пакета AuditLedger."));
    }
    validate_report(&envelope.report)?;
    Ok(envelope)
}

pub(crate) fn accept(
    database: &mut Client,
    project: &str,
    actor: &str,
    envelope: &Envelope,
    size: usize,
) -> Result<(String, bool), AuthError> {
    let report = &envelope.report;
    let mut transaction = database.transaction()?;
    let origin = transaction
        .query_opt(
            "SELECT public_key, enabled FROM project_exchange_origins
        WHERE project_id = $1::text::uuid AND origin_project = $2::text::uuid FOR SHARE",
            &[&project, &report.origin_project],
        )?
        .ok_or_else(|| invalid("Для проекта-источника требуется действующий доверенный ключ."))?;
    if !origin.get::<_, bool>(1) || origin.get::<_, String>(0) != envelope.public_key {
        return Err(invalid(
            "Для проекта-источника требуется действующий доверенный ключ.",
        ));
    }
    let public = decode_hex(&envelope.public_key).ok_or(AuthError::Unavailable)?;
    let signature = decode_hex(&envelope.signature).ok_or(AuthError::Unavailable)?;
    let public = ed25519_dalek::VerifyingKey::from_bytes(
        public
            .as_slice()
            .try_into()
            .map_err(|_| AuthError::Unavailable)?,
    )
    .map_err(|_| invalid("Подпись пакета не прошла проверку."))?;
    let signature = ed25519_dalek::Signature::from_slice(&signature)
        .map_err(|_| invalid("Подпись пакета не прошла проверку."))?;
    let body = envelope.signed_body.clone();
    use ed25519_dalek::Verifier as _;
    public
        .verify(&body, &signature)
        .map_err(|_| invalid("Подпись пакета не прошла проверку."))?;
    let digest = format!("{:x}", Sha256::digest(&body));
    let signer = format!(
        "{:x}",
        Sha256::digest(
            &envelope
                .public_key
                .as_bytes()
                .chunks_exact(2)
                .map(
                    |pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16)
                        .unwrap_or(0)
                )
                .collect::<Vec<_>>()
        )
    );
    let counts = report.counts();
    let inserted = transaction.query_opt("INSERT INTO project_exchange_reports(project_id, origin_project, origin_run, digest, signer,
        title, finished_at, nodes, received, findings, payload_size, payload, imported_by)
        VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::text::uuid)
        ON CONFLICT (project_id, origin_project, origin_run) DO NOTHING RETURNING id::text",
        &[&project, &report.origin_project, &report.run, &digest, &signer, &report.title, &report.finished,
          &(counts["nodes"] as i32), &(counts["received"] as i32), &(counts["findings"] as i32), &(size as i32),
          &serde_json::to_value(report).map_err(|_| AuthError::Unavailable)?, &actor])?;
    if let Some(row) = inserted {
        let id = row.get::<_, String>(0);
        transaction.execute(
            "INSERT INTO audit_events(project_id, user_id, event, object_id)
            VALUES ($1::text::uuid, $2::text::uuid, 'consolidation_imported', $3::text::uuid)",
            &[&project, &actor, &id],
        )?;
        transaction.commit()?;
        return Ok((id, false));
    }
    let prior = transaction.query_one("SELECT id::text, digest FROM project_exchange_reports
        WHERE project_id = $1::text::uuid AND origin_project = $2::text::uuid AND origin_run = $3::text::uuid",
        &[&project, &report.origin_project, &report.run])?;
    if prior.get::<_, String>(1) != digest {
        return Err(AuthError::Conflict(
            "Этот запуск уже импортирован с другим содержимым.".into(),
        ));
    }
    transaction.commit()?;
    Ok((prior.get(0), true))
}

pub(crate) fn encode(report: &Report, secret: &Path) -> Result<Vec<u8>, AuthError> {
    if !secret.is_absolute() {
        return Err(AuthError::Unavailable);
    }
    let pem = std::fs::read(secret)
        .map_err(|_| invalid("Укажите закрытый ключ Ed25519 в формате PEM."))?;
    if pem.len() > 8192 {
        return Err(invalid("Укажите закрытый ключ Ed25519 в формате PEM."));
    }
    let pem = std::str::from_utf8(&pem)
        .map_err(|_| invalid("Укажите закрытый ключ Ed25519 в формате PEM."))?;
    let key = SigningKey::from_pkcs8_pem(pem)
        .map_err(|_| invalid("Укажите закрытый ключ Ed25519 в формате PEM."))?;
    let body =
        canonical::encode(&json!({"version":"auditledger-consolidation-v1", "report":report}));
    let public_key = hex(key.verifying_key().as_bytes());
    let signature = hex(&key.sign(&body).to_bytes());
    let data = serde_json::to_vec(
        &json!({"version":"auditledger-consolidation-v1", "report":report,
        "public_key":public_key, "signature":signature}),
    )
    .map_err(|_| AuthError::Unavailable)?;
    if data.len() > MAX_PACKAGE {
        return Err(invalid(
            "Размер пакета превышает 8 МиБ. Сузьте область задания.",
        ));
    }
    Ok(data)
}

fn included(finding: &Finding, template: &SiemTemplate) -> bool {
    let policy = matches!(finding.kind.as_str(), "patch" | "compliance");
    if policy && !template.policies {
        return false;
    }
    match template.selection.as_str() {
        "confirmed" => !policy && matches!(finding.status.as_str(), "true" | "affected"),
        "uncertain" => matches!(
            finding.status.as_str(),
            "unknown" | "error" | "not evaluated"
        ),
        _ => true,
    }
}

fn child(output: &mut String, name: &str, value: &str) {
    let _ = write!(output, "<{name}>{}</{name}>", escaped(value));
}

pub(crate) fn siem(
    project: &str,
    template: &SiemTemplate,
    reports: &[Report],
) -> Result<Vec<u8>, AuthError> {
    if reports
        .iter()
        .map(|report| report.counts()["findings"])
        .sum::<usize>()
        > MAX_FINDINGS
    {
        return Err(invalid(
            "В выбранных запусках слишком много результатов. Выберите меньше файлов.",
        ));
    }
    let mut output = format!(
        "<?xml version='1.0' encoding='utf-8'?>\n<auditledger_siem version=\"1\" project_id=\"{}\" template_id=\"{}\" template=\"{}\" selection=\"{}\">",
        escaped(project),
        escaped(&template.id),
        escaped(&clean(&template.name, true)),
        escaped(&template.selection)
    );
    for report in reports {
        let _ = write!(
            output,
            "<run id=\"{}\" origin_project=\"{}\" started_at=\"{}\" finished_at=\"{}\" title=\"{}\" scope=\"{}\">",
            escaped(&report.run),
            escaped(&report.origin_project),
            report.started.to_rfc3339(),
            report.finished.to_rfc3339(),
            escaped(&report.title),
            escaped(&report.scope)
        );
        for (name, revision) in &report.catalogs {
            let _ = write!(
                output,
                "<catalog name=\"{}\" revision=\"{}\"/>",
                escaped(name),
                escaped(revision)
            );
        }
        for (name, count) in report.counts() {
            let _ = write!(output, "<count name=\"{name}\">{count}</count>");
        }
        for node in &report.nodes {
            let _ = write!(
                output,
                "<node asset=\"{}\" source=\"{}\" source_key=\"{}\" kind=\"{}\" status=\"{}\" imported=\"{}\" evaluated=\"{}\"",
                escaped(&node.asset),
                escaped(&node.source),
                escaped(&node.source_key),
                escaped(&node.kind),
                node.status,
                node.imported,
                node.evaluated
            );
            if let Some(platform) = &node.platform {
                let _ = write!(output, " platform=\"{}\"", escaped(platform));
            }
            if let (Some(identifier), Some(digest)) = (&node.report_id, &node.input_sha256) {
                let _ = write!(
                    output,
                    " report_id=\"{}\" input_sha256=\"{}\"",
                    escaped(identifier),
                    escaped(digest)
                );
            }
            output.push('>');
            if template.diagnostics && !node.message.is_empty() {
                child(&mut output, "message", &node.message);
            }
            for (index, finding) in node.findings.iter().enumerate() {
                if !included(finding, template) {
                    continue;
                }
                let identity = format!(
                    "{}/{}/{}/{}/{index}",
                    report.origin_project,
                    report.run,
                    node.source_key,
                    node.report_id.as_deref().unwrap_or("")
                );
                let event_id = format!("{:x}", Sha256::digest(identity.as_bytes()));
                let _ = write!(
                    output,
                    "<event id=\"{event_id}\" rule_id=\"{}\" kind=\"{}\" status=\"{}\"",
                    escaped(&finding.identifier),
                    escaped(&finding.kind),
                    escaped(&finding.status)
                );
                if !finding.version.is_empty() {
                    let _ = write!(output, " rule_version=\"{}\"", escaped(&finding.version));
                }
                if !finding.instance.is_empty() {
                    let _ = write!(output, " instance=\"{}\"", escaped(&finding.instance));
                }
                output.push('>');
                if template.titles && !finding.title.is_empty() {
                    child(&mut output, "title", &finding.title);
                }
                if template.references_enabled {
                    for reference in &finding.references {
                        child(&mut output, "reference", reference);
                    }
                }
                if template.diagnostics && !finding.detail.is_empty() {
                    child(&mut output, "detail", &finding.detail);
                }
                output.push_str("</event>");
            }
            output.push_str("</node>");
        }
        output.push_str("</run>");
    }
    output.push_str("</auditledger_siem>\n");
    Ok(output.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_rejects_duplicate_keys_nested_in_catalogs() {
        let package = br#"{
            "version":"auditledger-consolidation-v1",
            "report":{
                "origin_project":"11111111-1111-1111-1111-111111111111",
                "run":"22222222-2222-2222-2222-222222222222",
                "title":"Segment","scope":"",
                "started":"2026-01-01T00:00:00Z","finished":"2026-01-01T00:00:01Z",
                "catalogs":{
                    "bdu":"33333333-3333-3333-3333-333333333333",
                    "bdu":"44444444-4444-4444-4444-444444444444"
                },
                "nodes":[]
            },
            "public_key":"0000000000000000000000000000000000000000000000000000000000000000",
            "signature":"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        }"#;
        let mut package = String::from_utf8(package.to_vec()).unwrap();
        let signature = package.find("\"signature\":\"").unwrap() + "\"signature\":\"".len();
        let signature_end = signature + package[signature..].find('"').unwrap();
        package.replace_range(signature..signature_end, &"0".repeat(128));
        let mut valid = package.clone();
        let catalogs = valid.find("\"catalogs\":{").unwrap() + "\"catalogs\":".len();
        let catalogs_end = catalogs + valid[catalogs..].find('}').unwrap();
        valid.replace_range(catalogs..=catalogs_end, "{}");
        assert!(
            decode(valid.as_bytes()).is_ok(),
            "the baseline package must be valid"
        );
        assert!(
            decode(package.as_bytes()).is_err(),
            "duplicate JSON keys must be rejected at every depth"
        );
    }
}
