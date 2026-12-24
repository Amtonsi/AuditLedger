use std::{
    fs,
    io::Write as _,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    thread::sleep,
    time::Duration,
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{DateTime, Utc};
use postgres::{GenericClient, Transaction};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    auth::AuthError,
    file_inventory, inventory,
    node_identity::{dns_name, netbios_name},
    node_sources, snapshot_storage, windows_snapshots,
};

pub(crate) fn credentials(value: &str) -> Result<(String, String), ()> {
    let (prefix, presented) = value.split_once(' ').ok_or(())?;
    let (agent, credential) = presented.split_once('.').ok_or(())?;
    let valid_id = agent.len() == 36
        && agent.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        });
    let valid_token = credential.len() == 43
        && credential
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
    if prefix != "Bearer" || !valid_id || !valid_token || presented.matches('.').count() != 1 {
        return Err(());
    }
    Ok((
        agent.to_owned(),
        format!("{:x}", Sha256::digest(credential.as_bytes())),
    ))
}

fn valid_enrollment(asset: &str, hostname: &str, platform: &str) -> bool {
    let address = asset.trim().parse::<IpAddr>().ok();
    let private_v4 =
        matches!(address, Some(IpAddr::V4(ip)) if ip != Ipv4Addr::UNSPECIFIED && ip.is_private());
    let name = hostname.trim().trim_end_matches('.');
    let valid_name = match platform {
        "windows" => !name.contains('.') && !netbios_name(Some(name)).is_empty(),
        "linux" => !dns_name(Some(name)).is_empty(),
        _ => false,
    };
    private_v4 && valid_name
}

fn names_match(platform: &str, expected: &str, observed: &str) -> bool {
    if platform == "windows" {
        let observed = observed.split('.').next().unwrap_or("");
        return !netbios_name(Some(expected)).is_empty()
            && netbios_name(Some(expected)) == netbios_name(Some(observed));
    }
    let expected = dns_name(Some(expected));
    let observed = dns_name(Some(observed));
    !expected.is_empty()
        && !observed.is_empty()
        && (observed == expected
            || (!expected.contains('.') && observed.split('.').next() == Some(expected.as_str()))
            || (!observed.contains('.') && expected.split('.').next() == Some(observed.as_str())))
}

pub(crate) fn poll(
    agent: &str,
    credential_sha256: &str,
    file_walk: bool,
) -> Result<Value, AuthError> {
    let mut db = crate::db::connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let collector = transaction.query_opt("UPDATE endpoint_collectors SET last_seen = clock_timestamp()
        WHERE id = $1::text::uuid AND credential_sha256 = $2 AND enabled RETURNING platform, project_id::text, host(asset)",
        &[&agent, &credential_sha256])?.ok_or(AuthError::Invalid)?;
    let platform: &str = collector.get(0);
    let project: &str = collector.get(1);
    let asset: &str = collector.get(2);
    transaction.execute("UPDATE endpoint_collection_requests SET status = 'expired', snapshot = NULL, snapshot_sha256 = NULL
        WHERE collector_id = $1::text::uuid AND status IN ('pending', 'leased', 'ready') AND expires_at <= clock_timestamp()
          AND (snapshot IS NULL OR NOT EXISTS (SELECT 1 FROM server_operations o
              WHERE o.id = endpoint_collection_requests.operation_id AND o.status = 'running'))", &[&agent])?;
    let pending = transaction.query_opt("UPDATE endpoint_collection_requests SET status = 'leased'
        WHERE id = (SELECT r.id FROM endpoint_collection_requests r
            JOIN server_operations o ON o.id = r.operation_id AND o.project_id = r.project_id
            WHERE r.collector_id = $1::text::uuid AND r.status IN ('pending', 'leased') AND r.expires_at > clock_timestamp()
              AND o.status = 'running' ORDER BY r.created_at, r.id LIMIT 1 FOR UPDATE OF r SKIP LOCKED)
        RETURNING id::text, operation_id::text, snapshot, snapshot_sha256", &[&agent])?;
    let mut result = json!({"request": pending.as_ref().map(|row| row.get::<_, &str>(0))});
    if file_walk && platform == "windows" {
        let previous = pending.as_ref().and_then(|row| {
            let stored = row.get::<_, Option<Value>>(2)?;
            let digest = row.get::<_, Option<String>>(3)?;
            let operation = row.get::<_, &str>(1);
            crate::fact_reuse::open_stored(&mut transaction, project, operation, asset, &stored, &digest).ok()
        });
        result["file_walk"] = previous
            .as_ref()
            .and_then(|report| report.get("file_walk"))
            .and_then(|walk| walk.get("cursor"))
            .and_then(file_inventory::validated_cursor)
            .unwrap_or_else(|| json!({}));
        if let Some(row) = pending.as_ref() {
            let operation = row.get::<_, &str>(1);
            let payload = transaction.query_one(
                "SELECT payload FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )?.get::<_, Value>(0);
            let operation_scope = crate::oval_reuse::operation_scope(&payload, operation);
            let mut base = previous.as_ref().and_then(|report| {
                (report.pointer("/fact_reuse/operation_scope").and_then(Value::as_str)
                    == Some(operation_scope.as_str())).then(||
                        crate::fact_reuse::external_reference(row.get::<_, &str>(0), report)
                    )
            });
            if base.is_none() && previous.is_none() {
                let saved = transaction.query_opt(
                    "SELECT id::text, operation_id::text, report, sha256 FROM managed_inventory_snapshots
                     WHERE project_id = $1::text::uuid AND asset = $2::text::inet
                       AND platform = 'windows' AND origin_snapshot_id IS NULL
                     ORDER BY captured_at DESC, id DESC LIMIT 1",
                    &[&project, &asset],
                )?;
                base = saved.and_then(|saved| {
                    let original_operation = saved.get::<_, String>(1);
                    let digest = saved.get::<_, String>(3);
                    let report = snapshot_storage::open(
                        &saved.get::<_, Value>(2), project, &original_operation, asset, &digest,
                    ).ok()?;
                    (report.pointer("/fact_reuse/operation_scope").and_then(Value::as_str)
                        == Some(operation_scope.as_str())).then(||
                            crate::fact_reuse::external_reference(saved.get::<_, &str>(0), &report)
                        )
                });
            }
            if let Some(base) = base {
                result["fact_reuse"] = json!({"operation_scope": operation_scope, "base": base});
            }
        }
    }
    transaction.commit()?;
    Ok(result)
}

fn registered_windows_matches(report: &Value, registered: Option<&str>) -> bool {
    let Some(registered) = registered else {
        return true;
    };
    if !matches!(registered, "7" | "XP" | "10" | "11")
        || report.get("role").and_then(Value::as_str) != Some("workstation")
    {
        return false;
    }
    let release = report.get("release").and_then(Value::as_str).unwrap_or("");
    let build = report
        .get("build")
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<u32>().ok());
    match registered {
        "7" => release == "6.1.7601" && build == Some(7601),
        "XP" => release == "5.1.2600" && build == Some(2600),
        "10" => release.starts_with("10.0.") && build.is_some_and(|build| build < 22000),
        "11" => release.starts_with("10.0.") && build.is_some_and(|build| build >= 22000),
        _ => false,
    }
}

pub(crate) const MAX_SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
enum ReceiptAction {
    Wait,
    Timeout,
    Ready { partial_timeout: bool },
}

fn receipt_action(status: &str, overdue: bool, has_snapshot: bool) -> ReceiptAction {
    if status == "ready" && has_snapshot {
        return ReceiptAction::Ready {
            partial_timeout: false,
        };
    }
    if overdue || status == "expired" || status == "consumed" {
        return if has_snapshot && matches!(status, "pending" | "leased") {
            ReceiptAction::Ready {
                partial_timeout: true,
            }
        } else {
            ReceiptAction::Timeout
        };
    }
    ReceiptAction::Wait
}

#[allow(dead_code)]
pub(crate) struct AgentCollection {
    pub(crate) agent_status: String,
    pub(crate) platform: String,
    pub(crate) report: Option<Value>,
}

#[allow(dead_code)]
pub(crate) fn collect(
    project: &str,
    operation: &str,
    asset: &str,
    hostname: &str,
    platforms: &[String],
) -> Result<AgentCollection, AuthError> {
    let mut db = crate::db::connect_from_environment()?;
    let collector = db.query_opt("SELECT id::text, hostname, platform,
        last_seen >= clock_timestamp() - interval '40 seconds' AS online
        FROM endpoint_collectors WHERE project_id = $1::text::uuid AND asset = $2::text::inet AND enabled
          AND platform = ANY($3)", &[&project, &asset, &platforms])?;
    let Some(collector) = collector else {
        return Ok(AgentCollection {
            agent_status: "absent".into(),
            platform: String::new(),
            report: None,
        });
    };
    let agent = collector.get::<_, String>(0);
    let registered_name = collector.get::<_, String>(1);
    let platform = collector.get::<_, String>(2);
    let online = collector.get::<_, bool>(3);
    if !online || (hostname != asset && !names_match(&platform, &registered_name, hostname)) {
        return Ok(AgentCollection {
            agent_status: "offline".into(),
            platform,
            report: None,
        });
    }
    let wait_seconds = if platform == "windows" { 7200.0 } else { 600.0 };
    let pending = db.query_opt("INSERT INTO endpoint_collection_requests(project_id, operation_id, collector_id, expires_at)
        VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, clock_timestamp() + make_interval(secs => $4))
        ON CONFLICT (operation_id, collector_id) DO NOTHING RETURNING id::text",
        &[&project, &operation, &agent, &wait_seconds])?;
    if pending.is_none() {
        return Ok(AgentCollection {
            agent_status: "timeout".into(),
            platform,
            report: None,
        });
    }
    let query = "SELECT r.id::text, r.snapshot, r.snapshot_sha256, r.status,
        r.expires_at <= statement_timestamp() AS overdue
        FROM endpoint_collection_requests r JOIN endpoint_collectors a ON a.id = r.collector_id
        JOIN server_operations o ON o.id = r.operation_id AND o.project_id = r.project_id
        WHERE r.operation_id = $1::text::uuid AND r.collector_id = $2::text::uuid AND a.enabled AND o.status = 'running'";
    loop {
        let received = db.query_opt(query, &[&operation, &agent])?;
        let Some(received) = received else { break };
        let request = received.get::<_, String>(0);
        let stored = received.get::<_, Option<Value>>(1);
        let digest = received.get::<_, Option<String>>(2);
        let status = received.get::<_, String>(3);
        let overdue = received.get::<_, bool>(4);
        match receipt_action(&status, overdue, stored.is_some()) {
            ReceiptAction::Wait => sleep(Duration::from_secs(2)),
            ReceiptAction::Timeout => break,
            ReceiptAction::Ready { partial_timeout } => {
                let stored = stored.ok_or(AuthError::Unavailable)?;
                let digest = digest.ok_or(AuthError::Unavailable)?;
                let mut report = crate::fact_reuse::open_stored(
                    &mut db, project, operation, asset, &stored, &digest,
                )?;
                let agent_status = if partial_timeout {
                    report["agent_deadline"] = json!("partial_timeout");
                    let digest = crate::canonical::digest(&report);
                    let stored =
                        snapshot_storage::seal(&report, project, operation, asset, &digest)?;
                    db.execute("UPDATE endpoint_collection_requests SET status = 'ready', snapshot = $1, snapshot_sha256 = $2
                        WHERE id = $3::text::uuid AND status IN ('pending', 'leased')", &[&stored, &digest, &request])?;
                    "partial_timeout"
                } else if report.get("agent_channel").and_then(Value::as_str) == Some("tls") {
                    "received_tls"
                } else {
                    "received"
                };
                return Ok(AgentCollection {
                    agent_status: agent_status.into(),
                    platform,
                    report: Some(report),
                });
            }
        }
    }
    db.execute("UPDATE endpoint_collection_requests SET status = 'expired', snapshot = NULL, snapshot_sha256 = NULL
        WHERE operation_id = $1::text::uuid AND collector_id = $2::text::uuid AND status IN ('pending', 'leased')",
        &[&operation, &agent])?;
    Ok(AgentCollection {
        agent_status: "timeout".into(),
        platform,
        report: None,
    })
}

const CONTINUATION_TIMEOUT_SECONDS: i64 = 110 * 60 + 120;

fn continuation_deadline(
    continuation: bool,
    accepted_at: DateTime<Utc>,
    current_expiry: DateTime<Utc>,
) -> DateTime<Utc> {
    if continuation {
        accepted_at + chrono::Duration::seconds(CONTINUATION_TIMEOUT_SECONDS)
    } else {
        current_expiry
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AcceptStage {
    Unpack,
    PreviousOpen,
    WindowsParse,
    Registration,
    Cursor,
    CapturedAt,
    Digest,
    Seal,
    Database,
}

impl AcceptStage {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unpack => "unpack",
            Self::PreviousOpen => "previous_open",
            Self::WindowsParse => "windows_parse",
            Self::Registration => "registration",
            Self::Cursor => "cursor",
            Self::CapturedAt => "captured_at",
            Self::Digest => "digest",
            Self::Seal => "seal",
            Self::Database => "database",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AcceptFailureCategory {
    Authentication,
    Conflict,
    InvalidInput,
    Unavailable,
}

impl AcceptFailureCategory {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::Conflict => "conflict",
            Self::InvalidInput => "invalid_input",
            Self::Unavailable => "unavailable",
        }
    }
}

fn accept_failure_category(error: &AuthError) -> AcceptFailureCategory {
    match error {
        AuthError::Invalid => AcceptFailureCategory::Authentication,
        AuthError::Conflict(_) | AuthError::ConflictOwned(_) => AcceptFailureCategory::Conflict,
        AuthError::InvalidInput(_) => AcceptFailureCategory::InvalidInput,
        _ => AcceptFailureCategory::Unavailable,
    }
}

fn accept_invalid_input_reason(message: &str) -> Option<&'static str> {
    Some(match message {
        "Файловый проход не связан с сохранённым снимком." => "file_walk_continuation",
        "Снимок не содержит согласованных сведений о версии Windows." => "windows_version",
        "Дата сбора в снимке Windows указана неверно." => "windows_captured_at",
        "Ожидается JSON-снимок сборщика Windows." => "windows_snapshot_json",
        "Версия формата снимка Windows не поддерживается." => "windows_snapshot_format",
        "Имя Windows в снимке не соответствует источнику." => "windows_hostname",
        "В снимке отсутствуют сведения об инвентаризации или разделах аудита." => {
            "windows_inventory"
        }
        "Ответ Windows не содержит идентификацию ОС." => "windows_identity",
        "Некорректный номер Windows Service Pack." => "windows_service_pack",
        "Сборка и редакция Windows не соответствуют профилю сбора." => "windows_version",
        "Отсутствуют статусы сбора данных Windows." => "windows_coverage",
        "Некорректные разделы снимка Windows." => "windows_sections",
        "В снимке отсутствуют параметры идентификации Windows." => "windows_identity",
        _ => return None,
    })
}

fn accept_diagnostic(stage: AcceptStage, error: &AuthError) -> String {
    let reason = match error {
        AuthError::InvalidInput(message) => accept_invalid_input_reason(message),
        _ => None,
    };
    let stage = reason.map_or_else(
        || stage.as_str().to_owned(),
        |reason| format!("{}:{reason}", stage.as_str()),
    );
    format!(
        "endpoint_agents::accept failure stage={} category={}",
        stage,
        accept_failure_category(error).as_str()
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AgentChannel {
    Https,
    Tls,
}

impl AgentChannel {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Tls => "tls",
        }
    }
}

fn set_agent_channel(report: &mut Value, channel: AgentChannel) {
    report["agent_channel"] = json!(channel.as_str());
}

pub(crate) fn accept(
    agent: &str,
    credential_sha256: &str,
    request_id: &str,
    data: &[u8],
) -> Result<Value, AuthError> {
    accept_on_channel(
        agent,
        credential_sha256,
        request_id,
        data,
        AgentChannel::Https,
    )
}

pub(crate) fn accept_on_channel(
    agent: &str,
    credential_sha256: &str,
    request_id: &str,
    data: &[u8],
    channel: AgentChannel,
) -> Result<Value, AuthError> {
    let mut stage = AcceptStage::Database;
    let result = accept_staged(
        agent,
        credential_sha256,
        request_id,
        data,
        channel,
        &mut stage,
    );
    if let Err(error) = &result {
        eprintln!("{}", accept_diagnostic(stage, error));
    }
    result
}

const QA_AGENT_CAPTURE_DIR: &str = "AUDIT_QA_AGENT_CAPTURE_DIR";

fn qa_capture_error() -> AuthError {
    AuthError::InvalidInput("Не удалось сохранить QA-снимок агента.".into())
}

fn qa_capture_agent_snapshot(request_id: &str, data: &[u8]) -> Result<(), AuthError> {
    let Some(directory) = std::env::var_os(QA_AGENT_CAPTURE_DIR).filter(|value| !value.is_empty())
    else {
        return Ok(());
    };
    let directory = Path::new(&directory);
    if !directory.is_absolute() || !directory.is_dir() {
        return Err(qa_capture_error());
    }
    let valid_request = request_id.len() == 36
        && request_id.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        });
    if !valid_request {
        return Err(qa_capture_error());
    }
    let path = directory.join(format!("{request_id}.gzip"));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
        Err(_) => return Err(qa_capture_error()),
    };
    if file.write_all(data).and_then(|()| file.sync_all()).is_err() {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(qa_capture_error());
    }
    Ok(())
}

fn accept_staged(
    agent: &str,
    credential_sha256: &str,
    request_id: &str,
    data: &[u8],
    channel: AgentChannel,
    stage: &mut AcceptStage,
) -> Result<Value, AuthError> {
    let mut db = crate::db::connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let collector = transaction.query_opt("SELECT project_id::text, host(asset), hostname, platform, windows_version
        FROM endpoint_collectors WHERE id = $1::text::uuid AND credential_sha256 = $2 AND enabled FOR UPDATE",
        &[&agent, &credential_sha256])?.ok_or(AuthError::Invalid)?;
    let project = collector.get::<_, String>(0);
    let asset = collector.get::<_, String>(1);
    let expected_hostname = collector.get::<_, String>(2);
    let platform = collector.get::<_, String>(3);
    let registered_windows = collector.get::<_, Option<String>>(4);
    let pending = transaction.query_opt("SELECT r.id::text, r.project_id::text, r.operation_id::text, r.created_at, r.expires_at, r.status,
        r.snapshot, r.snapshot_sha256, o.payload FROM endpoint_collection_requests r JOIN server_operations o
          ON o.id = r.operation_id AND o.project_id = r.project_id
        WHERE r.id = $1::text::uuid AND r.collector_id = $2::text::uuid AND r.expires_at > clock_timestamp()
          AND (r.status = 'consumed' OR o.status = 'running') FOR UPDATE OF r",
        &[&request_id, &agent])?.ok_or(AuthError::Conflict("Запрос сбора закрыт или не назначен этому агенту."))?;
    let current_expiry = pending.get::<_, DateTime<Utc>>(4);
    let status = pending.get::<_, String>(5);
    if !matches!(status.as_str(), "leased" | "ready" | "consumed") {
        return Err(AuthError::Conflict(
            "Запрос сбора закрыт или не назначен этому агенту.",
        ));
    }
    if matches!(status.as_str(), "ready" | "consumed") {
        return Ok(json!({"saved": true}));
    }
    let operation = pending.get::<_, String>(2);
    let created_at = pending.get::<_, DateTime<Utc>>(3);
    *stage = AcceptStage::Unpack;
    qa_capture_agent_snapshot(request_id, data)?;
    let parsed = (|| {
        let raw = node_sources::unpack_snapshot(data, MAX_SNAPSHOT_BYTES)?;
        *stage = AcceptStage::PreviousOpen;
        let previous = if platform == "windows" {
            match pending.get::<_, Option<Value>>(6) {
                Some(stored) => {
                    let digest = pending.get::<_, Option<String>>(7).ok_or_else(|| {
                        AuthError::InvalidInput(
                            "Контрольная сумма предыдущего снимка отсутствует.".into(),
                        )
                    })?;
                    Some(crate::fact_reuse::open_stored(
                        &mut transaction, &project, &operation, &asset, &stored, &digest,
                    )?)
                }
                None => None,
            }
        } else {
            None
        };
        let previous_cursor = previous
            .as_ref()
            .and_then(|report| report.get("file_walk"))
            .and_then(|walk| walk.get("cursor"))
            .cloned();
        let payload = pending.get::<_, Value>(8);
        let operation_scope = crate::oval_reuse::operation_scope(&payload, &operation);
        *stage = AcceptStage::WindowsParse;
        let mut delta_to_store = None;
        let mut report = if platform == "linux" {
            let document: Value = serde_json::from_slice(&raw)
                .map_err(|_| AuthError::InvalidInput("Недействительный JSON агента.".into()))?;
            if document["format"] != "auditledger-linux-agent/1" {
                return Err(AuthError::InvalidInput("Ожидается снимок Linux.".into()));
            }
            let inventory_text = document["inventory"].as_str().ok_or_else(|| {
                AuthError::InvalidInput("Отсутствует инвентаризация Linux.".into())
            })?;
            let mut report = inventory::linux_report(inventory_text.as_bytes())?;
            *stage = AcceptStage::Registration;
            if !names_match(
                "linux",
                &expected_hostname,
                report["host"].as_str().unwrap_or(""),
            ) {
                return Err(AuthError::InvalidInput(
                    "Имя в снимке Linux не соответствует регистрации.".into(),
                ));
            }
            report["facts_captured_at"] = document["captured_at"].clone();
            report
        } else {
            let delta = serde_json::from_slice::<Value>(&raw)
                .ok()
                .filter(|document| {
                    document.get("format").and_then(Value::as_str)
                        == Some("auditledger-windows-delta/1")
                });
            let report = if let Some(document) = delta {
                let base_digest = document
                    .pointer("/base/sha256")
                    .and_then(Value::as_str)
                    .ok_or_else(|| AuthError::InvalidInput("Нет базового snapshot.".into()))?;
                let previous_matches = previous
                    .as_ref()
                    .is_some_and(|report| crate::canonical::digest(report) == base_digest);
                let mut base = previous.as_ref().filter(|report| {
                    crate::canonical::digest(report) == base_digest
                }).cloned();
                if base.is_none() {
                    let snapshot = document
                        .pointer("/base/snapshot_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| AuthError::InvalidInput("Нет базового snapshot.".into()))?;
                    let saved = transaction.query_opt(
                        "SELECT operation_id::text, report, sha256 FROM managed_inventory_snapshots
                         WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND asset = $3::text::inet
                           AND platform = 'windows' AND origin_snapshot_id IS NULL",
                        &[&project, &snapshot, &asset],
                    )?.ok_or_else(|| AuthError::InvalidInput("Базовый snapshot не найден.".into()))?;
                    let original_operation = saved.get::<_, String>(0);
                    let stored_digest = saved.get::<_, String>(2);
                    if stored_digest != base_digest {
                        return Err(AuthError::InvalidInput("Digest базового snapshot не совпадает.".into()));
                    }
                    base = Some(snapshot_storage::open(
                        &saved.get::<_, Value>(1),
                        &project,
                        &original_operation,
                        &asset,
                        &stored_digest,
                    )?);
                }
                let base = base.ok_or_else(|| AuthError::InvalidInput("Базовый snapshot не найден.".into()))?;
                if previous_matches {
                    if let Some(stored) = pending.get::<_, Option<Value>>(6) {
                        let pending_digest = pending.get::<_, Option<String>>(7).ok_or_else(|| {
                            AuthError::InvalidInput("Digest continuation отсутствует.".into())
                        })?;
                        let previous_delta = snapshot_storage::open(
                            &stored, &project, &operation, &asset, &pending_digest,
                        )?;
                        if crate::fact_reuse::is_delta(&previous_delta) {
                            delta_to_store = Some(crate::fact_reuse::flatten_continuation(
                                &document,
                                &previous_delta,
                                previous.as_ref().expect("matching previous report"),
                                &operation_scope,
                            )?);
                        }
                    }
                } else {
                    delta_to_store = Some(document.clone());
                }
                let report = crate::fact_reuse::reconstruct(&document, &base, &operation_scope)?;
                if !names_match(
                    "windows",
                    &expected_hostname,
                    report["host"].as_str().unwrap_or(""),
                ) {
                    return Err(AuthError::InvalidInput(
                        "Имя Windows в снимке не соответствует регистрации.".into(),
                    ));
                }
                report
            } else {
                windows_snapshots::parse(
                    &raw,
                    &asset,
                    Some(&expected_hostname),
                    Some(&operation),
                    previous.as_ref(),
                )?
            };
            *stage = AcceptStage::Registration;
            if !registered_windows_matches(&report, registered_windows.as_deref()) {
                return Err(AuthError::InvalidInput(
                    "Снимок не соответствует регистрации агента.".into(),
                ));
            }
            report
        };
        *stage = AcceptStage::Cursor;
        let cursor = report
            .get("file_walk")
            .and_then(|walk| walk.get("cursor"))
            .and_then(file_inventory::validated_cursor);
        let continuation = cursor.is_some() && cursor != previous_cursor;
        *stage = AcceptStage::CapturedAt;
        let captured_text = report["facts_captured_at"]
            .as_str()
            .ok_or_else(|| AuthError::InvalidInput("Время сбора не указано.".into()))?;
        let captured = DateTime::parse_from_rfc3339(captured_text)
            .map_err(|_| AuthError::InvalidInput("Время сбора указано неверно.".into()))?;
        let captured_utc = captured.with_timezone(&Utc);
        if captured_utc < created_at - chrono::Duration::minutes(2)
            || captured_utc > Utc::now() + chrono::Duration::minutes(2)
        {
            return Err(AuthError::InvalidInput(
                "Время сбора не согласуется с запросом агента.".into(),
            ));
        }
        report["facts_captured_at"] = json!(captured.to_rfc3339());
        set_agent_channel(&mut report, channel);
        if let Some(delta) = delta_to_store.as_mut() {
            delta["patch"]["facts_captured_at"] = report["facts_captured_at"].clone();
            delta["patch"]["agent_channel"] = report["agent_channel"].clone();
        }
        *stage = AcceptStage::Digest;
        let stored_value = delta_to_store.unwrap_or_else(|| report.clone());
        let digest = crate::canonical::digest(&stored_value);
        *stage = AcceptStage::Seal;
        let stored = snapshot_storage::seal(&stored_value, &project, &operation, &asset, &digest)?;
        Ok((report, digest, stored, continuation))
    })();
    let (report, digest, stored, continuation) = parsed?;
    *stage = AcceptStage::Database;
    let expires_at = continuation_deadline(continuation, Utc::now(), current_expiry);
    transaction.execute("UPDATE endpoint_collection_requests SET status = $1, snapshot = $2, snapshot_sha256 = $3,
        expires_at = $6, id = CASE WHEN $4 THEN gen_random_uuid() ELSE id END WHERE id = $5::text::uuid",
        &[&(if continuation { "pending" } else { "ready" }), &stored, &digest, &continuation, &request_id, &expires_at])?;
    let detected = report["distribution"]
        .as_str()
        .or_else(|| report["os"].as_str())
        .unwrap_or("");
    transaction.execute(
        "UPDATE endpoint_collectors SET detected_os = $1 WHERE id = $2::text::uuid",
        &[&detected, &agent],
    )?;
    transaction.commit()?;
    Ok(if continuation {
        json!({"saved": true, "continuation": true})
    } else {
        json!({"saved": true})
    })
}

pub(crate) fn list(db: &mut impl GenericClient, project: &str) -> Result<Vec<Value>, AuthError> {
    Ok(db.query("SELECT id::text, host(asset), hostname, platform, windows_version, detected_os, enabled,
        to_char(last_seen, 'DD.MM.YYYY HH24:MI TZH:TZM') FROM endpoint_collectors
        WHERE project_id = $1::text::uuid ORDER BY asset", &[&project])?
        .into_iter().map(|row| json!({
            "id": row.get::<_, &str>(0), "asset": row.get::<_, &str>(1), "hostname": row.get::<_, &str>(2),
            "platform": row.get::<_, &str>(3), "windows_version": row.get::<_, Option<&str>>(4),
            "detected_os": row.get::<_, Option<&str>>(5), "enabled": row.get::<_, bool>(6),
            "last_seen": row.get::<_, Option<&str>>(7),
        })).collect())
}

pub(crate) fn enroll(
    db: &mut Transaction<'_>,
    project: &str,
    asset: &str,
    hostname: &str,
    platform: &str,
) -> Result<(String, Zeroizing<String>), AuthError> {
    if !valid_enrollment(asset, hostname, platform) {
        let address_valid = asset.trim().parse::<IpAddr>().ok()
            .is_some_and(|address| matches!(address, IpAddr::V4(ip) if ip != Ipv4Addr::UNSPECIFIED && ip.is_private()));
        return Err(AuthError::InvalidInput(
            if address_valid {
                "Укажите имя зарегистрированного узла."
            } else {
                "Укажите частный IPv4-адрес узла."
            }
            .into(),
        ));
    }
    let address = asset
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| AuthError::InvalidInput("Укажите частный IPv4-адрес узла.".into()))?;
    let name = hostname.trim().trim_end_matches('.');
    let credential = new_credential()?;
    let digest = format!("{:x}", Sha256::digest(credential.as_bytes()));
    let row = db.query_one(
        "INSERT INTO endpoint_collectors(project_id, asset, hostname, platform, credential_sha256)
        VALUES ($1::text::uuid, $2::text::inet, $3, $4, $5)
        ON CONFLICT (project_id, asset) DO UPDATE SET hostname = EXCLUDED.hostname,
            platform = EXCLUDED.platform, windows_version = NULL, detected_os = NULL,
            credential_sha256 = EXCLUDED.credential_sha256, last_seen = NULL, enabled = true
        RETURNING id::text",
        &[&project, &address.to_string(), &name, &platform, &digest],
    )?;
    let id: &str = row.get(0);
    db.execute("UPDATE endpoint_collection_requests SET status = 'expired', snapshot = NULL, snapshot_sha256 = NULL
        WHERE collector_id = $1::text::uuid AND status IN ('pending', 'leased', 'ready')", &[&id])?;
    Ok((id.to_owned(), credential))
}

pub(crate) fn disable(
    db: &mut Transaction<'_>,
    project: &str,
    agent: &str,
) -> Result<(), AuthError> {
    let disabled = db
        .query_opt(
            "UPDATE endpoint_collectors SET enabled = false
        WHERE project_id = $1::text::uuid AND id = $2::text::uuid RETURNING id::text",
            &[&project, &agent],
        )?
        .ok_or(AuthError::NotFound("Агент не найден."))?;
    let id: &str = disabled.get(0);
    db.execute("UPDATE endpoint_collection_requests SET status = 'expired', snapshot = NULL, snapshot_sha256 = NULL
        WHERE project_id = $1::text::uuid AND collector_id = $2::text::uuid AND status IN ('pending', 'leased', 'ready')",
        &[&project, &id])?;
    Ok(())
}

fn new_credential() -> Result<Zeroizing<String>, AuthError> {
    let mut random = Zeroizing::new([0u8; 32]);
    getrandom::fill(random.as_mut()).map_err(|_| AuthError::Unavailable)?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(random.as_ref())))
}

const LINUX_INVENTORY: &str = r#"
export LC_ALL=C
printf 'host\t%s\n' "$(hostname)"
printf 'os\t%s\n' "$(uname -s)"
printf 'release\t%s\n' "$(uname -r)"
printf 'architecture\t%s\n' "$(uname -m)"
if [ -r /etc/os-release ]; then
    awk -F= '/^(ID|NAME|PRETTY_NAME|VERSION_ID|CPE_NAME)=/{key=$1; sub(/^[^=]*=/, ""); print key "\t" $0}' /etc/os-release
fi
for file in /etc/astra_version /etc/astra/build_version /etc/astra/hotfix_version /etc/astra_license; do
    if [ -r "$file" ]; then
        awk -v path="$file" 'NR <= 20 && length($0) <= 512 &&
          (path != "/etc/astra_license" || /^DESCRIPTION=/) {print "release_fact\t" path "\t" $0}' "$file"
    fi
done
if command -v dpkg-query >/dev/null 2>&1; then
    printf 'manager\tdpkg\n'
    result=$(dpkg-query -W -f='${db:Status-Abbrev}\t${binary:Package}\t${Version}\t${Architecture}\n') &&
        printf '%s\n' "$result" | awk -F '\t' '$1 ~ /^ii/ { print "pkg\t" $2 "\t" $3 "\t" $4 }'
elif command -v rpm >/dev/null 2>&1; then
    printf 'manager\trpm\n'
    rpm -qa --qf 'pkg\t%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n'
elif command -v apk >/dev/null 2>&1; then
    printf 'manager\tapk\n'
    awk '/^P:/{name=substr($0,3)} /^V:/{version=substr($0,3)} /^A:/{arch=substr($0,3)}
         /^$/{if (name && version) print "pkg\t" name "\t" version "\t" arch; name=version=arch=""}
         END{if (name && version) print "pkg\t" name "\t" version "\t" arch}' /lib/apk/db/installed
else
    printf 'warning\tsoftware_unavailable\n'
    exit 0
fi || printf 'warning\tsoftware_unavailable\n'
"#;

fn agent_files(platform: &str) -> Result<Vec<(&'static str, Vec<u8>)>, AuthError> {
    let windows: [(&str, &[u8]); 6] = [
        (
            "collect_windows_snapshot.ps1",
            include_bytes!("../../auditledger/collect_windows_snapshot.ps1"),
        ),
        (
            "windows_inventory.ps1",
            include_bytes!("../../auditledger/windows_inventory.ps1"),
        ),
        (
            "windows_host_audit.ps1",
            include_bytes!("../../auditledger/windows_host_audit.ps1"),
        ),
        (
            "windows_system_files.ps1",
            include_bytes!("../../auditledger/windows_system_files.ps1"),
        ),
        (
            "windows_local_accounts.ps1",
            include_bytes!("../../auditledger/windows_local_accounts.ps1"),
        ),
        (
            "install_endpoint_agent.ps1",
            include_bytes!("../../auditledger/install_endpoint_agent.ps1"),
        ),
    ];
    match platform {
        "windows" => {
            let mut files = windows
                .into_iter()
                .map(|(name, bytes)| {
                    let mut content = Vec::with_capacity(bytes.len() + 3);
                    if !bytes.starts_with(b"\xef\xbb\xbf") {
                        content.extend_from_slice(b"\xef\xbb\xbf");
                    }
                    content.extend_from_slice(bytes);
                    (name, content)
                })
                .collect::<Vec<_>>();
            files.push((
                "auditledger-agent.exe",
                include_bytes!("../../windows-agent/target/release/auditledger-agent.exe").to_vec(),
            ));
            Ok(files)
        }
        "linux" => Ok(vec![
            (
                "auditledger-linux-agent",
                include_bytes!(
                    "../../linux-agent/target/x86_64-unknown-linux-gnu/release/auditledger-linux-agent"
                )
                .to_vec(),
            ),
            ("linux_inventory.sh", LINUX_INVENTORY.as_bytes().to_vec()),
            (
                "install_endpoint_agent_linux.sh",
                include_bytes!("../../auditledger/install_endpoint_agent_linux.sh")
                    .iter()
                    .copied()
                    .filter(|byte| *byte != b'\r')
                    .collect(),
            ),
        ]),
        _ => Err(AuthError::InvalidInput(
            "Неподдерживаемая платформа агента.".into(),
        )),
    }
}

pub(crate) fn write_payload(directory: &Path, platform: &str) -> Result<(), AuthError> {
    if !directory.is_absolute() {
        return Err(AuthError::InvalidInput(
            "Укажите абсолютный каталог для файлов агента.".into(),
        ));
    }
    let files = agent_files(platform)?;
    fs::create_dir(directory).map_err(|_| {
        AuthError::InvalidInput("Каталог файлов агента уже существует или недоступен.".into())
    })?;
    for (name, bytes) in files {
        fs::write(directory.join(name), bytes)
            .map_err(|_| AuthError::InvalidInput("Не удалось записать файлы агента.".into()))?;
    }
    Ok(())
}

fn certificate_der(path: &Path) -> Result<String, AuthError> {
    let pem = std::fs::read_to_string(path).map_err(|_| AuthError::Unavailable)?;
    let encoded: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----BEGIN ") && !line.starts_with("-----END "))
        .map(str::trim)
        .collect();
    STANDARD
        .decode(encoded)
        .map(|der| STANDARD.encode(der))
        .map_err(|_| AuthError::Unavailable)
}

pub(crate) fn bundle(
    agent_id: &str,
    credential: &str,
    hostname: &str,
    platform: &str,
) -> Result<Vec<u8>, AuthError> {
    let mut files = agent_files(platform)?;
    let mut config = json!({"id": agent_id, "credential": credential, "hostname": hostname, "platform": platform});
    if let Ok(value) = std::env::var("AUDIT_AGENT_FALLBACK_PORT") {
        if !value.is_empty() {
            let port = value
                .parse::<u16>()
                .ok()
                .filter(|port| *port > 0)
                .filter(|_| std::env::var_os("AUDIT_AGENT_HTTPS_ADDR").is_some())
                .ok_or_else(|| {
                    AuthError::InvalidInput("Проверьте резервный порт агента.".into())
                })?;
            config["fallback_port"] = json!(port);
        }
    }
    if let Some(root) = std::env::var_os("AUDIT_MANAGED_TLS_DIR") {
        let root = Path::new(&root);
        if !root.is_absolute() {
            return Err(AuthError::InvalidInput(
                "Укажите абсолютный AUDIT_MANAGED_TLS_DIR.".into(),
            ));
        }
        config["server_ca"] = json!(certificate_der(&root.join("ca.pem"))?);
    }
    files.push((
        "agent.json",
        serde_json::to_vec(&config).map_err(|_| AuthError::Unavailable)?,
    ));
    let command = if platform == "windows" {
        "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File .\\install_endpoint_agent.ps1 -ServerAddress 192.168.152.1"
    } else {
        "sudo sh install_endpoint_agent_linux.sh 192.168.152.1"
    };
    files.push(("README.txt", format!(
        "Extract the private package on the approved computer and run:\n{command}\nReplace the example with the AuditLedger server IP address. The agent uses HTTPS on port 443. If enabled on the server, it also uses a separate TLS port from the enrollment profile. The address must match the server certificate SAN. The agent uses no client certificate. The agent checks the server with the public CA in its enrollment profile or with system trust. Keep the package private.\n"
    ).into_bytes()));
    Ok(stored_zip(files))
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

fn u16_le(output: &mut Vec<u8>, value: usize) {
    output.extend_from_slice(&(value as u16).to_le_bytes());
}
fn u32_le(output: &mut Vec<u8>, value: usize) {
    output.extend_from_slice(&(value as u32).to_le_bytes());
}

fn stored_zip(files: Vec<(&str, Vec<u8>)>) -> Vec<u8> {
    let entry_count = files.len();
    let mut output = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let offset = output.len();
        let checksum = crc32(&data);
        u32_le(&mut output, 0x0403_4b50);
        u16_le(&mut output, 20);
        u16_le(&mut output, 0x800);
        u16_le(&mut output, 0);
        u16_le(&mut output, 0);
        u16_le(&mut output, 0x21);
        u32_le(&mut output, checksum as usize);
        u32_le(&mut output, data.len());
        u32_le(&mut output, data.len());
        u16_le(&mut output, name.len());
        u16_le(&mut output, 0);
        output.extend_from_slice(name.as_bytes());
        output.extend_from_slice(&data);

        u32_le(&mut central, 0x0201_4b50);
        u16_le(&mut central, 20);
        u16_le(&mut central, 20);
        u16_le(&mut central, 0x800);
        u16_le(&mut central, 0);
        u16_le(&mut central, 0);
        u16_le(&mut central, 0x21);
        u32_le(&mut central, checksum as usize);
        u32_le(&mut central, data.len());
        u32_le(&mut central, data.len());
        u16_le(&mut central, name.len());
        u16_le(&mut central, 0);
        u16_le(&mut central, 0);
        u16_le(&mut central, 0);
        u16_le(&mut central, 0);
        u32_le(&mut central, 0);
        u32_le(&mut central, offset);
        central.extend_from_slice(name.as_bytes());
    }
    let central_offset = output.len();
    let central_size = central.len();
    output.extend_from_slice(&central);
    u32_le(&mut output, 0x0605_4b50);
    u16_le(&mut output, 0);
    u16_le(&mut output, 0);
    u16_le(&mut output, entry_count);
    u16_le(&mut output, entry_count);
    u32_le(&mut output, central_size);
    u32_le(&mut output, central_offset);
    u16_le(&mut output, 0);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored_entries(archive: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut entries = Vec::new();
        let mut offset = 0;
        while archive.get(offset..offset + 4) == Some(b"PK\x03\x04".as_slice()) {
            let word = |position| {
                u16::from_le_bytes(archive[position..position + 2].try_into().unwrap()) as usize
            };
            let dword = |position| {
                u32::from_le_bytes(archive[position..position + 4].try_into().unwrap()) as usize
            };
            assert_eq!(word(offset + 8), 0, "payload entries must be stored");
            let size = dword(offset + 18);
            let name_length = word(offset + 26);
            let extra_length = word(offset + 28);
            let name_start = offset + 30;
            let data_start = name_start + name_length + extra_length;
            let name = std::str::from_utf8(&archive[name_start..name_start + name_length])
                .unwrap()
                .to_owned();
            entries.push((name, archive[data_start..data_start + size].to_vec()));
            offset = data_start + size;
        }
        assert_eq!(
            archive.get(offset..offset + 4),
            Some(b"PK\x01\x02".as_slice())
        );
        entries
    }

    fn payload_entry<'a>(entries: &'a [(String, Vec<u8>)], name: &str) -> &'a [u8] {
        &entries
            .iter()
            .find(|(candidate, _)| candidate == name)
            .unwrap_or_else(|| panic!("missing {name}"))
            .1
    }

    #[test]
    fn credentials_accept_only_one_canonical_agent_bearer_token() {
        let id = "123e4567-e89b-12d3-a456-426614174000";
        let token = "A".repeat(43);
        let (parsed, digest) = credentials(&format!("Bearer {id}.{token}")).unwrap();
        assert_eq!(parsed, id);
        assert_eq!(
            digest,
            "0f007385b6f9d4b7eeb2748605afe1a984a0a3bfa3f014d09e2a784ce9e5cd1a"
        );
        for invalid in [
            String::new(),
            format!("bearer {id}.{token}"),
            format!("Bearer {id}"),
            format!("Bearer not-a-uuid.{token}"),
            format!("Bearer {id}.short"),
            format!("Bearer {id}.{}extra", "A".repeat(43)),
        ] {
            assert!(credentials(&invalid).is_err(), "accepted {invalid}");
        }
    }

    #[test]
    fn enrollment_names_and_addresses_match_the_python_contract() {
        assert!(valid_enrollment("192.168.152.10", "vm01", "windows"));
        assert!(valid_enrollment(
            "10.20.30.40",
            "host.example.test",
            "linux"
        ));
        assert!(names_match("windows", "VM01", "vm01.example.test"));
        assert!(names_match("linux", "host.example.test", "HOST"));
        assert!(!names_match(
            "linux",
            "host.example.test",
            "host.other.test"
        ));
        for (asset, hostname, platform) in [
            ("192.0.2.10", "vm01", "windows"),
            ("127.0.0.1", "vm01", "windows"),
            ("::1", "vm01", "linux"),
            ("192.168.152.10", "vm01.example.test", "windows"),
            ("192.168.152.10", "bad name", "linux"),
            ("192.168.152.10", "vm01", "other"),
        ] {
            assert!(
                !valid_enrollment(asset, hostname, platform),
                "accepted {asset} {hostname} {platform}"
            );
        }
    }

    #[test]
    fn agent_registration_checks_only_declared_windows_families() {
        let windows7 = json!({"release": "6.1.7601", "build": "7601", "role": "workstation"});
        let windows10 = json!({"release": "10.0.19045", "build": "19045", "role": "workstation"});
        let windows11 = json!({"release": "10.0.22631", "build": "22631", "role": "workstation"});
        let xp = json!({"release": "5.1.2600", "build": "2600", "role": "workstation"});
        assert!(registered_windows_matches(&windows7, Some("7")));
        assert!(registered_windows_matches(&windows10, None));
        assert!(registered_windows_matches(&windows10, Some("10")));
        assert!(!registered_windows_matches(&windows10, Some("11")));
        assert!(registered_windows_matches(&windows11, Some("11")));
        assert!(!registered_windows_matches(&windows11, Some("10")));
        assert!(registered_windows_matches(&xp, None));
        assert!(registered_windows_matches(&xp, Some("XP")));
        assert!(!registered_windows_matches(&xp, Some("7")));
        assert!(!registered_windows_matches(&windows7, Some("XP")));
        assert!(!registered_windows_matches(&xp, Some("xp")));
        assert!(!registered_windows_matches(&xp, Some("10")));
        assert!(!registered_windows_matches(&windows10, Some("other")));
        assert!(!registered_windows_matches(
            &json!({"release": "6.1.7600", "build": "7600", "role": "workstation"}),
            Some("7")
        ));
        assert!(!registered_windows_matches(
            &json!({"release": "5.2.3790", "build": "3790", "role": "workstation"}),
            Some("XP")
        ));
        assert!(!registered_windows_matches(
            &json!({"release": "6.1.7601", "build": "7600", "role": "workstation"}),
            Some("7")
        ));
        assert!(!registered_windows_matches(
            &json!({"release": "6.1.7601", "build": "7601", "role": "server"}),
            Some("7")
        ));
    }

    #[test]
    fn generated_credentials_and_agent_bundles_are_well_formed() {
        let first = new_credential().unwrap();
        let second = new_credential().unwrap();
        assert_eq!(first.len(), 43);
        assert_ne!(first, second);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);

        let id = "123e4567-e89b-12d3-a456-426614174000";
        for platform in ["windows", "linux"] {
            let bundle = bundle(id, &first, "vm01", platform).unwrap();
            assert!(bundle.starts_with(b"PK\x03\x04"));
            assert_eq!(&bundle[bundle.len() - 22..bundle.len() - 18], b"PK\x05\x06");
            assert_eq!(&bundle[bundle.len() - 2..], &[0, 0]);
            let text = String::from_utf8_lossy(&bundle);
            for expected in ["agent.json", "README.txt", id, first.as_str()] {
                assert!(
                    text.contains(expected),
                    "missing {expected} in {platform} package"
                );
            }
            assert!(text.contains(if platform == "windows" {
                "install_endpoint_agent.ps1"
            } else {
                "install_endpoint_agent_linux.sh"
            }));
        }
        assert!(bundle(id, &first, "vm01", "other").is_err());
    }

    #[test]
    fn native_agent_zip_payloads_have_exact_binary_and_script_contracts() {
        let id = "123e4567-e89b-12d3-a456-426614174000";
        let credential = "A".repeat(43);
        let windows = stored_entries(&bundle(id, &credential, "vm01", "windows").unwrap());
        let windows_names = windows
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            windows_names,
            vec![
                "collect_windows_snapshot.ps1",
                "windows_inventory.ps1",
                "windows_host_audit.ps1",
                "windows_system_files.ps1",
                "windows_local_accounts.ps1",
                "install_endpoint_agent.ps1",
                "auditledger-agent.exe",
                "agent.json",
                "README.txt",
            ]
        );
        assert_eq!(
            payload_entry(&windows, "auditledger-agent.exe"),
            include_bytes!("../../windows-agent/target/release/auditledger-agent.exe")
        );
        for name in &windows_names[..6] {
            assert!(payload_entry(&windows, name).starts_with(b"\xef\xbb\xbf"));
        }
        assert!(!windows_names.contains(&"endpoint_agent.ps1"));
        assert!(!windows_names.contains(&"WindowsAgentService.cs"));

        let linux = stored_entries(&bundle(id, &credential, "vm01", "linux").unwrap());
        let linux_names = linux
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            linux_names,
            vec![
                "auditledger-linux-agent",
                "linux_inventory.sh",
                "install_endpoint_agent_linux.sh",
                "agent.json",
                "README.txt",
            ]
        );
        let native = payload_entry(&linux, "auditledger-linux-agent");
        assert!(native.starts_with(b"\x7fELF"));
        assert_eq!(
            native,
            include_bytes!(
                "../../linux-agent/target/x86_64-unknown-linux-gnu/release/auditledger-linux-agent"
            )
        );
        assert_eq!(
            payload_entry(&linux, "linux_inventory.sh"),
            LINUX_INVENTORY.as_bytes()
        );
        assert!(linux_names.iter().all(|name| !name.ends_with(".py")));
        assert!(!linux_names.contains(&"endpoint_agent_linux.py"));
        let installer = payload_entry(&linux, "install_endpoint_agent_linux.sh");
        assert!(!installer.windows(2).any(|bytes| bytes == b"\r\n"));
        assert!(
            !String::from_utf8_lossy(installer)
                .to_ascii_lowercase()
                .contains("python")
        );
    }

    #[test]
    fn accepted_continuation_remains_active_after_the_original_expiry() {
        let accepted_at = Utc::now();
        let original_expiry = accepted_at + chrono::Duration::seconds(30);
        let extended = continuation_deadline(true, accepted_at, original_expiry);
        assert_eq!(
            extended,
            accepted_at + chrono::Duration::seconds(CONTINUATION_TIMEOUT_SECONDS)
        );
        assert!(original_expiry + chrono::Duration::seconds(1) < extended);
        assert!(extended < accepted_at + chrono::Duration::seconds(7200));
        assert_eq!(CONTINUATION_TIMEOUT_SECONDS, 6720);
    }

    #[test]
    fn duplicate_continuation_preserves_the_original_expiry() {
        let accepted_at = Utc::now();
        let original_expiry = accepted_at + chrono::Duration::seconds(30);
        assert_eq!(
            continuation_deadline(false, accepted_at, original_expiry),
            original_expiry
        );
    }

    #[test]
    fn final_ready_receipt_has_no_partial_timeout() {
        assert_eq!(
            receipt_action("ready", true, true),
            ReceiptAction::Ready {
                partial_timeout: false
            }
        );
    }

    #[test]
    fn collection_deadline_distinguishes_complete_partial_and_empty_receipts() {
        assert_eq!(receipt_action("pending", false, false), ReceiptAction::Wait);
        assert_eq!(receipt_action("leased", false, true), ReceiptAction::Wait);
        assert_eq!(
            receipt_action("pending", true, false),
            ReceiptAction::Timeout
        );
        assert_eq!(
            receipt_action("leased", true, true),
            ReceiptAction::Ready {
                partial_timeout: true
            }
        );
        assert_eq!(
            receipt_action("ready", true, true),
            ReceiptAction::Ready {
                partial_timeout: false
            }
        );
        assert_eq!(
            receipt_action("expired", false, false),
            ReceiptAction::Timeout
        );
        assert_eq!(
            receipt_action("consumed", false, false),
            ReceiptAction::Timeout
        );
    }

    #[test]
    fn qa_raw_capture_is_opt_in_exact_and_never_overwrites() {
        let _guard = crate::test_env::ENVIRONMENT.lock().unwrap();
        let root = std::env::temp_dir().join(format!(
            "auditledger-agent-raw-capture-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let request = "0ceffcfa-98ca-4f10-88b7-0ff6fffc1e81";
        let path = root.join(format!("{request}.gzip"));
        {
            let mut restore = crate::test_env::EnvRestore::new();
            restore.set(super::QA_AGENT_CAPTURE_DIR, "");
            super::qa_capture_agent_snapshot(request, b"disabled").unwrap();
            assert!(!path.exists());

            restore.set(super::QA_AGENT_CAPTURE_DIR, &root);
            super::qa_capture_agent_snapshot(request, b"first raw bytes").unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"first raw bytes");
            super::qa_capture_agent_snapshot(request, b"retry must not replace").unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"first raw bytes");

            restore.set(super::QA_AGENT_CAPTURE_DIR, "relative-capture-directory");
            assert!(super::qa_capture_agent_snapshot(request, b"invalid").is_err());
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn accept_diagnostics_have_stable_stage_and_category_mapping() {
        for (stage, identifier) in [
            (AcceptStage::Unpack, "unpack"),
            (AcceptStage::PreviousOpen, "previous_open"),
            (AcceptStage::WindowsParse, "windows_parse"),
            (AcceptStage::Registration, "registration"),
            (AcceptStage::Cursor, "cursor"),
            (AcceptStage::CapturedAt, "captured_at"),
            (AcceptStage::Digest, "digest"),
            (AcceptStage::Seal, "seal"),
            (AcceptStage::Database, "database"),
        ] {
            assert_eq!(stage.as_str(), identifier);
        }
        for (error, category) in [
            (AuthError::Invalid, "authentication"),
            (AuthError::Conflict("conflict"), "conflict"),
            (AuthError::ConflictOwned("conflict".into()), "conflict"),
            (
                AuthError::InvalidInput("invalid input".into()),
                "invalid_input",
            ),
            (AuthError::Unavailable, "unavailable"),
        ] {
            assert_eq!(accept_failure_category(&error).as_str(), category);
        }
    }

    #[test]
    fn accept_diagnostics_include_allowlisted_reason_without_raw_error_text() {
        let message = "Файловый проход не связан с сохранённым снимком.";
        let diagnostic = accept_diagnostic(
            AcceptStage::WindowsParse,
            &AuthError::InvalidInput(message.into()),
        );
        assert_eq!(
            diagnostic,
            "endpoint_agents::accept failure stage=windows_parse:file_walk_continuation category=invalid_input"
        );
        assert!(!diagnostic.contains(message));
    }

    #[test]
    fn accept_diagnostics_exclude_error_contents_and_secrets() {
        let secrets = [
            "synthetic-credential-secret",
            r"C:\private\snapshot.json",
            "Bearer synthetic-token",
        ];
        for error in [
            AuthError::InvalidInput(secrets.join(" ")),
            AuthError::ConflictOwned(secrets.join(" ")),
        ] {
            let diagnostic = accept_diagnostic(AcceptStage::WindowsParse, &error);
            assert!(
                diagnostic
                    .starts_with("endpoint_agents::accept failure stage=windows_parse category=")
            );
            for secret in secrets {
                assert!(!diagnostic.contains(secret));
            }
        }
        assert_eq!(
            accept_diagnostic(
                AcceptStage::CapturedAt,
                &AuthError::InvalidInput(secrets.join(" "))
            ),
            "endpoint_agents::accept failure stage=captured_at category=invalid_input"
        );
    }
}

#[cfg(test)]
#[path = "endpoint_agent_contract_tests.rs"]
mod contract_tests;
