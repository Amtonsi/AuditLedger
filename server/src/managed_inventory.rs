use crate::{auth::AuthError, canonical, inventory, snapshot_storage};
use chrono::{DateTime, SecondsFormat, Utc};
use postgres::{Client, Transaction};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::{collections::BTreeMap, path::Path};

fn push_warning(report: &mut Value, warning: &str) {
    if !report.get("warnings").is_some_and(Value::is_array) {
        report["warnings"] = json!([]);
    }
    if let Some(warnings) = report["warnings"].as_array_mut() {
        warnings.push(json!(warning));
    }
}

fn assess_windows_oval(
    report: &mut Value,
    root: Option<&Path>,
    scope: &str,
    asset: &str,
) -> Result<(), AuthError> {
    report
        .as_object_mut()
        .ok_or_else(|| AuthError::InvalidInput("Отчёт Windows должен быть объектом.".into()))?
        .remove("windows_oval");
    let warnings = report
        .get("warnings")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            AuthError::InvalidInput("Предупреждения Windows должны быть массивом.".into())
        })?
        .iter()
        .filter(|warning| {
            !matches!(
                warning.as_str(),
                Some("windows_oval_incomplete" | "windows_oval_unavailable")
            )
        })
        .cloned()
        .collect::<Vec<_>>();
    report["warnings"] = Value::Array(warnings);
    let assessment = match root {
        Some(root) => crate::oval_reuse::assess_active(report, root, scope, asset),
        None => Err(AuthError::Unavailable),
    };
    match assessment {
        Ok(Some(assessment)) => {
            if !assessment.complete {
                push_warning(report, "windows_oval_incomplete");
            }
            report["windows_oval"] = assessment.report;
        }
        Ok(None) => {}
        Err(_) => push_warning(report, "windows_oval_unavailable"),
    }
    Ok(())
}

fn needs_incomplete_warning(results: &Value) -> bool {
    ["unknown", "error", "not evaluated"]
        .iter()
        .any(|status| results["counts"][status].as_u64().unwrap_or(0) > 0)
}

fn selected_linux_profile<'a>(report: &Value, profiles: &'a [Value]) -> Option<&'a Value> {
    let selector = (
        report.get("distribution_id").and_then(Value::as_str),
        report.get("distribution_version").and_then(Value::as_str),
        report.get("manager").and_then(Value::as_str),
    );
    profiles.iter().find(|profile| {
        (
            profile.get("distribution_id").and_then(Value::as_str),
            profile.get("distribution_version").and_then(Value::as_str),
            profile.get("manager").and_then(Value::as_str),
        ) == selector
    })
}

pub(crate) fn assess_linux(report: &mut Value, profiles: &[Value], root: Option<&Path>) {
    if profiles.is_empty() {
        return;
    }
    let Some(profile) = selected_linux_profile(report, profiles) else {
        push_warning(report, "linux_oval_no_profile");
        return;
    };
    let Some(root) = root else {
        push_warning(report, "linux_oval_unavailable");
        return;
    };
    match crate::managed_linux_oval::evaluate(report, profile, root) {
        Ok(results) => {
            let incomplete = needs_incomplete_warning(&results);
            report["linux_oval"] = results;
            if incomplete {
                push_warning(report, "linux_oval_incomplete");
            }
        }
        Err(_) => push_warning(report, "linux_oval_unavailable"),
    }
}

fn linux_oval_profiles(project: &str, payload: &Value) -> Result<Vec<Value>, AuthError> {
    let identifier = payload
        .get("inventory_group")
        .and_then(Value::as_str)
        .unwrap_or("");
    if identifier == "registered-agents" {
        return Ok(Vec::new());
    }
    let groups = crate::managed_targeted::configured_groups()?;
    let group = groups
        .iter()
        .find(|group| group.project_id == project && group.id == identifier)
        .ok_or_else(|| {
            AuthError::InvalidInput(
                "Настройки группы изменились после постановки задания в очередь. Запустите задание повторно.".into(),
            )
        })?;
    let expected = payload
        .get("inventory_group_sha256")
        .and_then(Value::as_str)
        .unwrap_or("");
    if group.fingerprint()? != expected {
        return Err(AuthError::InvalidInput(
            "Настройки группы изменились после постановки задания в очередь. Запустите задание повторно.".into(),
        ));
    }
    Ok(group.linux_oval.clone())
}

fn needs_linux_cpe_fallback(report: &Value, platform: &str) -> bool {
    platform == "linux"
        && report.get("audit").is_none()
        && report.get("linux_oval").is_none()
        && report.get("cpe").and_then(Value::as_str).is_some()
}

fn agent_channel_status(report: &Value) -> &'static str {
    if report.get("agent_deadline").and_then(Value::as_str) == Some("partial_timeout") {
        "partial_timeout"
    } else if report.get("agent_channel").and_then(Value::as_str) == Some("tls") {
        "received_tls"
    } else {
        "received"
    }
}

pub(crate) fn consume_ready_agents(transaction: &mut Transaction<'_>) -> Result<usize, AuthError> {
    let rows = transaction.query(
        "SELECT r.id::text, r.project_id::text, r.operation_id::text, host(a.asset),
        a.id::text, a.platform, r.snapshot, r.snapshot_sha256, o.result, o.payload
        FROM endpoint_collection_requests r JOIN endpoint_collectors a ON a.id = r.collector_id
        JOIN server_operations o ON o.project_id = r.project_id AND o.id = r.operation_id
        WHERE r.status = 'ready' AND o.status = 'running'
        ORDER BY r.created_at, r.id LIMIT 32 FOR UPDATE OF r, o SKIP LOCKED",
        &[],
    )?;
    let mut consumed = 0;
    let mut fallback = BTreeMap::new();
    let mut oval_profiles = BTreeMap::new();
    for row in rows {
        let request: &str = row.get(0);
        let project: &str = row.get(1);
        let operation: &str = row.get(2);
        let asset: &str = row.get(3);
        let agent: &str = row.get(4);
        let platform: &str = row.get(5);
        let stored: Option<Value> = row.get(6);
        let digest: Option<String> = row.get(7);
        let stored = stored.ok_or(AuthError::Unavailable)?;
        let digest = digest.ok_or(AuthError::Unavailable)?;
        let mut result = row.get::<_, Option<Value>>(8).unwrap_or_else(|| json!({}));
        let catalogs = result.pointer("/managed_inventory/catalogs").cloned();
        let mut report = crate::fact_reuse::open_stored(
            transaction,
            project,
            operation,
            asset,
            &stored,
            &digest,
        )?;
        report["platform"] = json!(platform);
        let payload = row.get::<_, Value>(9);
        let operation_scope = crate::oval_reuse::operation_scope(&payload, operation);
        report["fact_reuse"]["operation_scope"] = json!(operation_scope);
        if platform == "windows" && report.get("audit").is_some() {
            let topology = report.pointer("/audit/topology").cloned();
            crate::windows_catalog::read_and_assess_with_topology(
                transaction,
                &mut report,
                catalogs.as_ref(),
                topology.as_ref(),
            )?;
        }
        if platform == "windows" && report.get("audit").is_some() {
            let root = crate::maintenance::root().ok();
            assess_windows_oval(&mut report, root.as_deref(), &operation_scope, asset)?;
        }
        if platform == "linux"
            && report.get("audit").is_none()
            && report.get("linux_oval").is_none()
        {
            if !oval_profiles.contains_key(operation) {
                oval_profiles.insert(
                    operation.to_owned(),
                    linux_oval_profiles(project, &payload)?,
                );
            }
            let root = if oval_profiles[operation].is_empty() {
                None
            } else {
                crate::maintenance::root().ok()
            };
            assess_linux(&mut report, &oval_profiles[operation], root.as_deref());
        }
        if needs_linux_cpe_fallback(&report, platform) {
            if let Some(cpe) = report.get("cpe").and_then(Value::as_str) {
                let evaluated = fallback
                    .entry(cpe.to_owned())
                    .or_insert_with(|| crate::linux_cpe::evaluate(transaction, cpe));
                report["linux_cpe"] = evaluated.clone();
            }
        }
        report["collection"] = inventory::inventory_receipt(&report, "agent");
        let digest = canonical::digest(&report);
        let stored = snapshot_storage::seal(&report, project, operation, asset, &digest)?;
        let hostname = report
            .get("host")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let role = report
            .get("role")
            .and_then(Value::as_str)
            .filter(|role| matches!(*role, "workstation" | "server"));
        let dns = report
            .pointer("/node_identity/dns_name")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty());
        let netbios = report
            .pointer("/node_identity/netbios_name")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty());
        let (captured, submicro_ns) = snapshot_storage::timestamp_parts(
            report.get("facts_captured_at").and_then(Value::as_str),
        );
        let identity = format!("AuditLedger Agent {agent}");
        let saved = transaction.query_one("INSERT INTO managed_inventory_snapshots
            (project_id, operation_id, asset, hostname, platform, transport, identity, report, sha256,
             origin_snapshot_id, device_role, dns_name, netbios_name, facts_captured_at, facts_submicro_ns)
            VALUES ($1::text::uuid, $2::text::uuid, $3::text::inet, $4, $5, 'agent', $6, $7, $8,
                    NULL, $9, $10, $11, $12::text::timestamptz, $13) RETURNING id::text",
            &[&project, &operation, &asset, &hostname, &platform, &identity, &stored, &digest,
              &role, &dns, &netbios, &captured, &submicro_ns])?;
        let snapshot_id: &str = saved.get(0);
        if report.get("windows_oval").is_some() {
            if let Ok(root) = crate::maintenance::root() {
                crate::oval_reuse::remember_source(
                    &report,
                    &root,
                    &operation_scope,
                    asset,
                    crate::oval_reuse::SnapshotReference {
                        snapshot_id: snapshot_id.to_owned(),
                        sha256: digest.clone(),
                    },
                );
            }
        }
        transaction.execute("UPDATE endpoint_collection_requests SET status = 'consumed', snapshot = NULL, snapshot_sha256 = NULL
            WHERE id = $1::text::uuid AND project_id = $2::text::uuid AND operation_id = $3::text::uuid AND status = 'ready'",
            &[&request, &project, &operation])?;
        let partial = report
            .get("warnings")
            .and_then(Value::as_array)
            .is_some_and(|warnings| !warnings.is_empty());
        let outcome = json!({"asset": asset, "hostname": hostname, "platform": platform, "transport": "agent",
            "agent_status": agent_channel_status(&report),
            "status": if partial { "partial" } else { "complete" }, "report": snapshot_id});
        if !result
            .get("managed_inventory")
            .is_some_and(Value::is_object)
        {
            result["managed_inventory"] = json!({"received": 0, "outcomes": []});
        }
        let received = result
            .pointer("/managed_inventory/received")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            + 1;
        result["managed_inventory"]["received"] = json!(received);
        if !result["managed_inventory"]
            .get("outcomes")
            .is_some_and(Value::is_array)
        {
            result["managed_inventory"]["outcomes"] = json!([]);
        }
        result["managed_inventory"]["outcomes"]
            .as_array_mut()
            .expect("outcomes list")
            .push(outcome);
        transaction.execute("UPDATE server_operations SET result = $1 WHERE project_id = $2::text::uuid AND id = $3::text::uuid",
            &[&result, &project, &operation])?;
        consumed += 1;
    }
    Ok(consumed)
}

pub(crate) fn reassessment_result(
    database: &mut Client,
    operation: &str,
    project: &str,
    task: &str,
    snapshot: &str,
) -> Result<Value, AuthError> {
    let mut transaction = database.transaction()?;
    let source = transaction.query_opt(
        "SELECT s.id::text, s.operation_id::text, host(s.asset), s.hostname, s.platform, s.transport,
                s.identity, s.report, s.sha256, s.captured_at
         FROM managed_inventory_snapshots s JOIN server_operations o ON o.id = s.operation_id
         WHERE s.project_id = $1::text::uuid AND s.id = $2::text::uuid
           AND s.origin_snapshot_id IS NULL AND o.task_id = $3::text::uuid",
        &[&project, &snapshot, &task],
    )?.ok_or_else(|| AuthError::InvalidInput("Исходный снимок не найден.".into()))?;
    let original_operation = source.get::<_, String>(1);
    let asset = source.get::<_, String>(2);
    let hostname = source.get::<_, String>(3);
    let platform = source.get::<_, String>(4);
    let transport = source.get::<_, String>(5);
    let identity = source.get::<_, String>(6);
    let original_digest = source.get::<_, String>(8);
    let captured = source.get::<_, DateTime<Utc>>(9);
    if platform != "windows" {
        return Err(AuthError::InvalidInput(
            "Для пересчёта нужен снимок аудита Windows.".into(),
        ));
    }
    let mut report = snapshot_storage::open(
        &source.get::<_, Value>(7),
        project,
        &original_operation,
        &asset,
        &original_digest,
    )?;
    report["platform"] = json!(platform.as_str());
    let audit = report
        .get("audit")
        .cloned()
        .filter(Value::is_object)
        .ok_or_else(|| {
            AuthError::InvalidInput("Для пересчёта нужны сохранённые факты аудита Windows.".into())
        })?;
    if !audit
        .get("sections")
        .and_then(Value::as_object)
        .is_some_and(|sections| !sections.is_empty())
    {
        return Err(AuthError::InvalidInput(
            "Для пересчёта нужны сохранённые факты аудита Windows.".into(),
        ));
    }
    let revisions = crate::windows_catalog::catalog_revisions(&mut transaction, None)?;
    if revisions.as_object().is_none_or(Map::is_empty) {
        return Err(AuthError::InvalidInput(
            "Для пересчёта требуется активная редакция БДУ или CVE.".into(),
        ));
    }
    let selected = json!({"bdu":revisions.get("bdu").and_then(|revision|revision.get("id")),
        "cve":revisions.get("cve").and_then(|revision|revision.get("id"))});
    let topology = audit.get("topology").cloned();
    let retained: Map<String, Value> = ["sections", "findings", "ports"]
        .into_iter()
        .filter_map(|key| audit.get(key).cloned().map(|value| (key.to_owned(), value)))
        .collect();
    report["audit"] = Value::Object(retained);
    let facts_captured_at = match crate::oval_windows_facts::collection_timestamp(&report) {
        Some(timestamp) => timestamp.to_owned(),
        None => {
            // Retain the legacy ordering key without presenting receipt as collection.
            report["facts_time_source"] = json!("received");
            captured.to_rfc3339_opts(SecondsFormat::AutoSi, false)
        }
    };
    report["facts_captured_at"] = json!(facts_captured_at);
    report["reassessment"] = json!({"origin_snapshot_id":snapshot, "sha256":original_digest});
    report["fact_reuse"]["operation_scope"] = json!(operation);
    let warnings: Vec<Value> = report
        .get("warnings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|warning| {
            !matches!(
                warning.as_str(),
                Some("windows_cve_unavailable" | "windows_bdu_unavailable")
            )
        })
        .collect();
    report["warnings"] = json!(warnings);
    crate::windows_catalog::read_and_assess_with_topology(
        &mut transaction,
        &mut report,
        Some(&selected),
        topology.as_ref(),
    )?;
    let root = crate::maintenance::root().ok();
    assess_windows_oval(&mut report, root.as_deref(), operation, &asset)?;
    if transaction.query_opt(
        "SELECT audit_task_window_open(payload->'window_policy', clock_timestamp())
         FROM server_operations WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND status = 'running' FOR SHARE",
        &[&project, &operation],
    )?.is_none() {
        return Err(AuthError::InvalidInput("Запуск сетевой инвентаризации уже завершён.".into()));
    }
    let partial = report
        .get("warnings")
        .and_then(Value::as_array)
        .is_some_and(|warnings| !warnings.is_empty());
    let digest = canonical::digest(&report);
    let stored = snapshot_storage::seal(&report, project, operation, &asset, &digest)?;
    let role = report
        .get("role")
        .and_then(Value::as_str)
        .filter(|role| matches!(*role, "workstation" | "server"));
    let dns = report
        .pointer("/node_identity/dns_name")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    let netbios = report
        .pointer("/node_identity/netbios_name")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    let (captured, submicro_ns) = snapshot_storage::timestamp_parts(Some(&facts_captured_at));
    let saved = transaction.query_one(
        "INSERT INTO managed_inventory_snapshots
            (project_id, operation_id, asset, hostname, platform, transport, identity, report, sha256,
             origin_snapshot_id, device_role, dns_name, netbios_name, facts_captured_at, facts_submicro_ns)
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::inet, $4, 'windows', $5, $6, $7, $8,
                 $9::text::uuid, $10, $11, $12, $13::text::timestamptz, $14) RETURNING id::text",
        &[&project, &operation, &asset, &hostname, &transport, &identity, &stored, &digest,
          &snapshot, &role, &dns, &netbios, &captured, &submicro_ns],
    )?;
    let snapshot_id = saved.get::<_, &str>(0);
    let result = json!({
        "group":"Пересчёт снимка Windows", "phase":"done", "range_size":1, "checked":0, "scheduled":0,
        "discovered":0, "received":1, "outcomes":[{"asset":asset, "hostname":hostname, "platform":platform,
            "transport":transport, "status":if partial{"partial"}else{"complete"}, "report":snapshot_id}],
        "window_closed":false, "discovery":"Сохранённый снимок", "catalogs":revisions,
        "origin_snapshot_id":snapshot, "facts_captured_at":facts_captured_at
    });
    let stored_result = json!({"managed_inventory":result.clone()});
    if transaction.execute("UPDATE server_operations SET result = $1 WHERE project_id = $2::text::uuid AND id = $3::text::uuid AND status = 'running'",
        &[&stored_result, &project, &operation])? != 1 {
        return Err(AuthError::InvalidInput("Запуск сетевой инвентаризации уже завершён.".into()));
    }
    transaction.commit()?;
    Ok(stored_result)
}

pub(crate) fn settle_agent_deadlines(
    transaction: &mut Transaction<'_>,
) -> Result<usize, AuthError> {
    let rows = transaction.query("SELECT r.id::text, r.project_id::text, r.operation_id::text, host(a.asset),
        r.snapshot, r.snapshot_sha256 FROM endpoint_collection_requests r
        JOIN endpoint_collectors a ON a.id = r.collector_id
        JOIN server_operations o ON o.id = r.operation_id AND o.project_id = r.project_id
        WHERE r.status IN ('pending', 'leased') AND r.expires_at <= clock_timestamp() AND o.status = 'running'
        ORDER BY r.created_at, r.id LIMIT 32 FOR UPDATE OF r, o SKIP LOCKED", &[])?;
    let settled = rows.len();
    for row in rows {
        let request = row.get::<_, &str>(0);
        let project = row.get::<_, &str>(1);
        let operation = row.get::<_, &str>(2);
        let asset = row.get::<_, &str>(3);
        let stored = row.get::<_, Option<Value>>(4);
        let digest = row.get::<_, Option<String>>(5);
        if let Some(stored) = stored {
            let digest = digest.ok_or(AuthError::Unavailable)?;
            let mut report = crate::fact_reuse::open_stored(
                transaction,
                project,
                operation,
                asset,
                &stored,
                &digest,
            )?;
            report["agent_deadline"] = json!("partial_timeout");
            let digest = canonical::digest(&report);
            let stored = snapshot_storage::seal(&report, project, operation, asset, &digest)?;
            transaction.execute("UPDATE endpoint_collection_requests SET status = 'ready', snapshot = $1, snapshot_sha256 = $2
                WHERE id = $3::text::uuid AND status IN ('pending', 'leased')", &[&stored, &digest, &request])?;
        } else {
            transaction.execute("UPDATE endpoint_collection_requests SET status = 'expired', snapshot = NULL, snapshot_sha256 = NULL
                WHERE id = $1::text::uuid AND status IN ('pending', 'leased')", &[&request])?;
        }
    }
    Ok(settled)
}

pub(crate) fn drive_agent_only(transaction: &mut Transaction<'_>) -> Result<usize, AuthError> {
    let Some(operation) = transaction.query_opt(
        "SELECT id::text, project_id::text, payload, result
        FROM server_operations WHERE kind = 'task' AND status = 'running'
          AND payload->>'mode' = 'managed_inventory'
          AND (payload->>'agent_only' = 'true' OR payload->>'platform' = 'linux')
        ORDER BY created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED",
        &[],
    )?
    else {
        return Ok(0);
    };
    let operation_id = operation.get::<_, String>(0);
    let project = operation.get::<_, String>(1);
    let payload = operation.get::<_, Value>(2);
    let group_name = if payload.get("agent_only").and_then(Value::as_bool) == Some(true) {
        "Зарегистрированные агенты".to_owned()
    } else {
        let identifier = payload
            .get("inventory_group")
            .and_then(Value::as_str)
            .unwrap_or("");
        let groups = crate::managed_targeted::configured_groups()?;
        let group = groups
            .iter()
            .find(|group| group.project_id == project && group.id == identifier)
            .ok_or_else(|| {
                AuthError::InvalidInput(
                    "Настройки группы изменились после постановки задания в очередь. Запустите задание повторно.".into(),
                )
            })?;
        let expected = payload
            .get("inventory_group_sha256")
            .and_then(Value::as_str)
            .unwrap_or("");
        if group.fingerprint()? != expected {
            return Err(AuthError::InvalidInput(
                "Настройки группы изменились после постановки задания в очередь. Запустите задание повторно.".into(),
            ));
        }
        group.name.clone()
    };
    let platform = payload
        .get("platform")
        .and_then(Value::as_str)
        .unwrap_or("any");
    if !matches!(platform, "any" | "windows" | "linux") {
        return Err(AuthError::InvalidInput(
            "Неподдерживаемая платформа агентного задания.".into(),
        ));
    }
    let scope = payload
        .get("scope")
        .and_then(Value::as_str)
        .filter(|scope| !scope.trim().is_empty())
        .map(|scope| {
            scope.trim().parse::<ipnet::IpNet>().map_err(|_| {
                AuthError::InvalidInput("Некорректная область агентного задания.".into())
            })
        })
        .transpose()?;
    if scope
        .as_ref()
        .is_some_and(|scope| !matches!(scope, ipnet::IpNet::V4(_)))
    {
        return Err(AuthError::InvalidInput(
            "Для агентов требуется область IPv4.".into(),
        ));
    }
    let scope = scope.map(|scope| scope.to_string());
    let agents = transaction.query("SELECT id::text, host(asset), hostname, platform,
        coalesce(last_seen >= clock_timestamp() - interval '40 seconds', false) AS online
        FROM endpoint_collectors WHERE project_id = $1::text::uuid AND enabled
          AND ($2 = 'any' OR platform = $2) AND ($3::text IS NULL OR asset <<= $3::text::inet) ORDER BY asset",
        &[&project, &platform, &scope])?;
    let mut result = operation
        .get::<_, Option<Value>>(3)
        .unwrap_or_else(|| json!({}));
    if !result
        .get("managed_inventory")
        .is_some_and(Value::is_object)
    {
        let catalogs = crate::windows_catalog::active_catalog_ids(transaction)?;
        let hosts: Vec<Value> = agents
            .iter()
            .map(|agent| {
                json!({"asset": agent.get::<_, &str>(1),
            "hostname": agent.get::<_, &str>(2), "platform": agent.get::<_, &str>(3),
            "addresses": [agent.get::<_, &str>(1)]})
            })
            .collect();
        let online = agents
            .iter()
            .filter(|agent| agent.get::<_, bool>(4))
            .count();
        let outcomes: Vec<Value> = agents.iter().filter(|agent| !agent.get::<_, bool>(4)).map(|agent| json!({
            "asset": agent.get::<_, &str>(1), "hostname": agent.get::<_, &str>(2),
            "platform": agent.get::<_, &str>(3), "transport": "agent", "agent_status": "offline", "status": "unavailable"
        })).collect();
        result = json!({"managed_inventory": {"group": group_name, "phase": "collecting",
            "discovery": "Зарегистрированные агенты", "range_size": agents.len(), "checked": agents.len(),
            "scheduled": online, "discovered": agents.len(), "received": 0, "outcomes": outcomes,
            "hosts": hosts, "collection_protocol": "auditledger-inventory/1", "catalogs": catalogs}});
    }
    for agent in &agents {
        if !agent.get::<_, bool>(4) {
            continue;
        }
        let agent_id = agent.get::<_, &str>(0);
        let agent_platform = agent.get::<_, &str>(3);
        let wait_seconds = if agent_platform == "windows" {
            7200.0
        } else {
            600.0
        };
        transaction.execute("INSERT INTO endpoint_collection_requests(project_id, operation_id, collector_id, expires_at)
            VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, clock_timestamp() + make_interval(secs => $4))
            ON CONFLICT (operation_id, collector_id) DO NOTHING", &[&project, &operation_id, &agent_id, &wait_seconds])?;
    }
    let counts = transaction.query_one("SELECT count(*), count(*) FILTER (WHERE status IN ('pending', 'leased', 'ready')),
        coalesce(jsonb_agg(host(a.asset) ORDER BY a.asset) FILTER (WHERE r.status = 'expired'), '[]')
        FROM endpoint_collection_requests r JOIN endpoint_collectors a ON a.id = r.collector_id
        WHERE r.operation_id = $1::text::uuid", &[&operation_id])?;
    let active = counts.get::<_, i64>(1);
    if active == 0 {
        let expired = counts.get::<_, Value>(2);
        for asset in expired
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let already = result
                .pointer("/managed_inventory/outcomes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .any(|outcome| outcome.get("asset").and_then(Value::as_str) == Some(asset));
            if !already {
                result["managed_inventory"]["outcomes"].as_array_mut().expect("outcomes").push(json!({
                    "asset": asset, "transport": "agent", "agent_status": "timeout", "status": "unavailable"
                }));
            }
        }
        result["managed_inventory"]["phase"] = json!("done");
        transaction.execute(
            "UPDATE server_operations SET status = 'completed', finished_at = now(), result = $1, worker_slot = NULL
            WHERE id = $2::text::uuid AND status = 'running'",
            &[&result, &operation_id],
        )?;
    } else {
        transaction.execute("UPDATE server_operations SET result = $1, worker_slot = NULL WHERE id = $2::text::uuid AND status = 'running'",
            &[&result, &operation_id])?;
    }
    Ok(1)
}

pub(crate) fn snapshot_folder_page(
    user: &crate::sessions::Session,
    project: &str,
    run: Option<&str>,
) -> Result<minijinja::Value, AuthError> {
    let mut database = crate::db::connect_from_environment()?;
    crate::projects::access(&mut database, user, project, &crate::reports::READERS)?;
    if run.is_some_and(|identifier| !crate::consolidation::valid_uuid(identifier)) {
        return Err(AuthError::InvalidInput(
            "Некорректный идентификатор запуска.".into(),
        ));
    }
    let project_row = database.query_one(
        "SELECT name, training FROM projects WHERE id = $1::text::uuid",
        &[&project],
    )?;
    let rows = database.query(
        "SELECT id::text, result, error, status, created_at,
            CASE WHEN status IN ('running', 'failed') AND result ? 'stages' THEN (
                SELECT jsonb_agg(r.outcome ORDER BY r.received_at, r.source_key)
                FROM project_task_receipts r WHERE r.operation_id = o.id
            ) END AS receipts
         FROM server_operations o
         WHERE project_id = $1::text::uuid AND kind = 'snapshot-folder'
         ORDER BY (id = $2::text::uuid) DESC NULLS LAST, created_at DESC, id DESC LIMIT 10",
        &[&project, &run],
    )?;
    let mut history = Vec::with_capacity(rows.len());
    for row in rows {
        let mut result: Option<Value> = row.get(1);
        let receipts = row
            .get::<_, Option<Value>>(5)
            .and_then(|value| value.as_array().cloned())
            .unwrap_or_default();
        if !receipts.is_empty() {
            let result = result.as_mut().ok_or(AuthError::Unavailable)?;
            let expected = result
                .pointer("/stages/expected")
                .and_then(Value::as_u64)
                .and_then(|value| usize::try_from(value).ok())
                .ok_or(AuthError::Unavailable)?;
            let stages = crate::server_jobs::pipeline_stages(&receipts, expected);
            result["outcomes"] = Value::Array(receipts);
            result["stages"] = stages;
        }
        history.push(json!({
            "id": row.get::<_, String>(0), "result": result,
            "error": row.get::<_, Option<String>>(2), "status": row.get::<_, String>(3),
            "created_at": row.get::<_, DateTime<Utc>>(4).to_rfc3339_opts(SecondsFormat::AutoSi, false),
        }));
    }
    Ok(minijinja::context!(
        request => crate::views::request(&format!("/projects/{project}/network/snapshot-folder")),
        project => json!({"id":project, "name":project_row.get::<_, String>(0), "training":project_row.get::<_, bool>(1)}),
        project_id => project, user => user, history => history
    ))
}

fn snapshot_history<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    match String::deserialize(deserializer)?.as_str() {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        _ => Err(serde::de::Error::custom(
            "Ожидается history=0, history=1, history=false или history=true.",
        )),
    }
}

#[derive(Default, Deserialize)]
pub(crate) struct SnapshotQuery {
    pub report: Option<String>,
    pub before: Option<String>,
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub subnet: String,
    #[serde(default)]
    pub sort: String,
    #[serde(default, deserialize_with = "snapshot_history")]
    pub history: bool,
}

fn snapshot_row(database: &mut Client, project: &str, snapshot: &str) -> Result<Value, AuthError> {
    if !crate::consolidation::valid_uuid(snapshot) {
        return Err(AuthError::InvalidInput("Некорректный идентификатор снимка.".into()));
    }
    let row = database.query_opt(
        "SELECT s.id::text, s.project_id::text, s.operation_id::text, host(s.asset) AS address,
                s.hostname, s.platform, s.transport, s.identity, s.captured_at, s.sha256, s.report,
                s.origin_snapshot_id::text, o.kind AS operation_kind, t.id IS NOT NULL AS source_task_available
         FROM managed_inventory_snapshots s JOIN server_operations o ON o.id = s.operation_id
         LEFT JOIN project_tasks t ON t.id = o.task_id AND t.deleted_at IS NULL
         WHERE s.project_id = $1::text::uuid AND s.id = $2::text::uuid",
        &[&project, &snapshot],
    )?.ok_or(AuthError::NotFound("Снимок узла не найден"))?;
    let operation = row.get::<_, String>(2);
    let asset = row.get::<_, String>(3);
    let digest = row.get::<_, String>(9);
    let report = snapshot_storage::open(
        &row.get::<_, Value>(10),
        project,
        &operation,
        &asset,
        &digest,
    )?;
    Ok(json!({
        "id":row.get::<_, String>(0), "project_id":row.get::<_, String>(1), "operation_id":operation,
        "asset":asset, "address":asset, "hostname":row.get::<_, String>(4), "platform":row.get::<_, String>(5),
        "transport":row.get::<_, String>(6), "identity":row.get::<_, String>(7),
        "captured_at":row.get::<_, DateTime<Utc>>(8).to_rfc3339_opts(SecondsFormat::AutoSi, false),
        "sha256":digest, "origin_snapshot_id":row.get::<_, Option<String>>(11),
        "operation_kind":row.get::<_, String>(12), "source_task_available":row.get::<_, bool>(13),
        "report":report
    }))
}

pub(crate) fn reassess(
    user: &crate::sessions::Session,
    project: &str,
    snapshot: &str,
) -> Result<String, AuthError> {
    let mut database = crate::db::connect_from_environment()?;
    let mut transaction = database.transaction()?;
    crate::projects::access(&mut transaction, user, project, &["administrator"])?;
    if transaction
        .query_one(
            "SELECT training FROM projects WHERE id = $1::text::uuid",
            &[&project],
        )?
        .get::<_, bool>(0)
    {
        return Err(AuthError::Conflict(
            "Для пересчёта выберите рабочий проект.",
        ));
    }
    let source = transaction.query_opt(
        "SELECT original.id::text, original.operation_id::text, host(original.asset), original.platform,
                original.report, original.sha256, o.task_id::text, t.exclusive
         FROM managed_inventory_snapshots s
         JOIN managed_inventory_snapshots original ON original.project_id = s.project_id
             AND original.id = coalesce(s.origin_snapshot_id, s.id)
         JOIN server_operations o ON o.id = original.operation_id
         LEFT JOIN project_tasks t ON t.id = o.task_id
         WHERE s.project_id = $1::text::uuid AND s.id = $2::text::uuid
         FOR KEY SHARE OF original",
        &[&project, &snapshot],
    )?.ok_or(AuthError::NotFound("Снимок узла не найден."))?;
    let original = source.get::<_, String>(0);
    let operation = source.get::<_, String>(1);
    let asset = source.get::<_, String>(2);
    if source.get::<_, String>(3) != "windows" {
        return Err(AuthError::Conflict(
            "Для пересчёта нужен снимок аудита Windows.",
        ));
    }
    let report = snapshot_storage::open(
        &source.get::<_, Value>(4),
        project,
        &operation,
        &asset,
        &source.get::<_, String>(5),
    )?;
    if !report
        .pointer("/audit/sections")
        .and_then(Value::as_object)
        .is_some_and(|sections| !sections.is_empty())
    {
        return Err(AuthError::Conflict(
            "Для пересчёта нужны сохранённые факты аудита Windows.",
        ));
    }
    let task = source
        .get::<_, Option<String>>(6)
        .ok_or(AuthError::Conflict("Исходное задание недоступно."))?;
    let exclusive = source
        .get::<_, Option<bool>>(7)
        .ok_or(AuthError::Conflict("Исходное задание недоступно."))?;
    let queued = crate::server_jobs::enqueue(
        &mut transaction,
        "task",
        &user.id,
        Some(project),
        Some(&task),
        Some(json!({
            "name": "Пересчёт сохранённого снимка Windows", "mode": "managed_reassessment",
            "scope": asset, "origin_snapshot_id": original, "exclusive": exclusive,
            "window_policy": {"timezone": "UTC", "allow": [], "deny": []}
        })),
    )?;
    let queued = match queued {
        Some(queued) => queued,
        None => {
            let available = transaction.query_opt(
                "SELECT 1 FROM project_tasks WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND deleted_at IS NULL",
                &[&project, &task],
            )?.is_some();
            return Err(AuthError::Conflict(if available {
                "Для задания уже выполняется запуск."
            } else {
                "Исходное задание недоступно."
            }));
        }
    };
    transaction.commit()?;
    Ok(queued)
}

pub(crate) fn snapshot_json(
    user: &crate::sessions::Session,
    project: &str,
    snapshot: &str,
) -> Result<Value, AuthError> {
    let mut database = crate::db::connect_from_environment()?;
    crate::projects::access(&mut database, user, project, &crate::reports::READERS)?;
    let mut saved = snapshot_row(&mut database, project, snapshot)?;
    saved
        .as_object_mut()
        .expect("snapshot object")
        .remove("project_id");
    Ok(saved)
}

fn snapshot_filters(query: &SnapshotQuery, history: bool) -> String {
    let mut fields = Vec::new();
    for (key, value) in [
        ("q", query.q.trim()),
        ("subnet", query.subnet.trim()),
        ("sort", query.sort.as_str()),
    ] {
        if !value.is_empty() && !(key == "sort" && value == "recent") {
            fields.push(format!("{key}={}", crate::templates::percent_encode(value)));
        }
    }
    if history {
        fields.push("history=1".to_owned());
    }
    fields.join("&")
}

#[derive(Default)]
struct SnapshotList {
    rows: Vec<Value>,
    next_page: Option<String>,
    filter_error: Option<&'static str>,
}

// Both the inventory browser and the saved reports page must select the same
// original per address, before applying an optional hostname filter.
const CURRENT_SNAPSHOTS: &str =
    "SELECT DISTINCT ON (asset) id, asset, hostname, platform, transport, captured_at,
            origin_snapshot_id, facts_captured_at, facts_submicro_ns
     FROM managed_inventory_snapshots WHERE project_id = $1::text::uuid AND origin_snapshot_id IS NULL
     ORDER BY asset, coalesce(facts_captured_at, captured_at) DESC, facts_submicro_ns DESC,
              captured_at DESC, id DESC";
const NEWEST_FACTS: &str = "coalesce(s.facts_captured_at, s.captured_at) DESC, s.facts_submicro_ns DESC, s.captured_at DESC, s.id DESC";

pub(crate) fn current_reports(
    database: &mut impl postgres::GenericClient,
    project: &str,
    asset: &str,
) -> Result<Vec<Value>, AuthError> {
    let sql = format!(
        "WITH snapshots AS ({CURRENT_SNAPSHOTS})
         SELECT s.id::text, host(s.asset), s.hostname, s.platform, s.captured_at,
                s.facts_captured_at, s.facts_submicro_ns
         FROM snapshots s
         WHERE $2 = '' OR host(s.asset) = $2 OR lower(s.hostname) = lower($2)
         ORDER BY {NEWEST_FACTS} LIMIT 20"
    );
    Ok(database.query(&sql, &[&project, &asset])?.into_iter().map(|row| json!({
        "id":row.get::<_, &str>(0), "address":row.get::<_, &str>(1),
        "hostname":row.get::<_, &str>(2), "platform":row.get::<_, &str>(3),
        "captured_at":row.get::<_, DateTime<Utc>>(4).to_rfc3339_opts(SecondsFormat::AutoSi, false),
        "facts_at_iso":snapshot_storage::facts_at_iso(row.get(5), row.get(6))
    })).collect())
}

fn snapshot_list(
    database: &mut impl postgres::GenericClient,
    project: &str,
    query: &SnapshotQuery,
) -> Result<SnapshotList, AuthError> {
    let q = query.q.trim();
    if q.chars().count() > 253 || q.contains('\0') {
        return Err(AuthError::InvalidInput("Некорректный фильтр узлов.".into()));
    }
    if query.before.as_deref().is_some_and(|id| !crate::consolidation::valid_uuid(id)) {
        return Err(AuthError::InvalidInput("Некорректная граница страницы снимков.".into()));
    }
    let address = q.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string());
    let subnet = query.subnet.trim();
    if query.subnet.chars().count() > 64 || query.subnet.contains('\0') {
        return Err(AuthError::InvalidInput("Некорректная длина или формат подсети.".into()));
    }
    // A timestamp alone is not a stable cursor. Use the same tuple for the
    // comparison and ORDER BY, including the unique ID when timestamps tie.
    let (order, beyond) = match query.sort.as_str() {
        "" | "recent" if !query.history => (
            NEWEST_FACTS,
            "(coalesce(s.facts_captured_at, s.captured_at), s.facts_submicro_ns, s.captured_at, s.id)
             < (coalesce(anchor.facts_captured_at, anchor.captured_at), anchor.facts_submicro_ns,
                anchor.captured_at, anchor.id)",
        ),
        "" | "recent" => (
            "s.captured_at DESC, s.id DESC",
            "(s.captured_at, s.id) < (anchor.captured_at, anchor.id)",
        ),
        // Only one original per address is visible here. A newer version of
        // the boundary host must not reappear on the next page.
        "subnet_asc" if !query.history => ("s.asset ASC", "s.asset > anchor.asset"),
        "subnet_desc" if !query.history => ("s.asset DESC", "s.asset < anchor.asset"),
        "subnet_asc" => (
            "s.asset ASC, s.captured_at ASC, s.id ASC",
            "(s.asset, s.captured_at, s.id) > (anchor.asset, anchor.captured_at, anchor.id)",
        ),
        "subnet_desc" => (
            "s.asset DESC, s.captured_at DESC, s.id DESC",
            "(s.asset, s.captured_at, s.id) < (anchor.asset, anchor.captured_at, anchor.id)",
        ),
        _ => return Err(AuthError::InvalidInput("Неизвестная сортировка снимков.".into())),
    };
    // A mistyped CIDR must keep the form and the active view. Do not run
    // an unrestricted search, and do not convert other errors into empty rows.
    let network = if subnet.is_empty() {
        None
    } else {
        let net = subnet.parse::<ipnet::IpNet>()
            .or_else(|_| subnet.parse::<std::net::IpAddr>().map(ipnet::IpNet::from));
        match net {
            Ok(net) if !subnet.contains('%') => Some(net.trunc().to_string()),
            _ => return Ok(SnapshotList {
                filter_error: Some("Укажите подсеть в формате CIDR, например 192.168.152.0/24 или 2001:db8::/64."),
                ..Default::default()
            }),
        }
    };
    let source = if query.history {
        "SELECT id, asset, hostname, platform, transport, captured_at, origin_snapshot_id,
                facts_captured_at, facts_submicro_ns
         FROM managed_inventory_snapshots WHERE project_id = $1::text::uuid"
    } else {
        CURRENT_SNAPSHOTS
    };
    // The boundary may already have been superseded. Resolve it against
    // project history, not against the reduced set of current snapshots.
    let sql = format!(
        "WITH snapshots AS ({source})
         SELECT s.id::text, host(s.asset), s.hostname, s.platform, s.transport, s.captured_at, s.origin_snapshot_id::text,
                CASE WHEN s.origin_snapshot_id IS NULL THEN s.facts_captured_at END, s.facts_submicro_ns
         FROM snapshots s LEFT JOIN managed_inventory_snapshots anchor
           ON anchor.project_id = $1::text::uuid AND anchor.id = $4::text::uuid
         WHERE ($2::text = '' OR strpos(lower(s.hostname COLLATE pg_catalog.pg_c_utf8),
                                         lower($2::text COLLATE pg_catalog.pg_c_utf8)) > 0
           OR CASE WHEN $5::text IS NULL THEN strpos(host(s.asset), lower($2::text)) > 0
                   ELSE s.asset = $5::text::inet END)
           AND ($3::text IS NULL OR s.asset <<= $3::text::inet)
           AND ($4::text IS NULL OR {beyond})
         ORDER BY {order} LIMIT 51"
    );
    let params: &[&(dyn postgres::types::ToSql + Sync)] =
        &[&project, &q, &network, &query.before, &address];
    let mut rows = database.query(&sql, params)?.into_iter().map(|row| json!({
        "id":row.get::<_, String>(0), "asset":row.get::<_, String>(1), "hostname":row.get::<_, String>(2),
        "platform":row.get::<_, String>(3), "transport":row.get::<_, String>(4),
        "captured_at":row.get::<_, DateTime<Utc>>(5).to_rfc3339_opts(SecondsFormat::AutoSi, false),
        "origin_snapshot_id":row.get::<_, Option<String>>(6),
        "facts_at_iso":snapshot_storage::facts_at_iso(row.get(7), row.get(8))
    })).collect::<Vec<_>>();
    let next = (rows.len() > 50).then(|| rows[49]["id"].as_str().unwrap().to_owned());
    rows.truncate(50);
    Ok(SnapshotList { rows, next_page: next, filter_error: None })
}

pub(crate) fn page(
    user: &crate::sessions::Session,
    project: &str,
    query: &SnapshotQuery,
) -> Result<minijinja::Value, AuthError> {
    let mut database = crate::db::connect_from_environment()?;
    let role = crate::projects::access(&mut database, user, project, &crate::reports::READERS)?;
    let workspace = crate::views::workspace_project(&mut database, project)?;
    let training = workspace.training;
    let SnapshotList { rows, next_page, filter_error } = snapshot_list(&mut database, project, query)?;
    let q = query.q.trim();
    let subnet = query.subnet.trim();
    let selected = query
        .report
        .as_deref()
        .map(|snapshot| snapshot_row(&mut database, project, snapshot))
        .transpose()?;
    let mut can_reassess = false;
    let mut reassessments = Vec::new();
    if let Some(selected) = &selected {
        let origin = selected["origin_snapshot_id"]
            .as_str()
            .unwrap_or_else(|| selected["id"].as_str().unwrap_or(""));
        reassessments = database.query(
            "SELECT id::text, captured_at FROM managed_inventory_snapshots
             WHERE project_id = $1::text::uuid AND origin_snapshot_id = $2::text::uuid
             ORDER BY captured_at DESC, id DESC LIMIT 30", &[&project, &origin],
        )?.into_iter().map(|row| json!({"id":row.get::<_, String>(0),
            "captured_at":row.get::<_, DateTime<Utc>>(1).to_rfc3339_opts(SecondsFormat::AutoSi, false)})).collect();
        can_reassess = role == "administrator"
            && !training
            && selected["platform"] == "windows"
            && selected["source_task_available"] == true
            && selected["report"]
                .pointer("/audit/sections")
                .and_then(Value::as_object)
                .is_some_and(|sections| !sections.is_empty());
    }
    let coverage = selected.as_ref()
        .map(crate::managed_audit_report::snapshot_coverage)
        .unwrap_or_default();
    let software_sources = json!({"registry":"Общесистемный реестр", "user_registry":"Реестр пользователей",
        "msi":"Windows Installer", "appx":"AppX/MSIX", "services":"Службы Windows", "files":"Поиск по файлам"});
    Ok(minijinja::context!(
        request => crate::views::request(&format!("/projects/{project}/network/managed-inventory")),
        user => user, project => workspace, rows => rows, selected => selected,
        can_reassess => can_reassess, reassessments => reassessments, can_manage_agents => role == "administrator",
        snapshot_query => q, snapshot_subnet => subnet, snapshot_sort => if query.sort.is_empty(){"recent"}else{&query.sort},
        snapshot_filters => snapshot_filters(query, query.history), snapshot_filter_error => filter_error,
        snapshot_history => query.history, snapshot_view_filters => snapshot_filters(query, !query.history),
        snapshot_continuation => query.before.is_some(),
        software_sources => software_sources,
        software_coverage_labels => json!({"complete":"Собрано", "partial":"Частично", "unavailable":"Недоступно",
            "not_configured":"Не настроено", "not_applicable":"Неприменимо"}),
        software_groups => json!({"application":"Установленные программы", "appx":"Пакеты AppX/MSIX",
            "framework":"Зависимости AppX/MSIX", "service":"Службы Windows", "file":"ПО, найденное по файлам"}),
        audit_port_states => json!({"reachable":"Доступен с сервера", "refused":"Соединение отклонено",
            "unconfirmed":"Доступ не подтверждён", "unverified":"Локальное наблюдение", "local":"Только loopback"}),
        audit_levels => json!({"critical":"Критический", "high":"Высокий", "medium":"Средний", "low":"Низкий", "info":"Сведения"}),
        file_collection_states => crate::managed_audit_report::file_collection_states(),
        audit_coverage_rows => coverage,
        snapshot_rejection_labels => json!({
            "invalid":"не удалось прочитать снимок или проверить подпись",
            "identity":"имя или сборка Windows не совпали",
            "time":"время сбора отсутствует, снимок устарел или датирован будущим",
            "conflict":"есть разные снимки с одинаковым временем сбора"
        }),
        password_fields => crate::managed_audit_report::password_fields(),
        next_page => next_page
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warning_writer_never_panics_and_preserves_valid_warnings() {
        let mut invalid = json!({"warnings": null});
        let invalid_outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = push_warning(&mut invalid, "windows_oval_unavailable");
        }));
        assert!(invalid_outcome.is_ok(), "warning writer must not panic");

        let mut valid = json!({"warnings": ["existing_warning"]});
        let valid_outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = push_warning(&mut valid, "windows_oval_unavailable");
        }));
        assert!(valid_outcome.is_ok(), "valid warnings must not panic");
        assert_eq!(
            valid["warnings"],
            json!(["existing_warning", "windows_oval_unavailable"])
        );
    }

    #[test]
    fn snapshot_query_history_accepts_compatible_boolean_values() {
        for (value, expected) in [("1", true), ("0", false), ("true", true), ("false", false)] {
            let uri = format!("/projects/project/network/managed-inventory?history={value}")
                .parse()
                .unwrap();
            let query = axum::extract::Query::<SnapshotQuery>::try_from_uri(&uri)
                .unwrap_or_else(|error| panic!("history={value:?} failed: {error}"));
            assert_eq!(query.0.history, expected, "history={value:?}");
        }
    }

    #[test]
    fn snapshot_query_history_rejects_unknown_boolean_values() {
        for value in ["yes", "2", "", "TRUE", "01"] {
            let uri = format!("/projects/project/network/managed-inventory?history={value}")
                .parse()
                .unwrap();
            assert!(
                axum::extract::Query::<SnapshotQuery>::try_from_uri(&uri).is_err(),
                "history={value:?} must be rejected"
            );
        }
    }

    #[test]
    fn snapshot_links_retain_filters_without_injecting_query_parameters() {
        let input = SnapshotQuery {
            q: "  Узел + &x=2  ".into(),
            subnet: "  2001:db8::/64 ".into(),
            sort: "subnet_asc".into(),
            before: Some("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".into()),
            ..Default::default()
        };
        let query = snapshot_filters(&input, true);
        assert!(query.contains("%2B%20%26x%3D2&subnet=2001%3Adb8%3A%3A%2F64"));
        let uri = format!("/inventory?{query}").parse().unwrap();
        let parsed = axum::extract::Query::<SnapshotQuery>::try_from_uri(&uri).unwrap().0;
        assert_eq!(parsed.q, input.q.trim());
        assert_eq!(parsed.subnet, input.subnet.trim());
        assert!(parsed.history);
        assert_eq!(parsed.sort, "subnet_asc");
        assert!(parsed.before.is_none());
        assert_eq!(snapshot_filters(&input, false), query.trim_end_matches("&history=1"));
        assert!(snapshot_filters(&SnapshotQuery::default(), false).is_empty());
    }

    #[test]
    fn current_and_exported_snapshot_coverage_preserves_partial_and_supplement() {
        let snapshot = json!({"transport":"agent", "report":{
            "audit":{"sections":{"processes":{"status":"partial"},
                                 "services":{"status":"collected"}}},
            "software_coverage":{"msi":{"status":"partial"}}
        }});
        let rows = crate::managed_audit_report::snapshot_coverage(&snapshot);
        assert!(rows.iter().any(|row| row["label"] == "Запущенные процессы"
            && row["status"] == "Собрано частично"
            && row["observations"][0] == "Агент HTTPS · Собрано частично"));
        assert!(rows.iter().any(|row| row["label"] == "Windows Installer"
            && row["status"] == "Собрано частично"));
        let supplemented = json!({"report":{
            "audit":{"sections":{"services":{"status":"collected"}}},
            "collection":{"transport":"rpc","sections":{"services":"collected"},
                "supplement":{"original":{"services":"unavailable"},
                              "sections":{"services":"collected"},"adopted":["services"]}}
        }});
        let rows = crate::managed_audit_report::snapshot_coverage(&supplemented);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["observations"], json!(["WMI/RPC · Недоступно", "Подписанный снимок · Собрано"]));
        assert_eq!(rows[0]["adopted"], true);
        assert!(crate::managed_audit_report::snapshot_coverage(&json!({})).is_empty());
    }

    fn snapshot_fixture(tx: &mut Transaction<'_>) {
        tx.batch_execute(
            "SET LOCAL search_path TO pg_temp;
             CREATE TEMP TABLE managed_inventory_snapshots (
                id uuid PRIMARY KEY DEFAULT gen_random_uuid(), project_id uuid NOT NULL,
                asset inet, hostname text, platform text DEFAULT 'windows', transport text DEFAULT 'agent',
                captured_at timestamptz DEFAULT now(), origin_snapshot_id uuid
             ) ON COMMIT DROP;",
        ).unwrap();
        tx.batch_execute(include_str!(
            "../../migrations/045_current_inventory_snapshots.sql"
        ))
        .unwrap();
        tx.batch_execute(include_str!(
            "../../migrations/053_inventory_snapshot_precision.sql"
        ))
        .unwrap();
    }

    #[test]
    #[ignore = "requires an isolated PostgreSQL test database"]
    fn snapshot_pagination_respects_projects_filters_tied_dates_and_history() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let mut tx = database.transaction().unwrap();
        snapshot_fixture(&mut tx);
        let project = "11111111-1111-1111-1111-111111111111";
        tx.execute(
            "INSERT INTO managed_inventory_snapshots(project_id, asset, hostname)
             SELECT $1::text::uuid, '192.0.2.0'::inet + n::bigint, 'Узел ' || n
             FROM generate_series(1, 101) AS n",
            &[&project],
        ).unwrap();
        tx.execute(
            "INSERT INTO managed_inventory_snapshots(project_id, asset, hostname, origin_snapshot_id)
             SELECT project_id, asset, hostname, id FROM managed_inventory_snapshots
             WHERE asset='192.0.2.1'::inet",
            &[],
        ).unwrap();
        let foreign: String = tx.query_one(
            "INSERT INTO managed_inventory_snapshots(project_id, asset, hostname)
             VALUES (gen_random_uuid(), '192.0.2.1', 'Узел другого проекта') RETURNING id::text",
            &[],
        ).unwrap().get(0);
        for sort in ["recent", "subnet_asc", "subnet_desc"] {
            for history in [true, false] {
                let mut query = SnapshotQuery {
                    q: "узел".into(), subnet: "192.0.2.77/24".into(), sort: sort.into(),
                    history, ..Default::default()
                };
                let mut seen = std::collections::HashSet::new();
                for expected in [50, 50, if history { 2 } else { 1 }] {
                    let SnapshotList { rows: page, next_page: next, filter_error } =
                        snapshot_list(&mut tx, project, &query).unwrap();
                    assert!(filter_error.is_none());
                    assert_eq!(page.len(), expected);
                    if expected == 50 {
                        assert_eq!(next.as_deref(), page[49]["id"].as_str());
                    }
                    for row in page {
                        let id = row["id"].as_str().unwrap();
                        assert_ne!(id, foreign);
                        assert!(seen.insert(id.to_owned()));
                        if !history {
                            assert!(row["origin_snapshot_id"].is_null());
                        }
                    }
                    query.before = next;
                }
                assert!(query.before.is_none());
            }
        }
        for subnet in ["192.0.2.0/99", "fe80::1%3", "bad-subnet"] {
            let mut invalid = SnapshotQuery {
                subnet: subnet.into(), history: true, sort: "subnet_asc".into(),
                ..Default::default()
            };
            let result = snapshot_list(&mut tx, project, &invalid).unwrap();
            assert!(result.rows.is_empty() && result.next_page.is_none());
            assert!(result.filter_error.unwrap().contains("CIDR"));
            invalid.sort = "wrong".into();
            assert!(snapshot_list(&mut tx, project, &invalid).is_err());
        }
        for bad in ["0".repeat(65), "bad\0value".to_owned()] {
            let invalid = SnapshotQuery { subnet: bad, ..Default::default() };
            assert!(snapshot_list(&mut tx, project, &invalid).is_err());
        }
        let mut query = SnapshotQuery { q: "192.0.2.1".into(), ..Default::default() };
        assert_eq!(snapshot_list(&mut tx, project, &query).unwrap().rows.len(), 1);
        query.q = "192.0.2.10".into();
        assert_eq!(snapshot_list(&mut tx, project, &query).unwrap().rows.len(), 1);
        query.q = "0.2.".into();
        assert_eq!(snapshot_list(&mut tx, project, &query).unwrap().rows.len(), 50);
        query.before = Some(foreign);
        assert!(snapshot_list(&mut tx, project, &query).unwrap().rows.is_empty());
        query.before = Some("invalid".into());
        assert!(snapshot_list(&mut tx, project, &query).is_err());
        tx.rollback().unwrap();
    }

    #[test]
    #[ignore = "requires an isolated PostgreSQL test database"]
    fn snapshot_cursor_survives_replacement_of_last_visible_host() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let mut tx = database.transaction().unwrap();
        snapshot_fixture(&mut tx);
        let project = "11111111-1111-1111-1111-111111111111";
        for sort in ["recent", "subnet_asc", "subnet_desc"] {
            tx.execute("DELETE FROM managed_inventory_snapshots", &[])
                .unwrap();
            tx.execute(
                "INSERT INTO managed_inventory_snapshots(project_id, asset, hostname, captured_at)
                 SELECT $1::text::uuid, '192.0.2.0'::inet + n::bigint, 'Host ' || n,
                        '2026-01-01 UTC'::timestamptz + n * interval '1 minute'
                 FROM generate_series(1, 53) AS n",
                &[&project],
            )
            .unwrap();
            let mut query = SnapshotQuery {
                sort: sort.into(),
                ..Default::default()
            };
            let first = snapshot_list(&mut tx, project, &query).unwrap();
            assert_eq!(first.rows.len(), 50);
            query.before = first.next_page;
            let expected = snapshot_list(&mut tx, project, &query).unwrap().rows;
            assert_eq!(expected.len(), 3);
            tx.execute(
                "INSERT INTO managed_inventory_snapshots(project_id, asset, hostname, captured_at)
                 SELECT project_id, asset, 'New name', captured_at + interval '1 day'
                 FROM managed_inventory_snapshots WHERE id = $1::text::uuid",
                &[&query.before],
            )
            .unwrap();
            let second = snapshot_list(&mut tx, project, &query).unwrap();
            assert_eq!(second.rows, expected, "{sort}");
            assert!(second.next_page.is_none());
        }
        tx.rollback().unwrap();
    }

    #[test]
    #[ignore = "requires an isolated PostgreSQL test database"]
    fn snapshot_timeline_prefers_exact_facts_but_history_orders_by_receipt() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let mut tx = database.transaction().unwrap();
        snapshot_fixture(&mut tx);
        let project = "11111111-1111-1111-1111-111111111111";
        for (i, (asset, label, stamp)) in [
            ("192.0.2.1", "newest", "2026-01-01T08:00:00.000000200+08:00"),
            ("192.0.2.1", "late", "2026-01-01T00:00:00.000000100Z"),
            ("192.0.2.2", "second", "2026-01-01T00:00:00.000000100Z"),
            ("192.0.2.3", "third", "2025-12-31T23:59:59.999999999Z"),
        ]
        .into_iter()
        .enumerate()
        {
            let (captured, tail) = snapshot_storage::timestamp_parts(Some(stamp));
            tx.execute(
                "INSERT INTO managed_inventory_snapshots
                    (project_id, asset, hostname, captured_at, facts_captured_at, facts_submicro_ns)
                 VALUES ($1::text::uuid, $2::text::inet, $3,
                         '2026-02-01 UTC'::timestamptz + $4::int * interval '1 hour',
                         $5::text::timestamptz, $6)",
                &[&project, &asset, &label, &(i as i32), &captured, &tail],
            )
            .unwrap();
        }
        tx.execute(
            "INSERT INTO managed_inventory_snapshots(project_id, asset, hostname, captured_at,
                      facts_captured_at, origin_snapshot_id)
             SELECT project_id, asset, 'reassessment', '2026-03-01 UTC', '2026-03-01 UTC', id
             FROM managed_inventory_snapshots WHERE hostname='newest'",
            &[],
        )
        .unwrap();
        let mut query = SnapshotQuery::default();
        let rows = snapshot_list(&mut tx, project, &query).unwrap().rows;
        let reports = current_reports(&mut tx, project, "").unwrap();
        assert_eq!((rows.len(), reports.len()), (3, 3));
        for (i, label) in ["newest", "second", "third"].iter().enumerate() {
            assert_eq!(rows[i]["hostname"], *label);
            assert_eq!(reports[i]["id"], rows[i]["id"]);
            assert_eq!(reports[i]["facts_at_iso"], rows[i]["facts_at_iso"]);
        }
        assert_eq!(rows[0]["facts_at_iso"], "2026-01-01T00:00:00.000000200Z");
        assert_eq!(rows[2]["facts_at_iso"], "2025-12-31T23:59:59.999999999Z");
        assert!(
            current_reports(&mut tx, project, "late")
                .unwrap()
                .is_empty()
        );
        query.before = rows[0]["id"].as_str().map(str::to_owned);
        assert_eq!(
            snapshot_list(&mut tx, project, &query).unwrap().rows,
            rows[1..]
        );
        query.before = None;
        query.history = true;
        let history = snapshot_list(&mut tx, project, &query).unwrap().rows;
        assert_eq!(history.len(), 5);
        assert_eq!(history[0]["hostname"], "reassessment");
        assert!(history[0]["facts_at_iso"].is_null());
        assert_eq!(history[1]["hostname"], "third");
        assert_eq!(history[4]["hostname"], "newest");
        tx.rollback().unwrap();
    }

    struct ReassessmentCleanup {
        operation: String,
        previous_cve: Option<String>,
    }

    impl Drop for ReassessmentCleanup {
        fn drop(&mut self) {
            if let Ok(mut database) = crate::db::connect_from_environment() {
                let _ = database.execute(
                    "UPDATE server_operations SET status='completed', finished_at=coalesce(finished_at,now()) WHERE id=$1::text::uuid",
                    &[&self.operation],
                );
                let _ = database.execute(
                    "UPDATE catalog_sources SET active_revision=$1::text::uuid WHERE name='cve'",
                    &[&self.previous_cve],
                );
            }
        }
    }

    struct OperationCleanup {
        operation: String,
    }

    impl Drop for OperationCleanup {
        fn drop(&mut self) {
            if let Ok(mut database) = crate::db::connect_from_environment() {
                let _ = database.execute(
                    "UPDATE server_operations SET status='completed', finished_at=coalesce(finished_at,now()) WHERE id=$1::text::uuid",
                    &[&self.operation],
                );
            }
        }
    }

    const SQLITE_PATH: &str = r"C:\Program Files\WindowsApps\Microsoft.BingWeather_4.25.20211.0_x64__8wekyb3d8bbwe\sqlite3.dll";
    const MANAGE_PATH: &str = r"C:\ManageEngine\DesktopCentral_Server\logs\build-history.txt";
    const APPLICATION_MANAGER_PATH: &str = r"D:\ManageEngine\conf\About.properties";
    const GRAAL_PATH: &str = r"D:\GraalVM\release";
    const THUNDERBIRD_EXE: &str = r"C:\Thunderbird\thunderbird.exe";
    const THUNDERBIRD_PREFS: &str = r"C:\Thunderbird\defaults\pref\channel-prefs.js";
    const FIREFOX_EXE: &str = r"C:\Firefox\firefox.exe";
    const FIREFOX_PREFS: &str = r"C:\Firefox\defaults\pref\channel-prefs.js";

    #[test]
    #[ignore = "requires an isolated PostgreSQL test database"]
    fn snapshot_folder_route_enforces_readers_and_project_isolation() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let admin: String = database
            .query_one(
                "INSERT INTO users(username,password_hash,must_change_password,server_admin)
                 VALUES ($1,'unused',false,false) RETURNING id::text",
                &[&format!("snapshot-admin-{}", std::process::id())],
            )
            .unwrap()
            .get(0);
        let mut transaction = database.transaction().unwrap();
        let project =
            crate::projects::create(&mut transaction, "Snapshot folder QA", &admin, false).unwrap();
        let other_project =
            crate::projects::create(&mut transaction, "Other snapshot QA", &admin, false).unwrap();
        transaction.commit().unwrap();

        let mut tokens = Vec::new();
        for (index, role) in crate::reports::READERS.iter().enumerate() {
            let account = if *role == "administrator" {
                admin.clone()
            } else {
                let account: String = database.query_one(
                    "INSERT INTO users(username,password_hash,must_change_password,server_admin)
                     VALUES ($1,'unused',false,false) RETURNING id::text",
                    &[&format!("snapshot-{role}-{}", std::process::id())],
                ).unwrap().get(0);
                database.execute(
                    "INSERT INTO memberships(project_id,user_id,role) VALUES ($1::text::uuid,$2::text::uuid,$3)",
                    &[&project, &account, role],
                ).unwrap();
                account
            };
            let token = format!("{index}{}", "r".repeat(42));
            database
                .execute(
                    "INSERT INTO sessions(token_hash,user_id,csrf,expires_at,mfa_state)
                 VALUES ($1,$2::text::uuid,'snapshot-csrf',now()+interval '1 hour','verified')",
                    &[&crate::auth::token_hash(&token), &account],
                )
                .unwrap();
            tokens.push(token);
        }
        let operation: String = database.query_one(
            "INSERT INTO server_operations(kind,project_id,requested_by,status,payload,result)
             VALUES ('snapshot-folder',$1::text::uuid,$2::text::uuid,'running','{}',$3) RETURNING id::text",
            &[&project, &admin, &json!({"stages":{"expected":2}})],
        ).unwrap().get(0);
        let _operation_cleanup = OperationCleanup {
            operation: operation.clone(),
        };
        let other_operation: String = database.query_one(
            "INSERT INTO server_operations(kind,project_id,requested_by,status,payload,result)
             VALUES ('snapshot-folder',$1::text::uuid,$2::text::uuid,'completed','{}',$3) RETURNING id::text",
            &[&other_project, &admin, &json!({
                "stages":{"expected":1,"reports":1},
                "outcomes":[{"asset":"198.51.100.77","origin":"inventory","message":"OTHER-PROJECT-SECRET"}]
            })],
        ).unwrap().get(0);
        database.execute(
            "INSERT INTO project_task_receipts(operation_id,source_key,outcome)
             VALUES ($1::text::uuid,'qa',$2)",
            &[&operation, &json!({
                "asset":"192.0.2.44", "origin":"windows-snapshot", "imported":true, "evaluated":true,
                "link":format!("/projects/{project}/network/managed-inventory?report=33333333-3333-3333-3333-333333333333")
            })],
        ).unwrap();
        let must_change: String = database
            .query_one(
                "INSERT INTO users(username,password_hash,must_change_password,server_admin)
             VALUES ($1,'unused',true,false) RETURNING id::text",
                &[&format!("snapshot-pending-{}", std::process::id())],
            )
            .unwrap()
            .get(0);
        database.execute(
            "INSERT INTO memberships(project_id,user_id,role) VALUES ($1::text::uuid,$2::text::uuid,'administrator')",
            &[&project, &must_change],
        ).unwrap();
        let pending_token = "p".repeat(43);
        database
            .execute(
                "INSERT INTO sessions(token_hash,user_id,csrf,expires_at,mfa_state)
             VALUES ($1,$2::text::uuid,'snapshot-csrf',now()+interval '1 hour','verified')",
                &[&crate::auth::token_hash(&pending_token), &must_change],
            )
            .unwrap();

        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::{Body, to_bytes},
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let app = crate::web_auth::routes();
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49161)));
            let path = format!("/projects/{project}/network/snapshot-folder");
            let request = |uri: String, token: &str| {
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "localhost")
                    .header(header::COOKIE, format!("audit_session={token}"))
                    .extension(address)
                    .body(Body::empty())
                    .unwrap()
            };
            async fn text(response: axum::response::Response) -> (StatusCode, String) {
                let status = response.status();
                let body = String::from_utf8(
                    to_bytes(response.into_body(), usize::MAX)
                        .await
                        .unwrap()
                        .to_vec(),
                )
                .unwrap();
                (status, body)
            }
            for token in &tokens {
                let (status, body) = text(
                    app.clone()
                        .oneshot(request(format!("{path}?run={operation}"), token))
                        .await
                        .unwrap(),
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert!(
                    body.contains("Отчётов 1/2") && body.contains("192.0.2.44"),
                    "{body}"
                );
                assert!(!body.contains("OTHER-PROJECT-SECRET"));
            }
            let (status, _) = text(
                app.clone()
                    .oneshot(request(format!("{path}?run=broken"), &tokens[0]))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            let (status, body) = text(
                app.clone()
                    .oneshot(request(format!("{path}?run={other_operation}"), &tokens[0]))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert!(!body.contains("OTHER-PROJECT-SECRET"));
            let (status, _) = text(
                app.clone()
                    .oneshot(request(
                        format!("/projects/{other_project}/network/snapshot-folder"),
                        &tokens[3],
                    ))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            let (status, _) = text(
                app.clone()
                    .oneshot(request(
                        "/projects/00000000-0000-0000-0000-000000000000/network/snapshot-folder"
                            .into(),
                        &tokens[0],
                    ))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            let (status, _) = text(
                app.clone()
                    .oneshot(request(path.clone(), &pending_token))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            let written = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .header(header::HOST, "localhost")
                        .header(header::COOKIE, format!("audit_session={}", tokens[0]))
                        .extension(address)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(written.status(), StatusCode::METHOD_NOT_ALLOWED);
        });
    }

    fn add_sqlite_textfilecontent(report: &mut Value) {
        report["program_files"] = json!({
            "directory":r"C:\Program Files", "directory_x86":r"C:\Program Files (x86)"
        });
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"file", "name":"SQLite", "version":"3.41.0",
            "evidence":[{"source":"files", "reference":SQLITE_PATH}]
        }));
        report["textfilecontent54"] = json!({
            SQLITE_PATH:{"status":"complete", "lines":["SQLite version 3.41.0", "SQLite version 3.50.0"]}
        });
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"file", "name":"ManageEngine Desktop Central", "version":"90100",
            "evidence":[{"source":"files", "reference":MANAGE_PATH}]
        }));
        report["textfilecontent54"][MANAGE_PATH] =
            json!({"status":"complete", "lines":["90100 addedBy QA"]});
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"application", "name":"ManageEngine Applications Manager", "version":"16424",
            "source":"registry", "reference":r"SOFTWARE\AdventNet\ManageEngine Applications Manager",
            "install_home":r"D:\ManageEngine"
        }));
        report["textfilecontent54"][APPLICATION_MANAGER_PATH] = json!({
            "status":"complete", "lines":["product=Manager", "build.number=16424", "other=x"]
        });
        report["java_home"] = json!(r"D:\GraalVM");
        report["textfilecontent54"][GRAAL_PATH] = json!({
            "status":"complete",
            "lines":["JAVA_VERSION=\"17.0.12\"", "GRAALVM_VERSION=\"21.3.11\""]
        });
        report["thunderbird_home"] = json!(r"C:\Thunderbird");
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"file", "name":"Thunderbird", "version":"115.6",
            "evidence":[{
                "source":"files", "reference":THUNDERBIRD_EXE, "product_version":"115.6"
            }]
        }));
        report["textfilecontent54"][THUNDERBIRD_PREFS] = json!({
            "status":"complete", "lines":["pref(\"app.update.channel\", \"release\");"]
        });
        report["firefox_home"] = json!({
            "status":"complete",
            "native":{"hive":"HKEY_LOCAL_MACHINE", "key":r"Software\Mozilla\Mozilla Firefox\120.0", "value":r"C:\Firefox"},
            "wow64":null, "users":[]
        });
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"file", "name":"Firefox", "version":"120.9",
            "evidence":[{"source":"files", "reference":FIREFOX_EXE, "product_version":"120.9"}]
        }));
        report["textfilecontent54"][FIREFOX_PREFS] = json!({
            "status":"complete", "lines":["pref(\"app.update.channel\", \"release\");"]
        });
    }

    fn add_thunderbird_channel(report: &mut Value, version: &str, channel: &str) {
        report["thunderbird_home"] = json!(r"C:\Thunderbird");
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"file", "name":"Thunderbird", "version":version,
            "evidence":[{
                "source":"files", "reference":THUNDERBIRD_EXE, "product_version":version
            }]
        }));
        report["textfilecontent54"][THUNDERBIRD_PREFS] = json!({
            "status":"complete", "lines":[format!("pref(\"app.update.channel\", \"{channel}\");")]
        });
    }

    fn add_adaudit_textfilecontent(report: &mut Value, build: &str) {
        report["software_coverage"]["registry"]["capabilities"] = json!(["install_location"]);
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"application", "name":"ADAudit Plus", "version":"ignored DisplayVersion", "vendor":"Zoho",
            "evidence":[{
                "source":"registry",
                "reference":crate::oval_windows_facts::adaudit::UNINSTALL_KEY,
                "install_location":crate::oval_windows_facts::adaudit::INSTALL,
            }]
        }));
        report["textfilecontent54"][crate::oval_windows_facts::adaudit::PRODUCT_CONF] = json!({
            "status":"complete",
            "lines":["product.version=7.2", format!("product.build_number={build}"), ""],
        });
    }

    fn add_adselfservice_textfilecontent(report: &mut Value, version: &str, build: &str) {
        report["software_coverage"]["registry"]["capabilities"] = json!(["install_location"]);
        report["software"].as_array_mut().unwrap().push(json!({
            "kind":"application", "name":"ADSelfService Plus", "version":"ignored DisplayVersion", "vendor":"Zoho",
            "evidence":[{
                "source":"registry",
                "reference":crate::oval_windows_facts::adselfservice::UNINSTALL_KEY,
                "install_location":crate::oval_windows_facts::adselfservice::INSTALL,
            }]
        }));
        report["textfilecontent54"][crate::oval_windows_facts::adselfservice::PRODUCT_CONF] = json!({
            "status":"complete",
            "lines":[format!("product.version={version}"), format!("product.build_number={build}"), ""],
        });
    }

    #[test]
    fn changed_file_delta_is_reassessed_without_stale_oval_or_warning_loss() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-delta-stale-oval-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        crate::oval_windows_facts::fixture::install(&root);
        let path = r"C:\Windows\System32\ntdll.dll";
        let fingerprint = |hash: char| {
            json!({
                "path": path, "size": 42, "modified": "2026-12-01T00:00:00Z",
                "sha256": hash.to_string().repeat(64), "version": "10.0.19045.1",
                "evidence": {"source": "delta-test"}
            })
        };
        let mut base = crate::oval_windows_facts::fixture::snapshot();
        base["platform"] = json!("windows");
        base["audit"]["sections"]["system_files"] = json!({
            "status": "collected", "value": {"files": [fingerprint('a')]}
        });
        base["file_walk"] = json!({"scope": "scope-a", "cursor": null});
        base["windows_oval"] = json!({
            "results": [{"id": "stale-result", "result": "stale"}],
            "evaluation": {"parts": []}
        });
        base["warnings"] = json!([
            "windows_oval_incomplete",
            "windows_oval_unavailable",
            "keep_this_warning"
        ]);
        let base_digest = crate::canonical::digest(&base);
        let document = json!({
            "format": "auditledger-windows-delta/1",
            "base": {"snapshot_id": "snapshot-1", "sha256": base_digest},
            "operation_scope": "scope-a",
            "platform": "windows",
            "os_build": format!("{}/{}/{}", base["release"].as_str().unwrap(), base["build"].as_str().unwrap(), base["revision"]),
            "files": [{
                "path": path, "size": 42, "mtime": "2026-12-01T00:00:00Z",
                "sha256": "b".repeat(64)
            }],
            "patch": {"audit": {"sections": {"system_files": {"value": {"files": [fingerprint('b')]}}}}}
        });
        let mut report = crate::fact_reuse::reconstruct(&document, &base, "scope-a").unwrap();
        assess_windows_oval(&mut report, Some(&root), "scope-a", "192.0.2.71").unwrap();
        assert!(
            report["windows_oval"]["results"]
                .as_array()
                .unwrap()
                .iter()
                .any(|result| { result["id"] == crate::oval_windows_facts::fixture::DEFINITION })
        );
        assert!(
            report["windows_oval"]["results"]
                .as_array()
                .unwrap()
                .iter()
                .all(|result| { result["id"] != "stale-result" })
        );
        assert_eq!(report["warnings"], json!(["keep_this_warning"]));
        assert_eq!(
            report["audit"]["sections"]["system_files"]["value"]["files"][0]["evidence"]["source"],
            "delta-test"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn reassessment_after_rule_digest_change_replaces_previous_oval() {
        let first_root = std::env::temp_dir().join(format!(
            "auditledger-reassess-rules-first-{}",
            std::process::id()
        ));
        let second_root = std::env::temp_dir().join(format!(
            "auditledger-reassess-rules-second-{}",
            std::process::id()
        ));
        for root in [&first_root, &second_root] {
            let _ = std::fs::remove_dir_all(root);
            std::fs::create_dir_all(root).unwrap();
        }
        crate::oval_windows_facts::fixture::install(&first_root);
        crate::oval_windows_facts::fixture::install_text(&second_root);
        let mut report = crate::oval_windows_facts::fixture::snapshot();
        report["platform"] = json!("windows");
        report["warnings"] = json!([
            "keep_this_warning",
            "windows_oval_incomplete",
            "windows_oval_unavailable"
        ]);
        assess_windows_oval(
            &mut report,
            Some(&first_root),
            "reassessment-scope",
            "192.0.2.72",
        )
        .unwrap();
        let first_parts = report["windows_oval"]["evaluation"]["parts"]
            .as_array()
            .unwrap()
            .len();
        assess_windows_oval(
            &mut report,
            Some(&second_root),
            "reassessment-scope",
            "192.0.2.72",
        )
        .unwrap();
        let second_parts = report["windows_oval"]["evaluation"]["parts"]
            .as_array()
            .unwrap()
            .len();
        assert!(
            second_parts > first_parts,
            "new rule digest must trigger reassessment"
        );
        let warnings = report["warnings"].as_array().unwrap();
        assert!(warnings.contains(&json!("keep_this_warning")));
        assert!(!warnings.contains(&json!("windows_oval_unavailable")));
        assert!(
            warnings
                .iter()
                .filter(|warning| warning.as_str() == Some("windows_oval_incomplete"))
                .count()
                <= 1
        );
        let _ = std::fs::remove_dir_all(first_root);
        let _ = std::fs::remove_dir_all(second_root);
    }

    #[test]
    fn windows_thunderbird_esr_integration_checks_boundary_channel_and_provenance() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-managed-thunderbird-esr-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        crate::oval_windows_facts::fixture::install_text(&root);
        for (version, channel, inventory, vulnerability) in [
            ("128.1", "esr", "true", "true"),
            ("128.2", "esr", "true", "false"),
            ("128.1", "release", "false", "false"),
        ] {
            let mut report = crate::oval_windows_facts::fixture::snapshot();
            add_thunderbird_channel(&mut report, version, channel);
            let assessed = crate::oval_windows_facts::assess_active(&report, &root)
                .unwrap()
                .unwrap();
            let outcomes = crate::oval_windows_facts::fixture::thunderbird_outcomes(
                &report,
                &[
                    "oval:ru.altx-soft.win:def:74199",
                    "oval:ru.altx-soft.win:tst:76054",
                    "oval:ru.altx-soft.win:tst:74469",
                    "oval:ru.altx-soft.win:tst:76053",
                ],
            );
            assert_eq!(
                outcomes["oval:ru.altx-soft.win:def:74199"].as_str(),
                inventory
            );
            let result = assessed.report["results"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == "oval:ru.altx-soft.win:def:102247")
                .unwrap();
            assert_eq!(result["version"], "3", "{result}");
            assert_eq!(result["result"], vulnerability, "{result}");
            if channel == "esr" {
                for identifier in [
                    "oval:ru.altx-soft.win:tst:76054",
                    "oval:ru.altx-soft.win:tst:74469",
                    "oval:ru.altx-soft.win:tst:76053",
                ] {
                    assert_eq!(outcomes[identifier].as_str(), "true", "{identifier}");
                }
            }
            if version == "128.1" && channel == "esr" {
                let part = assessed.report["evaluation"]["parts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|part| part["profile"] == "fstec-windows-part8")
                    .unwrap();
                let text = part["textfilecontent"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|text| text["object"] == "oval:ru.altx-soft.win:obj:49657")
                    .unwrap();
                assert_eq!(text["flag"], "complete");
                assert_eq!(text["references"].as_array().unwrap().len(), 1);
                assert_eq!(
                    text["bindings"],
                    json!([{
                        "variable_id":"oval:ru.altx-soft.win:var:3554",
                        "value":r"C:\Thunderbird\defaults\pref"
                    }])
                );
            }
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn windows_adselfservice_integration_checks_results_boundaries_and_provenance() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-managed-adselfservice-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        crate::oval_windows_facts::fixture::install_text(&root);
        let mut vulnerable = crate::oval_windows_facts::fixture::snapshot();
        add_adselfservice_textfilecontent(&mut vulnerable, "6.1", "6113");
        let assessed = crate::oval_windows_facts::assess_active(&vulnerable, &root)
            .unwrap()
            .unwrap();
        for identifier in crate::oval_windows_facts::adselfservice::VULNERABILITIES {
            let result = assessed.report["results"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == identifier)
                .unwrap();
            assert_eq!(result["result"], "true", "{identifier}: {result}");
        }
        let part = assessed.report["evaluation"]["parts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|part| part["profile"] == "fstec-windows-part8")
            .unwrap();
        let variable = part["variables"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variable| variable["object"] == "oval:ru.altx-soft.win:obj:45660")
            .unwrap();
        assert_eq!(variable["var_ref"], "oval:ru.altx-soft.win:var:2352");
        assert_eq!(variable["values"], json!(["6.1.6113"]));
        assert_eq!(
            variable["sources"],
            json!([
                "oval:ru.altx-soft.win:obj:45657",
                "oval:ru.altx-soft.win:obj:45659"
            ])
        );
        assert_eq!(
            variable["source_fields"],
            json!([
                {"object":"oval:ru.altx-soft.win:obj:45657", "field":"subexpression"},
                {"object":"oval:ru.altx-soft.win:obj:45659", "field":"subexpression"}
            ])
        );
        for identifier in [
            "oval:ru.altx-soft.win:obj:45657",
            "oval:ru.altx-soft.win:obj:45659",
        ] {
            let text = part["textfilecontent"]
                .as_array()
                .unwrap()
                .iter()
                .find(|text| text["object"] == identifier)
                .unwrap();
            assert_eq!(text["flag"], "complete");
            assert_eq!(text["references"].as_array().unwrap().len(), 1);
            assert_eq!(
                text["bindings"],
                json!([{
                    "variable_id":"oval:ru.altx-soft.win:var:2350",
                    "value":r"C:\ADSelfService Plus\conf"
                }])
            );
        }

        let mut safe = crate::oval_windows_facts::fixture::snapshot();
        add_adselfservice_textfilecontent(&mut safe, "6.5", "6511");
        let assessed = crate::oval_windows_facts::assess_active(&safe, &root)
            .unwrap()
            .unwrap();
        for identifier in crate::oval_windows_facts::adselfservice::VULNERABILITIES {
            let result = assessed.report["results"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == identifier)
                .unwrap();
            assert_eq!(result["result"], "false", "{identifier}: {result}");
        }
        assert_eq!(assessed.report["counts"]["non_vulnerability"], 12);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn windows_adaudit_integration_fixture_checks_exact_results_boundary_and_provenance() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-managed-adaudit-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        crate::oval_windows_facts::fixture::install_text(&root);
        let mut vulnerable = crate::oval_windows_facts::fixture::snapshot();
        add_adaudit_textfilecontent(&mut vulnerable, "7260");
        let assessed = crate::oval_windows_facts::assess_active(&vulnerable, &root)
            .unwrap()
            .unwrap();
        for identifier in crate::oval_windows_facts::adaudit::VULNERABILITIES {
            let result = assessed.report["results"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == identifier)
                .unwrap();
            assert_eq!(result["result"], "true", "{identifier}: {result}");
        }
        // Инвентарь проверяется непосредственно официальной фикстурой оценщика ADAudit.
        let part = assessed.report["evaluation"]["parts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|part| part["profile"] == "fstec-windows-part8")
            .unwrap();
        let variable = part["variables"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variable| variable["object"] == "oval:ru.altx-soft.win:obj:45041")
            .unwrap();
        assert_eq!(variable["values"], json!(["7.2.7260"]));
        assert_eq!(
            variable["sources"],
            json!([
                "oval:ru.altx-soft.win:obj:45038",
                "oval:ru.altx-soft.win:obj:45039"
            ])
        );
        assert_eq!(
            variable["source_fields"],
            json!([
                {"object":"oval:ru.altx-soft.win:obj:45038", "field":"subexpression"},
                {"object":"oval:ru.altx-soft.win:obj:45039", "field":"subexpression"}
            ])
        );
        for identifier in [
            "oval:ru.altx-soft.win:obj:45038",
            "oval:ru.altx-soft.win:obj:45039",
        ] {
            let text = part["textfilecontent"]
                .as_array()
                .unwrap()
                .iter()
                .find(|text| text["object"] == identifier)
                .unwrap();
            assert_eq!(text["flag"], "complete");
            assert_eq!(text["references"].as_array().unwrap().len(), 1);
            assert_eq!(
                text["bindings"],
                json!([{
                    "variable_id":"oval:ru.altx-soft.win:var:477",
                    "value":r"C:\ADAudit\conf"
                }])
            );
        }

        let mut safe = crate::oval_windows_facts::fixture::snapshot();
        add_adaudit_textfilecontent(&mut safe, "7270");
        let assessed = crate::oval_windows_facts::assess_active(&safe, &root)
            .unwrap()
            .unwrap();
        for identifier in crate::oval_windows_facts::adaudit::VULNERABILITIES {
            let result = assessed.report["results"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == identifier)
                .unwrap();
            assert_eq!(result["result"], "false", "{identifier}: {result}");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn linux_oval_assessment_distinguishes_no_profile_unavailable_and_incomplete() {
        let profile = json!({"profile":"linux-test", "sha256":"a".repeat(64), "distribution_id":"astra", "distribution_version":"1.8", "manager":"dpkg"});
        let mut report = json!({"distribution_id":"debian", "distribution_version":"12", "manager":"dpkg", "warnings":[]});
        assess_linux(&mut report, &[], None);
        assert_eq!(report["warnings"], json!([]));
        assess_linux(&mut report, std::slice::from_ref(&profile), None);
        assert_eq!(report["warnings"], json!(["linux_oval_no_profile"]));
        report["distribution_id"] = json!("astra");
        report["distribution_version"] = json!("1.8");
        assess_linux(&mut report, std::slice::from_ref(&profile), None);
        assert_eq!(
            report["warnings"],
            json!(["linux_oval_no_profile", "linux_oval_unavailable"])
        );
        assert!(needs_incomplete_warning(&json!({"counts":{"unknown":1}})));
        assert!(needs_incomplete_warning(&json!({"counts":{"error":1}})));
        assert!(needs_incomplete_warning(
            &json!({"counts":{"not evaluated":1}})
        ));
        assert!(!needs_incomplete_warning(&json!({"counts":{"true":1}})));
    }

    #[test]
    #[ignore = "requires an isolated PostgreSQL test database"]
    fn linux_agent_snapshot_stores_signed_oval_assessment_and_provenance() {
        crate::db::migrate(false).unwrap();
        let mut fixture = crate::managed_linux_oval::fixture::linux_oval();
        let mut database = crate::db::connect_from_environment().unwrap();
        let mut transaction = database.transaction().unwrap();
        let username = format!("linux-oval-{}", std::process::id());
        let account: String = transaction
            .query_one(
                "INSERT INTO users(username,password_hash,must_change_password,server_admin)
                 VALUES ($1,'unused',false,true) RETURNING id::text",
                &[&username],
            )
            .unwrap()
            .get(0);
        let project =
            crate::projects::create(&mut transaction, "Linux OVAL QA", &account, false).unwrap();
        let manifest = serde_json::to_vec(&json!({"groups":[{
            "id":"linux-oval", "project_id":project, "name":"Linux OVAL", "networks":["192.0.2.0/24"],
            "windows":null, "linux":null, "linux_oval":[fixture.profile]
        }]}))
        .unwrap();
        let groups = crate::managed_targeted::parse_manifest(&manifest).unwrap();
        let fingerprint = groups[0].fingerprint().unwrap();
        let manifest_path = fixture.root.join("managed.json");
        std::fs::write(&manifest_path, &manifest).unwrap();
        fixture.set("AUDIT_MANAGED_INVENTORY_FILE", &manifest_path);
        let update_root = fixture.root.clone();
        fixture.set("AUDIT_UPDATE_ROOT", update_root);
        let key = fixture.root.join("snapshots.key");
        std::fs::write(&key, [9u8; 32]).unwrap();
        fixture.set("AUDIT_INVENTORY_ENCRYPTION_KEY_FILE", &key);
        fixture.set("AUDIT_INVENTORY_ENCRYPTION_REQUIRED", "1");
        let task: String = transaction
            .query_one(
                "INSERT INTO project_tasks(project_id,created_by,scheduled_by,name,mode,platform,interval_minutes,inventory_group)
                 VALUES ($1::text::uuid,$2::text::uuid,$2::text::uuid,'Linux OVAL','managed_inventory','linux',0,'linux-oval') RETURNING id::text",
                &[&project, &account],
            )
            .unwrap()
            .get(0);
        let payload = json!({"name":"Linux OVAL", "mode":"managed_inventory", "platform":"linux",
            "inventory_group":"linux-oval", "inventory_group_sha256":fingerprint, "agent_only":false});
        let operation: String = transaction
            .query_one(
                "INSERT INTO server_operations(kind,project_id,task_id,requested_by,status,payload,result)
                 VALUES ('task',$1::text::uuid,$2::text::uuid,$3::text::uuid,'running',$4,$5) RETURNING id::text",
                &[&project, &task, &account, &payload, &json!({"managed_inventory":{"received":0, "outcomes":[]}})],
            )
            .unwrap()
            .get(0);
        let agent: String = transaction
            .query_one(
                "INSERT INTO endpoint_collectors(project_id,asset,hostname,platform,credential_sha256,last_seen)
                 VALUES ($1::text::uuid,$2::inet,'linux.example','linux',repeat('a',64),now()) RETURNING id::text",
                &[&project, &"192.0.2.60".parse::<std::net::IpAddr>().unwrap()],
            )
            .unwrap()
            .get(0);
        let mut report = fixture.report();
        report["facts_captured_at"] = json!("2026-01-01T00:00:00+00:00");
        report["agent_channel"] = json!("tls");
        let digest = crate::canonical::digest(&report);
        let stored =
            crate::snapshot_storage::seal(&report, &project, &operation, "192.0.2.60", &digest)
                .unwrap();
        transaction
            .execute(
                "INSERT INTO endpoint_collection_requests(project_id,operation_id,collector_id,expires_at,status,snapshot,snapshot_sha256)
                 VALUES ($1::text::uuid,$2::text::uuid,$3::text::uuid,now()+interval '1 hour','ready',$4,$5)",
                &[&project, &operation, &agent, &stored, &digest],
            )
            .unwrap();
        assert_eq!(
            crate::managed_inventory::consume_ready_agents(&mut transaction).unwrap(),
            1
        );
        let saved = transaction
            .query_one(
                "SELECT report,sha256 FROM managed_inventory_snapshots WHERE operation_id=$1::text::uuid",
                &[&operation],
            )
            .unwrap();
        let assessed = crate::snapshot_storage::open(
            &saved.get::<_, Value>(0),
            &project,
            &operation,
            "192.0.2.60",
            &saved.get::<_, String>(1),
        )
        .unwrap();
        assert_eq!(assessed["linux_oval"]["profile"], "linux-test");
        assert_eq!(
            assessed["linux_oval"]["evaluation"]["signature"]["algorithm"],
            "Ed25519"
        );
        assert_eq!(
            assessed["linux_oval"]["evaluation"]["signature"]["sha256"],
            fixture.signer
        );
        assert_eq!(
            assessed["linux_oval"]["results_sha256"],
            fixture.results_hash
        );
        assert!(assessed.get("linux_cpe").is_none());
        assert_eq!(assessed["warnings"], json!([]));
        let result: Value = transaction
            .query_one(
                "SELECT result FROM server_operations WHERE id=$1::text::uuid",
                &[&operation],
            )
            .unwrap()
            .get(0);
        assert_eq!(
            result["managed_inventory"]["outcomes"][0]["status"],
            "complete"
        );
        transaction.rollback().unwrap();
    }

    fn assert_reassessment_payload_exclusive(exclusive: bool) {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
                &[],
            )
            .unwrap()
            .get(0);
        let project: String = database
            .query_one(
                "SELECT id::text FROM projects WHERE name = 'Контрольный проект'",
                &[],
            )
            .unwrap()
            .get(0);
        let name = format!(
            "QA managed reassessment exclusive {exclusive} {}",
            std::process::id()
        );
        let task: String = database
            .query_one(
                "INSERT INTO project_tasks(project_id,created_by,scheduled_by,name,mode,platform,interval_minutes,inventory_group,exclusive)
                 VALUES ($1::text::uuid,$2::text::uuid,$2::text::uuid,$3,'managed_inventory','windows',0,'registered-agents',$4)
                 RETURNING id::text",
                &[&project, &account, &name, &exclusive],
            )
            .unwrap()
            .get(0);
        let original_operation: String = database
            .query_one(
                "INSERT INTO server_operations(kind,project_id,task_id,requested_by,status,payload,result)
                 VALUES ('task',$1::text::uuid,$2::text::uuid,$3::text::uuid,'completed','{}','{}')
                 RETURNING id::text",
                &[&project, &task, &account],
            )
            .unwrap()
            .get(0);
        let report = json!({
            "platform":"windows", "host":"REASSESS-EXCLUSIVE-QA",
            "audit":{"sections":{"system_files":{"status":"unavailable"}}}
        });
        let digest = crate::canonical::digest(&report);
        let stored = crate::snapshot_storage::seal(
            &report,
            &project,
            &original_operation,
            "192.0.2.31",
            &digest,
        )
        .unwrap();
        let original: String = database
            .query_one(
                "INSERT INTO managed_inventory_snapshots(project_id,operation_id,asset,hostname,platform,transport,identity,report,sha256)
                 VALUES ($1::text::uuid,$2::text::uuid,'192.0.2.31','REASSESS-EXCLUSIVE-QA','windows','rpc','LocalAudit',$3,$4)
                 RETURNING id::text",
                &[&project, &original_operation, &stored, &digest],
            )
            .unwrap()
            .get(0);
        let user = crate::sessions::Session {
            id: account,
            username: "qa_owner".into(),
            must_change_password: false,
            server_admin: false,
            csrf: "qa-csrf".into(),
            mfa_state: "verified".into(),
            administrator: true,
            session_seconds_left: 3600.0,
        };

        let queued = reassess(&user, &project, &original).unwrap();
        let _cleanup = OperationCleanup {
            operation: queued.clone(),
        };
        let payload: Value = database
            .query_one(
                "SELECT payload FROM server_operations WHERE id = $1::text::uuid",
                &[&queued],
            )
            .unwrap()
            .get(0);
        assert_eq!(payload["mode"], "managed_reassessment");
        assert_eq!(payload["exclusive"], json!(exclusive));
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn reassessment_payload_preserves_exclusive_true() {
        assert_reassessment_payload_exclusive(true);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn reassessment_payload_preserves_exclusive_false() {
        assert_reassessment_payload_exclusive(false);
    }

    #[test]
    #[ignore = "requires an isolated PostgreSQL test database"]
    fn windows_reassessment_stores_fstec_assessment_and_preserves_origin_and_bdu() {
        crate::db::migrate(false).unwrap();
        let root = std::env::temp_dir().join(format!(
            "auditledger-windows-reassess-fstec-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let profile = crate::oval_windows_facts::fixture::install_text(&root);
        let mut environment = crate::test_env::EnvRestore::new();
        environment.set("AUDIT_UPDATE_ROOT", &root);
        let key = root.join("snapshots.key");
        std::fs::write(&key, [12u8; 32]).unwrap();
        environment.set("AUDIT_INVENTORY_ENCRYPTION_KEY_FILE", &key);
        environment.set("AUDIT_INVENTORY_ENCRYPTION_REQUIRED", "1");
        let mut database = crate::db::connect_from_environment().unwrap();
        let mut transaction = database.transaction().unwrap();
        let account: String = transaction
            .query_one(
                "INSERT INTO users(username,password_hash,must_change_password,server_admin)
                 VALUES ('windows-reassess-fstec','unused',false,true) RETURNING id::text",
                &[],
            )
            .unwrap()
            .get(0);
        let project =
            crate::projects::create(&mut transaction, "Windows reassess FSTEC", &account, false)
                .unwrap();
        let task: String = transaction
            .query_one(
                "INSERT INTO project_tasks(project_id,created_by,scheduled_by,name,mode,platform,interval_minutes,inventory_group)
                 VALUES ($1::text::uuid,$2::text::uuid,$2::text::uuid,'Windows reassess','managed_inventory','windows',0,'registered-agents') RETURNING id::text",
                &[&project, &account],
            )
            .unwrap()
            .get(0);
        let previous_cve: Option<String> = transaction
            .query_one(
                "SELECT active_revision::text FROM catalog_sources WHERE name='cve'",
                &[],
            )
            .unwrap()
            .get(0);
        let catalog_digest = crate::canonical::digest(&json!("windows-reassess-fstec"));
        let catalog: String = transaction
            .query_one(
                "INSERT INTO catalog_revisions(source,content_sha256,revision_label,coverage)
                 VALUES ('cve',$1,'qa','selection') RETURNING id::text",
                &[&catalog_digest],
            )
            .unwrap()
            .get(0);
        transaction
            .execute(
                "UPDATE catalog_sources SET active_revision=$1::text::uuid WHERE name='cve'",
                &[&catalog],
            )
            .unwrap();
        let original_operation: String = transaction
            .query_one(
                "INSERT INTO server_operations(kind,project_id,task_id,requested_by,status,payload,result)
                 VALUES ('task',$1::text::uuid,$2::text::uuid,$3::text::uuid,'completed','{}','{}') RETURNING id::text",
                &[&project, &task, &account],
            )
            .unwrap()
            .get(0);
        let reassessment_operation: String = transaction
            .query_one(
                "INSERT INTO server_operations(kind,project_id,task_id,requested_by,status,payload,result)
                 VALUES ('task',$1::text::uuid,$2::text::uuid,$3::text::uuid,'running','{}','{}') RETURNING id::text",
                &[&project, &task, &account],
            )
            .unwrap()
            .get(0);
        let cleanup = ReassessmentCleanup {
            operation: reassessment_operation.clone(),
            previous_cve: previous_cve.clone(),
        };
        let mut report = crate::oval_windows_facts::fixture::snapshot();
        report["architecture"] = json!("64-разрядная");
        report["os"] = json!("Майкрософт Windows 10 для образовательных учреждений");
        report["display_version"] = json!("22H2");
        report["edition_id"] = json!("Education");
        report["facts_captured_at"] = json!("2026-01-01T00:00:00Z");
        report["audit"]["sections"]["build"] = json!({
            "status":"partial", "value":{
                "build":"19045", "display_version":"22H2", "edition":"Education"
            }
        });
        report["audit"]["sections"]["services"] = json!({
            "status":"complete", "value":{"entries":[{
                "name":"Spooler", "display":"Print Spooler", "state":"Running",
                "startup":"Auto", "identity":"LocalSystem",
                "binary":r"C:\Windows\System32\spoolsv.exe"
            }]}
        });
        add_sqlite_textfilecontent(&mut report);
        add_adaudit_textfilecontent(&mut report, "7260");
        add_adselfservice_textfilecontent(&mut report, "6.1", "6113");
        let original_digest = crate::canonical::digest(&report);
        let stored = crate::snapshot_storage::seal(
            &report,
            &project,
            &original_operation,
            "192.0.2.61",
            &original_digest,
        )
        .unwrap();
        let original: String = transaction
            .query_one(
                "INSERT INTO managed_inventory_snapshots(project_id,operation_id,asset,hostname,platform,transport,identity,report,sha256)
                 VALUES ($1::text::uuid,$2::text::uuid,'192.0.2.61','example','windows','agent','QA',$3,$4) RETURNING id::text",
                &[&project, &original_operation, &stored, &original_digest],
            )
            .unwrap()
            .get(0);
        transaction.commit().unwrap();
        let result = reassessment_result(
            &mut database,
            &reassessment_operation,
            &project,
            &task,
            &original,
        )
        .unwrap();
        assert_eq!(result["managed_inventory"]["origin_snapshot_id"], original);
        let mut transaction = database.transaction().unwrap();
        let saved = transaction
            .query_one(
                "SELECT report,sha256,origin_snapshot_id::text,facts_captured_at FROM managed_inventory_snapshots WHERE operation_id=$1::text::uuid",
                &[&reassessment_operation],
            )
            .unwrap();
        assert_eq!(saved.get::<_, String>(2), original);
        let captured: chrono::DateTime<Utc> = saved.get(3);
        assert_eq!(
            captured.to_rfc3339_opts(SecondsFormat::Secs, true),
            "2026-01-01T00:00:00Z"
        );
        let assessed = crate::snapshot_storage::open(
            &saved.get::<_, Value>(0),
            &project,
            &reassessment_operation,
            "192.0.2.61",
            &saved.get::<_, String>(1),
        )
        .unwrap();
        for (identifier, expected) in [
            ("oval:fixture:def:1", "true"),
            ("oval:fixture:def:2", "false"),
            ("oval:fixture:def:3", "true"),
            ("oval:fixture:def:4", "true"),
            ("oval:fixture:def:5", "true"),
            ("oval:fixture:def:6", "false"),
            ("oval:ru.fstec:def:90001", "true"),
            ("oval:ru.fstec:def:91001", "true"),
            ("oval:ru.fstec:def:92001", "true"),
            ("oval:ru.fstec:def:92002", "true"),
            ("oval:ru.fstec:def:92003", "true"),
            ("oval:fixture:def:93001", "true"),
            ("oval:ru.altx-soft.win:def:43388", "true"),
            ("oval:ru.altx-soft.win:def:101344", "true"),
            ("oval:ru.altx-soft.win:def:125704", "true"),
            ("oval:ru.altx-soft.win:def:97543", "true"),
            ("oval:ru.altx-soft.win:def:96973", "true"),
            ("oval:ru.altx-soft.win:def:97544", "true"),
            ("oval:ru.altx-soft.win:def:100155", "true"),
            ("oval:ru.altx-soft.win:def:97578", "true"),
            ("oval:ru.altx-soft.win:def:100154", "true"),
            ("oval:ru.altx-soft.win:def:78906", "true"),
            ("oval:ru.altx-soft.win:def:100159", "true"),
            ("oval:ru.altx-soft.win:def:97310", "true"),
            ("oval:ru.altx-soft.win:def:114542", "true"),
        ] {
            let result = assessed["windows_oval"]["results"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == identifier)
                .unwrap_or_else(|| panic!("missing definition {identifier}"));
            assert_eq!(result["result"], expected, "{identifier}: {result}");
        }
        // Инвентарь проверяется непосредственно официальной фикстурой оценщика ADAudit.
        let ntfs = assessed["windows_oval"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "oval:ru.fstec:def:90001")
            .unwrap();
        assert!(
            ntfs["tests"]
                .as_array()
                .unwrap()
                .iter()
                .any(|test| test["id"] == "oval:ru.fstec:tst:136523" && test["result"] == "true")
        );
        let graal = assessed["windows_oval"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "oval:ru.altx-soft.win:def:125704")
            .unwrap();
        for identifier in [
            "oval:ru.altx-soft.win:tst:136744",
            "oval:ru.altx-soft.win:tst:136742",
        ] {
            assert!(
                graal["tests"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|test| { test["id"] == identifier && test["result"] == "true" })
            );
        }
        let thunderbird = assessed["windows_oval"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "oval:ru.altx-soft.win:def:97543")
            .unwrap();
        for identifier in [
            "oval:ru.altx-soft.win:tst:74468",
            "oval:ru.altx-soft.win:tst:105726",
        ] {
            let result = thunderbird["tests"]
                .as_array()
                .unwrap()
                .iter()
                .find(|test| test["id"] == identifier)
                .unwrap_or_else(|| panic!("missing test {identifier}: {thunderbird}"));
            assert_eq!(result["result"], "true", "{identifier}: {result}");
        }
        let firefox = assessed["windows_oval"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "oval:ru.altx-soft.win:def:96973")
            .unwrap();
        for identifier in [
            "oval:ru.altx-soft.win:tst:74471",
            "oval:ru.altx-soft.win:tst:105296",
        ] {
            let result = firefox["tests"]
                .as_array()
                .unwrap()
                .iter()
                .find(|test| test["id"] == identifier)
                .unwrap_or_else(|| panic!("missing test {identifier}"));
            assert_eq!(result["result"], "true", "{identifier}: {result}");
        }
        assert_eq!(assessed["windows_oval"]["counts"]["non_vulnerability"], 12);
        assert_eq!(
            assessed["windows_oval"]["counts"]["true"], 23,
            "{}",
            assessed["windows_oval"]["results"]
        );
        assert_eq!(
            assessed["windows_oval"]["evaluation"]["parts"][0]["profile"],
            profile["profile"]
        );
        assert_eq!(
            assessed["windows_oval"]["evaluation"]["parts"][0]["signature"]["source_sha256"],
            profile["source_sha256"]
        );
        assert_eq!(
            assessed["windows_oval"]["evaluation"]["product_identity"]["source"],
            "normalized_cim"
        );
        assert_eq!(
            assessed["windows_oval"]["evaluation"]["product_identity"]["value"],
            "Microsoft Windows 10 Education"
        );
        let part = assessed["windows_oval"]["evaluation"]["parts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|part| part["profile"] == "fstec-windows-part7")
            .unwrap();
        let variable = &part["variables"][0];
        assert_eq!(variable["object"], "oval:ru.fstec:obj:90001");
        assert_eq!(variable["var_ref"], "oval:ru.fstec:var:5441");
        assert_eq!(variable["datatype"], "version");
        assert_eq!(variable["flag"], "complete");
        assert_eq!(variable["values"], json!(["10.0.19045.2006"]));
        assert_eq!(
            variable["sources"],
            json!([
                "oval:ru.fstec:obj:5441",
                "oval:ru.fstec:obj:5442",
                "oval:ru.fstec:obj:5443",
                "oval:ru.fstec:obj:5444"
            ])
        );
        let text_part = assessed["windows_oval"]["evaluation"]["parts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|part| part["profile"] == "fstec-windows-part8")
            .unwrap();
        let text = &text_part["textfilecontent"][0];
        assert_eq!(text["object"], "oval:ru.altx-soft.win:obj:78342");
        assert_eq!(text["flag"], "complete");
        assert_eq!(text["references"].as_array().unwrap().len(), 2);
        assert_eq!(
            text["bindings"],
            json!([
                {"variable_id":"oval:ru.altx-soft.win:var:2088", "value":r"C:\Program Files (x86)"},
                {"variable_id":"oval:ru.altx-soft.win:var:2088", "value":r"C:\Program Files"}
            ])
        );
        let manage = text_part["variables"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variable| variable["var_ref"] == "oval:ru.altx-soft.win:var:38118")
            .unwrap();
        assert_eq!(manage["object"], "oval:ru.altx-soft.win:obj:38404");
        assert_eq!(manage["flag"], "complete");
        assert_eq!(manage["values"], json!(["90100"]));
        assert_eq!(
            manage["sources"],
            json!(["oval:ru.altx-soft.win:obj:38405"])
        );
        let applications = text_part["textfilecontent"]
            .as_array()
            .unwrap()
            .iter()
            .find(|text| text["object"] == "oval:ru.altx-soft.win:obj:46131")
            .unwrap();
        assert_eq!(applications["flag"], "complete");
        assert_eq!(applications["references"].as_array().unwrap().len(), 1);
        assert_eq!(
            applications["bindings"],
            json!([{"variable_id":"oval:ru.altx-soft.win:var:2542", "value":APPLICATION_MANAGER_PATH}])
        );
        for identifier in [
            "oval:ru.altx-soft.win:obj:55959",
            "oval:ru.altx-soft.win:obj:55960",
        ] {
            let graal = text_part["textfilecontent"]
                .as_array()
                .unwrap()
                .iter()
                .find(|text| text["object"] == identifier)
                .unwrap();
            assert_eq!(graal["flag"], "complete");
            assert_eq!(graal["references"].as_array().unwrap().len(), 1);
            assert_eq!(
                graal["bindings"],
                json!([{"variable_id":"oval:ru.altx-soft.win:var:5799", "value":r"D:\GraalVM"}])
            );
        }
        let thunderbird = text_part["textfilecontent"]
            .as_array()
            .unwrap()
            .iter()
            .find(|text| text["object"] == "oval:ru.altx-soft.win:obj:49143")
            .unwrap();
        assert_eq!(thunderbird["flag"], "complete");
        assert_eq!(thunderbird["references"].as_array().unwrap().len(), 1);
        assert_eq!(
            thunderbird["bindings"],
            json!([{
                "variable_id":"oval:ru.altx-soft.win:var:3554",
                "value":r"C:\Thunderbird\defaults\pref"
            }])
        );
        let firefox = text_part["textfilecontent"]
            .as_array()
            .unwrap()
            .iter()
            .find(|text| text["object"] == "oval:ru.altx-soft.win:obj:49149")
            .unwrap();
        assert_eq!(firefox["flag"], "complete");
        assert_eq!(firefox["references"].as_array().unwrap().len(), 1);
        assert_eq!(
            firefox["bindings"],
            json!([{
                "variable_id":"oval:ru.altx-soft.win:var:3556",
                "value":r"C:\Firefox\defaults\pref"
            }])
        );
        assert_eq!(assessed["reassessment"]["origin_snapshot_id"], original);
        assert_eq!(assessed["reassessment"]["sha256"], original_digest);
        assert_eq!(assessed["facts_captured_at"], "2026-01-01T00:00:00Z");
        assert!(assessed.get("audit").is_some());
        assert_eq!(assessed["software_coverage"]["files"]["status"], "complete");
        assert!(
            !assessed["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|warning| {
                    matches!(
                        warning.as_str(),
                        Some("windows_oval_incomplete" | "windows_oval_unavailable")
                    )
                })
        );
        transaction.rollback().unwrap();
        drop(environment);
        let _ = std::fs::remove_dir_all(root);
        drop(cleanup);
        let status: String = database
            .query_one(
                "SELECT status FROM server_operations WHERE id=$1::text::uuid",
                &[&reassessment_operation],
            )
            .unwrap()
            .get(0);
        assert_eq!(status, "completed");
        let active: Option<String> = database
            .query_one(
                "SELECT active_revision::text FROM catalog_sources WHERE name='cve'",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(active, previous_cve);
    }

    #[test]
    #[ignore = "requires an isolated PostgreSQL test database"]
    fn windows_agent_snapshot_stores_fstec_assessment_and_preserves_bdu_and_file_coverage() {
        crate::db::migrate(false).unwrap();
        let root = std::env::temp_dir().join(format!(
            "auditledger-windows-agent-fstec-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let profile = crate::oval_windows_facts::fixture::install_text(&root);
        let mut environment = crate::test_env::EnvRestore::new();
        environment.set("AUDIT_UPDATE_ROOT", &root);
        let key = root.join("snapshots.key");
        std::fs::write(&key, [11u8; 32]).unwrap();
        environment.set("AUDIT_INVENTORY_ENCRYPTION_KEY_FILE", &key);
        environment.set("AUDIT_INVENTORY_ENCRYPTION_REQUIRED", "1");
        let mut database = crate::db::connect_from_environment().unwrap();
        let mut transaction = database.transaction().unwrap();
        let account: String = transaction
            .query_one(
                "INSERT INTO users(username,password_hash,must_change_password,server_admin)
                 VALUES ('windows-fstec-qa','unused',false,true) RETURNING id::text",
                &[],
            )
            .unwrap()
            .get(0);
        let project =
            crate::projects::create(&mut transaction, "Windows FSTEC QA", &account, false).unwrap();
        let task: String = transaction
            .query_one(
                "INSERT INTO project_tasks(project_id,created_by,scheduled_by,name,mode,platform,interval_minutes,inventory_group)
                 VALUES ($1::text::uuid,$2::text::uuid,$2::text::uuid,'Windows FSTEC','managed_inventory','windows',0,'registered-agents') RETURNING id::text",
                &[&project, &account],
            )
            .unwrap()
            .get(0);
        let operation: String = transaction
            .query_one(
                "INSERT INTO server_operations(kind,project_id,task_id,requested_by,status,payload,result)
                 VALUES ('task',$1::text::uuid,$2::text::uuid,$3::text::uuid,'running','{}','{}') RETURNING id::text",
                &[&project, &task, &account],
            )
            .unwrap()
            .get(0);
        let agent: String = transaction
            .query_one(
                "INSERT INTO endpoint_collectors(project_id,asset,hostname,platform,credential_sha256,last_seen)
                 VALUES ($1::text::uuid,$2::inet,'example','windows',repeat('e',64),now()) RETURNING id::text",
                &[&project, &"192.0.2.61".parse::<std::net::IpAddr>().unwrap()],
            )
            .unwrap()
            .get(0);
        let mut report = crate::oval_windows_facts::fixture::snapshot();
        report["facts_captured_at"] = json!("2026-01-01T00:00:00Z");
        report["agent_channel"] = json!("tls");
        report["audit"]["sections"]["services"] = json!({
            "status":"complete", "value":{"entries":[{
                "name":"Spooler", "display":"Print Spooler", "state":"Running",
                "startup":"Auto", "identity":"LocalSystem",
                "binary":r"C:\Windows\System32\spoolsv.exe"
            }]}
        });
        add_sqlite_textfilecontent(&mut report);
        add_adaudit_textfilecontent(&mut report, "7260");
        add_adselfservice_textfilecontent(&mut report, "6.1", "6113");
        let digest = crate::canonical::digest(&report);
        let stored =
            crate::snapshot_storage::seal(&report, &project, &operation, "192.0.2.61", &digest)
                .unwrap();
        transaction
            .execute(
                "INSERT INTO endpoint_collection_requests(project_id,operation_id,collector_id,expires_at,status,snapshot,snapshot_sha256)
                 VALUES ($1::text::uuid,$2::text::uuid,$3::text::uuid,now()+interval '1 hour','ready',$4,$5)",
                &[&project, &operation, &agent, &stored, &digest],
            )
            .unwrap();
        assert_eq!(
            crate::managed_inventory::consume_ready_agents(&mut transaction).unwrap(),
            1
        );
        let saved = transaction
            .query_one("SELECT report,sha256 FROM managed_inventory_snapshots WHERE operation_id=$1::text::uuid", &[&operation])
            .unwrap();
        let assessed = crate::snapshot_storage::open(
            &saved.get::<_, Value>(0),
            &project,
            &operation,
            "192.0.2.61",
            &saved.get::<_, String>(1),
        )
        .unwrap();
        assert_eq!(assessed["windows_oval"]["counts"]["true"], 23);
        for identifier in crate::oval_windows_facts::adselfservice::VULNERABILITIES {
            let result = assessed["windows_oval"]["results"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == identifier)
                .unwrap();
            assert_eq!(result["result"], "true", "{identifier}: {result}");
        }
        let sqlite = assessed["windows_oval"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "oval:fixture:def:93001")
            .unwrap();
        assert_eq!(sqlite["result"], "true");
        let manage = assessed["windows_oval"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "oval:ru.altx-soft.win:def:43388")
            .unwrap();
        assert_eq!(manage["result"], "true");
        let applications = assessed["windows_oval"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "oval:ru.altx-soft.win:def:101344")
            .unwrap();
        assert_eq!(applications["result"], "true");
        let graal = assessed["windows_oval"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "oval:ru.altx-soft.win:def:125704")
            .unwrap();
        assert_eq!(graal["result"], "true");
        let thunderbird = assessed["windows_oval"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "oval:ru.altx-soft.win:def:97543")
            .unwrap();
        assert_eq!(thunderbird["result"], "true");
        let firefox = assessed["windows_oval"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "oval:ru.altx-soft.win:def:96973")
            .unwrap();
        assert_eq!(firefox["result"], "true");
        let text_part = assessed["windows_oval"]["evaluation"]["parts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|part| part["profile"] == "fstec-windows-part8")
            .unwrap();
        let text = &text_part["textfilecontent"][0];
        assert_eq!(text["object"], "oval:ru.altx-soft.win:obj:78342");
        assert_eq!(text["flag"], "complete");
        assert_eq!(text["references"].as_array().unwrap().len(), 2);
        assert_eq!(
            assessed["windows_oval"]["evaluation"]["parts"][0]["profile"],
            profile["profile"]
        );
        assert_eq!(
            assessed["windows_oval"]["evaluation"]["parts"][0]["signature"]["source_sha256"],
            profile["source_sha256"]
        );
        assert_eq!(
            assessed["windows_oval"]["results_sha256"][profile["profile"].as_str().unwrap()]
                .as_str()
                .unwrap()
                .len(),
            64
        );
        assert!(assessed.get("audit").is_some());
        assert_eq!(assessed["software_coverage"]["files"]["status"], "complete");
        assert!(
            !assessed["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|warning| matches!(
                    warning.as_str(),
                    Some("windows_oval_incomplete" | "windows_oval_unavailable")
                )),
            "counts={} evaluation={}",
            assessed["windows_oval"]["counts"],
            assessed["windows_oval"]["evaluation"]
        );
        transaction.rollback().unwrap();
        drop(environment);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn linux_cpe_fallback_does_not_replace_existing_assessments() {
        assert!(needs_linux_cpe_fallback(
            &json!({"cpe":"cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:*:*:*:*"}),
            "linux"
        ));
        assert!(!needs_linux_cpe_fallback(
            &json!({"cpe":"cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:*:*:*:*", "linux_oval":{}}),
            "linux"
        ));
        assert!(!needs_linux_cpe_fallback(
            &json!({"cpe":"cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:*:*:*:*", "audit":{}}),
            "linux"
        ));
        assert!(!needs_linux_cpe_fallback(
            &json!({"cpe":"cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:*:*:*:*"}),
            "windows"
        ));
        assert!(!needs_linux_cpe_fallback(&json!({}), "linux"));
    }

    #[test]
    fn agent_receipt_preserves_partial_deadline_and_tls_channel() {
        assert_eq!(
            agent_channel_status(
                &json!({"agent_deadline": "partial_timeout", "agent_channel": "https"})
            ),
            "partial_timeout"
        );
        assert_eq!(
            agent_channel_status(&json!({"agent_channel": "tls"})),
            "received_tls"
        );
        assert_eq!(
            agent_channel_status(&json!({"agent_channel": "https"})),
            "received"
        );
    }
}
