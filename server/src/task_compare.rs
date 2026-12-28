use chrono::{DateTime, Utc};
use postgres::{GenericClient, fallible_iterator::FallibleIterator};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

use crate::{auth::AuthError, coverage, projects, sessions::Session};

mod saved_sections;

#[derive(Default, Deserialize)]
pub(crate) struct CompareQuery {
    pub baseline: Option<String>,
    pub current: Option<String>,
    pub format: Option<String>,
    #[serde(default, deserialize_with = "query_flag")]
    pub encrypted: bool,
}

fn query_flag<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    match String::deserialize(deserializer)?.as_str() {
        "1" | "true" => Ok(true),
        "0" | "false" | "" => Ok(false),
        _ => Err(serde::de::Error::custom("Ожидается признак 0 или 1.")),
    }
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(value)) => value.as_f64() != Some(0.0),
        Some(Value::String(value)) => !value.is_empty(),
        Some(Value::Array(value)) => !value.is_empty(),
        Some(Value::Object(value)) => !value.is_empty(),
    }
}

fn nonempty(value: &Value) -> Option<&str> {
    value.as_str().filter(|value| !value.is_empty())
}

fn normalized_uuid(value: &str) -> Option<String> {
    crate::consolidation::valid_uuid(value).then(|| value.to_ascii_lowercase())
}

fn normalize_query_ids(query: &mut CompareQuery) -> Result<(), AuthError> {
    for identifier in [&mut query.baseline, &mut query.current] {
        if let Some(value) = identifier {
            *value = normalized_uuid(value)
                .ok_or(AuthError::NotFound("Запуск для сравнения не найден."))?;
        }
    }
    Ok(())
}

pub(crate) enum CompareOutcome {
    Redirect(String),
    Page(Value),
    Download {
        data: Vec<u8>,
        media_type: &'static str,
        name: String,
        force: bool,
    },
}

#[derive(Clone, serde::Serialize)]
pub(crate) struct SavedRun {
    pub(crate) id: String,
    pub(crate) task_id: String,
    pub(crate) created_at: DateTime<Utc>,
    pub(crate) name: String,
    pub(crate) payload: Value,
    pub(crate) result: Value,
}

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn saved_run(row: postgres::Row) -> SavedRun {
    SavedRun {
        id: row.get("id"),
        task_id: row.get("task_id"),
        created_at: row.get("created_at"),
        name: row.get("name"),
        payload: row.get("payload"),
        result: row.get("result"),
    }
}

pub(crate) fn page(
    user: &Session,
    project: &str,
    mut query: CompareQuery,
) -> Result<CompareOutcome, AuthError> {
    normalize_query_ids(&mut query)?;
    if query
        .format
        .as_deref()
        .is_some_and(|format| !matches!(format, "pdf" | "html"))
    {
        return Err(invalid("Выберите формат PDF или HTML."));
    }
    let mut database = crate::db::connect_from_environment()?;
    projects::access(
        &mut database,
        user,
        project,
        &["administrator", "operator", "analyst", "observer"],
    )?;
    let workspace = crate::views::workspace_project(&mut database, project)?;
    let mut runs = database.query(
        "SELECT o.id::text AS id, o.task_id::text AS task_id, o.created_at, coalesce(o.payload->>'name', t.name) AS name,
                o.payload, o.result FROM server_operations o JOIN project_tasks t ON t.id = o.task_id
         WHERE o.project_id = $1::text::uuid AND o.status = 'completed' AND o.result IS NOT NULL
         ORDER BY o.created_at DESC, o.id DESC LIMIT 50",
        &[&project],
    )?.into_iter().map(saved_run).collect::<Vec<_>>();
    let identifiers = [query.baseline.as_ref(), query.current.as_ref()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    if identifiers
        .iter()
        .any(|identifier| !crate::consolidation::valid_uuid(identifier))
    {
        return Err(AuthError::NotFound("Запуск для сравнения не найден."));
    }
    let selected = if identifiers.is_empty() {
        Vec::new()
    } else {
        database.query(
            "SELECT o.id::text AS id, o.task_id::text AS task_id, o.created_at, coalesce(o.payload->>'name', t.name) AS name,
                    o.payload, o.result FROM server_operations o JOIN project_tasks t ON t.id = o.task_id
             WHERE o.project_id = $1::text::uuid AND o.status = 'completed' AND o.result IS NOT NULL AND o.id = ANY($2::text[]::uuid[])",
            &[&project, &identifiers],
        )?.into_iter().map(saved_run).collect::<Vec<_>>()
    };
    let lookup = selected
        .iter()
        .map(|run| (run.id.as_str(), run))
        .collect::<BTreeMap<_, _>>();
    if identifiers
        .iter()
        .any(|identifier| !lookup.contains_key(identifier.as_str()))
    {
        return Err(AuthError::NotFound("Запуск для сравнения не найден."));
    }
    for run in &selected {
        if runs.iter().all(|candidate| candidate.id != run.id) {
            runs.push(run.clone());
        }
    }
    let baseline = query.baseline.as_deref();
    let current = query.current.as_deref();
    if let Some(current_id) = current.filter(|_| baseline.is_none()) {
        let target = lookup[current_id];
        let managed = target.result.get("managed_inventory").is_some();
        let previous = database.query_opt(
            "SELECT id::text FROM server_operations
             WHERE project_id = $1::text::uuid AND task_id = $2::text::uuid AND status = 'completed' AND result IS NOT NULL
               AND (result ? 'managed_inventory') = $3
               AND (created_at, id) < ($4, $5::text::uuid) ORDER BY created_at DESC, id DESC LIMIT 1",
            &[&project, &target.task_id, &managed, &target.created_at, &current_id],
        )?;
        if let Some(previous) = previous {
            let previous: String = previous.get(0);
            let mut address = format!(
                "/projects/{project}/tasks/compare?baseline={previous}&current={current_id}"
            );
            if let Some(format) = &query.format {
                address.push_str("&format=");
                address.push_str(format);
            }
            if query.encrypted {
                address.push_str("&encrypted=1");
            }
            return Ok(CompareOutcome::Redirect(address));
        }
    }
    let mut delta = None;
    let mut error = None;
    if let (Some(older), Some(newer)) = (baseline, current) {
        match compare(&mut database, project, lookup[older], lookup[newer]) {
            Ok(value) => delta = Some(value),
            Err(AuthError::InvalidInput(message)) => error = Some(message),
            Err(AuthError::Conflict(message)) => error = Some(message.to_string()),
            Err(other) => return Err(other),
        }
    }
    if let Some(format) = &query.format {
        let delta = delta.ok_or_else(|| {
            invalid(error.unwrap_or_else(|| {
                "Выберите два завершённых запуска для выгрузки сравнения.".into()
            }))
        })?;
        let older = lookup[baseline.unwrap()];
        let newer = lookup[current.unwrap()];
        let (data, media_type) =
            crate::task_comparison_export::render(&delta, older, newer, format)?;
        return Ok(CompareOutcome::Download {
            data,
            media_type,
            name: format!(
                "auditledger-comparison-{older}-{current}.{format}",
                older = older.id,
                current = newer.id
            ),
            force: query.encrypted,
        });
    }
    let coverage_labels = serde_json::from_str::<Value>(coverage::STATUSES)
        .map_err(|_| AuthError::Unavailable)?
        .as_object()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|(key, value)| (key, value[1].clone()))
        .collect::<Map<_, _>>();
    let coverage_labels = if delta.as_ref().is_some_and(|delta| delta["managed"] == true) {
        let mut labels = coverage_labels;
        for (key, value) in [
            ("complete", "Собрано"),
            ("partial", "Собрано частично"),
            ("unavailable", "Служба недоступна"),
            ("denied", "Доступ отклонён"),
            ("untrusted", "Подлинность узла не подтверждена"),
            ("timeout", "Истекло время сбора"),
            ("failed", "Ошибка сбора"),
        ] {
            labels.insert(key.into(), json!(value));
        }
        labels
    } else {
        coverage_labels
    };
    let run_values = runs
        .into_iter()
        .map(|run| json!({"id":run.id, "name":run.name, "created_at":run.created_at}))
        .collect::<Vec<_>>();
    Ok(CompareOutcome::Page(json!({
        "request": crate::views::request(&format!("/projects/{project}/tasks/compare")),
        "project": workspace, "user":user,
        "runs": run_values, "baseline": baseline, "current": current, "delta": delta, "error": error,
        "coverage_labels": coverage_labels, "oval_labels": crate::reports::comparison_labels(),
    })))
}

fn scope_key(payload: &Value) -> Result<Option<Value>, AuthError> {
    let scope = match payload.get("scope") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(scope)) => scope,
        Some(_) => return Err(invalid("Некорректная область запуска.")),
    };
    if !truthy(payload.get("mode")) {
        return Ok(None);
    }
    let bounds = if scope.is_empty() {
        json!([])
    } else {
        let normalized_scope = scope.replace(['–', '—'], "-");
        if !normalized_scope.contains('-') && scope.trim().parse::<std::net::IpAddr>().is_err() {
            let network = scope.trim().parse::<ipnet::IpNet>().map_err(|_| {
                invalid("Укажите IP, подсеть CIDR или диапазон в виде «начало-конец».")
            })?;
            if network.addr() != network.network() {
                return Err(invalid(
                    "Укажите IP, подсеть CIDR или диапазон в виде «начало-конец».",
                ));
            }
        }
        let (first, last) = coverage::range_bounds(scope)?;
        json!([first.to_string(), last.to_string()])
    };
    Ok(Some(json!([
        payload["mode"],
        payload.get("platform"),
        bounds,
        payload.get("inventory_group"),
        payload.get("inventory_group_sha256"),
    ])))
}

fn node_states(result: &Value) -> BTreeMap<String, String> {
    if let Some(states) = result.get("node_states").and_then(Value::as_object) {
        return states
            .iter()
            .map(|(asset, status)| (asset.clone(), status.as_str().unwrap_or("").to_string()))
            .collect();
    }
    result["samples"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            Some((
                row["asset"].as_str()?.to_string(),
                row["status"].as_str().unwrap_or("").to_string(),
            ))
        })
        .collect()
}

fn complete_node_states(result: &Value, states: &BTreeMap<String, String>) -> bool {
    result
        .get("known")
        .and_then(Value::as_u64)
        .is_some_and(|known| known == states.len() as u64)
}

fn stable_source_keys(left: &[Value], right: &[Value]) -> bool {
    left.iter()
        .chain(right)
        .all(|item| truthy(item.get("source_key")))
}

fn address_key(asset: &str) -> (u8, std::net::IpAddr, String) {
    let parsed = asset
        .parse()
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    (
        if parsed.is_ipv4() { 0 } else { 1 },
        parsed,
        asset.to_string(),
    )
}

fn changed_nodes(
    left: &BTreeMap<String, String>,
    right: &BTreeMap<String, String>,
    same_scope: bool,
    complete: bool,
) -> Vec<Value> {
    let mut addresses = left
        .keys()
        .chain(right.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    if !same_scope || !complete {
        addresses = left
            .keys()
            .filter(|asset| right.contains_key(*asset))
            .cloned()
            .collect();
    }
    let mut nodes = addresses
        .into_iter()
        .filter(|asset| left.get(asset) != right.get(asset))
        .map(|asset| json!({"asset":asset, "before":left.get(&asset), "after":right.get(&asset)}))
        .collect::<Vec<_>>();
    nodes.sort_by_key(|row| address_key(row["asset"].as_str().unwrap_or("")));
    nodes
}

fn linked_oval(item: &Value, project: &str) -> Option<String> {
    let prefix = format!("/projects/{project}/network/node-reports?report_id=");
    let link = item["link"].as_str().unwrap_or("");
    let id = link.strip_prefix(&prefix)?;
    normalized_uuid(id)
}

fn oval_provenance(row: &postgres::Row) -> Value {
    let report: Value = row.get("report");
    let evaluation = &report["evaluation"];
    let captured_at = nonempty(&evaluation["facts_at"])
        .or_else(|| nonempty(&report["completed_at"]))
        .map(str::to_owned)
        .unwrap_or_else(|| row.get::<_, DateTime<Utc>>("created_at").to_rfc3339());
    json!({
        "id": row.get::<_, String>("id"), "sha256": row.get::<_, String>("input_sha256"),
        "captured_at": captured_at,
        "revisions": if evaluation["definitions_sha256"].as_str().is_some() { json!({"oval":evaluation["definitions_sha256"]}) } else { json!({}) },
    })
}

fn increment(counts: &mut Map<String, Value>, status: &str) {
    let current = counts.get(status).and_then(Value::as_u64).unwrap_or(0);
    counts.insert(status.to_string(), json!(current + 1));
}

fn comparable_oval(old: &postgres::Row, new: &postgres::Row, asset: &str) -> bool {
    let old_asset: String = old.get("asset");
    let new_asset: String = new.get("asset");
    let old_platform: String = old.get("platform");
    let new_platform: String = new.get("platform");
    if old_asset != asset || new_asset != asset || old_platform != new_platform {
        return false;
    }
    let host = |row: &postgres::Row| {
        let report: Value = row.get("report");
        report["host"]
            .as_str()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase()
    };
    let (first, second) = (host(old), host(new));
    first.is_empty() || second.is_empty() || first == second
}

fn validate_pair(older: &SavedRun, newer: &SavedRun) -> Result<(), AuthError> {
    if older.task_id != newer.task_id {
        return Err(invalid("Выберите запуски одного задания."));
    }
    if (older.created_at, &older.id) >= (newer.created_at, &newer.id) {
        return Err(invalid("Первый запуск должен быть сделан раньше второго."));
    }
    Ok(())
}

fn compare(
    database: &mut impl GenericClient,
    project: &str,
    older: &SavedRun,
    newer: &SavedRun,
) -> Result<Value, AuthError> {
    validate_pair(older, newer)?;
    let managed = older.result.get("managed_inventory").is_some()
        || newer.result.get("managed_inventory").is_some();
    if managed {
        if older.result.get("managed_inventory").is_none()
            || newer.result.get("managed_inventory").is_none()
        {
            return Err(invalid(
                "Выберите два запуска сетевой инвентаризации или два запуска с отчётами OVAL.",
            ));
        }
        return compare_managed(database, project, older, newer);
    }
    let baseline = scope_key(&older.payload)?;
    let same_scope = baseline.is_some() && baseline == scope_key(&newer.payload)?;
    let left_states = node_states(&older.result);
    let right_states = node_states(&newer.result);
    let complete = complete_node_states(&older.result, &left_states)
        && complete_node_states(&newer.result, &right_states);
    let nodes = changed_nodes(&left_states, &right_states, same_scope, complete);
    let left = older.result["outcomes"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let right = newer.result["outcomes"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let stable = stable_source_keys(&left, &right);
    let group = |items: &[Value]| {
        let mut grouped = BTreeMap::<(String, String), Vec<Value>>::new();
        for item in items {
            let source = if stable {
                &item["source_key"]
            } else {
                &item["source"]
            };
            grouped
                .entry((
                    item["asset"].as_str().unwrap_or("").to_string(),
                    source.as_str().unwrap_or("").to_string(),
                ))
                .or_default()
                .push(item.clone());
        }
        grouped
    };
    let (left, right) = (group(&left), group(&right));
    let keys = left
        .keys()
        .chain(right.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut counts = Map::new();
    let mut findings = Vec::new();
    let mut compared_hosts = BTreeSet::new();
    let mut skipped = 0usize;
    let mut paired = 0usize;
    let mut examined = 0usize;
    if same_scope {
        for key in keys {
            let older_items = left.get(&key).cloned().unwrap_or_default();
            let newer_items = right.get(&key).cloned().unwrap_or_default();
            if older_items.len() > 1 || newer_items.len() > 1 {
                skipped += 1;
                continue;
            }
            let old_id = older_items
                .first()
                .and_then(|item| linked_oval(item, project));
            let new_id = newer_items
                .first()
                .and_then(|item| linked_oval(item, project));
            let ids = [old_id.clone(), new_id.clone()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            if ids.is_empty() {
                skipped += 1;
                continue;
            }
            let rows = database.query(
                "SELECT id::text, asset, platform, input_sha256, created_at, report FROM oval_reports WHERE project_id = $1::text::uuid AND id = ANY($2::text[]::uuid[])",
                &[&project, &ids],
            )?;
            let reports = rows
                .into_iter()
                .filter(|row| row.get::<_, String>("asset") == key.0)
                .map(|row| (row.get::<_, String>("id"), row))
                .collect::<BTreeMap<_, _>>();
            let (old, new) = (
                old_id.as_ref().and_then(|id| reports.get(id)),
                new_id.as_ref().and_then(|id| reports.get(id)),
            );
            let size = [old, new]
                .into_iter()
                .flatten()
                .map(|row| {
                    row.get::<_, Value>("report")["results"]
                        .as_array()
                        .map_or(0, Vec::len)
                })
                .sum::<usize>();
            if examined + size > 300_000 {
                skipped += 1;
                continue;
            }
            examined += size;
            let (Some(old), Some(new)) = (old, new) else {
                skipped += 1;
                if let Some(existing) = old.or(new) {
                    let report = existing.get::<_, Value>("report");
                    for row in report["results"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|row| crate::oval::is_vulnerability(row) && row["result"] == "true")
                    {
                        increment(&mut counts, "inconclusive");
                        let mut finding = row.clone();
                        finding["asset"] = json!(key.0);
                        finding["method"] = json!("OVAL");
                        finding["status"] = json!("inconclusive");
                        finding["reason"] =
                            json!("Для одного из запусков нет проверенного снимка узла.");
                        finding["before_version"] = if old.is_some() {
                            row["version"].clone()
                        } else {
                            Value::Null
                        };
                        finding["after_version"] = if new.is_some() {
                            row["version"].clone()
                        } else {
                            Value::Null
                        };
                        finding["before_provenance"] = old.map_or(Value::Null, oval_provenance);
                        finding["after_provenance"] = new.map_or(Value::Null, oval_provenance);
                        findings.push(finding);
                    }
                }
                continue;
            };
            if !comparable_oval(old, new, &key.0) {
                skipped += 1;
                continue;
            }
            let (rows, node_counts) = crate::oval_compare::compare(
                &old.get::<_, Value>("report"),
                &new.get::<_, Value>("report"),
            );
            for (status, count) in node_counts {
                *counts.entry(status).or_insert_with(|| json!(0)) = json!(count);
            }
            paired += 1;
            compared_hosts.insert(key.0.clone());
            findings.extend(rows.into_iter().filter(|row| matches!(row["status"].as_str(), Some("introduced" | "resolved" | "inconclusive")))
                .map(|row| {
                    let reason = if row["reason"] == "catalogs" {
                        "Редакция каталога изменилась или её нельзя установить. Требуется повторная оценка.".to_string()
                    } else {
                        crate::reports::comparison_reasons()[row["reason"].as_str().unwrap_or("")].as_str().unwrap_or("Сохранённые проверки дали разные результаты при сопоставимых правилах.").to_string()
                    };
                    let mut finding = row.clone();
                    finding["asset"] = json!(key.0);
                    finding["method"] = json!("OVAL");
                    finding["reason"] = json!(reason);
                    finding["before_version"] = row["before"]["version"].clone();
                    finding["after_version"] = row["after"]["version"].clone();
                    finding["before_provenance"] = oval_provenance(old);
                    finding["after_provenance"] = oval_provenance(new);
                    finding
                }));
        }
    }
    findings.sort_by_key(|row| row["status"] == "inconclusive");
    let finding_count: u64 = ["introduced", "resolved", "inconclusive"]
        .into_iter()
        .map(|status| counts.get(status).and_then(Value::as_u64).unwrap_or(0))
        .sum();
    Ok(json!({
        "same_scope":same_scope, "complete":complete,
        "known":[older.result["known"], newer.result["known"]], "received":[older.result["received"], newer.result["received"]],
        "coverage_shared":left_states.keys().filter(|key| right_states.contains_key(*key)).count(),
        "node_count":nodes.len(), "nodes":nodes, "oval":counts, "findings":findings,
        "paired":paired, "compared_hosts":compared_hosts.len(), "skipped":skipped, "finding_count":finding_count,
    }))
}

fn snapshot_identity(snapshot: &Value) -> (String, String) {
    // Only missing legacy names may fall back to the stored column.
    let name = &snapshot["report"]["host"];
    let host = if name.is_null() || name.as_str() == Some("") {
        snapshot["hostname"].as_str()
    } else {
        name.as_str()
    };
    (
        host.unwrap_or("")
            .trim()
            .trim_end_matches('.')
            .to_lowercase(),
        snapshot["platform"].as_str().unwrap_or("").to_string(),
    )
}

fn same_snapshot(before: Option<&Value>, after: Option<&Value>) -> bool {
    fn source(snapshot: &Value) -> Option<String> {
        let id = if snapshot["origin_snapshot_id"].is_null() {
            &snapshot["id"]
        } else {
            &snapshot["origin_snapshot_id"]
        };
        normalized_uuid(id.as_str()?)
    }
    matches!(
        (before.and_then(source), after.and_then(source)),
        (Some(first), Some(second)) if first == second
    )
}

fn catalog_fingerprint(report: &Value) -> BTreeMap<String, String> {
    report["audit"]["catalogs"]
        .as_object()
        .into_iter()
        .flat_map(|rows| rows.iter())
        .map(|(name, row)| {
            (
                name.clone(),
                nonempty(&row["content_sha256"])
                    .or_else(|| nonempty(&row["id"]))
                    .unwrap_or("")
                    .to_string(),
            )
        })
        .collect()
}

// Label the source in exports without changing its original comparison timestamp.
fn source_time_kind(snapshot: &Value) -> &'static str {
    if snapshot["platform"] != "windows" {
        return "recorded";
    }
    let report = &snapshot["report"];
    let stamp = &report["facts_captured_at"];
    if (stamp.is_null() || stamp == "") && report.get("facts_time_source").is_none() {
        return "recorded";
    }
    if stamp
        .as_str()
        .and_then(crate::snapshot_storage::capture_instant)
        .is_none()
    {
        return "unverified";
    }
    if report["facts_time_source"] == "received" {
        "received"
    } else if observation_stamp(report).is_some() {
        "observed"
    } else {
        "unverified"
    }
}

fn provenance(snapshot: Option<&Value>) -> Value {
    let Some(snapshot) = snapshot else {
        return Value::Null;
    };
    let report = &snapshot["report"];
    let oval = &report["linux_oval"];
    let fallback = &report["linux_cpe"];
    json!({
        "id": snapshot["id"], "sha256": snapshot["sha256"],
        "time_kind": source_time_kind(snapshot),
        "captured_at": nonempty(&report["facts_captured_at"]).or_else(|| nonempty(&snapshot["captured_at"])),
        "origin_id": snapshot["origin_snapshot_id"],
        "revisions": if snapshot["platform"] == "windows" {
            serde_json::to_value(catalog_fingerprint(report)).unwrap()
        } else {
            json!({"oval":oval["evaluation"]["definitions_sha256"], "nvd-cve":fallback["revision"]})
        },
    })
}

fn windows_records(
    snapshot: Option<&Value>,
) -> BTreeMap<(String, String, String, String), Vec<(Value, String, Option<String>)>> {
    let mut grouped = BTreeMap::new();
    let Some(snapshot) = snapshot else {
        return grouped;
    };
    let audit = &snapshot["report"]["audit"];
    let positives = ["vulnerability_matches", "bdu_only"]
        .into_iter()
        .flat_map(|key| audit[key].as_array().into_iter().flatten())
        .map(|finding| (finding, finding["applicability"].clone()));
    for (finding, opinion) in positives.chain(
        audit["applicability_review"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|finding| (finding, finding.clone())),
    ) {
        let Some(id) = nonempty(&finding["id"]) else {
            continue;
        };
        let scope = finding["scope"].as_str().unwrap_or("");
        let vendor =
            nonempty(&finding["vendor"]).unwrap_or(if scope == "os" { "microsoft" } else { "" });
        let key = (
            id.to_string(),
            crate::windows_catalog::publisher(vendor),
            crate::windows_catalog::product_key(finding["product"].as_str().unwrap_or("")),
            scope.to_string(),
        );
        let status = opinion["status"].as_str().unwrap_or("probable").to_string();
        let reason = opinion["reason"].as_str().map(str::to_string);
        grouped
            .entry(key)
            .or_insert_with(Vec::new)
            .push((finding.clone(), status, reason));
    }
    grouped
}

fn finding_state(rows: &[(Value, String, Option<String>)]) -> &'static str {
    let states = rows
        .iter()
        .map(|(_, status, _)| status.as_str())
        .collect::<BTreeSet<_>>();
    if states.contains("confirmed") {
        "confirmed"
    } else if states == BTreeSet::from(["not_applicable"]) {
        "not_applicable"
    } else {
        "unknown"
    }
}

fn versions(rows: &[(Value, String, Option<String>)]) -> String {
    rows.iter()
        .filter_map(|(finding, _, _)| finding["version"].as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ")
}

fn uncertainty(
    before: Option<&Value>,
    after: Option<&Value>,
    before_provenance: &Value,
    after_provenance: &Value,
    same_scope: bool,
) -> Option<&'static str> {
    if before.is_none() || after.is_none() {
        Some("unavailable")
    } else {
        let (first, second) = (
            snapshot_identity(before.unwrap()),
            snapshot_identity(after.unwrap()),
        );
        if first != second || first.0.is_empty() {
            Some("identity")
        } else if !same_scope {
            Some("scope")
        } else if before_provenance["revisions"]
            .as_object()
            .is_none_or(|rows| {
                rows.is_empty()
                    || rows
                        .values()
                        .any(|value| value.as_str().unwrap_or("").is_empty())
            })
            || before_provenance["revisions"] != after_provenance["revisions"]
        {
            Some("catalogs")
        } else {
            None
        }
    }
}

fn windows_changes(before: Option<&Value>, after: Option<&Value>, same_scope: bool) -> Vec<Value> {
    let left = windows_records(before);
    let right = windows_records(after);
    let before_provenance = provenance(before);
    let after_provenance = provenance(after);
    let first_time = before_provenance["captured_at"]
        .as_str()
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok());
    let second_time = after_provenance["captured_at"]
        .as_str()
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok());
    let reversed =
        matches!((first_time, second_time), (Some(first), Some(second)) if second < first);
    let shared = same_snapshot(before, after);
    let uncertainty = uncertainty(
        before,
        after,
        &before_provenance,
        &after_provenance,
        same_scope,
    );
    let keys = left
        .keys()
        .chain(right.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut changes = Vec::new();
    for key in keys {
        let older = left.get(&key).cloned().unwrap_or_default();
        let newer = right.get(&key).cloned().unwrap_or_default();
        let first = finding_state(&older);
        let second = finding_state(&newer);
        let states = older
            .iter()
            .chain(&newer)
            .map(|(_, status, _)| status.as_str())
            .collect::<BTreeSet<_>>();
        if !states
            .intersection(&BTreeSet::from(["confirmed", "probable", "insufficient"]))
            .next()
            .is_some()
        {
            continue;
        }
        let mut verdict = "inconclusive";
        let mut reason = match uncertainty {
            Some("unavailable") => "Для одного из запусков нет проверенного снимка узла.",
            Some("identity") => {
                "Имя узла или платформа изменились. Требуется подтвердить, что это тот же узел."
            }
            Some("scope") => "Область или параметры сетевой инвентаризации изменились.",
            Some("catalogs") => {
                "Редакция каталога изменилась или её нельзя установить. Требуется повторная оценка."
            }
            _ => "Для одной из оценок не записано однозначное свидетельство применимости.",
        }
        .to_string();
        if uncertainty.is_none() {
            if (reversed || shared)
                && ((first == "confirmed" && second == "not_applicable")
                    || (first == "not_applicable" && second == "confirmed"))
            {
                verdict = "inconclusive";
                let key = if reversed {
                    "chronology"
                } else {
                    "same_snapshot"
                };
                reason = crate::reports::comparison_reasons()[key]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
            } else if (first, second) == ("not_applicable", "confirmed") {
                verdict = "introduced";
                reason =
                    "Сохранённые проверки дали разные результаты при сопоставимых правилах.".into();
            } else if (first, second) == ("confirmed", "not_applicable") {
                verdict = "resolved";
                reason = newer
                    .iter()
                    .find_map(|(_, _, note)| note.clone())
                    .unwrap_or_else(|| {
                        "Сохранённые проверки дали разные результаты при сопоставимых правилах."
                            .into()
                    });
            } else if first == "confirmed" && second == "confirmed" {
                verdict = "persistent";
                reason = "Применимость подтверждена в обоих снимках.".into();
            } else if before.is_some_and(|snapshot| snapshot["status"] == "partial")
                || after.is_some_and(|snapshot| snapshot["status"] == "partial")
            {
                reason =
                    "Сбор завершился частично. Для подтверждения требуется повторная проверка."
                        .into();
            } else if let Some(note) = newer
                .iter()
                .chain(&older)
                .find(|(_, status, note)| {
                    matches!(status.as_str(), "insufficient" | "probable") && note.is_some()
                })
                .and_then(|(_, _, note)| note.clone())
            {
                reason = note;
            }
        }
        let first = newer.first().or_else(|| older.first()).unwrap();
        let references = older
            .iter()
            .chain(&newer)
            .flat_map(|(finding, _, _)| {
                finding["bdu_ids"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
            })
            .chain(std::iter::once(key.0.as_str()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        changes.push(json!({
            "asset":before.or(after).unwrap()["asset"], "id":key.0, "title":first.0["product"].as_str(), "method":"БДУ / CVE",
            "references":references, "status":verdict, "reason":reason,
            "before_version":versions(&older), "after_version":versions(&newer),
            "before_provenance":before_provenance, "after_provenance":after_provenance,
        }));
    }
    changes
}

fn linux_changes(before: Option<&Value>, after: Option<&Value>, same_scope: bool) -> Vec<Value> {
    let before_provenance = provenance(before);
    let after_provenance = provenance(after);
    let old = before.map(|snapshot| &snapshot["report"]["linux_oval"]);
    let new = after.map(|snapshot| &snapshot["report"]["linux_oval"]);
    let reason = if before.is_none() || after.is_none() {
        Some("unavailable")
    } else if snapshot_identity(before.unwrap()) != snapshot_identity(after.unwrap())
        || snapshot_identity(before.unwrap()).0.is_empty()
    {
        Some("identity")
    } else if !same_scope {
        Some("scope")
    } else if before_provenance["revisions"]["oval"]
        .as_str()
        .unwrap_or("")
        .is_empty()
        || before_provenance["revisions"]["oval"] != after_provenance["revisions"]["oval"]
    {
        Some("catalogs")
    } else {
        None
    };
    let (rows, _) =
        crate::oval_compare::compare(old.unwrap_or(&Value::Null), new.unwrap_or(&Value::Null));
    let shared = same_snapshot(before, after);
    let mut changes = rows.into_iter().filter(|row| (row["before"]["result"] == "true") || (row["after"]["result"] == "true"))
        .map(|mut row| {
            if shared && matches!(row["status"].as_str(), Some("introduced" | "resolved")) {
                row["status"] = json!("inconclusive");
                row["reason"] = json!("same_snapshot");
            }
            let status = if reason.is_some() { "inconclusive" } else { row["status"].as_str().unwrap_or("inconclusive") };
            let reasons = crate::reports::comparison_reasons();
            let row_reason = match reason {
                Some("unavailable") => "Для одного из запусков нет проверенного снимка узла.",
                Some("identity") => "Имя узла или платформа изменились. Требуется подтвердить, что это тот же узел.",
                Some("scope") => "Область или параметры сетевой инвентаризации изменились.",
                Some("catalogs") => "Редакция каталога изменилась или её нельзя установить. Требуется повторная оценка.",
                _ => reasons[row["reason"].as_str().unwrap_or("")].as_str().unwrap_or("Сохранённые проверки дали разные результаты при сопоставимых правилах."),
            };
            let mut finding = row.clone();
            finding["asset"] = before.or(after).unwrap()["asset"].clone();
            finding["method"] = json!("OVAL");
            finding["status"] = json!(status);
            finding["reason"] = json!(row_reason);
            finding["before_version"] = row["before"]["version"].clone();
            finding["after_version"] = row["after"]["version"].clone();
            finding["before_provenance"] = before_provenance.clone();
            finding["after_provenance"] = after_provenance.clone();
            finding
        }).collect::<Vec<_>>();
    let left = before.map(|snapshot| &snapshot["report"]["linux_cpe"]);
    let right = after.map(|snapshot| &snapshot["report"]["linux_cpe"]);
    let older = left
        .into_iter()
        .flat_map(|report| report["findings"].as_array().into_iter().flatten())
        .filter_map(|row| row["id"].as_str())
        .collect::<BTreeSet<_>>();
    let newer = right
        .into_iter()
        .flat_map(|report| report["findings"].as_array().into_iter().flatten())
        .filter_map(|row| row["id"].as_str())
        .collect::<BTreeSet<_>>();
    for identifier in older.union(&newer) {
        let note = match reason {
            Some("unavailable") => "Для одного из запусков нет проверенного снимка узла.",
            Some("identity") => {
                "Имя узла или платформа изменились. Требуется подтвердить, что это тот же узел."
            }
            Some("scope") => "Область или параметры сетевой инвентаризации изменились.",
            _ => "Совпадение по CPE требует проверки фактов и рекомендаций поставщика.",
        };
        changes.push(json!({
            "asset":before.or(after).unwrap()["asset"], "id":identifier, "title":"Предварительное совпадение Linux",
            "method":"CPE", "references":[identifier], "status":"inconclusive",
            "reason":note,
            "before_version":if older.contains(identifier) { left.unwrap_or(&Value::Null)["cpe"].clone() } else { Value::Null },
            "after_version":if newer.contains(identifier) { right.unwrap_or(&Value::Null)["cpe"].clone() } else { Value::Null },
            "before_provenance":before_provenance, "after_provenance":after_provenance,
        }));
    }
    changes
}

fn inventory_states(result: &Value) -> BTreeMap<String, String> {
    let mut states = result["hosts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            Some((
                row["asset"].as_str()?.to_string(),
                "not_processed".to_string(),
            ))
        })
        .collect::<BTreeMap<_, _>>();
    for row in result["outcomes"].as_array().into_iter().flatten() {
        states.insert(
            row["asset"].as_str().unwrap_or("").to_string(),
            row["status"].as_str().unwrap_or("").to_string(),
        );
    }
    states
}

fn stored_windows_oval(snapshot: Option<&Value>) -> Option<&Value> {
    snapshot
        .filter(|s| s["platform"] == "windows")
        .and_then(|s| s["report"].get("windows_oval"))
        .filter(|v| v.is_object())
}

#[derive(Default)]
struct RecordedComparison {
    rows: Vec<Value>,
    incomplete: Vec<Value>,
    damaged: [usize; 2],
    quality: crate::oval_compare::AnswerQuality,
}

fn observation_stamp(report: &Value) -> Option<&str> {
    // Some imports store receipt time in the legacy capture field.
    match report.get("facts_time_source") {
        None => report["facts_captured_at"].as_str(),
        Some(marker) if matches!(marker.as_str(), Some("reported" | "agent")) => {
            report["facts_captured_at"].as_str()
        }
        _ => None,
    }
}

fn windows_oval_summary(
    asset: &str,
    before: Option<&Value>,
    after: Option<&Value>,
    same_scope: bool,
    quality: &mut crate::oval_compare::AnswerQuality,
) -> Vec<Value> {
    let first = stored_windows_oval(before);
    let second = stored_windows_oval(after);
    if first.is_none() && second.is_none() {
        return Vec::new();
    }
    let comparable = same_scope
        && before.zip(after).is_some_and(|(a, b)| {
            let id = snapshot_identity(a);
            !id.0.is_empty()
                && id == snapshot_identity(b)
                && first.is_some_and(|report| crate::oval_compare::host_matches(report, &id.0))
                && second.is_some_and(|report| crate::oval_compare::host_matches(report, &id.0))
        });
    let rows = crate::oval_compare::recorded_summary(
        asset,
        first.unwrap_or(&Value::Null),
        second.unwrap_or(&Value::Null),
        comparable,
        quality,
    );
    if comparable {
        quality.record_timing(
            same_snapshot(before, after),
            before.and_then(|s| observation_stamp(&s["report"])),
            after.and_then(|s| observation_stamp(&s["report"])),
            &rows,
        );
    }
    rows
}

#[allow(clippy::too_many_arguments)]
fn append_managed_pair(
    asset: &str,
    pair: &BTreeMap<String, Value>,
    older: &SavedRun,
    newer: &SavedRun,
    left: &BTreeMap<String, String>,
    right: &BTreeMap<String, String>,
    same_scope: bool,
    findings: &mut Vec<Value>,
    recorded: &mut RecordedComparison,
    compared_hosts: &mut BTreeSet<String>,
    skipped: &mut usize,
) {
    let (mut a, mut b) = (pair.get(&older.id).cloned(), pair.get(&newer.id).cloned());
    if let Some(snapshot) = a.as_mut() {
        snapshot["status"] = json!(left.get(asset));
    }
    if let Some(snapshot) = b.as_mut() {
        snapshot["status"] = json!(right.get(asset));
    }
    let comparable_scope = same_scope || same_snapshot(a.as_ref(), b.as_ref());
    recorded.rows.extend(windows_oval_summary(
        asset,
        a.as_ref(),
        b.as_ref(),
        comparable_scope,
        &mut recorded.quality,
    ));
    for (index, side, snapshot) in [(0, "before", a.as_ref()), (1, "after", b.as_ref())] {
        let Some(snapshot) = snapshot.filter(|row| row["platform"] == "windows") else {
            continue;
        };
        let report = &snapshot["report"];
        recorded.damaged[index] += usize::from(saved_sections::damaged_audit(report));
        if let Some(mut issue) = saved_sections::oval_issue(report) {
            issue["asset"] = json!(asset);
            issue["side"] = json!(side);
            recorded.incomplete.push(issue);
        }
    }
    if matches!((&a, &b), (Some(first), Some(second)) if first["platform"] == second["platform"]) {
        compared_hosts.insert(asset.to_string());
        if a.as_ref().unwrap()["platform"] == "windows" {
            findings.extend(windows_changes(a.as_ref(), b.as_ref(), comparable_scope));
        } else {
            findings.extend(linux_changes(a.as_ref(), b.as_ref(), comparable_scope));
        }
    } else {
        *skipped += 1;
        for (existing, missing_before) in [(a, false), (b, true)] {
            if let Some(existing) = existing {
                if existing["platform"] == "windows" {
                    findings.extend(if missing_before {
                        windows_changes(None, Some(&existing), same_scope)
                    } else {
                        windows_changes(Some(&existing), None, same_scope)
                    });
                } else {
                    findings.extend(if missing_before {
                        linux_changes(None, Some(&existing), same_scope)
                    } else {
                        linux_changes(Some(&existing), None, same_scope)
                    });
                }
            }
        }
    }
}

fn compare_managed(
    database: &mut impl GenericClient,
    project: &str,
    older: &SavedRun,
    newer: &SavedRun,
) -> Result<Value, AuthError> {
    let first = &older.result["managed_inventory"];
    let second = &newer.result["managed_inventory"];
    let left = inventory_states(first);
    let right = inventory_states(second);
    let baseline = scope_key(&older.payload)?;
    let same_scope = baseline.is_some() && baseline == scope_key(&newer.payload)?;
    let complete = [first, second]
        .into_iter()
        .all(|result| result["window_closed"] != true && result["checked"] == result["scheduled"]);
    let operation_ids = vec![older.id.clone(), newer.id.clone()];
    let parameters: [&(dyn postgres::types::ToSql + Sync); 2] = [&project, &operation_ids];
    let mut rows = database.query_raw(
        "SELECT id::text, project_id::text, operation_id::text, host(asset) AS asset, hostname, platform, captured_at, sha256,
                origin_snapshot_id::text, report FROM managed_inventory_snapshots
         WHERE project_id = $1::text::uuid AND operation_id = ANY($2::text[]::uuid[]) ORDER BY asset, operation_id",
        parameters,
    )?;
    let mut pair = BTreeMap::<String, Value>::new();
    let mut current_asset: Option<String> = None;
    let mut findings = Vec::new();
    let mut recorded = RecordedComparison::default();
    let mut compared_hosts = BTreeSet::new();
    let mut skipped = 0usize;
    while let Some(row) = rows.next()? {
        let asset: String = row.get("asset");
        if current_asset
            .as_deref()
            .is_some_and(|current| current != asset)
        {
            append_managed_pair(
                current_asset.as_deref().unwrap(),
                &pair,
                older,
                newer,
                &left,
                &right,
                same_scope,
                &mut findings,
                &mut recorded,
                &mut compared_hosts,
                &mut skipped,
            );
            pair.clear();
        }
        current_asset = Some(asset.clone());
        let operation: String = row.get("operation_id");
        let digest: String = row.get("sha256");
        let report = crate::snapshot_storage::open(
            &row.get("report"),
            project,
            &operation,
            &asset,
            &digest,
        )?;
        let snapshot = json!({
            "id":row.get::<_, String>("id"), "project_id":row.get::<_, String>("project_id"),
            "operation_id":operation, "asset":asset, "hostname":row.get::<_, String>("hostname"),
            "platform":row.get::<_, String>("platform"), "captured_at":row.get::<_, DateTime<Utc>>("captured_at"),
            "sha256":digest, "origin_snapshot_id":row.get::<_, Option<String>>("origin_snapshot_id"),
            "report":report,
        });
        pair.insert(operation, snapshot);
    }
    if let Some(asset) = current_asset {
        append_managed_pair(
            &asset,
            &pair,
            older,
            newer,
            &left,
            &right,
            same_scope,
            &mut findings,
            &mut recorded,
            &mut compared_hosts,
            &mut skipped,
        );
    }
    let order = ["introduced", "resolved", "inconclusive", "persistent"];
    findings.sort_by_key(|row| {
        (
            order
                .iter()
                .position(|status| Some(*status) == row["status"].as_str())
                .unwrap_or(order.len()),
            address_key(row["asset"].as_str().unwrap_or("")),
            row["id"].as_str().unwrap_or("").to_string(),
        )
    });
    let mut counts = Map::new();
    for row in &findings {
        increment(&mut counts, row["status"].as_str().unwrap_or(""));
    }
    findings.retain(|row| row["status"] != "persistent");
    let finding_count = findings.len();
    let nodes = changed_nodes(&left, &right, same_scope, complete);
    let mut delta = json!({
        "managed":true, "same_scope":same_scope, "complete":complete,
        "known":[first["discovered"], second["discovered"]], "received":[first["received"], second["received"]],
        "paired":compared_hosts.len(), "compared_hosts":compared_hosts.len(), "skipped":skipped,
        "windows_oval_comparison":recorded.rows,
        "coverage_shared":left.keys().filter(|key| right.contains_key(*key)).count(),
        "node_count":nodes.len(), "nodes":nodes, "oval":counts, "finding_count":finding_count, "findings":findings,
    });
    if !recorded.rows.is_empty() {
        delta["windows_oval_quality"] = recorded.quality.summary();
    }
    if !recorded.incomplete.is_empty() {
        delta["windows_oval_incomplete"] = Value::Array(recorded.incomplete);
    }
    if recorded.damaged != [0, 0] {
        delta["windows_audit_incomplete"] =
            json!({"before":recorded.damaged[0],"after":recorded.damaged[1]});
    }
    Ok(delta)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_compare_route_precedes_the_universal_action() {
        let source = include_str!("web_auth.rs");
        let compare = source
            .find("/projects/{project}/tasks/compare")
            .expect("compare route is missing");
        let action = source
            .find("/projects/{project}/tasks/{task}/{action}")
            .expect("task action is missing");
        assert!(
            compare < action,
            "compare is captured by the universal task action"
        );
    }

    #[test]
    fn task_compare_template_is_registered() {
        let source = include_str!("templates.rs");
        assert!(
            source.contains("\"task_compare.html\""),
            "task_compare.html is not registered"
        );
        assert!(
            source.contains("\"task_compare_export.html\""),
            "task_compare_export.html is not registered"
        );
    }

    #[test]
    fn empty_comparison_page_is_not_a_404() {
        let session = Session {
            id: "qa".into(),
            username: "qa".into(),
            must_change_password: false,
            server_admin: true,
            csrf: "qa".into(),
            mfa_state: "disabled".into(),
            administrator: true,
            session_seconds_left: 60.0,
        };
        let page = crate::templates::render(
            "task_compare.html",
            minijinja::Value::from_serialize(json!({
                "project":{"id":"qa-project", "name":"QA project"}, "user":session,
                "request":crate::views::request("/projects/qa-project/tasks"),
                "runs":[], "baseline":null, "current":null, "delta":null, "error":null,
                "coverage_labels":{}, "oval_labels":{},
            })),
        )
        .unwrap();
        assert!(page.contains("Для сравнения нужны два завершённых запуска одного задания."));
    }

    #[test]
    fn comparison_page_formats_saved_run_timestamps() {
        let session = Session {
            id: "qa".into(),
            username: "qa".into(),
            must_change_password: false,
            server_admin: true,
            csrf: "qa".into(),
            mfa_state: "disabled".into(),
            administrator: true,
            session_seconds_left: 60.0,
        };
        let created_at = chrono::DateTime::parse_from_rfc3339("2026-02-01T03:04:05.123456Z")
            .unwrap()
            .with_timezone(&Utc);
        let page = crate::templates::render(
            "task_compare.html",
            minijinja::Value::from_serialize(json!({
                "project":{"id":"qa-project", "name":"QA project"}, "user":session,
                "request":crate::views::request("/projects/qa-project/tasks/compare"),
                "runs":[{"id":"one", "name":"First", "created_at":created_at}, {"id":"two", "name":"Second", "created_at":created_at}],
                "baseline":null, "current":null, "delta":null, "error":null,
                "coverage_labels":{}, "oval_labels":{},
            })),
        ).unwrap();
        assert!(page.contains("01.02.2026 03:04:05 UTC"), "{page}");
        assert!(page.contains(">one · 01.02.2026") && page.contains(">two · 01.02.2026"));
        assert!(page.contains("UTC · First</option>") && page.contains("UTC · Second</option>"));
    }

    #[test]
    fn workspace_keeps_current_run_in_selection_and_exports() {
        let page = crate::templates::render(
            "task_compare.html",
            minijinja::Value::from_serialize(json!({
                "project":{"id":"p", "name":"Saved lab", "training":false}, "user":false,
                "request":crate::views::request("/projects/p/tasks/compare"),
                "runs":[{"id":"a","name":"First","created_at":"2026-02-01T00:00:00Z"},
                        {"id":"b","name":"Second","created_at":"2026-02-02T00:00:00Z"}],
                "baseline":"a", "current":"b", "error":null,
                "delta":{"same_scope":true,"complete":true,"known":[0,0],"received":[0,0],
                         "nodes":[],"node_count":0,"paired":0,"skipped":0,"findings":[]},
                "coverage_labels":{}, "oval_labels":{}
            })),
        )
        .unwrap();
        for id in ["a", "b"] {
            let chosen = format!(r#" selected>{id} · "#);
            assert_eq!(page.matches(&chosen).count(), 1, "selected run {id}");
        }
        for extension in ["html", "pdf"] {
            assert!(page.contains(&format!("?baseline=a&amp;current=b&amp;format={extension}")));
        }
        assert!(page.contains("workspace-rail-desktop"));
        assert!(page.contains("tasks\" aria-current=\"page\""));
    }

    fn run(id: &str, task_id: &str, offset: i64, managed: bool) -> SavedRun {
        SavedRun {
            id: id.into(),
            task_id: task_id.into(),
            created_at: Utc::now() + chrono::Duration::seconds(offset),
            name: "QA".into(),
            payload: json!({"mode":"inventory", "scope":"192.0.2.0/24"}),
            result: if managed {
                json!({"managed_inventory":{}})
            } else {
                json!({"known":0})
            },
        }
    }

    #[test]
    fn pair_validation_rejects_different_tasks_and_reversed_runs() {
        let older = run("1", "task-a", 0, false);
        let newer = run("2", "task-b", 1, false);
        assert!(
            matches!(validate_pair(&older, &newer), Err(AuthError::InvalidInput(message)) if message == "Выберите запуски одного задания.")
        );
        let newer = run("2", "task-a", 1, false);
        assert!(validate_pair(&older, &newer).is_ok());
        assert!(
            matches!(validate_pair(&newer, &older), Err(AuthError::InvalidInput(message)) if message == "Первый запуск должен быть сделан раньше второго.")
        );
    }

    #[test]
    fn normal_node_delta_distinguishes_added_removed_and_changed_nodes() {
        let before = BTreeMap::from([
            ("192.0.2.1".into(), "ready".into()),
            ("192.0.2.2".into(), "denied".into()),
        ]);
        let after = BTreeMap::from([
            ("192.0.2.2".into(), "ready".into()),
            ("192.0.2.3".into(), "ready".into()),
        ]);
        assert_eq!(
            changed_nodes(&before, &after, true, true),
            vec![
                json!({"asset":"192.0.2.1", "before":"ready", "after":null}),
                json!({"asset":"192.0.2.2", "before":"denied", "after":"ready"}),
                json!({"asset":"192.0.2.3", "before":null, "after":"ready"}),
            ]
        );
        assert_eq!(
            changed_nodes(&before, &after, false, false),
            vec![json!({"asset":"192.0.2.2", "before":"denied", "after":"ready"}),]
        );
        let before = BTreeMap::from([("192.0.2.2".into(), "ready".into())]);
        let after = BTreeMap::from([("192.0.2.10".into(), "ready".into())]);
        let nodes = changed_nodes(&before, &after, true, true);
        assert_eq!(nodes[0]["asset"], "192.0.2.2");
        assert_eq!(nodes[1]["asset"], "192.0.2.10");
    }

    #[test]
    fn uuid_lookup_normalizes_uppercase_and_rejects_invalid_values() {
        let identifier = "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA";
        let mut query = CompareQuery {
            baseline: Some(identifier.into()),
            current: Some("broken".into()),
            ..Default::default()
        };
        assert!(normalize_query_ids(&mut query).is_err());
        query.current = Some(identifier.into());
        normalize_query_ids(&mut query).unwrap();
        assert_eq!(
            query.baseline.as_deref(),
            Some("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
        );
        assert_eq!(
            query.current.as_deref(),
            Some("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
        );
    }

    #[test]
    fn legacy_missing_known_and_empty_source_keys_are_not_complete_or_stable() {
        assert!(!complete_node_states(&json!({}), &BTreeMap::new()));
        assert!(!complete_node_states(
            &json!({"known":null}),
            &BTreeMap::new()
        ));
        assert!(complete_node_states(&json!({"known":0}), &BTreeMap::new()));
        assert!(!stable_source_keys(&[json!({"source_key":null})], &[]));
        assert!(!stable_source_keys(&[json!({"source_key":""})], &[]));
        assert!(stable_source_keys(&[json!({"source_key":"agent"})], &[]));
    }

    #[test]
    fn scope_key_normalizes_equivalent_ranges() {
        let first = json!({"mode":"managed_inventory", "platform":"windows", "scope":"192.0.2.0/24", "inventory_group":"fixed"});
        let second = json!({"mode":"managed_inventory", "platform":"windows", "scope":"192.0.2.0-192.0.2.255", "inventory_group":"fixed"});
        assert_eq!(scope_key(&first).unwrap(), scope_key(&second).unwrap());
        assert_eq!(scope_key(&first).unwrap(), scope_key(&json!({"mode":"managed_inventory", "platform":"windows", "scope":"192.0.2.0–192.0.2.255", "inventory_group":"fixed"})).unwrap());
        assert_ne!(
            scope_key(&first).unwrap(),
            scope_key(&json!({"mode":"inventory", "platform":"windows", "scope":"192.0.2.0/24"}))
                .unwrap()
        );
    }

    #[test]
    fn invalid_scope_is_an_error_and_empty_mode_has_no_scope_key() {
        assert!(scope_key(&json!({"mode":"inventory", "scope":"not-a-network"})).is_err());
        assert!(scope_key(&json!({"mode":"inventory", "scope":"192.0.2.1/24"})).is_err());
        assert_eq!(
            scope_key(&json!({"mode":"", "scope":"192.0.2.0/24"})).unwrap(),
            None
        );
        assert_eq!(
            scope_key(&json!({"mode":null, "scope":"192.0.2.0/24"})).unwrap(),
            None
        );
        assert_eq!(
            scope_key(&json!({"mode":"inventory", "scope":null})).unwrap(),
            None
        );
    }

    #[test]
    fn managed_snapshot_rows_are_streamed_by_asset() {
        let source = include_str!("task_compare.rs");
        let function = source
            .split("fn compare_managed(")
            .nth(1)
            .unwrap()
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        assert!(function.contains("query_raw("));
        assert!(!function.contains("database.query("));
        assert!(function.contains("append_managed_pair("));
    }

    fn snapshot(id: &str, finding: Value) -> Value {
        json!({
            "id":id, "platform":"windows", "asset":"192.0.2.50", "sha256":id.repeat(8),
            "captured_at":"2026-11-30T12:00:00Z", "origin_snapshot_id":null,
            "report":{"host":"system.test", "audit":{
                "catalogs":{"cve":{"content_sha256":"1".repeat(64)}},
                "vulnerability_matches":if id == "1" { vec![finding.clone()] } else { Vec::new() },
                "applicability_review":if id == "2" { vec![finding] } else { Vec::new() },
            }},
        })
    }

    fn recorded_snapshot(answer: &str) -> Value {
        let mut snap = snapshot("fixture", Value::Null);
        snap["report"]["windows_oval"] = json!({
            "evaluation":{"mode":"windows-recorded", "parts":[
                {"profile":"alpha","rules_sha256":"a".repeat(64)},
                {"profile":"beta","rules_sha256":"b".repeat(64)}]},
            "results":[{"id":"oval:fixture:def:1","source_profile":"alpha","instance":"1",
                "version":"1","source_instance":"1","result":answer,"title":"private title"},
                {"id":"oval:fixture:def:1","source_profile":"beta","instance":"2",
                "version":"1","source_instance":"1","result":"unknown"}],
            "policy_results":[{"id":"oval:fixture:def:2","source_profile":"alpha","class":"patch",
                "instance":"1","source_instance":"1","version":"1","result":"error"}],
        });
        snap
    }

    #[test]
    fn malformed_links_do_not_hide_the_other_links_in_a_saved_finding() {
        let first = snapshot(
            "1",
            json!({
                "id":"example-record","product":"example","bdu_ids":["example-reference",{"private":1}],
                "version":{"private":2},"applicability":{"status":"confirmed"}
            }),
        );
        assert!(saved_sections::damaged_audit(&first["report"]));
        let rows = windows_changes(Some(&first), None, true);
        assert_eq!(
            rows[0]["references"],
            json!(["example-record", "example-reference"])
        );
        assert!(!rows[0].to_string().contains("private"));
    }

    #[test]
    fn saved_source_times_distinguish_receipt_from_observation() {
        let mut snap = recorded_snapshot("true");
        snap["report"]["facts_captured_at"] = json!("2026-12-01T09:00:00Z");
        for (marker, kind) in [
            ("received", "received"),
            ("agent", "observed"),
            ("other", "unverified"),
            ("reported", "observed"),
        ] {
            snap["report"]["facts_time_source"] = json!(marker);
            assert_eq!(provenance(Some(&snap))["time_kind"], kind);
        }
        snap["report"]["facts_captured_at"] = json!("private-value");
        let source = provenance(Some(&snap));
        assert_eq!(source["captured_at"], "private-value");
        assert_eq!(source["time_kind"], "unverified");
    }

    #[test]
    fn receipt_time_in_the_legacy_capture_field_is_not_an_observation() {
        let mut a = recorded_snapshot("true");
        let mut b = recorded_snapshot("false");
        a["report"]["facts_captured_at"] = json!("2026-12-01T09:00:00Z");
        b["report"]["facts_captured_at"] = json!("2026-12-02T09:00:00Z");
        let summary = |a: &Value, b: &Value| {
            let mut quality = crate::oval_compare::AnswerQuality::default();
            windows_oval_summary("sample", Some(a), Some(b), true, &mut quality);
            quality.summary()
        };
        for marker in [
            json!("received"),
            json!("unknown"),
            json!("other"),
            json!(""),
            Value::Null,
            json!({"private":1}),
            json!(["agent"]),
        ] {
            for i in [0, 1] {
                let mut pair = [a.clone(), b.clone()];
                pair[i]["report"]["facts_time_source"] = marker.clone();
                let q = summary(&pair[0], &pair[1]);
                assert_eq!(q["timing"][0]["code"], "undated");
                assert_eq!(q["matched"], 3);
                assert_eq!(q["changed"], 1);
                assert!(!q.to_string().contains("private"));
            }
        }
        a["report"]["facts_time_source"] = json!("reported");
        b["report"]["facts_time_source"] = json!("agent");
        assert_eq!(summary(&a, &b)["timing"][0]["code"], "forward");
    }

    #[test]
    fn saved_pairs_show_the_order_of_observations_without_using_receipt_dates() {
        let mut a = recorded_snapshot("true");
        a["id"] = json!("8919cb7f-38f0-4446-87dc-4ffd78762a0b");
        a["report"]["facts_captured_at"] = json!("2026-12-01T02:00:00.000000001Z");
        let mut all = crate::oval_compare::AnswerQuality::default();
        for (code, stamp) in [
            ("forward", json!("20261201T050000,0000000020+0300")),
            ("same_time", json!("2026-12-01T03:00:00.000000001+01:00")),
            ("reversed", json!("2026-12-01T02:00:00Z")),
            ("undated", json!("2026-12-01T02:00:00.0000000011Z")),
            ("undated", json!("2026-12-01T02:00:00")),
            ("undated", Value::Null),
            ("undated", json!({"name":"private"})),
            ("same_source", json!("2026-12-03T02:00:00Z")),
        ] {
            let mut b = recorded_snapshot("false");
            b["report"]["facts_captured_at"] = stamp;
            if code == "same_source" {
                b["origin_snapshot_id"] = json!("8919CB7F-38F0-4446-87DC-4FFD78762A0B");
            }
            let mut one = crate::oval_compare::AnswerQuality::default();
            windows_oval_summary("sample", Some(&a), Some(&b), true, &mut one);
            let row = &one.summary()["timing"][0];
            assert_eq!(row["code"], code);
            assert_eq!(row["matched"], 3);
            assert_eq!(row["changed"], 1);
            windows_oval_summary("sample", Some(&a), Some(&b), true, &mut all);
        }
        windows_oval_summary("sample", Some(&a), None, true, &mut all);
        let q = all.summary();
        assert_eq!(q["matched"], 24);
        assert_eq!(q["changed"], 8);
        assert_eq!(q["excluded"][0]["before"], 3);
        let timing = q["timing"].as_array().unwrap();
        assert_eq!(timing.len(), 5);
        for key in ["matched", "changed"] {
            let count: u64 = timing.iter().map(|r| r[key].as_u64().unwrap()).sum();
            assert_eq!(count, q[key]);
        }
        for private in ["8919cb7f", "private", "system.test", "2026-12"] {
            assert!(!q.to_string().contains(private));
        }
    }

    #[test]
    fn saved_parent_name_rejects_non_text_and_matches_the_embedded_normalization() {
        let mut first = recorded_snapshot("true");
        first["report"]["host"] = json!("  СТЕНД.example. ");
        first["report"]["windows_oval"]["host"] = json!("стенд.example");
        let mut second = recorded_snapshot("false");
        second["hostname"] = json!("стенд.example");
        for name in [json!("СТЕНД.EXAMPLE."), json!(""), Value::Null] {
            second["report"]["host"] = name;
            let mut quality = crate::oval_compare::AnswerQuality::default();
            windows_oval_summary("fixture", Some(&first), Some(&second), true, &mut quality);
            assert_eq!(quality.summary()["matched"], 3);
        }
        first["report"]["host"] = json!("стенд.example");
        for invalid in [
            json!(17),
            json!(true),
            json!(false),
            json!([]),
            json!(["private"]),
            json!({}),
            json!({"name":"private"}),
            json!("  "),
            json!("..."),
        ] {
            second["report"]["host"] = invalid;
            let mut quality = crate::oval_compare::AnswerQuality::default();
            windows_oval_summary("fixture", Some(&first), Some(&second), true, &mut quality);
            let q = quality.summary();
            assert_eq!(q["matched"], 0);
            assert_eq!(q["excluded"][0]["code"], "context");
            assert_eq!(q["excluded"][0]["before"], 3);
            assert_eq!(q["excluded"][0]["after"], 3);
            assert!(!q.to_string().contains("private"));
        }
    }

    #[test]
    fn recorded_windows_summary_checks_inner_names_against_each_parent() {
        let mut a = recorded_snapshot("true");
        let mut b = recorded_snapshot("false");
        for (left, right) in [
            (json!("SYSTEM.test."), json!("other")),
            (json!("other"), json!("other")),
            (Value::Null, json!("system.test")),
            (json!(""), json!("system.test")),
            (json!(123), json!("system.test")),
        ] {
            a["report"]["windows_oval"]["host"] = left;
            b["report"]["windows_oval"]["host"] = right;
            for row in
                windows_oval_summary("fixture", Some(&a), Some(&b), true, &mut Default::default())
            {
                assert_eq!(row["matched"], 0);
                assert_eq!(row["opposite"], 0);
                assert_eq!(row["unpaired_before"], row["before"]);
                assert_eq!(row["unpaired_after"], row["after"]);
            }
        }
        a["report"]["windows_oval"]["host"] = json!("SYSTEM.TEST.");
        assert_eq!(
            windows_oval_summary("fixture", Some(&a), Some(&b), true, &mut Default::default())[0]["opposite"],
            1
        );
    }

    #[test]
    fn recorded_windows_summary_has_no_effect_on_vulnerability_counts() {
        let asset = "192.0.2.50";
        let a = recorded_snapshot("true");
        let mut b = recorded_snapshot("false");
        b["report"]["host"] = json!("SYSTEM.test.");
        let report = &mut b["report"]["windows_oval"];
        report["results"][0]["instance"] = json!("2");
        report["results"][1]["instance"] = json!("1");
        report["policy_results"][0]["result"] = json!("true");
        let expected = vec![
            json!({"asset":asset, "profile":"alpha", "before":2,"after":2, "matched":2,
                   "changed":2,"opposite":1, "unresolved":1, "unpaired_before":0, "unpaired_after":0}),
            json!({"asset":asset, "profile":"beta","before":1,"after":1, "matched":1,
                   "changed":0,"opposite":0, "unresolved":1, "unpaired_before":0, "unpaired_after":0}),
        ];
        let run = |id: &str| SavedRun {
            id: id.into(),
            task_id: "task".into(),
            name: String::new(),
            created_at: Utc::now(),
            payload: json!({}),
            result: json!({}),
        };
        let pair = BTreeMap::from([("a".into(), a), ("b".into(), b)]);
        let (mut findings, mut answers, mut compared, mut skipped) = (
            Vec::new(),
            RecordedComparison::default(),
            BTreeSet::new(),
            0,
        );
        append_managed_pair(
            asset,
            &pair,
            &run("a"),
            &run("b"),
            &BTreeMap::new(),
            &BTreeMap::new(),
            true,
            &mut findings,
            &mut answers,
            &mut compared,
            &mut skipped,
        );
        assert_eq!(answers.rows, expected);
        assert!(answers.incomplete.is_empty());
        assert_eq!(answers.quality.summary()["opposite"], 1);
        assert_eq!((compared.len(), skipped, findings.len()), (1, 0, 0));
    }

    #[test]
    fn recorded_windows_incomplete_counts_once_per_side_across_profiles() {
        let run = |id: &str| SavedRun {
            id: id.into(),
            task_id: "task".into(),
            name: String::new(),
            created_at: Utc::now(),
            payload: json!({}),
            result: json!({}),
        };
        let asset = "192.0.2.50";
        let snapshot = |results: Value| {
            json!({"asset":asset, "platform":"windows", "report":{"host":"sample",
                "windows_oval":{"results":results,"total":3}}})
        };
        let item = |profile: &str| {
            json!({"id":"oval:fixture:def:2","class":"inventory","result":"unknown",
                "source_profile":profile,"version":"1","instance":"1","source_instance":"1"})
        };
        let pair = BTreeMap::from([
            ("a".into(), snapshot(json!([]))),
            ("b".into(), snapshot(json!([item("one"), item("two")]))),
        ]);
        let mut answers = RecordedComparison::default();
        append_managed_pair(
            asset,
            &pair,
            &run("a"),
            &run("b"),
            &BTreeMap::new(),
            &BTreeMap::new(),
            true,
            &mut Vec::new(),
            &mut answers,
            &mut BTreeSet::new(),
            &mut 0,
        );
        assert_eq!(answers.rows.len(), 2);
        assert!(
            answers
                .rows
                .iter()
                .all(|r| r["before"] == 0 && r["after"] == 1 && r["matched"] == 0)
        );
        assert_eq!(
            answers.incomplete,
            vec![
                json!({"asset":asset,"side":"before","declared":3,"observed":0,"invalid_rows":false}),
                json!({"asset":asset,"side":"after","declared":3,"observed":2,"invalid_rows":false}),
            ]
        );
    }

    #[test]
    fn recorded_windows_summary_keeps_inconsistent_or_incomplete_rows_unpaired() {
        let a = recorded_snapshot("true");
        let summary = |b: &Value| {
            windows_oval_summary("sample", Some(&a), Some(b), true, &mut Default::default())
        };
        for (field, value) in [
            ("version", json!("2")),
            ("version", json!(1)),
            ("class", json!("inventory")),
            ("source_instance", json!("2")),
            ("source_instance", json!(0)),
            ("source_profile", Value::Null),
            ("result", json!(true)),
            ("id", json!("?")),
        ] {
            let mut b = a.clone();
            b["report"]["windows_oval"]["results"][0][field] = value;
            let rows = summary(&b);
            assert_eq!(
                rows.iter()
                    .map(|r| r["matched"].as_u64().unwrap())
                    .sum::<u64>(),
                2,
                "{field}"
            );
        }
        let mut b = a.clone();
        let report = &mut b["report"]["windows_oval"];
        let mut duplicate = report["results"][0].clone();
        duplicate["class"] = json!("patch");
        report["policy_results"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        let rows = summary(&b);
        assert_eq!(rows[0]["matched"], 1);
        assert_eq!(rows[0]["unpaired_before"], 1);
        assert_eq!(rows[0]["unpaired_after"], 2);
        for value in [json!(2), json!("3"), json!(false), Value::Null] {
            let mut b = a.clone();
            b["report"]["windows_oval"]["total"] = value;
            assert!(summary(&b).iter().all(|r| r["matched"] == 0));
        }
        let mut b = a.clone();
        b["report"]["host"] = json!("other");
        assert!(summary(&b).iter().all(|r| r["matched"] == 0));
        assert!(
            windows_oval_summary("sample", Some(&a), Some(&a), false, &mut Default::default())
                .iter()
                .all(|r| r["matched"] == 0)
        );
        assert_eq!(
            windows_oval_summary("sample", None, Some(&a), true, &mut Default::default())[0]["unpaired_after"],
            2
        );
        assert!(
            windows_oval_summary("sample", None, None, true, &mut Default::default()).is_empty()
        );
    }

    #[test]
    fn recorded_windows_summary_verifies_catalogs_independently() {
        let mut a = recorded_snapshot("true");
        let part = &mut a["report"]["windows_oval"]["evaluation"]["parts"][0];
        part["results_sha256"] = json!("c".repeat(64));
        let mut b = a.clone();
        b["report"]["windows_oval"]["results"][0]["result"] = json!("false");
        let summary = |b: &Value| {
            windows_oval_summary("sample", Some(&a), Some(b), true, &mut Default::default())
        };
        let rows = summary(&b);
        assert_eq!(rows[0]["matched"], 1);
        assert_eq!(rows[0]["opposite"], 0);
        assert_eq!(rows[1]["matched"], 1);
        b["report"]["windows_oval"]["evaluation"]["parts"][0]["rules_sha256"] =
            json!("d".repeat(64));
        let rows = summary(&b);
        assert_eq!(rows[0]["matched"], 0);
        assert_eq!(rows[1]["matched"], 1);
    }

    #[test]
    fn reassessment_changes_require_an_independent_snapshot() {
        let root = "00000000-0000-0000-0000-00000000000a";
        for platform in ["windows", "linux"] {
            let make = |id: &str, origin: Option<&str>, positive: bool| {
                let mut value = snapshot(
                    if positive { "1" } else { "2" },
                    json!({"id":"fixture", "product":"Example", "vendor":"Example",
                        "scope":"application", "applicability":{"status":"confirmed"},
                        "status":"not_applicable"}),
                );
                value["id"] = json!(id);
                value["platform"] = json!(platform);
                value["origin_snapshot_id"] = json!(origin);
                if platform == "linux" {
                    value["report"]["linux_oval"] = json!({
                        "evaluation":{"definitions_sha256":"c".repeat(64)},
                        "results":[{"id":"fixture", "version":"1", "instance":"1",
                            "result": if positive { "true" } else { "false" }, "references":[]}]
                    });
                }
                value
            };
            let changes = |a: &Value, b: &Value, scope: bool| {
                if platform == "windows" {
                    windows_changes(Some(a), Some(b), scope)
                } else {
                    linux_changes(Some(a), Some(b), scope)
                }
            };
            let original = make(root, None, true);
            let mut second = make("00000000-0000-0000-0000-00000000000b", None, false);
            assert_eq!(changes(&original, &second, true)[0]["status"], "resolved");
            assert_eq!(changes(&second, &original, true)[0]["status"], "introduced");
            second["origin_snapshot_id"] = json!(root.to_ascii_uppercase());
            let third = make("00000000-0000-0000-0000-00000000000c", Some(root), true);
            for (a, b) in [
                (&original, &second),
                (&second, &original),
                (&second, &third),
            ] {
                let rows = changes(a, b, true);
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0]["status"], "inconclusive");
                assert_eq!(
                    rows[0]["reason"],
                    crate::reports::comparison_reasons()["same_snapshot"]
                );
            }
            assert_eq!(changes(&original, &third, true)[0]["status"], "persistent");
            assert_eq!(
                changes(&original, &second, false)[0]["reason"],
                "Область или параметры сетевой инвентаризации изменились."
            );
            if platform == "windows" {
                second["report"]["audit"]["catalogs"] = json!({});
            } else {
                second["report"]["linux_oval"]["evaluation"] = json!({});
            }
            assert_eq!(
                changes(&original, &second, true)[0]["reason"],
                "Редакция каталога изменилась или её нельзя установить. Требуется повторная оценка."
            );
        }
    }

    fn resolved_delta() -> Value {
        let finding = json!({"id":"CVE-2099-0050", "product":"Эталон", "vendor":"Example", "scope":"application",
            "version":"1.1", "severity":"high", "applicability":{"status":"confirmed"}});
        let before = snapshot("1", finding.clone());
        let mut current_finding = finding;
        current_finding["version"] = json!("1.2");
        current_finding["status"] = json!("not_applicable");
        current_finding["reason"] = json!("Записана исправленная версия");
        let after = snapshot("2", current_finding);
        let findings = windows_changes(Some(&before), Some(&after), true);
        let finding = findings.into_iter().next().unwrap();
        json!({
            "managed":true, "same_scope":true, "complete":true,
            "known":[1, 1], "received":[1, 1], "paired":1, "compared_hosts":1, "skipped":0,
            "node_count":0, "nodes":[], "oval":{"resolved":1}, "finding_count":1, "findings":[finding],
        })
    }

    #[test]
    fn managed_delta_preserves_resolution_reason_and_provenance() {
        let delta = resolved_delta();
        assert_eq!(delta["findings"][0]["status"], "resolved");
        assert_eq!(
            delta["findings"][0]["reason"],
            "Записана исправленная версия"
        );
        assert_eq!(delta["findings"][0]["before_version"], "1.1");
        assert_eq!(delta["findings"][0]["after_version"], "1.2");
        assert_eq!(delta["findings"][0]["before_provenance"]["id"], "1");
        assert_eq!(delta["findings"][0]["after_provenance"]["id"], "2");
        assert_eq!(
            delta["findings"][0]["before_provenance"]["sha256"],
            "1".repeat(8)
        );
    }

    #[test]
    fn reversed_snapshot_time_makes_introduced_windows_findings_inconclusive() {
        let finding = json!({"id":"CVE-2099-0051", "product":"Эталон", "vendor":"Example", "scope":"application",
            "version":"1.1", "applicability":{"status":"confirmed"}});
        let mut before = snapshot("1", finding.clone());
        before["report"]["audit"]["vulnerability_matches"] = json!([]);
        before["report"]["audit"]["applicability_review"] = json!([{
            "id":"CVE-2099-0051", "product":"Эталон", "vendor":"Example", "scope":"application",
            "version":"1.1", "status":"not_applicable"
        }]);
        let mut after = snapshot("2", finding);
        let positive = after["report"]["audit"]["applicability_review"].take();
        after["report"]["audit"]["vulnerability_matches"] = positive;
        after["captured_at"] = json!("2026-11-29T12:00:00Z");
        let findings = windows_changes(Some(&before), Some(&after), true);
        assert_eq!(findings[0]["status"], "inconclusive");
        assert_eq!(
            findings[0]["reason"],
            crate::reports::comparison_reasons()["chronology"]
        );
    }

    #[test]
    fn empty_snapshot_metadata_uses_hostname_capture_time_and_catalog_revision() {
        let finding = json!({"id":"CVE-2099-0053", "product":"Эталон", "vendor":"Example", "scope":"application",
            "version":"1.1", "applicability":{"status":"confirmed"}});
        let mut before = snapshot("1", finding.clone());
        let mut current_finding = finding;
        current_finding["status"] = json!("not_applicable");
        let mut after = snapshot("2", current_finding);
        for snapshot in [&mut before, &mut after] {
            snapshot["hostname"] = json!("system.test");
            snapshot["report"]["host"] = json!("");
            snapshot["report"]["facts_captured_at"] = json!("");
            snapshot["report"]["audit"]["catalogs"]["cve"] =
                json!({"content_sha256":"", "id":"revision-1"});
        }
        after["captured_at"] = json!("2026-11-29T12:00:00Z");
        assert_eq!(snapshot_identity(&before).0, "system.test");
        assert_eq!(catalog_fingerprint(&before["report"])["cve"], "revision-1");
        assert_eq!(
            provenance(Some(&after))["captured_at"],
            "2026-11-29T12:00:00Z"
        );
        let findings = windows_changes(Some(&before), Some(&after), true);
        assert_eq!(findings[0]["status"], "inconclusive");
        assert_eq!(
            findings[0]["reason"],
            crate::reports::comparison_reasons()["chronology"]
        );
    }

    #[test]
    fn linux_cpe_keeps_the_snapshot_mismatch_reason() {
        let finding = json!({"id":"CVE-2099-0052", "product":"Эталон"});
        let mut before = snapshot("1", finding.clone());
        let mut after = snapshot("2", finding);
        for snapshot in [&mut before, &mut after] {
            snapshot["platform"] = json!("linux");
            snapshot["report"]["linux_oval"] =
                json!({"results":[], "evaluation":{"definitions_sha256":"a".repeat(64)}});
            snapshot["report"]["linux_cpe"] =
                json!({"cpe":"cpe:/o:example:linux:1", "findings":[{"id":"CVE-2099-0052"}]});
        }
        after["report"]["host"] = json!("other.test");
        let findings = linux_changes(Some(&before), Some(&after), true);
        let finding = findings.iter().find(|row| row["method"] == "CPE").unwrap();
        assert_eq!(
            finding["reason"],
            "Имя узла или платформа изменились. Требуется подтвердить, что это тот же узел."
        );
    }

    #[test]
    fn html_and_pdf_exports_keep_the_delta_and_sources() {
        let older = SavedRun {
            id: "1".into(),
            task_id: "task".into(),
            created_at: Utc::now(),
            name: "Ранний".into(),
            payload: json!({}),
            result: json!({}),
        };
        let newer = SavedRun {
            id: "2".into(),
            task_id: "task".into(),
            created_at: Utc::now(),
            name: "Поздний".into(),
            payload: json!({}),
            result: json!({}),
        };
        let delta = resolved_delta();
        let (html, _) =
            crate::task_comparison_export::render(&delta, &older, &newer, "html").unwrap();
        let html = String::from_utf8(html).unwrap();
        assert!(html.contains("Записана исправленная версия"));
        assert!(html.contains("1".repeat(8).as_str()));
        assert!(html.contains("2".repeat(8).as_str()));
        let (pdf, _) =
            crate::task_comparison_export::render(&delta, &older, &newer, "pdf").unwrap();
        assert!(pdf.starts_with(b"%PDF-"));
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn http_compare_supports_runs_exports_errors_and_project_roles() {
        crate::db::migrate(false).unwrap();
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one("SELECT id::text FROM users WHERE username='qa_owner'", &[])
            .unwrap()
            .get(0);
        let observer: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username='qa_observer'",
                &[],
            )
            .unwrap()
            .get(0);
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        );
        let mut transaction = database.transaction().unwrap();
        let project = crate::projects::create(
            &mut transaction,
            &format!("Compare HTTP {suffix}"),
            &account,
            false,
        )
        .unwrap();
        let empty_project = crate::projects::create(
            &mut transaction,
            &format!("Compare empty {suffix}"),
            &account,
            false,
        )
        .unwrap();
        transaction.execute("INSERT INTO memberships(project_id,user_id,role) VALUES ($1::text::uuid,$2::text::uuid,'observer')", &[&project, &observer]).unwrap();
        transaction.commit().unwrap();
        let normal_task: String = database.query_one(
            "INSERT INTO project_tasks(project_id,created_by,scheduled_by,name,mode,platform,interval_minutes)
             VALUES ($1::text::uuid,$2::text::uuid,$2::text::uuid,'Compare nodes','inventory','any',0) RETURNING id::text",
            &[&project, &account]).unwrap().get(0);
        let mut normal_runs = Vec::new();
        for (offset, states) in [
            (0, json!({"192.0.2.1":"ready", "192.0.2.2":"denied"})),
            (1, json!({"192.0.2.1":"ready", "192.0.2.2":"ready"})),
        ] {
            let payload = json!({"name":"Compare nodes", "mode":"inventory", "platform":"any", "scope":"192.0.2.0/24"});
            let result = json!({"known":2, "received":2, "node_states":states, "outcomes":[]});
            let id: String = database.query_one(
                "INSERT INTO server_operations(kind,project_id,task_id,requested_by,status,payload,result,created_at,finished_at)
                 VALUES ('task',$1::text::uuid,$2::text::uuid,$3::text::uuid,'completed',$4,$5,now()+make_interval(secs=>$6),now()) RETURNING id::text",
                &[&project, &normal_task, &account, &payload, &result, &(offset as f64)]).unwrap().get(0);
            normal_runs.push(id);
        }
        let managed_task: String = database.query_one(
            "INSERT INTO project_tasks(project_id,created_by,scheduled_by,name,mode,platform,interval_minutes,inventory_group)
             VALUES ($1::text::uuid,$2::text::uuid,$2::text::uuid,'Compare managed','managed_inventory','windows',0,'fixed') RETURNING id::text",
            &[&project, &account]).unwrap().get(0);
        let asset = "192.0.2.50";
        let asset_ip = asset.parse::<std::net::IpAddr>().unwrap();
        let finding = json!({"id":"CVE-2099-0050", "product":"Эталон", "vendor":"Example", "scope":"application",
            "version":"1.1", "severity":"high", "applicability":{"status":"confirmed"}});
        let mut managed_runs = Vec::new();
        let mut snapshots = Vec::new();
        for offset in 0..2 {
            let payload = json!({"name":"Compare managed", "mode":"managed_inventory", "platform":"windows", "scope":asset, "inventory_group":"fixed"});
            let result = json!({"managed_inventory":{"discovered":1, "received":1, "checked":1, "scheduled":1,
                "outcomes":[{"asset":asset, "status":"complete"}]}});
            let operation: String = database.query_one(
                "INSERT INTO server_operations(kind,project_id,task_id,requested_by,status,payload,result,created_at,finished_at)
                 VALUES ('task',$1::text::uuid,$2::text::uuid,$3::text::uuid,'completed',$4,$5,now()+make_interval(secs=>$6),now()) RETURNING id::text",
                &[&project, &managed_task, &account, &payload, &result, &(offset as f64 + 2.0)]).unwrap().get(0);
            let mut report = json!({"host":"system.test", "audit":{"catalogs":{"cve":{"content_sha256":"1".repeat(64)}}}});
            let answer = if offset == 0 { "false" } else { "true" };
            report["windows_oval"] = recorded_snapshot(answer)["report"]["windows_oval"].take();
            if offset == 1 {
                let rows = &mut report["windows_oval"]["results"];
                rows[0]["instance"] = json!("2");
                rows[1]["instance"] = json!("1");
            }
            if offset == 0 {
                report["audit"]["vulnerability_matches"] = json!([finding]);
            } else {
                report["audit"]["applicability_review"] = json!([{
                    "id":"CVE-2099-0050", "product":"Эталон", "vendor":"Example", "scope":"application",
                    "version":"1.2", "status":"not_applicable", "reason":"Записана исправленная версия"
                }]);
            }
            let digest = crate::canonical::digest(&report);
            let stored =
                crate::snapshot_storage::seal(&report, &project, &operation, asset, &digest)
                    .unwrap();
            let snapshot: String = database.query_one(
                "INSERT INTO managed_inventory_snapshots(project_id,operation_id,asset,hostname,platform,transport,identity,report,sha256)
                 VALUES ($1::text::uuid,$2::text::uuid,$3::inet,'system.test','windows','winrm','AuditLedger',$4,$5) RETURNING id::text",
                &[&project, &operation, &asset_ip, &stored, &digest]).unwrap().get(0);
            managed_runs.push(operation);
            snapshots.push((snapshot, digest));
        }
        for (token, user) in [("c".repeat(43), account), ("d".repeat(43), observer)] {
            database
                .execute(
                    "INSERT INTO sessions(token_hash,user_id,csrf,expires_at,mfa_state)
                VALUES ($1,$2::text::uuid,'compare-csrf',now()+interval '1 hour','verified')",
                    &[&crate::auth::token_hash(&token), &user],
                )
                .unwrap();
        }
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::{Body, to_bytes},
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let app = crate::web_auth::routes();
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49159)));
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
            let owner = "c".repeat(43);
            let observer = "d".repeat(43);
            let path = format!("/projects/{project}/tasks/compare");
            let (status, body) = text(
                app.clone()
                    .oneshot(request(
                        format!("/projects/{empty_project}/tasks/compare"),
                        &owner,
                    ))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert!(
                body.contains("Для сравнения нужны два завершённых запуска одного задания."),
                "{body}"
            );
            let (status, _) = text(
                app.clone()
                    .oneshot(request(
                        format!("/projects/{empty_project}/tasks/compare"),
                        &observer,
                    ))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            let selection = format!("baseline={}&current={}", managed_runs[0], managed_runs[1]);
            let (status, body) = text(
                app.clone()
                    .oneshot(request(format!("{path}?{selection}"), &owner))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert!(
                body.contains("Записана исправленная версия") && body.contains("Устранено"),
                "{body}"
            );
            let stored_answers = |html: &str| {
                assert!(html.contains("Сверка сохранённых ответов Windows OVAL"));
                assert!(html.contains("true ↔ false · 1"));
                assert!(html.contains("Как изменились ответы"));
                assert!(html.contains("совпало 2 из 3 ответов"));
                assert!(html.contains("Противоположных ответов — <strong>1</strong>"));
                assert!(!html.contains("Почему строки остались без пары"));
                assert!(html.contains("alpha") && html.contains("beta"));
                assert!(!html.contains("private title"));
            };
            stored_answers(&body);
            let links = format!(
                "baseline={}&amp;current={}&amp;format=",
                managed_runs[0], managed_runs[1]
            );
            assert!(body.contains(&format!("{links}html")));
            assert!(body.contains(&format!("{links}pdf")));
            assert_eq!(
                body.matches(&links).count(),
                body.matches("&amp;format=").count()
            );
            for (snapshot, _) in &snapshots {
                assert!(
                    body.contains(snapshot),
                    "snapshot {snapshot} is not linked: {body}"
                );
            }
            let uppercase = format!(
                "baseline={}&current={}",
                managed_runs[0].to_uppercase(),
                managed_runs[1].to_uppercase()
            );
            let (status, body) = text(
                app.clone()
                    .oneshot(request(format!("{path}?{uppercase}"), &owner))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let (status, body) = text(
                app.clone()
                    .oneshot(request(format!("{path}?{selection}"), &observer))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let redirect = app
                .clone()
                .oneshot(request(
                    format!("{path}?current={}", managed_runs[1]),
                    &owner,
                ))
                .await
                .unwrap();
            assert_eq!(redirect.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                redirect.headers()[header::LOCATION].to_str().unwrap(),
                format!("{path}?{selection}")
            );
            let normal_selection =
                format!("baseline={}&current={}", normal_runs[0], normal_runs[1]);
            let (status, body) = text(
                app.clone()
                    .oneshot(request(format!("{path}?{normal_selection}"), &owner))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert!(
                body.contains("192.0.2.2") && body.contains("Изменения покрытия"),
                "{body}"
            );
            assert!(!body.contains("windows-oval-title"));
            assert!(!body.contains("Как изменились ответы"));
            for format in ["html", "pdf"] {
                let response = app
                    .clone()
                    .oneshot(request(
                        format!("{path}?{selection}&format={format}"),
                        &owner,
                    ))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK, "export {format}");
                assert!(
                    response.headers()[header::CONTENT_DISPOSITION]
                        .to_str()
                        .unwrap()
                        .contains(&format!(
                            "auditledger-comparison-{}-{}.{format}",
                            managed_runs[0], managed_runs[1]
                        ))
                );
                let data = to_bytes(response.into_body(), usize::MAX).await.unwrap();
                if format == "pdf" {
                    assert!(data.starts_with(b"%PDF-"));
                } else {
                    let html = String::from_utf8(data.to_vec()).unwrap();
                    stored_answers(&html);
                    for (snapshot, digest) in &snapshots {
                        assert!(html.contains(snapshot) && html.contains(digest), "{html}");
                    }
                }
            }
            for uri in [
                format!("{path}?baseline=broken&current={}", managed_runs[1]),
                format!(
                    "{path}?baseline={}&current={}",
                    "0".repeat(8) + "-0000-0000-0000-" + &"0".repeat(12),
                    managed_runs[1]
                ),
                format!("/projects/{empty_project}/tasks/compare?{selection}"),
            ] {
                let (status, _) =
                    text(app.clone().oneshot(request(uri, &owner)).await.unwrap()).await;
                assert_eq!(status, StatusCode::NOT_FOUND);
            }
            for pair in [
                format!("baseline={}&current={}", managed_runs[1], managed_runs[0]),
                format!("baseline={}&current={}", normal_runs[0], managed_runs[1]),
            ] {
                let (status, body) = text(
                    app.clone()
                        .oneshot(request(format!("{path}?{pair}"), &owner))
                        .await
                        .unwrap(),
                )
                .await;
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            }
        });
    }
}
