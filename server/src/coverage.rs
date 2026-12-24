use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use chrono::{DateTime, Duration, Utc};
use ipnet::IpNet;
use postgres::GenericClient;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{auth::AuthError, node_sources, projects, sessions::Session, topology};

pub(crate) const INVENTORY_LIMIT: usize = 240 * 1024;
pub(crate) const FEED_LIMIT: i64 = 16;
pub(crate) const MAX_ROWS: usize = 4096;
pub(crate) const STATUSES: &str = r#"{
    "denied": ["error", "Доступ запрещён"], "error": ["error", "Ошибка чтения"],
    "partial": ["partial", "Проверка неполная"], "unsigned": ["partial", "Требуется подпись"],
    "undated": ["partial", "Нет времени проверки"], "stale": ["partial", "Данные устарели"],
    "ready": ["unknown", "Выгрузка найдена"], "configured": ["unknown", "Источник настроен"],
    "seen": ["unknown", "Узел замечен"], "listed": ["unknown", "Узел в инвентаре"], "checked": ["completed", "Проверка выполнена"]
}"#;
pub(crate) const KINDS: &str = r#"{"ad": "Active Directory", "dhcp": "DHCP", "cmdb": "CMDB"}"#;

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

pub(crate) fn defaults() -> Value {
    json!({"scope": "", "observation_hours": 24, "inventory_hours": 168, "audit_hours": 72, "signed_only": false})
}

pub(crate) fn range_bounds(scope: &str) -> Result<(IpAddr, IpAddr), AuthError> {
    let scope = scope.replace(['–', '—'], "-");
    if scope.contains('%') {
        return Err(invalid(
            "Укажите IP, подсеть CIDR или диапазон в виде «начало-конец».",
        ));
    }
    let pair = if scope.contains('-') {
        let (first, last) = scope.split_once('-').unwrap();
        (
            first.trim().parse::<IpAddr>(),
            last.trim().parse::<IpAddr>(),
        )
    } else {
        if let Ok(address) = scope.trim().parse::<IpAddr>() {
            return Ok((address, address));
        }
        let network = scope
            .trim()
            .parse::<IpNet>()
            .map_err(|_| invalid("Укажите IP, подсеть CIDR или диапазон в виде «начало-конец»."))?;
        return Ok((network.network(), network.broadcast()));
    };
    let (Ok(first), Ok(last)) = pair else {
        return Err(invalid(
            "Укажите IP, подсеть CIDR или диапазон в виде «начало-конец».",
        ));
    };
    if first.is_ipv4() != last.is_ipv4() || first > last {
        return Err(invalid(
            "Укажите IP, подсеть CIDR или диапазон в виде «начало-конец».",
        ));
    }
    Ok((first, last))
}

fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u32::from(ip).into(),
        IpAddr::V6(ip) => u128::from(ip),
    }
}

fn address_key(value: &str) -> (u8, IpAddr) {
    let ip = value.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
    (if ip.is_ipv4() { 4 } else { 6 }, ip)
}

pub(crate) fn parse_inventory(
    data: &[u8],
) -> Result<(BTreeMap<String, Vec<Value>>, usize), AuthError> {
    if data.is_empty() || data.len() > INVENTORY_LIMIT {
        return Err(invalid("Выберите файл CSV до 240 КиБ."));
    }
    let content = std::str::from_utf8(data)
        .map_err(|_| {
            invalid("Не удалось прочитать CSV. Проверьте кодировку UTF-8, разделитель и кавычки.")
        })?
        .trim_start_matches('\u{feff}')
        .to_owned();
    if content.contains('\0') {
        return Err(invalid("Сохраните CSV в UTF-8."));
    }
    let header = content
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("");
    let delimiter = if header.matches(';').count() > header.matches(',').count() {
        b';'
    } else {
        b','
    };
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .delimiter(delimiter)
        .from_reader(content.as_bytes());
    let mut records = reader.records();
    let fields = match records.next() {
        Some(Ok(row)) => row,
        _ => {
            return Err(invalid(
                "В первой строке CSV укажите столбец ip, IPAddress или IPv4Address.",
            ));
        }
    };
    let fields: Vec<_> = fields
        .iter()
        .map(|field| field.trim().to_lowercase().replace([' ', '_', '-'], ""))
        .collect();
    let aliases = [
        (
            "address",
            &["ipaddress", "ipv4address", "ipv6address", "ip", "address"][..],
        ),
        ("hostname", &["dnshostname", "hostname", "name"][..]),
        ("os", &["operatingsystem", "os"][..]),
    ];
    let mut indexes = BTreeMap::new();
    for (key, names) in aliases {
        if let Some(name) = names.iter().find(|name| fields.contains(&name.to_string())) {
            if fields.iter().filter(|field| field == name).count() != 1 {
                return Err(invalid("Заголовок CSV содержит повторяющиеся поля."));
            }
            indexes.insert(key, fields.iter().position(|field| field == name).unwrap());
        }
    }
    if !indexes.contains_key("address") {
        return Err(invalid(
            "В первой строке CSV укажите столбец ip, IPAddress или IPv4Address.",
        ));
    }
    let mut hosts = BTreeMap::<String, Vec<Value>>::new();
    let mut skipped = 0;
    for (index, row) in records.enumerate() {
        let number = index + 2;
        if number > MAX_ROWS + 1 {
            return Err(invalid(format!(
                "CSV должен содержать не более {MAX_ROWS} строк данных."
            )));
        }
        let row = row.map_err(|_| {
            invalid("Не удалось прочитать CSV. Проверьте кодировку UTF-8, разделитель и кавычки.")
        })?;
        if row.is_empty() || row.iter().all(|cell| cell.trim().is_empty()) {
            continue;
        }
        if row.len() != fields.len() {
            return Err(invalid(format!(
                "Строка {number} содержит неверное число столбцов."
            )));
        }
        let raw = row[indexes["address"]].trim();
        if raw.is_empty() {
            skipped += 1;
            continue;
        }
        let ip = raw
            .parse::<IpAddr>()
            .ok()
            .filter(|ip| {
                !raw.contains('%')
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_loopback()
            })
            .ok_or_else(|| {
                invalid(format!(
                    "В строке {number} укажите адрес узла IPv4 или IPv6."
                ))
            })?;
        let mut item = Map::new();
        for (key, column) in &indexes {
            if *key != "address" {
                let value = row[*column]
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .take(254)
                    .collect::<String>();
                item.insert((*key).to_owned(), json!(value));
            }
        }
        let item = Value::Object(item);
        let group = hosts.entry(ip.to_string()).or_default();
        if !group.contains(&item) {
            group.push(item);
        }
    }
    if hosts.is_empty() && skipped > 0 {
        return Err(invalid(
            "В CSV нет строк с IP. Для AD проверьте свойства IPv4Address и разрешение DNS.",
        ));
    }
    Ok((hosts, skipped))
}

use serde_json::Map;

pub(crate) fn save_inventory(
    user: &Session,
    project: &str,
    kind: &str,
    label: &str,
    data: &[u8],
) -> Result<String, AuthError> {
    if !matches!(kind, "ad" | "dhcp" | "cmdb") {
        return Err(invalid("Выберите тип источника."));
    }
    if label.is_empty() || label.chars().count() > 80 || label.chars().any(|ch| ch < ' ') {
        return Err(invalid("Укажите название источника."));
    }
    let (hosts, skipped) = parse_inventory(data)?;
    let hosts = serde_json::to_value(hosts).map_err(|_| AuthError::Unavailable)?;
    let digest = format!("{:x}", Sha256::digest(data));
    let mut db = crate::db::connect_from_environment()?;
    let mut tx = db.transaction()?;
    projects::access(&mut tx, user, project, &["administrator", "operator"])?;
    let training: bool = tx
        .query_one(
            "SELECT training FROM projects WHERE id = $1::text::uuid FOR NO KEY UPDATE",
            &[&project],
        )?
        .get(0);
    if training {
        return Err(invalid("Выберите рабочий проект."));
    }
    let previous = tx.query_opt("SELECT id::text FROM network_inventory_feeds WHERE project_id = $1::text::uuid AND kind = $2 AND label = $3", &[&project, &kind, &label])?;
    let size: i64 = tx
        .query_one(
            "SELECT count(*) FROM network_inventory_feeds WHERE project_id = $1::text::uuid",
            &[&project],
        )?
        .get(0);
    if previous.is_none() && size >= FEED_LIMIT {
        return Err(invalid(format!(
            "В проекте можно настроить до {FEED_LIMIT} инвентарных источников."
        )));
    }
    let revision = tx.query_opt("INSERT INTO network_inventory_feeds(project_id, kind, label, sha256, hosts, skipped)
        VALUES ($1::text::uuid, $2, $3, $4, $5, $6)
        ON CONFLICT (project_id, kind, label) DO UPDATE SET sha256 = excluded.sha256, hosts = excluded.hosts,
            skipped = excluded.skipped, imported_at = now() WHERE network_inventory_feeds.sha256 <> excluded.sha256 RETURNING id::text",
        &[&project, &kind, &label, &digest, &hosts, &(skipped as i32)])?;
    let id = if let Some(row) = revision {
        let id: String = row.get(0);
        tx.execute(
            "INSERT INTO audit_events(project_id, user_id, event, object_id)
            VALUES ($1::text::uuid, $2::text::uuid, 'network_inventory_imported', $3::text::uuid)",
            &[&project, &user.id, &id],
        )?;
        id
    } else {
        previous.expect("unchanged existing feed").get(0)
    };
    tx.commit()?;
    Ok(id)
}

pub(crate) fn latest_observations(
    db: &mut impl GenericClient,
    project: &str,
) -> Result<BTreeMap<String, BTreeMap<String, Value>>, AuthError> {
    let rows = db.query("SELECT DISTINCT ON (source, address) source, address, to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
        FROM network_observations CROSS JOIN LATERAL (
            SELECT jsonb_array_elements_text(host->'addresses') AS address
            FROM jsonb_array_elements(CASE WHEN source = 'nmap' THEN summary->'hosts' END) AS hosts(host)
            UNION ALL SELECT host->>'address' FROM jsonb_array_elements(CASE WHEN source = 'osquery' THEN summary->'hosts' END) AS hosts(host)
            UNION ALL SELECT jsonb_array_elements_text(CASE WHEN source IN ('wireshark-ipv4','wireshark-ipv6','zeek-conn') THEN summary->'nodes' END)
        ) AS nodes(address) WHERE project_id = $1::text::uuid AND address IS NOT NULL ORDER BY source, address, created_at DESC, id DESC", &[&project])?;
    let mut result = BTreeMap::new();
    for row in rows {
        result
            .entry(row.get::<_, &str>(1).to_owned())
            .or_insert_with(BTreeMap::new)
            .insert(
                row.get::<_, &str>(0).to_owned(),
                json!({"at": row.get::<_, &str>(2)}),
            );
    }
    let managed = db.query("SELECT DISTINCT ON (asset) host(asset), to_char(captured_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
        FROM managed_inventory_snapshots WHERE project_id = $1::text::uuid AND origin_snapshot_id IS NULL
        ORDER BY asset, (transport = 'offline'), captured_at DESC, id DESC", &[&project])?;
    for row in managed {
        result
            .entry(row.get::<_, &str>(0).to_owned())
            .or_default()
            .insert(
                "managed-inventory".into(),
                json!({"at": row.get::<_, &str>(1)}),
            );
    }
    Ok(result)
}

fn valid_time(value: Option<&str>, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let parsed = DateTime::parse_from_rfc3339(value?)
        .ok()?
        .with_timezone(&Utc);
    (parsed <= now + Duration::minutes(5)).then_some(parsed)
}

pub(crate) fn feeds(db: &mut impl GenericClient, project: &str) -> Result<Vec<Value>, AuthError> {
    Ok(db.query("SELECT id::text, kind, label, sha256, hosts, skipped, to_char(imported_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
        FROM network_inventory_feeds WHERE project_id = $1::text::uuid ORDER BY kind, label", &[&project])?
        .into_iter().map(|row| json!({"id": row.get::<_, &str>(0), "kind": row.get::<_, &str>(1), "label": row.get::<_, &str>(2),
            "sha256": row.get::<_, &str>(3), "hosts": row.get::<_, Value>(4), "skipped": row.get::<_, i32>(5), "imported_at": row.get::<_, &str>(6)})).collect())
}

fn attempts(db: &mut impl GenericClient, project: &str) -> Result<Vec<Value>, AuthError> {
    Ok(db.query("SELECT source_key, asset, source_name, status, message, to_char(attempted_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
        FROM node_read_outcomes WHERE project_id = $1::text::uuid ORDER BY attempted_at DESC, source_key", &[&project])?
        .into_iter().map(|row| json!({"source_key": row.get::<_, &str>(0), "asset": row.get::<_, &str>(1), "source_name": row.get::<_, &str>(2),
            "status": row.get::<_, i32>(3), "message": row.get::<_, &str>(4), "attempted_at": row.get::<_, &str>(5), "active": false})).collect())
}

pub(crate) struct CoverageResult {
    pub rows: Vec<Value>,
    pub counts: BTreeMap<String, usize>,
    pub range_size: Option<u128>,
    pub feeds: Vec<Value>,
    pub warnings: Vec<String>,
}

pub(crate) fn evaluate(
    db: &mut impl GenericClient,
    project: &str,
    effective: &Value,
) -> Result<CoverageResult, AuthError> {
    let feeds = feeds(db, project)?;
    let observed = latest_observations(db, project)?;
    let reports = topology::latest_reports(db, project)?;
    let attempts = attempts(db, project)?;
    let (configured_sources, warnings, current_ids) = node_sources::configured(db, project)?;
    let now = Utc::now();
    let hours = |key| effective[key].as_i64().unwrap_or(24);
    let observation_cutoff = now - Duration::hours(hours("observation_hours"));
    let inventory_cutoff = now - Duration::hours(hours("inventory_hours"));
    let audit_cutoff = now - Duration::hours(hours("audit_hours"));
    let bounds = match effective["scope"].as_str().unwrap_or("") {
        "" => None,
        scope => Some(range_bounds(scope)?),
    };
    let mut registry = BTreeMap::<String, Vec<Value>>::new();
    for feed in &feeds {
        for (ip, hosts) in feed["hosts"].as_object().into_iter().flatten() {
            let at = valid_time(feed["imported_at"].as_str(), now);
            registry.entry(ip.clone()).or_default().push(
                json!({"kind": feed["kind"], "name": feed["label"], "hosts": hosts,
                "at": feed["imported_at"], "fresh": at.is_some_and(|at| at >= inventory_cutoff)}),
            );
        }
    }
    let mut configured = BTreeMap::<String, Vec<Value>>::new();
    for source in configured_sources {
        configured
            .entry(source["asset"].as_str().unwrap_or("").to_owned())
            .or_default()
            .push(source);
    }
    let mut errors = BTreeMap::<String, Vec<Value>>::new();
    for row in attempts {
        if row["status"].as_i64().unwrap_or(0) >= 400 {
            let report = reports.get(row["asset"].as_str().unwrap_or(""));
            let attempted = valid_time(row["attempted_at"].as_str(), now);
            let created = report.and_then(|report| valid_time(report["created_at"].as_str(), now));
            let mut row = row.clone();
            row["active"] = json!(
                current_ids.contains(row["source_key"].as_str().unwrap_or(""))
                    && attempted.is_some_and(
                        |at| at >= audit_cutoff && created.is_none_or(|created| at >= created)
                    )
            );
            errors
                .entry(row["asset"].as_str().unwrap_or("").to_owned())
                .or_default()
                .push(row);
        }
    }
    let addresses: BTreeSet<String> = observed
        .keys()
        .chain(registry.keys())
        .chain(configured.keys())
        .chain(errors.keys())
        .chain(reports.keys())
        .cloned()
        .collect();
    let order = [
        "denied",
        "error",
        "partial",
        "unsigned",
        "undated",
        "stale",
        "ready",
        "configured",
        "seen",
        "listed",
        "checked",
    ];
    let mut rows = Vec::new();
    let mut counts = BTreeMap::new();
    for ip in addresses {
        let Ok(parsed) = ip.parse::<IpAddr>() else {
            continue;
        };
        if bounds.is_some_and(|(first, last)| {
            parsed.is_ipv4() != first.is_ipv4() || parsed < first || parsed > last
        }) {
            continue;
        }
        let seen: Vec<_> = observed
            .get(&ip)
            .into_iter()
            .flatten()
            .filter_map(|(kind, item)| {
                let stamp = valid_time(item["at"].as_str(), now)?;
                Some(json!({"kind": kind, "at": item["at"], "fresh": stamp >= observation_cutoff}))
            })
            .collect();
        let report = reports.get(&ip);
        let checked_at = report.and_then(|report| valid_time(report["checked_at"].as_str(), now));
        let failures = errors.get(&ip).cloned().unwrap_or_default();
        let active: Vec<_> = failures
            .iter()
            .filter(|item| item["active"].as_bool().unwrap_or(false))
            .collect();
        let status = if !active.is_empty() {
            if active.iter().any(|item| item["status"] == 403) {
                "denied"
            } else {
                "error"
            }
        } else if let Some(report) = report {
            if effective["signed_only"].as_bool().unwrap_or(false)
                && report["collector_evidence"].is_null()
            {
                "unsigned"
            } else if checked_at.is_none() {
                "undated"
            } else if checked_at.is_some_and(|at| at < audit_cutoff) {
                "stale"
            } else if report["complete"].as_bool().unwrap_or(false) {
                "checked"
            } else {
                "partial"
            }
        } else if configured.get(&ip).is_some_and(|items| {
            items
                .iter()
                .any(|item| item["found"].as_bool().unwrap_or(false))
        }) {
            "ready"
        } else if configured.contains_key(&ip) {
            "configured"
        } else if seen
            .iter()
            .any(|item| item["fresh"].as_bool().unwrap_or(false))
        {
            "seen"
        } else if registry.get(&ip).is_some_and(|items| {
            items
                .iter()
                .any(|item| item["fresh"].as_bool().unwrap_or(false))
        }) {
            "listed"
        } else {
            "stale"
        };
        *counts.entry(status.to_owned()).or_default() += 1;
        rows.push((order.iter().position(|item| *item == status).unwrap_or(0), address_key(&ip), json!({
            "asset": ip, "status": status, "seen": seen, "registry": registry.get(&ip).cloned().unwrap_or_default(),
            "sources": configured.get(&ip).cloned().unwrap_or_default(), "report": report, "checked_at": checked_at.map(|at| at.to_rfc3339()), "errors": failures,
        })));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let range_size = bounds.map(|(first, last)| number(last) - number(first) + 1);
    Ok(CoverageResult {
        rows: rows.into_iter().map(|(_, _, row)| row).collect(),
        counts,
        range_size,
        feeds,
        warnings,
    })
}

pub(crate) fn settings(db: &mut impl GenericClient, project: &str) -> Result<Value, AuthError> {
    Ok(db.query_opt("SELECT scope, observation_hours, inventory_hours, audit_hours, signed_only FROM network_coverage_settings WHERE project_id = $1::text::uuid", &[&project])?
        .map(|row| json!({"scope": row.get::<_, &str>(0), "observation_hours": row.get::<_, i32>(1), "inventory_hours": row.get::<_, i32>(2),
            "audit_hours": row.get::<_, i32>(3), "signed_only": row.get::<_, bool>(4)})).unwrap_or_else(defaults))
}

pub(crate) fn save_settings(
    user: &Session,
    project: &str,
    scope: &str,
    observation: i32,
    inventory: i32,
    audit: i32,
    signed: bool,
) -> Result<(), AuthError> {
    if !(1..=8760).contains(&observation)
        || !(1..=8760).contains(&inventory)
        || !(1..=8760).contains(&audit)
        || scope.len() > 128
    {
        return Err(invalid("Проверьте диапазон и сроки свежести."));
    }
    if !scope.is_empty() {
        range_bounds(scope)?;
    }
    let mut db = crate::db::connect_from_environment()?;
    let mut tx = db.transaction()?;
    projects::access(&mut tx, user, project, &["administrator"])?;
    let training: bool = tx
        .query_one(
            "SELECT training FROM projects WHERE id = $1::text::uuid FOR UPDATE",
            &[&project],
        )?
        .get(0);
    if training {
        return Err(invalid("Выберите рабочий проект."));
    }
    tx.execute("INSERT INTO network_coverage_settings(project_id, scope, observation_hours, inventory_hours, audit_hours, signed_only)
        VALUES ($1::text::uuid, $2, $3, $4, $5, $6) ON CONFLICT (project_id) DO UPDATE SET scope = excluded.scope,
        observation_hours = excluded.observation_hours, inventory_hours = excluded.inventory_hours, audit_hours = excluded.audit_hours,
        signed_only = excluded.signed_only, updated_at = now()", &[&project, &scope, &observation, &inventory, &audit, &signed])?;
    tx.execute("INSERT INTO audit_events(project_id, user_id, event) VALUES ($1::text::uuid, $2::text::uuid, 'network_coverage_settings_changed')", &[&project, &user.id])?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn remove_feed(user: &Session, project: &str, feed: &str) -> Result<(), AuthError> {
    if !crate::consolidation::valid_uuid(feed) {
        return Err(invalid("Некорректный идентификатор источника инвентаря."));
    }
    let mut db = crate::db::connect_from_environment()?;
    let mut tx = db.transaction()?;
    projects::access(&mut tx, user, project, &["administrator"])?;
    let removed = tx.query_opt("DELETE FROM network_inventory_feeds WHERE project_id = $1::text::uuid AND id = $2::text::uuid RETURNING id::text", &[&project, &feed])?
        .ok_or(AuthError::NotFound("Источник инвентаря не найден."))?;
    let _: String = removed.get(0);
    tx.execute("INSERT INTO audit_events(project_id, user_id, event, object_id) VALUES ($1::text::uuid, $2::text::uuid, 'network_inventory_removed', $3::text::uuid)", &[&project, &user.id, &feed])?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_registry_and_normalizes_addresses() {
        let (hosts, skipped) = parse_inventory(
            "IPAddress;DnsHostName;OperatingSystem\n192.0.2.10;vm01;Windows 11\n;missing;unknown\n"
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(hosts["192.0.2.10"][0]["hostname"], "vm01");
        assert_eq!(skipped, 1);
        assert!(parse_inventory("ip\n127.0.0.1\n".as_bytes()).is_err());
        assert_eq!(
            range_bounds("192.0.2.10–192.0.2.20").unwrap(),
            ("192.0.2.10".parse().unwrap(), "192.0.2.20".parse().unwrap())
        );
        assert_eq!(
            range_bounds("192.0.2.25").unwrap(),
            ("192.0.2.25".parse().unwrap(), "192.0.2.25".parse().unwrap())
        );
        assert_eq!(
            range_bounds("2001:db8::25").unwrap(),
            (
                "2001:db8::25".parse().unwrap(),
                "2001:db8::25".parse().unwrap()
            )
        );
    }

    #[test]
    fn malformed_feed_ids_fail_closed_before_database_access() {
        let user = Session {
            id: "11111111-1111-1111-1111-111111111111".into(),
            username: "qa_owner".into(),
            must_change_password: false,
            server_admin: false,
            csrf: "qa-csrf".into(),
            mfa_state: "verified".into(),
            administrator: true,
            session_seconds_left: 3600.0,
        };
        for feed in [
            "7",
            "not-a-uuid",
            "12345678-1234-5678-1234-56781234567g",
            "12345678-1234-5678-1234-567812345678-extra",
        ] {
            assert!(
                matches!(
                    remove_feed(&user, "22222222-2222-2222-2222-222222222222", feed),
                    Err(AuthError::InvalidInput(_))
                ),
                "malformed feed ID reached the database: {feed}"
            );
        }
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn removes_uuid_feed_without_affecting_other_projects() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
                &[],
            )
            .unwrap()
            .get(0);
        let suffix = std::process::id();
        let project =
            projects::add(&format!("Inventory removal {suffix}"), "qa_owner", false).unwrap();
        let other_project = projects::add(
            &format!("Inventory removal other {suffix}"),
            "qa_owner",
            false,
        )
        .unwrap();
        let user = Session {
            id: account,
            username: "qa_owner".into(),
            must_change_password: false,
            server_admin: false,
            csrf: "qa-csrf".into(),
            mfa_state: "verified".into(),
            administrator: true,
            session_seconds_left: 3600.0,
        };
        let digest = crate::canonical::digest(&json!({}));
        let mut insert_feed = |project: &str, label: &str| {
            database
                .query_one(
                    "INSERT INTO network_inventory_feeds(project_id, kind, label, sha256, hosts, skipped)
                     VALUES ($1::text::uuid, 'cmdb', $2, $3, '{}', 0) RETURNING id::text",
                    &[&project, &label, &digest],
                )
                .unwrap()
                .get::<_, String>(0)
        };
        let feed = insert_feed(&project, "remove me");
        let other_feed = insert_feed(&other_project, "keep me");

        remove_feed(&user, &project, &feed).unwrap();
        let remaining: i64 = database
            .query_one(
                "SELECT count(*) FROM network_inventory_feeds WHERE id = $1::text::uuid",
                &[&feed],
            )
            .unwrap()
            .get(0);
        assert_eq!(remaining, 0);

        assert!(matches!(
            remove_feed(&user, &project, &other_feed),
            Err(AuthError::NotFound(_))
        ));
        assert!(matches!(
            remove_feed(&user, &project, "33333333-3333-3333-3333-333333333333"),
            Err(AuthError::NotFound(_))
        ));
        assert!(matches!(
            remove_feed(&user, &project, "not-a-uuid"),
            Err(AuthError::InvalidInput(_))
        ));
        let other_remaining: i64 = database
            .query_one(
                "SELECT count(*) FROM network_inventory_feeds WHERE id = $1::text::uuid",
                &[&other_feed],
            )
            .unwrap()
            .get(0);
        assert_eq!(other_remaining, 1);
    }
}
