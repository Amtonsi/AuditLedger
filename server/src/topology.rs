use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::IpAddr,
};

use ipnet::IpNet;
use postgres::GenericClient;
use serde_json::{Value, json};

use crate::{auth::AuthError, canonical, network, node_identity};

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn address_key(value: &str) -> (u8, IpAddr) {
    let ip = value
        .parse::<IpAddr>()
        .unwrap_or(IpAddr::from([0, 0, 0, 0]));
    (if ip.is_ipv4() { 4 } else { 6 }, ip)
}

fn timestamp(report: &Value) -> &str {
    report["created_at"].as_str().unwrap_or("")
}
fn strings(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

fn node_id(address: &str) -> String {
    match address
        .parse::<IpAddr>()
        .unwrap_or(IpAddr::from([0, 0, 0, 0]))
    {
        IpAddr::V4(ip) => format!(
            "node-{}",
            ip.octets()
                .iter()
                .map(|part| format!("{part:02x}"))
                .collect::<String>()
        ),
        IpAddr::V6(ip) => format!(
            "node-{}",
            ip.octets()
                .iter()
                .map(|part| format!("{part:02x}"))
                .collect::<String>()
        ),
    }
}

pub(crate) fn latest_reports(
    db: &mut impl GenericClient,
    project: &str,
) -> Result<BTreeMap<String, Value>, AuthError> {
    const LATEST: &str = concat!(
        r#"SELECT id::text, asset, to_char(created_at, 'YYYY-MM-DD"T"HH24:MI:SSTZH:TZM'),
                  collector_evidence, kind, complete, checked_at
           FROM (WITH target(project_id) AS (VALUES ($1::text::uuid))
        "#,
        include_str!("../../auditledger/latest_reports.sql"),
        ") selected ORDER BY asset",
    );
    let rows = db.query(LATEST, &[&project])?;
    Ok(rows.into_iter().map(|row| (row.get::<_, &str>(1).to_owned(), json!({
        "id": row.get::<_, &str>(0), "asset": row.get::<_, &str>(1), "created_at": row.get::<_, &str>(2),
        "collector_evidence": row.get::<_, Option<Value>>(3), "kind": row.get::<_, &str>(4),
        "complete": row.get::<_, bool>(5), "checked_at": row.get::<_, Option<&str>>(6),
    }))).collect())
}

fn inventory_reports(
    db: &mut impl GenericClient,
    project: &str,
    latest: &BTreeMap<String, Value>,
) -> Result<Vec<Value>, AuthError> {
    let feeds = db.query(
        "SELECT hosts, to_char(imported_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
        FROM network_inventory_feeds WHERE project_id = $1::text::uuid",
        &[&project],
    )?;
    let mut registered = Vec::new();
    let mut dates = Vec::new();
    for row in feeds {
        let hosts: Value = row.get(0);
        let at: String = row.get(1);
        dates.push(at.clone());
        for (ip, entries) in hosts.as_object().into_iter().flatten() {
            let mut names = BTreeSet::new();
            let mut roles = BTreeSet::new();
            for entry in entries.as_array().into_iter().flatten() {
                if let Some(name) = entry["hostname"].as_str().filter(|name| !name.is_empty()) {
                    names.insert(name);
                }
                let os = entry["os"].as_str().unwrap_or("").to_lowercase();
                if os.contains("windows server")
                    || os.starts_with("ubuntu server")
                    || os.starts_with("fedora server")
                {
                    roles.insert("server");
                }
                if [
                    "windows 7",
                    "windows 8",
                    "windows 10",
                    "windows 11",
                    "windows vista",
                    "windows xp",
                ]
                .iter()
                .any(|version| os.contains(version))
                    || os.starts_with("ubuntu desktop")
                    || os.starts_with("fedora workstation")
                    || os.starts_with("linux mint")
                {
                    roles.insert("workstation");
                }
            }
            registered.push(json!({"address": ip, "first_seen": at,
                "identities": names.into_iter().map(|name| json!(["name", name])).collect::<Vec<_>>(), "roles": roles}));
        }
    }
    let mut result = Vec::new();
    if !registered.is_empty() {
        let newest = dates.iter().max().cloned().unwrap_or_default();
        result.push(json!({"source": "inventory-registry", "created_at": newest, "new_since": newest, "summary": {"hosts": registered}}));
    }
    let runs = db.query("SELECT to_char(coalesce(finished_at, started_at, created_at), 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'),
            to_char(coalesce(started_at, created_at), 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'),
            result #> '{managed_inventory,hosts}', result #> '{managed_inventory,services}', result #> '{managed_inventory,outcomes}'
        FROM server_operations WHERE project_id = $1::text::uuid AND kind = 'task' AND payload->>'mode' = 'managed_inventory'
          AND status = 'completed' AND (result->'managed_inventory' ?| ARRAY['hosts', 'services']) ORDER BY created_at, id", &[&project])?;
    let valid_address = |value: &str| !value.contains('%') && value.parse::<IpAddr>().is_ok();
    let mut discovered = BTreeMap::<String, Value>::new();
    let mut connections = BTreeMap::<(String, String, String), Value>::new();
    let mut run_dates = Vec::new();
    let mut latest_audit: Option<String> = None;
    for row in runs {
        let captured: String = row.get(0);
        let began: String = row.get(1);
        run_dates.push(captured.clone());
        let hosts: Option<Value> = row.get(2);
        let services: Option<Value> = row.get(3);
        let mut observed = Vec::new();
        for host in hosts
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            observed.push((
                host["asset"].as_str().unwrap_or(""),
                host["hostname"].as_str(),
            ));
        }
        for service in services
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|service| service["status"].as_str() == Some("complete"))
        {
            observed.push((service["asset"].as_str().unwrap_or(""), None));
        }
        for (address, hostname) in observed {
            if !valid_address(address) {
                continue;
            }
            latest_audit = Some(latest_audit.map_or(began.clone(), |old| old.max(began.clone())));
            let host = discovered.entry(address.into()).or_insert_with(
                || json!({"address": address, "first_seen": captured, "roles": []}),
            );
            if captured.as_str() < host["first_seen"].as_str().unwrap_or("") {
                host["first_seen"] = json!(captured);
            }
            if let Some(hostname) = hostname {
                host["identities"] = json!([["name", hostname]]);
            }
        }
        let outcomes: Option<Value> = row.get(4);
        for outcome in outcomes
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let (collector, target, transport) = (
                outcome["collector"].as_str().unwrap_or(""),
                outcome["asset"].as_str().unwrap_or(""),
                outcome["transport"].as_str().unwrap_or(""),
            );
            if !outcome["report"].is_null()
                && collector != target
                && valid_address(collector)
                && valid_address(target)
            {
                connections.entry((collector.into(), target.into(), transport.into())).or_insert_with(|| json!({
                    "collector": collector, "target": target, "transport": transport, "first_seen": captured,
                }));
            }
        }
    }
    if !discovered.is_empty() {
        let newest = run_dates.iter().max().cloned().unwrap_or_default();
        result.push(json!({"source": "audit-discovery", "created_at": newest, "new_since": latest_audit.unwrap_or_else(|| newest.clone()),
            "summary": {"hosts": discovered.into_values().collect::<Vec<_>>()}}));
    }
    let summaries = db.query("SELECT DISTINCT ON (task_id) to_char(coalesce(finished_at, created_at), 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'), result->'node_states'
        FROM server_operations WHERE project_id = $1::text::uuid AND kind = 'task' AND payload->>'mode' = 'inventory'
          AND status = 'completed' AND jsonb_typeof(result->'node_states') = 'object'
        ORDER BY task_id, created_at DESC, id DESC", &[&project])?;
    let mut configured = Vec::new();
    let mut summary_dates = Vec::new();
    for row in summaries {
        summary_dates.push(row.get::<_, &str>(0).to_owned());
        let states: Value = row.get(1);
        for (address, state) in states.as_object().into_iter().flatten() {
            if matches!(state.as_str(), Some("configured" | "ready")) && valid_address(address) {
                configured.push(json!({"address": address, "roles": []}));
            }
        }
    }
    if !configured.is_empty() {
        let newest = summary_dates.iter().max().cloned().unwrap_or_default();
        result.push(json!({"source": "network-summary", "created_at": newest, "new_since": newest, "summary": {"hosts": configured}}));
    }
    if !connections.is_empty() {
        result.push(json!({"source": "audit-connection", "created_at": run_dates.iter().max().cloned().unwrap_or_default(),
            "summary": {"edges": connections.into_values().collect::<Vec<_>>()}}));
    }
    let checked: Vec<_> = latest
        .iter()
        .filter(|(ip, _)| ip.parse::<IpAddr>().is_ok())
        .map(|(ip, _)| json!({"address": ip, "roles": []}))
        .collect();
    if !checked.is_empty() {
        let newest = latest
            .values()
            .filter_map(|report| report["created_at"].as_str())
            .max()
            .unwrap_or("");
        result.push(json!({"source": "node-reports", "created_at": newest, "new_since": newest, "summary": {"hosts": checked}}));
    }
    Ok(result)
}

pub(crate) fn project_graph(
    db: &mut impl GenericClient,
    project: &str,
    latest: Option<&BTreeMap<String, Value>>,
) -> Result<(Value, Vec<Value>), AuthError> {
    let owned;
    let latest = match latest {
        Some(latest) => latest,
        None => {
            owned = latest_reports(db, project)?;
            &owned
        }
    };
    let mut reports = network::observations(db, project, true)?;
    reports.extend(inventory_reports(db, project, latest)?);
    let overrides: BTreeMap<String, String> = db.query("SELECT host(address), role FROM network_device_roles WHERE project_id = $1::text::uuid", &[&project])?
        .into_iter().map(|row| (row.get(0), row.get(1))).collect();
    let new_since = reports
        .iter()
        .filter(|report| {
            !matches!(
                report["source"].as_str(),
                Some("managed-inventory" | "audit-connection")
            )
        })
        .map(|report| {
            report
                .get("new_since")
                .and_then(Value::as_str)
                .unwrap_or_else(|| timestamp(report))
        })
        .max()
        .map(str::to_owned);
    let mut graph = build(&reports, &overrides, new_since.as_deref());
    if let Some(nodes) = graph["nodes"].as_array_mut() {
        node_identity::enrich(db, project, nodes)?;
    }
    Ok((graph, reports))
}

pub(crate) fn revision(db: &mut impl GenericClient, project: &str) -> Result<String, AuthError> {
    let row = db.query_one(
        "SELECT
            (SELECT to_char(max(finished_at), 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM') FROM server_operations WHERE project_id = $1::text::uuid AND status = 'completed'),
            (SELECT to_char(max(created_at), 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM') FROM network_observations WHERE project_id = $1::text::uuid),
            (SELECT to_char(max(imported_at), 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM') FROM network_inventory_feeds WHERE project_id = $1::text::uuid),
            (SELECT to_char(max(created_at), 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM') FROM oval_reports WHERE project_id = $1::text::uuid),
            (SELECT to_char(max(created_at), 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM') FROM applicability_reports WHERE project_id = $1::text::uuid),
            (SELECT jsonb_object_agg(host(address), role) FROM network_device_roles WHERE project_id = $1::text::uuid),
            (SELECT subnet_presets FROM projects WHERE id = $1::text::uuid),
            (SELECT policy FROM segmentation_reports WHERE project_id = $1::text::uuid ORDER BY created_at DESC, id DESC LIMIT 1)",
        &[&project],
    )?;
    let timestamps: Vec<Option<&str>> = (0..5).map(|index| row.get(index)).collect();
    let value = json!({"timestamps": timestamps, "roles": row.get::<_, Option<Value>>(5),
        "subnet_presets": row.get::<_, Vec<String>>(6), "segmentation_policy": row.get::<_, Option<Value>>(7)});
    Ok(canonical::digest(&value))
}

fn choose_role(evidence: &[Value], manual: Option<&String>) -> (String, &'static str) {
    if let Some(role) = manual {
        return (role.clone(), "manual");
    }
    let roles: BTreeSet<_> = evidence
        .iter()
        .filter_map(|item| item["role"].as_str())
        .collect();
    if roles.len() == 1 {
        ((*roles.iter().next().unwrap()).to_owned(), "automatic")
    } else {
        (
            "unknown".into(),
            if roles.is_empty() {
                "missing"
            } else {
                "conflict"
            },
        )
    }
}

pub(crate) fn build(
    reports: &[Value],
    overrides: &BTreeMap<String, String>,
    new_since: Option<&str>,
) -> Value {
    let mut ports = BTreeMap::<String, BTreeMap<(String, u64), Value>>::new();
    let mut names = BTreeMap::<String, BTreeSet<String>>::new();
    let mut evidence = BTreeMap::<String, Vec<Value>>::new();
    let mut observed = BTreeMap::<(String, String), BTreeMap<String, Value>>::new();
    let mut collectors = BTreeSet::new();
    let mut seen_on_network = BTreeSet::new();
    let mut inventory_reports = BTreeMap::new();
    let mut sightings = BTreeMap::<String, String>::new();
    let observe = |address: &str,
                   at: Option<&str>,
                   sightings: &mut BTreeMap<String, String>,
                   ports: &mut BTreeMap<String, BTreeMap<(String, u64), Value>>| {
        ports.entry(address.to_owned()).or_default();
        if let Some(at) = at {
            sightings
                .entry(address.to_owned())
                .and_modify(|old| {
                    if at < old.as_str() {
                        *old = at.to_owned();
                    }
                })
                .or_insert_with(|| at.to_owned());
        }
    };
    for report in reports {
        let source = report["source"].as_str().unwrap_or("");
        let at = report.get("created_at").and_then(Value::as_str);
        let summary = &report["summary"];
        match source {
            "nmap" => {
                for host in summary["hosts"].as_array().into_iter().flatten() {
                    for ip in strings(&host["addresses"]) {
                        observe(ip, at, &mut sightings, &mut ports);
                        seen_on_network.insert(ip.to_owned());
                        let mut current = BTreeMap::new();
                        for port in host["ports"].as_array().into_iter().flatten() {
                            current.insert(
                                (
                                    port["protocol"].as_str().unwrap_or("").to_owned(),
                                    port["number"].as_u64().unwrap_or(0),
                                ),
                                port.clone(),
                            );
                        }
                        ports.insert(ip.to_owned(), current);
                        let old = evidence.entry(ip.to_owned()).or_default();
                        old.retain(|item| item["source"] != "nmap");
                        old.extend(host["device_roles"].as_array().into_iter().flatten().map(
                            |item| {
                                let mut item = item.clone();
                                item["source"] = json!("nmap");
                                item
                            },
                        ));
                        for pair in host["identities"].as_array().into_iter().flatten() {
                            if pair.get(0).and_then(Value::as_str) == Some("name") {
                                if let Some(name) = pair.get(1).and_then(Value::as_str) {
                                    names
                                        .entry(ip.to_owned())
                                        .or_default()
                                        .insert(name.to_owned());
                                }
                            }
                        }
                    }
                }
            }
            "osquery" | "managed-inventory" | "inventory-registry" | "audit-discovery"
            | "node-reports" | "network-summary" => {
                for host in summary["hosts"].as_array().into_iter().flatten() {
                    let Some(ip) = host["address"].as_str() else {
                        continue;
                    };
                    observe(
                        ip,
                        host["first_seen"].as_str().or(at),
                        &mut sightings,
                        &mut ports,
                    );
                    if matches!(source, "osquery" | "managed-inventory" | "audit-discovery") {
                        seen_on_network.insert(ip.to_owned());
                    }
                    if source == "managed-inventory" {
                        if let Some(id) = host["monitor_evidence"]["id"].as_str() {
                            inventory_reports.insert(ip.to_owned(), id.to_owned());
                        }
                    }
                    evidence.entry(ip.to_owned()).or_default().extend(
                        strings(&host["roles"]).map(|role| json!({"role": role, "source": source})),
                    );
                    for pair in host["identities"].as_array().into_iter().flatten() {
                        if pair.get(0).and_then(Value::as_str) == Some("name") {
                            if let Some(name) = pair.get(1).and_then(Value::as_str) {
                                names
                                    .entry(ip.to_owned())
                                    .or_default()
                                    .insert(name.to_owned());
                            }
                        }
                    }
                }
            }
            "audit-connection" => {
                for edge in summary["edges"].as_array().into_iter().flatten() {
                    let (Some(collector), Some(target)) =
                        (edge["collector"].as_str(), edge["target"].as_str())
                    else {
                        continue;
                    };
                    collectors.insert(collector.to_owned());
                    observe(
                        collector,
                        edge["first_seen"].as_str().or(at),
                        &mut sightings,
                        &mut ports,
                    );
                    observe(
                        target,
                        edge["first_seen"].as_str().or(at),
                        &mut sightings,
                        &mut ports,
                    );
                    seen_on_network.insert(target.to_owned());
                    names
                        .entry(collector.to_owned())
                        .or_default()
                        .insert("AuditLedger".into());
                    let pair = if address_key(collector) <= address_key(target) {
                        (collector.to_owned(), target.to_owned())
                    } else {
                        (target.to_owned(), collector.to_owned())
                    };
                    let transport = match edge["transport"].as_str().unwrap_or("") {
                        "rpc" => "WMI/RPC".into(),
                        "winrm" => "WinRM HTTPS".into(),
                        "winrm-http" => "WinRM HTTP".into(),
                        "ssh" => "OpenSSH".into(),
                        other => other.to_uppercase(),
                    };
                    let key = format!("audit-connection:{collector}:{transport}");
                    observed.entry(pair).or_default().insert(
                        key,
                        json!({"source": source, "packets": Value::Null, "connections": Value::Null,
                    "collector": collector, "target": target, "transport": transport}),
                    );
                }
            }
            _ => {
                for ip in strings(&summary["nodes"]) {
                    observe(ip, at, &mut sightings, &mut ports);
                    seen_on_network.insert(ip.to_owned());
                }
                for edge in summary["edges"].as_array().into_iter().flatten() {
                    let (Some(a), Some(b)) = (edge["a"].as_str(), edge["b"].as_str()) else {
                        continue;
                    };
                    observed.entry((a.to_owned(), b.to_owned())).or_default().insert(source.to_owned(), json!({
                        "source": source, "packets": edge["packets"], "connections": edge.get("connections").cloned().unwrap_or(Value::Null),
                    }));
                }
            }
        }
    }
    let mut addresses: Vec<_> = ports.keys().cloned().collect();
    addresses.sort_by(|a, b| {
        sightings
            .get(a)
            .unwrap_or(&"9999-12-31T23:59:59+00:00".into())
            .cmp(
                sightings
                    .get(b)
                    .unwrap_or(&"9999-12-31T23:59:59+00:00".into()),
            )
            .then(address_key(a).cmp(&address_key(b)))
    });
    let mut adjacent = BTreeMap::<String, BTreeSet<String>>::new();
    for ip in &addresses {
        adjacent.insert(ip.clone(), BTreeSet::new());
    }
    for (a, b) in observed.keys() {
        adjacent.entry(a.clone()).or_default().insert(b.clone());
        adjacent.entry(b.clone()).or_default().insert(a.clone());
    }
    let mut nodes = BTreeMap::<String, Value>::new();
    for ip in &addresses {
        let mut items = evidence.remove(ip).unwrap_or_default();
        items.sort_by(|a, b| {
            a["source"]
                .as_str()
                .cmp(&b["source"].as_str())
                .then(a["role"].as_str().cmp(&b["role"].as_str()))
        });
        let (mut role, mut selection) = choose_role(&items, overrides.get(ip));
        if collectors.contains(ip) && !overrides.contains_key(ip) {
            role = "server".into();
            selection = "automatic";
        }
        let mut node_names: Vec<_> = names.remove(ip).unwrap_or_default().into_iter().collect();
        node_names.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()).then(a.cmp(b)));
        let first_seen = sightings.get(ip);
        nodes.insert(ip.clone(), json!({
            "address": ip, "id": node_id(ip), "names": node_names, "ports": ports.get(ip).cloned().unwrap_or_default().into_values().collect::<Vec<_>>(),
            "degree": adjacent.get(ip).map_or(0, BTreeSet::len), "role": role, "collector": collectors.contains(ip),
            "seen_on_network": seen_on_network.contains(ip), "inventory_report": inventory_reports.get(ip), "first_seen": first_seen,
            "new": new_since.is_some_and(|new| first_seen.is_some_and(|at| at.as_str() >= new)), "role_selection": selection, "evidence": items,
        }));
    }
    let mut pairs: Vec<_> = observed.keys().cloned().collect();
    pairs.sort_by(|a, b| {
        address_key(&a.0)
            .cmp(&address_key(&b.0))
            .then(address_key(&a.1).cmp(&address_key(&b.1)))
    });
    let mut edges = Vec::new();
    for (a, b) in pairs {
        let observations: Vec<_> = observed[&(a.clone(), b.clone())]
            .values()
            .cloned()
            .collect();
        let single = observations.len() == 1;
        edges.push(json!({"a": a, "b": b, "observations": observations,
            "audit_only": observations.iter().all(|item| item["source"] == "audit-connection"),
            "packets": if single { observations[0]["packets"].clone() } else { Value::Null }}));
    }
    let mut remaining: BTreeSet<_> = addresses
        .iter()
        .filter(|ip| adjacent.get(*ip).is_some_and(|peers| !peers.is_empty()))
        .cloned()
        .collect();
    let mut roots = remaining.iter().cloned().collect::<Vec<_>>();
    roots.sort_by(|a, b| {
        (!collectors.contains(a))
            .cmp(&(!collectors.contains(b)))
            .then(adjacent[b].len().cmp(&adjacent[a].len()))
            .then(address_key(a).cmp(&address_key(b)))
    });
    let mut groups = Vec::new();
    for root in roots {
        if !remaining.contains(&root) {
            continue;
        }
        let levels = levels_from(&root, &adjacent);
        let members: BTreeSet<_> = levels.iter().flatten().cloned().collect();
        remaining.retain(|ip| !members.contains(ip));
        groups.push(layout(
            &levels,
            &edges
                .iter()
                .filter(|edge| members.contains(edge["a"].as_str().unwrap_or("")))
                .cloned()
                .collect::<Vec<_>>(),
            &nodes,
        ));
    }
    groups.sort_by(|a: &Value, b: &Value| {
        b["nodes"]
            .as_array()
            .map_or(0, Vec::len)
            .cmp(&a["nodes"].as_array().map_or(0, Vec::len))
            .then(
                address_key(a["nodes"][0]["address"].as_str().unwrap_or("")).cmp(&address_key(
                    b["nodes"][0]["address"].as_str().unwrap_or(""),
                )),
            )
    });
    json!({"nodes": addresses.iter().map(|ip| nodes[ip].clone()).collect::<Vec<_>>(), "groups": groups,
        "isolated": addresses.iter().filter(|ip| adjacent.get(*ip).is_some_and(BTreeSet::is_empty)).map(|ip| nodes[ip].clone()).collect::<Vec<_>>(), "edges": edges})
}

fn levels_from(root: &str, adjacent: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    let mut levels = Vec::<Vec<String>>::new();
    let mut seen = BTreeSet::from([root.to_owned()]);
    let mut pending = VecDeque::from([(root.to_owned(), 0_usize)]);
    while let Some((ip, depth)) = pending.pop_front() {
        if depth == levels.len() {
            levels.push(Vec::new());
        }
        levels[depth].push(ip.clone());
        let mut neighbours: Vec<_> = adjacent
            .get(&ip)
            .into_iter()
            .flatten()
            .filter(|peer| !seen.contains(*peer))
            .cloned()
            .collect();
        neighbours.sort_by_key(|ip| address_key(ip));
        for peer in neighbours {
            pending.push_back((peer.clone(), depth + 1));
            seen.insert(peer);
        }
    }
    for depth in 1..levels.len() {
        let previous: BTreeMap<_, _> = levels[depth - 1]
            .iter()
            .enumerate()
            .map(|(index, ip)| (ip.clone(), index))
            .collect();
        let parents = |ip: &String| {
            let values: Vec<_> = adjacent
                .get(ip)
                .into_iter()
                .flatten()
                .filter_map(|peer| previous.get(peer))
                .collect();
            if values.is_empty() {
                0.0
            } else {
                values.iter().map(|index| **index as f64).sum::<f64>() / values.len() as f64
            }
        };
        levels[depth].sort_by(|a, b| {
            parents(a)
                .partial_cmp(&parents(b))
                .unwrap_or(Ordering::Equal)
                .then(address_key(a).cmp(&address_key(b)))
        });
    }
    levels
}

fn edge_paths(edges: &[Value], placed: &BTreeMap<String, Value>, zoned: bool) -> Vec<Value> {
    let mut row_positions = BTreeMap::new();
    if zoned {
        let mut rows = BTreeMap::<i64, Vec<&Value>>::new();
        for node in placed.values() {
            rows.entry(node["y"].as_f64().unwrap_or(0.0) as i64)
                .or_default()
                .push(node);
        }
        for row in rows.values_mut() {
            row.sort_by(|a, b| {
                a["x"]
                    .as_f64()
                    .partial_cmp(&b["x"].as_f64())
                    .unwrap_or(Ordering::Equal)
            });
            for (index, node) in row.iter().enumerate() {
                row_positions.insert(node["address"].as_str().unwrap_or("").to_owned(), index);
            }
        }
    }
    edges
        .iter()
        .filter_map(|edge| {
            let a = placed.get(edge["a"].as_str()?)?;
            let b = placed.get(edge["b"].as_str()?)?;
            let (ax, ay, bx, by) = (
                a["x"].as_f64()?,
                a["y"].as_f64()?,
                b["x"].as_f64()?,
                b["y"].as_f64()?,
            );
            let mut edge = edge.clone();
            if zoned && edge["audit_only"].as_bool().unwrap_or(false) {
                let origin = placed.get(edge["observations"][0]["collector"].as_str()?)?;
                let target = if origin["address"] == a["address"] {
                    b
                } else {
                    a
                };
                let (ox, oy, tx, ty) = (
                    origin["x"].as_f64()?,
                    origin["y"].as_f64()?,
                    target["x"].as_f64()?,
                    target["y"].as_f64()?,
                );
                if ty > oy + 70.0 {
                    let (start, end) = (oy + 63.0, ty - 21.0);
                    let middle = (start + end) / 2.0;
                    edge["path"] = json!(format!(
                        "M {ox} {start} C {ox} {middle}, {tx} {middle}, {tx} {end}"
                    ));
                    return Some(edge);
                }
            }
            if zoned && ay == by {
                let span = row_positions
                    .get(a["address"].as_str().unwrap_or(""))
                    .copied()
                    .unwrap_or(0)
                    .abs_diff(
                        row_positions
                            .get(b["address"].as_str().unwrap_or(""))
                            .copied()
                            .unwrap_or(0),
                    );
                if span > 1 {
                    let turn = if ax < bx { 30.0 } else { -30.0 };
                    let lane = ay - 40.0 - (18.min(6 * (span - 2))) as f64;
                    edge["path"] = json!(format!(
                        "M {ax} {ay} Q {ax} {lane}, {} {lane} H {} Q {bx} {lane}, {bx} {by}",
                        ax + turn,
                        bx - turn
                    ));
                    return Some(edge);
                }
            }
            let mut mid = (ax + bx) / 2.0;
            if ax == bx {
                mid += 85.0;
            }
            edge["path"] = json!(format!("M {ax} {ay} C {mid} {ay}, {mid} {by}, {bx} {by}"));
            Some(edge)
        })
        .collect()
}

fn layout(levels: &[Vec<String>], edges: &[Value], nodes: &BTreeMap<String, Value>) -> Value {
    let tallest = levels.iter().map(Vec::len).max().unwrap_or(0);
    let mut placed = BTreeMap::new();
    for (column, level) in levels.iter().enumerate() {
        let offset = (tallest - level.len()) as f64 * 113.0 / 2.0;
        for (row, ip) in level.iter().enumerate() {
            let mut node = nodes[ip].clone();
            node["x"] = json!(175.0 + column as f64 * 255.0);
            node["y"] = json!(48.0 + offset + row as f64 * 113.0);
            placed.insert(ip.clone(), node);
        }
    }
    json!({"width": (levels.len().saturating_sub(1) * 255 + 350), "height": tallest * 113 + 54,
        "nodes": placed.values().cloned().collect::<Vec<_>>(), "edges": edge_paths(edges, &placed, false)})
}

pub(crate) fn layout_zones(graph: &Value, declared: &[String]) -> Value {
    let mut networks: Vec<IpNet> = declared
        .iter()
        .filter_map(|network| network.parse().ok())
        .collect();
    networks.sort_by_key(|network| std::cmp::Reverse(network.prefix_len()));
    networks.dedup();
    let mut regions = BTreeMap::<IpNet, Vec<Value>>::new();
    for node in graph["nodes"].as_array().into_iter().flatten() {
        let Ok(ip) = node["address"].as_str().unwrap_or("").parse::<IpAddr>() else {
            continue;
        };
        let prefix = networks
            .iter()
            .find(|network| network.contains(&ip))
            .cloned()
            .unwrap_or_else(|| {
                IpNet::new(ip, if ip.is_ipv4() { 24 } else { 64 })
                    .expect("standard network prefix")
                    .trunc()
            });
        regions.entry(prefix).or_default().push(node.clone());
    }
    if regions.is_empty() {
        return Value::Null;
    }
    let mut ordered: Vec<_> = regions.keys().cloned().collect();
    ordered.sort_by(|a, b| {
        let first = |network: &IpNet| {
            regions[network]
                .iter()
                .filter_map(|node| node["first_seen"].as_str())
                .min()
                .unwrap_or("")
        };
        first(a)
            .cmp(first(b))
            .then(address_key(&a.network().to_string()).cmp(&address_key(&b.network().to_string())))
            .then(a.prefix_len().cmp(&b.prefix_len()))
    });
    let (lanes, zone_width, row_height, gutter) = (3_usize, 504.0, 124.0, 18.0);
    let mut placed = BTreeMap::new();
    let mut zones = Vec::new();
    for (column, network) in ordered.iter().enumerate() {
        let x = gutter + column as f64 * (zone_width + gutter);
        let members = &regions[network];
        let anchor = members
            .iter()
            .find(|node| node["collector"].as_bool().unwrap_or(false));
        if let Some(anchor) = anchor {
            let mut node = anchor.clone();
            node["x"] = json!(x + zone_width / 2.0);
            node["y"] = json!(gutter + 68.0);
            placed.insert(anchor["address"].as_str().unwrap_or("").to_owned(), node);
        }
        let others: Vec<_> = members
            .iter()
            .filter(|node| anchor.is_none_or(|anchor| node["address"] != anchor["address"]))
            .collect();
        for (index, item) in others.iter().enumerate() {
            let (row, lane) = (index / lanes, index % lanes);
            let mut node = (*item).clone();
            node["x"] = json!(x + 96.0 + lane as f64 * 156.0);
            node["y"] = json!(gutter + 162.0 + row as f64 * row_height);
            placed.insert(node["address"].as_str().unwrap_or("").to_owned(), node);
        }
        let height = if others.is_empty() {
            142.0
        } else {
            236.0 + ((others.len() - 1) / lanes) as f64 * row_height
        };
        zones.push(json!({"label": network.to_string(), "declared": networks.contains(network), "count": members.len(),
            "x": x, "y": gutter, "width": zone_width, "height": height}));
    }
    let height = zones
        .iter()
        .filter_map(|zone| zone["height"].as_f64())
        .fold(0.0, f64::max)
        + 2.0 * gutter;
    json!({"width": zones.len() as f64 * (zone_width + gutter) + gutter, "height": height, "zones": zones,
        "nodes": placed.values().cloned().collect::<Vec<_>>(), "edges": edge_paths(graph["edges"].as_array().map_or(&[], Vec::as_slice), &placed, true)})
}

pub(crate) fn assign_role(
    user: &crate::sessions::Session,
    project: &str,
    ip: &str,
    role: &str,
) -> Result<(), AuthError> {
    if !matches!(
        role,
        "auto" | "workstation" | "server" | "switch" | "firewall" | "unknown"
    ) {
        return Err(invalid("Выберите тип устройства."));
    }
    let ip = network::address(ip)?.to_string();
    let mut db = crate::db::connect_from_environment()?;
    let mut tx = db.transaction()?;
    network::require_write(&mut tx, user, project).map_err(|error| match error {
        AuthError::InvalidInput(message) if message == "Для импорта выберите рабочий проект." => {
            invalid("Для назначения типа выберите рабочий проект.")
        }
        other => other,
    })?;
    let row = if role == "auto" {
        tx.query_opt("DELETE FROM network_device_roles WHERE project_id = $1::text::uuid AND address = $2::text::inet RETURNING id::text", &[&project, &ip])?
    } else {
        tx.query_opt("INSERT INTO network_device_roles(project_id, address, role, submitter) VALUES ($1::text::uuid, $2::text::inet, $3, $4::text::uuid)
            ON CONFLICT (project_id, address) DO UPDATE SET role = excluded.role, submitter = excluded.submitter, updated_at = now() RETURNING id::text",
            &[&project, &ip, &role, &user.id])?
    };
    if let Some(row) = row {
        let id: String = row.get(0);
        tx.execute(
            "INSERT INTO audit_events(project_id, user_id, event, object_id)
            VALUES ($1::text::uuid, $2::text::uuid, 'network_device_role_changed', $3::text::uuid)",
            &[&project, &user.id, &id],
        )?;
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn coverage_respects_zero_counts_policy_only_reports_and_latest_eligible_row() {
        let mut db = crate::db::connect_from_environment().unwrap();
        let mut tx = db.transaction().unwrap();
        tx.batch_execute(
            "CREATE TEMP TABLE oval_reports (
                id uuid DEFAULT gen_random_uuid(), project_id uuid, asset text,
                created_at timestamptz DEFAULT now(), collector_evidence jsonb, report jsonb
             ) ON COMMIT DROP;
             CREATE TEMP TABLE applicability_reports (
                id uuid DEFAULT gen_random_uuid(), project_id uuid, asset text,
                created_at timestamptz DEFAULT now(), collector_evidence jsonb,
                inventory jsonb, results jsonb
             ) ON COMMIT DROP;",
        )
        .unwrap();
        let project = "12345678-1234-1234-1234-123456789012";
        let cases = [
            ("zero", json!({"counts":{"true":1,"unknown":0,"error":0,"not evaluated":0,"unclassified":0}}), true),
            ("unknown", json!({"counts":{"false":3,"unknown":1}}), false),
            ("empty", json!({"counts":{"true":0}}), false),
            ("policy", json!({"policy_results":[{"result":"false"}]}), true),
            ("partial", json!({"counts":{"true":1},"policy_results":[{"result":"not evaluated"}]}), false),
            ("invalid", json!({"counts":{"true":"invalid"},"policy_results":null}), false),
        ];
        for (asset, report, _) in &cases {
            tx.execute(
                "INSERT INTO oval_reports(project_id,asset,report) VALUES($1::text::uuid,$2,$3)",
                &[&project, asset, report],
            )
            .unwrap();
        }
        for (project_id, method, age) in [
            (project, "synthetic", 1),
            (project, "authenticated_export", 2),
            ("12345678-1234-1234-1234-123456789013", "authenticated_export", 0),
        ] {
            tx.execute(
                "INSERT INTO applicability_reports(project_id,asset,created_at,inventory,results)
                 VALUES($1::text::uuid,'mixed',now()-make_interval(mins=>$2),$3,$4)",
                &[&project_id, &age, &json!({"method":method,"completeness":"complete","captured_at":age.to_string()}),
                  &json!([{"status":"unaffected"}])],
            )
            .unwrap();
        }
        let rows = latest_reports(&mut tx, project).unwrap();
        assert_eq!(rows.len(), cases.len() + 1);
        for (asset, _, expected) in cases {
            assert_eq!(rows[asset]["complete"], expected, "{asset}");
        }
        assert_eq!(rows["mixed"]["checked_at"], "2");
        assert_eq!(rows["mixed"]["complete"], true);
        tx.rollback().unwrap();
    }

    #[test]
    fn typed_nodes_and_multiple_observations_are_deterministic() {
        let reports = vec![
            json!({"source": "wireshark-ipv4", "summary": {"nodes": ["192.0.2.10", "192.0.2.20"], "edges": [{"a": "192.0.2.10", "b": "192.0.2.20", "packets": 16}]}}),
            json!({"source": "zeek-conn", "summary": {"nodes": ["192.0.2.10", "192.0.2.20"], "edges": [{"a": "192.0.2.10", "b": "192.0.2.20", "packets": 28, "connections": 2}]}}),
            json!({"source": "osquery", "summary": {"hosts": [{"address": "192.0.2.10", "roles": ["workstation"]}]}}),
        ];
        let graph = build(&reports, &BTreeMap::new(), None);
        assert_eq!(graph["nodes"][0]["role"], "workstation");
        assert!(graph["edges"][0]["packets"].is_null());
        assert_eq!(
            graph["edges"][0]["observations"].as_array().unwrap().len(),
            2
        );
        let reversed: Vec<_> = reports.into_iter().rev().collect();
        assert_eq!(
            build(&reversed, &BTreeMap::new(), None)["edges"],
            graph["edges"]
        );
    }

    #[test]
    fn longest_declared_zone_is_used() {
        let graph = build(
            &[
                json!({"source": "wireshark-ipv4", "summary": {"nodes": ["192.0.2.1", "192.0.2.20"],
            "edges": [{"a": "192.0.2.1", "b": "192.0.2.20", "packets": 1}]}}),
            ],
            &BTreeMap::new(),
            None,
        );
        let zones = layout_zones(&graph, &["192.0.2.0/24".into(), "192.0.2.0/28".into()]);
        assert_eq!(zones["zones"].as_array().unwrap().len(), 2);
        assert_eq!(zones["zones"][0]["label"], "192.0.2.0/24");
        assert!(
            zones["edges"][0]["path"]
                .as_str()
                .unwrap()
                .starts_with("M ")
        );
    }
}
