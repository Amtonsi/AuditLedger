use crate::auth::AuthError;
use postgres::GenericClient;
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(crate) fn dns_name(value: Option<&str>) -> String {
    let value = match idna::domain_to_ascii(value.unwrap_or("").trim().trim_end_matches('.')) {
        Ok(value) => value.to_lowercase(),
        Err(_) => return String::new(),
    };
    if value.is_empty() || value.len() > 253 || value.parse::<std::net::IpAddr>().is_ok() {
        return String::new();
    }
    let valid = value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && label.starts_with(|ch: char| ch.is_ascii_alphanumeric())
            && label.ends_with(|ch: char| ch.is_ascii_alphanumeric())
    });
    if valid { value } else { String::new() }
}

pub(crate) fn netbios_name(value: Option<&str>) -> String {
    let value = value.unwrap_or("").trim().to_uppercase();
    if !value.is_empty()
        && value.chars().count() <= 15
        && value
            .chars()
            .all(|ch| ch.is_alphanumeric() || matches!(ch, '-' | '_'))
    {
        value
    } else {
        String::new()
    }
}

fn snapshot_names(row: &postgres::Row) -> Value {
    let hostname: String = row.get(2);
    let supplied_dns: Option<String> = row.get(4);
    let supplied_netbios: Option<String> = row.get(5);
    let dns = dns_name(supplied_dns.as_deref());
    let netbios = netbios_name(supplied_netbios.as_deref());
    json!({"dns_name": dns, "netbios_name": if netbios.is_empty() { netbios_name(Some(&hostname)) } else { netbios }})
}

fn matches(observed: &[String], snapshot: &Value) -> bool {
    let names: std::collections::BTreeSet<String> = observed
        .iter()
        .map(|name| {
            let dns = dns_name(Some(name));
            if dns.is_empty() {
                netbios_name(Some(name)).to_lowercase()
            } else {
                dns
            }
        })
        .filter(|name| !name.is_empty())
        .collect();
    if names.is_empty() {
        return true;
    }
    let dns = snapshot["dns_name"].as_str().unwrap_or("");
    let full: std::collections::BTreeSet<_> = names
        .iter()
        .filter(|name| name.contains('.'))
        .cloned()
        .collect();
    if !full.is_empty() && dns.contains('.') {
        return full.contains(dns);
    }
    let labels: std::collections::BTreeSet<_> = names
        .iter()
        .map(|name| name.split('.').next().unwrap_or("").to_owned())
        .collect();
    let short = snapshot["netbios_name"].as_str().unwrap_or("");
    let normalized_short = dns_name(Some(short));
    let supplied = [
        dns.split('.').next().unwrap_or(""),
        if normalized_short.is_empty() {
            &short.to_lowercase()
        } else {
            &normalized_short
        },
    ];
    supplied
        .into_iter()
        .filter(|name| !name.is_empty())
        .any(|name| labels.contains(name))
}

pub(crate) fn enrich(
    db: &mut impl GenericClient,
    project: &str,
    nodes: &mut [Value],
) -> Result<(), AuthError> {
    if nodes.is_empty() {
        return Ok(());
    }
    let rows = db.query("SELECT DISTINCT ON (asset) id::text, host(asset), hostname, device_role, dns_name, netbios_name
        FROM managed_inventory_snapshots WHERE project_id = $1::text::uuid AND transport = 'offline' AND origin_snapshot_id IS NULL
        ORDER BY asset, captured_at DESC, id DESC", &[&project])?;
    let snapshots: BTreeMap<String, postgres::Row> = rows
        .into_iter()
        .map(|row| (row.get::<_, &str>(1).to_owned(), row))
        .collect();
    for node in nodes {
        let address = node["address"].as_str().unwrap_or("");
        let Some(snapshot) = snapshots.get(address) else {
            continue;
        };
        if node["collector"].as_bool().unwrap_or(false)
            || !node["seen_on_network"].as_bool().unwrap_or(false)
        {
            continue;
        }
        let names = snapshot_names(snapshot);
        let observed: Vec<String> = node["names"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|name| *name != address)
            .map(str::to_owned)
            .collect();
        if !matches(&observed, &names) {
            node["snapshot_name_conflict"] = names;
            continue;
        }
        let known_dns = observed
            .iter()
            .map(|name| dns_name(Some(name)))
            .find(|name| name.contains('.'))
            .unwrap_or_default();
        let snapshot_dns = names["dns_name"].as_str().unwrap_or("");
        node["folder_inventory"] = json!({"id": snapshot.get::<_, &str>(0), "dns_name": if known_dns.is_empty() { snapshot_dns } else { &known_dns },
            "netbios_name": names["netbios_name"], "dns_from_folder": !snapshot_dns.is_empty() && known_dns.is_empty()});
        if node["role_selection"].as_str() == Some("missing") {
            let role: Option<&str> = snapshot.get(3);
            if let Some(role @ ("workstation" | "server")) = role {
                node["role"] = json!(role);
                node["role_selection"] = json!("automatic");
                node["evidence"]
                    .as_array_mut()
                    .expect("evidence array")
                    .push(json!({"source": "folder-snapshot", "role": role}));
            }
        }
        if node["names"].as_array().is_some_and(Vec::is_empty) {
            let hostname = names["netbios_name"].as_str().unwrap_or("");
            let hostname = if hostname.is_empty() {
                snapshot_dns
            } else {
                hostname
            };
            if !hostname.is_empty() {
                node["names"] = json!([hostname]);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_dns_suffix_disagreement_but_matches_short_names() {
        let snapshot = json!({"dns_name": "vm01.example.test", "netbios_name": "VM01"});
        assert!(matches(&["vm01.other.test".into()], &snapshot) == false);
        assert!(matches(&["vm01".into()], &snapshot));
        assert_eq!(dns_name(Some("192.0.2.10")), "");
        assert_eq!(dns_name(Some("ПРИМЕР.РФ.")), "xn--e1afmkfd.xn--p1ai");
        assert_eq!(netbios_name(Some("vm01.example.test")), "");
    }
}
