use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use postgres::GenericClient;
use quick_xml::{Reader, events::Event};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{auth::AuthError, canonical, projects, sessions::Session};

pub(crate) const MAX_REPORT: usize = 240 * 1024;
pub(crate) const SOURCES: &[&str] = &[
    "nmap",
    "wireshark",
    "wireshark-ipv4",
    "wireshark-ipv6",
    "zeek-conn",
    "osquery",
];
pub(crate) const MONITOR_STATUSES: &str = r#"{
    "changed": ["error", "Изменилась идентификация"], "new": ["unknown", "Вне эталона"],
    "missing": ["skipped", "Нет в текущих данных"], "known": ["completed", "В эталоне"],
    "unreviewed": ["skipped", "Требуется эталон"]
}"#;

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}
fn malformed() -> AuthError {
    invalid("Не удалось прочитать отчёт. Проверьте формат файла.")
}

pub(crate) fn address(value: &str) -> Result<IpAddr, AuthError> {
    if value.contains('%') || value.len() > 64 {
        return Err(invalid("Ожидается один IPv4- или IPv6-адрес."));
    }
    value
        .trim()
        .parse()
        .map_err(|_| invalid("Некорректный IP-адрес в данных наблюдения."))
}

fn address_key(value: &str) -> (u8, std::net::IpAddr) {
    let ip = value
        .parse::<IpAddr>()
        .unwrap_or(IpAddr::from([0, 0, 0, 0]));
    (if ip.is_ipv4() { 4 } else { 6 }, ip)
}

fn unsigned(value: &str, upper: u64) -> Result<u64, AuthError> {
    if value.is_empty() || value.len() > 15 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid("Некорректное числовое поле отчёта."));
    }
    value
        .parse::<u64>()
        .ok()
        .filter(|number| *number <= upper)
        .ok_or_else(|| invalid("Некорректное числовое поле отчёта."))
}

fn identity(hostname: Option<&str>, mac: Option<&str>) -> Vec<(String, String)> {
    let mut result = Vec::new();
    if let Some(name) = hostname.map(|value| value.trim().trim_end_matches('.').to_lowercase()) {
        if !name.is_empty()
            && name.len() <= 160
            && name
                .chars()
                .all(|ch| ch.is_alphanumeric() || ".-_".contains(ch))
        {
            result.push(("name".into(), name));
        }
    }
    if let Some(value) = mac.map(|value| value.trim().to_lowercase().replace('-', ":")) {
        let valid = value.len() == 17
            && value.split(':').count() == 7
            && value
                .split(':')
                .all(|part| part.len() == 2 && part.bytes().all(|ch| ch.is_ascii_hexdigit()));
        if valid && value != "00:00:00:00:00:00" && value != "ff:ff:ff:ff:ff:ff" {
            result.push(("mac".into(), value));
        }
    }
    result
}

fn windows_roles(name: &str) -> BTreeSet<&'static str> {
    let name = name.to_lowercase();
    let mut roles = BTreeSet::new();
    for version in [
        "windows 7",
        "windows 8",
        "windows 10",
        "windows 11",
        "windows vista",
        "windows xp",
    ] {
        if name
            .split(|ch: char| !(ch.is_alphanumeric() || ch == '.'))
            .collect::<Vec<_>>()
            .join(" ")
            .contains(version)
            || name.contains(&format!("{version} "))
            || name.ends_with(version)
        {
            roles.insert("workstation");
            break;
        }
    }
    if name.contains("windows server") || (name.contains("windows ") && name.contains(" server")) {
        roles.insert("server");
    }
    roles
}

fn osquery_roles(platform: &str, name: &str) -> BTreeSet<&'static str> {
    if platform.eq_ignore_ascii_case("windows") {
        return windows_roles(name);
    }
    let lower = name.to_lowercase();
    if lower.starts_with("ubuntu server") || lower.starts_with("fedora server") {
        BTreeSet::from(["server"])
    } else if lower.starts_with("ubuntu desktop")
        || lower.starts_with("fedora workstation")
        || lower.starts_with("linux mint")
    {
        BTreeSet::from(["workstation"])
    } else {
        BTreeSet::new()
    }
}

#[derive(Default)]
struct XmlNode {
    name: String,
    attributes: BTreeMap<String, String>,
    children: Vec<XmlNode>,
}

impl XmlNode {
    fn attribute(&self, name: &str) -> &str {
        self.attributes.get(name).map(String::as_str).unwrap_or("")
    }
    fn child(&self, name: &str) -> Option<&XmlNode> {
        self.children.iter().find(|node| node.name == name)
    }
    fn children<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a XmlNode> {
        self.children.iter().filter(move |node| node.name == name)
    }
    fn path(&self, path: &[&str]) -> Option<&XmlNode> {
        let mut node = self;
        for name in path {
            node = node.child(name)?;
        }
        Some(node)
    }
}

fn xml(content: &str) -> Result<XmlNode, AuthError> {
    let content =
        content
            .replacen("<!DOCTYPE nmaprun>\r\n", "", 1)
            .replacen("<!DOCTYPE nmaprun>\n", "", 1);
    if content.contains("<!DOCTYPE") || content.contains("<!ENTITY") {
        return Err(malformed());
    }
    let mut reader = Reader::from_str(&content);
    reader.config_mut().check_end_names = true;
    reader.config_mut().allow_dangling_amp = false;
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut root = None;
    loop {
        match reader.read_event() {
            Ok(Event::Start(start)) => {
                let mut node = XmlNode {
                    name: String::from_utf8_lossy(start.name().as_ref()).into_owned(),
                    ..Default::default()
                };
                for attribute in start.attributes().with_checks(true) {
                    let attribute = attribute.map_err(|_| malformed())?;
                    let key = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
                    let value = attribute
                        .unescape_value()
                        .map_err(|_| malformed())?
                        .into_owned();
                    node.attributes.insert(key, value);
                }
                stack.push(node);
            }
            Ok(Event::Empty(start)) => {
                let mut node = XmlNode {
                    name: String::from_utf8_lossy(start.name().as_ref()).into_owned(),
                    ..Default::default()
                };
                for attribute in start.attributes().with_checks(true) {
                    let attribute = attribute.map_err(|_| malformed())?;
                    let key = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
                    let value = attribute
                        .unescape_value()
                        .map_err(|_| malformed())?
                        .into_owned();
                    node.attributes.insert(key, value);
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else if root.replace(node).is_some() {
                    return Err(malformed());
                }
            }
            Ok(Event::End(_)) => {
                let node = stack.pop().ok_or_else(malformed)?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else if root.replace(node).is_some() {
                    return Err(malformed());
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(_) => return Err(malformed()),
        }
        if stack.len() > 64 {
            return Err(malformed());
        }
    }
    if !stack.is_empty() {
        return Err(malformed());
    }
    root.ok_or_else(malformed)
}

fn nmap(content: &str) -> Result<Value, AuthError> {
    let root = xml(content)?;
    if root.name != "nmaprun" || root.attribute("scanner") != "nmap" {
        return Err(invalid("Выберите XML-отчёт Nmap."));
    }
    let hosts: Vec<_> = root.children("host").collect();
    if hosts.len() > 256 {
        return Err(invalid("Отчёт содержит больше 256 узлов."));
    }
    let mut results = Vec::new();
    for host in &hosts {
        if host.child("status").map(|node| node.attribute("state")) != Some("up") {
            continue;
        }
        let mut addresses = Vec::<String>::new();
        let mut identities = BTreeSet::new();
        for item in host.children("address") {
            let kind = item.attribute("addrtype");
            if kind == "mac" {
                identities.extend(identity(None, Some(item.attribute("addr"))));
                continue;
            }
            if !matches!(kind, "ipv4" | "ipv6") {
                continue;
            }
            let raw = item
                .attributes
                .get("addr")
                .ok_or_else(|| invalid("Некорректный IP-адрес в отчёте Nmap."))?;
            let ip = address(raw).map_err(|_| invalid("Некорректный IP-адрес в отчёте Nmap."))?;
            if kind != if ip.is_ipv4() { "ipv4" } else { "ipv6" } {
                return Err(invalid("Некорректный IP-адрес в отчёте Nmap."));
            }
            let text = ip.to_string();
            if !addresses.contains(&text) {
                addresses.push(text);
            }
        }
        if addresses.is_empty() {
            continue;
        }
        let mut ports = BTreeMap::<(String, u64), Value>::new();
        if let Some(all) = host.child("ports") {
            for port in all.children("port") {
                let protocol = port.attribute("protocol");
                if port.child("state").map(|node| node.attribute("state")) != Some("open")
                    || !matches!(protocol, "tcp" | "udp" | "sctp")
                {
                    continue;
                }
                let number = unsigned(port.attribute("portid"), 65535)?;
                let service = port.child("service");
                let name = service.map(|node| node.attribute("name")).unwrap_or("");
                let valid_name = !name.is_empty()
                    && name.len() <= 80
                    && name
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || b"_./+-".contains(&ch));
                let method = service
                    .map(|node| node.attribute("method"))
                    .filter(|method| matches!(*method, "probed" | "table"));
                ports.insert(
                    (protocol.to_owned(), number),
                    json!({
                        "protocol": protocol, "number": number,
                        "service": if valid_name { Some(name) } else { None }, "method": method,
                    }),
                );
            }
        }
        if let Some(names) = host.child("hostnames") {
            for name in names.children("hostname") {
                identities.extend(identity(Some(name.attribute("name")), None));
            }
        }
        let mut record =
            json!({"addresses": addresses, "ports": ports.into_values().collect::<Vec<_>>()});
        if !identities.is_empty() {
            record["identities"] = Value::Array(
                identities
                    .into_iter()
                    .map(|(kind, value)| json!([kind, value]))
                    .collect(),
            );
        }
        let mut roles = BTreeMap::<&str, u64>::new();
        if let Some(os) = host.child("os") {
            for matched in os.children("osmatch") {
                for class in matched.children("osclass") {
                    let Ok(accuracy) = class.attribute("accuracy").parse::<u64>() else {
                        continue;
                    };
                    if !accuracy.eq(&90) && !(91..=100).contains(&accuracy) {
                        continue;
                    }
                    let kind = class.attribute("type").to_lowercase();
                    let mut selected = BTreeSet::new();
                    match kind.as_str() {
                        "switch" => {
                            selected.insert("switch");
                        }
                        "firewall" => {
                            selected.insert("firewall");
                        }
                        "proxy server" | "terminal server" | "server" => {
                            selected.insert("server");
                        }
                        "general purpose"
                            if class.attribute("osfamily").eq_ignore_ascii_case("windows") =>
                        {
                            selected.extend(windows_roles(matched.attribute("name")));
                        }
                        _ => {}
                    }
                    for role in selected {
                        roles
                            .entry(role)
                            .and_modify(|old| *old = (*old).max(accuracy))
                            .or_insert(accuracy);
                    }
                }
            }
        }
        if !roles.is_empty() {
            record["device_roles"] = Value::Array(
                roles
                    .into_iter()
                    .map(|(role, accuracy)| json!({"role": role, "accuracy": accuracy}))
                    .collect(),
            );
        }
        results.push(record);
    }
    let finished = root.path(&["runstats", "finished"]);
    if hosts.is_empty() && finished.is_none() {
        return Err(invalid(
            "В отчёте Nmap отсутствуют узлы и сведения о завершении.",
        ));
    }
    Ok(
        json!({"hosts": results, "complete": finished.is_some_and(|node| node.attribute("exit") == "success")}),
    )
}

fn csv_rows(content: &str) -> Result<Vec<csv::StringRecord>, AuthError> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(false)
        .trim(csv::Trim::All)
        .from_reader(content.as_bytes());
    let headers = reader.headers().map_err(|_| malformed())?.clone();
    let mut rows = vec![headers];
    for row in reader.records() {
        rows.push(row.map_err(|_| malformed())?);
    }
    Ok(rows)
}

fn conversations(content: &str, version: u8) -> Result<Value, AuthError> {
    let mut rows = csv_rows(content)?.into_iter();
    let header = rows.next().ok_or_else(|| {
        invalid("Ожидается CSV Wireshark с колонками Address A, Address B и Packets.")
    })?;
    let headers: Vec<_> = header
        .iter()
        .map(|value| value.trim().to_lowercase())
        .collect();
    let required = ["address a", "address b", "packets"];
    if required
        .iter()
        .any(|name| headers.iter().filter(|field| field == name).count() != 1)
    {
        return Err(invalid(
            "Ожидается CSV Wireshark с колонками Address A, Address B и Packets.",
        ));
    }
    let indexes = required.map(|name| headers.iter().position(|field| field == name).unwrap());
    let mut nodes = BTreeSet::new();
    let mut pairs = BTreeMap::<(String, String), u64>::new();
    let mut count = 0;
    for row in rows {
        if row.is_empty() {
            continue;
        }
        count += 1;
        if count > 1024 || row.len() != header.len() {
            return Err(invalid(
                "Некорректная строка CSV или больше 1024 наблюдений.",
            ));
        }
        let a = address(&row[indexes[0]]).map_err(|_| {
            invalid("Выберите правильную версию IP и отключите разрешение имён в Wireshark.")
        })?;
        let b = address(&row[indexes[1]]).map_err(|_| {
            invalid("Выберите правильную версию IP и отключите разрешение имён в Wireshark.")
        })?;
        if (a.is_ipv4() && version != 4)
            || (b.is_ipv4() && version != 4)
            || (a.is_ipv6() && version != 6)
            || (b.is_ipv6() && version != 6)
        {
            return Err(invalid(
                "Выберите правильную версию IP и отключите разрешение имён в Wireshark.",
            ));
        }
        let mut packets = row[indexes[2]].trim().to_owned();
        let bytes: Vec<_> = packets.split(',').collect();
        if bytes.len() > 1
            && bytes[0].len() <= 3
            && !bytes[0].is_empty()
            && bytes[0].bytes().all(|ch| ch.is_ascii_digit())
            && bytes[1..]
                .iter()
                .all(|part| part.len() == 3 && part.bytes().all(|ch| ch.is_ascii_digit()))
        {
            packets = bytes.concat();
        }
        let packets = unsigned(&packets, 10_u64.pow(15) - 1)?;
        if packets == 0 {
            continue;
        }
        let (a, b) = if a <= b { (a, b) } else { (b, a) };
        nodes.insert(a.to_string());
        nodes.insert(b.to_string());
        if a != b {
            *pairs.entry((a.to_string(), b.to_string())).or_default() += packets;
        }
    }
    if count == 0 {
        return Err(invalid("Таблица соединений Wireshark пуста."));
    }
    Ok(json!({
        "nodes": nodes,
        "edges": pairs.into_iter().map(|((a, b), packets)| json!({"a": a, "b": b, "packets": packets})).collect::<Vec<_>>(),
    }))
}

fn zeek(content: &str) -> Result<Value, AuthError> {
    let lines: Vec<_> = content
        .split('\n')
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .collect();
    if !(1..=1024).contains(&lines.len()) {
        return Err(invalid("Ожидается от 1 до 1024 записей Zeek conn.log."));
    }
    let mut nodes = BTreeSet::new();
    let mut pairs = BTreeMap::<(String, String), Value>::new();
    let mut established = Vec::new();
    for (index, line) in &lines {
        let row: Value = serde_json::from_str(line).map_err(|_| malformed())?;
        let object = row
            .as_object()
            .ok_or_else(|| invalid("Ожидается журнал Zeek conn.log в JSON Lines."))?;
        if !object.contains_key("id.orig_h") || !object.contains_key("id.resp_h") {
            return Err(invalid("Ожидается журнал Zeek conn.log в JSON Lines."));
        }
        let src = address(row["id.orig_h"].as_str().unwrap_or(""))?;
        let dst = address(row["id.resp_h"].as_str().unwrap_or(""))?;
        let counts = [row.get("orig_pkts"), row.get("resp_pkts")];
        let mut parsed_counts = [None, None];
        for (index, item) in counts.into_iter().enumerate() {
            parsed_counts[index] = match item {
                None | Some(Value::Null) => None,
                Some(Value::Number(number))
                    if number.as_u64().is_some_and(|value| value < 10_u64.pow(15)) =>
                {
                    Some(number.as_u64().unwrap())
                }
                _ => return Err(invalid("Некорректный счётчик пакетов Zeek.")),
            };
        }
        let counts = parsed_counts;
        nodes.insert(src.to_string());
        nodes.insert(dst.to_string());
        if src == dst {
            continue;
        }
        let state = row.get("conn_state").and_then(Value::as_str).unwrap_or("");
        let history = row.get("history").and_then(Value::as_str).unwrap_or("");
        let port = row.get("id.resp_p").and_then(Value::as_u64);
        let mut handshake = false;
        let chars: Vec<_> = history.chars().collect();
        for start in 0..chars.len() {
            if chars[start] != 'S' {
                continue;
            }
            for middle in start + 1..chars.len() {
                if chars[middle] != 'h' {
                    continue;
                }
                if chars[middle + 1..].contains(&'A') {
                    handshake = true;
                }
            }
        }
        if row.get("proto").and_then(Value::as_str) == Some("tcp")
            && src.is_ipv4() == dst.is_ipv4()
            && matches!(state, "SF" | "S1" | "S2" | "S3" | "RSTO")
            && port.is_some_and(|port| (1..=65535).contains(&port))
            && history.len() <= 128
            && !history.contains(['^', 'x', 'X'])
            && handshake
        {
            established.push(json!({"src": src.to_string(), "dst": dst.to_string(), "port": port, "state": state, "line": *index + 1}));
        }
        let (a, b) = if src <= dst { (src, dst) } else { (dst, src) };
        let key = (a.to_string(), b.to_string());
        let edge = pairs
            .entry(key.clone())
            .or_insert_with(|| json!({"a": key.0, "b": key.1, "packets": 0, "connections": 0}));
        edge["connections"] = json!(edge["connections"].as_u64().unwrap_or(0) + 1);
        if counts.contains(&None) {
            edge["packets"] = Value::Null;
        } else if !edge["packets"].is_null() {
            edge["packets"] = json!(
                edge["packets"].as_u64().unwrap_or(0) + counts[0].unwrap() + counts[1].unwrap()
            );
        }
    }
    Ok(
        json!({"nodes": nodes, "edges": pairs.into_values().collect::<Vec<_>>(),
        "tcp_evidence": {"rows": lines.len(), "established": established}}),
    )
}

fn osquery(content: &str) -> Result<Value, AuthError> {
    let rows: Value = serde_json::from_str(content).map_err(|_| malformed())?;
    let rows = rows
        .as_array()
        .filter(|rows| (1..=1024).contains(&rows.len()))
        .ok_or_else(|| invalid("Ожидается JSON-массив osquery с данными интерфейсов и ОС."))?;
    let mut hosts = BTreeMap::<String, BTreeSet<&str>>::new();
    let mut identities = BTreeMap::<String, BTreeSet<(String, String)>>::new();
    for row in rows {
        let valid = ["address", "platform", "os_name"].iter().all(|key| {
            row.get(*key)
                .and_then(Value::as_str)
                .is_some_and(|value| (1..=192).contains(&value.len()))
        });
        if !valid || !row.is_object() {
            return Err(invalid(
                "У osquery ожидаются поля address, platform и os_name.",
            ));
        }
        let ip = address(row["address"].as_str().unwrap())?;
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }
        let key = ip.to_string();
        hosts.entry(key.clone()).or_default().extend(osquery_roles(
            row["platform"].as_str().unwrap(),
            row["os_name"].as_str().unwrap(),
        ));
        identities.entry(key).or_default().extend(identity(
            row.get("hostname").and_then(Value::as_str),
            row.get("mac").and_then(Value::as_str),
        ));
    }
    if hosts.is_empty() {
        return Err(invalid("В отчёте osquery отсутствуют адреса узлов."));
    }
    Ok(json!({"hosts": hosts.into_iter().map(|(address, roles)| {
        let mut host = json!({"address": address, "roles": roles});
        if let Some(values) = identities.get(&address).filter(|values| !values.is_empty()) {
            host["identities"] = Value::Array(values.iter().map(|(kind, value)| json!([kind, value])).collect());
        }
        host
    }).collect::<Vec<_>>() }))
}

fn capinfos(content: &str) -> Result<Value, AuthError> {
    let rows = csv_rows(content)?;
    if rows.len() != 2 || rows[1].len() != 3 || rows[1][0].is_empty() {
        return Err(invalid(
            "Ожидается одна строка CSV, экспортированная capinfos без заголовка.",
        ));
    }
    Ok(
        json!({"packets": unsigned(&rows[1][1], 10_u64.pow(15) - 1)?,
        "capture_bytes": unsigned(&rows[1][2], 10_u64.pow(15) - 1)?}),
    )
}

pub(crate) fn parse_report(source: &str, data: &[u8]) -> Result<Value, AuthError> {
    if data.is_empty() || data.len() > MAX_REPORT {
        return Err(invalid("Файл пуст или превышает 240 КиБ."));
    }
    let content = if source.starts_with("wireshark") && data.starts_with(&[0xff, 0xfe]) {
        let units: Vec<u16> = data[2..]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&units).map_err(|_| malformed())?
    } else if source.starts_with("wireshark") && data.starts_with(&[0xfe, 0xff]) {
        let units: Vec<u16> = data[2..]
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&units).map_err(|_| malformed())?
    } else {
        std::str::from_utf8(data)
            .map_err(|_| malformed())?
            .trim_start_matches('\u{feff}')
            .to_owned()
    };
    match source {
        "nmap" => nmap(&content),
        "wireshark" => capinfos(&content),
        "wireshark-ipv4" => conversations(&content, 4),
        "wireshark-ipv6" => conversations(&content, 6),
        "zeek-conn" => zeek(&content),
        "osquery" => osquery(&content),
        _ => Err(invalid("Неизвестный формат отчёта.")),
    }
}

pub(crate) fn require_write(
    db: &mut impl GenericClient,
    user: &Session,
    project: &str,
) -> Result<String, AuthError> {
    let role = projects::access(db, user, project, &["administrator", "operator"])?;
    let training: bool = db
        .query_one(
            "SELECT training FROM projects WHERE id = $1::text::uuid",
            &[&project],
        )?
        .get(0);
    if training {
        return Err(invalid("Для импорта выберите рабочий проект."));
    }
    Ok(role)
}

pub(crate) fn store(
    db: &mut impl GenericClient,
    user: &Session,
    project: &str,
    source: &str,
    summary: Value,
    digest: &str,
) -> Result<String, AuthError> {
    require_write(db, user, project)?;
    let row = db.query_opt(
        "INSERT INTO network_observations(project_id, submitter, source, sha256, summary)
         VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5)
         ON CONFLICT (project_id, source, sha256) DO UPDATE SET summary = EXCLUDED.summary
         WHERE network_observations.summary IS DISTINCT FROM EXCLUDED.summary RETURNING id::text",
        &[&project, &user.id, &source, &digest, &summary],
    )?;
    let id = if let Some(row) = row {
        let id: String = row.get(0);
        db.execute(
            "INSERT INTO audit_events(project_id, user_id, event, object_id)
            VALUES ($1::text::uuid, $2::text::uuid, 'network_report_imported', $3::text::uuid)",
            &[&project, &user.id, &id],
        )?;
        id
    } else {
        db.query_one("SELECT id::text FROM network_observations WHERE project_id = $1::text::uuid AND source = $2 AND sha256 = $3",
            &[&project, &source, &digest])?.get(0)
    };
    Ok(id)
}

pub(crate) fn save(
    user: &Session,
    project: &str,
    source: &str,
    data: &[u8],
) -> Result<String, AuthError> {
    if !SOURCES.contains(&source) {
        return Err(invalid("Неизвестный формат отчёта."));
    }
    let summary = parse_report(source, data)?;
    let digest = format!("{:x}", Sha256::digest(data));
    let mut db = crate::db::connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let id = store(&mut transaction, user, project, source, summary, &digest)?;
    transaction.commit()?;
    Ok(id)
}

pub(crate) fn observations(
    db: &mut impl GenericClient,
    project: &str,
    history: bool,
) -> Result<Vec<Value>, AuthError> {
    let selection = if history {
        "SELECT"
    } else {
        "SELECT DISTINCT ON (source)"
    };
    let ordering = if history {
        "created_at, id"
    } else {
        "source, created_at DESC, id DESC"
    };
    let sql = format!("{selection} id::text, source, summary, to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
        FROM network_observations WHERE project_id = $1::text::uuid
          AND source IN ('nmap', 'wireshark-ipv4', 'wireshark-ipv6', 'zeek-conn') ORDER BY {ordering}");
    let mut reports: Vec<_> = db.query(&sql, &[&project])?.into_iter().map(|row| json!({
        "id": row.get::<_, &str>(0), "source": row.get::<_, &str>(1), "summary": row.get::<_, Value>(2),
        "created_at": row.get::<_, &str>(3),
    })).collect();
    let inventory = db.query(
        "SELECT DISTINCT ON (host->>'address') id::text, host,
            to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'),
            to_char(min(created_at) OVER (PARTITION BY host->>'address'), 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
         FROM network_observations CROSS JOIN LATERAL jsonb_array_elements(summary->'hosts') AS h(host)
         WHERE project_id = $1::text::uuid AND source = 'osquery' ORDER BY host->>'address', created_at DESC, id DESC",
        &[&project],
    )?;
    if !inventory.is_empty() {
        let mut hosts = Vec::new();
        let mut latest = String::new();
        for row in inventory {
            let mut host: Value = row.get(1);
            let id: String = row.get(0);
            let at: String = row.get(2);
            host["first_seen"] = Value::from(row.get::<_, &str>(3));
            host["monitor_evidence"] = json!({"id": id, "at": at});
            if at.as_str() > latest.as_str() {
                latest = at.clone();
            }
            hosts.push(host);
        }
        reports.push(json!({"source": "osquery", "id": Value::Null, "created_at": latest, "summary": {"hosts": hosts}}));
    }
    let managed = db.query(
        "SELECT DISTINCT ON (asset) id::text, host(asset), hostname, coalesce(device_role, report->>'role'),
            to_char(captured_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'),
            to_char(min(captured_at) OVER (PARTITION BY asset), 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
         FROM managed_inventory_snapshots WHERE project_id = $1::text::uuid AND origin_snapshot_id IS NULL AND transport <> 'offline'
         ORDER BY asset, captured_at DESC, id DESC", &[&project])?;
    if !managed.is_empty() {
        let mut hosts = Vec::new();
        let mut latest = String::new();
        for row in managed {
            let at: String = row.get(4);
            if at > latest {
                latest = at.clone();
            }
            let role: Option<String> = row.get(3);
            hosts.push(json!({"address": row.get::<_, &str>(1), "first_seen": row.get::<_, &str>(5),
                "roles": role.filter(|role| matches!(role.as_str(), "server" | "workstation")).into_iter().collect::<Vec<_>>(),
                "identities": [["name", row.get::<_, &str>(2)]], "monitor_evidence": {"id": row.get::<_, &str>(0), "at": at}}));
        }
        reports.push(json!({"source": "managed-inventory", "id": Value::Null, "created_at": latest, "summary": {"hosts": hosts}}));
    }
    Ok(reports)
}

pub(crate) fn inventory(reports: &[Value]) -> BTreeMap<String, BTreeMap<String, Value>> {
    let mut nodes = BTreeMap::<String, BTreeMap<String, Value>>::new();
    for report in reports {
        let source = report["source"].as_str().unwrap_or("");
        let summary = &report["summary"];
        let default = json!({"id": report["id"].as_str().unwrap_or(""), "at": report["created_at"].as_str().unwrap_or("")});
        let mut hosts = Vec::new();
        if source == "nmap" {
            for host in summary["hosts"].as_array().into_iter().flatten() {
                let roles = host["device_roles"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|item| item["role"].as_str())
                    .collect::<Vec<_>>();
                for ip in host["addresses"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    hosts.push((
                        ip.to_owned(),
                        host.clone(),
                        roles
                            .iter()
                            .map(|role| json!(["role", role]))
                            .collect::<Vec<_>>(),
                    ));
                }
            }
        } else if source == "osquery" || source == "managed-inventory" {
            for host in summary["hosts"].as_array().into_iter().flatten() {
                if let Some(ip) = host["address"].as_str() {
                    let roles = host["roles"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|role| role.as_str())
                        .map(|role| json!(["role", role]))
                        .collect();
                    hosts.push((ip.to_owned(), host.clone(), roles));
                }
            }
        } else {
            for ip in summary["nodes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                hosts.push((ip.to_owned(), json!({}), Vec::new()));
            }
        }
        for (ip, host, roles) in hosts {
            let sources = nodes.entry(ip).or_default();
            let mut evidence = host
                .get("monitor_evidence")
                .cloned()
                .unwrap_or_else(|| default.clone());
            if !evidence.is_object() {
                evidence = default.clone();
            }
            evidence["identity"] = json!({});
            let entry = sources.entry(source.to_owned()).or_insert(evidence);
            let identity = entry["identity"].as_object_mut().expect("identity object");
            for pair in host["identities"]
                .as_array()
                .into_iter()
                .flatten()
                .chain(roles.iter())
            {
                let Some(kind) = pair.get(0).and_then(Value::as_str) else {
                    continue;
                };
                let Some(value) = pair.get(1).and_then(Value::as_str) else {
                    continue;
                };
                let list = identity.entry(kind.to_owned()).or_insert_with(|| json!([]));
                let values = list.as_array_mut().expect("identity set");
                if !values.iter().any(|item| item.as_str() == Some(value)) {
                    values.push(json!(value));
                }
                values.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            }
        }
    }
    nodes
}

pub(crate) fn compare(
    reference: Option<&Value>,
    current: &BTreeMap<String, BTreeMap<String, Value>>,
) -> (Vec<Value>, BTreeMap<String, u64>) {
    let current = serde_json::to_value(current).unwrap_or_else(|_| json!({}));
    let empty = json!({});
    let previous = reference.unwrap_or(&empty);
    let mut addresses = previous
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, _)| key.clone())
        .chain(
            current
                .as_object()
                .into_iter()
                .flatten()
                .map(|(key, _)| key.clone()),
        )
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    addresses.sort_by_key(|address| address_key(address));
    let order = ["changed", "new", "missing", "known", "unreviewed"];
    let mut rows = Vec::new();
    let mut counts = BTreeMap::new();
    for ip in addresses {
        let before = previous.get(&ip).cloned().unwrap_or_else(|| json!({}));
        let after = current.get(&ip).cloned().unwrap_or_else(|| json!({}));
        let mut changes = Vec::new();
        if let (Some(old), Some(new)) = (before.as_object(), after.as_object()) {
            for source in old.keys().filter(|source| new.contains_key(*source)) {
                let Some(fields) = old[source]["identity"].as_object() else {
                    continue;
                };
                for (kind, values) in fields {
                    let after_values = new[source]["identity"]
                        .get(kind)
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let old_values = values.as_array().cloned().unwrap_or_default();
                    if old_values.iter().all(|value| !after_values.contains(value)) {
                        changes.push(json!({"source": source, "field": kind, "before": old_values, "after": after_values}));
                    }
                }
            }
        }
        let status = if reference.is_none() {
            "unreviewed"
        } else if before.as_object().is_none_or(Map::is_empty) {
            "new"
        } else if after.as_object().is_none_or(Map::is_empty) {
            "missing"
        } else if changes.is_empty() {
            "known"
        } else {
            "changed"
        };
        *counts.entry(status.to_owned()).or_default() += 1;
        rows.push((order.iter().position(|item| *item == status).unwrap_or(0), address_key(&ip), json!({
            "address": ip, "before": before, "after": after, "status": status, "changes": changes,
        })));
    }
    rows.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then(Ordering::Equal)
    });
    (rows.into_iter().map(|(_, _, row)| row).collect(), counts)
}

pub(crate) fn latest_baseline(
    db: &mut impl GenericClient,
    project: &str,
) -> Result<Option<Value>, AuthError> {
    Ok(db.query_opt(
        "SELECT b.id::text, b.sha256, b.inventory, to_char(b.created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'), u.username
         FROM network_baselines b JOIN users u ON u.id = b.submitted_by
         WHERE b.project_id = $1::text::uuid ORDER BY b.created_at DESC, b.id DESC LIMIT 1", &[&project],
    )?.map(|row| json!({"id": row.get::<_, &str>(0), "sha256": row.get::<_, &str>(1), "inventory": row.get::<_, Value>(2),
        "created_at": row.get::<_, &str>(3), "username": row.get::<_, &str>(4)})))
}

pub(crate) fn approve_baseline(
    user: &Session,
    project: &str,
    fingerprint: &str,
) -> Result<(), AuthError> {
    if fingerprint.len() != 64
        || !fingerprint
            .bytes()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
    {
        return Err(invalid("Некорректный отпечаток наблюдений."));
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
    let inventory = inventory(&observations(&mut tx, project, false)?);
    if inventory.is_empty() {
        return Err(invalid("Сначала импортируйте сетевые наблюдения."));
    }
    let value = serde_json::to_value(&inventory).map_err(|_| AuthError::Unavailable)?;
    if canonical::digest(&value) != fingerprint {
        return Err(AuthError::Conflict(
            "Наблюдения изменились. Обновите страницу и проверьте новый список.",
        ));
    }
    let previous = latest_baseline(&mut tx, project)?;
    if previous
        .as_ref()
        .is_none_or(|row| row["sha256"].as_str() != Some(fingerprint))
    {
        let saved = tx.query_one(
            "INSERT INTO network_baselines(project_id, submitted_by, sha256, inventory)
            VALUES ($1::text::uuid, $2::text::uuid, $3, $4) RETURNING id::text",
            &[&project, &user.id, &fingerprint, &value],
        )?;
        let id: String = saved.get(0);
        tx.execute(
            "INSERT INTO audit_events(project_id, user_id, event, object_id)
            VALUES ($1::text::uuid, $2::text::uuid, 'network_baseline_approved', $3::text::uuid)",
            &[&project, &user.id, &id],
        )?;
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NMAP: &str = r#"<?xml version="1.0"?><!DOCTYPE nmaprun>
<nmaprun scanner="nmap"><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><address addr="2001:db8::10" addrtype="ipv6"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" method="table"/></port></ports><hostscript><script output="do not store"/></hostscript></host><runstats><finished exit="success"/></runstats></nmaprun>"#;

    #[test]
    fn normalizes_nmap_without_retaining_script_payload() {
        assert_eq!(
            parse_report("nmap", NMAP.as_bytes()).unwrap(),
            json!({"hosts": [{
            "addresses": ["192.0.2.10", "2001:db8::10"],
            "ports": [{"protocol": "tcp", "number": 443, "service": "https", "method": "table"}],
        }], "complete": true})
        );
        assert!(
            parse_report(
                "nmap",
                NMAP.replace(
                    "<!DOCTYPE nmaprun>",
                    "<!DOCTYPE nmaprun SYSTEM \"file:///secret\">"
                )
                .as_bytes()
            )
            .is_err()
        );
        assert!(
            parse_report("nmap", NMAP.replace("192.0.2.10", "192.0.2.999").as_bytes()).is_err()
        );
    }

    #[test]
    fn combines_wireshark_and_directional_zeek_evidence() {
        let csv =
            "Address A,Address B,Packets\n192.0.2.10,192.0.2.20,12\n192.0.2.20,192.0.2.10,4\n";
        assert_eq!(
            parse_report("wireshark-ipv4", csv.as_bytes()).unwrap()["edges"][0]["packets"],
            16
        );
        let zeek = r#"{"id.orig_h":"192.0.2.10","id.resp_h":"192.0.2.20","id.resp_p":443,"proto":"tcp","conn_state":"SF","history":"ShADadfF","orig_pkts":8,"resp_pkts":10}"#;
        let result = parse_report("zeek-conn", zeek.as_bytes()).unwrap();
        assert_eq!(
            result["tcp_evidence"]["established"][0]["dst"],
            "192.0.2.20"
        );
        assert_eq!(result["edges"][0]["packets"], 18);
    }

    #[test]
    fn monitor_identity_change_is_not_missed() {
        let current = BTreeMap::from([(
            "192.0.2.10".into(),
            BTreeMap::from([(
                "nmap".into(),
                json!({"id": "1", "at": "2026-01-01T00:00:00+00:00", "identity": {"name": ["new"]}}),
            )]),
        )]);
        let before = json!({"192.0.2.10": {"nmap": {"identity": {"name": ["old"]}}}});
        let (rows, _) = compare(Some(&before), &current);
        assert_eq!(rows[0]["status"], "changed");
        assert_eq!(rows[0]["changes"][0]["field"], "name");
    }
}
