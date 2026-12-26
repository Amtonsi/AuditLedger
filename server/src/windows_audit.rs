use crate::windows_platform::Platform;
use serde_json::{Map, Value, json};
use std::net::IpAddr;

pub(crate) const SECTIONS: [&str; 17] = [
    "build",
    "servicing",
    "password_policy",
    "firewall",
    "smb",
    "defender",
    "remote_desktop",
    "secure_boot",
    "disk_protection",
    "uac",
    "hardware",
    "services",
    "tcp",
    "udp",
    "system_files",
    "local_accounts",
    "processes",
];

fn object(value: &Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

// Older Windows agents wrapped a system_files section twice. Accept just that
// shape. A direct list, even an empty one, must never be replaced by a nested
// list from another field. Callers can read stored reports without rewriting them.
fn legacy_file_sample<'a>(name: &str, value: &'a Map<String, Value>) -> Option<(&'a str, &'a Map<String, Value>)> {
    if name != "system_files" || value.len() != 2 {
        return None;
    }
    let status = value.get("status")?.as_str()?;
    let inner = value.get("value")?.as_object()?;
    if !matches!(status, "collected" | "partial")
        || !["files", "folders"].iter().all(|key| {
            inner.get(*key).and_then(Value::as_array).is_some_and(|rows| rows.iter().all(Value::is_object))
        })
    {
        return None;
    }
    Some((status, inner))
}

pub(crate) fn section_value<'a>(sections: &'a Value, name: &str) -> Option<&'a Map<String, Value>> {
    let entry = sections.get(name)?;
    let value = entry.get("value")?.as_object()?;
    if matches!(entry["status"].as_str(), Some("collected" | "partial")) {
        if let Some((_, inner)) = legacy_file_sample(name, value) {
            return Some(inner);
        }
    }
    Some(value)
}

fn normalize_accounts(value: &Map<String, Value>) -> Value {
    let mut value = value.clone();
    let accounts = value
        .get("accounts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|account| {
            let mut account = object(&account);
            for name in [
                "enabled",
                "locked",
                "password_required",
                "password_changeable",
                "password_expires_flag",
                "has_profile",
                "profile_loaded",
                "admin_group",
            ] {
                if !account.get(name).is_some_and(Value::is_boolean) {
                    account.insert(name.into(), Value::Null);
                }
            }
            for name in [
                "password_last_set",
                "password_expires",
                "account_expires",
                "last_logon",
            ] {
                if !account.get(name).is_some_and(Value::is_string) {
                    account.insert(name.into(), Value::Null);
                }
            }
            for name in ["builtin_rid", "account_type"] {
                if !account.get(name).is_some_and(Value::is_i64) {
                    account.insert(name.into(), Value::Null);
                }
            }
            Value::Object(account)
        })
        .collect::<Vec<_>>();
    value.insert("accounts".into(), Value::Array(accounts));
    Value::Object(value)
}

// A collector can complete a WMI query while individual measurements
// remain unavailable. Keep the measurements, including explicit nulls.
fn complete_hardware(value: &Map<String, Value>) -> bool {
    let size = |field: Option<&Value>| field.and_then(Value::as_u64).is_some_and(|n| n > 0);
    size(value.get("memory"))
        && value.get("processors").and_then(Value::as_array)
            .is_some_and(|rows| !rows.is_empty() && rows.iter().all(Value::is_object))
        && value.get("disks").and_then(Value::as_array)
            .is_some_and(|rows| rows.iter().all(|row| size(row.get("size"))))
        && value.get("interfaces").and_then(Value::as_array).is_some_and(|rows| {
            rows.iter().all(|row| {
                row.get("dhcp").is_some_and(Value::is_boolean)
                    && row.get("addresses").and_then(Value::as_array)
                        .is_some_and(|addresses| addresses.iter().all(Value::is_string))
            })
        })
}

// A damaged entry is not an empty account or an empty successful table.
// Preserve the provider's scope, valid rows and explicit unavailable statuses.
pub(crate) fn normalize_tables(sections: &mut Value, rpc: bool) {
    for (name, key) in [
        ("local_accounts", "accounts"),
        ("services", "entries"),
        ("tcp", "entries"),
        ("udp", "entries"),
        ("processes", "entries"),
        ("system_files", "files"),
        ("system_files", "folders"),
        ("firewall", "profiles"),
        ("disk_protection", "volumes"),
    ] {
        // The offline process table retains provider-specific observations
        // for path coverage, which are handled by normalize_processes.
        if !rpc && name == "processes" {
            continue;
        }
        let Some(section) = sections.get_mut(name) else {
            continue;
        };
        if !matches!(section["status"].as_str(), Some("collected" | "partial")) {
            continue;
        }
        let Some(value) = section.get_mut("value").and_then(Value::as_object_mut) else {
            continue;
        };
        if let Some(rows) = value.get_mut(key).and_then(Value::as_array_mut) {
            let original = rows.len();
            rows.retain(Value::is_object);
            if rows.len() == original {
                continue;
            }
        } else if value.contains_key(key) || name == "local_accounts" {
            value.insert(key.into(), json!([]));
        } else {
            continue;
        }
        if name == "processes" && value.contains_key("total") {
            value.insert("enumeration".into(), json!("partial"));
        }
        section["status"] = json!("partial");
    }
}

pub(crate) fn normalize(document: &Value, role: &str) -> Value {
    let mut sections = Map::new();
    for name in SECTIONS {
        let Some(entry) = document.get(name).and_then(Value::as_object) else {
            continue;
        };
        let status = entry.get("status").and_then(Value::as_str).unwrap_or("");
        let mut normalized = match status {
            "collected" | "partial" if entry.get("value").is_some_and(Value::is_object) => {
                let value = entry.get("value").unwrap().as_object().unwrap();
                let (status, value) = match legacy_file_sample(name, value) {
                    Some(("partial", inner)) => ("partial", inner),
                    Some((_, inner)) => (status, inner),
                    None if name == "hardware" && !complete_hardware(value) => ("partial", value),
                    None => (status, value),
                };
                json!({"status": status, "value": if name == "local_accounts" { normalize_accounts(value) } else { Value::Object(value.clone()) }})
            }
            "unavailable" => json!({"status": "unavailable"}),
            "not_applicable"
                if name == "secure_boot"
                    || (name == "local_accounts" && role == "domain_controller") =>
            {
                json!({"status": "not_applicable"})
            }
            _ => continue,
        };
        let reason = entry.get("reason").and_then(Value::as_str).unwrap_or("");
        let legacy_reason = matches!(
            reason,
            "access_denied" | "provider_unavailable" | "timeout" | "read_error"
        );
        let native_reason = status == "unavailable"
            && matches!(
                reason,
                "firmware_type"
                    | "secure_boot_variable"
                    | "dism_initialize"
                    | "dism_open_session"
                    | "dism_get_packages"
                    | "esu_query"
                    | "cbs_reboot"
            );
        if legacy_reason || native_reason {
            normalized["reason"] = entry["reason"].clone();
        }
        if native_reason
            && entry
                .get("code")
                .and_then(Value::as_i64)
                .is_some_and(|code| code >= i32::MIN as i64 && code <= u32::MAX as i64)
        {
            normalized["code"] = entry["code"].clone();
        }
        sections.insert(name.into(), normalized);
    }
    Value::Object(sections)
}

pub(crate) fn complete(document: &Value, role: &str, platform: Option<&Platform>) -> Value {
    let normalized = normalize(document, role);
    let mut sections = normalized.as_object().cloned().unwrap_or_default();
    for name in SECTIONS {
        sections
            .entry(name.to_owned())
            .or_insert_with(|| json!({"status": "unavailable"}));
    }
    if let Some(platform) = platform {
        if platform.major < 6 {
            for name in ["servicing", "uac", "disk_protection"] {
                sections.insert(name.into(), json!({"status": "not_applicable"}));
            }
        }
        if (platform.major, platform.minor) < (6, 2)
            && sections
                .get("secure_boot")
                .and_then(|row| row["status"].as_str())
                == Some("unavailable")
        {
            sections.insert("secure_boot".into(), json!({"status": "not_applicable"}));
        }
    }
    Value::Object(sections)
}

fn remediation(title: &str) -> &'static str {
    match title {
        "Ожидается завершение обновлений Windows" => {
            "Завершите установку обновлений Windows в окно обслуживания. Перезагрузите узел и проверьте его рабочую сборку."
        }
        "Минимальная длина пароля равна нулю" => {
            "Установите в локальной политике или управляющей GPO минимальную длину пароля по политике организации. Проверьте результирующую политику после применения."
        }
        "Порог блокировки учётных записей отключён" => {
            "Установите ненулевой порог блокировки, длительность и время сброса счётчика в управляющей политике. Проверьте результирующие значения."
        }
        "Разрешено обратимое шифрование паролей" => {
            "Отключите обратимое шифрование в локальной политике и смените пароли учётных записей, к которым оно применялось."
        }
        "Подпись SMB не обязательна" => {
            "Включите обязательную подпись на клиенте и сервере SMB после проверки совместимости."
        }
        "Разрешён небезопасный гостевой вход SMB" => {
            "Запретите небезопасный гостевой вход и переведите клиентов на аутентифицированный доступ."
        }
        "Сервер SMBv1 включён" => {
            "Удалите зависимость от SMBv1 и отключите необязательный компонент SMBv1."
        }
        "Профиль брандмауэра отключён" => {
            "Включите обнаруженный профиль, проверьте входящие правила и оставьте только нужные подключения."
        }
        "Защита Microsoft Defender в реальном времени отключена" => {
            "Включите защиту в реальном времени либо подтвердите активную защиту зарегистрированного антивируса."
        }
        "Входящий RDP включён без NLA" => {
            "Потребуйте NLA для входящего RDP. Если удалённый рабочий стол не используется, отключите его."
        }
        "Secure Boot отключён" => {
            "Проверьте совместимость загрузки и наличие ключа восстановления BitLocker перед включением Secure Boot."
        }
        "Защита тома BitLocker выключена" => {
            "Подтвердите сохранение ключа восстановления и включите либо возобновите защиту тома."
        }
        "Путь автозапуска службы требует проверки" => {
            "Исправьте конфигурацию службы штатным средством поставщика, заключив путь к EXE в кавычки. Проверьте ACL и запуск службы."
        }
        "В ACL системного каталога есть разрешение записи для широкой группы" => {
            "Проверьте эффективные права и восстановите утверждённый ACL каталога с учётом его системного назначения."
        }
        "Встроенная гостевая учётная запись включена" => {
            "Отключите встроенную гостевую учётную запись и подтвердите её состояние в повторном снимке."
        }
        _ => {
            "Включите требование пароля и обновите секрет в соответствии с политикой для административных учётных записей."
        }
    }
}

pub(crate) fn findings(sections: &Value) -> Value {
    let mut result = Vec::new();
    let mut add = |severity: &str, title: &str, evidence: String| {
        result.push(json!({"severity": severity, "title": title, "evidence": evidence, "remediation": remediation(title)}))
    };
    let empty = Map::new();
    let servicing = section_value(sections, "servicing").unwrap_or(&empty);
    if servicing.get("reboot_pending").and_then(Value::as_bool) == Some(true) {
        add(
            "high",
            "Ожидается завершение обновлений Windows",
            "CBS: RebootPending. Сверьте рабочую сборку после перезагрузки.".into(),
        );
    }
    let policy = section_value(sections, "password_policy").unwrap_or(&empty);
    let values = policy
        .get("values")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if values.get("MinimumPasswordLength").and_then(Value::as_i64) == Some(0) {
        add(
            "high",
            "Минимальная длина пароля равна нулю",
            "Параметр MinimumPasswordLength = 0 в результирующей политике.".into(),
        );
    }
    if values.get("LockoutBadCount").and_then(Value::as_i64) == Some(0) {
        add(
            "medium",
            "Порог блокировки учётных записей отключён",
            "LockoutBadCount = 0.".into(),
        );
    }
    if values.get("ClearTextPassword").and_then(Value::as_i64) == Some(1) {
        add(
            "high",
            "Разрешено обратимое шифрование паролей",
            "ClearTextPassword = 1.".into(),
        );
    }
    let smb = section_value(sections, "smb").unwrap_or(&empty);
    if smb.get("server_sign").and_then(Value::as_bool) == Some(false)
        || smb.get("client_sign").and_then(Value::as_bool) == Some(false)
    {
        add(
            "medium",
            "Подпись SMB не обязательна",
            format!(
                "Сервер: {}, клиент: {}.",
                smb.get("server_sign").map(display).unwrap_or("None".into()),
                smb.get("client_sign").map(display).unwrap_or("None".into())
            ),
        );
    }
    if smb.get("guest").and_then(Value::as_bool) == Some(true) {
        add(
            "medium",
            "Разрешён небезопасный гостевой вход SMB",
            "EnableInsecureGuestLogons = true.".into(),
        );
    }
    if smb.get("smb1").and_then(Value::as_bool) == Some(true) {
        add(
            "high",
            "Сервер SMBv1 включён",
            "EnableSMB1Protocol = true.".into(),
        );
    }
    for profile in section_value(sections, "firewall")
        .and_then(|value| value.get("profiles"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if profile.get("enabled").and_then(Value::as_bool) == Some(false) {
            add(
                "high",
                "Профиль брандмауэра отключён",
                profile
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .into(),
            );
        }
    }
    if section_value(sections, "defender")
        .and_then(|value| value.get("realtime"))
        .and_then(Value::as_bool)
        == Some(false)
    {
        add(
            "medium",
            "Защита Microsoft Defender в реальном времени отключена",
            "Проверка Get-MpComputerStatus.".into(),
        );
    }
    let rdp = section_value(sections, "remote_desktop").unwrap_or(&empty);
    if rdp.get("enabled").and_then(Value::as_bool) == Some(true)
        && rdp.get("nla").and_then(Value::as_bool) == Some(false)
    {
        add(
            "high",
            "Входящий RDP включён без NLA",
            "Параметры локального узла Windows.".into(),
        );
    }
    if section_value(sections, "secure_boot")
        .and_then(|value| value.get("enabled"))
        .and_then(Value::as_bool)
        == Some(false)
    {
        add(
            "low",
            "Secure Boot отключён",
            "Проверка Confirm-SecureBootUEFI.".into(),
        );
    }
    for volume in section_value(sections, "disk_protection")
        .and_then(|value| value.get("volumes"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if volume.get("protection").and_then(Value::as_str) == Some("Off") {
            add(
                "low",
                "Защита тома BitLocker выключена",
                volume
                    .get("volume")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .into(),
            );
        }
    }
    for service in section_value(sections, "services")
        .and_then(|value| value.get("entries"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if service.get("unquoted_path").and_then(Value::as_bool) == Some(true)
            && service.get("startup").and_then(Value::as_str) == Some("Auto")
        {
            add(
                "medium",
                "Путь автозапуска службы требует проверки",
                format!(
                    "{} · {}",
                    service.get("name").and_then(Value::as_str).unwrap_or(""),
                    service.get("binary").and_then(Value::as_str).unwrap_or("")
                ),
            );
        }
    }
    for folder in section_value(sections, "system_files")
        .and_then(|value| value.get("folders"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let path = folder.get("path").and_then(Value::as_str).unwrap_or("");
        if folder
            .get("broad_write")
            .and_then(Value::as_array)
            .is_some_and(|groups| !groups.is_empty())
            && !path.to_lowercase().ends_with("\\temp")
        {
            let groups = folder["broad_write"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            add(
                "medium",
                "В ACL системного каталога есть разрешение записи для широкой группы",
                format!("{path} · {groups}"),
            );
        }
    }
    for account in section_value(sections, "local_accounts")
        .and_then(|value| value.get("accounts"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = account.get("name").and_then(Value::as_str).unwrap_or("");
        if account.get("enabled").and_then(Value::as_bool) == Some(true)
            && account.get("builtin_rid").and_then(Value::as_i64) == Some(501)
        {
            add(
                "high",
                "Встроенная гостевая учётная запись включена",
                name.into(),
            );
        }
        if account.get("enabled").and_then(Value::as_bool) == Some(true)
            && account.get("admin_group").and_then(Value::as_bool) == Some(true)
            && account.get("password_required").and_then(Value::as_bool) == Some(false)
        {
            add(
                "high",
                "Локальная административная учётная запись не требует пароль по флагу политики",
                format!("{name} · PasswordRequired = false. Фактический пароль не определялся."),
            );
        }
    }
    Value::Array(result)
}

fn display(value: &Value) -> String {
    match value {
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Null => "None".into(),
        _ => value.to_string(),
    }
}

fn service(port: u64) -> &'static str {
    match port {
        22 => "SSH",
        135 => "RPC Endpoint Mapper",
        137 => "NetBIOS Name",
        138 => "NetBIOS Datagram",
        139 => "SMB/NetBIOS",
        445 => "SMB",
        3389 => "RDP",
        5040 => "Connected Devices Platform",
        5353 => "mDNS",
        5355 => "LLMNR",
        5985 => "WinRM HTTP",
        5986 => "WinRM HTTPS",
        _ => "",
    }
}

pub(crate) fn ports(sections: &Value, asset: &str) -> Value {
    let Ok(target) = asset.parse::<IpAddr>() else {
        return json!([]);
    };
    let mut result = Vec::new();
    for protocol in ["tcp", "udp"] {
        for row in section_value(sections, protocol)
            .and_then(|value| value.get("entries"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(4096)
        {
            let Some(port) = row
                .get("port")
                .and_then(Value::as_u64)
                .filter(|port| *port > 0 && *port <= 65535)
            else {
                continue;
            };
            let Ok(bind) = row
                .get("ip")
                .and_then(Value::as_str)
                .unwrap_or("")
                .parse::<IpAddr>()
            else {
                continue;
            };
            let mut row = row.as_object().cloned().unwrap_or_default();
            let local = bind.is_loopback();
            let network = protocol == "tcp"
                && (bind == target
                    || (bind.is_unspecified() && bind.is_ipv4() == target.is_ipv4()));
            let state = if local {
                "local"
            } else if network {
                "unconfirmed"
            } else {
                "unverified"
            };
            let smb = section_value(sections, "smb");
            let rdp = section_value(sections, "remote_desktop");
            let mut severity = "info";
            let mut note = "Доступность не определялась из других сетей.".to_owned();
            if local {
                note = "Привязка к loopback. Доступ с сервера по адресу ВМ не проверяется.".into();
            } else if protocol == "tcp"
                && matches!(port, 139 | 445)
                && smb
                    .and_then(|value| value.get("server_sign"))
                    .and_then(Value::as_bool)
                    == Some(false)
            {
                severity = "medium";
                note = "SMB слушает на узле, обязательная подпись отключена. Доступ с сервера не подтверждён.".into();
            } else if protocol == "udp" && matches!(port, 137 | 138 | 5353 | 5355) {
                severity = "low";
                note = "Локальный сокет протокола обнаружения. Проверьте необходимость в сегменте."
                    .into();
            }
            let _ = rdp;
            row.insert("protocol".into(), json!(protocol.to_uppercase()));
            row.insert("local_only".into(), json!(local));
            row.insert("service".into(), json!(service(port)));
            row.insert("reachability".into(), json!(state));
            row.insert("severity".into(), json!(severity));
            row.insert("explanation".into(), json!(note));
            result.push(Value::Object(row));
        }
    }
    Value::Array(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_system_file_samples_are_read_once_without_promoting_partial_evidence() {
        let value = json!({"files":[{"path":"fixture.dll","version":"2.0"}],"folders":[{"status":"unavailable"}]});
        for (outer, inner, status) in [
            ("collected", "collected", "collected"),
            ("collected", "partial", "partial"),
            ("partial", "collected", "partial"),
        ] {
            let saved = json!({"system_files":{"status":outer,"value":{"status":inner,"value":value}}});
            let normalized = normalize(&saved, "workstation");
            assert_eq!(section_value(&saved, "system_files"), value.as_object());
            assert_eq!(normalized["system_files"], json!({"status":status,"value":value}));
            assert_eq!(normalize(&normalized, "workstation"), normalized);
            assert_eq!(saved["system_files"]["value"]["value"], value);
        }
        let direct = json!({"status":"collected","value":value,"files":[]});
        let saved = json!({"system_files":{"status":"collected","value":direct},
                           "processes":{"status":"collected","value":{"status":"collected","value":value}}});
        assert_eq!(section_value(&saved, "system_files"), direct.as_object());
        assert_eq!(normalize(&saved, "workstation"), saved);
        let invalid = json!({"system_files":{"status":"collected","value":{
            "status":"collected","value":{"files":["invalid"],"folders":[]}}}});
        assert_eq!(normalize(&invalid, "workstation"), invalid);
    }

    fn rpc_section_report(name: &str, section: Value) -> Value {
        let mut sections = Map::new();
        for section_name in SECTIONS {
            sections.insert(
                section_name.into(),
                json!({"status": "collected", "value": {}}),
            );
        }
        // Keep unrelated measurements complete so only the section under test can cause a warning.
        sections.insert("hardware".into(), json!({"status": "collected", "value": {
            "memory": 1073741824, "processors": [{"name": "CPU"}], "disks": [], "interfaces": []
        }}));
        sections.insert("local_accounts".into(), json!({"status":"collected","value":{"accounts":[]}}));
        sections.insert("smb".into(), json!({"status":"collected","value":{"server_sign":true,"client_sign":true}}));
        sections.insert("remote_desktop".into(), json!({"status":"collected","value":{"enabled":false,"nla":true}}));
        sections.insert(name.into(), section);
        let document = json!({
            "protocol": "auditledger-inventory/1", "platform": "windows", "host": "WORKSTATION",
            "os": "Microsoft Windows 10 Pro", "os_source": "cim", "release": "10.0.19045",
            "build": "19045", "revision": 4000, "architecture": "64-bit", "product_type": 1,
            "service_pack": 0, "role": "workstation", "manager": "registry",
            "software": [], "updates": [], "warnings": [],
            "software_coverage": {"registry": {"status": "complete", "records": 0}},
            "rpc_sections": Value::Object(sections)
        });
        crate::windows_snapshots::parse_rpc(&document, "192.0.2.10", None).unwrap()
    }

    #[test]
    fn rpc_incomplete_lists_do_not_invent_records_or_lose_other_rows() {
        for (name, field) in [
            ("local_accounts", "accounts"),
            ("services", "entries"),
            ("tcp", "entries"),
            ("udp", "entries"),
            ("processes", "entries"),
            ("system_files", "files"),
            ("system_files", "folders"),
            ("firewall", "profiles"),
            ("disk_protection", "volumes"),
        ] {
            let section = |rows: Value| {
                let report = rpc_section_report(
                    name,
                    json!({"status":"collected","value":{(field):rows,"scope":"test"}}),
                );
                report["audit"]["sections"][name].clone()
            };
            let rows = section(json!([{"name":"one"}, null, "damaged", {"name":"two"}]));
            assert_eq!(rows["status"], "partial", "{name}.{field}");
            assert_eq!(rows["value"]["scope"], "test");
            let entries = &rows["value"][field];
            assert_eq!(entries.as_array().unwrap().len(), 2);
            assert_eq!(entries[0]["name"], "one");
            assert_eq!(entries[1]["name"], "two");
            let invalid = section(json!({"not":"an array"}));
            assert_eq!(invalid["status"], "partial");
            assert_eq!(invalid["value"][field], json!([]));
            assert_eq!(section(json!([]))["status"], "collected");
        }
        let missing =
            rpc_section_report("local_accounts", json!({"status":"collected","value":{}}));
        assert_eq!(
            missing["audit"]["sections"]["local_accounts"]["status"],
            "partial"
        );
    }

    #[test]
    fn rpc_empty_registry_measurements_are_not_a_complete_audit() {
        for name in ["smb", "remote_desktop"] {
            let report = rpc_section_report(name, json!({"status":"collected","value":{}}));
            assert_eq!(report["audit"]["sections"][name]["status"], "unavailable");
            assert!(report["warnings"].as_array().unwrap().contains(&json!("windows_audit_incomplete")));
        }
    }

    fn rpc_secure_boot_report(secure_boot: Value) -> Value {
        rpc_section_report("secure_boot", secure_boot)
    }

    #[test]
    fn preserves_confirmed_secure_boot_not_applicable_without_warning() {
        let report = rpc_secure_boot_report(json!({"status": "not_applicable"}));
        assert_eq!(
            report["audit"]["sections"]["secure_boot"],
            json!({"status": "not_applicable"})
        );
        assert!(
            !report["warnings"]
                .as_array()
                .unwrap()
                .contains(&json!("windows_audit_incomplete"))
        );
    }

    #[test]
    fn empty_rpc_hardware_is_not_complete_even_if_the_provider_says_so() {
        let report = rpc_section_report("hardware", json!({"status": "collected", "value": {}}));
        assert_eq!(report["audit"]["sections"]["hardware"]["status"], "partial");
        assert!(report["warnings"].as_array().unwrap().contains(&json!("windows_audit_incomplete")));
    }

    #[test]
    fn secure_boot_unavailable_still_warns() {
        let report = rpc_secure_boot_report(
            json!({"status": "unavailable", "reason": "provider_unavailable"}),
        );
        assert_eq!(
            report["audit"]["sections"]["secure_boot"],
            json!({"status": "unavailable", "reason": "provider_unavailable"})
        );
        assert!(
            report["warnings"]
                .as_array()
                .unwrap()
                .contains(&json!("windows_audit_incomplete"))
        );
    }

    #[test]
    fn preserves_partial_servicing_release_type_facts_and_honest_warning() {
        let packages = json!([
            {
                "name":"Containers-Guest-Gated-Package~31bf3856ad364e35~amd64~ru-RU~10.0.19041.1826",
                "state":"Installed",
                "type":null,
            },
            {
                "name":"Package_for_KB5000000~31bf3856ad364e35~amd64~~10.0.1.0",
                "state":"InstallPending",
                "type":"SecurityUpdate",
            },
        ]);
        let report = rpc_section_report(
            "servicing",
            json!({
                "status":"partial",
                "value":{
                    "packages":packages,
                    "esu_licensed":0,
                    "reboot_pending":false,
                    "missing":["release_type"],
                }
            }),
        );
        let section = &report["audit"]["sections"]["servicing"];

        assert_eq!(section["status"], "partial");
        assert_eq!(section["value"]["packages"], packages);
        assert_eq!(section["value"]["esu_licensed"], 0);
        assert_eq!(section["value"]["reboot_pending"], false);
        assert_eq!(section["value"]["missing"], json!(["release_type"]));
        assert!(section.get("reason").is_none());
        assert!(
            report["warnings"]
                .as_array()
                .unwrap()
                .contains(&json!("windows_audit_incomplete"))
        );
    }

    #[test]
    fn preserves_fixed_native_reason_stages_and_numeric_codes() {
        for (section, reason, code) in [
            ("secure_boot", "firmware_type", 5),
            ("secure_boot", "secure_boot_variable", 5),
            ("servicing", "dism_initialize", -1_073_217_536),
            ("servicing", "dism_open_session", -1_073_217_534),
            ("servicing", "dism_get_packages", -1_073_217_533),
            ("servicing", "esu_query", -2147217406),
            ("servicing", "cbs_reboot", 5),
        ] {
            let document = json!({
                (section): {"status":"unavailable", "reason":reason, "code":code}
            });
            assert_eq!(
                normalize(&document, "workstation")[section],
                json!({"status":"unavailable", "reason":reason, "code":code})
            );
        }
    }

    #[test]
    fn drops_free_form_reasons_and_non_numeric_native_codes() {
        for reason in ["C:\\Windows\\secret.log", "access denied by provider"] {
            let document = json!({
                "secure_boot":{"status":"unavailable", "reason":reason, "code":5}
            });
            assert_eq!(
                normalize(&document, "workstation")["secure_boot"],
                json!({"status":"unavailable"})
            );
        }
        let document = json!({
            "servicing":{"status":"unavailable", "reason":"dism_initialize", "code":"5"}
        });
        assert_eq!(
            normalize(&document, "workstation")["servicing"],
            json!({"status":"unavailable", "reason":"dism_initialize"})
        );
    }

    #[test]
    fn rejects_unknown_secure_boot_statuses_as_unavailable() {
        for secure_boot in [
            json!({"status": "unknown"}),
            json!({"status": "NOT_APPLICABLE"}),
            json!({"status": null}),
            json!({}),
        ] {
            let report = rpc_secure_boot_report(secure_boot.clone());
            assert_eq!(
                report["audit"]["sections"]["secure_boot"],
                json!({"status": "unavailable"}),
                "{secure_boot}"
            );
            assert!(
                report["warnings"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("windows_audit_incomplete")),
                "{secure_boot}"
            );
            assert!(
                report["audit"]["sections"]
                    .as_object()
                    .unwrap()
                    .values()
                    .all(|row| matches!(
                        row["status"].as_str(),
                        Some("collected" | "partial" | "unavailable" | "not_applicable")
                    ))
            );
        }
    }
}
