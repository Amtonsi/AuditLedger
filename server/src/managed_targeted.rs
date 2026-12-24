use std::{
    io::{Read, Write},
    net::{IpAddr, TcpStream},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use postgres::GenericClient;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{auth::AuthError, canonical};

const MAX_CONFIG: usize = 64 * 1024;

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum WinrmAuth {
    #[default]
    Kerberos,
    Basic,
}

impl WinrmAuth {
    fn is_kerberos(&self) -> bool {
        *self == Self::Kerberos
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Profile {
    pub(crate) username: String,
    #[serde(default)]
    pub(crate) dns_suffixes: Vec<String>,
    pub(crate) transport: String,
    #[serde(default, skip_serializing_if = "WinrmAuth::is_kerberos")]
    pub(crate) winrm_auth: WinrmAuth,
    #[serde(default)]
    pub(crate) identity_file: Option<String>,
    #[serde(default)]
    pub(crate) known_hosts: Option<String>,
    #[serde(default)]
    pub(crate) password_file: Option<String>,
    #[serde(default)]
    pub(crate) file_roots: Vec<String>,
    #[serde(default)]
    pub(crate) all_local_disks: bool,
    #[serde(default)]
    pub(crate) allow_winrm_http: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Group {
    pub(crate) id: String,
    pub(crate) project_id: String,
    pub(crate) name: String,
    pub(crate) networks: Vec<String>,
    pub(crate) windows: Option<Profile>,
    #[serde(default)]
    pub(crate) linux: Option<Profile>,
    #[serde(default)]
    pub(crate) vmware_leases: Option<String>,
    #[serde(default)]
    pub(crate) directory: Option<Value>,
    #[serde(default)]
    pub(crate) services: Vec<Value>,
    #[serde(default)]
    pub(crate) linux_oval: Vec<Value>,
    #[serde(default)]
    pub(crate) agent_only: bool,
    #[serde(skip)]
    pub(crate) audit_account: Option<Vec<String>>,
}

impl Group {
    pub(crate) fn fingerprint(&self) -> Result<String, AuthError> {
        let mut document = serde_json::to_value(self).map_err(|_| AuthError::Unavailable)?;
        for platform in ["windows", "linux"] {
            if let Some(profile) = document.get_mut(platform).and_then(Value::as_object_mut) {
                if profile.get("allow_winrm_http").and_then(Value::as_bool) == Some(false) {
                    profile.remove("allow_winrm_http");
                }
            }
        }
        let object = document.as_object_mut().ok_or(AuthError::Unavailable)?;
        for key in ["directory", "services", "linux_oval"] {
            let empty = object.get(key).is_some_and(|value| {
                value.is_null() || value.as_array().is_some_and(Vec::is_empty)
            });
            if empty {
                object.remove(key);
            }
        }
        if let Some(directory) = object.get_mut("directory").and_then(Value::as_object_mut) {
            if directory
                .get("fallback_hosts")
                .is_some_and(|value| value.is_null() || value.as_array().is_some_and(Vec::is_empty))
            {
                directory.remove("fallback_hosts");
            }
        }
        if let Some(services) = object.get_mut("services").and_then(Value::as_array_mut) {
            for service in services.iter_mut().filter_map(Value::as_object_mut) {
                if service.get("fallback_dsns").is_some_and(|value| {
                    value.is_null() || value.as_array().is_some_and(Vec::is_empty)
                }) {
                    service.remove("fallback_dsns");
                }
                if service.get("kind").and_then(Value::as_str) != Some("snmpv3") {
                    service.remove("snmp_user");
                    service.remove("snmp_config_dir");
                }
                if service
                    .get("snmp_community_file")
                    .is_some_and(Value::is_null)
                {
                    service.remove("snmp_community_file");
                }
            }
        }
        if let Some(account) = &self.audit_account {
            object.insert("audit_account".into(), serde_json::json!(account));
        }
        Ok(canonical::digest(&document))
    }
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    groups: Vec<Group>,
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

fn valid_hostname_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && value
            .bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
}

fn valid_hostname(value: &str) -> bool {
    value.len() <= 253
        && value.split('.').count() >= 2
        && value.split('.').all(valid_hostname_label)
}

fn valid_computer(value: &str) -> bool {
    value.len() <= 15 && valid_hostname_label(value)
}

fn absolute(path: Option<&String>) -> bool {
    path.is_none_or(|path| Path::new(path).is_absolute())
}

pub(crate) fn parse_manifest(data: &[u8]) -> Result<Vec<Group>, AuthError> {
    if data.is_empty() || data.len() > MAX_CONFIG {
        return Err(invalid(
            "Настройки сетевой инвентаризации недоступны или неверны.",
        ));
    }
    let data = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(data);
    let manifest: Manifest = serde_json::from_slice(data)
        .map_err(|_| invalid("Настройки сетевой инвентаризации недоступны или неверны."))?;
    if manifest.groups.len() > 64 {
        return Err(invalid(
            "Настройки сетевой инвентаризации недоступны или неверны.",
        ));
    }
    let mut identities = std::collections::BTreeSet::new();
    for group in &manifest.groups {
        let networks = group
            .networks
            .iter()
            .map(|network| network.parse::<ipnet::IpNet>())
            .collect::<Result<Vec<_>, _>>();
        let Ok(networks) = networks else {
            return Err(invalid(
                "Настройки сетевой инвентаризации недоступны или неверны.",
            ));
        };
        if !valid_id(&group.id)
            || group.name.trim().is_empty()
            || group.name.chars().count() > 100
            || group.name.chars().any(|character| character.is_control())
            || networks.is_empty()
            || networks.len() > 24
            || !identities.insert((group.project_id.clone(), group.id.clone()))
        {
            return Err(invalid(
                "Настройки сетевой инвентаризации недоступны или неверны.",
            ));
        }
        if let Some(profile) = &group.windows {
            let valid_credentials = match profile.transport.as_str() {
                "ssh" => {
                    profile.identity_file.is_some()
                        && profile.known_hosts.is_some()
                        && profile.password_file.is_none()
                }
                "winrm" => {
                    profile.password_file.is_some()
                        && profile.identity_file.is_none()
                        && profile.known_hosts.is_none()
                }
                "rpc" => true,
                _ => false,
            };
            let requires_dns_suffix = profile.transport == "ssh"
                || profile.transport == "winrm" && profile.winrm_auth == WinrmAuth::Kerberos;
            let invalid_dns_suffixes = profile.dns_suffixes.len() > 12
                || profile.dns_suffixes.iter().any(|suffix| {
                    !valid_hostname(suffix.trim_end_matches('.').to_ascii_lowercase().as_str())
                });
            if profile.username.is_empty()
                || profile.username.len() > 80
                || profile.username.contains(['\r', '\n', '\0'])
                || !valid_credentials
                || profile.transport != "winrm" && profile.winrm_auth != WinrmAuth::Kerberos
                || profile.transport == "winrm"
                    && profile.winrm_auth == WinrmAuth::Basic
                    && profile.allow_winrm_http
                || !absolute(profile.identity_file.as_ref())
                || !absolute(profile.known_hosts.as_ref())
                || !absolute(profile.password_file.as_ref())
                || profile.transport != "rpc"
                    && (requires_dns_suffix && profile.dns_suffixes.is_empty()
                        || invalid_dns_suffixes)
            {
                return Err(invalid(
                    "Настройки сетевой инвентаризации недоступны или неверны.",
                ));
            }
        }
    }
    Ok(manifest.groups)
}

fn forbidden(address: IpAddr) -> bool {
    address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || matches!(address, IpAddr::V4(ip) if ip.is_link_local())
        || matches!(address, IpAddr::V6(ip) if (ip.segments()[0] & 0xffc0) == 0xfe80)
}

pub(crate) fn groups_for_target(
    groups: &[Group],
    project: &str,
    asset: &str,
) -> Result<Vec<Group>, AuthError> {
    let Ok(address) = asset.parse::<IpAddr>() else {
        return Ok(Vec::new());
    };
    if forbidden(address) {
        return Ok(Vec::new());
    }
    Ok(groups
        .iter()
        .filter(|group| {
            group.project_id == project
                && group.directory.is_none()
                && group.vmware_leases.is_none()
                && group
                    .windows
                    .as_ref()
                    .is_some_and(|profile| matches!(profile.transport.as_str(), "ssh" | "winrm"))
                && group
                    .networks
                    .iter()
                    .filter_map(|network| network.parse::<ipnet::IpNet>().ok())
                    .any(|network| network.contains(&address))
        })
        .cloned()
        .collect())
}

pub(crate) fn collector_script(identity: &Value, plan: &[Value]) -> Result<String, AuthError> {
    let request = canonical::encode(&serde_json::json!({"identity":identity, "targets":plan}));
    Ok(include_str!("../../auditledger/windows_oval_facts.ps1")
        .replace("__AUDIT_REQUEST__", &STANDARD.encode(request)))
}

#[derive(Clone, Debug)]
pub(crate) struct Candidate {
    pub(crate) address: String,
    pub(crate) hostname: String,
    pub(crate) addresses: Vec<String>,
}

fn covers(profile: &Profile, hostname: &str) -> bool {
    profile.dns_suffixes.iter().any(|suffix| {
        hostname.ends_with(&format!(
            ".{}",
            suffix.trim_end_matches('.').to_ascii_lowercase()
        ))
    })
}

pub(crate) fn validate_candidate(
    asset: &str,
    hostname: &str,
    addresses: &[String],
    group: &Group,
    expected_host: &str,
) -> Result<Candidate, AuthError> {
    let address = asset
        .parse::<IpAddr>()
        .map_err(|_| invalid("Точечная оценка требует один разрешённый IP-адрес Windows."))?;
    let hostname = hostname.trim_end_matches('.').to_ascii_lowercase();
    let profile = group.windows.as_ref().ok_or_else(|| {
        invalid("Для адреса узла требуется разрешённая группа инвентаризации Windows.")
    })?;
    let trusted_name = if profile.transport == "winrm"
        && profile.winrm_auth == WinrmAuth::Basic
        && profile.dns_suffixes.is_empty()
    {
        valid_computer(&hostname)
    } else {
        valid_hostname(&hostname) && covers(profile, &hostname)
    };
    let parsed = addresses
        .iter()
        .map(|value| value.parse::<IpAddr>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid("Служба DNS-обнаружения вернула неверный ответ."))?;
    if forbidden(address)
        || !trusted_name
        || hostname.split('.').next() != Some(expected_host)
        || !parsed.contains(&address)
        || !group
            .networks
            .iter()
            .filter_map(|network| network.parse::<ipnet::IpNet>().ok())
            .any(|network| network.contains(&address))
    {
        return Err(invalid(
            "Узел не прошёл проверку имени и области доступа группы.",
        ));
    }
    Ok(Candidate {
        address: address.to_string(),
        hostname,
        addresses: addresses.to_vec(),
    })
}

pub(crate) fn saved_configuration_group(
    database: &mut impl GenericClient,
    project: &str,
    group_id: &str,
    item: &Value,
    configured: &[Group],
) -> Result<Group, AuthError> {
    let option = item.get("option").and_then(Value::as_str).unwrap_or("");
    let (source_id, scope) = option
        .split_once('|')
        .ok_or_else(|| invalid("Профиль инвентаризации недоступен."))?;
    let mut group = configured
        .iter()
        .find(|group| {
            group.project_id == project
                && group.id == source_id
                && group.networks.iter().any(|network| network == scope)
        })
        .cloned()
        .ok_or_else(|| invalid("Профиль инвентаризации недоступен."))?;
    let name = item.get("name").and_then(Value::as_str).unwrap_or("");
    if name.trim().is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(invalid("Профиль инвентаризации недоступен."));
    }
    group.id = group_id.into();
    group.name = name.into();
    group.networks = vec![scope.into()];
    let network = scope
        .parse::<ipnet::IpNet>()
        .map_err(|_| invalid("Профиль инвентаризации недоступен."))?;
    group.services.retain(|service| {
        service
            .get("asset")
            .and_then(Value::as_str)
            .and_then(|asset| asset.parse::<IpAddr>().ok())
            .is_some_and(|asset| network.contains(&asset))
    });
    if let Some(account_id) = item
        .get("account")
        .and_then(Value::as_str)
        .filter(|account| !account.is_empty())
    {
        let account = database
            .query_opt(
                "SELECT username, revision::text FROM audit_accounts
            WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
                &[&project, &account_id],
            )?
            .ok_or_else(|| invalid("Учётная запись недоступна."))?;
        let username = account.get::<_, String>(0);
        let revision = account.get::<_, String>(1);
        if group.windows.as_ref().is_none_or(|profile| {
            profile.transport != "winrm" || !profile.username.eq_ignore_ascii_case(&username)
        }) {
            return Err(invalid("Учётная запись не соответствует профилю WinRM."));
        }
        group.audit_account = Some(vec![project.into(), account_id.into(), revision]);
    }
    Ok(group)
}

pub(crate) fn saved_web_group(
    database: &mut impl GenericClient,
    project: &str,
    group_id: &str,
    item: &Value,
) -> Result<Group, AuthError> {
    let account_id = item
        .get("account")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Учётная запись недоступна."))?;
    let account = database
        .query_opt(
            "SELECT username, revision::text FROM audit_accounts
        WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
            &[&project, &account_id],
        )?
        .ok_or_else(|| invalid("Учётная запись недоступна."))?;
    let username = account.get::<_, String>(0);
    let revision = account.get::<_, String>(1);
    let connection = item
        .get("winrm")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("Профиль WinRM недоступен."))?;
    let network = connection
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("")
        .parse::<ipnet::IpNet>()
        .map_err(|_| invalid("Профиль WinRM недоступен."))?;
    let suffix = connection
        .get("suffix")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let private = match network {
        ipnet::IpNet::V4(network) => network.network().is_private(),
        ipnet::IpNet::V6(network) => network.network().segments()[0] & 0xfe00 == 0xfc00,
    };
    let domain_account = username
        .split_once(['\\', '@'])
        .is_some_and(|(left, right)| !left.is_empty() && !right.is_empty());
    let name = item.get("name").and_then(Value::as_str).unwrap_or("");
    if !private
        || !valid_hostname(&suffix)
        || !domain_account
        || connection
            .get("username")
            .and_then(Value::as_str)
            .is_none_or(|saved| !saved.eq_ignore_ascii_case(&username))
        || name.trim().is_empty()
        || name.chars().count() > 100
        || name.chars().any(char::is_control)
    {
        return Err(invalid("Профиль WinRM недоступен."));
    }
    Ok(Group {
        id: group_id.into(),
        project_id: project.into(),
        name: name.into(),
        networks: vec![network.to_string()],
        windows: Some(Profile {
            username,
            dns_suffixes: vec![suffix],
            transport: "winrm".into(),
            winrm_auth: WinrmAuth::Kerberos,
            identity_file: None,
            known_hosts: None,
            password_file: None,
            file_roots: Vec::new(),
            all_local_disks: false,
            allow_winrm_http: connection
                .get("allow_http")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }),
        linux: None,
        vmware_leases: None,
        directory: None,
        services: Vec::new(),
        linux_oval: Vec::new(),
        agent_only: false,
        audit_account: Some(vec![project.into(), account_id.into(), revision]),
    })
}

pub(crate) fn registered_agent_group(project: &str) -> Group {
    Group {
        id: "registered-agents".into(),
        project_id: project.into(),
        name: "Зарегистрированные агенты".into(),
        networks: vec![
            "10.0.0.0/8".into(),
            "172.16.0.0/12".into(),
            "192.168.0.0/16".into(),
        ],
        windows: None,
        linux: None,
        vmware_leases: None,
        directory: None,
        services: Vec::new(),
        linux_oval: Vec::new(),
        agent_only: true,
        audit_account: None,
    }
}

pub(crate) fn saved_fingerprint(
    database: &mut impl GenericClient,
    project: &str,
    group_id: &str,
) -> Result<Option<String>, AuthError> {
    let saved = database
        .query_one(
            "SELECT inventory_groups FROM projects WHERE id = $1::text::uuid",
            &[&project],
        )?
        .get::<_, Value>(0);
    let Some(item) = saved
        .as_array()
        .into_iter()
        .flatten()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(group_id))
    else {
        return Ok(None);
    };
    let option = item.get("option").and_then(Value::as_str).unwrap_or("");
    if !matches!(option, "web-winrm" | "web-rpc" | "web-rpc-combined") {
        let resolved = (|| {
            let configured = configured_groups()?;
            saved_configuration_group(database, project, group_id, item, &configured)?.fingerprint()
        })();
        return match resolved {
            Ok(fingerprint) => Ok(Some(fingerprint)),
            Err(AuthError::InvalidInput(_)) => Ok(None),
            Err(error) => Err(error),
        };
    }
    if option != "web-winrm" {
        return crate::rpc_inventory::saved_fingerprint(database, project, group_id);
    }
    match saved_web_group(database, project, group_id, item).and_then(|group| group.fingerprint()) {
        Ok(fingerprint) => Ok(Some(fingerprint)),
        Err(AuthError::InvalidInput(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn registered_agent_fingerprint(project: &str) -> Result<String, AuthError> {
    registered_agent_group(project).fingerprint()
}

pub(crate) fn configured_groups() -> Result<Vec<Group>, AuthError> {
    let Some(path) = std::env::var_os("AUDIT_MANAGED_INVENTORY_FILE") else {
        return Ok(Vec::new());
    };
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return Err(invalid(
            "Настройки сетевой инвентаризации недоступны или неверны.",
        ));
    }
    let data = std::fs::read(path)
        .map_err(|_| invalid("Настройки сетевой инвентаризации недоступны или неверны."))?;
    parse_manifest(&data)
}

const MAX_OUTPUT: usize = 6 * 1024 * 1024;

const DNS_TARGETED: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$data = [Console]::In.ReadToEnd() | ConvertFrom-Json
$entry = [Net.Dns]::GetHostEntry($data.address)
$hostname = $entry.HostName.TrimEnd('.').ToLowerInvariant()
$addresses = @([Net.Dns]::GetHostAddresses($hostname) | ForEach-Object { $_.IPAddressToString })
if ($data.address -notin $addresses) { throw 'DNS round trip failed' }
[Console]::Write((@{asset=$data.address;hostname=$hostname;addresses=$addresses} | ConvertTo-Json -Compress))
"#;

const WINDOWS_SSH: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$stream = [IO.MemoryStream]::new([Convert]::FromBase64String([Console]::ReadLine()))
$reader = [IO.StreamReader]::new([IO.Compression.GZipStream]::new($stream, [IO.Compression.CompressionMode]::Decompress))
try { $inputData = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
$probe = [scriptblock]::Create($inputData.probe)
$result = & $probe $inputData.file_roots_json | ConvertTo-Json -Depth 6 -Compress
$bytes = [Text.Encoding]::UTF8.GetBytes($result)
$output = [Console]::OpenStandardOutput()
$gzip = [IO.Compression.GZipStream]::new($output, [IO.Compression.CompressionMode]::Compress, $true)
try { $gzip.Write($bytes, 0, $bytes.Length) } finally { $gzip.Dispose() }
$output.Flush()
"#;

const WINRM: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$inputData = [Console]::In.ReadToEnd() | ConvertFrom-Json
$secure = [Security.SecureString]::new()
foreach ($character in $inputData.secret.ToCharArray()) { $secure.AppendChar($character) }
$secure.MakeReadOnly()
$credential = [System.Management.Automation.PSCredential]::new($inputData.username, $secure)
$remote = [scriptblock]::Create($inputData.probe)
try {
    $addresses = @([Net.Dns]::GetHostAddresses($inputData.hostname) | ForEach-Object {$_.ToString()})
    if ($inputData.address -notin $addresses -or ($addresses | Where-Object {$_ -notin $inputData.addresses})) {
        [Console]::WriteLine('AUDIT_DNS_CHANGED')
        exit 3
    }
    $options = New-PSSessionOption -OpenTimeout 7000 -OperationTimeout 20000
    $session = New-PSSession -ComputerName $inputData.hostname -UseSSL -Authentication $inputData.authentication -Credential $credential -SessionOption $options
    try {
        $result = Invoke-Command -Session $session -ScriptBlock $remote -ArgumentList $inputData.file_roots_json
        $result | ConvertTo-Json -Depth 6 -Compress
    } finally { Remove-PSSession -Session $session }
} catch {
    if ($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -match 'AccessDenied') {
        [Console]::WriteLine('AUDIT_ACCESS_DENIED')
    } else { [Console]::WriteLine('AUDIT_SESSION_FAILED') }
    exit 2
}
"#;

fn discover_candidate(
    group: &Group,
    asset: &str,
    expected_host: &str,
) -> Result<Candidate, AuthError> {
    let script = std::env::var_os("AUDIT_TARGETED_DNS_SCRIPT").map(PathBuf::from);
    let input = serde_json::to_vec(&serde_json::json!({"address":asset}))
        .map_err(|_| AuthError::Unavailable)?;
    let (success, output) = crate::rpc_inventory::bounded(
        crate::rpc_inventory::command(script, DNS_TARGETED)?,
        &input,
        Duration::from_secs(20),
        64 * 1024,
    )?;
    if !success {
        return Err(invalid(
            "Узел не прошёл проверку имени и области доступа группы.",
        ));
    }
    let row: Value = serde_json::from_slice(&output)
        .map_err(|_| invalid("Служба DNS-обнаружения вернула неверный ответ."))?;
    if row.get("asset").and_then(Value::as_str) != Some(asset) {
        return Err(invalid("Служба DNS-обнаружения вернула неверный ответ."));
    }
    let hostname = row
        .get("hostname")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Служба DNS-обнаружения вернула неверный ответ."))?;
    let addresses = row
        .get("addresses")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("Служба DNS-обнаружения вернула неверный ответ."))?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| invalid("Служба DNS-обнаружения вернула неверный ответ."))
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_candidate(asset, hostname, &addresses, group, expected_host)
}

fn windows_ssh_request(script: &str) -> Result<(String, Vec<u8>), AuthError> {
    use flate2::{Compression, GzBuilder};
    let payload = serde_json::to_vec(&serde_json::json!({
        "probe":script, "file_roots_json":serde_json::json!({"paths":[], "all_local_disks":false}).to_string()
    })).map_err(|_| AuthError::Unavailable)?;
    let mut gzip = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::default());
    gzip.write_all(&payload)
        .map_err(|_| AuthError::Unavailable)?;
    let argument = STANDARD.encode(gzip.finish().map_err(|_| AuthError::Unavailable)?);
    let launcher = format!(
        "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand {}",
        crate::rpc_inventory::encoded(WINDOWS_SSH)
    );
    let command = format!(r#"cmd.exe /d /s /c "echo {argument} | {launcher}""#);
    if command.len() <= 8000 {
        Ok((command, Vec::new()))
    } else {
        Ok((launcher, format!("{argument}\n").into_bytes()))
    }
}

fn read_ssh(profile: &Profile, candidate: &Candidate, script: &str) -> Result<Value, AuthError> {
    let identity = profile
        .identity_file
        .as_ref()
        .filter(|path| Path::new(path).is_file());
    let known = profile
        .known_hosts
        .as_ref()
        .filter(|path| Path::new(path).is_file());
    let (Some(identity), Some(known)) = (identity, known) else {
        return Err(invalid(
            "Проверьте файлы закрытого ключа и доверенных SSH-узлов на сервере.",
        ));
    };
    let (remote, request) = windows_ssh_request(script)?;
    let known = Path::new(known).to_string_lossy().replace('\\', "/");
    let options = [
        "BatchMode=yes".into(),
        "StrictHostKeyChecking=yes".into(),
        "GlobalKnownHostsFile=none".into(),
        format!(r#"UserKnownHostsFile="{known}""#),
        format!("HostKeyAlias={}", candidate.hostname),
        "CheckHostIP=no".into(),
        "UpdateHostKeys=no".into(),
        "IdentityAgent=none".into(),
        "IdentitiesOnly=yes".into(),
        "PreferredAuthentications=publickey".into(),
        "PasswordAuthentication=no".into(),
        "KbdInteractiveAuthentication=no".into(),
        "ClearAllForwardings=yes".into(),
        "ConnectTimeout=5".into(),
        "ConnectionAttempts=1".into(),
    ];
    let mut command = Command::new("ssh");
    command.arg("-F").arg("none").arg("-T");
    for option in options {
        command.arg("-o").arg(option);
    }
    command
        .arg("-i")
        .arg(identity)
        .arg("-l")
        .arg(&profile.username)
        .arg("--")
        .arg(&candidate.address)
        .arg(remote);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let (success, output) =
        crate::rpc_inventory::bounded(command, &request, Duration::from_secs(35), MAX_OUTPUT)?;
    if !success {
        return Err(invalid(
            "Точечный сбор Windows недоступен. Проверьте транспорт и сроки действия учётной записи.",
        ));
    }
    let decoder = flate2::read::GzDecoder::new(output.as_slice());
    let mut decoded = Vec::new();
    decoder
        .take(MAX_OUTPUT as u64 + 1)
        .read_to_end(&mut decoded)
        .map_err(|_| invalid("Неполный ответ сборщика Windows по SSH."))?;
    if decoded.is_empty() || decoded.len() > MAX_OUTPUT {
        return Err(invalid("Ответ службы инвентаризации превысил лимит."));
    }
    serde_json::from_slice(&decoded)
        .map_err(|_| invalid("Точечный сборщик Windows вернул неверный ответ."))
}

fn winrm_secret(profile: &Profile) -> Result<zeroize::Zeroizing<String>, AuthError> {
    let path = profile
        .password_file
        .as_ref()
        .ok_or_else(|| invalid("Для профиля WinRM не задана учётная запись."))?;
    let file = std::fs::File::open(path)
        .map_err(|_| invalid("Служба планировщика не может прочитать файл секрета WinRM."))?;
    let mut bytes = Vec::new();
    file.take(4097)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid("Служба планировщика не может прочитать файл секрета WinRM."))?;
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err(invalid(
            "Файл секрета WinRM пуст или превышает допустимый размер.",
        ));
    }
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
    let secret = std::str::from_utf8(bytes)
        .map_err(|_| invalid("Файл секрета WinRM пуст или превышает допустимый размер."))?
        .trim_end_matches(['\r', '\n']);
    if secret.is_empty() {
        return Err(invalid(
            "Файл секрета WinRM пуст или превышает допустимый размер.",
        ));
    }
    Ok(zeroize::Zeroizing::new(secret.to_owned()))
}

fn read_winrm(
    profile: &Profile,
    candidate: &Candidate,
    group: &Group,
    script: &str,
) -> Result<Value, AuthError> {
    let networks = group
        .networks
        .iter()
        .filter_map(|network| network.parse::<ipnet::IpNet>().ok())
        .collect::<Vec<_>>();
    if candidate
        .addresses
        .iter()
        .filter_map(|address| address.parse::<IpAddr>().ok())
        .any(|address| !networks.iter().any(|network| network.contains(&address)))
    {
        return Err(invalid(
            "Обнаружен адрес узла за пределами разрешённых сетей.",
        ));
    }
    let address = candidate
        .address
        .parse::<IpAddr>()
        .map_err(|_| AuthError::Unavailable)?;
    let socket = std::net::SocketAddr::new(address, 5986);
    let stream = TcpStream::connect_timeout(&socket, Duration::from_secs(4))
        .map_err(|_| invalid("Точечный сбор Windows недоступен. Проверьте транспорт и сроки действия учётной записи."))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(4)))
        .map_err(|_| AuthError::Unavailable)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(4)))
        .map_err(|_| AuthError::Unavailable)?;
    let connector = native_tls::TlsConnector::builder()
        .build()
        .map_err(|_| AuthError::Unavailable)?;
    let _tls = connector
        .connect(&candidate.hostname, stream)
        .map_err(|_| invalid("Подлинность узла не подтверждена. Проверьте сертификат WinRM."))?;
    drop(_tls);
    let secret = winrm_secret(profile)?;
    let request = zeroize::Zeroizing::new(serde_json::to_vec(&serde_json::json!({
        "hostname":candidate.hostname, "address":candidate.address, "addresses":candidate.addresses,
        "username":profile.username, "secret":&*secret, "authentication":profile.winrm_auth, "use_ssl":true,
        "probe":script, "file_roots_json":serde_json::json!({"paths":[], "all_local_disks":false}).to_string()
    })).map_err(|_| AuthError::Unavailable)?);
    let (success, output) = crate::rpc_inventory::bounded(
        crate::rpc_inventory::command(None, WINRM)?,
        &request,
        Duration::from_secs(35),
        MAX_OUTPUT,
    )?;
    if !success {
        return Err(invalid(
            "Точечный сбор Windows недоступен. Проверьте транспорт и сроки действия учётной записи.",
        ));
    }
    serde_json::from_slice(&output)
        .map_err(|_| invalid("Точечный сборщик Windows вернул неверный ответ."))
}

pub(crate) fn collect(
    group: &Group,
    asset: &str,
    identity: &Value,
    plan: &[Value],
) -> Result<Value, AuthError> {
    let expected_host = identity
        .get("host")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("В исходном снимке отсутствует идентификатор Windows."))?;
    let candidate = discover_candidate(group, asset, expected_host)?;
    let script = collector_script(identity, plan)?;
    let profile = group.windows.as_ref().ok_or_else(|| {
        invalid("Для адреса узла требуется разрешённая группа инвентаризации Windows.")
    })?;
    match profile.transport.as_str() {
        "ssh" => read_ssh(profile, &candidate, &script),
        "winrm" => read_winrm(profile, &candidate, group, &script),
        _ => Err(invalid(
            "Для адреса узла требуется разрешённая группа инвентаризации Windows.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    const PROJECT: &str = "11111111-1111-1111-2222-222222222222";

    fn manifest() -> Vec<u8> {
        serde_json::to_vec(&json!({"groups": [
            {"id":"exact-windows", "project_id":PROJECT, "name":"Windows Test",
             "networks":["192.0.2.155/32"],
             "windows":{"username":"AuditLedger", "dns_suffixes":["corp.example"], "transport":"ssh",
                        "identity_file":"C:\\Audit\\test.key", "known_hosts":"C:\\Audit\\known_hosts"}},
            {"id":"wrong-transport", "project_id":PROJECT, "name":"RPC", "networks":["192.0.2.0/24"],
             "windows":{"username":"AuditLedger", "dns_suffixes":[], "transport":"rpc"}},
            {"id":"other-project", "project_id":"33333333-3333-3333-3333-333333333333", "name":"Other",
             "networks":["192.0.2.0/24"],
             "windows":{"username":"AuditLedger", "dns_suffixes":["corp.example"], "transport":"ssh",
                        "identity_file":"C:\\Audit\\other.key", "known_hosts":"C:\\Audit\\other_known_hosts"}}
        ]})).unwrap()
    }

    #[test]
    fn basic_winrm_supports_local_admin_without_domain_suffix() {
        let raw = serde_json::to_vec(&json!({"groups": [{
            "id":"workgroup", "project_id":PROJECT, "name":"Workgroup", "networks":["192.0.2.155/32"],
            "windows":{"username":".\\LocalAudit", "dns_suffixes":[], "transport":"winrm",
                       "winrm_auth":"basic", "password_file":"C:\\Audit\\workgroup.secret"}
        }]}))
        .unwrap();
        let groups = super::parse_manifest(&raw).unwrap();
        let group = &groups[0];
        let candidate = super::validate_candidate(
            "192.0.2.155",
            "example",
            &["192.0.2.155".into()],
            group,
            "example",
        )
        .unwrap();
        assert_eq!(candidate.hostname, "example");
        assert!(
            super::validate_candidate(
                "192.0.2.155",
                "192.0.2.155",
                &["192.0.2.155".into()],
                group,
                "192",
            )
            .is_err()
        );
    }

    #[test]
    fn winrm_session_uses_the_configured_authentication_with_https() {
        assert!(super::WINRM.contains("-UseSSL -Authentication $inputData.authentication"));
        assert!(!super::WINRM.contains("-Authentication Kerberos"));
    }

    #[test]
    fn basic_winrm_rejects_http_and_authentication_is_winrm_only() {
        for windows in [
            json!({"username":".\\LocalAudit", "dns_suffixes":[], "transport":"winrm",
                   "winrm_auth":"basic", "allow_winrm_http":true,
                   "password_file":"C:\\Audit\\workgroup.secret"}),
            json!({"username":"AuditLedger", "dns_suffixes":["corp.example"], "transport":"ssh",
                   "winrm_auth":"basic", "identity_file":"C:\\Audit\\test.key",
                   "known_hosts":"C:\\Audit\\known_hosts"}),
            json!({"username":"CORP\\AuditReader", "dns_suffixes":["corp.example"], "transport":"winrm",
                   "winrm_auth":"negotiate", "password_file":"C:\\Audit\\winrm.secret"}),
        ] {
            let raw = serde_json::to_vec(&json!({"groups": [{
                "id":"invalid-auth", "project_id":PROJECT, "name":"Invalid auth",
                "networks":["192.0.2.155/32"], "windows":windows
            }]}))
            .unwrap();
            assert!(super::parse_manifest(&raw).is_err());
        }
    }

    #[test]
    fn configured_group_fingerprint_matches_python_for_windows_and_linux() {
        let raw = serde_json::to_vec(&json!({"groups": [{
            "id":"mixed", "project_id":PROJECT, "name":"Mixed", "networks":["10.20.0.0/24"],
            "windows":{"username":"CORP\\AuditReader", "dns_suffixes":["win.corp.example"], "transport":"winrm",
                       "password_file":"C:\\Audit\\winrm.secret"},
            "linux":{"username":"audit", "dns_suffixes":["linux.corp.example"], "transport":"ssh",
                     "identity_file":"C:\\Audit\\linux.key", "known_hosts":"C:\\Audit\\known_hosts"}
        }]})).unwrap();
        let groups = super::parse_manifest(&raw).unwrap();
        assert_eq!(
            groups[0].fingerprint().unwrap(),
            "a4caad54a0e09046b76c680f5dd2161cd9b298fd8ca137e2dddb828edd2ab1ed"
        );
    }

    #[test]
    fn target_groups_require_exact_allowed_ip_and_interactive_windows_transport() {
        let groups = super::parse_manifest(&manifest()).unwrap();
        let selected = super::groups_for_target(&groups, PROJECT, "192.0.2.155").unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].id, "exact-windows");
        assert_eq!(selected[0].name, "Windows Test");
        for address in ["192.0.2.156", "127.0.0.1", "0.0.0.0", "not-an-ip"] {
            assert!(
                super::groups_for_target(&groups, PROJECT, address)
                    .unwrap()
                    .is_empty(),
                "{address}"
            );
        }
    }

    #[test]
    fn collector_script_contains_only_the_bound_identity_and_plan() {
        let identity = json!({"host":"example", "version":"10.0.19045", "ubr":2006, "arch":"x64"});
        let plan = vec![
            json!({"id":0, "object":"oval:fixture:obj:1", "version":"1", "kind":"file",
            "path":"C:\\Windows\\System32\\ntdll.dll", "view":"64_bit"}),
        ];
        let script = super::collector_script(&identity, &plan).unwrap();
        assert!(!script.contains("__AUDIT_REQUEST__"));
        assert!(!script.contains("secret"));
        assert!(!script.contains("password"));
        let encoded = script
            .split("FromBase64String('")
            .nth(1)
            .unwrap()
            .split("')")
            .next()
            .unwrap();
        use base64::{Engine, engine::general_purpose::STANDARD};
        let request: serde_json::Value =
            serde_json::from_slice(&STANDARD.decode(encoded).unwrap()).unwrap();
        assert_eq!(request, json!({"identity":identity, "targets":plan}));
    }

    #[test]
    fn dns_candidate_must_round_trip_and_match_the_snapshot_identity() {
        let groups = super::parse_manifest(&manifest()).unwrap();
        let group = &groups[0];
        let candidate = super::validate_candidate(
            "192.0.2.155",
            "example.corp.example",
            &["192.0.2.155".into()],
            group,
            "example",
        )
        .unwrap();
        assert_eq!(candidate.hostname, "example.corp.example");
        for (hostname, addresses) in [
            ("other.corp.example", vec!["192.0.2.155".into()]),
            ("example.corp.example", vec!["192.0.2.156".into()]),
            ("example.untrusted.example", vec!["192.0.2.155".into()]),
        ] {
            assert!(
                super::validate_candidate("192.0.2.155", hostname, &addresses, group, "example")
                    .is_err()
            );
        }
    }
}
