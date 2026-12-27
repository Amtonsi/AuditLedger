use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    net::Ipv4Addr,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use postgres::{Client, GenericClient, Transaction};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    audit_accounts, auth::AuthError, canonical, coverage, inventory, snapshot_storage,
    windows_snapshots,
};

const PROTOCOL: &str = "auditledger-inventory/1";

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

#[derive(Clone, Debug)]
struct RpcGroup {
    project: String,
    id: String,
    name: String,
    account: String,
    revision: String,
    username: String,
    targets: Option<BTreeMap<String, String>>,
}

impl RpcGroup {
    fn from_saved(
        item: &Value,
        project: &str,
        account: &str,
        revision: &str,
        username: &str,
        targets: Option<BTreeMap<String, String>>,
    ) -> Result<Self, AuthError> {
        let text = |name: &str| {
            item.get(name)
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("Группа RPC больше недоступна."))
        };
        if item.get("option").and_then(Value::as_str) != Some("web-rpc")
            || text("account")? != account
            || !text("rpc_username")?.eq_ignore_ascii_case(username)
            || username.is_empty()
            || username.len() > 80
            || username.contains(['\\', '@', '\r', '\n', '\0'])
        {
            return Err(invalid(
                "Учётная запись RPC изменилась. Запустите задание заново.",
            ));
        }
        Ok(Self {
            project: project.into(),
            id: text("id")?.into(),
            name: text("name")?.into(),
            account: account.into(),
            revision: revision.into(),
            username: username.into(),
            targets,
        })
    }

    fn document(&self) -> Value {
        let project = &self.project;
        let mut document = json!({
            "id": self.id, "project_id": project, "name": self.name,
            "networks": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
            "windows": {"username": self.username, "dns_suffixes": [], "transport": "rpc",
                "identity_file": null, "known_hosts": null, "password_file": null,
                "file_roots": [], "all_local_disks": false},
            "linux": null, "vmware_leases": null, "agent_only": false,
            "audit_account": [project, self.account, self.revision],
        });
        if let Some(targets) = &self.targets {
            document["rpc_targets"] = json!(targets);
        }
        document
    }

    fn fingerprint(&self) -> String {
        canonical::digest(&self.document())
    }
}

fn local_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 4
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && !path.chars().any(char::is_control)
}

fn parent_path(path: &str) -> Option<String> {
    let (parent, _) = path.rsplit_once('\\')?;
    if parent.len() == 2 && parent.ends_with(':') {
        Some(format!("{parent}\\"))
    } else {
        Some(parent.into())
    }
}

fn extend_files(
    response: &mut Value,
    rows: &[Value],
    allowed: &BTreeSet<String>,
) -> Result<BTreeMap<String, u64>, AuthError> {
    let mut counts = BTreeMap::new();
    for row in rows {
        let path = row
            .get("reference")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Ответ WMI содержит файл за пределами обследования."))?;
        let parent = parent_path(path)
            .ok_or_else(|| invalid("Ответ WMI содержит файл за пределами обследования."))?
            .to_lowercase();
        let name = path.rsplit('\\').next().unwrap_or("");
        if !local_path(path)
            || row.get("source").and_then(Value::as_str) != Some("files")
            || !allowed.contains(&parent)
            || row.get("name").and_then(Value::as_str) != Some(name)
        {
            return Err(invalid(
                "Ответ WMI содержит файл за пределами обследования.",
            ));
        }
        *counts.entry(parent).or_insert(0) += 1;
    }
    response
        .get("software")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("Некорректный ответ WMI."))?;
    response["software"]
        .as_array_mut()
        .expect("checked software")
        .extend_from_slice(rows);
    Ok(counts)
}

fn parse_rpc_response(raw: &[u8], request_id: &str, address: &str) -> Result<Value, AuthError> {
    if raw.is_empty() || raw.len() > 32 * 1024 * 1024 {
        return Err(invalid("Некорректный размер ответа WMI."));
    }
    let split = raw.iter().position(|byte| *byte == b'\n');
    let (first, rest) = split.map_or((raw, &[][..]), |index| (&raw[..index], &raw[index + 1..]));
    let checkpoint = first.starts_with(b"AUDIT_RPC_CHECKPOINT ");
    let first = if checkpoint {
        &first[b"AUDIT_RPC_CHECKPOINT ".len()..]
    } else {
        raw
    };
    let mut response: Value =
        serde_json::from_slice(first).map_err(|_| invalid("WMI вернул неверный JSON."))?;
    if response.get("protocol").and_then(Value::as_str) != Some(PROTOCOL)
        || response.get("request_id").and_then(Value::as_str) != Some(request_id)
        || response.get("address").and_then(Value::as_str) != Some(address)
        || !response.get("rpc_sections").is_some_and(Value::is_object)
    {
        return Err(invalid(
            "Ответ сборщика WMI не соответствует текущему запросу AuditLedger.",
        ));
    }
    if !checkpoint {
        return Ok(response);
    }
    let mut frames = BTreeMap::<String, Value>::new();
    for line in rest
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let space = line
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or_else(|| invalid("Неверный раздел дополнительной инвентаризации WMI."))?;
        let marker = std::str::from_utf8(&line[..space])
            .map_err(|_| invalid("Неверный раздел дополнительной инвентаризации WMI."))?;
        if !matches!(
            marker,
            "AUDIT_RPC_DEFENDER"
                | "AUDIT_RPC_SOFTWARE"
                | "AUDIT_RPC_ROOT_FILES"
                | "AUDIT_RPC_DIRECTORY_FILES"
                | "AUDIT_RPC_SERVICES"
        ) || frames.contains_key(marker)
        {
            return Err(invalid(
                "Неверный раздел дополнительной инвентаризации WMI.",
            ));
        }
        frames.insert(
            marker.into(),
            serde_json::from_slice(&line[space + 1..])
                .map_err(|_| invalid("Неверный раздел дополнительной инвентаризации WMI."))?,
        );
    }
    if let Some(frame) = frames.remove("AUDIT_RPC_DEFENDER") {
        response["rpc_sections"]["defender"] = frame;
    } else if response["rpc_sections"].get("defender").is_some() {
        return Err(invalid(
            "Ответ сборщика WMI не содержит состояние Microsoft Defender.",
        ));
    }
    if let Some(frame) = frames.remove("AUDIT_RPC_SERVICES") {
        let value = frame.get("value").filter(|value| value.is_object());
        if response["rpc_sections"]["services"]["status"] != "unavailable"
            || value
                .and_then(|value| value.get("scope"))
                .and_then(Value::as_str)
                != Some("registry_configuration")
            || !value.is_some_and(|value| value.get("entries").is_some_and(Value::is_array))
        {
            return Err(invalid(
                "Неверный ответ при чтении конфигурации служб через WMI.",
            ));
        }
        response["rpc_sections"]["services"]["status"] = json!("partial");
        response["rpc_sections"]["services"]["value"] = frame["value"].clone();
    }
    if let Some(frame) = frames.remove("AUDIT_RPC_SOFTWARE") {
        let rows = frame
            .get("software")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("Неверный ответ дополнительных источников ПО."))?;
        let coverage = frame
            .get("coverage")
            .and_then(Value::as_object)
            .ok_or_else(|| invalid("Неверный ответ дополнительных источников ПО."))?;
        if coverage.len() != 2
            || !coverage.contains_key("msi")
            || !coverage.contains_key("user_registry")
            || rows.iter().any(|row| {
                !matches!(
                    row.get("source").and_then(Value::as_str),
                    Some("msi" | "user_registry")
                )
            })
        {
            return Err(invalid("Неверный ответ дополнительных источников ПО."));
        }
        response["software"]
            .as_array_mut()
            .ok_or_else(|| invalid("Некорректный ответ WMI."))?
            .extend_from_slice(rows);
        let target = response["software_coverage"]
            .as_object_mut()
            .ok_or_else(|| invalid("Некорректный ответ WMI."))?;
        for (key, value) in coverage {
            target.insert(key.clone(), value.clone());
        }
    }
    if (frames.contains_key("AUDIT_RPC_ROOT_FILES")
        || frames.contains_key("AUDIT_RPC_DIRECTORY_FILES"))
        && !response["software_coverage"].is_object()
    {
        return Err(invalid("Некорректный ответ WMI."));
    }
    if let Some(frame) = frames.remove("AUDIT_RPC_ROOT_FILES") {
        let rows = frame
            .get("software")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("Неверная выборка файлов в корне диска."))?;
        let coverage = frame
            .get("coverage")
            .ok_or_else(|| invalid("Неверная выборка файлов в корне диска."))?;
        let roots = coverage
            .get("roots")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("Неверная выборка файлов в корне диска."))?;
        let mut allowed = BTreeSet::new();
        for root in roots {
            let root = root
                .as_str()
                .filter(|root| {
                    let bytes = root.as_bytes();
                    bytes.len() == 3
                        && bytes[0].is_ascii_alphabetic()
                        && bytes[1] == b':'
                        && bytes[2] == b'\\'
                })
                .ok_or_else(|| invalid("Неверная выборка файлов в корне диска."))?;
            allowed.insert(root.to_lowercase());
        }
        extend_files(&mut response, rows, &allowed)?;
        response["software_coverage"]["files"] = json!({"status": if roots.is_empty() {"unavailable"} else {"partial"},
            "roots": roots, "records": rows.len(), "errors": coverage.get("errors"), "scope": "drive_roots"});
    }
    if let Some(frame) = frames.remove("AUDIT_RPC_DIRECTORY_FILES") {
        let windows = response
            .get("windows_directory")
            .and_then(Value::as_str)
            .filter(|path| local_path(path))
            .ok_or_else(|| invalid("Некорректный ответ инвентаризации системных каталогов WMI."))?;
        let expected = [
            format!("{}\\System32\\drivers", windows.trim_end_matches('\\')),
            format!("{}\\System32", windows.trim_end_matches('\\')),
        ];
        let directories = frame
            .get("directories")
            .and_then(Value::as_array)
            .filter(|rows| rows.len() == 2)
            .ok_or_else(|| invalid("Некорректный перечень системных каталогов WMI."))?;
        let mut allowed = BTreeSet::new();
        for (entry, expected) in directories.iter().zip(expected) {
            let path = entry
                .get("path")
                .and_then(Value::as_str)
                .filter(|path| local_path(path))
                .ok_or_else(|| {
                    invalid("Ответ WMI содержит каталог за пределами заданного обследования.")
                })?;
            if !path.eq_ignore_ascii_case(&expected)
                || !matches!(
                    entry.get("status").and_then(Value::as_str),
                    Some("collected" | "partial" | "unavailable" | "skipped")
                )
            {
                return Err(invalid(
                    "Ответ WMI содержит каталог за пределами заданного обследования.",
                ));
            }
            if matches!(entry["status"].as_str(), Some("collected" | "partial")) {
                allowed.insert(path.to_lowercase());
            }
        }
        let rows = frame
            .get("software")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("Некорректный ответ WMI."))?;
        let counts = extend_files(&mut response, rows, &allowed)?;
        // Count attached observations after validation. Older reports do not
        // include per-directory counts, and a missing count must not erase a row.
        let normalized: Vec<_> = directories
            .iter()
            .map(|entry| {
                let path = entry["path"].as_str().expect("validated directory");
                let records = counts.get(&path.to_lowercase()).copied().unwrap_or(0);
                json!({"path":path,"status":entry["status"],"records":records})
            })
            .collect();
        let previous = response["software_coverage"]["files"].clone();
        if !previous.is_null() && !previous.is_object() {
            return Err(invalid("Некорректный ответ WMI."));
        }
        let records = previous
            .get("records")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .checked_add(rows.len() as u64)
            .filter(|&count| count <= i64::MAX as u64)
            .ok_or_else(|| invalid("Некорректное количество файлов WMI."))?;
        if previous.is_null() {
            response["software_coverage"]["files"] = json!({"roots":[]});
        }
        response["software_coverage"]["files"]["status"] = json!(if allowed.is_empty()
            && previous
                .get("roots")
                .and_then(Value::as_array)
                .is_none_or(|roots| roots.is_empty())
        {
            "unavailable"
        } else {
            "partial"
        });
        response["software_coverage"]["files"]["scope"] = json!("wmi_directories");
        response["software_coverage"]["files"]["records"] = json!(records);
        response["software_coverage"]["files"]["directories"] = Value::Array(normalized);
    }
    Ok(response)
}

const DNS_DISCOVERY: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
[Console]::InputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$data = [Console]::In.ReadToEnd() | ConvertFrom-Json
foreach ($address in $data.addresses) {
    try {
        $entry = [Net.Dns]::GetHostEntry($address)
        $hostname = $entry.HostName.TrimEnd('.')
        $computer = $hostname.Split('.')[0]
        $resolved = @([Net.Dns]::GetHostAddresses($hostname) | ForEach-Object { $_.IPAddressToString })
        if ($computer -match '^[^\W_](?:(?:[^\W_]|-){0,13}[^\W_])?$' -and $address -in $resolved) {
            [Console]::WriteLine((@{asset=$address;hostname=$computer} | ConvertTo-Json -Compress))
        }
    } catch {}
}
"#;

#[derive(Clone, Debug)]
struct Candidate {
    address: String,
    hostname: String,
    computer: String,
    verify_host: bool,
}

struct Selected {
    id: String,
    project: String,
    payload: Value,
    saved_groups: Value,
    result: Option<Value>,
}

struct Prepared {
    id: String,
    project: String,
    payload: Value,
    group: RpcGroup,
    profiles: BTreeMap<String, RpcGroup>,
    result: Option<Value>,
}

fn scope_addresses(scope: &str) -> Result<Vec<Ipv4Addr>, AuthError> {
    let (first, last) = coverage::range_bounds(scope)?;
    let (std::net::IpAddr::V4(first), std::net::IpAddr::V4(last)) = (first, last) else {
        return Err(invalid("Для RPC укажите частную область IPv4."));
    };
    if !first.is_private()
        || !last.is_private()
        || last < first
        || u32::from(last) - u32::from(first) >= 1024
    {
        return Err(invalid(
            "RPC допускает до 1024 адресов в одной разрешённой частной сети IPv4.",
        ));
    }
    let same_network = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        .into_iter()
        .any(|network| {
            let network = network.parse::<ipnet::Ipv4Net>().expect("constant network");
            network.contains(&first) && network.contains(&last)
        });
    if !same_network {
        return Err(invalid(
            "Диапазон должен входить в одну разрешённую частную сеть.",
        ));
    }
    Ok((u32::from(first)..=u32::from(last))
        .map(Ipv4Addr::from)
        .collect())
}

fn valid_computer(value: &str) -> bool {
    let count = value.chars().count();
    1 <= count
        && count <= 15
        && value
            .chars()
            .all(|character| character.is_alphanumeric() || character == '-')
        && value.chars().next().is_some_and(char::is_alphanumeric)
        && value.chars().last().is_some_and(char::is_alphanumeric)
}

fn registry_targets(hosts: &Value) -> Result<BTreeMap<String, String>, AuthError> {
    let mut targets = BTreeMap::new();
    for (asset, records) in hosts.as_object().into_iter().flatten() {
        let Ok(address) = asset.parse::<Ipv4Addr>() else {
            continue;
        };
        if !address.is_private() {
            continue;
        }
        let names: BTreeSet<String> = records
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|record| {
                let hostname = record.get("hostname")?.as_str()?.trim_end_matches('.');
                let computer = hostname.split('.').next()?.to_lowercase();
                valid_computer(&computer).then_some(computer)
            })
            .collect();
        if names.len() == 1 {
            targets.insert(
                address.to_string(),
                names.into_iter().next().expect("one name"),
            );
        }
    }
    Ok(targets)
}

pub(crate) fn powershell() -> Result<PathBuf, AuthError> {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let executable = PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    if executable.is_file() {
        Ok(executable)
    } else {
        Err(invalid(
            "Для RPC нужен планировщик на Windows с Windows PowerShell.",
        ))
    }
}

pub(crate) fn encoded(script: &str) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    STANDARD.encode(utf16)
}

pub(crate) fn command(script: Option<PathBuf>, embedded: &str) -> Result<Command, AuthError> {
    let mut command = Command::new(powershell()?);
    command.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
    ]);
    if let Some(script) = script {
        command.arg("-File").arg(script);
    } else {
        command.arg("-EncodedCommand").arg(encoded(embedded));
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    Ok(command)
}

fn read_bounded<R: Read>(reader: R, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut output)?;
    Ok(output)
}

pub(crate) fn bounded(
    mut command: Command,
    input: &[u8],
    timeout: Duration,
    limit: usize,
) -> Result<(bool, Vec<u8>), AuthError> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| AuthError::Unavailable)?;
    let write_result = child
        .stdin
        .take()
        .ok_or(AuthError::Unavailable)
        .and_then(|mut stdin| stdin.write_all(input).map_err(|_| AuthError::Unavailable));
    if write_result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(AuthError::Unavailable);
    }
    let stdout = child.stdout.take().ok_or(AuthError::Unavailable)?;
    let stderr = child.stderr.take().ok_or(AuthError::Unavailable)?;
    let output = thread::spawn(move || read_bounded(stdout, limit));
    let errors = thread::spawn(move || read_bounded(stderr, 32 * 1024));
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|_| AuthError::Unavailable)? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = output.join();
            let _ = errors.join();
            return Err(AuthError::Unavailable);
        }
        thread::sleep(Duration::from_millis(40));
    };
    let output = output
        .join()
        .map_err(|_| AuthError::Unavailable)?
        .map_err(|_| AuthError::Unavailable)?;
    let errors = errors
        .join()
        .map_err(|_| AuthError::Unavailable)?
        .map_err(|_| AuthError::Unavailable)?;
    if output.len() > limit || errors.len() > 32 * 1024 {
        return Err(AuthError::Unavailable);
    }
    Ok((status.success(), output))
}

fn discover(addresses: &[Ipv4Addr]) -> Result<Vec<Candidate>, AuthError> {
    let script = std::env::var_os("AUDIT_DNS_DISCOVERY_SCRIPT").map(PathBuf::from);
    let input =
        serde_json::to_vec(&json!({"addresses": addresses, "names_only": true, "suffixes": []}))
            .map_err(|_| AuthError::Unavailable)?;
    let (success, output) = bounded(
        command(script, DNS_DISCOVERY)?,
        &input,
        Duration::from_secs(75),
        1024 * 1024,
    )?;
    if !success {
        return Err(invalid("Служба DNS-обнаружения завершилась с ошибкой."));
    }
    let expected: BTreeSet<String> = addresses.iter().map(ToString::to_string).collect();
    let mut candidates = BTreeMap::new();
    for line in output
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let row: Value = serde_json::from_slice(line)
            .map_err(|_| invalid("Служба DNS-обнаружения вернула неверный ответ."))?;
        let address = row.get("asset").and_then(Value::as_str).unwrap_or("");
        let hostname = row.get("hostname").and_then(Value::as_str).unwrap_or("");
        if !expected.contains(address)
            || address.parse::<Ipv4Addr>().ok().as_ref()
                != addresses.iter().find(|item| item.to_string() == address)
            || !valid_computer(hostname)
        {
            return Err(invalid("Служба DNS-обнаружения вернула неверный ответ."));
        }
        candidates.insert(
            address.to_owned(),
            Candidate {
                address: address.into(),
                hostname: hostname.into(),
                computer: String::new(),
                verify_host: false,
            },
        );
    }
    Ok(candidates.into_values().collect())
}

enum Collection {
    Report(Value),
    Failed(&'static str),
}

fn packaged_script_matches(bytes: &[u8]) -> bool {
    // The installer emits canonical UTF-8 with BOM and LF, including when
    // the developer's checkout uses CRLF. Check the exact staged content.
    let source = include_str!("../../auditledger/windows_rpc.ps1");
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    bytes
        .strip_prefix(b"\xef\xbb\xbf")
        .is_some_and(|body| body == source.replace("\r\n", "\n").as_bytes())
}

fn rpc_script() -> Result<PathBuf, AuthError> {
    if let Some(path) = std::env::var_os("AUDIT_WINDOWS_RPC_SCRIPT") {
        return Ok(PathBuf::from(path));
    }
    packaged_rpc_script()
}

// Use the installed application path exclusively, including during the package
// smoke test. The encoded script exceeds the Windows command-line limit.
pub(crate) fn packaged_rpc_script() -> Result<PathBuf, AuthError> {
    let path = std::env::current_exe()
        .ok()
        .and_then(|exe| {
            exe.parent()
                .map(|p| p.join("auditledger").join("windows_rpc.ps1"))
        })
        .ok_or(AuthError::Unavailable)?;
    let matches = std::fs::metadata(&path).is_ok_and(|m| {
        m.is_file()
            && m.len() <= include_bytes!("../../auditledger/windows_rpc.ps1").len() as u64 + 3
    }) && std::fs::read(&path).is_ok_and(|bytes| packaged_script_matches(&bytes));
    if !matches {
        return Err(invalid(
            "Файл windows_rpc.ps1 отсутствует или не соответствует версии сервера. Восстановите комплект установки.",
        ));
    }
    Ok(path)
}

fn read_rpc(
    candidate: &Candidate,
    group: &RpcGroup,
    password: &str,
) -> Result<Collection, AuthError> {
    let mut random = Zeroizing::new([0u8; 16]);
    getrandom::fill(random.as_mut()).map_err(|_| AuthError::Unavailable)?;
    let request_id = random
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let request = json!({
        "protocol": PROTOCOL, "request_id": request_id, "address": candidate.address,
        "computer": candidate.computer, "username": group.username, "secret": password,
        "system_file_plan": windows_snapshots::RPC_SYSTEM_FILES
    });
    let payload = Zeroizing::new(serde_json::to_vec(&request).map_err(|_| AuthError::Unavailable)?);
    let script = rpc_script()?;
    let output = match bounded(
        command(Some(script), "")?,
        &payload,
        Duration::from_secs(100),
        32 * 1024 * 1024,
    ) {
        Ok(output) => output,
        Err(_) => return Ok(Collection::Failed("unavailable")),
    };
    if !output.0 {
        let status = match output.1.strip_suffix(b"\n").unwrap_or(&output.1) {
            b"AUDIT_ACCESS_DENIED" => "denied",
            b"AUDIT_WRONG_HOST" => "untrusted",
            b"AUDIT_RPC_UNAVAILABLE" => "unavailable",
            _ => "failed",
        };
        return Ok(Collection::Failed(status));
    }
    let response = match parse_rpc_response(&output.1, &request_id, &candidate.address) {
        Ok(response) => response,
        Err(_) => return Ok(Collection::Failed("failed")),
    };
    if !response
        .get("host")
        .and_then(Value::as_str)
        .is_some_and(valid_computer)
    {
        return Ok(Collection::Failed("untrusted"));
    }
    let expected = candidate
        .verify_host
        .then_some(candidate.computer.as_str())
        .filter(|name| !name.is_empty());
    match windows_snapshots::parse_rpc(&response, &candidate.address, expected) {
        Ok(report) => Ok(Collection::Report(report)),
        Err(_) => Ok(Collection::Failed("untrusted")),
    }
}

fn resolve_saved(
    database: &mut impl GenericClient,
    project: &str,
    item: &Value,
) -> Result<RpcGroup, AuthError> {
    let account_id = item
        .get("account")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Группа RPC больше недоступна."))?;
    let account = database
        .query_opt(
            "SELECT username, revision::text FROM audit_accounts
        WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
            &[&project, &account_id],
        )?
        .ok_or_else(|| invalid("Учётная запись изменилась. Запустите задание заново."))?;
    let username = account.get::<_, String>(0);
    let revision = account.get::<_, String>(1);
    let targets = if let Some(binding) = item.get("rpc_registry") {
        let registry = binding
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Утверждённый реестр RPC изменился."))?;
        let expected = binding
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Утверждённый реестр RPC изменился."))?;
        let row = database
            .query_opt(
                "SELECT sha256, hosts FROM network_inventory_feeds
            WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND kind = 'cmdb'",
                &[&project, &registry],
            )?
            .ok_or_else(|| invalid("Утверждённый реестр RPC изменился."))?;
        if row.get::<_, String>(0) != expected {
            return Err(invalid("Утверждённый реестр RPC изменился."));
        }
        let targets = registry_targets(&row.get::<_, Value>(1))?;
        if targets.is_empty() {
            return Err(invalid(
                "В реестре RPC нужны частные IPv4-адреса с именами компьютеров.",
            ));
        }
        Some(targets)
    } else {
        None
    };
    RpcGroup::from_saved(item, project, account_id, &revision, &username, targets)
}

fn combined_group(
    database: &mut impl GenericClient,
    project: &str,
    item: &Value,
    saved: &Value,
) -> Result<(RpcGroup, BTreeMap<String, RpcGroup>, String), AuthError> {
    let members = item
        .get("rpc_groups")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            invalid("Выберите минимум две разные группы RPC с утверждёнными реестрами.")
        })?;
    if !(2..=31).contains(&members.len()) || members.iter().any(|member| !member.is_string()) {
        return Err(invalid(
            "Выберите минимум две разные группы RPC с утверждёнными реестрами.",
        ));
    }
    let mut members: Vec<&str> = members.iter().filter_map(Value::as_str).collect();
    members.sort_unstable();
    if members.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(invalid(
            "Выберите минимум две разные группы RPC с утверждёнными реестрами.",
        ));
    }
    let name = item.get("name").and_then(Value::as_str).unwrap_or("");
    let id = item.get("id").and_then(Value::as_str).unwrap_or("");
    if name.trim().is_empty()
        || name.chars().count() > 100
        || name.chars().any(char::is_control)
        || id.is_empty()
    {
        return Err(invalid("Группа RPC больше недоступна."));
    }
    let mut targets = BTreeMap::<String, String>::new();
    let mut profiles = BTreeMap::<String, RpcGroup>::new();
    let mut fingerprints = BTreeMap::<String, String>::new();
    let mut first_username = None;
    for member in members {
        let saved_member = saved.as_array().into_iter().flatten()
            .find(|candidate| candidate.get("id").and_then(Value::as_str) == Some(member)
                && candidate.get("option").and_then(Value::as_str) == Some("web-rpc"))
            .ok_or_else(|| invalid("Все участники должны быть действующими группами RPC этого проекта с реестром и учётной записью."))?;
        let group = resolve_saved(database, project, saved_member)?;
        let member_targets = group.targets.as_ref().filter(|targets| !targets.is_empty())
            .ok_or_else(|| invalid("Все участники должны быть действующими группами RPC этого проекта с реестром и учётной записью."))?;
        fingerprints.insert(member.into(), group.fingerprint());
        first_username.get_or_insert_with(|| group.username.clone());
        for (asset, hostname) in member_targets {
            if targets.get(asset).is_some_and(|saved| saved != hostname)
                || profiles.get(asset).is_some_and(|saved| {
                    saved.username != group.username
                        || saved.account != group.account
                        || saved.revision != group.revision
                })
            {
                return Err(invalid(
                    "В группах заданы разные имена или учётные записи для одного адреса.",
                ));
            }
            targets.insert(asset.clone(), hostname.clone());
            profiles.insert(asset.clone(), group.clone());
        }
    }
    let group = RpcGroup {
        project: project.into(),
        id: id.into(),
        name: name.into(),
        account: String::new(),
        revision: String::new(),
        username: first_username.ok_or(AuthError::Unavailable)?,
        targets: Some(targets),
    };
    let mut document = group.document();
    let object = document.as_object_mut().ok_or(AuthError::Unavailable)?;
    object.remove("audit_account");
    object.insert("rpc_groups".into(), json!(fingerprints));
    let fingerprint = canonical::digest(&document);
    Ok((group, profiles, fingerprint))
}

fn combined_fingerprint(
    database: &mut impl GenericClient,
    project: &str,
    item: &Value,
    saved: &Value,
) -> Result<String, AuthError> {
    combined_group(database, project, item, saved).map(|(_, _, fingerprint)| fingerprint)
}

pub(crate) fn page_groups(
    database: &mut impl GenericClient,
    project: &str,
    saved: &Value,
) -> Result<
    (
        serde_json::Map<String, Value>,
        serde_json::Map<String, Value>,
        serde_json::Map<String, Value>,
    ),
    AuthError,
> {
    let mut registries = serde_json::Map::new();
    for row in database.query(
        "SELECT id::text, label, sha256, hosts FROM network_inventory_feeds
        WHERE project_id = $1::text::uuid AND kind = 'cmdb' ORDER BY label, id",
        &[&project],
    )? {
        registries.insert(
            row.get::<_, String>(0),
            json!({
                "label": row.get::<_, String>(1), "sha256": row.get::<_, String>(2),
                "targets": registry_targets(&row.get::<_, Value>(3))?,
            }),
        );
    }
    let mut groups = serde_json::Map::new();
    let mut members = serde_json::Map::new();
    for item in saved
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item.get("option").and_then(Value::as_str) == Some("web-rpc"))
    {
        let Ok(group) = resolve_saved(database, project, item) else {
            continue;
        };
        if group
            .targets
            .as_ref()
            .is_some_and(|targets| !targets.is_empty())
        {
            members.insert(group.id.clone(), json!(group.name));
        }
        groups.insert(group.id.clone(), group.document());
    }
    for item in saved
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item.get("option").and_then(Value::as_str) == Some("web-rpc-combined"))
    {
        let Ok((group, _, _)) = combined_group(database, project, item, saved) else {
            continue;
        };
        groups.insert(group.id.clone(), {
            let mut document = group.document();
            if let Some(object) = document.as_object_mut() {
                object.remove("audit_account");
                let fingerprints = item
                    .get("rpc_groups")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .filter_map(|id| {
                        groups
                            .get(id)
                            .map(|group| (id.to_owned(), json!(canonical::digest(group))))
                    })
                    .collect::<serde_json::Map<_, _>>();
                object.insert("rpc_groups".into(), Value::Object(fingerprints));
            }
            document
        });
    }
    Ok((registries, groups, members))
}

pub(crate) fn registry_scope_error(group: &Value, scope: &str) -> Option<String> {
    let targets = group.get("rpc_targets").and_then(Value::as_object);
    if scope.is_empty() {
        return if targets.is_some_and(|targets| !targets.is_empty() && targets.len() <= 1024) {
            None
        } else {
            Some("Для сетевой инвентаризации укажите IP, подсеть или диапазон.".into())
        };
    }
    let Ok((first, last)) = coverage::range_bounds(scope) else {
        return Some("Для RPC укажите частную область IPv4.".into());
    };
    let (std::net::IpAddr::V4(first), std::net::IpAddr::V4(last)) = (first, last) else {
        return Some("Для RPC укажите частную область IPv4.".into());
    };
    if let Some(targets) = targets {
        let count = targets
            .keys()
            .filter_map(|address| address.parse::<Ipv4Addr>().ok())
            .filter(|address| first <= *address && *address <= last)
            .count();
        if count == 0 {
            return Some("В этой области нет адресов из утверждённого реестра RPC.".into());
        }
        if count > 1024 {
            return Some("В области больше 1024 разрешённых узлов. Уточните диапазон.".into());
        }
        return None;
    }
    if !first.is_private()
        || !last.is_private()
        || last < first
        || u32::from(last) - u32::from(first) >= 1024
    {
        return Some("RPC допускает до 1024 адресов в одной разрешённой частной сети IPv4.".into());
    }
    None
}

pub(crate) fn validate_saved_group(
    database: &mut impl GenericClient,
    project: &str,
    item: &Value,
    saved: &Value,
) -> Result<(), AuthError> {
    if item.get("option").and_then(Value::as_str) == Some("web-rpc-combined") {
        combined_group(database, project, item, saved).map(|_| ())
    } else {
        resolve_saved(database, project, item).map(|_| ())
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
        .filter(|item| {
            matches!(
                item.get("option").and_then(Value::as_str),
                Some("web-rpc" | "web-rpc-combined")
            )
        })
    else {
        return Ok(None);
    };
    let resolved = if item.get("option").and_then(Value::as_str) == Some("web-rpc-combined") {
        combined_fingerprint(database, project, item, &saved)
    } else {
        resolve_saved(database, project, item).map(|group| group.fingerprint())
    };
    match resolved {
        Ok(fingerprint) => Ok(Some(fingerprint)),
        Err(AuthError::InvalidInput(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

fn prepare(selected: Selected, db: &mut Client) -> Result<Prepared, AuthError> {
    let mut transaction = db.transaction()?;
    let item = selected
        .saved_groups
        .as_array()
        .into_iter()
        .flatten()
        .find(|item| {
            item.get("id").and_then(Value::as_str)
                == selected
                    .payload
                    .get("inventory_group")
                    .and_then(Value::as_str)
        })
        .cloned()
        .ok_or_else(|| invalid("Группа сетевой инвентаризации больше недоступна."))?;
    let (group, profiles, fingerprint) =
        if item.get("option").and_then(Value::as_str) == Some("web-rpc-combined") {
            combined_group(
                &mut transaction,
                &selected.project,
                &item,
                &selected.saved_groups,
            )?
        } else {
            let group = resolve_saved(&mut transaction, &selected.project, &item)?;
            let fingerprint = group.fingerprint();
            (group, BTreeMap::new(), fingerprint)
        };
    if selected
        .payload
        .get("inventory_group_sha256")
        .and_then(Value::as_str)
        != Some(fingerprint.as_str())
    {
        return Err(invalid(
            "Настройки группы изменились после постановки задания в очередь. Запустите задание повторно.",
        ));
    }
    transaction.commit()?;
    Ok(Prepared {
        id: selected.id,
        project: selected.project,
        payload: selected.payload,
        group,
        profiles,
        result: selected.result,
    })
}

fn checkpoint(
    transaction: &mut Transaction<'_>,
    operation: &str,
    result: &Value,
) -> Result<(), AuthError> {
    let stored = json!({"managed_inventory": result});
    transaction.execute(
        "UPDATE server_operations SET result = $1 WHERE id = $2::text::uuid AND status = 'running'",
        &[&stored, &operation],
    )?;
    Ok(())
}

fn save_report(
    db: &mut Client,
    prepared: &Prepared,
    candidate: &Candidate,
    mut report: Value,
    mut result: Value,
) -> Result<Value, AuthError> {
    report["collection"] = inventory::inventory_receipt(&report, "rpc");
    let mut transaction = db.transaction()?;
    let catalogs = result.get("catalogs").cloned();
    if report.get("audit").is_some() {
        let topology = report.pointer("/audit/topology").cloned();
        crate::windows_catalog::read_and_assess_with_topology(
            &mut transaction,
            &mut report,
            catalogs.as_ref(),
            topology.as_ref(),
        )?;
    }
    let partial = report
        .get("warnings")
        .and_then(Value::as_array)
        .is_some_and(|warnings| !warnings.is_empty());
    let digest = canonical::digest(&report);
    let stored = snapshot_storage::seal(
        &report,
        &prepared.project,
        &prepared.id,
        &candidate.address,
        &digest,
    )?;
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
    let (captured, submicro_ns) =
        snapshot_storage::timestamp_parts(report.get("facts_captured_at").and_then(Value::as_str));
    let identity = prepared
        .profiles
        .get(&candidate.address)
        .unwrap_or(&prepared.group)
        .username
        .clone();
    let saved = transaction.query_opt(
        "INSERT INTO managed_inventory_snapshots
        (project_id, operation_id, asset, hostname, platform, transport, identity, report, sha256,
         origin_snapshot_id, device_role, dns_name, netbios_name, facts_captured_at, facts_submicro_ns)
        VALUES ($1::text::uuid, $2::text::uuid, $3::text::inet, $4, 'windows', 'rpc', $5, $6, $7,
                NULL, $8, $9, $10, $11::text::timestamptz, $12)
        ON CONFLICT DO NOTHING RETURNING id::text",
        &[
            &prepared.project,
            &prepared.id,
            &candidate.address,
            &hostname,
            &identity,
            &stored,
            &digest,
            &role,
            &dns,
            &netbios,
            &captured,
            &submicro_ns,
        ],
    )?;
    let Some(saved) = saved else {
        transaction.commit()?;
        return Ok(result);
    };
    let snapshot_id = saved.get::<_, &str>(0).to_owned();
    result["received"] = json!(result["received"].as_u64().unwrap_or(0) + 1);
    result["hosts"]
        .as_array_mut()
        .ok_or_else(|| AuthError::Unavailable)?
        .push(json!({"asset": candidate.address, "hostname": hostname}));
    result["discovered"] = json!(result["hosts"].as_array().map_or(0, Vec::len));
    result["outcomes"].as_array_mut().ok_or_else(|| AuthError::Unavailable)?.push(json!({
        "asset": candidate.address, "hostname": hostname, "platform": "windows", "transport": "rpc",
        "status": if partial { "partial" } else { "complete" }, "report": snapshot_id
    }));
    checkpoint(&mut transaction, &prepared.id, &result)?;
    transaction.commit()?;
    Ok(result)
}

fn process(prepared: Prepared, db: &mut Client) -> Result<(), AuthError> {
    if prepared.payload.get("platform").and_then(Value::as_str) != Some("windows") {
        return Err(invalid("Для группы RPC требуется платформа Windows."));
    }
    let scope = prepared
        .payload
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let addresses = if scope.is_empty() {
        Vec::new()
    } else {
        scope_addresses(scope)?
    };
    let registry = prepared.group.targets.is_some();
    if !registry && addresses.is_empty() {
        return Err(invalid(
            "Для сетевой инвентаризации укажите IP, подсеть или диапазон.",
        ));
    }
    let candidates = if let Some(targets) = &prepared.group.targets {
        let selected: Vec<_> = targets
            .iter()
            .filter(|(address, _)| {
                addresses.is_empty()
                    || addresses
                        .iter()
                        .any(|item| item.to_string() == address.as_str())
            })
            .collect();
        if selected.is_empty() || selected.len() > 1024 {
            return Err(invalid(
                "В области должен быть хотя бы один и не более 1024 разрешённых узлов RPC.",
            ));
        }
        selected
            .into_iter()
            .map(|(address, computer)| Candidate {
                address: address.clone(),
                hostname: computer.clone(),
                computer: computer.clone(),
                verify_host: true,
            })
            .collect()
    } else if addresses.len() > 1 {
        discover(&addresses)?
    } else {
        let found = discover(&addresses)?;
        let address = addresses[0].to_string();
        let mut candidate = found.into_iter().next().unwrap_or(Candidate {
            address: address.clone(),
            hostname: address.clone(),
            computer: String::new(),
            verify_host: false,
        });
        candidate.computer = candidate.hostname.clone();
        candidate.verify_host = !candidate.computer.is_empty();
        vec![candidate]
    };
    let discovery_range = !registry && addresses.len() > 1;
    let range_size = if registry {
        candidates.len()
    } else {
        addresses.len()
    };
    let saved_result = prepared
        .result
        .as_ref()
        .and_then(|result| result.get("managed_inventory"))
        .filter(|result| result.is_object())
        .cloned();
    let resumed = saved_result.is_some();
    let mut result = saved_result.unwrap_or_else(|| {
        json!({
            "group": prepared.group.name, "phase": "discovery", "range_size": range_size,
            "checked": if discovery_range { addresses.len() } else { 0 },
            "scheduled": if registry { candidates.len() } else { addresses.len() },
            "discovered": 0, "received": 0, "outcomes": [], "window_closed": false,
            "discovery": if registry { "RPC/WinRM · утверждённый реестр" }
                else if discovery_range { "DNS + RPC · заданная учётная запись" } else { "RPC · заданный IP" },
            "services": [], "hosts": [], "collection_protocol": PROTOCOL
        })
    });
    let mut committed: BTreeSet<String> = result
        .get("outcomes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|outcome| outcome.get("asset")?.as_str().map(str::to_owned))
        .collect();
    {
        let mut transaction = db.transaction()?;
        if result.get("catalogs").is_none() {
            result["catalogs"] = crate::windows_catalog::active_catalog_ids(&mut transaction)?;
        }
        for row in transaction.query(
            "SELECT asset::text FROM managed_inventory_snapshots WHERE operation_id = $1::text::uuid",
            &[&prepared.id],
        )? {
            committed.insert(row.get(0));
        }
        if !resumed {
            checkpoint(&mut transaction, &prepared.id, &result)?;
        }
        transaction.commit()?;
    }
    let mut passwords = BTreeMap::<String, Zeroizing<String>>::new();
    result["phase"] = json!("collecting");
    {
        let mut transaction = db.transaction()?;
        checkpoint(&mut transaction, &prepared.id, &result)?;
        transaction.commit()?;
    }
    for candidate in candidates {
        if committed.contains(&candidate.address) {
            continue;
        }
        let profile = prepared
            .profiles
            .get(&candidate.address)
            .unwrap_or(&prepared.group);
        if !passwords.contains_key(&profile.account) {
            let mut transaction = db.transaction()?;
            let password = audit_accounts::password(
                &mut transaction,
                &prepared.project,
                &profile.account,
                &profile.revision,
            )?;
            transaction.commit()?;
            passwords.insert(profile.account.clone(), password);
        }
        let password = passwords
            .get(&profile.account)
            .ok_or(AuthError::Unavailable)?;
        if !registry && !discovery_range {
            result["checked"] = json!(1);
        }
        if registry {
            result["checked"] = json!(result["checked"].as_u64().unwrap_or(0) + 1);
        }
        match read_rpc(&candidate, profile, password)? {
            Collection::Report(report) => {
                result = save_report(db, &prepared, &candidate, report, result)?;
                #[cfg(test)]
                if std::env::var("AUDIT_RPC_TEST_PANIC_AFTER_ASSET")
                    .is_ok_and(|asset| asset == candidate.address)
                {
                    panic!("RPC test panic after committed asset");
                }
            }
            Collection::Failed(status) => {
                result["outcomes"].as_array_mut().ok_or_else(|| AuthError::Unavailable)?.push(json!({
                    "asset": candidate.address, "hostname": candidate.hostname, "platform": "windows",
                    "transport": "rpc", "status": status
                }));
                let mut transaction = db.transaction()?;
                checkpoint(&mut transaction, &prepared.id, &result)?;
                transaction.commit()?;
            }
        }
    }
    result["phase"] = json!("done");
    let mut transaction = db.transaction()?;
    let stored = json!({"managed_inventory": result});
    transaction.execute("UPDATE server_operations SET status = 'completed', finished_at = now(), result = $1, error = NULL
        WHERE id = $2::text::uuid AND status = 'running'", &[&stored, &prepared.id])?;
    transaction.commit()?;
    Ok(())
}

fn select_operation(db: &mut Client, operation_id: &str) -> Result<Option<Selected>, AuthError> {
    let mut transaction = db.transaction()?;
    let row = transaction.query_opt("SELECT o.id::text, o.project_id::text, o.payload, p.inventory_groups, o.result
        FROM server_operations o JOIN projects p ON p.id = o.project_id
        WHERE o.id = $1::text::uuid AND o.kind = 'task' AND o.status = 'running'
          AND o.payload->>'mode' = 'managed_inventory'
          AND o.payload->>'agent_only' IS DISTINCT FROM 'true' AND o.payload->>'inventory_group' IS NOT NULL
        LIMIT 1 FOR UPDATE OF o SKIP LOCKED", &[&operation_id])?;
    let selected = row.map(|row| Selected {
        id: row.get(0),
        project: row.get(1),
        payload: row.get(2),
        saved_groups: row.get(3),
        result: row.get(4),
    });
    transaction.commit()?;
    Ok(selected)
}

pub(crate) fn drive_locked(db: &mut Client, operation_id: &str) -> Result<usize, AuthError> {
    let Some(selected) = select_operation(db, operation_id)? else {
        return Ok(0);
    };
    let operation = selected.id.clone();
    let processed = prepare(selected, db).and_then(|prepared| process(prepared, db));
    if let Err(error) = processed {
        let message = match error {
            AuthError::InvalidInput(message) => message,
            _ => "Не удалось выполнить обследование RPC.".into(),
        };
        let mut transaction = db.transaction()?;
        transaction.execute(
            "UPDATE server_operations SET status = 'failed', finished_at = now(), error = $1
            WHERE id = $2::text::uuid AND status = 'running'",
            &[&message, &operation],
        )?;
        transaction.commit()?;
    }
    Ok(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PROJECT: &str = "11111111-1111-1111-1111-111111111111";
    const ACCOUNT: &str = "22222222-2222-2222-2222-222222222222";
    const REVISION: &str = "33333333-3333-3333-3333-333333333333";

    #[test]
    fn packaged_windows_script_requires_the_matching_utf8_payload() {
        let source = include_str!("../../auditledger/windows_rpc.ps1");
        let mut staged = b"\xef\xbb\xbf".to_vec();
        staged.extend_from_slice(
            source
                .trim_start_matches('\u{feff}')
                .replace("\r\n", "\n")
                .as_bytes(),
        );
        assert!(packaged_script_matches(&staged));
        assert!(!packaged_script_matches(&staged[3..]));
        assert!(!packaged_script_matches(&staged[..staged.len() - 1]));
        staged.push(b' ');
        assert!(!packaged_script_matches(&staged));
    }

    #[test]
    fn rpc_scope_is_bounded_to_private_ipv4_and_registries_require_one_name() {
        let addresses = scope_addresses("10.42.0.0/24").unwrap();
        assert_eq!(addresses.len(), 256);
        assert_eq!(addresses[0].to_string(), "10.42.0.0");
        assert_eq!(addresses[255].to_string(), "10.42.0.255");
        assert!(scope_addresses("8.8.8.8").is_err());
        assert!(scope_addresses("10.0.0.0/8").is_err());
        assert!(scope_addresses("10.0.0.20-10.0.0.10").is_err());
        let hosts = json!({
            "10.42.0.12": [{"hostname": "Lab-First.example.test"}],
            "10.42.0.13": [{"hostname": "one"}, {"hostname": "two"}],
            "192.0.2.10": [{"hostname": "public"}]
        });
        let targets = registry_targets(&hosts).unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets["10.42.0.12"], "lab-first");
    }

    #[test]
    fn rpc_group_fingerprint_matches_python_and_tracks_account_revision() {
        let item = json!({"id":"lab-rpc","name":"Лаборатория","option":"web-rpc",
            "account":"22222222-2222-2222-2222-222222222222","rpc_username":"LocalAudit"});
        let group =
            RpcGroup::from_saved(&item, PROJECT, ACCOUNT, REVISION, "LocalAudit", None).unwrap();
        assert_eq!(
            group.fingerprint(),
            "6249cb7307894b79ae4ee0ba7fe7bcbed1f6b27e24490453b7536cc9bc01156d"
        );
        let changed = RpcGroup::from_saved(
            &item,
            PROJECT,
            ACCOUNT,
            "44444444-4444-4444-4444-444444444444",
            "LocalAudit",
            None,
        )
        .unwrap();
        assert_ne!(changed.fingerprint(), group.fingerprint());
    }

    #[test]
    fn archived_directory_frames_count_only_attached_files_and_keep_empty_directories() {
        let checkpoint = json!({"protocol":PROTOCOL,"request_id":"test","address":"192.0.2.8",
            "platform":"windows","host":"QA-TEST","os":"Windows","software":[],"rpc_sections":{},
            "software_coverage":{},"windows_directory":r"C:\Windows"});
        let drivers = r"C:\Windows\System32\drivers";
        let system = r"C:\Windows\System32";
        let frame = json!({"directories":[
            {"path":drivers,"status":"collected","note":"discard"},
            {"path":system,"status":"partial","records":99}],
            "software":[{"source":"files","name":"Sample.sys",
                "reference":r"c:\WINDOWS\system32\drivers\Sample.sys"}]});
        let raw = format!("AUDIT_RPC_CHECKPOINT {checkpoint}\nAUDIT_RPC_DIRECTORY_FILES {frame}\n");
        let parsed = parse_rpc_response(raw.as_bytes(), "test", "192.0.2.8").unwrap();
        let report = inventory::windows_report(&parsed).unwrap();
        assert_eq!(
            report["software_coverage"]["files"],
            json!({
                "status":"partial","roots":[],"scope":"wmi_directories","records":1,
                "directories":[{"path":drivers,"status":"collected","records":1},
                    {"path":system,"status":"partial","records":0}]
            })
        );
        assert_eq!(
            report["software"][0]["evidence"][0]["reference"],
            frame["software"][0]["reference"]
        );
    }

    #[test]
    fn rpc_response_is_bound_to_request_and_merges_bounded_frames() {
        let first = json!({"protocol":"auditledger-inventory/1","request_id":"0123456789abcdef0123456789abcdef",
            "address":"10.42.0.12","platform":"windows","host":"WORKSTATION","os":"Windows 10",
            "release":"10.0.19045","build":"19045","architecture":"64-bit","role":"workstation",
            "service_pack":0,"software":[],"updates":[],"warnings":[],"rpc_sections":{"defender":{"status":"unavailable"},
                "services":{"status":"unavailable","reason":"provider_unavailable"}},
            "software_coverage":{"registry":{"status":"complete","records":0}},"windows_directory":"C:\\Windows"});
        let raw = format!("AUDIT_RPC_CHECKPOINT {}\nAUDIT_RPC_DEFENDER {}\nAUDIT_RPC_SOFTWARE {}\nAUDIT_RPC_ROOT_FILES {}\nAUDIT_RPC_SERVICES {}\nAUDIT_RPC_DIRECTORY_FILES {}\n",
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&json!({"status":"partial","value":{"realtime":true}})).unwrap(),
            serde_json::to_string(&json!({"software":[{"name":"Example","source":"msi"}],
                "coverage":{"msi":{"status":"complete"},"user_registry":{"status":"unavailable"}}})).unwrap(),
            serde_json::to_string(&json!({"software":[{"name":"boot.exe","source":"files","reference":"C:\\boot.exe"}],
                "coverage":{"roots":["C:\\"],"errors":0}})).unwrap(),
            serde_json::to_string(&json!({"value":{"scope":"registry_configuration","entries":[]}})).unwrap(),
            serde_json::to_string(&json!({"software":[{"name":"kernel32.dll","source":"files","reference":"C:\\Windows\\System32\\kernel32.dll"}],
                "directories":[{"path":"C:\\Windows\\System32\\drivers","status":"unavailable","records":0},
                    {"path":"C:\\Windows\\System32","status":"collected","records":1}]})).unwrap());
        let parsed = parse_rpc_response(
            raw.as_bytes(),
            "0123456789abcdef0123456789abcdef",
            "10.42.0.12",
        )
        .unwrap();
        assert_eq!(
            parsed["rpc_sections"]["defender"]["value"]["realtime"],
            true
        );
        assert_eq!(parsed["software"].as_array().unwrap().len(), 3);
        assert_eq!(parsed["software_coverage"]["msi"]["status"], "complete");
        assert_eq!(
            parsed["software_coverage"]["files"]["scope"],
            "wmi_directories"
        );
        assert_eq!(parsed["rpc_sections"]["services"]["status"], "partial");
        let wrong = raw.replace("10.42.0.12", "10.42.0.13");
        assert!(
            parse_rpc_response(
                wrong.as_bytes(),
                "0123456789abcdef0123456789abcdef",
                "10.42.0.12"
            )
            .is_err()
        );
        let duplicate = format!("{}AUDIT_RPC_DEFENDER {{}}\n", raw);
        assert!(
            parse_rpc_response(
                duplicate.as_bytes(),
                "0123456789abcdef0123456789abcdef",
                "10.42.0.12"
            )
            .is_err()
        );
    }

    #[test]
    #[ignore = "requires AUDIT_TEST_DATABASE_URL for an isolated PostgreSQL test database"]
    fn rpc_selection_uses_requested_operation_not_oldest_running_inventory() {
        let url = std::env::var("AUDIT_TEST_DATABASE_URL")
            .expect("Set AUDIT_TEST_DATABASE_URL to a dedicated test database");
        let mut database = Client::connect(&url, postgres::NoTls).unwrap();
        let backend: i32 = database
            .query_one("SELECT pg_backend_pid()", &[])
            .unwrap()
            .get(0);
        let schema = format!("rpc_ownership_test_{backend}");
        database
            .batch_execute(&format!(
                "CREATE SCHEMA {schema}; SET search_path TO {schema};"
            ))
            .unwrap();
        database
            .batch_execute(
                "CREATE TABLE projects (
                 id uuid PRIMARY KEY,
                 inventory_groups jsonb NOT NULL DEFAULT '[]'
             );
             CREATE TABLE server_operations (
                 id uuid PRIMARY KEY,
                 project_id uuid NOT NULL REFERENCES projects,
                 kind text NOT NULL,
                 status text NOT NULL,
                 payload jsonb NOT NULL,
                 result jsonb,
                 created_at timestamptz NOT NULL
             );
             INSERT INTO projects(id) VALUES ('11111111-1111-1111-1111-111111111111');
             INSERT INTO server_operations(id, project_id, kind, status, payload, created_at)
             VALUES
                 ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '11111111-1111-1111-1111-111111111111',
                  'task', 'running',
                  '{\"mode\":\"managed_inventory\",\"agent_only\":false,\"inventory_group\":\"older\"}',
                  '2026-01-01T00:00:00Z'),
                 ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '11111111-1111-1111-1111-111111111111',
                  'task', 'running',
                  '{\"mode\":\"managed_inventory\",\"agent_only\":false,\"inventory_group\":\"requested\"}',
                  '2026-01-02T00:00:00Z');",
            )
            .unwrap();

        let selected = select_operation(&mut database, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");
        database
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .unwrap();

        let selected = selected.unwrap().expect("requested running RPC operation");
        assert_eq!(selected.id, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");
        assert_eq!(selected.payload["inventory_group"], "requested");
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn rpc_resume_preserves_committed_assets_and_duplicate_save_is_idempotent() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database.query_one(
            "SELECT id::text FROM users WHERE username = 'qa_owner'", &[]).unwrap().get(0);
        let project: String = database.query_one(
            "SELECT id::text FROM projects WHERE name = 'Контрольный проект'", &[]).unwrap().get(0);
        let group_id = format!("qa-rpc-resume-{}", std::process::id());
        let audit = database.query_one(
            "INSERT INTO audit_accounts(id, project_id, label, username, encrypted_password, revision)
             VALUES (gen_random_uuid(), $1::text::uuid, 'QA RPC resume', 'LocalAudit', decode('00', 'hex'), gen_random_uuid())
             RETURNING id::text, revision::text", &[&project]).unwrap();
        let audit_id = audit.get::<_, String>(0);
        let revision = audit.get::<_, String>(1);
        let hosts = json!({
            "10.42.0.12": [{"hostname": "first.example.test"}],
            "10.42.0.13": [{"hostname": "second.example.test"}]
        });
        let registry_digest = crate::canonical::digest(&hosts);
        let registry: String = database.query_one(
            "INSERT INTO network_inventory_feeds(project_id, kind, label, sha256, hosts, skipped)
             VALUES ($1::text::uuid, 'cmdb', 'QA RPC resume', $2, $3, 0) RETURNING id::text",
            &[&project, &registry_digest, &hosts]).unwrap().get(0);
        let group = json!({"id":group_id, "name":"QA RPC resume", "option":"web-rpc",
            "account":audit_id, "rpc_username":"LocalAudit",
            "rpc_registry":{"id":registry, "sha256":registry_digest}});
        database.execute("UPDATE projects SET inventory_groups = inventory_groups || $1::jsonb WHERE id = $2::text::uuid",
            &[&json!([group]), &project]).unwrap();
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope, interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA RPC resume', 'managed_inventory', 'windows',
                     '10.42.0.12-10.42.0.13', 0, $3) RETURNING id::text",
            &[&project, &account, &group_id]).unwrap().get(0);
        let operation = crate::server_jobs::enqueue(
            &mut database, "task", &account, Some(&project), Some(&task), None,
        ).unwrap().unwrap();

        use aes_gcm::{Aes256Gcm, KeyInit, aead::{Aead, Payload as AeadPayload}};
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let temporary = std::env::temp_dir().join(format!("auditledger-rpc-resume-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temporary);
        std::fs::create_dir_all(&temporary).unwrap();
        let key_file = temporary.join("inventory.key");
        let key = [42u8; 32];
        std::fs::write(&key_file, key).unwrap();
        let mut hmac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
        hmac.update(b"auditledger-audit-account-v1");
        let derived = hmac.finalize().into_bytes();
        let cipher = Aes256Gcm::new_from_slice(&derived).unwrap();
        let nonce = [1u8; 12];
        let encrypted = cipher.encrypt(aes_gcm::Nonce::from_slice(&nonce), AeadPayload {
            msg: b"resume-secret",
            aad: format!("auditledger-audit-account-v1:{project}:{audit_id}").as_bytes(),
        }).unwrap();
        let mut stored = nonce.to_vec();
        stored.extend(encrypted);
        database.execute("UPDATE audit_accounts SET encrypted_password = $1 WHERE id = $2::text::uuid",
            &[&stored, &audit_id]).unwrap();

        let log = temporary.join("requests.log");
        let script = temporary.join("fake-rpc.ps1");
        std::fs::write(&script, r#"
$inputData = [Console]::In.ReadToEnd() | ConvertFrom-Json
Add-Content -LiteralPath $env:AUDIT_RPC_TEST_LOG -Value $inputData.address -Encoding UTF8
$response = @{
    protocol = 'auditledger-inventory/1'; request_id = $inputData.request_id; address = $inputData.address
    platform = 'windows'; host = $inputData.computer; os = 'Windows 10'; release = '10.0.19045'; build = '19045'
    revision = 4000; architecture = '64-bit'; role = 'workstation'; product_type = 1
    facts_captured_at = '2026-12-01T08:00:00Z'; software = @(); software_coverage = @{}; updates = @(); warnings = @()
    rpc_sections = @{ defender = @{ status = 'unavailable' }; services = @{ status = 'unavailable'; reason = 'provider_unavailable' } }
    windows_directory = 'C:\Windows'
}
[Console]::Write(($response | ConvertTo-Json -Depth 8 -Compress))
"#).unwrap();
        let mut environment = crate::test_env::EnvRestore::new();
        environment.set("AUDIT_INVENTORY_ENCRYPTION_KEY_FILE", &key_file);
        environment.set("AUDIT_WINDOWS_RPC_SCRIPT", &script);
        environment.set("AUDIT_RPC_TEST_LOG", &log);
        environment.set("AUDIT_RPC_TEST_PANIC_AFTER_ASSET", "10.42.0.12");
        database.execute("UPDATE server_operations SET status = 'running', finished_at = NULL WHERE id = $1::text::uuid",
            &[&operation]).unwrap();

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::rpc_inventory::drive_locked(&mut database, &operation)
        }));
        assert!(panicked.is_err(), "the test must interrupt after the first committed asset");
        let interrupted = database.query_one(
            "SELECT status, result FROM server_operations WHERE id = $1::text::uuid", &[&operation]).unwrap();
        assert_eq!(interrupted.get::<_, String>(0), "running");
        let interrupted_result = interrupted.get::<_, Value>(1);
        assert_eq!(interrupted_result["managed_inventory"]["received"], 1);
        let pinned_catalogs = interrupted_result["managed_inventory"]["catalogs"].clone();
        assert!(pinned_catalogs.as_object().is_some_and(|catalogs| !catalogs.is_empty()));
        let first_before = database.query_one(
            "SELECT id::text, sha256 FROM managed_inventory_snapshots
             WHERE operation_id = $1::text::uuid AND asset = '10.42.0.12'", &[&operation]).unwrap();
        let first_id = first_before.get::<_, String>(0);
        let first_digest = first_before.get::<_, String>(1);

        environment.set("AUDIT_RPC_TEST_PANIC_AFTER_ASSET", "");
        assert_eq!(crate::rpc_inventory::drive_locked(&mut database, &operation).unwrap(), 1);
        let resumed = database.query_one(
            "SELECT status, result, error FROM server_operations WHERE id = $1::text::uuid", &[&operation]).unwrap();
        let status = resumed.get::<_, String>(0);
        let result = resumed.get::<_, Value>(1);
        let error = resumed.get::<_, Option<String>>(2);
        assert_eq!(status, "completed", "{error:?}; result={result}");
        assert_eq!(result["managed_inventory"]["phase"], "done");
        assert_eq!(result["managed_inventory"]["received"], 2);
        assert_eq!(result["managed_inventory"]["hosts"].as_array().unwrap().len(), 2);
        assert_eq!(result["managed_inventory"]["outcomes"].as_array().unwrap().len(), 2);
        assert_eq!(result["managed_inventory"]["catalogs"], pinned_catalogs);
        let snapshots = database.query_one(
            "SELECT count(*), count(DISTINCT asset),
                    coalesce(max(sha256) FILTER (WHERE asset = '10.42.0.12'), ''),
                    coalesce(max(id::text) FILTER (WHERE asset = '10.42.0.12'), '')
             FROM managed_inventory_snapshots WHERE operation_id = $1::text::uuid", &[&operation]).unwrap();
        assert_eq!(snapshots.get::<_, i64>(0), 2);
        assert_eq!(snapshots.get::<_, i64>(1), 2);
        assert_eq!(snapshots.get::<_, String>(2), first_digest);
        assert_eq!(snapshots.get::<_, String>(3), first_id);
        let requests = std::fs::read_to_string(&log).unwrap_or_default();
        for address in ["10.42.0.12", "10.42.0.13"] {
            assert_eq!(requests.lines().filter(|line| {
                line.trim().trim_start_matches('\u{feff}') == address
            }).count(), 1, "RPC calls for {address}: {requests}");
        }

        let duplicate_prepared = Prepared {
            id: operation.clone(), project: project.clone(), payload: json!({}),
            group: RpcGroup {
                project: project.clone(), id: group_id.clone(), name: "QA RPC resume".into(),
                account: audit_id.clone(), revision: revision.clone(), username: "LocalAudit".into(), targets: None,
            },
            profiles: BTreeMap::new(),
            result: None,
        };
        let duplicate_candidate = Candidate {
            address: "10.42.0.12".into(), hostname: "first".into(), computer: "first".into(), verify_host: true,
        };
        let duplicate_report = json!({"platform":"windows","host":"first","release":"10.0.19045",
            "build":"19045","revision":4000,"architecture":"64-bit","role":"workstation",
            "product_type":1,"os":"Microsoft Windows 10 Pro","facts_captured_at":"2026-12-01T08:00:00Z",
            "software":[],"software_coverage":{},"updates":[],"warnings":[]});
        let duplicate_result = result["managed_inventory"].clone();
        let after_duplicate = save_report(&mut database, &duplicate_prepared, &duplicate_candidate,
            duplicate_report, duplicate_result.clone()).unwrap();
        assert_eq!(after_duplicate, duplicate_result);
        assert_eq!(database.query_one(
            "SELECT count(*) FROM managed_inventory_snapshots WHERE operation_id = $1::text::uuid",
            &[&operation]).unwrap().get::<_, i64>(0), 2);
        assert_eq!(database.query_one("SELECT status FROM server_operations WHERE id = $1::text::uuid",
            &[&operation]).unwrap().get::<_, String>(0), "completed");
        assert_eq!(std::fs::read_to_string(&log).unwrap_or_default(), requests);

        database.execute("DELETE FROM project_tasks WHERE id = $1::text::uuid", &[&task]).unwrap();
        database.execute("DELETE FROM network_inventory_feeds WHERE id = $1::text::uuid", &[&registry]).unwrap();
        database.execute("DELETE FROM audit_accounts WHERE id = $1::text::uuid", &[&audit_id]).unwrap();
        database.execute("UPDATE projects SET inventory_groups = (
            SELECT coalesce(jsonb_agg(item), '[]'::jsonb) FROM jsonb_array_elements(inventory_groups) item
            WHERE item->>'id' <> $2) WHERE id = $1::text::uuid", &[&project, &group_id]).unwrap();
        drop(environment);
        let _ = std::fs::remove_dir_all(temporary);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn rpc_snapshots_pass_through_windows_catalog_assessment() {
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
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA RPC catalog save', 'managed_inventory', 'windows', 0, 'registered-agents')
             RETURNING id::text", &[&project, &account]).unwrap().get(0);
        let operation = crate::server_jobs::enqueue(
            &mut database,
            "task",
            &account,
            Some(&project),
            Some(&task),
            None,
        )
        .unwrap()
        .unwrap();
        database
            .execute(
                "UPDATE server_operations SET status = 'completed' WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap();
        let prepared = Prepared {
            id: operation.clone(),
            project: project.clone(),
            payload: json!({}),
            group: RpcGroup {
                project: project.clone(),
                id: "qa-rpc".into(),
                name: "QA RPC".into(),
                account: ACCOUNT.into(),
                revision: REVISION.into(),
                username: "LocalAudit".into(),
                targets: None,
            },
            profiles: BTreeMap::new(),
            result: None,
        };
        let candidate = Candidate {
            address: "192.0.2.29".into(),
            hostname: "RPC-QA".into(),
            computer: "RPC-QA".into(),
            verify_host: true,
        };
        let report = json!({"platform":"windows","host":"RPC-QA","release":"10.0.19045","build":"19045","revision":4000,
            "architecture":"64-bit","role":"workstation","product_type":1,"os":"Microsoft Windows 10 Pro",
            "facts_captured_at":"2026-12-01T08:00:00Z","software":[],"software_coverage":{},"updates":[],"warnings":[],
            "audit":{"sections":{},"findings":[],"ports":[],"topology":{"observations":[{"asset":"192.0.2.29","source":"rpc"}]}}});
        let catalogs = crate::windows_catalog::active_catalog_ids(&mut database).unwrap();
        assert!(catalogs.get("cve").is_some_and(Value::is_string));
        database
            .execute(
                "UPDATE catalog_sources SET active_revision = NULL WHERE name IN ('cve', 'bdu')",
                &[],
            )
            .unwrap();
        save_report(
            &mut database,
            &prepared,
            &candidate,
            report,
            json!({"received":0,"hosts":[],"outcomes":[],"catalogs":catalogs}),
        )
        .unwrap();
        for (name, revision) in catalogs.as_object().unwrap() {
            database
                .execute(
                    "UPDATE catalog_sources SET active_revision = $1::text::uuid WHERE name = $2",
                    &[&revision.as_str().unwrap(), &name],
                )
                .unwrap();
        }
        let snapshot = database.query_one(
            "SELECT report, sha256 FROM managed_inventory_snapshots WHERE operation_id = $1::text::uuid AND transport = 'rpc'",
            &[&operation]).unwrap();
        let assessed = crate::snapshot_storage::open(
            &snapshot.get::<_, Value>(0),
            &project,
            &operation,
            "192.0.2.29",
            &snapshot.get::<_, String>(1),
        )
        .unwrap();
        assert_eq!(
            assessed["audit"]["catalog_status"], "evaluated",
            "{assessed}"
        );
        assert!(
            assessed["audit"]["application_assessment"].is_array(),
            "{assessed}"
        );
        assert_eq!(
            assessed["audit"]["topology"]["observations"][0]["asset"],
            "192.0.2.29"
        );
    }
}
