use super::{
    append_inventory_source, append_msi_products_with_status, append_registry_views,
    append_user_registry, assemble_full_inventory, normalize_updates, os_from_registry,
    os_from_wmi, requires_offreg_fallback, uninstall_paths, BasicInventory, Coverage, OfflineRead,
    RegistryOsRecord, RegistryView, SoftwareBudget, UninstallRecord, UserProfileFixture,
    WmiOsRecord,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, WIN32_ERROR,
};
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ,
    REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::SystemInformation::{
    GetNativeSystemInfo, PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_ARM64,
    PROCESSOR_ARCHITECTURE_IA64, SYSTEM_INFO,
};
use windows::Win32::System::WindowsProgramming::GetComputerNameW;
use wmi::{COMLibrary, WMIConnection};

mod msi;
mod offline;
mod literal_registry_requests;

const CURRENT_VERSION: &str = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
const PRODUCT_OPTIONS: &str = "SYSTEM\\CurrentControlSet\\Control\\ProductOptions";
const MAX_REGISTRY_STRING_BYTES: u32 = 65536;

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

struct RegistryKey(HKEY);

impl RegistryKey {
    fn open(path: &str, native_64: bool) -> Result<Self, WIN32_ERROR> {
        Self::open_at(HKEY_LOCAL_MACHINE, path, native_64)
    }

    fn open_at(root: HKEY, path: &str, native_64: bool) -> Result<Self, WIN32_ERROR> {
        let path = wide(path);
        let mut handle = HKEY::default();
        // A zero view flag uses the process bitness. An x64 agent must request
        // the 32-bit view explicitly, including when opening a child key.
        let view = if native_64 { KEY_WOW64_64KEY } else { KEY_WOW64_32KEY };
        let access = REG_SAM_FLAGS(KEY_READ.0 | view.0);
        let status = unsafe { RegOpenKeyExW(root, PCWSTR(path.as_ptr()), 0, access, &mut handle) };
        if status.0 == 0 {
            Ok(Self(handle))
        } else {
            Err(status)
        }
    }

    fn string(&self, name: &str) -> Result<Option<String>, String> {
        self.read_string(name, None)
    }

    fn read_string(&self, name: &str, expected: Option<REG_VALUE_TYPE>) -> Result<Option<String>, String> {
        let name = wide(name);
        let mut size = 0u32;
        let mut kind = REG_VALUE_TYPE::default();
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut kind),
                None,
                Some(&mut size),
            )
        };
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        if status.0 != 0 || size > MAX_REGISTRY_STRING_BYTES || size % 2 != 0 {
            return Err("invalid registry string".to_string());
        }
        if kind != REG_SZ && kind != REG_EXPAND_SZ {
            return Ok(None);
        }
        if expected.is_some_and(|expected| expected != kind) {
            return Err("registry value type changed".to_string());
        }
        let original_type = kind;
        if size == 0 {
            return Ok(Some(String::new()));
        }
        let mut data = vec![0u8; size as usize];
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut kind),
                Some(data.as_mut_ptr()),
                Some(&mut size),
            )
        };
        if status.0 != 0 || kind != original_type || size as usize > data.len() || size % 2 != 0 {
            return Err("invalid registry string".to_string());
        }
        let units = data[..size as usize]
            .chunks_exact(2)
            .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
            .collect::<Vec<_>>();
        let value =
            String::from_utf16(&units).map_err(|_| "invalid registry string".to_string())?;
        Ok(Some(value.trim_end_matches('\0').to_string()))
    }

    fn dword(&self, name: &str) -> Result<Option<u32>, String> {
        let name = wide(name);
        let mut size = 4u32;
        let mut kind = REG_VALUE_TYPE::default();
        let mut data = 0u32.to_le_bytes();
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut kind),
                Some(data.as_mut_ptr()),
                Some(&mut size),
            )
        };
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        if status.0 != 0 || kind != REG_DWORD || size != 4 {
            return Err("invalid registry DWORD".to_string());
        }
        Ok(Some(u32::from_le_bytes(data)))
    }

    fn value(&self, name: &str) -> Result<Option<(&'static str, String)>, String> {
        let name_wide = wide(name);
        let mut size = 0u32;
        let mut kind = REG_VALUE_TYPE::default();
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                PCWSTR(name_wide.as_ptr()),
                None,
                Some(&mut kind),
                None,
                Some(&mut size),
            )
        };
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        if status.0 != 0 {
            return Err("registry value is unavailable".to_string());
        }
        match kind {
            REG_SZ | REG_EXPAND_SZ => {
                // Store the observed type and raw text, including a present empty string.
                let ty = if kind == REG_SZ { "reg_sz" } else { "reg_expand_sz" };
                self.read_string(name, Some(kind))?
                    .map(|value| Some((ty, value)))
                    .ok_or_else(|| "registry string disappeared".to_string())
            }
            REG_DWORD => self
                .dword(name)?
                .map(|value| ("reg_dword", value.to_string()))
                .map(Some)
                .ok_or_else(|| "registry DWORD disappeared".to_string()),
            _ => Err("unsupported registry value type".to_string()),
        }
    }
}

impl Drop for RegistryKey {
    fn drop(&mut self) {
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

pub(crate) fn registry_string(path: &str, name: &str) -> Result<Option<String>, String> {
    RegistryKey::open(path, processor_is_64_bit())
        .map_err(|_| "registry key is unavailable".to_string())?
        .string(name)
}

pub(crate) fn registry_dword(path: &str, name: &str) -> Result<Option<u32>, String> {
    RegistryKey::open(path, processor_is_64_bit())
        .map_err(|_| "registry key is unavailable".to_string())?
        .dword(name)
}

#[derive(Clone, Copy)]
enum RegistryFactKind {
    Value,
    Key,
}

const REGISTRY_FACT_REQUESTS: &[(&str, &str, RegistryFactKind)] = &[
    (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName", RegistryFactKind::Value),
    (r"SOFTWARE\PHP", "Version", RegistryFactKind::Value),
    (r"SOFTWARE\Microsoft\Windows Defender", "", RegistryFactKind::Key),
    (r"SOFTWARE\Microsoft\Windows Defender\Signature Updates", "EngineVersion", RegistryFactKind::Value),
    (r"SOFTWARE\Microsoft\Microsoft Antimalware\Signature Updates", "EngineVersion", RegistryFactKind::Value),
    (r"SOFTWARE\Microsoft\Forefront Server Security\Sharepoint\Scan Engines\Microsoft", "Engine Version", RegistryFactKind::Value),
    (r"SOFTWARE\Microsoft\Internet Explorer", "Version", RegistryFactKind::Value),
    (r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.0", "SP", RegistryFactKind::Value),
    (r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.0", "Install", RegistryFactKind::Value),
    (r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5", "Install", RegistryFactKind::Value),
    (r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Client", "Install", RegistryFactKind::Value),
    (r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full", "Install", RegistryFactKind::Value),
    (r"SOFTWARE\Microsoft\Cryptography\Wintrust\Config", "EnableCertPaddingCheck", RegistryFactKind::Value),
    (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", "ProgramData", RegistryFactKind::Value),
];

fn registry_fact(path: &str, name: &str, kind: RegistryFactKind, native_64: bool) -> Value {
    let view = if native_64 { "64_bit" } else { "32_bit" };
    let key = match RegistryKey::open(path, native_64) {
        Ok(key) => key,
        Err(error) if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND => {
            return json!({"status":"absent", "windows_view":view});
        }
        Err(_) => return json!({"status":"unavailable", "windows_view":view}),
    };
    match kind {
        RegistryFactKind::Key => json!({"status":"complete", "windows_view":view}),
        RegistryFactKind::Value => match key.value(name) {
            Ok(Some((registry_type, value))) => json!({
                "status":"complete", "type":registry_type, "value":value, "windows_view":view,
            }),
            Ok(None) => json!({"status":"absent", "windows_view":view}),
            Err(_) => json!({"status":"unavailable", "windows_view":view}),
        },
    }
}

pub fn registry_facts() -> Value {
    let native_64 = processor_is_64_bit();
    let mut facts = Map::new();
    use literal_registry_requests::{
        LITERAL_REGISTRY_DEFAULTS, LITERAL_REGISTRY_FACT_REQUESTS, LITERAL_REGISTRY_KEYS,
    };
    let named = LITERAL_REGISTRY_FACT_REQUESTS.iter()
        .map(|&(path, name)| (path, name, RegistryFactKind::Value));
    let keys = LITERAL_REGISTRY_KEYS.iter().map(|&path| (path, "", RegistryFactKind::Key));
    let defaults = LITERAL_REGISTRY_DEFAULTS.iter().map(|&path| (path, "", RegistryFactKind::Value));
    let requests = REGISTRY_FACT_REQUESTS.iter().copied().chain(named).chain(keys).chain(defaults);
    let mut seen = std::collections::BTreeSet::new();
    for (path, name, kind) in requests {
        // No suffix denotes key existence. A trailing '!' denotes the unnamed value.
        let reference = if matches!(kind, RegistryFactKind::Key) {
            format!(r"HKEY_LOCAL_MACHINE\{path}")
        } else {
            format!(r"HKEY_LOCAL_MACHINE\{path}!{name}")
        };
        // Windows treats ASCII case variants as the same key and value.
        // Read it once per view, even when catalog entries use different spelling.
        if !seen.insert(reference.to_ascii_lowercase()) {
            continue;
        }
        facts.entry(reference).or_insert_with(|| {
            let mut views = Vec::with_capacity(2);
            if native_64 {
                views.push(registry_fact(path, name, kind, true));
            }
            views.push(registry_fact(path, name, kind, false));
            Value::Array(views)
        });
    }
    Value::Object(facts)
}

fn system_root_view(native_64: bool) -> RegistryView {
    let current = match RegistryKey::open(CURRENT_VERSION, native_64) {
        Ok(current) => current,
        Err(error) if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND => {
            return RegistryView::Missing;
        }
        Err(_) => return RegistryView::Error,
    };
    match current.string("SystemRoot") {
        Ok(Some(value)) if !value.is_empty() => {
            RegistryView::Records(vec![Ok(UninstallRecord {
                name: "SystemRoot".to_string(),
                version: String::new(),
                vendor: String::new(),
                reference: CURRENT_VERSION.to_string(),
                scope: "machine".to_string(),
                install_home: None,
                install_location: None,
                value: Some(value),
            })])
        }
        Ok(_) => RegistryView::Missing,
        Err(_) => RegistryView::Error,
    }
}

fn read_os_registry(native_64: bool) -> Result<RegistryOsRecord, String> {
    let current = RegistryKey::open(CURRENT_VERSION, native_64)
        .map_err(|_| "operating-system registry facts are unavailable".to_string())?;
    let options = RegistryKey::open(PRODUCT_OPTIONS, native_64)
        .map_err(|_| "operating-system product options are unavailable".to_string())?;
    Ok(RegistryOsRecord {
        product_name: current.string("ProductName")?,
        current_version: current.string("CurrentVersion")?,
        current_major_version: current.dword("CurrentMajorVersionNumber")?,
        current_minor_version: current.dword("CurrentMinorVersionNumber")?,
        current_build_number: current.string("CurrentBuildNumber")?,
        product_type: options.string("ProductType")?,
        installation_type: current.string("InstallationType")?,
        revision: current.dword("UBR")?,
        display_version: current.string("DisplayVersion")?,
    })
}

fn computer_name() -> Result<String, String> {
    let mut buffer = vec![0u16; 256];
    let mut size = (buffer.len() - 1) as u32;
    unsafe { GetComputerNameW(PWSTR(buffer.as_mut_ptr()), &mut size) }
        .map_err(|_| "hostname is unavailable".to_string())?;
    buffer.truncate(size as usize);
    String::from_utf16(&buffer).map_err(|_| "hostname is unavailable".to_string())
}

fn processor_is_64_bit() -> bool {
    let mut info = SYSTEM_INFO::default();
    unsafe {
        GetNativeSystemInfo(&mut info);
        matches!(
            info.Anonymous.Anonymous.wProcessorArchitecture,
            PROCESSOR_ARCHITECTURE_AMD64
                | PROCESSOR_ARCHITECTURE_ARM64
                | PROCESSOR_ARCHITECTURE_IA64
        )
    }
}

pub fn java_home() -> Option<String> {
    RegistryKey::open_at(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\ControlSet001\Control\Session Manager\Environment",
        processor_is_64_bit(),
    )
    .ok()?
    .string("JAVA_HOME")
    .ok()?
    .filter(|value| !value.is_empty())
}

fn nodejs_install_at(native_64: bool) -> Result<Option<serde_json::Value>, String> {
    let key = match RegistryKey::open_at(HKEY_LOCAL_MACHINE, r"SOFTWARE\Node.js", native_64) {
        Ok(key) => key,
        Err(error) if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND => {
            return Ok(None);
        }
        Err(_) => return Err("Node.js registry key is unavailable".to_string()),
    };
    let Some(path) = key.string("InstallPath")? else {
        return Ok(None);
    };
    let normalized = path.trim_end_matches('\\');
    let bytes = normalized.as_bytes();
    if !(4..=384).contains(&normalized.len())
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || bytes[2] != b'\\'
        || normalized.chars().any(char::is_control)
        || !normalized.split('\\').skip(1).all(|part| {
            !part.is_empty() && !matches!(part, "." | "..") && !part.ends_with(['.', ' '])
        })
    {
        return Err("Node.js InstallPath is invalid".to_string());
    }
    Ok(Some(serde_json::json!({
        "hive":"HKEY_LOCAL_MACHINE", "key":r"SOFTWARE\Node.js", "value":path
    })))
}

pub fn nodejs_home() -> serde_json::Value {
    let result: Result<serde_json::Value, String> = (|| {
        Ok(serde_json::json!({
            "status":"complete",
            "native":nodejs_install_at(processor_is_64_bit())?,
            "wow64":nodejs_install_at(false)?
        }))
    })();
    result.unwrap_or_else(
        |_| serde_json::json!({"status":"unavailable", "native":null, "wow64":null}),
    )
}

fn firefox_registry_record(
    hive: &str,
    registry_path: &str,
    subkey: &str,
    install_path: &str,
) -> Option<serde_json::Value> {
    let bytes = install_path.as_bytes();
    ((4..=384).contains(&install_path.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && !install_path.chars().any(char::is_control)
        && install_path.split('\\').skip(1).all(|part| {
            !part.is_empty() && !matches!(part, "." | "..") && !part.ends_with(['.', ' '])
        }))
    .then(|| {
        serde_json::json!({
            "hive":hive, "key":format!("{}\\{}", registry_path, subkey), "value":install_path
        })
    })
}

fn firefox_single_install(
    current: &mut Option<serde_json::Value>,
    candidate: Option<serde_json::Value>,
) -> Result<(), String> {
    if let Some(candidate) = candidate {
        if current.is_some() {
            return Err("multiple Firefox installations in one registry view".to_string());
        }
        *current = Some(candidate);
    }
    Ok(())
}

fn firefox_install_at(
    root: HKEY,
    hive: &str,
    path: &str,
    native_64: bool,
) -> Result<Option<serde_json::Value>, String> {
    let mut record = None;
    let branch = match RegistryKey::open_at(root, path, native_64) {
        Ok(branch) => branch,
        Err(error) if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND => {
            return Ok(None);
        }
        Err(_) => return Err("Firefox registry key is unavailable".to_string()),
    };
    for index in 0..32u32 {
        let mut name = vec![0u16; 256];
        let mut length = name.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                branch.0,
                index,
                PWSTR(name.as_mut_ptr()),
                &mut length,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            return Ok(record);
        }
        if status.0 != 0 || length as usize >= name.len() {
            return Err("Firefox registry enumeration failed".to_string());
        }
        name.truncate(length as usize);
        let subkey =
            String::from_utf16(&name).map_err(|_| "Firefox registry key is invalid".to_string())?;
        let item = match RegistryKey::open_at(branch.0, &subkey, native_64) {
            Ok(item) => item,
            Err(error) if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND => {
                continue;
            }
            Err(_) => return Err("Firefox registry key is unavailable".to_string()),
        };
        let Some(install_path) = item.string("Install Directory")? else {
            continue;
        };
        let candidate = firefox_registry_record(hive, path, &subkey, &install_path);
        firefox_single_install(&mut record, candidate)?;
    }
    Err("Firefox registry enumeration is limited".to_string())
}

pub fn firefox_home() -> serde_json::Value {
    (|| {
        let native = firefox_install_at(
            HKEY_LOCAL_MACHINE,
            "HKEY_LOCAL_MACHINE",
            r"Software\Mozilla\Mozilla Firefox",
            processor_is_64_bit(),
        )?;
        let wow64 = firefox_install_at(
            HKEY_LOCAL_MACHINE,
            "HKEY_LOCAL_MACHINE",
            r"Software\Mozilla\Mozilla Firefox",
            false,
        )?;
        let users = loaded_sids()?;
        if users.len() > 32 {
            return Err("Firefox user registry enumeration is limited".to_string());
        }
        let mut user_roots = Vec::new();
        for user in users {
            if let Some(record) = firefox_install_at(
                HKEY_USERS,
                "HKEY_USERS",
                &format!(r"{user}\Software\Mozilla\Mozilla Firefox"),
                processor_is_64_bit(),
            )? {
                user_roots.push(record);
            }
        }
        Ok(serde_json::json!({
            "status":"complete", "native":native, "wow64":wow64, "users":user_roots
        }))
    })()
    .unwrap_or_else(
        |_| serde_json::json!({"status":"unavailable", "native":null, "wow64":null, "users":null}),
    )
}

pub fn thunderbird_home() -> Option<String> {
    let native_64 = processor_is_64_bit();
    let branch = RegistryKey::open_at(
        HKEY_LOCAL_MACHINE,
        r"Software\Mozilla\Mozilla Thunderbird",
        native_64,
    )
    .ok()?;
    for index in 0..32u32 {
        let mut name = vec![0u16; 256];
        let mut length = name.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                branch.0,
                index,
                PWSTR(name.as_mut_ptr()),
                &mut length,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status.0 != 0 || length as usize >= name.len() {
            return None;
        }
        name.truncate(length as usize);
        let Ok(subkey) = String::from_utf16(&name) else {
            continue;
        };
        let Ok(item) = RegistryKey::open_at(branch.0, &subkey, native_64) else {
            continue;
        };
        let Ok(Some(path)) = item.string("Install Directory") else {
            continue;
        };
        if (4..=384).contains(&path.len()) && !path.chars().any(char::is_control) {
            return Some(path);
        }
    }
    None
}

fn read_uninstall(path: &str, native_64: bool) -> RegistryView {
    read_uninstall_at(HKEY_LOCAL_MACHINE, path, native_64)
}

fn read_uninstall_at(root: HKEY, path: &str, native_64: bool) -> RegistryView {
    read_uninstall_at_reference(root, path, path, native_64)
}

fn read_uninstall_at_reference(
    root: HKEY,
    open_path: &str,
    reference_path: &str,
    native_64: bool,
) -> RegistryView {
    let branch = match RegistryKey::open_at(root, open_path, native_64) {
        Ok(branch) => branch,
        Err(error) if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND => {
            return RegistryView::Missing;
        }
        Err(_) => return RegistryView::Error,
    };
    let mut rows = Vec::new();
    for index in 0u32.. {
        let mut name = vec![0u16; 256];
        let mut length = name.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                branch.0,
                index,
                PWSTR(name.as_mut_ptr()),
                &mut length,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status.0 != 0 || length as usize >= name.len() {
            rows.push(Err("registry enumeration failed".to_string()));
            break;
        }
        name.truncate(length as usize);
        let subkey = match String::from_utf16(&name) {
            Ok(value) => value,
            Err(_) => {
                rows.push(Err("invalid registry key name".to_string()));
                continue;
            }
        };
        let item = match RegistryKey::open_at(branch.0, &subkey, native_64) {
            Ok(item) => item,
            Err(error) if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND => {
                continue;
            }
            Err(_) => {
                rows.push(Err("registry subkey is unavailable".to_string()));
                continue;
            }
        };
        let row = (|| {
            let name = item.string("DisplayName")?.unwrap_or_default();
            if name.is_empty() {
                return Ok(None);
            }
            Ok(Some(UninstallRecord {
                name,
                version: item.string("DisplayVersion")?.unwrap_or_default(),
                vendor: item.string("Publisher")?.unwrap_or_default(),
                reference: format!("{}\\{}", reference_path, subkey),
                scope: "machine".to_string(),
                install_home: item.string("InstallHome")?,
                install_location: item.string("InstallLocation")?,
                value: None,
            }))
        })();
        match row {
            Ok(Some(record)) => rows.push(Ok(record)),
            Ok(None) => {}
            Err(error) => rows.push(Err(error)),
        }
    }
    RegistryView::Records(rows)
}

fn loaded_sids() -> Result<Vec<String>, String> {
    let users = RegistryKey::open_at(HKEY_USERS, "", false)
        .map_err(|_| "loaded user hives are unavailable".to_string())?;
    let mut sids = Vec::new();
    for index in 0u32.. {
        let mut name = vec![0u16; 256];
        let mut length = name.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                users.0,
                index,
                PWSTR(name.as_mut_ptr()),
                &mut length,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status.0 != 0 || length as usize >= name.len() {
            return Err("loaded user hives are unavailable".to_string());
        }
        name.truncate(length as usize);
        let sid = String::from_utf16(&name)
            .map_err(|_| "loaded user hives are unavailable".to_string())?;
        sids.push(sid);
    }
    Ok(sids)
}

#[derive(Debug, Deserialize)]
struct WmiUserProfileRecord {
    #[serde(rename = "SID")]
    sid: Option<String>,
    #[serde(rename = "LocalPath")]
    local_path: Option<String>,
    #[serde(rename = "Special")]
    special: Option<bool>,
}

fn user_registry_error() -> Coverage {
    Coverage {
        records: 0,
        errors: 1,
        limited: false,
        status: "unavailable".to_string(),
        profiles: Some(0),
        profiles_unloaded: Some(0),
        profiles_offline_read: Some(0),
        native_status: None,
        msi_local_fallback: false,
        capabilities: None,
    }
}

fn user_uninstall_paths(sid: &str, path: &str) -> (String, String) {
    (format!("{}\\{}", sid, path), path.to_string())
}

fn collect_user_registry(
    connection: Option<&WMIConnection>,
    native_64: bool,
    deep_local_inventory: bool,
    records: &mut Vec<super::SoftwareRecord>,
    budget: &mut SoftwareBudget,
) -> Coverage {
    let loaded = match loaded_sids() {
        Ok(loaded) => loaded,
        Err(_) => return user_registry_error(),
    };
    let profiles = match connection.and_then(|connection| {
        connection
            .raw_query::<WmiUserProfileRecord>(
                "SELECT SID, LocalPath, Special FROM Win32_UserProfile",
            )
            .ok()
    }) {
        Some(profiles) => profiles,
        None => return user_registry_error(),
    };
    let fixtures = profiles
        .into_iter()
        .filter_map(|profile| {
            let sid = profile.sid?;
            let loaded = loaded
                .iter()
                .any(|loaded_sid| loaded_sid.eq_ignore_ascii_case(&sid));
            let views = if loaded {
                uninstall_paths(native_64)
                    .into_iter()
                    .map(|path| {
                        let (open_path, reference_path) = user_uninstall_paths(&sid, path);
                        read_uninstall_at_reference(
                            HKEY_USERS,
                            &open_path,
                            &reference_path,
                            native_64,
                        )
                    })
                    .collect()
            } else {
                Vec::new()
            };
            Some(UserProfileFixture {
                sid,
                local_path: profile.local_path,
                special: profile.special.unwrap_or(false),
                loaded,
                views,
            })
        })
        .collect();
    append_user_registry(
        fixtures,
        deep_local_inventory,
        |profile| offline::read_profile(profile, native_64),
        records,
        budget,
    )
}

#[derive(Debug, Deserialize)]
struct WmiQfeRecord {
    #[serde(rename = "HotFixID")]
    hotfix_id: Option<String>,
}

pub fn collect_os_facts() -> Result<super::OsFacts, String> {
    let native_64 = processor_is_64_bit();
    let registry_os = read_os_registry(native_64).unwrap_or_default();
    let connection = COMLibrary::new().and_then(WMIConnection::new).ok();
    let wmi_os = connection.as_ref().and_then(|connection| {
        connection
            .raw_query::<WmiOsRecord>(
                "SELECT CSName, Caption, Version, BuildNumber, OSArchitecture, ProductType, ServicePackMajorVersion FROM Win32_OperatingSystem",
            )
            .ok()
            .and_then(|mut rows| {
                if rows.is_empty() {
                    None
                } else {
                    Some(rows.remove(0))
                }
            })
    });
    match wmi_os {
        Some(record) => os_from_wmi(record, registry_os.clone()),
        None => os_from_registry(
            registry_os,
            computer_name()?,
            if native_64 { "64-bit" } else { "32-bit" }.to_string(),
        ),
    }
}

pub fn collect_once(deep_local_inventory: bool) -> Result<BasicInventory, String> {
    let native_64 = processor_is_64_bit();
    let os = collect_os_facts()?;
    let connection = COMLibrary::new().and_then(WMIConnection::new).ok();
    let mut software = Vec::new();
    let mut budget = SoftwareBudget::default();
    let registry_coverage = append_registry_views(
        std::iter::once(system_root_view(native_64))
            .chain(
                uninstall_paths(native_64)
                    .into_iter()
                    .map(|path| read_uninstall(path, native_64)),
            )
            .collect(),
        &mut software,
        &mut budget,
    );
    let user_coverage = collect_user_registry(
        connection.as_ref(),
        native_64,
        deep_local_inventory,
        &mut software,
        &mut budget,
    );
    let msi_coverage =
        append_msi_products_with_status(msi::collect_products(), &mut software, &mut budget);
    let mut software_coverage = BTreeMap::new();
    software_coverage.insert("registry".to_string(), registry_coverage);
    software_coverage.insert("user_registry".to_string(), user_coverage);
    software_coverage.insert("msi".to_string(), msi_coverage);
    let updates = connection
        .as_ref()
        .ok_or_else(|| "WMI is unavailable".to_string())
        .and_then(|connection| {
            connection
                .raw_query::<WmiQfeRecord>("SELECT HotFixID FROM Win32_QuickFixEngineering")
                .map_err(|_| "updates are unavailable".to_string())
        })
        .map(|rows| normalize_updates(rows.into_iter().filter_map(|row| row.hotfix_id).collect()));
    Ok(assemble_full_inventory(
        os,
        software,
        software_coverage,
        updates,
    ))
}

#[derive(Debug, Deserialize)]
struct WmiServiceInventoryRecord {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "DisplayName")]
    display_name: Option<String>,
    #[serde(rename = "State")]
    state: Option<String>,
    #[serde(rename = "PathName")]
    path_name: Option<String>,
}

fn expand_environment(value: &str) -> String {
    let source = wide(value);
    let required = unsafe { ExpandEnvironmentStringsW(PCWSTR(source.as_ptr()), None) } as usize;
    if required == 0 || required > 32768 {
        return value.to_string();
    }
    let mut output = vec![0u16; required];
    let written =
        unsafe { ExpandEnvironmentStringsW(PCWSTR(source.as_ptr()), Some(&mut output)) } as usize;
    if written == 0 || written > output.len() {
        return value.to_string();
    }
    output.truncate(written.saturating_sub(1));
    String::from_utf16(&output).unwrap_or_else(|_| value.to_string())
}

fn service_inventory(
    connection: Option<&WMIConnection>,
    records: &mut Vec<super::SoftwareRecord>,
    budget: &mut SoftwareBudget,
) -> Coverage {
    let rows = connection.and_then(|connection| {
        connection.raw_query::<WmiServiceInventoryRecord>(
            "SELECT Name, DisplayName, State, PathName, StartName, StartMode, ProcessId FROM Win32_Service",
        ).ok()
    });
    let Some(rows) = rows else {
        return append_inventory_source("services", vec![RegistryView::Error], records, budget);
    };
    let mut errors = 0usize;
    let records_out = rows
        .into_iter()
        .enumerate()
        .map(|(item_index, row)| {
            let name = row.display_name.unwrap_or_default();
            let path_name = row.path_name.unwrap_or_default();
            let mut record = UninstallRecord {
                name,
                version: String::new(),
                vendor: String::new(),
                reference: row.name.unwrap_or_default(),
                scope: row.state.unwrap_or_default(),
                install_home: None,
                install_location: None,
                value: None,
            };
            if let Some(path) = crate::inventory::service_binary_path(&path_name) {
                let path = expand_environment(&path);
                if !path.to_ascii_lowercase().ends_with("\\svchost.exe") {
                    match crate::inventory::diagnostic::stage(
                        "services.evidence",
                        Some(item_index),
                        || crate::file_walk::read_file_evidence(std::path::Path::new(&path)),
                    ) {
                        Ok(Some(evidence)) => {
                            record.version = if evidence.version.is_empty() {
                                evidence.product_version.unwrap_or_default()
                            } else {
                                evidence.version
                            };
                            record.vendor = evidence.vendor;
                        }
                        Ok(None) => {}
                        Err(_) => errors += 1,
                    }
                }
            }
            record
        })
        .map(Ok)
        .collect();
    let mut coverage = append_inventory_source(
        "services",
        vec![RegistryView::Records(records_out)],
        records,
        budget,
    );
    coverage.errors += errors;
    if coverage.errors > 0 {
        coverage.status = if coverage.records == 0 {
            "unavailable"
        } else {
            "partial"
        }
        .to_string();
    }
    coverage
}

pub fn collect_full(deep_local_inventory: bool) -> Result<BasicInventory, String> {
    let mut inventory = crate::inventory::diagnostic::stage_result("basic.once", None, || {
        collect_once(deep_local_inventory)
    })?;
    let mut budget = SoftwareBudget::default();
    for record in &inventory.software {
        budget.charge(record);
    }
    let services = crate::inventory::diagnostic::stage("services.wmi", None, || {
        let connection = COMLibrary::new().and_then(WMIConnection::new).ok();
        service_inventory(connection.as_ref(), &mut inventory.software, &mut budget)
    });
    inventory
        .software_coverage
        .insert("services".to_string(), services);
    inventory.software_coverage.insert(
        "appx".to_string(),
        Coverage {
            records: 0,
            errors: 1,
            limited: false,
            status: "unavailable".to_string(),
            profiles: None,
            profiles_unloaded: None,
            profiles_offline_read: None,
            native_status: None,
            msi_local_fallback: false,
            capabilities: None,
        },
    );
    inventory.software_coverage.insert(
        "files".to_string(),
        Coverage {
            records: 0,
            errors: 0,
            limited: false,
            status: "not_configured".to_string(),
            profiles: None,
            profiles_unloaded: None,
            profiles_offline_read: None,
            native_status: None,
            msi_local_fallback: false,
            capabilities: None,
        },
    );
    Ok(inventory)
}

#[cfg(test)]
mod tests {
    #[test]
    fn registry_snapshot_matches_explicit_windows_views() {
        use windows::Win32::System::Registry::{KEY_WOW64_32KEY, KEY_WOW64_64KEY};
        let path = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
        let name = "ProgramFilesDir";
        for (native_64, flag, label) in [
            (false, KEY_WOW64_32KEY, "32_bit"),
            (true, KEY_WOW64_64KEY, "64_bit"),
        ] {
            if native_64 && !super::processor_is_64_bit() {
                continue;
            }
            let mut handle = super::HKEY::default();
            let key = super::wide(path);
            let status = unsafe {
                super::RegOpenKeyExW(
                    super::HKEY_LOCAL_MACHINE,
                    super::PCWSTR(key.as_ptr()),
                    0,
                    super::REG_SAM_FLAGS(super::KEY_READ.0 | flag.0),
                    &mut handle,
                )
            };
            assert_eq!(status.0, 0);
            let reference = super::RegistryKey(handle).string(name).unwrap().unwrap();
            let recorded = super::registry_fact(path, name, super::RegistryFactKind::Value, native_64);
            assert_eq!(recorded["status"], "complete");
            assert_eq!(recorded["windows_view"], label);
            assert!(recorded["value"] == reference, "wrong registry view for {label}");
        }
    }

    #[test]
    fn registry_records_distinguish_keys_and_default_values() {
        let facts = super::registry_facts();
        let mut references = std::collections::BTreeSet::new();
        for (reference, views) in facts.as_object().unwrap() {
            assert!(references.insert(reference.to_ascii_lowercase()), "duplicate registry query");
            let rows = views.as_array().unwrap();
            assert_eq!(rows.len(), if super::processor_is_64_bit() { 2 } else { 1 });
            assert_eq!(rows.iter().filter(|v| v["windows_view"] == "32_bit").count(), 1);
        }
        for (reference, key_only) in [
            (r"HKEY_LOCAL_MACHINE\SOFTWARE\Oracle\VirtualBox", true),
            (r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender", true),
            (r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender!", false),
            (r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Photoshop.exe!", false),
        ] {
            let rows = facts[reference].as_array().unwrap_or_else(|| panic!("missing {reference}"));
            assert_eq!(rows.len(), if super::processor_is_64_bit() { 2 } else { 1 });
            for row in rows {
                if row["status"] == "complete" {
                    assert_eq!(row.get("type").is_none(), key_only);
                    assert_eq!(row.get("value").is_none(), key_only);
                } else {
                    assert!(matches!(row["status"].as_str(), Some("absent" | "unavailable")));
                }
            }
        }
    }

    #[test]
    fn registry_facts_cover_literal_registry_shape_representatives() {
        let facts = super::registry_facts();
        for reference in [
            r"HKEY_LOCAL_MACHINE\SOFTWARE\7-Zip!Path",
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Client!Enabled",
            r"HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings!SecureProtocols",
            r"HKEY_LOCAL_MACHINE\SOFTWARE\infosec\secret net 5!ClientVersion",
        ] {
            let views = facts
                .get(reference)
                .and_then(|views| views.as_array())
                .unwrap_or_else(|| panic!("missing bounded literal request: {reference}"));
            assert!(!views.is_empty(), "{reference}");
            for fact in views {
                assert!(matches!(fact["status"].as_str(), Some("complete" | "absent" | "unavailable")));
                assert!(matches!(fact["windows_view"].as_str(), Some("32_bit" | "64_bit")));
                if fact["status"] == "complete" {
                    assert!(matches!(fact["type"].as_str(), Some("reg_sz" | "reg_expand_sz" | "reg_dword")));
                    assert!(fact["value"].as_str().is_some());
                }
            }
        }
    }

    #[test]
    fn registry_facts_read_literal_values_with_native_type_and_views() {
        let facts = super::registry_facts();
        let native_view = if super::processor_is_64_bit() { "64_bit" } else { "32_bit" };
        let product_name = facts
            .get(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion!ProductName")
            .and_then(|views| views.as_array())
            .and_then(|views| views.iter().find(|fact| fact["windows_view"] == native_view))
            .expect("native ProductName literal fact");
        assert_eq!(product_name["status"], "complete");
        assert_eq!(product_name["type"], "reg_sz");
        assert!(product_name["value"].as_str().is_some_and(|value| !value.is_empty()));

        let php = facts
            .get(r"HKEY_LOCAL_MACHINE\SOFTWARE\PHP!Version")
            .and_then(|views| views.as_array())
            .expect("PHP literal fact views");
        assert_eq!(php.len(), if native_view == "64_bit" { 2 } else { 1 });
        for fact in php {
            assert!(matches!(fact["status"].as_str(), Some("complete" | "absent" | "unavailable")));
            assert!(matches!(fact["windows_view"].as_str(), Some("32_bit" | "64_bit")));
            if fact["status"] == "complete" {
                assert!(matches!(fact["type"].as_str(), Some("reg_sz" | "reg_expand_sz" | "reg_dword")));
                assert!(fact["value"].is_string());
            }
        }
    }

    #[test]
    fn registry_facts_read_dotnet_install_as_typed_native_evidence() {
        let facts = super::registry_facts();
        let install = facts
            .as_object()
            .unwrap()
            .iter()
            .flat_map(|(reference, views)| {
                views
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(move |fact| (reference, fact))
            })
            .find(|(reference, fact)| {
                reference.ends_with(r"NDP\v4\Full!Install") && fact["windows_view"] == "64_bit"
            })
            .map(|(_, fact)| fact)
            .expect("64-bit .NET Install fact");

        assert_eq!(install["status"], "complete");
        assert_eq!(install["type"], "reg_dword");
        assert!(install["value"].as_str().is_some());
    }

    #[test]
    fn firefox_registry_record_rejects_ambiguous_installations() {
        let first = super::firefox_registry_record(
            "HKEY_LOCAL_MACHINE",
            r"Software\Mozilla\Mozilla Firefox",
            "120.0",
            r"C:\Firefox",
        )
        .unwrap();
        assert_eq!(first["key"], r"Software\Mozilla\Mozilla Firefox\120.0");
        assert_eq!(first["value"], r"C:\Firefox");
        let second = super::firefox_registry_record(
            "HKEY_LOCAL_MACHINE",
            r"Software\Mozilla\Mozilla Firefox",
            "121.0",
            r"D:\Firefox",
        );
        let mut saved = None;
        super::firefox_single_install(&mut saved, None).unwrap();
        assert_eq!(saved, None);
        super::firefox_single_install(&mut saved, Some(first)).unwrap();
        assert!(saved.is_some());
        assert!(super::firefox_single_install(&mut saved, second).is_err());
        assert!(super::firefox_registry_record(
            "HKEY_LOCAL_MACHINE",
            r"Software\Mozilla\Mozilla Firefox",
            "120.0",
            "relative",
        )
        .is_none());
    }

    #[test]
    fn user_open_path_does_not_leak_sid_into_reference() {
        let (open_path, reference) = super::user_uninstall_paths(
            "S-1-5-21-LOADED",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        );
        assert_eq!(
            open_path,
            "S-1-5-21-LOADED\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
        );
        assert_eq!(
            reference,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
        );
    }
}
