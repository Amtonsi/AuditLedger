use super::super::basic::native::{registry_dword, registry_string};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use windows::core::{PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, FreeLibrary, GetLastError, LocalFree, ERROR_FILE_NOT_FOUND,
    ERROR_NOT_ALL_ASSIGNED, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, HANDLE, HLOCAL, HMODULE,
    STATUS_OBJECT_NAME_NOT_FOUND,
};
use windows::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserGetInfo, NetUserModalsGet, UF_DONT_EXPIRE_PASSWD, USER_INFO_2,
};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, NetFwPolicy2, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK,
    NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC,
};
use windows::Win32::Security::Authentication::Identity::{
    LsaClose, LsaEnumerateAccountRights, LsaFreeMemory, LsaOpenPolicy, LSA_HANDLE,
    LSA_OBJECT_ATTRIBUTES, POLICY_VIEW_LOCAL_INFORMATION,
};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, PSID, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_ALL};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::System::WindowsProgramming::GetFirmwareEnvironmentVariableW;
use wmi::{COMLibrary, WMIConnection};

fn collected(value: Value) -> Value {
    json!({"status":"collected", "value":value})
}

fn partial(value: Value) -> Value {
    json!({"status":"partial", "value":value})
}

fn unavailable() -> Value {
    json!({"status":"unavailable"})
}

fn not_applicable() -> Value {
    json!({"status":"not_applicable"})
}

fn query<T>(connection: &WMIConnection, statement: &str) -> Result<Vec<T>, String>
where
    T: serde::de::DeserializeOwned,
{
    connection
        .raw_query::<T>(statement)
        .map_err(|_| "WMI query failed".to_string())
}

#[derive(Debug, Deserialize)]
struct OsBootRecord {
    #[serde(rename = "LastBootUpTime")]
    last_boot: Option<wmi::WMIDateTime>,
}

impl OsBootRecord {
    fn into_rfc3339(self) -> Option<String> {
        self.last_boot
            .map(|value| value.0.with_timezone(&chrono::Utc).to_rfc3339())
    }
}

trait BuildEvidenceReader {
    fn registry_string(&self, name: &str) -> Result<Option<String>, String>;
    fn registry_dword(&self, name: &str) -> Result<Option<u32>, String>;
    fn kernel_version(&self) -> Option<String>;
    fn last_boot_up_time(&self) -> Result<Option<String>, String>;
}

struct LiveBuildEvidence<'a> {
    connection: &'a WMIConnection,
}

impl BuildEvidenceReader for LiveBuildEvidence<'_> {
    fn registry_string(&self, name: &str) -> Result<Option<String>, String> {
        registry_string("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", name)
    }

    fn registry_dword(&self, name: &str) -> Result<Option<u32>, String> {
        registry_dword("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", name)
    }

    fn kernel_version(&self) -> Option<String> {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let kernel_path = Path::new(&windows).join("System32\\ntoskrnl.exe");
        crate::file_walk::read_file_evidence(&kernel_path)
            .ok()
            .flatten()
            .map(|evidence| evidence.version)
            .filter(|version| !version.is_empty())
    }

    fn last_boot_up_time(&self) -> Result<Option<String>, String> {
        Ok(query::<OsBootRecord>(
            self.connection,
            "SELECT LastBootUpTime FROM Win32_OperatingSystem",
        )?
        .into_iter()
        .next()
        .and_then(OsBootRecord::into_rfc3339))
    }
}

fn build_section_with(reader: &dyn BuildEvidenceReader) -> Value {
    let result = (|| {
        let edition = reader.registry_string("EditionID")?;
        let display = reader.registry_string("DisplayVersion")?;
        let build = reader
            .registry_string("CurrentBuildNumber")?
            .and_then(|value| value.parse::<u32>().ok());
        let revision = reader.registry_dword("UBR")?;
        let (boot, boot_failed) = match reader.last_boot_up_time() {
            Ok(boot) => (boot, false),
            Err(_) => (None, true),
        };
        let kernel = reader.kernel_version();
        let mut value = json!({
            "edition":edition, "display_version":display, "build":build, "revision":revision,
            "kernel":kernel, "boot":boot,
        });
        Ok(if boot_failed {
            value["missing"] = json!(["boot"]);
            partial(value)
        } else {
            collected(value)
        })
    })();
    result.unwrap_or_else(|_: String| unavailable())
}

fn build_section(connection: &WMIConnection) -> Value {
    build_section_with(&LiveBuildEvidence { connection })
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct NativeFailure {
    stage: &'static str,
    code: Option<i64>,
}

impl NativeFailure {
    fn new(stage: &'static str, code: Option<i64>) -> Self {
        Self { stage, code }
    }
}

fn native_last_error() -> i64 {
    unsafe { GetLastError() }.0 as i64
}

fn unavailable_native(failure: &NativeFailure) -> Value {
    let mut value = json!({"status":"unavailable", "reason":failure.stage});
    if let Some(code) = failure.code {
        value["code"] = json!(code);
    }
    value
}

#[derive(Debug, Eq, PartialEq)]
struct ServicingPackage {
    name: String,
    state: &'static str,
    release_type: Option<String>,
}

fn servicing_package(
    name: String,
    state: i32,
    release_type: i32,
) -> Result<Option<ServicingPackage>, NativeFailure> {
    let state = match state {
        4 => "Installed",
        5 => "InstallPending",
        _ => return Ok(None),
    };
    let release_type = match release_type {
        0 => "CriticalUpdate",
        1 => "Driver",
        2 => "FeaturePack",
        3 => "Hotfix",
        4 => "SecurityUpdate",
        5 => "SoftwareUpdate",
        6 => "Update",
        7 => "UpdateRollup",
        8 => "LanguagePack",
        9 => "Foundation",
        10 => "ServicePack",
        11 => "Product",
        12 => "LocalPack",
        13 => "Other",
        14 => "OnDemandPack",
        _ => return Err(NativeFailure::new("dism_get_packages", None)),
    };
    if name.is_empty() {
        return Err(NativeFailure::new("dism_get_packages", None));
    }
    Ok(Some(ServicingPackage {
        name,
        state,
        release_type: Some(release_type.to_string()),
    }))
}

fn servicing_section_from_sources(
    packages: Result<Vec<ServicingPackage>, NativeFailure>,
    esu_licensed: Result<usize, NativeFailure>,
    reboot_pending: Result<bool, NativeFailure>,
) -> Value {
    let packages = match packages {
        Ok(packages) => packages,
        Err(failure) => return unavailable_native(&failure),
    };
    let esu_licensed = match esu_licensed {
        Ok(esu_licensed) => esu_licensed,
        Err(failure) => return unavailable_native(&failure),
    };
    let reboot_pending = match reboot_pending {
        Ok(reboot_pending) => reboot_pending,
        Err(failure) => return unavailable_native(&failure),
    };
    let packages = packages
        .iter()
        .map(|package| {
            json!({"name":package.name, "state":package.state, "type":package.release_type})
        })
        .collect::<Vec<_>>();
    collected(json!({
        "packages":packages, "esu_licensed":esu_licensed, "reboot_pending":reboot_pending,
    }))
}

struct NativeLibrary(HMODULE);

impl Drop for NativeLibrary {
    fn drop(&mut self) {
        let _ = unsafe { FreeLibrary(self.0) };
    }
}

#[repr(C, packed)]
struct DismPackage {
    package_name: PCWSTR,
    package_state: i32,
    release_type: i32,
    install_time: [u16; 8],
}

type DismInitializeFn = unsafe extern "system" fn(i32, PCWSTR, PCWSTR) -> i32;
type DismShutdownFn = unsafe extern "system" fn() -> i32;
type DismOpenSessionFn = unsafe extern "system" fn(PCWSTR, PCWSTR, PCWSTR, *mut u32) -> i32;
type DismCloseSessionFn = unsafe extern "system" fn(u32) -> i32;
type DismGetPackagesFn = unsafe extern "system" fn(u32, *mut *mut DismPackage, *mut u32) -> i32;
type DismDeleteFn = unsafe extern "system" fn(*mut c_void) -> i32;

struct DismApi {
    _library: NativeLibrary,
    initialize: DismInitializeFn,
    shutdown: DismShutdownFn,
    open_session: DismOpenSessionFn,
    close_session: DismCloseSessionFn,
    get_packages: DismGetPackagesFn,
    delete: DismDeleteFn,
}

impl DismApi {
    fn load() -> Result<Self, NativeFailure> {
        let mut directory = vec![0u16; 260];
        let length = unsafe { GetSystemDirectoryW(Some(&mut directory)) } as usize;
        if length == 0 {
            return Err(NativeFailure::new(
                "dism_initialize",
                Some(native_last_error()),
            ));
        }
        if length >= directory.len() {
            return Err(NativeFailure::new("dism_initialize", None));
        }
        directory.truncate(length);
        let directory = String::from_utf16(&directory)
            .map_err(|_| NativeFailure::new("dism_initialize", None))?;
        let path = wide(&format!("{}\\Dism.dll", directory));
        let module = unsafe { LoadLibraryW(PCWSTR(path.as_ptr())) }
            .map_err(|_| NativeFailure::new("dism_initialize", Some(native_last_error())))?;
        let library = NativeLibrary(module);
        unsafe fn symbol<T>(module: HMODULE, name: &'static [u8]) -> Result<T, NativeFailure> {
            let address = unsafe { GetProcAddress(module, PCSTR(name.as_ptr())) }
                .ok_or_else(|| NativeFailure::new("dism_initialize", Some(native_last_error())))?;
            Ok(unsafe { std::mem::transmute_copy(&address) })
        }
        unsafe {
            Ok(Self {
                initialize: symbol(module, b"DismInitialize\0")?,
                shutdown: symbol(module, b"DismShutdown\0")?,
                open_session: symbol(module, b"DismOpenSession\0")?,
                close_session: symbol(module, b"DismCloseSession\0")?,
                get_packages: symbol(module, b"DismGetPackages\0")?,
                delete: symbol(module, b"DismDelete\0")?,
                _library: library,
            })
        }
    }

    fn packages(&self) -> Result<Vec<ServicingPackage>, NativeFailure> {
        let initialized = unsafe { (self.initialize)(0, PCWSTR::null(), PCWSTR::null()) };
        if initialized < 0 {
            return Err(NativeFailure::new(
                "dism_initialize",
                Some(initialized as i64),
            ));
        }
        let online = wide("DISM_{53BFAE52-B167-4E2F-A258-0A37B57FF845}");
        let mut session = 0u32;
        let opened = unsafe {
            (self.open_session)(
                PCWSTR(online.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                &mut session,
            )
        };
        if opened < 0 {
            let _ = unsafe { (self.shutdown)() };
            return Err(NativeFailure::new("dism_open_session", Some(opened as i64)));
        }
        let result = self.read_packages(session);
        let _ = unsafe { (self.close_session)(session) };
        let _ = unsafe { (self.shutdown)() };
        result
    }

    fn read_packages(&self, session: u32) -> Result<Vec<ServicingPackage>, NativeFailure> {
        let mut raw = std::ptr::null_mut();
        let mut count = 0u32;
        let status = unsafe { (self.get_packages)(session, &mut raw, &mut count) };
        let result = (|| {
            if status < 0 {
                return Err(NativeFailure::new("dism_get_packages", Some(status as i64)));
            }
            if count > 1_000_000 || (count > 0 && raw.is_null()) {
                return Err(NativeFailure::new("dism_get_packages", None));
            }
            if count == 0 {
                return Ok(Vec::new());
            }
            let rows = unsafe { std::slice::from_raw_parts(raw, count as usize) };
            let mut packages = Vec::new();
            for row in rows {
                let state = unsafe { std::ptr::addr_of!(row.package_state).read_unaligned() };
                let release_type = unsafe { std::ptr::addr_of!(row.release_type).read_unaligned() };
                if state != 4 && state != 5 {
                    continue;
                }
                let name = unsafe { std::ptr::addr_of!(row.package_name).read_unaligned() };
                let name = unsafe { dism_package_name(name)? };
                if let Some(package) = servicing_package(name, state, release_type)? {
                    packages.push(package);
                }
            }
            Ok(packages)
        })();
        if !raw.is_null() {
            let _ = unsafe { (self.delete)(raw.cast()) };
        }
        result
    }
}

unsafe fn dism_package_name(value: PCWSTR) -> Result<String, NativeFailure> {
    if value.is_null() {
        return Err(NativeFailure::new("dism_get_packages", None));
    }
    let mut length = 0usize;
    while length < 32768 {
        if unsafe { *value.0.add(length) } == 0 {
            let units = unsafe { std::slice::from_raw_parts(value.0, length) };
            return String::from_utf16(units)
                .map_err(|_| NativeFailure::new("dism_get_packages", None));
        }
        length += 1;
    }
    Err(NativeFailure::new("dism_get_packages", None))
}

fn native_dism_packages() -> Result<Vec<ServicingPackage>, NativeFailure> {
    DismApi::load()?.packages()
}

fn packages_with_dism_fallback(
    dism: impl FnOnce() -> Result<Vec<ServicingPackage>, NativeFailure>,
    cbs: impl FnOnce() -> Result<Vec<ServicingPackage>, NativeFailure>,
) -> Result<Vec<ServicingPackage>, NativeFailure> {
    match dism() {
        Err(failure) if failure.stage == "dism_initialize" && failure.code == Some(126) => cbs(),
        result => result,
    }
}

fn cbs_servicing_package(
    name: String,
    current_state: u32,
    release_type: Option<String>,
) -> Result<Option<ServicingPackage>, NativeFailure> {
    let state = match current_state {
        0x70 | 0x80 => "Installed",
        0x60 => "InstallPending",
        _ => return Ok(None),
    };
    if name.is_empty() || matches!(release_type.as_deref(), Some("")) {
        return Err(NativeFailure::new("dism_get_packages", None));
    }
    Ok(Some(ServicingPackage {
        name,
        state,
        release_type,
    }))
}

struct CbsRegistryKey(HKEY);

impl CbsRegistryKey {
    fn open(root: HKEY, path: &str) -> Result<Self, NativeFailure> {
        let path = wide(path);
        let mut key = HKEY::default();
        let status = unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR(path.as_ptr()),
                0,
                REG_SAM_FLAGS(KEY_READ.0 | KEY_WOW64_64KEY.0),
                &mut key,
            )
        };
        if status.0 != 0 {
            return Err(NativeFailure::new(
                "dism_get_packages",
                Some(status.0 as i64),
            ));
        }
        Ok(Self(key))
    }

    fn dword(&self, name: &str) -> Result<u32, NativeFailure> {
        let name = wide(name);
        let mut kind = REG_VALUE_TYPE::default();
        let mut value = 0u32.to_le_bytes();
        let mut size = value.len() as u32;
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut kind),
                Some(value.as_mut_ptr()),
                Some(&mut size),
            )
        };
        if status.0 != 0 {
            return Err(NativeFailure::new(
                "dism_get_packages",
                Some(status.0 as i64),
            ));
        }
        if kind != REG_DWORD || size != 4 {
            return Err(NativeFailure::new("dism_get_packages", None));
        }
        Ok(u32::from_le_bytes(value))
    }

    fn string(&self, name: &str) -> Result<Option<String>, NativeFailure> {
        let name = wide(name);
        let mut kind = REG_VALUE_TYPE::default();
        let mut value = [0u8; 256];
        let mut size = value.len() as u32;
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut kind),
                Some(value.as_mut_ptr()),
                Some(&mut size),
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status.0 != 0 {
            return Err(NativeFailure::new(
                "dism_get_packages",
                Some(status.0 as i64),
            ));
        }
        if kind != REG_SZ || size as usize > value.len() || size % 2 != 0 {
            return Err(NativeFailure::new("dism_get_packages", None));
        }
        let mut units = value[..size as usize]
            .chunks_exact(2)
            .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
            .collect::<Vec<_>>();
        while units.last() == Some(&0) {
            units.pop();
        }
        Ok(Some(String::from_utf16(&units).map_err(|_| {
            NativeFailure::new("dism_get_packages", None)
        })?))
    }
}

impl Drop for CbsRegistryKey {
    fn drop(&mut self) {
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

fn native_cbs_packages() -> Result<Vec<ServicingPackage>, NativeFailure> {
    let root = CbsRegistryKey::open(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages",
    )?;
    let mut packages = Vec::new();
    for index in 0..65536 {
        let mut name = [0u16; 256];
        let mut length = (name.len() - 1) as u32;
        let status = unsafe {
            RegEnumKeyExW(
                root.0,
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
            return Ok(packages);
        }
        if status.0 != 0 {
            return Err(NativeFailure::new(
                "dism_get_packages",
                Some(status.0 as i64),
            ));
        }
        if length == 0 || length as usize >= name.len() {
            return Err(NativeFailure::new("dism_get_packages", None));
        }
        let name = String::from_utf16(&name[..length as usize])
            .map_err(|_| NativeFailure::new("dism_get_packages", None))?;
        let key = CbsRegistryKey::open(root.0, &name)?;
        let current_state = key.dword("CurrentState")?;
        if current_state != 0x70 && current_state != 0x80 && current_state != 0x60 {
            continue;
        }
        let release_type = key.string("ReleaseType")?;
        if let Some(package) = cbs_servicing_package(name, current_state, release_type)? {
            packages.push(package);
        }
    }
    Err(NativeFailure::new("dism_get_packages", None))
}

fn native_servicing_packages() -> Result<Vec<ServicingPackage>, NativeFailure> {
    packages_with_dism_fallback(native_dism_packages, native_cbs_packages)
}

#[derive(Debug, Deserialize)]
struct SoftwareLicensingRecord {
    #[serde(rename = "LicenseStatus")]
    license_status: Option<u32>,
}

fn licensed_esu_count(connection: &WMIConnection) -> Result<usize, NativeFailure> {
    Ok(connection
        .raw_query::<SoftwareLicensingRecord>(
            "SELECT LicenseStatus FROM SoftwareLicensingProduct WHERE Name LIKE '%ESU%' OR Description LIKE '%ESU%'",
        )
        .map_err(|error| {
            let code = match error {
                wmi::WMIError::HResultError { hres } => Some(hres as i64),
                _ => None,
            };
            NativeFailure::new("esu_query", code)
        })?
        .into_iter()
        .filter(|row| row.license_status == Some(1))
        .count())
}

fn cbs_reboot_pending() -> Result<bool, NativeFailure> {
    let path = wide(
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending",
    );
    let mut key = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path.as_ptr()),
            0,
            REG_SAM_FLAGS(KEY_READ.0 | KEY_WOW64_64KEY.0),
            &mut key,
        )
    };
    if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
        return Ok(false);
    }
    if status.0 != 0 {
        return Err(NativeFailure::new("cbs_reboot", Some(status.0 as i64)));
    }
    let _ = unsafe { RegCloseKey(key) };
    Ok(true)
}

fn servicing_section(connection: &WMIConnection) -> Value {
    servicing_section_from_sources(
        native_servicing_packages(),
        licensed_esu_count(connection),
        cbs_reboot_pending(),
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FirmwareKind {
    Bios,
    Uefi,
    Unknown,
}

fn secure_boot_section_from_sources(
    firmware: Result<FirmwareKind, NativeFailure>,
    boot: Result<u8, NativeFailure>,
) -> Value {
    match firmware {
        Ok(FirmwareKind::Bios) => not_applicable(),
        Ok(FirmwareKind::Uefi) => match boot {
            Ok(0) => collected(json!({"enabled":false})),
            Ok(1) => collected(json!({"enabled":true})),
            Ok(_) => unavailable_native(&NativeFailure::new("secure_boot_variable", None)),
            Err(failure) => unavailable_native(&failure),
        },
        Ok(FirmwareKind::Unknown) => unavailable_native(&NativeFailure::new("firmware_type", None)),
        Err(failure) => unavailable_native(&failure),
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn native_firmware_kind() -> Result<FirmwareKind, NativeFailure> {
    type GetFirmwareTypeFn = unsafe extern "system" fn(*mut i32) -> i32;

    let kernel = wide("kernel32.dll");
    let module = unsafe { GetModuleHandleW(PCWSTR(kernel.as_ptr())) }
        .map_err(|_| NativeFailure::new("firmware_type", Some(native_last_error())))?;
    let address = unsafe { GetProcAddress(module, PCSTR(b"GetFirmwareType\0".as_ptr())) }
        .ok_or_else(|| NativeFailure::new("firmware_type", Some(native_last_error())))?;
    let get_firmware_type: GetFirmwareTypeFn = unsafe { std::mem::transmute_copy(&address) };
    let mut firmware = 0i32;
    if unsafe { get_firmware_type(&mut firmware) } == 0 {
        return Err(NativeFailure::new(
            "firmware_type",
            Some(native_last_error()),
        ));
    }
    Ok(match firmware {
        1 => FirmwareKind::Bios,
        2 => FirmwareKind::Uefi,
        _ => FirmwareKind::Unknown,
    })
}

struct ProcessToken(HANDLE);

impl Drop for ProcessToken {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

struct SystemEnvironmentPrivilege {
    token: ProcessToken,
    previous: TOKEN_PRIVILEGES,
}

impl SystemEnvironmentPrivilege {
    fn enable() -> Result<Self, NativeFailure> {
        let mut raw = HANDLE::default();
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut raw,
            )
        }
        .map_err(|_| NativeFailure::new("secure_boot_variable", Some(native_last_error())))?;
        let token = ProcessToken(raw);
        let name = wide("SeSystemEnvironmentPrivilege");
        let mut luid = Default::default();
        unsafe { LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(name.as_ptr()), &mut luid) }
            .map_err(|_| NativeFailure::new("secure_boot_variable", Some(native_last_error())))?;
        let enabled = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let mut previous = TOKEN_PRIVILEGES::default();
        let mut return_length = 0u32;
        unsafe {
            AdjustTokenPrivileges(
                token.0,
                false,
                Some(&enabled),
                std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
                Some(&mut previous),
                Some(&mut return_length),
            )
        }
        .map_err(|_| NativeFailure::new("secure_boot_variable", Some(native_last_error())))?;
        if unsafe { GetLastError() } == ERROR_NOT_ALL_ASSIGNED {
            return Err(NativeFailure::new("secure_boot_variable", Some(1300)));
        }
        Ok(Self { token, previous })
    }
}

impl Drop for SystemEnvironmentPrivilege {
    fn drop(&mut self) {
        let _ = unsafe {
            AdjustTokenPrivileges(
                self.token.0,
                false,
                Some(&self.previous),
                std::mem::size_of::<TOKEN_PRIVILEGES>() as u32,
                None,
                None,
            )
        };
    }
}

fn with_system_environment_privilege<G>(
    enable: impl FnOnce() -> Result<G, NativeFailure>,
    read: impl FnOnce() -> Result<u8, NativeFailure>,
) -> Result<u8, NativeFailure> {
    let _privilege = enable()?;
    read()
}

fn native_secure_boot_variable() -> Result<u8, NativeFailure> {
    let name = wide("SecureBoot");
    let guid = wide("{8BE4DF61-93CA-11d2-AA0D-00E098032B8C}");
    let mut value = 0u8;
    let read = unsafe {
        GetFirmwareEnvironmentVariableW(
            PCWSTR(name.as_ptr()),
            PCWSTR(guid.as_ptr()),
            Some((&mut value as *mut u8).cast()),
            1,
        )
    };
    if read == 1 {
        Ok(value)
    } else {
        let code = (read == 0).then(native_last_error);
        Err(NativeFailure::new("secure_boot_variable", code))
    }
}

fn native_secure_boot() -> Result<u8, NativeFailure> {
    with_system_environment_privilege(
        SystemEnvironmentPrivilege::enable,
        native_secure_boot_variable,
    )
}

fn secure_boot_section() -> Value {
    let firmware = native_firmware_kind();
    let boot = if matches!(firmware, Ok(FirmwareKind::Uefi)) {
        native_secure_boot()
    } else {
        Err(NativeFailure::new("secure_boot_variable", None))
    };
    secure_boot_section_from_sources(firmware, boot)
}

#[derive(Debug, Deserialize)]
struct ComputerSystemRecord {
    #[serde(rename = "PartOfDomain")]
    part_of_domain: Option<bool>,
    #[serde(rename = "Manufacturer")]
    manufacturer: Option<String>,
    #[serde(rename = "Model")]
    model: Option<String>,
    #[serde(rename = "TotalPhysicalMemory")]
    memory: Option<u64>,
}

fn modal_values(level: u32, fields: usize) -> Result<Vec<u32>, String> {
    let mut buffer = std::ptr::null_mut();
    let status = unsafe { NetUserModalsGet(PCWSTR::null(), level, &mut buffer) };
    if status != 0 {
        return Err("account policy is unavailable".to_string());
    }
    let values = if buffer.is_null() {
        Err("account policy is unavailable".to_string())
    } else {
        Ok(unsafe { std::slice::from_raw_parts(buffer.cast::<u32>(), fields).to_vec() })
    };
    unsafe { NetApiBufferFree(Some(buffer.cast())) };
    values
}

fn password_policy_section(connection: &WMIConnection) -> Value {
    let result = (|| {
        let domain = query::<ComputerSystemRecord>(connection, "SELECT PartOfDomain, Manufacturer, Model, TotalPhysicalMemory FROM Win32_ComputerSystem")?
            .into_iter().next().and_then(|row| row.part_of_domain).unwrap_or(false);
        let password = modal_values(0, 5)?;
        let lockout = modal_values(3, 3)?;
        let maximum_age = if password[1] == u32::MAX {
            -1
        } else {
            (password[1] / 86400) as i32
        };
        let lockout_duration = if lockout[0] == u32::MAX {
            -1
        } else {
            (lockout[0] / 60) as i32
        };
        Ok(partial(json!({
            "domain_joined":domain,
            "values":{
                "MinimumPasswordLength":password[0],
                "PasswordHistorySize":password[4],
                "MinimumPasswordAge":password[2] / 86400,
                "MaximumPasswordAge":maximum_age,
                "LockoutDuration":lockout_duration,
                "ResetLockoutCount":lockout[1] / 60,
                "LockoutBadCount":lockout[2],
            },
            "source":"NetUserModalsGet (local policy)",
            "missing":["ClearTextPassword"],
        })))
    })();
    result.unwrap_or_else(|_: String| unavailable())
}

fn smb_section() -> Value {
    let base = "SYSTEM\\CurrentControlSet\\Services";
    let server = format!("{}\\LanmanServer\\Parameters", base);
    let client = format!("{}\\LanmanWorkstation\\Parameters", base);
    let result = (|| {
        let smb1 = registry_dword(&server, "SMB1")?.unwrap_or(1) != 0;
        let server_sign =
            registry_dword(&server, "RequireSecuritySignature")?.map(|value| value != 0);
        let client_sign =
            registry_dword(&client, "RequireSecuritySignature")?.map(|value| value != 0);
        let guest = registry_dword(&client, "AllowInsecureGuestAuth")?.map(|value| value != 0);
        Ok(collected(json!({
            "smb1":smb1, "server_sign":server_sign, "client_sign":client_sign, "guest":guest,
            "source":"LanmanServer and LanmanWorkstation registry parameters",
        })))
    })();
    result.unwrap_or_else(|_: String| unavailable())
}

fn remote_desktop_section() -> Value {
    let key = "SYSTEM\\CurrentControlSet\\Control\\Terminal Server";
    let result = (|| {
        let enabled = registry_dword(key, "fDenyTSConnections")?.map(|value| value == 0);
        let nla = registry_dword(
            &format!("{}\\WinStations\\RDP-Tcp", key),
            "UserAuthentication",
        )?
        .map(|value| value == 1);
        Ok(collected(json!({"enabled":enabled, "nla":nla})))
    })();
    result.unwrap_or_else(|_: String| unavailable())
}

fn uac_section() -> Value {
    let key = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
    let result = (|| {
        let enabled = registry_dword(key, "EnableLUA")?.map(|value| value != 0);
        let secure_desktop = registry_dword(key, "PromptOnSecureDesktop")?.map(|value| value != 0);
        let prompt = registry_dword(key, "ConsentPromptBehaviorAdmin")?;
        Ok(collected(
            json!({"enabled":enabled, "secure_desktop":secure_desktop, "prompt":prompt}),
        ))
    })();
    result.unwrap_or_else(|_: String| unavailable())
}

#[derive(Debug, Deserialize)]
struct FirewallProfileRecord {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "Enabled")]
    enabled: Option<u16>,
    #[serde(rename = "DefaultInboundAction")]
    inbound: Option<u16>,
}

fn firewall_wmi_section() -> Result<Value, String> {
    let connection = COMLibrary::new()
        .map_err(|_| "COM is unavailable".to_string())
        .and_then(|com| {
            WMIConnection::with_namespace_path("ROOT\\StandardCimv2", com)
                .map_err(|_| "firewall WMI is unavailable".to_string())
        })?;
    let profiles = query::<FirewallProfileRecord>(&connection, "SELECT Name, Enabled, DefaultInboundAction FROM MSFT_NetFirewallProfile")?
        .into_iter().map(|row| {
            let inbound = match row.inbound {
                Some(0) => "Block",
                Some(1) => "Allow",
                _ => "Unknown",
            };
            json!({"name":row.name.unwrap_or_default(), "enabled":row.enabled.unwrap_or(0) != 0, "inbound":inbound})
        }).collect::<Vec<_>>();
    Ok(collected(json!({"profiles":profiles})))
}

fn legacy_firewall_section() -> Result<Value, String> {
    let _com = COMLibrary::new().map_err(|_| "COM is unavailable".to_string())?;
    let policy: INetFwPolicy2 = unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_ALL) }
        .map_err(|_| "firewall COM policy is unavailable".to_string())?;
    let mut profiles = Vec::new();
    for (name, profile) in [
        ("Domain", NET_FW_PROFILE2_DOMAIN),
        ("Private", NET_FW_PROFILE2_PRIVATE),
        ("Public", NET_FW_PROFILE2_PUBLIC),
    ] {
        let enabled = unsafe { policy.get_FirewallEnabled(profile) }
            .map_err(|_| "firewall COM profile is unavailable".to_string())?;
        let action = unsafe { policy.get_DefaultInboundAction(profile) }
            .map_err(|_| "firewall COM inbound action is unavailable".to_string())?;
        let inbound = match action {
            NET_FW_ACTION_BLOCK => "Block",
            NET_FW_ACTION_ALLOW => "Allow",
            _ => "Unknown",
        };
        profiles.push(json!({"name":name, "enabled":enabled.0 != 0, "inbound":inbound}));
    }
    Ok(collected(json!({"profiles":profiles})))
}

fn firewall_section_from_sources(
    wmi: Result<Value, String>,
    legacy: impl FnOnce() -> Result<Value, String>,
) -> Value {
    wmi.unwrap_or_else(|_| legacy().unwrap_or_else(|_| unavailable()))
}

fn firewall_section() -> Value {
    firewall_section_from_sources(firewall_wmi_section(), legacy_firewall_section)
}

#[derive(Debug, Deserialize)]
struct ServiceRecord {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "DisplayName")]
    display_name: Option<String>,
    #[serde(rename = "State")]
    state: Option<String>,
    #[serde(rename = "PathName")]
    path_name: Option<String>,
    #[serde(rename = "StartName")]
    start_name: Option<String>,
    #[serde(rename = "StartMode")]
    start_mode: Option<String>,
    #[serde(rename = "ProcessId")]
    process_id: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct DefenderStatusRecord {
    #[serde(rename = "AntivirusEnabled")]
    antivirus: Option<bool>,
    #[serde(rename = "RealTimeProtectionEnabled")]
    realtime: Option<bool>,
    #[serde(rename = "AntivirusSignatureVersion")]
    signatures: Option<String>,
    #[serde(rename = "AntivirusSignatureAge")]
    age: Option<u32>,
}

fn defender_section_from_sources(
    service: Result<Option<ServiceRecord>, String>,
    status: Result<Option<DefenderStatusRecord>, String>,
) -> Value {
    if let Ok(Some(status)) = status {
        return collected(json!({
            "antivirus":status.antivirus, "realtime":status.realtime,
            "signatures":status.signatures, "age":status.age,
        }));
    }
    match service.ok().flatten() {
        Some(service) => partial(json!({
            "installed":true, "service_state":service.state, "start_mode":service.start_mode,
            "source":"Win32_Service",
        })),
        None => unavailable(),
    }
}

fn defender_wmi_status() -> Result<Option<DefenderStatusRecord>, String> {
    let connection = COMLibrary::new()
        .map_err(|_| "COM is unavailable".to_string())
        .and_then(|com| {
            WMIConnection::with_namespace_path("ROOT\\Microsoft\\Windows\\Defender", com)
                .map_err(|_| "Defender WMI is unavailable".to_string())
        })?;
    query::<DefenderStatusRecord>(
        &connection,
        "SELECT AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureVersion, AntivirusSignatureAge FROM MSFT_MpComputerStatus",
    )
    .map(|mut rows| rows.pop())
}

fn defender_section(connection: &WMIConnection) -> Value {
    let status = defender_wmi_status();
    let service = query::<ServiceRecord>(connection, "SELECT Name, DisplayName, State, PathName, StartName, StartMode, ProcessId FROM Win32_Service WHERE Name='WinDefend'")
        .map(|mut rows| rows.pop());
    defender_section_from_sources(service, status)
}

#[derive(Debug, Deserialize)]
struct BiosRecord {
    #[serde(rename = "SMBIOSBIOSVersion")]
    version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProcessorRecord {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "NumberOfCores")]
    cores: Option<u32>,
    #[serde(rename = "NumberOfLogicalProcessors")]
    threads: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct DiskDriveRecord {
    #[serde(rename = "Model")]
    model: Option<String>,
    #[serde(rename = "Size")]
    size: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct NetworkAdapterRecord {
    #[serde(rename = "Description")]
    description: Option<String>,
    #[serde(rename = "IPAddress")]
    addresses: Option<Vec<String>>,
    #[serde(rename = "DHCPEnabled")]
    dhcp: Option<bool>,
}

fn hardware_section(connection: &WMIConnection) -> Value {
    let result = (|| {
        let system = query::<ComputerSystemRecord>(connection, "SELECT PartOfDomain, Manufacturer, Model, TotalPhysicalMemory FROM Win32_ComputerSystem")?
            .into_iter().next().ok_or_else(|| "computer system is unavailable".to_string())?;
        let bios = query::<BiosRecord>(connection, "SELECT SMBIOSBIOSVersion FROM Win32_BIOS")?
            .into_iter()
            .next()
            .and_then(|row| row.version);
        let processors = query::<ProcessorRecord>(
            connection,
            "SELECT Name, NumberOfCores, NumberOfLogicalProcessors FROM Win32_Processor",
        )?;
        let disks =
            query::<DiskDriveRecord>(connection, "SELECT Model, Size FROM Win32_DiskDrive")?;
        let interfaces = query::<NetworkAdapterRecord>(connection, "SELECT Description, IPAddress, DHCPEnabled FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=True")?;
        Ok(hardware_from_records(system, bios, processors, disks, interfaces))
    })();
    result.unwrap_or_else(|_: String| unavailable())
}

fn hardware_from_records(
    system: ComputerSystemRecord,
    bios: Option<String>,
    processors: Vec<ProcessorRecord>,
    disks: Vec<DiskDriveRecord>,
    interfaces: Vec<NetworkAdapterRecord>,
) -> Value {
    // Check optional fields before the compatibility form maps a missing address list to [].
    let complete = system.memory.is_some_and(|bytes| bytes > 0)
        && !processors.is_empty()
        && disks.iter().all(|disk| disk.size.is_some_and(|bytes| bytes > 0))
        && interfaces
            .iter()
            .all(|nic| nic.dhcp.is_some() && nic.addresses.is_some());
    let processors = processors
        .into_iter()
        .map(|row| json!({"name":row.name, "cores":row.cores, "threads":row.threads}))
        .collect::<Vec<_>>();
    let disks = disks
        .into_iter()
        .map(|row| json!({"model":row.model, "size":row.size}))
        .collect::<Vec<_>>();
    let interfaces = interfaces
        .into_iter()
        .map(|row| {
            json!({
                "description":row.description,
                "addresses":row.addresses.unwrap_or_default(),
                "dhcp":row.dhcp,
            })
        })
        .collect::<Vec<_>>();
    let value = json!({
        "manufacturer":system.manufacturer, "model":system.model, "memory":system.memory,
        "bios":bios, "processors":processors, "disks":disks, "interfaces":interfaces,
    });
    if complete {
        collected(value)
    } else {
        partial(value)
    }
}

#[derive(Debug, Deserialize)]
struct ProcessRecord {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "ProcessId")]
    pid: Option<u32>,
    #[serde(rename = "ParentProcessId")]
    parent: Option<u32>,
    #[serde(rename = "ExecutablePath")]
    path: Option<String>,
}

fn binary_path(command: &str) -> String {
    crate::inventory::service_binary_path(command).unwrap_or_default()
}

fn service_entries(rows: &[ServiceRecord]) -> Value {
    let entries = rows.iter().map(|service| {
        let command = service.path_name.clone().unwrap_or_default();
        let path = binary_path(&command);
        json!({
            "name":service.name, "display":service.display_name, "state":service.state,
            "startup":service.start_mode, "identity":service.start_name, "binary":path,
            "unquoted_path":!path.is_empty() && path.contains(' ') && !command.trim_start().starts_with('"'),
        })
    }).collect::<Vec<_>>();
    json!({"entries":entries})
}

fn process_section(rows: Vec<ProcessRecord>, services: &BTreeMap<u32, Vec<String>>) -> Value {
    let total = rows.len();
    let entries = rows
        .into_iter()
        .take(4096)
        .enumerate()
        .map(|(item_index, process)| {
            let pid = process.pid;
            let path = process.path.unwrap_or_default();
            let path_status = if !path.trim().is_empty() {
                "collected"
            } else if matches!(pid, Some(0 | 4)) {
                "not_applicable"
            } else {
                "unavailable"
            };
            let evidence = if path_status != "collected" {
                None
            } else {
                crate::inventory::diagnostic::stage("process.evidence", Some(item_index), || {
                    crate::file_walk::read_file_evidence(Path::new(&path))
                })
                .ok()
                .flatten()
            };
            json!({
                "pid":pid, "parent":process.parent, "name":process.name,
                "path":path, "path_status":path_status,
                "vendor":evidence.as_ref().map(|row| row.vendor.clone()),
                "product":evidence.as_ref().map(|row| row.name.clone()),
                "version":evidence.as_ref().map(|row| row.version.clone()),
                "file_version":evidence.as_ref().map(|row| row.file_version.as_ref().unwrap_or(&row.version)),
                "services":pid.and_then(|id| services.get(&id)).cloned().unwrap_or_default(),
            })
        })
        .collect::<Vec<_>>();
    finish_process_section(total, entries)
}

fn finish_process_section(total: usize, mut entries: Vec<Value>) -> Value {
    entries.sort_by_key(|row| row["pid"].as_u64().unwrap_or(0));
    let incomplete = total != entries.len()
        || entries
            .iter()
            .any(|row| row["pid"].as_u64().is_none() || row["path_status"] == "unavailable");
    let value = json!({"total":total, "entries":entries});
    if incomplete {
        partial(value)
    } else {
        collected(value)
    }
}

fn ipv4(address: u32) -> String {
    Ipv4Addr::from(address.to_be()).to_string()
}

fn ipv6(address: [u8; 16], scope: u32) -> String {
    let address = Ipv6Addr::from(address).to_string();
    if scope == 0 {
        address
    } else {
        format!("{}%{}", address, scope)
    }
}

fn port_number(port: u32) -> u16 {
    u16::from_be(port as u16)
}

fn endpoint(
    protocol: &str,
    ip: String,
    port: u16,
    pid: u32,
    processes: &BTreeMap<u32, String>,
    services: &BTreeMap<u32, Vec<String>>,
) -> Value {
    json!({
        "protocol":protocol, "ip":ip, "port":port, "pid":pid,
        "process":processes.get(&pid).cloned(), "services":services.get(&pid).cloned().unwrap_or_default(),
    })
}

fn tcp_entries(
    processes: &BTreeMap<u32, String>,
    services: &BTreeMap<u32, Vec<String>>,
) -> Result<Value, String> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_LISTENER,
    };
    let mut entries = Vec::new();
    for (family, ipv6_family) in [(2u32, false), (23u32, true)] {
        let mut size = 0u32;
        unsafe {
            GetExtendedTcpTable(
                None,
                &mut size,
                false,
                family,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if size == 0 || size > 64 * 1024 * 1024 {
            return Err("TCP table is unavailable".to_string());
        }
        let mut buffer = vec![0u8; size as usize];
        let status = unsafe {
            GetExtendedTcpTable(
                Some(buffer.as_mut_ptr().cast()),
                &mut size,
                false,
                family,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if status != 0 {
            return Err("TCP table is unavailable".to_string());
        }
        if ipv6_family {
            let table = unsafe { &*buffer.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>() };
            let rows = unsafe {
                std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
            };
            for row in rows {
                if row.dwState == 2 {
                    entries.push(endpoint(
                        "TCP",
                        ipv6(row.ucLocalAddr, row.dwLocalScopeId),
                        port_number(row.dwLocalPort),
                        row.dwOwningPid,
                        processes,
                        services,
                    ));
                }
            }
        } else {
            let table = unsafe { &*buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>() };
            let rows = unsafe {
                std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
            };
            for row in rows {
                if row.dwState == 2 {
                    entries.push(endpoint(
                        "TCP",
                        ipv4(row.dwLocalAddr),
                        port_number(row.dwLocalPort),
                        row.dwOwningPid,
                        processes,
                        services,
                    ));
                }
            }
        }
    }
    entries.sort_by(|left, right| {
        left["port"]
            .as_u64()
            .cmp(&right["port"].as_u64())
            .then_with(|| left["ip"].as_str().cmp(&right["ip"].as_str()))
    });
    Ok(json!({"entries":entries}))
}

fn udp_entries(
    processes: &BTreeMap<u32, String>,
    services: &BTreeMap<u32, Vec<String>>,
) -> Result<Value, String> {
    use windows::Win32::NetworkManagement::IpHelper::{GetExtendedUdpTable, UDP_TABLE_OWNER_PID};
    use windows::Win32::NetworkManagement::IpHelper::{
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    };
    let mut entries = Vec::new();
    for (family, ipv6_family) in [(2u32, false), (23u32, true)] {
        let mut size = 0u32;
        unsafe { GetExtendedUdpTable(None, &mut size, false, family, UDP_TABLE_OWNER_PID, 0) };
        if size == 0 || size > 64 * 1024 * 1024 {
            return Err("UDP table is unavailable".to_string());
        }
        let mut buffer = vec![0u8; size as usize];
        let status = unsafe {
            GetExtendedUdpTable(
                Some(buffer.as_mut_ptr().cast()),
                &mut size,
                false,
                family,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if status != 0 {
            return Err("UDP table is unavailable".to_string());
        }
        if ipv6_family {
            let table = unsafe { &*buffer.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>() };
            let rows = unsafe {
                std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
            };
            for row in rows {
                entries.push(endpoint(
                    "UDP",
                    ipv6(row.ucLocalAddr, row.dwLocalScopeId),
                    port_number(row.dwLocalPort),
                    row.dwOwningPid,
                    processes,
                    services,
                ));
            }
        } else {
            let table = unsafe { &*buffer.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>() };
            let rows = unsafe {
                std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize)
            };
            for row in rows {
                entries.push(endpoint(
                    "UDP",
                    ipv4(row.dwLocalAddr),
                    port_number(row.dwLocalPort),
                    row.dwOwningPid,
                    processes,
                    services,
                ));
            }
        }
    }
    entries.sort_by(|left, right| {
        left["port"]
            .as_u64()
            .cmp(&right["port"].as_u64())
            .then_with(|| left["ip"].as_str().cmp(&right["ip"].as_str()))
    });
    Ok(json!({"entries":entries}))
}

#[derive(Debug, Deserialize)]
struct EncryptionVolumeRecord {
    #[serde(rename = "DriveLetter")]
    drive: Option<String>,
    #[serde(rename = "ProtectionStatus")]
    protection: Option<u32>,
}

fn disk_protection_section() -> Value {
    let result = (|| {
        let connection = COMLibrary::new()
            .map_err(|_| "COM is unavailable".to_string())
            .and_then(|com| {
                WMIConnection::with_namespace_path(
                    "root\\CIMV2\\Security\\MicrosoftVolumeEncryption",
                    com,
                )
                .map_err(|_| "BitLocker WMI is unavailable".to_string())
            })?;
        let volumes = query::<EncryptionVolumeRecord>(
            &connection,
            "SELECT DriveLetter, ProtectionStatus FROM Win32_EncryptableVolume",
        )?
        .into_iter()
        .map(|row| {
            let protection = match row.protection {
                Some(0) => "Off",
                Some(1) => "On",
                _ => "Unknown",
            };
            json!({"volume":row.drive, "protection":protection, "state":"Unknown"})
        })
        .collect::<Vec<_>>();
        let errors = volumes
            .iter()
            .filter(|row| row["protection"] == "Unknown")
            .count();
        Ok(if errors == 0 {
            collected(json!({"volumes":volumes, "errors":0}))
        } else {
            partial(json!({"volumes":volumes, "errors":errors}))
        })
    })();
    result.unwrap_or_else(|_: String| unavailable())
}

#[derive(Debug, Deserialize)]
struct UserAccountRecord {
    #[serde(rename = "SID")]
    sid: Option<String>,
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "Description")]
    description: Option<String>,
    #[serde(rename = "Disabled")]
    disabled: Option<bool>,
    #[serde(rename = "Lockout")]
    locked: Option<bool>,
    #[serde(rename = "PasswordRequired")]
    password_required: Option<bool>,
    #[serde(rename = "PasswordChangeable")]
    password_changeable: Option<bool>,
    #[serde(rename = "PasswordExpires")]
    password_expires: Option<bool>,
    #[serde(rename = "AccountType")]
    account_type: Option<u32>,
    #[serde(rename = "Status")]
    status: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UserProfileRecord {
    #[serde(rename = "SID")]
    sid: Option<String>,
    #[serde(rename = "Special")]
    special: Option<bool>,
    #[serde(rename = "Loaded")]
    loaded: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct GroupRecord {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "SID")]
    sid: Option<String>,
    #[serde(rename = "Description")]
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GroupUserRecord {
    #[serde(rename = "PartComponent")]
    member: Option<String>,
}

fn association_sid(value: Option<&str>) -> Option<String> {
    let value = value?;
    let start = value.find("SID=\"")? + 5;
    let end = value[start..].find('"')? + start;
    Some(value[start..end].to_string())
}

fn builtin_rid(sid: &str) -> Option<u32> {
    let suffix = sid.rsplit('-').next()?;
    match suffix {
        "500" | "501" | "503" | "504" => suffix.parse().ok(),
        _ => None,
    }
}

#[derive(Clone, Debug, Default)]
struct NativeUserDetails {
    full_name: Option<String>,
    password_last_set: Option<i64>,
    password_expires: Option<i64>,
    account_expires: Option<i64>,
    last_logon: Option<i64>,
}

fn optional_wide_text(value: PWSTR) -> Result<Option<String>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let mut length = 0usize;
    while length < 32768 {
        if unsafe { *value.0.add(length) } == 0 {
            let units = unsafe { std::slice::from_raw_parts(value.0, length) };
            return String::from_utf16(units)
                .map(Some)
                .map_err(|_| "invalid local account text".to_string());
        }
        length += 1;
    }
    Err("local account text exceeds the limit".to_string())
}

fn native_user_details(
    name: &str,
    now: i64,
    maximum_password_age: u32,
) -> Result<NativeUserDetails, String> {
    let name = wide(name);
    let mut buffer = std::ptr::null_mut();
    let status = unsafe { NetUserGetInfo(PCWSTR::null(), PCWSTR(name.as_ptr()), 2, &mut buffer) };
    if status != 0 || buffer.is_null() {
        return Err("local account details are unavailable".to_string());
    }
    let result = (|| {
        let info = unsafe { &*buffer.cast::<USER_INFO_2>() };
        let password_last_set = now.saturating_sub(info.usri2_password_age as i64);
        let password_expires = if (info.usri2_flags.0 & UF_DONT_EXPIRE_PASSWD.0) != 0
            || maximum_password_age == u32::MAX
        {
            None
        } else {
            Some(password_last_set.saturating_add(maximum_password_age as i64))
        };
        Ok(NativeUserDetails {
            full_name: optional_wide_text(info.usri2_full_name)?,
            password_last_set: Some(password_last_set),
            password_expires,
            account_expires: (info.usri2_acct_expires != u32::MAX)
                .then_some(info.usri2_acct_expires as i64),
            last_logon: (info.usri2_last_logon != 0).then_some(info.usri2_last_logon as i64),
        })
    })();
    unsafe { NetApiBufferFree(Some(buffer.cast())) };
    result
}

fn timestamp_value(value: Option<i64>) -> Value {
    value
        .and_then(|value| chrono::DateTime::from_timestamp(value, 0))
        .map(|value| json!(value.to_rfc3339()))
        .unwrap_or(Value::Null)
}

struct LsaPolicy(LSA_HANDLE);

impl Drop for LsaPolicy {
    fn drop(&mut self) {
        unsafe { let _ = LsaClose(self.0); }
    }
}

fn native_rights_for_sid(policy: LSA_HANDLE, sid: &str) -> Result<Vec<String>, String> {
    let sid_text = wide(sid);
    let mut sid = PSID::default();
    unsafe { ConvertStringSidToSidW(PCWSTR(sid_text.as_ptr()), &mut sid) }
        .map_err(|_| "invalid local account SID".to_string())?;
    let mut rights = std::ptr::null_mut();
    let mut count = 0u32;
    let status = unsafe { LsaEnumerateAccountRights(policy, sid, &mut rights, &mut count) };
    let result = (|| {
        if status == STATUS_OBJECT_NAME_NOT_FOUND {
            return Ok(Vec::new());
        }
        if status.0 < 0 || count > 4096 || (count > 0 && rights.is_null()) {
            return Err("local account rights are unavailable".to_string());
        }
        let rows = if count == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(rights, count as usize) }
        };
        let mut values = Vec::new();
        for row in rows {
            if row.Length == 0 || row.Length % 2 != 0 || row.Buffer.is_null() {
                return Err("invalid local account right".to_string());
            }
            let units = unsafe {
                std::slice::from_raw_parts(row.Buffer.0, row.Length as usize / 2)
            };
            values.push(
                String::from_utf16(units)
                    .map_err(|_| "invalid local account right".to_string())?,
            );
        }
        Ok(values)
    })();
    unsafe {
        let _ = LsaFreeMemory(Some(rights.cast()));
        LocalFree(HLOCAL(sid.0));
    }
    result
}

fn native_account_rights(
    identifiers: &BTreeSet<String>,
) -> (BTreeMap<String, BTreeSet<String>>, bool) {
    let attributes = LSA_OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<LSA_OBJECT_ATTRIBUTES>() as u32,
        ..Default::default()
    };
    let mut handle = LSA_HANDLE::default();
    let status = unsafe {
        LsaOpenPolicy(
            None,
            &attributes,
            POLICY_VIEW_LOCAL_INFORMATION as u32,
            &mut handle,
        )
    };
    if status.0 < 0 {
        return (BTreeMap::new(), false);
    }
    let policy = LsaPolicy(handle);
    let mut assigned = BTreeMap::new();
    let mut complete = true;
    for identifier in identifiers {
        match native_rights_for_sid(policy.0, identifier) {
            Ok(rights) => {
                assigned.insert(identifier.clone(), rights.into_iter().collect());
            }
            Err(_) => complete = false,
        }
    }
    (assigned, complete)
}

fn local_accounts_section(connection: &WMIConnection) -> Value {
    let result = (|| {
        let accounts = query::<UserAccountRecord>(
            connection,
            "SELECT SID, Name, Description, Disabled, Lockout, PasswordRequired, PasswordChangeable, PasswordExpires, AccountType, Status FROM Win32_UserAccount WHERE LocalAccount=True",
        )?;
        let profiles = query::<UserProfileRecord>(
            connection,
            "SELECT SID, Special, Loaded FROM Win32_UserProfile",
        )?
        .into_iter()
        .filter(|row| !row.special.unwrap_or(false))
        .filter_map(|row| row.sid.clone().map(|sid| (sid, row)))
        .collect::<BTreeMap<_, _>>();
        let groups =
            query::<GroupRecord>(connection, "SELECT Name, SID, Description FROM Win32_Group")?;
        let mut group_members = BTreeMap::<String, BTreeSet<String>>::new();
        for group in &groups {
            let Some(sid) = group.sid.as_deref() else {
                continue;
            };
            let escaped = sid.replace('\\', "\\\\").replace('"', "\\\"");
            let statement = format!(
                "SELECT PartComponent FROM Win32_GroupUser WHERE GroupComponent=\"Win32_Group.SID=\\\"{}\\\"\"",
                escaped
            );
            let members = query::<GroupUserRecord>(connection, &statement)?;
            for member in members {
                if let Some(member_sid) = association_sid(member.member.as_deref()) {
                    group_members
                        .entry(member_sid)
                        .or_default()
                        .insert(sid.to_string());
                }
            }
        }
        let group_values = groups
            .iter()
            .map(|group| {
                let sid = group.sid.clone().unwrap_or_default();
                let members = group_members
                    .values()
                    .filter(|members| members.contains(&sid))
                    .count();
                json!({
                    "name":group.name, "sid":sid, "description":group.description,
                    "status":"collected", "members":members,
                })
            })
            .collect::<Vec<_>>();
        let admin_collected = groups
            .iter()
            .any(|group| group.sid.as_deref() == Some("S-1-5-32-544"));
        let identifiers = accounts
            .iter()
            .filter_map(|account| account.sid.clone())
            .chain(groups.iter().filter_map(|group| group.sid.clone()))
            .collect::<BTreeSet<_>>();
        let (assigned, rights_complete) = native_account_rights(&identifiers);
        let maximum_age = modal_values(0, 5).ok().map(|values| values[1]);
        let now = chrono::Utc::now().timestamp();
        let mut details_complete = maximum_age.is_some();
        let account_values = accounts.into_iter().map(|account| {
            let sid = account.sid.unwrap_or_default();
            let scopes = group_members.get(&sid).cloned().unwrap_or_default();
            let profile = profiles.get(&sid);
            let details = account.name.as_deref().zip(maximum_age).and_then(|(name, age)| {
                native_user_details(name, now, age).ok()
            });
            if details.is_none() {
                details_complete = false;
            }
            let details = details.unwrap_or_default();
            let direct_rights = assigned.get(&sid).cloned().unwrap_or_default();
            let group_rights = scopes
                .iter()
                .filter_map(|scope| assigned.get(scope))
                .flat_map(|rights| rights.iter().cloned())
                .collect::<BTreeSet<_>>();
            let member_groups = scopes.iter().map(|scope| {
                let group = groups.iter().find(|group| group.sid.as_deref() == Some(scope.as_str()));
                json!({"name":group.and_then(|row| row.name.clone()), "sid":scope})
            }).collect::<Vec<_>>();
            json!({
                "sid":sid, "name":account.name, "full_name":details.full_name, "description":account.description,
                "source":"Local", "enabled":account.disabled.map(|value| !value), "locked":account.locked,
                "password_required":account.password_required, "password_changeable":account.password_changeable,
                "password_expires_flag":account.password_expires,
                "password_last_set":timestamp_value(details.password_last_set),
                "password_expires":timestamp_value(details.password_expires),
                "account_expires":timestamp_value(details.account_expires),
                "last_logon":timestamp_value(details.last_logon),
                "has_profile":profile.is_some(), "profile_loaded":profile.and_then(|row| row.loaded),
                "account_type":account.account_type, "status":account.status, "builtin_rid":builtin_rid(&sid),
                "member_groups":member_groups,
                "admin_group":if admin_collected { Some(scopes.contains("S-1-5-32-544")) } else { None },
                "direct_rights":direct_rights, "group_rights":group_rights,
            })
        }).collect::<Vec<_>>();
        let mut missing = Vec::new();
        if !details_complete {
            missing.push("Get-LocalUser");
        }
        if !rights_complete {
            missing.push("Назначения прав пользователя");
        }
        let complete = missing.is_empty();
        let value = json!({
            "accounts":account_values, "groups":group_values, "missing":missing,
        });
        Ok(if complete {
            collected(value)
        } else {
            partial(value)
        })
    })();
    result.unwrap_or_else(|_: String| unavailable())
}

fn sha256_file(path: &Path) -> Result<String, String> {
    crate::inventory::sha256_file(path)
}

fn system_files_section() -> Value {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    system_files_in(root)
}

fn system_files_in(root: String) -> Value {
    let folders = [
        root.clone(),
        format!("{}\\System32", root),
        format!("{}\\SysWOW64", root),
        format!("{}\\System32\\drivers", root),
        format!("{}\\System32\\wbem", root),
        format!("{}\\System32\\OpenSSH", root),
        format!("{}\\System32\\WindowsPowerShell\\v1.0", root),
        format!("{}\\Temp", root),
    ];
    let folder_values = folders.into_iter().map(|folder| {
        let path = Path::new(&folder);
        let mut files = 0usize;
        let mut binaries = 0usize;
        match std::fs::read_dir(path) {
            Ok(entries) => {
                let mut enumeration = "collected";
                for entry in entries {
                    let Ok(entry) = entry else { enumeration = "partial"; continue };
                    let Ok(kind) = entry.file_type() else { enumeration = "partial"; continue };
                    if !kind.is_file() { continue; }
                    files += 1;
                    if matches!(entry.path().extension().and_then(|value| value.to_str()).map(|value| value.to_ascii_lowercase()).as_deref(), Some("exe" | "dll" | "sys")) {
                        binaries += 1;
                    }
                }
                // Directory counts do not prove that ACLs were read.
                json!({"path":folder, "status":"unavailable", "enumeration":enumeration,
                       "files":files, "binaries":binaries})
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                json!({"path":folder, "status":"absent", "enumeration":"absent"})
            }
            Err(_) => json!({"path":folder, "status":"unavailable", "enumeration":"unavailable"}),
        }
    }).collect::<Vec<_>>();
    let tracked = [
        "System32\\ntoskrnl.exe",
        "System32\\ntdll.dll",
        "System32\\lsasrv.dll",
        "System32\\services.exe",
        "System32\\netapi32.dll",
        "System32\\drivers\\mrxsmb.sys",
        "System32\\spoolsv.exe",
        "System32\\searchindexer.exe",
        "System32\\drivers\\srv2.sys",
        "System32\\drivers\\tcpip.sys",
        "System32\\OpenSSH\\ssh-agent.exe",
        "System32\\OpenSSH\\sshd.exe",
        "System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "SysWOW64\\ntdll.dll",
        "Microsoft.NET\\Framework64\\v4.0.30319\\System.Data.dll",
        "Microsoft.NET\\Framework\\v4.0.30319\\System.Data.dll",
    ];
    let mut absent = Vec::new();
    let mut unreadable = Vec::new();
    let file_values = tracked
        .into_iter()
        .enumerate()
        .filter_map(|(item_index, relative)| {
            let full = Path::new(&root).join(relative);
            let (metadata, evidence) =
                crate::inventory::diagnostic::stage("system_files.file", Some(item_index), || {
                    let metadata = match std::fs::metadata(&full) {
                        Ok(metadata) if metadata.is_file() => metadata,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            absent.push(relative);
                            return None;
                        }
                        _ => {
                            unreadable.push(relative);
                            return None;
                        }
                    };
                    let evidence = crate::file_walk::read_file_evidence(&full).ok().flatten();
                    Some((metadata, evidence))
                })?;
            let modified = metadata
                .modified()
                .ok()
                .map(chrono::DateTime::<chrono::Utc>::from)
                .map(|value| value.to_rfc3339());
            let sha256 = crate::inventory::diagnostic::stage(
                "system_files.sha256",
                Some(item_index),
                || sha256_file(&full).ok(),
            );
            Some(json!({
                "path":full.to_string_lossy(), "relative_path":relative,
                "name":full.file_name().map(|name| name.to_string_lossy()), "size":metadata.len(),
                "version":evidence.as_ref().map(|row| row.version.clone()),
                "vendor":evidence.as_ref().map(|row| row.vendor.clone()),
                "modified":modified, "sha256":sha256, "signature":"Unknown",
            }))
        })
        .collect::<Vec<_>>();
    // Missing files must not masquerade as observed files for consumers of
    // this list. Keep the request and the reasons separately for reconciliation.
    let incomplete = !unreadable.is_empty()
        || folder_values.iter().any(|row| {
            !matches!(row["enumeration"].as_str(), Some("absent" | "collected"))
        })
        || file_values.iter().any(|row| row["sha256"].is_null());
    let value = json!({"folders":folder_values, "files":file_values,
        "expected":tracked, "absent":absent, "unavailable":unreadable});
    if incomplete {
        partial(value)
    } else {
        collected(value)
    }
}

pub fn collect() -> Value {
    let connection = crate::inventory::diagnostic::stage("audit.wmi_connect", None, || {
        COMLibrary::new().and_then(WMIConnection::new).ok()
    });
    let mut sections = Map::new();
    sections.insert(
        "build".to_string(),
        crate::inventory::diagnostic::stage("audit.build", None, || {
            connection
                .as_ref()
                .map(build_section)
                .unwrap_or_else(unavailable)
        }),
    );
    sections.insert(
        "servicing".to_string(),
        crate::inventory::diagnostic::stage("audit.servicing", None, || {
            connection
                .as_ref()
                .map(servicing_section)
                .unwrap_or_else(|| unavailable_native(&NativeFailure::new("esu_query", None)))
        }),
    );
    sections.insert(
        "password_policy".to_string(),
        crate::inventory::diagnostic::stage("audit.password_policy", None, || {
            connection
                .as_ref()
                .map(password_policy_section)
                .unwrap_or_else(unavailable)
        }),
    );
    sections.insert(
        "firewall".to_string(),
        crate::inventory::diagnostic::stage("audit.firewall", None, firewall_section),
    );
    sections.insert(
        "smb".to_string(),
        crate::inventory::diagnostic::stage("audit.smb", None, smb_section),
    );
    sections.insert(
        "defender".to_string(),
        crate::inventory::diagnostic::stage("audit.defender", None, || {
            connection
                .as_ref()
                .map(defender_section)
                .unwrap_or_else(unavailable)
        }),
    );
    sections.insert(
        "remote_desktop".to_string(),
        crate::inventory::diagnostic::stage("audit.remote_desktop", None, remote_desktop_section),
    );
    sections.insert(
        "secure_boot".to_string(),
        crate::inventory::diagnostic::stage("audit.secure_boot", None, secure_boot_section),
    );
    sections.insert(
        "disk_protection".to_string(),
        crate::inventory::diagnostic::stage("audit.disk_protection", None, disk_protection_section),
    );
    sections.insert(
        "uac".to_string(),
        crate::inventory::diagnostic::stage("audit.uac", None, uac_section),
    );
    sections.insert(
        "hardware".to_string(),
        crate::inventory::diagnostic::stage("audit.hardware", None, || {
            connection
                .as_ref()
                .map(hardware_section)
                .unwrap_or_else(unavailable)
        }),
    );

    let service_rows = crate::inventory::diagnostic::stage("audit.services", None, || {
        connection.as_ref().and_then(|connection| {
            query::<ServiceRecord>(connection,
                "SELECT Name, DisplayName, State, PathName, StartName, StartMode, ProcessId FROM Win32_Service").ok()
        })
    });
    sections.insert(
        "services".to_string(),
        service_rows
            .as_ref()
            .map(|rows| collected(service_entries(rows)))
            .unwrap_or_else(unavailable),
    );
    let process_rows = crate::inventory::diagnostic::stage("audit.processes", None, || {
        connection.as_ref().and_then(|connection| {
            query::<ProcessRecord>(
                connection,
                "SELECT Name, ProcessId, ParentProcessId, ExecutablePath FROM Win32_Process",
            )
            .ok()
        })
    });
    let process_names = process_rows
        .as_ref()
        .map(|rows| {
            rows.iter()
                .filter_map(|row| {
                    row.pid
                        .map(|pid| (pid, row.name.clone().unwrap_or_default()))
                })
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    let service_processes = service_rows
        .as_ref()
        .map(|rows| {
            let mut result = BTreeMap::<u32, Vec<String>>::new();
            for row in rows {
                if let (Some(pid), Some(name)) = (row.process_id, row.name.as_deref()) {
                    if pid > 0 {
                        result.entry(pid).or_default().push(name.to_string());
                    }
                }
            }
            result
        })
        .unwrap_or_default();
    sections.insert(
        "tcp".to_string(),
        crate::inventory::diagnostic::stage("audit.tcp", None, || {
            tcp_entries(&process_names, &service_processes)
                .map(collected)
                .unwrap_or_else(|_| unavailable())
        }),
    );
    sections.insert(
        "udp".to_string(),
        crate::inventory::diagnostic::stage("audit.udp", None, || {
            udp_entries(&process_names, &service_processes)
                .map(collected)
                .unwrap_or_else(|_| unavailable())
        }),
    );
    sections.insert(
        "processes".to_string(),
        process_rows
            .map(|rows| process_section(rows, &service_processes))
            .unwrap_or_else(unavailable),
    );
    sections.insert(
        "system_files".to_string(),
        crate::inventory::diagnostic::stage("audit.system_files", None, system_files_section),
    );
    sections.insert(
        "local_accounts".to_string(),
        crate::inventory::diagnostic::stage("audit.local_accounts", None, || {
            connection
                .as_ref()
                .map(local_accounts_section)
                .unwrap_or_else(unavailable)
        }),
    );
    Value::Object(sections)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn system_file_sample_has_one_envelope_and_reconciles_all_requests() {
        let temp = std::env::temp_dir().join(format!(
            "auditledger-sample-{}-{}",
            std::process::id(), chrono::Utc::now().timestamp_micros()
        ));
        std::fs::create_dir(&temp).unwrap();
        let system = temp.join("System32");
        std::fs::create_dir(&system).unwrap();
        let file = system.join("ntdll.dll");
        std::fs::write(&file, b"fixture").unwrap();
        let directory = system.join("ntoskrnl.exe");
        std::fs::create_dir(&directory).unwrap();
        let sample = system_files_in(temp.to_string_lossy().to_string());
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_dir(&directory).unwrap();
        std::fs::remove_dir(&system).unwrap();
        std::fs::remove_dir(&temp).unwrap();
        assert_eq!(sample["status"], "partial");
        let value = &sample["value"];
        assert!(value.get("value").is_none());
        assert_eq!(value["folders"].as_array().unwrap().len(), 8);
        assert_eq!(value["folders"][1]["enumeration"], "collected");
        assert_eq!(value["folders"][1]["binaries"], 1);
        assert_eq!(value["files"].as_array().unwrap().len(), 1);
        assert_eq!(value["files"][0]["relative_path"], r"System32\ntdll.dll");
        assert_eq!(value["unavailable"], json!([r"System32\ntoskrnl.exe"]));
        assert_eq!(value["expected"].as_array().unwrap().len(), 16);
        assert_eq!(value["absent"].as_array().unwrap().len(), 14);
    }

    #[test]
    fn hardware_sample_preserves_fields_without_overstating_partial_measurements() {
        let sample = |memory, cpu_count, size, dhcp, addresses| {
            hardware_from_records(
                ComputerSystemRecord {
                    part_of_domain: None,
                    manufacturer: Some("Example".into()),
                    model: None,
                    memory,
                },
                Some("1.0".into()),
                (0..cpu_count)
                    .map(|_| ProcessorRecord {
                        name: Some("CPU".into()),
                        cores: None,
                        threads: None,
                    })
                    .collect(),
                vec![
                    DiskDriveRecord { model: None, size: Some(100) },
                    DiskDriveRecord { model: Some("Disk".into()), size },
                ],
                vec![NetworkAdapterRecord {
                    description: Some("Adapter".into()),
                    addresses,
                    dhcp,
                }],
            )
        };
        let ips = || Some(vec!["192.0.2.1".into(), "2001:db8::1".into()]);
        let all = sample(Some(1024), 1, Some(u64::MAX), Some(false), ips());
        assert_eq!(all["status"], "collected");
        assert_eq!(all["value"]["disks"][1]["size"], u64::MAX);
        assert_eq!(all["value"]["interfaces"][0]["dhcp"], false);
        assert_eq!(all["value"]["interfaces"][0]["addresses"], json!(ips()));
        let empty = sample(Some(1024), 1, Some(512), Some(true), Some(vec![]));
        assert_eq!(empty["status"], "collected");
        let absent = sample(Some(1024), 1, None, None, None);
        assert_eq!(absent["status"], "partial");
        assert_eq!(absent["value"]["disks"][1].get("size"), Some(&Value::Null));
        let nic = &absent["value"]["interfaces"][0];
        assert_eq!(nic.get("dhcp"), Some(&Value::Null));
        assert_eq!(nic["addresses"], json!([]));
        for row in [
            sample(None, 1, Some(512), Some(false), ips()),
            sample(Some(0), 1, Some(512), Some(false), ips()),
            sample(Some(1024), 0, Some(512), Some(false), ips()),
            sample(Some(1024), 1, None, Some(false), ips()),
            sample(Some(1024), 1, Some(0), Some(false), ips()),
            sample(Some(1024), 1, Some(512), None, ips()),
            sample(Some(1024), 1, Some(512), Some(false), None),
        ] {
            assert_eq!(row["status"], "partial");
            assert_eq!(row["value"]["disks"][0]["size"], 100);
            assert_eq!(row["value"]["disks"][1]["model"], "Disk");
            assert_eq!(row["value"]["manufacturer"], "Example");
            assert_eq!(row["value"]["bios"], "1.0");
        }
    }

    #[test]
    fn process_sample_distinguishes_missing_parent_from_zero() {
        let row = |pid, parent| ProcessRecord { pid: Some(pid), parent, path: None, name: None };
        let report = process_section(vec![row(4, Some(0)), row(0, None)], &BTreeMap::new());
        assert_eq!(report["status"], "collected");
        let entries = &report["value"]["entries"];
        assert_eq!(entries[0]["pid"], 0);
        assert_eq!(entries[0].get("parent"), Some(&Value::Null));
        assert_eq!(entries[1]["pid"], 4);
        assert_eq!(entries[1]["parent"], 0);
    }

    #[test]
    fn process_sample_with_a_path_still_requires_all_process_ids_and_rows() {
        let row = json!({"pid":null, "name":"app", "path":"app.exe", "path_status":"collected"});
        let unknown = finish_process_section(1, vec![row.clone()]);
        assert_eq!(unknown["status"], "partial");
        assert_eq!(unknown["value"]["entries"][0], row);
        let unreadable = json!({"pid":"?", "path_status":"collected"});
        assert_eq!(finish_process_section(1, vec![unreadable])["status"], "partial");
        let known = json!({"pid":42, "path_status":"collected"});
        assert_eq!(finish_process_section(1, vec![known.clone()])["status"], "collected");
        assert_eq!(finish_process_section(2, vec![known])["status"], "partial");
    }

    #[test]
    fn missing_process_paths_are_not_reported_as_collected() {
        let row = |pid| ProcessRecord { pid, path: None, parent: None, name: None };
        let system = process_section(vec![row(Some(0)), row(Some(4))], &BTreeMap::new());
        assert_eq!(system["status"], "collected");
        assert_eq!(system["value"]["entries"][0]["path_status"], "not_applicable");
        let user = process_section(vec![row(Some(42)), row(None)], &BTreeMap::new());
        assert_eq!(user["status"], "partial");
        assert_eq!(user["value"]["total"], 2);
        assert!(user["value"]["entries"][0]["pid"].is_null());
        assert_eq!(user["value"]["entries"][0]["path_status"], "unavailable");
        assert_eq!(user["value"]["entries"][1]["path_status"], "unavailable");
    }

    #[test]
    fn shared_sha256_file_streams_content_and_enforces_the_existing_size_cap() {
        let path = std::env::temp_dir().join(format!(
            "auditledger-sha256-streaming-{}",
            std::process::id()
        ));
        let bytes = (0..(160 * 1024 + 31))
            .map(|index| (index % 253) as u8)
            .collect::<Vec<_>>();
        std::fs::write(&path, &bytes).unwrap();
        let expected = format!("{:x}", sha2::Sha256::digest(&bytes));
        assert_eq!(crate::inventory::sha256_file(&path).unwrap(), expected);

        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(512 * 1024 * 1024 + 1).unwrap();
        drop(file);
        assert_eq!(
            crate::inventory::sha256_file(&path).unwrap_err(),
            "file exceeds the size limit"
        );
        let _ = std::fs::remove_file(path);
    }

    struct FixtureBuildEvidence {
        edition: Result<Option<String>, String>,
        display: Result<Option<String>, String>,
        build: Result<Option<String>, String>,
        revision: Result<Option<u32>, String>,
        kernel: Option<String>,
        boot: Result<Option<String>, String>,
    }

    impl FixtureBuildEvidence {
        fn complete() -> Self {
            Self {
                edition: Ok(Some("Professional".to_string())),
                display: Ok(Some("24H2".to_string())),
                build: Ok(Some("26100".to_string())),
                revision: Ok(Some(746)),
                kernel: Some("10.0.26100.746".to_string()),
                boot: Ok(Some("2026-12-21T17:01:01+00:00".to_string())),
            }
        }
    }

    impl BuildEvidenceReader for FixtureBuildEvidence {
        fn registry_string(&self, name: &str) -> Result<Option<String>, String> {
            match name {
                "EditionID" => self.edition.clone(),
                "DisplayVersion" => self.display.clone(),
                "CurrentBuildNumber" => self.build.clone(),
                _ => unreachable!("unexpected registry string fixture: {name}"),
            }
        }

        fn registry_dword(&self, name: &str) -> Result<Option<u32>, String> {
            match name {
                "UBR" => self.revision.clone(),
                _ => unreachable!("unexpected registry DWORD fixture: {name}"),
            }
        }

        fn kernel_version(&self) -> Option<String> {
            self.kernel.clone()
        }

        fn last_boot_up_time(&self) -> Result<Option<String>, String> {
            self.boot.clone()
        }
    }

    #[test]
    fn deserializes_actual_raw_wmi_cim_boot_datetime() {
        let record: OsBootRecord = serde_json::from_value(json!({
            "LastBootUpTime":"20261222010101.000000+480"
        }))
        .expect("raw CIM DATETIME must deserialize");

        assert_eq!(
            record.into_rfc3339(),
            Some("2026-12-21T17:01:01+00:00".to_string())
        );
    }

    #[test]
    fn complete_build_facts_are_collected() {
        let section = build_section_with(&FixtureBuildEvidence::complete());

        assert_eq!(
            section,
            json!({
                "status":"collected",
                "value":{
                    "edition":"Professional",
                    "display_version":"24H2",
                    "build":26100,
                    "revision":746,
                    "kernel":"10.0.26100.746",
                    "boot":"2026-12-21T17:01:01+00:00",
                }
            })
        );
    }

    #[test]
    fn raw_boot_deserialization_failure_preserves_core_facts_as_partial() {
        let error = serde_json::from_value::<OsBootRecord>(json!({
            "LastBootUpTime":"not-a-CIM-DATETIME"
        }))
        .expect_err("malformed raw CIM DATETIME must fail deserialization")
        .to_string();
        let mut fixture = FixtureBuildEvidence::complete();
        fixture.boot = Err(error);

        let section = build_section_with(&fixture);

        assert_eq!(
            section,
            json!({
                "status":"partial",
                "value":{
                    "edition":"Professional",
                    "display_version":"24H2",
                    "build":26100,
                    "revision":746,
                    "kernel":"10.0.26100.746",
                    "boot":null,
                    "missing":["boot"],
                }
            })
        );
    }

    #[test]
    fn required_registry_or_build_failure_is_unavailable() {
        for field in ["EditionID", "DisplayVersion", "CurrentBuildNumber", "UBR"] {
            let mut fixture = FixtureBuildEvidence::complete();
            match field {
                "EditionID" => fixture.edition = Err("registry unavailable".to_string()),
                "DisplayVersion" => fixture.display = Err("registry unavailable".to_string()),
                "CurrentBuildNumber" => fixture.build = Err("registry unavailable".to_string()),
                "UBR" => fixture.revision = Err("registry unavailable".to_string()),
                _ => unreachable!(),
            }

            assert_eq!(build_section_with(&fixture), unavailable(), "{field}");
        }
    }

    fn servicing_packages_fixture() -> Vec<ServicingPackage> {
        vec![
            ServicingPackage {
                name: "Package_for_KB5000000~31bf3856ad364e35~amd64~~10.0.1.0".to_string(),
                state: "Installed",
                release_type: Some("SecurityUpdate".to_string()),
            },
            ServicingPackage {
                name: "Package_for_KB5000001~31bf3856ad364e35~amd64~~10.0.1.0".to_string(),
                state: "InstallPending",
                release_type: Some("Update".to_string()),
            },
        ]
    }

    #[test]
    fn servicing_complete_packages_esu_and_reboot_are_collected() {
        assert_eq!(
            servicing_section_from_sources(Ok(servicing_packages_fixture()), Ok(1), Ok(true)),
            collected(json!({
                "packages":[
                    {
                        "name":"Package_for_KB5000000~31bf3856ad364e35~amd64~~10.0.1.0",
                        "state":"Installed",
                        "type":"SecurityUpdate",
                    },
                    {
                        "name":"Package_for_KB5000001~31bf3856ad364e35~amd64~~10.0.1.0",
                        "state":"InstallPending",
                        "type":"Update",
                    },
                ],
                "esu_licensed":1,
                "reboot_pending":true,
            }))
        );
    }

    #[test]
    fn missing_dism_library_uses_valid_cbs_packages_with_esu_and_reboot() {
        let packages = packages_with_dism_fallback(
            || Err(NativeFailure::new("dism_initialize", Some(126))),
            || Ok(servicing_packages_fixture()),
        );
        let section = servicing_section_from_sources(packages, Ok(1), Ok(true));

        assert_eq!(section["status"], "collected");
        assert_eq!(section["value"]["esu_licensed"], 1);
        assert_eq!(section["value"]["reboot_pending"], true);
        assert_eq!(
            section["value"]["packages"],
            json!([
                {
                    "name":"Package_for_KB5000000~31bf3856ad364e35~amd64~~10.0.1.0",
                    "state":"Installed",
                    "type":"SecurityUpdate",
                },
                {
                    "name":"Package_for_KB5000001~31bf3856ad364e35~amd64~~10.0.1.0",
                    "state":"InstallPending",
                    "type":"Update",
                },
            ])
        );
    }

    #[test]
    fn missing_dism_library_propagates_incomplete_cbs_evidence() {
        let packages = packages_with_dism_fallback(
            || Err(NativeFailure::new("dism_initialize", Some(126))),
            || Err(NativeFailure::new("dism_get_packages", Some(2))),
        );

        assert_eq!(
            servicing_section_from_sources(packages, Ok(0), Ok(true)),
            json!({"status":"unavailable", "reason":"dism_get_packages", "code":2})
        );
    }

    #[test]
    fn dism_query_or_other_initialize_failures_never_trigger_cbs_fallback() {
        for failure in [
            NativeFailure::new("dism_get_packages", Some(126)),
            NativeFailure::new("dism_initialize", Some(5)),
        ] {
            let fallback_called = std::cell::Cell::new(false);
            let result = packages_with_dism_fallback(
                || Err(failure.clone()),
                || {
                    fallback_called.set(true);
                    Ok(servicing_packages_fixture())
                },
            );
            assert_eq!(result, Err(failure));
            assert!(!fallback_called.get());
        }
    }

    #[test]
    fn cbs_registry_states_preserve_installed_pending_and_release_type() {
        let installed =
            cbs_servicing_package("KB1".to_string(), 0x70, Some("SecurityUpdate".to_string()))
                .expect("installed CBS package must map")
                .expect("installed CBS package must be retained");
        assert_eq!(installed.state, "Installed");
        assert_eq!(installed.release_type, Some("SecurityUpdate".to_string()));
        let pending = cbs_servicing_package("KB2".to_string(), 0x60, Some("Update".to_string()))
            .expect("pending CBS package must map")
            .expect("pending CBS package must be retained");
        assert_eq!(pending.state, "InstallPending");
        assert_eq!(pending.release_type, Some("Update".to_string()));
        let permanent =
            cbs_servicing_package("KB3".to_string(), 0x80, Some("Foundation".to_string()))
                .expect("permanent CBS package must map")
                .expect("permanent CBS package is installed and must be retained");
        assert_eq!(permanent.state, "Installed");
        assert_eq!(permanent.release_type, Some("Foundation".to_string()));
        assert_eq!(
            cbs_servicing_package("KB3".to_string(), 0x50, Some("Update".to_string())),
            Ok(None)
        );
        assert!(cbs_servicing_package("KB4".to_string(), 0x70, Some(String::new())).is_err());
    }

    #[test]
    fn cbs_missing_optional_release_type_preserves_complete_package_collection() {
        let package = cbs_servicing_package(
            "Containers-Guest-Gated-Package~31bf3856ad364e35~amd64~ru-RU~10.0.19041.1826"
                .to_string(),
            0x70,
            None,
        )
        .expect("missing optional ReleaseType must not fail the package source")
        .expect("installed package must be retained");

        assert_eq!(
            servicing_section_from_sources(Ok(vec![package]), Ok(0), Ok(false)),
            collected(json!({
                "packages":[{
                    "name":"Containers-Guest-Gated-Package~31bf3856ad364e35~amd64~ru-RU~10.0.19041.1826",
                    "state":"Installed",
                    "type":null,
                }],
                "esu_licensed":0,
                "reboot_pending":false,
            }))
        );
    }

    #[test]
    fn servicing_never_collects_only_a_reboot_flag() {
        assert_eq!(
            servicing_section_from_sources(
                Err(NativeFailure::new("dism_initialize", Some(-1_073_217_536))),
                Err(NativeFailure::new("esu_query", Some(-2147217406))),
                Ok(true)
            ),
            json!({
                "status":"unavailable",
                "reason":"dism_initialize",
                "code":-1_073_217_536,
            })
        );
    }

    #[test]
    fn servicing_incomplete_sources_expose_only_fixed_stage_and_numeric_code() {
        for (packages, esu, reboot, reason, code) in [
            (
                Err(NativeFailure::new(
                    "dism_get_packages",
                    Some(-1_073_217_533),
                )),
                Ok(0),
                Ok(false),
                "dism_get_packages",
                -1_073_217_533,
            ),
            (
                Ok(Vec::new()),
                Err(NativeFailure::new("esu_query", Some(-2147217406))),
                Ok(false),
                "esu_query",
                -2147217406,
            ),
            (
                Ok(Vec::new()),
                Ok(0),
                Err(NativeFailure::new("cbs_reboot", Some(5))),
                "cbs_reboot",
                5,
            ),
        ] {
            assert_eq!(
                servicing_section_from_sources(packages, esu, reboot),
                json!({"status":"unavailable", "reason":reason, "code":code})
            );
        }
    }

    #[test]
    fn servicing_dism_initialization_and_session_failures_include_hresults() {
        for (failure, reason, code) in [
            (
                NativeFailure::new("dism_initialize", Some(-1_073_217_536)),
                "dism_initialize",
                -1_073_217_536,
            ),
            (
                NativeFailure::new("dism_open_session", Some(-1_073_217_534)),
                "dism_open_session",
                -1_073_217_534,
            ),
        ] {
            assert_eq!(
                servicing_section_from_sources(Err(failure), Ok(0), Ok(false)),
                json!({"status":"unavailable", "reason":reason, "code":code})
            );
        }
    }

    #[test]
    fn dism_package_mapping_preserves_installed_states_and_rejects_bad_types() {
        let installed = servicing_package("KB1".to_string(), 4, 4)
            .expect("installed package must map")
            .expect("installed package must be retained");
        assert_eq!(installed.state, "Installed");
        assert_eq!(installed.release_type, Some("SecurityUpdate".to_string()));
        let pending = servicing_package("KB2".to_string(), 5, 6)
            .expect("pending package must map")
            .expect("pending package must be retained");
        assert_eq!(pending.state, "InstallPending");
        assert_eq!(pending.release_type, Some("Update".to_string()));
        assert_eq!(servicing_package("KB3".to_string(), 6, 6), Ok(None));
        assert!(servicing_package("KB4".to_string(), 4, i32::MAX).is_err());
    }

    #[test]
    fn secure_boot_reports_successful_true_and_false_reads() {
        for (raw, enabled) in [(0, false), (1, true)] {
            assert_eq!(
                secure_boot_section_from_sources(Ok(FirmwareKind::Uefi), Ok(raw)),
                collected(json!({"enabled":enabled}))
            );
        }
    }

    #[test]
    fn secure_boot_privilege_success_scopes_the_read_and_releases_guard() {
        struct FakePrivilege<'a>(&'a std::cell::Cell<bool>);
        impl Drop for FakePrivilege<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        let read = std::cell::Cell::new(false);
        let released = std::cell::Cell::new(false);
        let outcome = with_system_environment_privilege(
            || Ok(FakePrivilege(&released)),
            || {
                read.set(true);
                Ok(1)
            },
        );

        assert_eq!(outcome, Ok(1));
        assert!(read.get());
        assert!(released.get());

        released.set(false);
        let failure = NativeFailure::new("secure_boot_variable", Some(5));
        assert_eq!(
            with_system_environment_privilege(
                || Ok(FakePrivilege(&released)),
                || Err(failure.clone())
            ),
            Err(failure)
        );
        assert!(released.get());
    }

    #[test]
    fn secure_boot_privilege_failure_stops_read_and_never_becomes_bios() {
        let read = std::cell::Cell::new(false);
        let failure = NativeFailure::new("secure_boot_variable", Some(1314));
        let outcome = with_system_environment_privilege(
            || Err::<(), NativeFailure>(failure.clone()),
            || {
                read.set(true);
                Ok(1)
            },
        );

        assert_eq!(outcome, Err(failure));
        assert!(!read.get());
        assert_eq!(
            secure_boot_section_from_sources(Ok(FirmwareKind::Uefi), outcome),
            json!({"status":"unavailable", "reason":"secure_boot_variable", "code":1314})
        );
    }

    #[test]
    fn secure_boot_is_not_applicable_only_for_confirmed_bios() {
        assert_eq!(
            secure_boot_section_from_sources(
                Ok(FirmwareKind::Bios),
                Err(NativeFailure::new("secure_boot_variable", Some(5)))
            ),
            not_applicable()
        );
    }

    #[test]
    fn secure_boot_failures_expose_sanitized_stage_and_optional_native_code() {
        assert_eq!(
            secure_boot_section_from_sources(
                Err(NativeFailure::new("firmware_type", Some(5))),
                Ok(1)
            ),
            json!({"status":"unavailable", "reason":"firmware_type", "code":5})
        );
        assert_eq!(
            secure_boot_section_from_sources(Ok(FirmwareKind::Unknown), Ok(1)),
            json!({"status":"unavailable", "reason":"firmware_type"})
        );
        assert_eq!(
            secure_boot_section_from_sources(
                Ok(FirmwareKind::Uefi),
                Err(NativeFailure::new("secure_boot_variable", Some(5)))
            ),
            json!({"status":"unavailable", "reason":"secure_boot_variable", "code":5})
        );
        assert_eq!(
            secure_boot_section_from_sources(Ok(FirmwareKind::Uefi), Ok(2)),
            json!({"status":"unavailable", "reason":"secure_boot_variable"})
        );
    }

    fn defender_service_fixture() -> ServiceRecord {
        ServiceRecord {
            name: Some("WinDefend".to_string()),
            display_name: Some("Microsoft Defender Antivirus Service".to_string()),
            state: Some("Running".to_string()),
            path_name: None,
            start_name: None,
            start_mode: Some("Auto".to_string()),
            process_id: Some(42),
        }
    }

    fn defender_status_fixture() -> DefenderStatusRecord {
        DefenderStatusRecord {
            antivirus: Some(true),
            realtime: Some(false),
            signatures: Some("1.423.55.0".to_string()),
            age: Some(2),
        }
    }

    #[test]
    fn defender_wmi_status_is_collected_with_the_older_snapshot_contract() {
        assert_eq!(
            defender_section_from_sources(
                Err("service is not needed".to_string()),
                Ok(Some(defender_status_fixture()))
            ),
            collected(json!({
                "antivirus":true,
                "realtime":false,
                "signatures":"1.423.55.0",
                "age":2,
            }))
        );
    }

    #[test]
    fn defender_service_only_evidence_remains_partial() {
        for status in [Ok(None), Err("Defender namespace unavailable".to_string())] {
            assert_eq!(
                defender_section_from_sources(Ok(Some(defender_service_fixture())), status),
                partial(json!({
                    "installed":true,
                    "service_state":"Running",
                    "start_mode":"Auto",
                    "source":"Win32_Service",
                }))
            );
        }
    }

    #[test]
    fn defender_without_status_or_service_is_unavailable() {
        for (service, status) in [
            (Ok(None), Ok(None)),
            (Err("service query failed".to_string()), Ok(None)),
            (Ok(None), Err("Defender namespace unavailable".to_string())),
        ] {
            assert_eq!(
                defender_section_from_sources(service, status),
                unavailable()
            );
        }
    }

    #[test]
    fn firewall_wmi_failure_uses_legacy_com_profiles() {
        let expected = collected(json!({
            "profiles":[
                {"name":"Domain", "enabled":true, "inbound":"Block"},
                {"name":"Private", "enabled":false, "inbound":"Allow"},
                {"name":"Public", "enabled":true, "inbound":"Unknown"},
            ]
        }));

        assert_eq!(
            firewall_section_from_sources(
                Err("firewall WMI is unavailable".to_string()),
                || Ok(expected.clone()),
            ),
            expected
        );
    }

    #[test]
    fn local_accounts_collect_native_details_and_preserve_only_real_rights_failures() {
        let com = COMLibrary::new().expect("COM for local account test");
        let connection = WMIConnection::new(com).expect("WMI for local account test");

        let section = local_accounts_section(&connection);
        let missing = section["value"]["missing"].as_array().unwrap();

        assert!(!missing.contains(&json!("Get-LocalUser")), "{section}");
        assert!(missing
            .iter()
            .all(|item| item == "Назначения прав пользователя"));
        assert_eq!(
            section["status"],
            if missing.is_empty() { "collected" } else { "partial" }
        );
        for account in section["value"]["accounts"].as_array().unwrap() {
            assert!(account["direct_rights"].is_array());
            assert!(account["group_rights"].is_array());
        }
        assert!(section["value"]["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|account| account["password_last_set"].is_string()));
    }

    #[test]
    fn parses_group_association_sid_and_network_port_byte_order() {
        assert_eq!(
            association_sid(Some(
                "\\\\HOST\\root\\cimv2:Win32_UserAccount.SID=\"S-1-5-21-500\""
            )),
            Some("S-1-5-21-500".to_string())
        );
        assert_eq!(association_sid(Some("not an association")), None);
        assert_eq!(port_number(0x5000), 80);
        assert_eq!(ipv4(0x0100007f), "127.0.0.1");
    }

    #[test]
    fn service_fixture_preserves_unquoted_space_path_and_identity() {
        let rows = vec![ServiceRecord {
            name: Some("QA.Service".to_string()),
            display_name: Some("QA Service".to_string()),
            state: Some("Running".to_string()),
            path_name: Some(r"C:\Program Files\QA\service.exe --service".to_string()),
            start_name: Some("LocalSystem".to_string()),
            start_mode: Some("Auto".to_string()),
            process_id: Some(42),
        }];
        let value = service_entries(&rows);
        let entry = &value["entries"][0];
        assert_eq!(entry["binary"], r"C:\Program Files\QA\service.exe");
        assert_eq!(entry["unquoted_path"], true);
        assert_eq!(entry["startup"], "Auto");
        assert_eq!(entry["identity"], "LocalSystem");
    }
}
