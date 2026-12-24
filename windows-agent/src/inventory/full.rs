#![cfg(windows)]

mod audit;

use serde_json::{json, Value};
use windows::core::PWSTR;
use windows::Win32::System::SystemInformation::{
    ComputerNameDnsFullyQualified, GetComputerNameExW,
};

fn dns_name() -> Option<String> {
    let mut size = 0u32;
    if unsafe { GetComputerNameExW(ComputerNameDnsFullyQualified, PWSTR::null(), &mut size) }
        .is_ok()
        || size == 0
        || size > 1024
    {
        return None;
    }
    let mut buffer = vec![0u16; size as usize];
    if unsafe {
        GetComputerNameExW(
            ComputerNameDnsFullyQualified,
            PWSTR(buffer.as_mut_ptr()),
            &mut size,
        )
    }
    .is_err()
    {
        return None;
    }
    buffer.truncate(size as usize);
    String::from_utf16(&buffer)
        .ok()
        .filter(|value| !value.is_empty())
}

fn winrt_os_supported(version: u32) -> bool {
    let major = version & 0xff;
    let minor = (version >> 8) & 0xff;
    (major, minor) >= (6, 2)
}

struct WinrtLibrary(windows::Win32::Foundation::HMODULE);

impl WinrtLibrary {
    fn load() -> Result<Self, String> {
        use windows::Win32::System::LibraryLoader::LoadLibraryW;
        use windows::Win32::System::SystemInformation::GetVersion;
        if !winrt_os_supported(unsafe { GetVersion() }) {
            return Err("AppX package manager is unavailable".to_string());
        }
        let path = "api-ms-win-core-winrt-l1-1-0.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let module = unsafe { LoadLibraryW(windows::core::PCWSTR(path.as_ptr())) }
            .map_err(|_| "AppX package manager is unavailable".to_string())?;
        Ok(Self(module))
    }

    fn ro_get_activation_factory(
        &self,
    ) -> Result<
        unsafe extern "system" fn(
            *mut core::ffi::c_void,
            *const windows::core::GUID,
            *mut *mut core::ffi::c_void,
        ) -> windows::core::HRESULT,
        String,
    > {
        let address = unsafe {
            windows::Win32::System::LibraryLoader::GetProcAddress(
                self.0,
                windows::core::PCSTR(b"RoGetActivationFactory\0".as_ptr()),
            )
        }
        .ok_or_else(|| "AppX package manager is unavailable".to_string())?;
        Ok(unsafe { core::mem::transmute_copy(&address) })
    }
}

impl Drop for WinrtLibrary {
    fn drop(&mut self) {
        let _ = unsafe { windows::Win32::Foundation::FreeLibrary(self.0) };
    }
}

struct MtaUsage {
    library: windows::Win32::Foundation::HMODULE,
    decrement: unsafe extern "system" fn(*mut core::ffi::c_void) -> windows::core::HRESULT,
    cookie: *mut core::ffi::c_void,
}

impl MtaUsage {
    fn increment() -> Result<Self, String> {
        use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        use windows::Win32::System::SystemInformation::GetVersion;
        if !winrt_os_supported(unsafe { GetVersion() }) {
            return Err("AppX package manager is unavailable".to_string());
        }
        let path = "combase.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let library = unsafe { LoadLibraryW(windows::core::PCWSTR(path.as_ptr())) }
            .map_err(|_| "AppX package manager is unavailable".to_string())?;
        let result = (|| {
            let increment_address = unsafe {
                GetProcAddress(
                    library,
                    windows::core::PCSTR(b"CoIncrementMTAUsage\0".as_ptr()),
                )
            }
            .ok_or_else(|| "AppX package manager is unavailable".to_string())?;
            let decrement_address = unsafe {
                GetProcAddress(
                    library,
                    windows::core::PCSTR(b"CoDecrementMTAUsage\0".as_ptr()),
                )
            }
            .ok_or_else(|| "AppX package manager is unavailable".to_string())?;
            let increment: unsafe extern "system" fn(
                *mut *mut core::ffi::c_void,
            ) -> windows::core::HRESULT = unsafe { core::mem::transmute_copy(&increment_address) };
            let decrement = unsafe { core::mem::transmute_copy(&decrement_address) };
            let mut cookie = core::ptr::null_mut();
            unsafe { increment(&mut cookie) }
                .ok()
                .map_err(|_| "AppX package manager is unavailable".to_string())?;
            Ok(Self {
                library,
                decrement,
                cookie,
            })
        })();
        if result.is_err() {
            let _ = unsafe { windows::Win32::Foundation::FreeLibrary(library) };
        }
        result
    }
}

impl Drop for MtaUsage {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.decrement)(self.cookie);
            let _ = windows::Win32::Foundation::FreeLibrary(self.library);
        }
    }
}

macro_rules! com_interface {
    ($name:ident, $vtable:ident, $iid:expr) => {
        #[repr(transparent)]
        #[derive(Clone)]
        struct $name(windows::core::IUnknown);
        unsafe impl windows::core::Interface for $name {
            type Vtable = $vtable;
            const IID: windows::core::GUID = windows::core::GUID::from_u128($iid);
        }
    };
}

com_interface!(
    DynamicFactory,
    DynamicFactoryVtbl,
    0x00000035_0000_0000_c000_000000000046
);
com_interface!(
    IPackageManager,
    IPackageManagerVtbl,
    0x9a7d4b65_5e8f_4fc7_a2e5_7f6925cb8b53
);
com_interface!(
    IPackageManager2,
    IPackageManager2Vtbl,
    0xf7aad08d_0840_46f2_b5d8_cad47693a095
);
com_interface!(IPackage, IPackageVtbl, 0x163c792f_bd75_413c_bf23_b1fe7b95d825);
com_interface!(
    IPackageId,
    IPackageIdVtbl,
    0x1adb665e_37c7_4790_9980_dd7ae74e8bb2
);
com_interface!(
    IPackageUserInformation,
    IPackageUserInformationVtbl,
    0xf6383423_fa09_4cbc_9055_15ca275e2e7e
);
com_interface!(PackageIterable, PackageIterableVtbl, 0);
com_interface!(PackageIterator, PackageIteratorVtbl, 0);
com_interface!(UserIterable, UserIterableVtbl, 0);
com_interface!(UserIterator, UserIteratorVtbl, 0);

#[repr(C)]
struct DynamicFactoryVtbl {
    base__: windows::core::IInspectable_Vtbl,
    activate_instance: unsafe extern "system" fn(
        this: *mut core::ffi::c_void,
        instance: *mut *mut core::ffi::c_void,
    ) -> windows::core::HRESULT,
}

#[repr(C)]
struct IPackageManagerVtbl {
    base__: windows::core::IInspectable_Vtbl,
    add_package_async: usize,
    update_package_async: usize,
    remove_package_async: usize,
    stage_package_async: usize,
    register_package_async: usize,
    find_packages: usize,
    find_packages_by_user_security_id: usize,
    find_packages_by_name_publisher: usize,
    find_packages_by_user_security_id_name_publisher: usize,
    find_users: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        core::mem::MaybeUninit<windows::core::HSTRING>,
        *mut *mut core::ffi::c_void,
    ) -> windows::core::HRESULT,
}

#[repr(C)]
struct IPackageManager2Vtbl {
    base__: windows::core::IInspectable_Vtbl,
    remove_package_with_options_async: usize,
    stage_package_with_options_async: usize,
    register_package_by_full_name_async: usize,
    find_packages_with_package_types: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        PackageTypes,
        *mut *mut core::ffi::c_void,
    ) -> windows::core::HRESULT,
    find_packages_by_user_security_id_with_package_types: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        core::mem::MaybeUninit<windows::core::HSTRING>,
        PackageTypes,
        *mut *mut core::ffi::c_void,
    ) -> windows::core::HRESULT,
}

#[repr(C)]
struct IPackageVtbl {
    base__: windows::core::IInspectable_Vtbl,
    id: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows::core::HRESULT,
    installed_location: usize,
    is_framework:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut bool) -> windows::core::HRESULT,
}

#[allow(non_snake_case)]
#[repr(C)]
struct PackageVersion {
    Major: u16,
    Minor: u16,
    Build: u16,
    Revision: u16,
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct ProcessorArchitecture(i32);

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct PackageInstallState(i32);

impl PackageInstallState {
    const INSTALLED: Self = Self(2);
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct PackageTypes(u32);

impl PackageTypes {
    const MAIN: Self = Self(1);
    const FRAMEWORK: Self = Self(2);
    const OPTIONAL: Self = Self(32);
}

impl core::ops::BitOr for PackageTypes {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

#[repr(C)]
struct IPackageIdVtbl {
    base__: windows::core::IInspectable_Vtbl,
    name: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::mem::MaybeUninit<windows::core::HSTRING>,
    ) -> windows::core::HRESULT,
    version: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut PackageVersion,
    ) -> windows::core::HRESULT,
    architecture: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut ProcessorArchitecture,
    ) -> windows::core::HRESULT,
    resource_id: usize,
    publisher: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::mem::MaybeUninit<windows::core::HSTRING>,
    ) -> windows::core::HRESULT,
    publisher_id: usize,
    full_name: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::mem::MaybeUninit<windows::core::HSTRING>,
    ) -> windows::core::HRESULT,
}

#[repr(C)]
struct IPackageUserInformationVtbl {
    base__: windows::core::IInspectable_Vtbl,
    user_security_id: usize,
    install_state: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut PackageInstallState,
    ) -> windows::core::HRESULT,
}

#[repr(C)]
struct PackageIterableVtbl {
    base__: windows::core::IInspectable_Vtbl,
    first: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows::core::HRESULT,
}

#[repr(C)]
struct PackageIteratorVtbl {
    base__: windows::core::IInspectable_Vtbl,
    current: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows::core::HRESULT,
    has_current:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut bool) -> windows::core::HRESULT,
    move_next:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut bool) -> windows::core::HRESULT,
}

#[repr(C)]
struct UserIterableVtbl {
    base__: windows::core::IInspectable_Vtbl,
    first: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows::core::HRESULT,
}

#[repr(C)]
struct UserIteratorVtbl {
    base__: windows::core::IInspectable_Vtbl,
    current: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows::core::HRESULT,
    has_current:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut bool) -> windows::core::HRESULT,
    move_next:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut bool) -> windows::core::HRESULT,
}

struct PackageEntries {
    raw: PackageIterator,
    done: bool,
}

impl PackageIterable {
    fn entries(&self) -> Result<PackageEntries, String> {
        use windows::core::Interface;
        let mut raw = core::ptr::null_mut();
        unsafe {
            (Interface::vtable(self).first)(Interface::as_raw(self), &mut raw)
                .ok()
                .map_err(|_| "AppX package enumeration is unavailable".to_string())?;
            Ok(PackageEntries {
                raw: PackageIterator::from_raw(raw),
                done: false,
            })
        }
    }
}

impl Iterator for PackageEntries {
    type Item = IPackage;
    fn next(&mut self) -> Option<Self::Item> {
        use windows::core::Interface;
        if self.done {
            return None;
        }
        unsafe {
            let vtable = Interface::vtable(&self.raw);
            let this = Interface::as_raw(&self.raw);
            let mut has_current = false;
            if (vtable.has_current)(this, &mut has_current).is_err() {
                self.done = true;
                return None;
            }
            if !has_current {
                self.done = true;
                return None;
            }
            let mut raw = core::ptr::null_mut();
            if (vtable.current)(this, &mut raw).is_err() {
                self.done = true;
                return None;
            }
            let package = IPackage::from_raw(raw);
            let mut more = false;
            if (vtable.move_next)(this, &mut more).is_err() || !more {
                self.done = true;
            }
            Some(package)
        }
    }
}

struct UserEntries {
    raw: UserIterator,
    done: bool,
}

impl UserIterable {
    fn entries(&self) -> Result<UserEntries, String> {
        use windows::core::Interface;
        let mut raw = core::ptr::null_mut();
        unsafe {
            (Interface::vtable(self).first)(Interface::as_raw(self), &mut raw)
                .ok()
                .map_err(|_| "AppX package registrations are unavailable".to_string())?;
            Ok(UserEntries {
                raw: UserIterator::from_raw(raw),
                done: false,
            })
        }
    }
}

impl Iterator for UserEntries {
    type Item = IPackageUserInformation;
    fn next(&mut self) -> Option<Self::Item> {
        use windows::core::Interface;
        if self.done {
            return None;
        }
        unsafe {
            let vtable = Interface::vtable(&self.raw);
            let this = Interface::as_raw(&self.raw);
            let mut has_current = false;
            if (vtable.has_current)(this, &mut has_current).is_err() {
                self.done = true;
                return None;
            }
            if !has_current {
                self.done = true;
                return None;
            }
            let mut raw = core::ptr::null_mut();
            if (vtable.current)(this, &mut raw).is_err() {
                self.done = true;
                return None;
            }
            let user = IPackageUserInformation::from_raw(raw);
            let mut more = false;
            if (vtable.move_next)(this, &mut more).is_err() || !more {
                self.done = true;
            }
            Some(user)
        }
    }
}

struct ActivePackageManager {
    // Сначала освобождаются COM-объекты; уменьшение счётчика MTA выполняется до выгрузки обеих DLL.
    manager: IPackageManager,
    _mta_usage: Option<MtaUsage>,
    _library: WinrtLibrary,
}

fn activate_package_manager() -> Result<ActivePackageManager, String> {
    use windows::core::{Interface, HSTRING};
    let library = WinrtLibrary::load()?;
    let ro_get_activation_factory = library.ro_get_activation_factory()?;
    let class = HSTRING::from("Windows.Management.Deployment.PackageManager");
    let mut factory = core::ptr::null_mut();
    let mut hr = unsafe {
        ro_get_activation_factory(
            core::mem::transmute_copy(&class),
            &DynamicFactory::IID,
            &mut factory,
        )
    };
    let mut mta_usage = None;
    if hr == windows::Win32::Foundation::CO_E_NOTINITIALIZED {
        mta_usage = Some(MtaUsage::increment()?);
        hr = unsafe {
            ro_get_activation_factory(
                core::mem::transmute_copy(&class),
                &DynamicFactory::IID,
                &mut factory,
            )
        };
    }
    if hr.is_err() {
        return Err("AppX package manager is unavailable".to_string());
    }
    let factory = unsafe { DynamicFactory::from_raw(factory) };
    let mut instance = core::ptr::null_mut();
    let manager = unsafe {
        (Interface::vtable(&factory).activate_instance)(
            Interface::as_raw(&factory),
            &mut instance,
        )
        .ok()
        .and_then(|_| windows::core::IInspectable::from_raw(instance).cast())
    }
    .map_err(|_| "AppX package manager is unavailable".to_string())?;
    Ok(ActivePackageManager {
        manager,
        _mta_usage: mta_usage,
        _library: library,
    })
}

fn find_packages(
    manager: &IPackageManager,
    selected: PackageTypes,
    user_sid: Option<&windows::core::HSTRING>,
) -> Result<PackageIterable, String> {
    use windows::core::Interface;
    let manager = manager
        .cast::<IPackageManager2>()
        .map_err(|_| "AppX package enumeration is unavailable".to_string())?;
    let mut packages = core::ptr::null_mut();
    let hr = unsafe {
        if let Some(user_sid) = user_sid {
            (Interface::vtable(&manager).find_packages_by_user_security_id_with_package_types)(
                Interface::as_raw(&manager),
                core::mem::transmute_copy(user_sid),
                selected,
                &mut packages,
            )
        } else {
            (Interface::vtable(&manager).find_packages_with_package_types)(
                Interface::as_raw(&manager),
                selected,
                &mut packages,
            )
        }
    };
    unsafe {
        hr.ok()
            .map(|_| PackageIterable::from_raw(packages))
            .map_err(|_| "AppX package enumeration is unavailable".to_string())
    }
}

fn find_users(
    manager: &IPackageManager,
    full_name: &windows::core::HSTRING,
) -> windows::core::Result<UserIterable> {
    use windows::core::Interface;
    let mut users = core::ptr::null_mut();
    unsafe {
        (Interface::vtable(manager).find_users)(
            Interface::as_raw(manager),
            core::mem::transmute_copy(full_name),
            &mut users,
        )
        .ok()
        .map(|_| UserIterable::from_raw(users))
    }
}

fn package_id(package: &IPackage) -> Result<IPackageId, String> {
    use windows::core::Interface;
    let mut id = core::ptr::null_mut();
    unsafe {
        (Interface::vtable(package).id)(Interface::as_raw(package), &mut id)
            .ok()
            .map(|_| IPackageId::from_raw(id))
            .map_err(|_| "AppX package identity is unavailable".to_string())
    }
}

enum PackageIdText {
    FullName,
    Name,
    Publisher,
}

fn package_id_text(
    id: &IPackageId,
    field: PackageIdText,
) -> Result<windows::core::HSTRING, String> {
    use windows::core::Interface;
    let (method, error) = match field {
        PackageIdText::FullName => (
            Interface::vtable(id).full_name,
            "AppX package name is unavailable",
        ),
        PackageIdText::Name => (
            Interface::vtable(id).name,
            "AppX package name is unavailable",
        ),
        PackageIdText::Publisher => (
            Interface::vtable(id).publisher,
            "AppX package publisher is unavailable",
        ),
    };
    let mut value = core::mem::MaybeUninit::uninit();
    unsafe {
        method(Interface::as_raw(id), &mut value)
            .ok()
            .map(|_| value.assume_init())
            .map_err(|_| error.to_string())
    }
}

fn package_version(
    id: &IPackageId,
) -> Result<PackageVersion, String> {
    use windows::core::Interface;
    let mut version = unsafe { core::mem::zeroed() };
    unsafe {
        (Interface::vtable(id).version)(Interface::as_raw(id), &mut version)
            .map(|| version)
            .map_err(|_| "AppX package version is unavailable".to_string())
    }
}

fn package_architecture(
    id: &IPackageId,
) -> Result<ProcessorArchitecture, String> {
    use windows::core::Interface;
    let mut architecture = unsafe { core::mem::zeroed() };
    unsafe {
        (Interface::vtable(id).architecture)(Interface::as_raw(id), &mut architecture)
            .map(|| architecture)
            .map_err(|_| "AppX package architecture is unavailable".to_string())
    }
}

fn package_install_state(
    user: &IPackageUserInformation,
) -> windows::core::Result<PackageInstallState> {
    use windows::core::Interface;
    let mut state = unsafe { core::mem::zeroed() };
    unsafe {
        (Interface::vtable(user).install_state)(Interface::as_raw(user), &mut state).map(|| state)
    }
}

fn package_is_framework(package: &IPackage) -> bool {
    use windows::core::Interface;
    let mut framework = false;
    unsafe {
        (Interface::vtable(package).is_framework)(Interface::as_raw(package), &mut framework)
            .map(|| framework)
            .unwrap_or(false)
    }
}

fn append_appx(inventory: &mut Value) {
    append_appx_for_user(inventory, None);
}

fn append_appx_for_user(inventory: &mut Value, user_sid: Option<&windows::core::HSTRING>) {
    let result = (|| {
        let selected = PackageTypes::MAIN | PackageTypes::FRAMEWORK | PackageTypes::OPTIONAL;
        let (active, packages) = super::diagnostic::stage_result("appx.enumerate", None, || {
            let active = activate_package_manager()?;
            let packages = find_packages(&active.manager, selected, user_sid)?;
            Ok::<_, String>((active, packages))
        })?;
        let mut records = Vec::new();
        let mut errors = 0usize;
        for package in packages.entries()? {
            let record = (|| -> Result<Option<Value>, String> {
                let id = package_id(&package)?;
                let full_name = package_id_text(&id, PackageIdText::FullName)?;
                let installed = super::diagnostic::stage_result("appx.find_users", None, || {
                    find_users(&active.manager, &full_name)
                        .map_err(|_| "AppX package registrations are unavailable".to_string())
                })?
                .entries()?
                .filter(|user| package_install_state(user).ok() == Some(PackageInstallState::INSTALLED))
                .count();
                if installed == 0 {
                    return Ok(None);
                }
                let version = package_version(&id)?;
                let architecture = package_architecture(&id)?;
                let name = package_id_text(&id, PackageIdText::Name)?;
                let vendor = package_id_text(&id, PackageIdText::Publisher)?;
                let framework = package_is_framework(&package);
                Ok(Some(json!({
                    "name":name.to_string(),
                    "version":format!("{}.{}.{}.{}", version.Major, version.Minor, version.Build, version.Revision),
                    "vendor":vendor.to_string(),
                    "reference":full_name.to_string(),
                    "scope":"",
                    "source":"appx",
                    "architecture":format!("ProcessorArchitecture({})", architecture.0),
                    "framework":framework,
                    "registrations":installed,
                })))
            })();
            match record {
                Ok(Some(record)) => records.push(record),
                Ok(None) => {}
                Err(_) => errors += 1,
            }
        }
        Ok::<_, String>((records, errors))
    })();
    match result {
        Ok((records, errors)) => {
            let software = inventory["software"].as_array_mut().unwrap();
            let mut limited = false;
            let mut count = 0usize;
            for record in records {
                if software.len() >= super::basic::SOFTWARE_RECORD_LIMIT {
                    limited = true;
                    break;
                }
                software.push(record);
                count += 1;
            }
            inventory["software_coverage"]["appx"] = json!({
                "records":count,
                "errors":errors,
                "limited":limited,
                "status":if limited || errors > 0 { "partial" } else { "complete" },
            });
        }
        Err(_) => {
            inventory["software_coverage"]["appx"] = json!({
                "records":0, "errors":1, "limited":false, "status":"unavailable",
            });
        }
    }
}

pub fn collect(deep_local_inventory: bool) -> Result<Value, String> {
    super::diagnostic::stage_result("full.collect", None, || collect_inner(deep_local_inventory))
}

fn collect_inner(deep_local_inventory: bool) -> Result<Value, String> {
    let inventory = super::basic::native::collect_full(deep_local_inventory)?;
    let host = inventory.os.host.clone();
    let mut inventory = serde_json::to_value(inventory)
        .map_err(|_| "failed to encode native inventory".to_string())?;
    append_appx(&mut inventory);
    let mut snapshot = json!({
        "format":"auditledger-windows-offline/1",
        "platform":"windows",
        "captured_at":chrono::Utc::now().to_rfc3339(),
        "inventory":inventory,
        "sections":audit::collect(),
        "file_walk_only":false,
        "netbios_name":host,
    });
    snapshot["inventory"]["program_files"] = super::basic::program_files_facts();
    snapshot["inventory"]["registry_facts"] = super::basic::registry_facts();
    snapshot["inventory"]["java_home"] = super::basic::java_home_fact().into();
    snapshot["inventory"]["thunderbird_home"] = super::basic::thunderbird_home_fact().into();
    snapshot["inventory"]["firefox_home"] = super::basic::firefox_home_fact();
    super::basic::nodejs::append_facts(&mut snapshot);
    if let Some(dns) = dns_name() {
        snapshot["dns_name"] = json!(dns);
    }
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::winrt_os_supported;

    #[test]
    fn winrt_gate_rejects_windows7_before_loader() {
        fn packed(major: u32, minor: u32, build: u32) -> u32 {
            major | (minor << 8) | (build << 16)
        }
        assert!(!winrt_os_supported(packed(6, 1, 7601)));
        assert!(winrt_os_supported(packed(6, 2, 9200)));
        assert!(winrt_os_supported(packed(10, 0, 19045)));
    }

    #[test]
    fn package_manager_activation_avoids_static_factory_constructor() {
        let constructor = ["Package", "Manager::new()"].concat();
        assert!(!include_str!("full.rs").contains(&constructor));
    }

    #[test]
    fn dynamic_package_manager_activation_works_on_supported_windows() {
        use windows::Win32::System::SystemInformation::GetVersion;
        if !winrt_os_supported(unsafe { GetVersion() }) {
            return;
        }
        super::activate_package_manager().unwrap();
    }

    fn current_user_sid() -> windows::core::HSTRING {
        use windows::core::{HSTRING, PWSTR};
        use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
        use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).unwrap();
            let mut length = 0u32;
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut length);
            assert!(length > 0);
            let mut buffer = vec![0u8; length as usize];
            GetTokenInformation(
                token,
                TokenUser,
                Some(buffer.as_mut_ptr().cast()),
                length,
                &mut length,
            )
            .unwrap();
            let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
            let mut raw_sid = PWSTR::null();
            ConvertSidToStringSidW(user.User.Sid, &mut raw_sid).unwrap();
            let sid = raw_sid.to_string().unwrap();
            let _ = LocalFree(HLOCAL(raw_sid.0.cast()));
            CloseHandle(token).unwrap();
            HSTRING::from(sid)
        }
    }

    fn process_is_elevated() -> bool {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).unwrap();
            let mut elevation = TOKEN_ELEVATION::default();
            let mut length = 0u32;
            GetTokenInformation(
                token,
                TokenElevation,
                Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
                core::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut length,
            )
            .unwrap();
            CloseHandle(token).unwrap();
            elevation.TokenIsElevated != 0
        }
    }

    #[test]
    fn appx_enumeration_and_find_users_work_on_supported_windows() {
        use serde_json::json;
        use windows::Win32::System::SystemInformation::GetVersion;
        if !winrt_os_supported(unsafe { GetVersion() }) {
            return;
        }
        let user_sid = current_user_sid();
        let selected = super::PackageTypes::MAIN
            | super::PackageTypes::FRAMEWORK
            | super::PackageTypes::OPTIONAL;
        let active = super::activate_package_manager().unwrap();
        let packages = super::find_packages(&active.manager, selected, Some(&user_sid)).unwrap();
        let mut packages = packages.entries().unwrap();
        let package = packages.next().expect("current user must have an AppX package");
        let id = super::package_id(&package).unwrap();
        let full_name = super::package_id_text(&id, super::PackageIdText::FullName).unwrap();
        let elevated = process_is_elevated();
        let registrations_visible = match super::find_users(&active.manager, &full_name) {
            Ok(users) => {
                let _ = users.entries().unwrap().count();
                true
            }
            Err(error) if !elevated && error.code() == windows::Win32::Foundation::E_ACCESSDENIED => {
                eprintln!("FindUsers: expected E_ACCESSDENIED without elevation");
                false
            }
            Err(error) => panic!("unexpected FindUsers failure: {error:?}"),
        };
        drop(package);
        drop(packages);
        drop(active);

        let mut inventory = json!({"software":[], "software_coverage":{}});
        super::append_appx_for_user(&mut inventory, Some(&user_sid));
        let coverage = &inventory["software_coverage"]["appx"];
        eprintln!("AppX coverage: {coverage}; elevated={elevated}");
        assert_ne!(coverage["status"], "unavailable");
        if registrations_visible {
            assert!(coverage["records"].as_u64().unwrap() > 0);
            assert!(inventory["software"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|record| record["source"] == "appx")
                .any(|record| record["registrations"].as_u64().unwrap_or(0) > 0));
        } else {
            assert!(coverage["errors"].as_u64().unwrap() > 0);
        }
    }

    #[test]
    fn full_inventory_source_has_no_process_or_powershell_fallback() {
        let process_launch = ["Command", "::new"].concat();
        let collector = ["collect_windows", "_snapshot.ps1"].concat();
        for source in [
            include_str!("full.rs"),
            include_str!("full/audit.rs"),
            include_str!("basic/native.rs"),
        ] {
            assert!(!source.contains(&process_launch));
            assert!(!source.contains(&collector));
        }
    }
}
