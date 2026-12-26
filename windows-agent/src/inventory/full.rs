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
    failed: bool,
}

impl PackageIterable {
    fn entries(&self) -> Result<PackageEntries, String> {
        use windows::core::Interface;
        let mut raw = core::ptr::null_mut();
        unsafe {
            (Interface::vtable(self).first)(Interface::as_raw(self), &mut raw)
                .ok()
                .map_err(|_| "AppX package enumeration is unavailable".to_string())?;
            if raw.is_null() {
                return Err("AppX package enumeration is unavailable".to_string());
            }
            Ok(PackageEntries {
                raw: PackageIterator::from_raw(raw),
                done: false,
                failed: false,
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
            self.failed = (vtable.has_current)(this, &mut has_current).is_err();
            if self.failed || !has_current {
                self.done = true;
                return None;
            }
            let mut raw = core::ptr::null_mut();
            if (vtable.current)(this, &mut raw).is_err() || raw.is_null() {
                self.failed = true;
                self.done = true;
                return None;
            }
            let package = IPackage::from_raw(raw);
            let mut more = false;
            // A failed MoveNext does not invalidate the current observation.
            self.failed = (vtable.move_next)(this, &mut more).is_err();
            self.done = self.failed || !more;
            Some(package)
        }
    }
}

struct UserEntries {
    raw: UserIterator,
    done: bool,
    failed: bool,
}

impl UserIterable {
    fn entries(&self) -> Result<UserEntries, String> {
        use windows::core::Interface;
        let mut raw = core::ptr::null_mut();
        unsafe {
            (Interface::vtable(self).first)(Interface::as_raw(self), &mut raw)
                .ok()
                .map_err(|_| "AppX package registrations are unavailable".to_string())?;
            if raw.is_null() {
                return Err("AppX package registrations is unavailable".to_string());
            }
            Ok(UserEntries {
                raw: UserIterator::from_raw(raw),
                done: false,
                failed: false,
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
            self.failed = (vtable.has_current)(this, &mut has_current).is_err();
            if self.failed || !has_current {
                self.done = true;
                return None;
            }
            let mut raw = core::ptr::null_mut();
            if (vtable.current)(this, &mut raw).is_err() || raw.is_null() {
                self.failed = true;
                self.done = true;
                return None;
            }
            let user = IPackageUserInformation::from_raw(raw);
            let mut more = false;
            // A failed MoveNext does not invalidate the current observation.
            self.failed = (vtable.move_next)(this, &mut more).is_err();
            self.done = self.failed || !more;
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
        if hr.is_err() || packages.is_null() {
            return Err("AppX package enumeration is unavailable".to_string());
        }
        Ok(PackageIterable::from_raw(packages))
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
        .ok()?;
        if users.is_null() {
            return Err(windows::Win32::Foundation::E_POINTER.into());
        }
        Ok(UserIterable::from_raw(users))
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppxScope {
    AllUsers,
    CurrentUser,
}

#[derive(Default)]
struct AppxSample {
    records: Vec<Value>,
    errors: usize,
}

impl AppxSample {
    fn unreadable(&self) -> bool {
        self.records.is_empty() && self.errors > 0
    }
}

fn appx_architecture(architecture: ProcessorArchitecture) -> String {
    // Windows.System.ProcessorArchitecture, not the architecture of the agent.
    match architecture.0 {
        0 => "x86".into(),
        9 => "x64".into(),
        11 => "neutral".into(),
        12 => "arm64".into(),
        other => format!("ProcessorArchitecture({other})"),
    }
}

fn appx_registrations(
    manager: &IPackageManager,
    full_name: &windows::core::HSTRING,
) -> Result<(usize, bool), String> {
    let mut users = super::diagnostic::stage_result("appx.find_users", None, || {
        find_users(manager, full_name)
            .map_err(|_| "AppX package registrations are unavailable".to_string())?
            .entries()
    })?;
    let mut installed = 0;
    let mut incomplete = false;
    for user in users.by_ref() {
        match package_install_state(&user) {
            Ok(PackageInstallState::INSTALLED) => installed += 1,
            Ok(_) => {}
            Err(_) => incomplete = true,
        }
    }
    Ok((installed, incomplete || users.failed))
}

fn appx_packages(manager: &IPackageManager, scope: AppxScope) -> Result<AppxSample, String> {
    let selected = PackageTypes::MAIN | PackageTypes::FRAMEWORK | PackageTypes::OPTIONAL;
    // An empty HSTRING selects only the calling user's installed packages.
    let current_user = windows::core::HSTRING::new();
    let (stage, sid) = match scope {
        AppxScope::AllUsers => ("appx.enumerate", None),
        AppxScope::CurrentUser => ("appx.enumerate_current_user", Some(&current_user)),
    };
    let mut packages = super::diagnostic::stage_result(stage, None, || {
        find_packages(manager, selected, sid)?.entries()
    })?;
    let mut sample = AppxSample::default();
    for package in packages.by_ref() {
        let record = (|| -> Result<Option<Value>, String> {
            let id = package_id(&package)?;
            let full_name = package_id_text(&id, PackageIdText::FullName)?;
            // FindUsers can require more rights than reading one's own installed
            // packages. Never call it on the current-user path.
            let mut registrations = None;
            if scope == AppxScope::AllUsers {
                let (installed, incomplete) = appx_registrations(manager, &full_name)?;
                sample.errors += usize::from(incomplete);
                if installed == 0 {
                    return Ok(None);
                }
                if !incomplete {
                    registrations = Some(installed);
                }
            }
            let version = package_version(&id)?;
            let architecture = package_architecture(&id)?;
            let name = package_id_text(&id, PackageIdText::Name)?;
            let vendor = package_id_text(&id, PackageIdText::Publisher)?;
            let framework = package_is_framework(&package);
            let mut record = json!({
                "name":name.to_string(),
                "version":format!("{}.{}.{}.{}", version.Major, version.Minor, version.Build, version.Revision),
                "vendor":vendor.to_string(),
                "reference":full_name.to_string(),
                "scope":"",
                "source":"appx",
                "architecture":appx_architecture(architecture),
                "framework":framework,
            });
            if let Some(count) = registrations {
                record["registrations"] = json!(count);
            }
            Ok(Some(record))
        })();
        match record {
            Ok(Some(record)) => sample.records.push(record),
            Ok(None) => {}
            Err(_) => sample.errors += 1,
        }
    }
    sample.errors += usize::from(packages.failed);
    Ok(sample)
}

fn appx_unavailable(inventory: &mut Value, errors: usize) {
    inventory["software_coverage"]["appx"] = json!({
        "records":0, "errors":errors, "limited":false, "status":"unavailable",
    });
}

fn append_appx_with(
    inventory: &mut Value,
    mut enumerate: impl FnMut(AppxScope) -> Result<AppxSample, String>,
) {
    let mut read = |scope| {
        enumerate(scope).unwrap_or_else(|_| AppxSample {
            records: Vec::new(),
            errors: 1,
        })
    };
    let mut sample = read(AppxScope::AllUsers);
    // Preserve a successful empty inventory and never duplicate a partial list.
    let current_user = sample.unreadable();
    if current_user {
        let primary_errors = sample.errors;
        sample = read(AppxScope::CurrentUser);
        if sample.unreadable() {
            appx_unavailable(inventory, primary_errors + sample.errors);
            return;
        }
        sample.errors += primary_errors;
    }

    let software = inventory["software"].as_array_mut().unwrap();
    let remaining = super::basic::SOFTWARE_RECORD_LIMIT.saturating_sub(software.len());
    let limited = sample.records.len() > remaining;
    let count = sample.records.len().min(remaining);
    for mut record in sample.records.into_iter().take(count) {
        if current_user {
            record["scope"] = json!("current-user");
            if let Some(fields) = record.as_object_mut() {
                fields.remove("registrations");
            }
        }
        software.push(record);
    }
    let mut coverage = json!({
        "records":count, "errors":sample.errors, "limited":limited,
        "status":if limited || sample.errors > 0 { "partial" } else { "complete" },
    });
    if current_user {
        coverage["scope"] = json!("current-user");
    }
    inventory["software_coverage"]["appx"] = coverage;
}

fn append_appx(inventory: &mut Value) {
    let Ok(active) =
        super::diagnostic::stage_result("appx.activate", None, activate_package_manager)
    else {
        appx_unavailable(inventory, 1);
        return;
    };
    append_appx_with(inventory, |scope| appx_packages(&active.manager, scope));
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

    #[test]
    fn appx_architecture_preserves_unknown_values_and_neutral_packages() {
        for (raw, expected) in [(0, "x86"), (9, "x64"), (11, "neutral"), (12, "arm64")] {
            assert_eq!(
                super::appx_architecture(super::ProcessorArchitecture(raw)),
                expected
            );
        }
        for raw in [5, 14, 65535, -1] {
            assert_eq!(
                super::appx_architecture(super::ProcessorArchitecture(raw)),
                format!("ProcessorArchitecture({raw})")
            );
        }
    }

    #[test]
    fn appx_current_user_fallback_retains_initial_failure_and_hides_registration_counts() {
        use super::{AppxSample, AppxScope};
        use serde_json::json;

        let mut inventory = json!({"software":[{"source":"registry"}],"software_coverage":{}});
        let mut attempts = Vec::new();
        super::append_appx_with(&mut inventory, |scope| {
            attempts.push(scope);
            match scope {
                AppxScope::AllUsers => Err("private provider diagnostic".into()),
                AppxScope::CurrentUser => Ok(AppxSample {
                    records: vec![json!({"source":"appx","reference":"sample","registrations":7})],
                    errors: 1,
                }),
            }
        });
        assert_eq!(attempts, [AppxScope::AllUsers, AppxScope::CurrentUser]);
        assert_eq!(
            inventory["software"],
            json!([
                {"source":"registry"},{"source":"appx","reference":"sample","scope":"current-user"}
            ])
        );
        assert_eq!(
            inventory["software_coverage"]["appx"],
            json!({
                "status":"partial","scope":"current-user","records":1,"errors":2,"limited":false
            })
        );
        assert!(!inventory
            .to_string()
            .contains("private provider diagnostic"));
    }

    #[test]
    fn appx_empty_or_interrupted_enumeration_does_not_duplicate_installed_packages() {
        use super::{AppxSample, AppxScope};
        use serde_json::json;
        for errors in [0, 1] {
            let mut inventory = json!({"software":[],"software_coverage":{}});
            super::append_appx_with(&mut inventory, |scope| {
                assert_eq!(scope, AppxScope::AllUsers);
                Ok(AppxSample {
                    records: if errors == 0 {
                        vec![]
                    } else {
                        vec![json!({"source":"appx","registrations":3})]
                    },
                    errors,
                })
            });
            let coverage = &inventory["software_coverage"]["appx"];
            assert!(coverage.get("scope").is_none());
            if errors == 0 {
                assert_eq!(coverage["status"], "complete");
                assert_eq!(coverage["records"], 0);
            } else {
                assert_eq!(coverage["status"], "partial");
                assert_eq!(coverage["records"], 1);
                assert_eq!(inventory["software"][0]["registrations"], 3);
            }
        }
    }

    #[test]
    fn appx_empty_user_list_and_unreadable_user_list_are_distinct() {
        use super::{AppxSample, AppxScope};
        use serde_json::json;
        for denied in [false, true] {
            let mut inventory = json!({"software":[],"software_coverage":{}});
            super::append_appx_with(&mut inventory, |scope| match scope {
                AppxScope::AllUsers => Ok(AppxSample {
                    records: vec![],
                    errors: 2,
                }),
                AppxScope::CurrentUser if denied => Err("unavailable".into()),
                AppxScope::CurrentUser => Ok(AppxSample::default()),
            });
            let coverage = &inventory["software_coverage"]["appx"];
            assert_eq!(coverage["records"], 0);
            assert_eq!(coverage["errors"], if denied { 3 } else { 2 });
            assert_eq!(
                coverage["status"],
                if denied { "unavailable" } else { "partial" }
            );
            assert_eq!(coverage.get("scope").is_some(), !denied);
        }
    }

    #[test]
    fn appx_clamps_fallback_to_the_shared_software_limit() {
        use super::{AppxSample, AppxScope};
        use serde_json::{json, Value};
        let limit = super::super::basic::SOFTWARE_RECORD_LIMIT;
        let mut inventory = json!({"software":vec![Value::Null; limit-1],"software_coverage":{}});
        super::append_appx_with(&mut inventory, |scope| match scope {
            AppxScope::AllUsers => Err("unavailable".into()),
            AppxScope::CurrentUser => Ok(AppxSample {
                records: vec![json!({"source":"appx"}), json!({"source":"appx"})],
                errors: 0,
            }),
        });
        assert_eq!(inventory["software"].as_array().unwrap().len(), limit);
        assert_eq!(
            inventory["software_coverage"]["appx"],
            json!({
                "status":"partial","scope":"current-user","records":1,"errors":1,"limited":true
            })
        );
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
        let user_sid = windows::core::HSTRING::new();
        let selected = super::PackageTypes::MAIN
            | super::PackageTypes::FRAMEWORK
            | super::PackageTypes::OPTIONAL;
        let active = super::activate_package_manager().unwrap();
        let packages = super::find_packages(&active.manager, selected, Some(&user_sid)).unwrap();
        let mut packages = packages.entries().unwrap();
        let package = packages
            .next()
            .expect("current user must have an AppX package");
        let id = super::package_id(&package).unwrap();
        let full_name = super::package_id_text(&id, super::PackageIdText::FullName).unwrap();
        let elevated = process_is_elevated();
        match super::find_users(&active.manager, &full_name) {
            Ok(users) => {
                let mut users = users.entries().unwrap();
                let _ = users.by_ref().count();
                assert!(!users.failed);
            }
            Err(error)
                if !elevated && error.code() == windows::Win32::Foundation::E_ACCESSDENIED =>
            {
                eprintln!("FindUsers: expected E_ACCESSDENIED without elevation");
            }
            Err(error) => panic!("unexpected FindUsers failure: {error:?}"),
        };
        drop(package);
        drop(packages);
        let mut inventory = json!({"software":[], "software_coverage":{}});
        // Exercise the real current-user path without requiring all-user access.
        super::append_appx_with(&mut inventory, |scope| match scope {
            super::AppxScope::AllUsers => Err("unavailable".into()),
            super::AppxScope::CurrentUser => super::appx_packages(&active.manager, scope),
        });
        let coverage = &inventory["software_coverage"]["appx"];
        assert_eq!(coverage["status"], "partial");
        assert_eq!(coverage["scope"], "current-user");
        assert!(coverage["errors"].as_u64().unwrap() > 0);
        assert!(coverage["records"].as_u64().unwrap() > 0);
        assert!(inventory["software"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["scope"] == "current-user" && row.get("registrations").is_none()));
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
