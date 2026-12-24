use super::{
    read_uninstall_at, requires_offreg_fallback, uninstall_paths, wide, OfflineRead, RegistryKey,
    RegistryView, UninstallRecord, UserProfileFixture,
};
use std::ffi::c_void;
use windows::core::{PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    FreeLibrary, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, HMODULE,
};
use windows::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT,
};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows::Win32::System::Registry::{
    RegLoadAppKeyW, HKEY, KEY_READ, REG_EXPAND_SZ, REG_PROCESS_APPKEY, REG_SZ,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::WindowsProgramming::DRIVE_FIXED;

const MAX_REGISTRY_STRING_BYTES: u32 = 65536;

fn safe_ntuser_path(local_path: Option<&str>) -> Option<String> {
    let local_path = local_path?;
    let bytes = local_path.as_bytes();
    if bytes.len() < 4
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || bytes[2] != b'\\'
        || local_path[3..]
            .bytes()
            .any(|byte| matches!(byte, b':' | b'*' | b'?'))
    {
        return None;
    }
    let root = &local_path[..3];
    if unsafe { GetDriveTypeW(PCWSTR(wide(root).as_ptr())) } != DRIVE_FIXED {
        return None;
    }
    let full_path = format!("{}\\NTUSER.DAT", local_path.trim_end_matches('\\'));
    if full_path[3..]
        .split('\\')
        .filter(|component| !component.is_empty())
        .any(|component| component == "." || component == "..")
    {
        return None;
    }
    let mut current = root.trim_end_matches('\\').to_string();
    for component in full_path[3..]
        .split('\\')
        .filter(|component| !component.is_empty())
    {
        current.push('\\');
        current.push_str(component);
        let attributes = unsafe { GetFileAttributesW(PCWSTR(wide(&current).as_ptr())) };
        if attributes == u32::MAX || attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return None;
        }
    }
    Some(current)
}

pub fn read_profile(profile: &UserProfileFixture, native_64: bool) -> OfflineRead {
    let path = match safe_ntuser_path(profile.local_path.as_deref()) {
        Some(path) => path,
        None => return OfflineRead::UnsafePath,
    };
    let wide_path = wide(&path);
    let mut handle = HKEY::default();
    let status =
        unsafe { RegLoadAppKeyW(PCWSTR(wide_path.as_ptr()), &mut handle, KEY_READ.0, REG_PROCESS_APPKEY, 0) };
    if status.0 != 0 {
        if requires_offreg_fallback(status.0) {
            return read_offreg(&path);
        }
        return OfflineRead::Error;
    }
    let hive = RegistryKey(handle);
    OfflineRead::Views(
        uninstall_paths(native_64)
            .into_iter()
            .map(|path| read_uninstall_at(hive.0, path, native_64))
            .collect(),
    )
}

type OffregHandle = *mut c_void;
type OrOpenHive = unsafe extern "system" fn(PCWSTR, *mut OffregHandle) -> i32;
type OrCloseHive = unsafe extern "system" fn(OffregHandle);
type OrOpenKey = unsafe extern "system" fn(OffregHandle, PCWSTR, *mut OffregHandle) -> i32;
type OrCloseKey = unsafe extern "system" fn(OffregHandle);
type OrEnumKey = unsafe extern "system" fn(
    OffregHandle,
    u32,
    PWSTR,
    *mut u32,
    *mut c_void,
    *mut u32,
    *mut c_void,
) -> i32;
type OrGetValue =
    unsafe extern "system" fn(OffregHandle, PCWSTR, PCWSTR, *mut u32, *mut u8, *mut u32) -> i32;

struct Library(HMODULE);

impl Drop for Library {
    fn drop(&mut self) {
        let _ = unsafe { FreeLibrary(self.0) };
    }
}

struct OffregApi {
    _library: Library,
    open_hive: OrOpenHive,
    close_hive: OrCloseHive,
    open_key: OrOpenKey,
    close_key: OrCloseKey,
    enum_key: OrEnumKey,
    get_value: OrGetValue,
}

impl OffregApi {
    fn load() -> Result<Self, String> {
        let mut directory = vec![0u16; 260];
        let length = unsafe { GetSystemDirectoryW(Some(&mut directory)) } as usize;
        if length == 0 || length >= directory.len() {
            return Err("offreg is unavailable".to_string());
        }
        directory.truncate(length);
        let directory =
            String::from_utf16(&directory).map_err(|_| "offreg is unavailable".to_string())?;
        let path = wide(&format!("{}\\offreg.dll", directory));
        let module =
            unsafe { LoadLibraryExW(PCWSTR(path.as_ptr()), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
                .map_err(|_| "offreg is unavailable".to_string())?;
        let library = Library(module);
        unsafe fn symbol<T>(module: HMODULE, name: &'static [u8]) -> Result<T, String> {
            let address = unsafe { GetProcAddress(module, PCSTR(name.as_ptr())) }
                .ok_or_else(|| "offreg export is unavailable".to_string())?;
            Ok(unsafe { std::mem::transmute_copy(&address) })
        }
        unsafe {
            Ok(Self {
                open_hive: symbol(module, b"OROpenHive\0")?,
                close_hive: symbol(module, b"ORCloseHive\0")?,
                open_key: symbol(module, b"OROpenKey\0")?,
                close_key: symbol(module, b"ORCloseKey\0")?,
                enum_key: symbol(module, b"OREnumKey\0")?,
                get_value: symbol(module, b"ORGetValue\0")?,
                _library: library,
            })
        }
    }
}

struct OffregHive {
    handle: OffregHandle,
    close: OrCloseHive,
}

impl Drop for OffregHive {
    fn drop(&mut self) {
        unsafe { (self.close)(self.handle) }
    }
}

struct OffregKey {
    handle: OffregHandle,
    close: OrCloseKey,
}

impl Drop for OffregKey {
    fn drop(&mut self) {
        unsafe { (self.close)(self.handle) }
    }
}

fn offreg_open_hive(api: &OffregApi, path: &str) -> Result<OffregHive, String> {
    let path = wide(path);
    let mut handle = std::ptr::null_mut();
    let status = unsafe { (api.open_hive)(PCWSTR(path.as_ptr()), &mut handle) };
    if status != 0 {
        return Err("offline hive is unavailable".to_string());
    }
    Ok(OffregHive {
        handle,
        close: api.close_hive,
    })
}

fn offreg_open_key(api: &OffregApi, root: OffregHandle, path: &str) -> Result<OffregKey, i32> {
    let path = wide(path);
    let mut handle = std::ptr::null_mut();
    let status = unsafe { (api.open_key)(root, PCWSTR(path.as_ptr()), &mut handle) };
    if status == 0 {
        Ok(OffregKey {
            handle,
            close: api.close_key,
        })
    } else {
        Err(status)
    }
}

fn offreg_string(api: &OffregApi, key: OffregHandle, name: &str) -> Result<Option<String>, String> {
    let name = wide(name);
    let mut kind = 0u32;
    let mut size = 0u32;
    let status = unsafe {
        (api.get_value)(
            key,
            PCWSTR::null(),
            PCWSTR(name.as_ptr()),
            &mut kind,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if status == ERROR_FILE_NOT_FOUND.0 as i32 || status == ERROR_PATH_NOT_FOUND.0 as i32 {
        return Ok(None);
    }
    if status != 0 || size > MAX_REGISTRY_STRING_BYTES || size % 2 != 0 {
        return Err("invalid offline registry string".to_string());
    }
    if kind != REG_SZ.0 && kind != REG_EXPAND_SZ.0 {
        return Ok(None);
    }
    if size == 0 {
        return Ok(Some(String::new()));
    }
    let mut data = vec![0u8; size as usize];
    let status = unsafe {
        (api.get_value)(
            key,
            PCWSTR::null(),
            PCWSTR(name.as_ptr()),
            &mut kind,
            data.as_mut_ptr(),
            &mut size,
        )
    };
    if status != 0 || size as usize > data.len() || size % 2 != 0 {
        return Err("invalid offline registry string".to_string());
    }
    let units = data[..size as usize]
        .chunks_exact(2)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
        .collect::<Vec<_>>();
    let value =
        String::from_utf16(&units).map_err(|_| "invalid offline registry string".to_string())?;
    Ok(Some(value.trim_end_matches('\0').to_string()))
}

fn offreg_uninstall(api: &OffregApi, hive: OffregHandle, path: &str) -> RegistryView {
    let branch = match offreg_open_key(api, hive, path) {
        Ok(branch) => branch,
        Err(error)
            if error == ERROR_FILE_NOT_FOUND.0 as i32 || error == ERROR_PATH_NOT_FOUND.0 as i32 =>
        {
            return RegistryView::Missing;
        }
        Err(_) => return RegistryView::Error,
    };
    let mut rows = Vec::new();
    for index in 0u32.. {
        let mut name = vec![0u16; 256];
        let mut length = name.len() as u32;
        let status = unsafe {
            (api.enum_key)(
                branch.handle,
                index,
                PWSTR(name.as_mut_ptr()),
                &mut length,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if status == ERROR_NO_MORE_ITEMS.0 as i32 {
            break;
        }
        if status != 0 || length as usize >= name.len() {
            rows.push(Err("offline registry enumeration failed".to_string()));
            break;
        }
        name.truncate(length as usize);
        let subkey = match String::from_utf16(&name) {
            Ok(value) => value,
            Err(_) => {
                rows.push(Err("invalid offline registry key name".to_string()));
                continue;
            }
        };
        let item = match offreg_open_key(api, branch.handle, &subkey) {
            Ok(item) => item,
            Err(error)
                if error == ERROR_FILE_NOT_FOUND.0 as i32
                    || error == ERROR_PATH_NOT_FOUND.0 as i32 =>
            {
                continue;
            }
            Err(_) => {
                rows.push(Err("offline registry subkey is unavailable".to_string()));
                continue;
            }
        };
        let row = (|| {
            let name = offreg_string(api, item.handle, "DisplayName")?.unwrap_or_default();
            if name.is_empty() {
                return Ok(None);
            }
            Ok(Some(UninstallRecord {
                name,
                version: offreg_string(api, item.handle, "DisplayVersion")?.unwrap_or_default(),
                vendor: offreg_string(api, item.handle, "Publisher")?.unwrap_or_default(),
                reference: format!("{}\\{}", path, subkey),
                scope: "machine".to_string(),
                install_home: offreg_string(api, item.handle, "InstallHome")?,
                install_location: offreg_string(api, item.handle, "InstallLocation")?,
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

fn read_offreg(path: &str) -> OfflineRead {
    let api = match OffregApi::load() {
        Ok(api) => api,
        Err(_) => return OfflineRead::Error,
    };
    let hive = match offreg_open_hive(&api, path) {
        Ok(hive) => hive,
        Err(_) => return OfflineRead::Error,
    };
    OfflineRead::Views(
        uninstall_paths(processor_is_64_bit())
            .into_iter()
            .map(|path| offreg_uninstall(&api, hive.handle, path))
            .collect(),
    )
}

fn processor_is_64_bit() -> bool {
    super::processor_is_64_bit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unloaded_profile_falls_back_to_offreg_when_app_key_access_is_denied() {
        let profile = UserProfileFixture {
            sid: "S-1-5-21-TEST".to_string(),
            local_path: Some(r"C:\Users\Default".to_string()),
            special: false,
            loaded: false,
            views: Vec::new(),
        };

        match read_profile(&profile, false) {
            OfflineRead::Views(views) => assert!(!views.is_empty()),
            other => panic!("expected a readable offline hive, got {other:?}"),
        }
    }
}
