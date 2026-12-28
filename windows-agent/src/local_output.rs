#[cfg(any(test, not(windows)))]
use std::fs;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
#[cfg(not(windows))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Publish a complete local file, never a partially written prefix.
pub fn write_local_output(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace_with(path, |file| file.write_all(bytes))
}

fn replace_with(path: &Path, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
    let path = std::env::current_dir()?.join(path);
    let parent = path.parent().ok_or_else(unsafe_path)?;
    let _parents = platform::guard_parents(parent)?;
    let previous = platform::open_existing(&path)?;
    let mut temporary = Temporary::create(parent, &path)?;
    if let Some(old) = previous.as_ref() {
        platform::preserve_access(old, &temporary.file)?;
    }
    write(&mut temporary.file)?;
    temporary.file.sync_all()?;
    #[cfg(windows)]
    if let Some(old) = previous.as_ref() {
        platform::check_streams(old)?;
    }
    let replace = previous.is_some();
    drop(previous);
    platform::publish(&temporary, &path, replace)?;
    temporary.committed = true;
    Ok(())
}

fn unsafe_path() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "unsafe output path")
}

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct Temporary {
    file: File,
    #[cfg(not(windows))]
    path: PathBuf,
    committed: bool,
}

impl Temporary {
    fn create(parent: &Path, destination: &Path) -> io::Result<Self> {
        for _ in 0..64 {
            let name = temporary_name(NEXT_TEMP.fetch_add(1, Ordering::Relaxed));
            if destination
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(&name))
            {
                continue;
            }
            let path = parent.join(name);
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            platform::configure(&mut options);
            match options.open(&path) {
                Ok(file) => {
                    return Ok(Self {
                        file,
                        #[cfg(not(windows))]
                        path,
                        committed: false,
                    })
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free temporary filename",
        ))
    }
}

fn temporary_name(sequence: u64) -> String {
    format!(".auditledger-{}-{sequence}.tmp", std::process::id())
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if !self.committed {
            platform::discard(self);
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::mem::{size_of, size_of_val};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{BOOLEAN, GENERIC_WRITE, HANDLE};
    use windows::Win32::Security::{
        GetKernelObjectSecurity, SetKernelObjectSecurity, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows::Win32::Storage::FileSystem::{
        FileDispositionInfo, FileRenameInfo, FileStreamInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx, SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        DELETE, FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_RENAME_INFO, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STREAM_INFO, FILE_WRITE_DATA,
        READ_CONTROL, WRITE_DAC,
    };

    fn handle(file: &File) -> HANDLE {
        HANDLE(file.as_raw_handle())
    }

    // Keep each directory open without FILE_SHARE_DELETE until the rename finishes.
    pub(super) fn guard_parents(parent: &Path) -> io::Result<Vec<File>> {
        if !parent.is_absolute() {
            return Err(unsafe_path());
        }
        let mut guards = Vec::new();
        for dir in parent.ancestors().collect::<Vec<_>>().into_iter().rev() {
            let file = OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES.0)
                .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
                .open(dir)?;
            let meta = file.metadata()?;
            if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
                return Err(unsafe_path());
            }
            guards.push(file);
        }
        Ok(guards)
    }

    pub(super) fn validate_output(info: &BY_HANDLE_FILE_INFORMATION) -> io::Result<()> {
        if info.nNumberOfLinks != 1
            || info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT.0 | FILE_ATTRIBUTE_ENCRYPTED.0)
                != 0
        {
            return Err(unsafe_path());
        }
        Ok(())
    }

    pub(super) fn open_existing(path: &Path) -> io::Result<Option<File>> {
        let name = path.file_name().ok_or_else(unsafe_path)?;
        // file_name() hides trailing separators and "." components.
        if name.encode_wide().any(|c| c == b':' as u16)
            || matches!(
                path.as_os_str().as_encoded_bytes().last(),
                Some(b' ' | b'.' | b'/' | b'\\')
            )
        {
            return Err(unsafe_path());
        }
        let file = match OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0 | FILE_WRITE_DATA.0 | READ_CONTROL.0)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the borrowed file stays open, and info is writable.
        unsafe { GetFileInformationByHandle(handle(&file), &mut info) }?;
        validate_output(&info)?;
        if !file.metadata()?.is_file() {
            return Err(unsafe_path());
        }
        Ok(Some(file))
    }

    pub(super) fn check_streams(old: &File) -> io::Result<()> {
        // Replacing the file would also discard any named streams. Query the
        // original handle after staging, since streams can be added meanwhile.
        // The buffer fits the default ::$DATA stream. More data or any query
        // failure must abort the replacement and leave the original untouched.
        let mut streams = [FILE_STREAM_INFO::default(); 2];
        // SAFETY: this is an aligned, writable buffer of the advertised size.
        unsafe {
            GetFileInformationByHandleEx(
                handle(old),
                FileStreamInfo,
                streams.as_mut_ptr().cast(),
                size_of_val(&streams) as u32,
            )?;
        }
        if streams[0].NextEntryOffset != 0 {
            return Err(unsafe_path());
        }
        Ok(())
    }

    pub(super) fn configure(options: &mut OpenOptions) {
        options
            .access_mode(GENERIC_WRITE.0 | DELETE.0 | READ_CONTROL.0 | WRITE_DAC.0)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
    }

    // Self-relative security descriptors are DWORD-aligned. Fail closed if the
    // owner or DACL cannot be preserved, before writing any user bytes.
    pub(super) fn access(file: &File) -> io::Result<Vec<u32>> {
        let flags = (OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION).0;
        let mut size = 0;
        // SAFETY: pass a null buffer only for sizing. The second call uses
        // the required byte count and an aligned buffer of at least that size.
        unsafe {
            let _ = GetKernelObjectSecurity(
                handle(file),
                flags,
                PSECURITY_DESCRIPTOR::default(),
                0,
                &mut size,
            );
            if size == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut data = vec![0u32; (size as usize).div_ceil(4)];
            GetKernelObjectSecurity(
                handle(file),
                flags,
                PSECURITY_DESCRIPTOR(data.as_mut_ptr().cast()),
                size,
                &mut size,
            )?;
            Ok(data)
        }
    }

    pub(super) fn preserve_access(old: &File, new: &File) -> io::Result<()> {
        let mut descriptor = access(old)?;
        if descriptor != access(new)? {
            // SAFETY: the descriptor came from GetKernelObjectSecurity and
            // remains allocated during the call.
            unsafe {
                SetKernelObjectSecurity(
                    handle(new),
                    DACL_SECURITY_INFORMATION,
                    PSECURITY_DESCRIPTOR(descriptor.as_mut_ptr().cast()),
                )?;
            }
            if descriptor != access(new)? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "output access changed",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn publish(temp: &Temporary, path: &Path, replace: bool) -> io::Result<()> {
        let name: Vec<u16> = path.as_os_str().encode_wide().collect();
        if name.len() > 32767 || name.contains(&0) {
            return Err(unsafe_path());
        }
        let size = size_of::<FILE_RENAME_INFO>() + size_of_val(&name[..]);
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: FILE_RENAME_INFO is pointer-aligned with a trailing UTF-16
        // array. The allocation includes the header, name and padding. Rename
        // the exact open handle, without closing or reopening the temp path.
        unsafe {
            (*info).Anonymous.ReplaceIfExists = BOOLEAN(u8::from(replace));
            (*info).FileNameLength = size_of_val(&name[..]) as u32;
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                std::ptr::addr_of_mut!((*info).FileName).cast(),
                name.len(),
            );
            SetFileInformationByHandle(
                handle(&temp.file),
                FileRenameInfo,
                info.cast(),
                size as u32,
            )?;
        }
        Ok(())
    }

    pub(super) fn discard(temp: &Temporary) {
        let info = FILE_DISPOSITION_INFO {
            DeleteFile: BOOLEAN(1),
        };
        // SAFETY: the buffer describes deletion of this still-open handle only.
        unsafe {
            let _ = SetFileInformationByHandle(
                handle(&temp.file),
                FileDispositionInfo,
                std::ptr::addr_of!(info).cast(),
                size_of_val(&info) as u32,
            );
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    pub(super) fn guard_parents(parent: &Path) -> io::Result<()> {
        for dir in parent.ancestors() {
            if !fs::symlink_metadata(dir)?.is_dir() {
                return Err(unsafe_path());
            }
        }
        Ok(())
    }

    pub(super) fn open_existing(path: &Path) -> io::Result<Option<File>> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() && meta.nlink() == 1 => {
                let file = OpenOptions::new().write(true).open(path)?;
                let opened = file.metadata()?;
                if meta.ino() != opened.ino() || meta.dev() != opened.dev() {
                    return Err(unsafe_path());
                }
                Ok(Some(file))
            }
            Ok(_) => Err(unsafe_path()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn configure(options: &mut OpenOptions) {
        options.mode(0o600);
    }

    pub(super) fn preserve_access(old: &File, new: &File) -> io::Result<()> {
        let meta = old.metadata()?;
        if new.metadata()?.uid() != meta.uid() {
            return Err(unsafe_path());
        }
        use std::os::unix::fs::PermissionsExt;
        new.set_permissions(fs::Permissions::from_mode(meta.mode() & 0o600))
    }

    pub(super) fn publish(temp: &Temporary, path: &Path, replace: bool) -> io::Result<()> {
        let opened = temp.file.metadata()?;
        let named = fs::symlink_metadata(&temp.path)?;
        if opened.ino() != named.ino() || opened.dev() != named.dev() || named.nlink() != 1 {
            return Err(unsafe_path());
        }
        if replace {
            fs::rename(&temp.path, path)
        } else {
            fs::hard_link(&temp.path, path)?;
            let _ = fs::remove_file(&temp.path);
            Ok(())
        }
    }

    pub(super) fn discard(temp: &Temporary) {
        if let (Ok(opened), Ok(named)) = (temp.file.metadata(), fs::symlink_metadata(&temp.path)) {
            if opened.ino() == named.ino() && opened.dev() == named.dev() {
                let _ = fs::remove_file(&temp.path);
            }
        }
    }
}

#[cfg(test)]
mod tests;
