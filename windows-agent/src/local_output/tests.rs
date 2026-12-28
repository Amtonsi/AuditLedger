use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "auditledger-output-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("temporary test directory: {error}"),
            }
        }
    }

    fn file(&self) -> PathBuf {
        self.0.join("учебная запись.json")
    }

    fn count(&self) -> usize {
        fs::read_dir(&self.0).unwrap().count()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if let Ok(entries) = fs::read_dir(&self.0) {
            for entry in entries.flatten() {
                let _ = fs::remove_file(entry.path());
            }
        }
        let _ = fs::remove_dir(&self.0);
    }
}

const BEFORE: &[u8] = br#"{"rows":[{"id":"A"}]}"#;
const AFTER: &[u8] = br#"{"rows":[]}"#;

fn synthetic_snapshot(id: &str, repeat: usize) -> serde_json::Value {
    serde_json::json!({
        "collector": "synthetic-test/1",
        "version": env!("CARGO_PKG_VERSION"),
        "id": id,
        "captured_at": "2001-01-01T00:00:00.123456789Z",
        "rows": [
            {"label": "Сводка 📦\r\n\"пример\"".repeat(repeat)},
            {"values": [false, true, null, 0, "", [], {}, u64::MAX, 1.0e-6]}
        ]
    })
}

#[test]
fn synthetic_snapshots_round_trip_exact_bytes_and_json_types() {
    let dir = Sandbox::new();
    let path = dir.file();
    for (id, repeat) in [("large", 65_536), ("short", 0), ("next", 3)] {
        let snapshot = synthetic_snapshot(id, repeat);
        let encoded = serde_json::to_vec_pretty(&snapshot).unwrap();
        if id == "large" {
            assert!(encoded.len() > 1024 * 1024);
        }
        write_local_output(&path, &encoded).unwrap();
        let saved = fs::read(&path).unwrap();
        assert_eq!(saved.len(), encoded.len());
        assert!(saved == encoded, "snapshot bytes changed: {id}");
        let decoded: serde_json::Value = serde_json::from_slice(&saved).unwrap();
        assert!(decoded == snapshot, "snapshot values changed: {id}");
        assert_eq!(dir.count(), 1);
    }
}

#[test]
fn reader_sees_previous_snapshot_until_complete_replacement() {
    let dir = Sandbox::new();
    let path = dir.file();
    let old = serde_json::to_vec_pretty(&synthetic_snapshot("old", 1)).unwrap();
    let new = serde_json::to_vec_pretty(&synthetic_snapshot("new", 64)).unwrap();
    write_local_output(&path, &old).unwrap();
    replace_with(&path, |file| {
        let (first, last) = new.split_at(new.len() / 2);
        file.write_all(first)?;
        assert_eq!(fs::read(&path)?, old);
        file.write_all(last)?;
        assert_eq!(fs::read(&path)?, old);
        Ok(())
    })
    .unwrap();
    assert_eq!(fs::read(&path).unwrap(), new);
    assert_eq!(dir.count(), 1);
}

#[test]
fn interrupted_snapshot_can_be_retried_without_publishing_a_partial_file() {
    let dir = Sandbox::new();
    let path = dir.file();
    let old = serde_json::to_vec_pretty(&synthetic_snapshot("old", 2)).unwrap();
    let new = serde_json::to_vec_pretty(&synthetic_snapshot("new", 512)).unwrap();
    write_local_output(&path, &old).unwrap();
    let inside_utf8 = new.iter().position(|b| !b.is_ascii()).unwrap() + 1;
    for offset in [0, inside_utf8, new.len() / 2, new.len() - 1, new.len()] {
        let failure = replace_with(&path, |file| {
            file.write_all(&new[..offset])?;
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "test interruption",
            ))
        })
        .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::Interrupted);
        assert_eq!(fs::read(&path).unwrap(), old);
        assert_eq!(dir.count(), 1);
    }
    write_local_output(&path, &new).unwrap();
    assert!(fs::read(&path).unwrap() == new);
    assert_eq!(dir.count(), 1);
}

#[cfg(windows)]
#[test]
fn stream_paths_cannot_replace_existing_bytes() {
    let dir = Sandbox::new();
    let file = dir.file();
    fs::write(&file, BEFORE).unwrap();
    for suffix in [":note", ":note:$DATA", "::$DATA"] {
        let mut path = file.as_os_str().to_owned();
        path.push(suffix);
        assert!(
            write_local_output(Path::new(&path), AFTER).is_err(),
            "{suffix}"
        );
        assert_eq!(fs::read(&file).unwrap(), BEFORE);
    }
    assert_eq!(dir.count(), 1);
}

#[cfg(windows)]
#[test]
fn invalid_path_endings_cannot_alias_an_existing_file() {
    let dir = Sandbox::new();
    for suffix in [".", " ", "\\.", "\\", "/."] {
        let file = dir.file();
        fs::write(&file, BEFORE).unwrap();
        let mut path = file.as_os_str().to_owned();
        path.push(suffix);
        assert!(
            write_local_output(Path::new(&path), AFTER).is_err(),
            "{suffix:?}"
        );
        assert_eq!(fs::read(&file).unwrap(), BEFORE);
    }
    assert_eq!(dir.count(), 1);
}

#[cfg(windows)]
#[test]
fn replacing_a_file_must_not_drop_its_other_streams() {
    let dir = Sandbox::new();
    let file = dir.file();
    let mut stream = file.as_os_str().to_owned();
    stream.push(":note");
    fs::write(&file, BEFORE).unwrap();
    fs::write(&stream, b"separate bytes").unwrap();
    assert!(write_local_output(&file, AFTER).is_err());
    assert_eq!(fs::read(&stream).unwrap(), b"separate bytes");
    assert_eq!(fs::read(&file).unwrap(), BEFORE);
    assert_eq!(dir.count(), 1);
}

#[cfg(windows)]
#[test]
fn a_stream_added_during_staging_is_not_lost() {
    let dir = Sandbox::new();
    let file = dir.file();
    let mut stream = file.as_os_str().to_owned();
    stream.push(":late");
    fs::write(&file, BEFORE).unwrap();
    let result = replace_with(&file, |staging| {
        staging.write_all(AFTER)?;
        fs::write(&stream, b"late data")
    });
    assert!(result.is_err());
    assert_eq!(fs::read(&file).unwrap(), BEFORE);
    assert_eq!(fs::read(&stream).unwrap(), b"late data");
    assert_eq!(dir.count(), 1);
}

#[test]
fn writes_exact_bytes_and_replaces_longer_previous_file() {
    let dir = Sandbox::new();
    let path = dir.file();
    for contents in [BEFORE, AFTER, b"", BEFORE] {
        write_local_output(&path, contents).unwrap();
        assert_eq!(fs::read(&path).unwrap(), contents);
        assert_eq!(dir.count(), 1);
    }
}

#[test]
fn dot_relative_output_resolves_to_the_same_file() {
    let dir = Sandbox::new();
    let path = dir.file();
    let cwd = std::env::current_dir().unwrap();
    // Don't change the process working directory, even during parallel tests.
    let mut relative = PathBuf::from(".");
    for parent in cwd.ancestors() {
        if let Ok(tail) = path.strip_prefix(parent) {
            relative.push(tail);
            write_local_output(&relative, BEFORE).unwrap();
            write_local_output(&relative, AFTER).unwrap();
            assert_eq!(fs::read(path).unwrap(), AFTER);
            assert_eq!(dir.count(), 1);
            return;
        }
        relative.push("..");
    }
    // The temporary directory and current directory are on different volumes.
    write_local_output(&dir.0.join(".").join(path.file_name().unwrap()), BEFORE).unwrap();
    assert_eq!(fs::read(path).unwrap(), BEFORE);
}

#[cfg(windows)]
#[test]
fn refuses_reparse_points_and_encrypted_files() {
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    for attribute in [FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_ENCRYPTED] {
        let info = BY_HANDLE_FILE_INFORMATION {
            dwFileAttributes: attribute.0,
            nNumberOfLinks: 1,
            ..Default::default()
        };
        assert!(platform::validate_output(&info).is_err());
    }
}

#[cfg(windows)]
#[test]
#[ignore = "requires permission to create a symbolic link in the test directory"]
fn refuses_output_through_a_symbolic_link() {
    use std::os::windows::fs::symlink_file;
    let dir = Sandbox::new();
    let path = dir.file();
    let other = dir.0.join("linked");
    fs::write(&other, BEFORE).unwrap();
    symlink_file(&other, &path).unwrap();
    assert!(write_local_output(&path, AFTER).is_err());
    assert!(path.is_symlink());
    assert_eq!(fs::read(other).unwrap(), BEFORE);
}

#[test]
fn short_write_error_keeps_old_file_or_leaves_no_file() {
    let dir = Sandbox::new();
    let path = dir.file();
    let fail = |f: &mut File| -> io::Result<()> {
        f.write_all(&AFTER[..8])?;
        Err(io::Error::other("simulated write failure"))
    };
    assert!(replace_with(&path, fail).is_err());
    assert_eq!(dir.count(), 0);
    fs::write(&path, BEFORE).unwrap();
    assert!(replace_with(&path, fail).is_err());
    assert_eq!(fs::read(&path).unwrap(), BEFORE);
    assert_eq!(dir.count(), 1);
}

#[test]
fn refuses_a_hard_link_without_changing_either_name() {
    let dir = Sandbox::new();
    let path = dir.file();
    let other = dir.0.join("other");
    fs::write(&other, BEFORE).unwrap();
    fs::hard_link(&other, &path).unwrap();
    assert!(write_local_output(&path, AFTER).is_err());
    assert_eq!(fs::read(&other).unwrap(), BEFORE);
    assert_eq!(fs::read(&path).unwrap(), BEFORE);
    assert_eq!(dir.count(), 2);
}

#[test]
fn collision_with_existing_temporary_name_does_not_truncate_it() {
    let dir = Sandbox::new();
    let occupied = dir
        .0
        .join(temporary_name(NEXT_TEMP.load(Ordering::Relaxed)));
    fs::write(&occupied, BEFORE).unwrap();
    write_local_output(&dir.file(), AFTER).unwrap();
    assert_eq!(fs::read(occupied).unwrap(), BEFORE);
    assert_eq!(fs::read(dir.file()).unwrap(), AFTER);
    assert_eq!(dir.count(), 2);
}

#[test]
fn destination_appearing_mid_write_is_not_replaced() {
    let dir = Sandbox::new();
    let path = dir.file();
    let result = replace_with(&path, |file| {
        file.write_all(AFTER)?;
        fs::write(&path, BEFORE)
    });
    assert!(result.is_err());
    assert_eq!(fs::read(path).unwrap(), BEFORE);
    assert_eq!(dir.count(), 1);
}

#[cfg(windows)]
#[test]
fn locked_output_stays_intact() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = Sandbox::new();
    let path = dir.file();
    fs::write(&path, BEFORE).unwrap();
    let lock = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&path)
        .unwrap();
    assert!(write_local_output(&path, AFTER).is_err());
    drop(lock);
    assert_eq!(fs::read(path).unwrap(), BEFORE);
    assert_eq!(dir.count(), 1);
}

#[cfg(windows)]
#[test]
fn owner_only_dacl_survives_replacement() {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        SetKernelObjectSecurity, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR,
    };
    let dir = Sandbox::new();
    let path = dir.file();
    fs::write(&path, BEFORE).unwrap();
    let original = platform::access(&File::open(&path).unwrap()).unwrap();
    let file = OpenOptions::new()
        .access_mode(
            windows::Win32::Storage::FileSystem::READ_CONTROL.0
                | windows::Win32::Storage::FileSystem::WRITE_DAC.0,
        )
        .open(&path)
        .unwrap();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: fixed, NUL-terminated SDDL applied only to this test file.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            windows::core::w!("D:P(A;;FA;;;OW)"),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
        .unwrap();
        let result = SetKernelObjectSecurity(
            HANDLE(file.as_raw_handle()),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        );
        let _ = LocalFree(HLOCAL(descriptor.0));
        result.unwrap();
    }
    let protected = platform::access(&file).unwrap();
    assert_ne!(protected, original);
    drop(file);
    write_local_output(&path, AFTER).unwrap();
    assert_eq!(
        platform::access(&File::open(&path).unwrap()).unwrap(),
        protected
    );
    assert_eq!(fs::read(path).unwrap(), AFTER);
    assert_eq!(dir.count(), 1);
}
