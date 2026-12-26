use crate::inventory::{basic::SoftwareRecord, pe_architecture};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Error, ErrorKind, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex, Once};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const DEFAULT_WALK_WORKERS: usize = 2;
pub const MAX_WALK_WORKERS: usize = 4;

pub const MAX_CURSOR_FRAMES: usize = 128;
pub const MAX_LOCAL_PATH: usize = 384;
pub const MAX_DIRECTORY_ENTRIES: usize = 4096;
pub const MAX_PASS_RECORDS: usize = 512;
pub const MAX_TEXTFILECONTENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_WALK_FAILURES: usize = 64;
// Отдельный предел каждого file-walk pass: 8 MiB даёт 60% запаса к прежним 5 MiB.
const FILE_WALK_SOFTWARE_BYTE_LIMIT: usize = 8 * 1024 * 1024;

#[derive(Debug, Default)]
struct FileWalkSoftwareBudget {
    estimated_bytes: usize,
}

impl FileWalkSoftwareBudget {
    fn charge(&mut self, record: &SoftwareRecord) -> bool {
        let size = 220
            + 6 * (record.name.encode_utf16().count()
                + record.version.encode_utf16().count()
                + record.vendor.encode_utf16().count()
                + record.reference.encode_utf16().count()
                + record.scope.encode_utf16().count())
            + record
                .install_home
                .as_deref()
                .map_or(0, |value| 24 + 6 * value.encode_utf16().count())
            + record
                .install_location
                .as_deref()
                .map_or(0, |value| 24 + 6 * value.encode_utf16().count())
            + record
                .product_version
                .as_deref()
                .map_or(0, |value| 24 + 6 * value.encode_utf16().count())
            + record
                .file_version
                .as_deref()
                .map_or(0, |value| 24 + 6 * value.encode_utf16().count());
        if self.estimated_bytes.saturating_add(size) > FILE_WALK_SOFTWARE_BYTE_LIMIT {
            return false;
        }
        self.estimated_bytes += size;
        true
    }
}

// Между continuation passes дедуплицируются только уже принятые пути.
pub(crate) type SeenProducts = HashSet<String>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WalkFailure {
    pub operation: &'static str,
    pub path: String,
    pub raw_os_error: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CursorFrame {
    pub path: String,
    pub after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub version: u32,
    pub stamp: String,
    pub root: usize,
    pub frames: Vec<CursorFrame>,
}

impl Cursor {
    fn valid_shape(&self) -> bool {
        if self.version != 1
            || self.stamp.len() != 64
            || !self
                .stamp
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            || self.root >= 26
            || self.frames.is_empty()
            || self.frames.len() > MAX_CURSOR_FRAMES
            || self.frames[0].path.len() != 3
        {
            return false;
        }
        for (index, frame) in self.frames.iter().enumerate() {
            if !local_path(&frame.path)
                || (!frame.after.is_empty() && !local_name(&frame.after))
                || index > 0
                    && (dirname(&frame.path) != self.frames[index - 1].path
                        || basename(&frame.path) != self.frames[index - 1].after)
            {
                return false;
            }
        }
        true
    }

    pub fn resumes(&self, roots: &[WalkRoot], stamp: &str) -> bool {
        self.valid_shape()
            && self.stamp == stamp
            && roots.get(self.root).map(|root| root.path.as_str())
                == self.frames.first().map(|frame| frame.path.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct WalkRoot {
    pub path: String,
    pub serial: u32,
    pub mount: PathBuf,
}

impl WalkRoot {
    pub fn new(path: &str, serial: u32, mount: PathBuf) -> Self {
        Self {
            path: path.to_string(),
            serial,
            mount,
        }
    }
}

#[derive(Debug)]
pub struct WalkLimits {
    pub deadline: Instant,
    pub directory_entries: usize,
    pub records: usize,
}

impl WalkLimits {
    pub fn seconds(seconds: u64) -> Self {
        Self {
            deadline: Instant::now() + Duration::from_secs(seconds),
            directory_entries: MAX_DIRECTORY_ENTRIES,
            records: MAX_PASS_RECORDS,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WalkStopReason {
    DirectoryBatch,
    RecordCount,
    RecordBytes,
    Deadline,
    #[default]
    Complete,
}

#[derive(Debug, Default)]
pub struct WalkOutcome {
    pub files_seen: u64,
    pub directories_seen: u64,
    pub binaries_seen: u64,
    pub reparse_skipped: u64,
    pub errors: u64,
    pub access_denied: u64,
    pub failures: Vec<WalkFailure>,
    pub failures_dropped: u64,
    pub limited: bool,
    pub records_limited: bool,
    pub stop_reason: WalkStopReason,
    pub directory_batches: u64,
    pub directory_entries_scanned: u64,
    pub elapsed_ms: u64,
    pub directory_entry_limit: usize,
    pub record_limit: usize,
    pub worker_count: usize,
    pub worker_queue_capacity: usize,
    pub max_in_flight: usize,
    pub entry_tasks: u64,
    pub directory_metadata_ms: u64,
    pub enumeration_ms: u64,
    pub entry_metadata_ms: u64,
    pub textfilecontent_ms: u64,
    pub evidence_ms: u64,
    pub dispatch_wait_ms: u64,
    pub result_wait_ms: u64,
    pub pe_files_opened: u64,
    pub pe_open_skipped: u64,
    pub resumed: bool,
    pub roots: Vec<String>,
    pub software: Vec<SoftwareRecord>,
    pub textfilecontent54: BTreeMap<String, serde_json::Value>,
    pub next: Option<Cursor>,
}

fn local_name(value: &str) -> bool {
    let length = value.encode_utf16().count();
    !value.is_empty()
        && length <= 255
        && !value.ends_with([' ', '.'])
        && !value.chars().any(|character| {
            character <= '\u{1f}' || character == '\u{7f}' || "\\/:*?\"<>|".contains(character)
        })
        && !matches!(
            value
                .split('.')
                .next()
                .unwrap_or("")
                .to_ascii_uppercase()
                .as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
}

fn local_path(value: &str) -> bool {
    if value.encode_utf16().count() > MAX_LOCAL_PATH || value.len() < 3 {
        return false;
    }
    let bytes = value.as_bytes();
    bytes[1] == b':'
        && bytes[0].is_ascii_alphabetic()
        && bytes[2] == b'\\'
        && (value.len() == 3 || value[3..].split('\\').all(local_name))
}

fn dirname(value: &str) -> String {
    if value.len() == 3 {
        return value.to_string();
    }
    value
        .rsplit_once('\\')
        .map(|(parent, _)| {
            if parent.len() == 2 && parent.as_bytes()[1] == b':' {
                format!("{}\\", parent)
            } else {
                parent.trim_end_matches('\\').to_string()
            }
        })
        .unwrap_or_default()
}

fn basename(value: &str) -> String {
    value.rsplit('\\').next().unwrap_or("").to_string()
}

pub fn parse_cursor(value: Option<&serde_json::Value>) -> Result<Option<Cursor>, String> {
    let Some(value) = value else { return Ok(None) };
    if value.is_null() || value.as_object().is_some_and(|object| object.is_empty()) {
        return Ok(None);
    }
    let cursor: Cursor = serde_json::from_value(value.clone())
        .map_err(|_| "invalid file walk cursor".to_string())?;
    if !cursor.valid_shape() {
        return Err("invalid file walk cursor".to_string());
    }
    Ok(Some(cursor))
}

pub fn disk_stamp(host: &str, build: &str, revision: Option<u32>, roots: &[WalkRoot]) -> String {
    let identity = serde_json::json!([
        host,
        build,
        revision,
        roots
            .iter()
            .map(|root| serde_json::json!([root.path, format!("{:08X}", root.serial)]))
            .collect::<Vec<_>>()
    ]);
    let digest = Sha256::digest(serde_json::to_string(&identity).unwrap().as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(windows)]
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
pub fn fixed_roots() -> Result<Vec<WalkRoot>, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW};
    let mut roots = Vec::new();
    for letter in b'A'..=b'Z' {
        let path = format!("{}:\\", char::from(letter));
        let wide_path = wide(&path);
        if unsafe { GetDriveTypeW(PCWSTR(wide_path.as_ptr())) } != 3 {
            continue;
        }
        let mut serial = 0u32;
        unsafe {
            GetVolumeInformationW(
                PCWSTR(wide_path.as_ptr()),
                None,
                Some(&mut serial),
                None,
                None,
                None,
            )
            .map_err(|_| "fixed drive serial is unavailable".to_string())?;
        }
        roots.push(WalkRoot::new(&path, serial, PathBuf::from(&path)));
    }
    if roots.is_empty() {
        return Err("no fixed drives are available".to_string());
    }
    Ok(roots)
}

#[derive(Debug)]
struct BatchEntry {
    name: OsString,
    is_dir: bool,
}

#[derive(Debug)]
struct Frame {
    cursor: CursorFrame,
    entries: Option<Vec<BatchEntry>>,
    index: usize,
    capped: bool,
}

impl From<CursorFrame> for Frame {
    fn from(cursor: CursorFrame) -> Self {
        Self {
            cursor,
            entries: None,
            index: 0,
            capped: false,
        }
    }
}

struct BatchSelector {
    after: OsString,
    limit: usize,
    entries: Vec<BatchEntry>,
    has_more: bool,
}

impl BatchSelector {
    fn new(after: OsString, limit: usize) -> Self {
        Self {
            after,
            limit,
            entries: Vec::new(),
            has_more: false,
        }
    }

    fn push(&mut self, name: OsString, is_dir: bool) {
        if self.limit == 0 || ordinal(&name) <= ordinal(&self.after) {
            return;
        }
        if self.entries.len() < self.limit {
            let position = self
                .entries
                .binary_search_by(|probe| ordinal(&probe.name).cmp(&ordinal(&name)))
                .unwrap_or_else(|position| position);
            self.entries.insert(position, BatchEntry { name, is_dir });
            return;
        }
        self.has_more = true;
        if ordinal(&name) < ordinal(&self.entries.last().unwrap().name) {
            let position = self
                .entries
                .binary_search_by(|probe| ordinal(&probe.name).cmp(&ordinal(&name)))
                .unwrap_or_else(|position| position);
            self.entries.insert(position, BatchEntry { name, is_dir });
            self.entries.pop();
        }
    }

    fn finish(self) -> (Vec<BatchEntry>, bool) {
        (self.entries, self.has_more)
    }
}

#[cfg(test)]
fn select_batch<I>(names: I, after: &OsStr, limit: usize) -> (Vec<OsString>, bool)
where
    I: IntoIterator<Item = OsString>,
{
    let mut selector = BatchSelector::new(after.to_os_string(), limit);
    for name in names {
        selector.push(name, false);
    }
    let (entries, has_more) = selector.finish();
    (
        entries.into_iter().map(|entry| entry.name).collect(),
        has_more,
    )
}

#[cfg(windows)]
fn ordinal(value: &OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    value.encode_wide().collect()
}

#[cfg(not(windows))]
fn ordinal(value: &OsStr) -> Vec<u16> {
    value.to_string_lossy().encode_utf16().collect()
}

fn is_reparse(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

fn actual_path(root: &WalkRoot, logical: &str) -> PathBuf {
    let relative = logical.strip_prefix(&root.path).unwrap_or("");
    root.mount.join(relative)
}

fn record_failure(
    outcome: &mut WalkOutcome,
    operation: &'static str,
    path: &str,
    raw_os_error: Option<i32>,
) {
    if outcome.failures.len() < MAX_WALK_FAILURES {
        outcome.failures.push(WalkFailure {
            operation,
            path: path.to_string(),
            raw_os_error,
        });
    } else {
        outcome.failures_dropped += 1;
    }
}

fn read_error(
    outcome: &mut WalkOutcome,
    operation: &'static str,
    path: &str,
    error: &std::io::Error,
) {
    outcome.errors += 1;
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        outcome.access_denied += 1;
    }
    record_failure(outcome, operation, path, error.raw_os_error());
}

fn local_error(outcome: &mut WalkOutcome, operation: &'static str, path: &str) {
    outcome.errors += 1;
    record_failure(outcome, operation, path, None);
}

fn textfilecontent_candidate(path: &Path) -> bool {
    path.file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("sqlite3.dll")
                || name.eq_ignore_ascii_case("build-history.txt")
                || name.eq_ignore_ascii_case("About.properties")
                || name.eq_ignore_ascii_case("release")
                || name.eq_ignore_ascii_case("channel-prefs.js")
                || name.eq_ignore_ascii_case("product.conf")
        })
}

fn read_bounded_text(path: &Path) -> std::io::Result<Vec<String>> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_TEXTFILECONTENT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_TEXTFILECONTENT_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "textfilecontent exceeds the byte limit",
        ));
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines().map(str::to_owned).collect::<Vec<_>>();
    if text.ends_with('\n') {
        lines.push(String::new());
    }
    Ok(lines)
}

fn read_textfilecontent(path: &Path) -> std::io::Result<Option<Vec<String>>> {
    if !textfilecontent_candidate(path) {
        return Ok(None);
    }
    read_bounded_text(path).map(Some)
}

const COMPOSER_FILE_SUFFIX: &str = r"\AppData\Roaming\Composer\vendor\composer\installed.json";
const WEBLOGIC_REGISTRY_REFERENCE: &str = r"C:\AuditLedger\OVAL\obj-50215.registry";
const MAX_COMPOSER_PROFILES: usize = 32;
const MAX_COMPOSER_PROFILE_DEPTH: usize = 32;

fn read_scoped_file(root: &WalkRoot, logical: &str) -> std::io::Result<Option<Vec<String>>> {
    let mut path = root.mount.clone();
    let components = logical[3..].split('\\').collect::<Vec<_>>();
    for (index, component) in components.iter().enumerate() {
        path.push(component);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if is_reparse(&metadata) => {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "scoped path contains a reparse point",
                ));
            }
            Ok(metadata) if index + 1 < components.len() && !metadata.is_dir() => {
                return Ok(None);
            }
            Ok(metadata) if index + 1 == components.len() && !metadata.is_file() => {
                return Ok(None);
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        }
    }
    read_bounded_text(&path).map(Some)
}

fn weblogic_xml_path(display_icon: &str) -> Option<String> {
    if !local_path(display_icon) {
        return None;
    }
    let prefix = display_icon.strip_suffix("uninstall.ico")?;
    if prefix.is_empty() {
        return None;
    }
    let path = format!("{prefix}wls_uninstall.xml");
    local_path(&path).then_some(path)
}

fn collect_weblogic_scoped(
    roots: &[WalkRoot],
    registry: Result<Option<String>, ()>,
    outcome: &mut WalkOutcome,
) {
    let display_icon = match registry {
        Ok(Some(value)) => {
            outcome.textfilecontent54.insert(
                WEBLOGIC_REGISTRY_REFERENCE.to_owned(),
                serde_json::json!({"status":"complete", "type":"reg_sz", "value":value.clone(), "lines":[value.clone()]}),
            );
            Some(value)
        }
        Ok(None) => {
            outcome.textfilecontent54.insert(
                WEBLOGIC_REGISTRY_REFERENCE.to_owned(),
                serde_json::json!({"status":"absent"}),
            );
            None
        }
        Err(()) => {
            outcome.textfilecontent54.insert(
                WEBLOGIC_REGISTRY_REFERENCE.to_owned(),
                serde_json::json!({"status":"unavailable", "reason":"registry_read"}),
            );
            None
        }
    };
    let Some(logical) = display_icon.and_then(|value| weblogic_xml_path(&value)) else {
        return;
    };
    let Some(root) = roots.iter().find(|root| {
        root.path.len() == 3
            && root.path.as_bytes()[0].to_ascii_uppercase()
                == logical.as_bytes()[0].to_ascii_uppercase()
            && root.path.as_bytes()[1] == logical.as_bytes()[1]
            && logical.as_bytes()[2] == b'\\'
    }) else {
        outcome.textfilecontent54.insert(
            logical,
            serde_json::json!({"status":"unavailable", "reason":"outside_scope"}),
        );
        return;
    };
    match read_scoped_file(root, &logical) {
        Ok(Some(lines)) => {
            outcome.textfilecontent54.insert(
                logical,
                serde_json::json!({"status":"complete", "lines":lines}),
            );
        }
        Ok(None) => {
            outcome
                .textfilecontent54
                .insert(logical, serde_json::json!({"status":"absent"}));
        }
        Err(error) => {
            read_error(outcome, "weblogic_read", &logical, &error);
            outcome.textfilecontent54.insert(
                logical,
                serde_json::json!({
                    "status":"unavailable",
                    "reason":if error.kind() == ErrorKind::PermissionDenied { "access_denied" } else { "read_failed" },
                }),
            );
        }
    }
}

fn collect_composer_at_profiles(
    roots: &[WalkRoot],
    profiles: &[String],
    outcome: &mut WalkOutcome,
) -> Result<(), String> {
    if profiles.len() > MAX_COMPOSER_PROFILES {
        return Err("composer profile scope is limited".to_string());
    }
    let mut planned = Vec::new();
    let mut seen = HashSet::new();
    for profile in profiles {
        let depth = if profile.len() == 3 {
            0
        } else {
            profile.get(3..).unwrap_or("").split('\\').count()
        };
        if depth > MAX_COMPOSER_PROFILE_DEPTH || !local_path(profile) {
            return Err("composer profile path is outside the bounded scope".to_string());
        }
        let Some(root) = roots.iter().find(|root| {
            root.path.len() == 3
                && profile.len() >= 3
                && root.path.as_bytes()[0].to_ascii_uppercase()
                    == profile.as_bytes()[0].to_ascii_uppercase()
                && root.path.as_bytes()[1] == profile.as_bytes()[1]
                && profile.as_bytes()[2] == b'\\'
        }) else {
            return Err("composer profile drive is outside the walk scope".to_string());
        };
        let logical = format!("{}{}{}", root.path, &profile[3..], COMPOSER_FILE_SUFFIX);
        if !local_path(&logical) || !seen.insert(logical.to_lowercase()) {
            if !local_path(&logical) {
                return Err("composer file path is outside the bounded scope".to_string());
            }
            continue;
        }
        planned.push((root, logical));
    }
    for (root, logical) in planned {
        match read_scoped_file(root, &logical) {
            Ok(Some(lines)) => {
                outcome.textfilecontent54.insert(
                    logical,
                    serde_json::json!({"status":"complete", "lines":lines}),
                );
            }
            Ok(None) => {
                outcome
                    .textfilecontent54
                    .insert(logical, serde_json::json!({"status":"absent"}));
            }
            Err(error) => {
                read_error(outcome, "composer_read", &logical, &error);
                outcome.textfilecontent54.insert(
                    logical,
                    serde_json::json!({
                        "status":"unavailable",
                        "reason":if error.kind() == ErrorKind::PermissionDenied { "access_denied" } else { "read_failed" },
                    }),
                );
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
const COMPOSER_PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

#[cfg(windows)]
struct ComposerRegistryKey(windows::Win32::System::Registry::HKEY);

#[cfg(windows)]
impl ComposerRegistryKey {
    fn open(
        root: windows::Win32::System::Registry::HKEY,
        path: &str,
    ) -> Result<Self, windows::Win32::Foundation::WIN32_ERROR> {
        use windows::core::PCWSTR;
        use windows::Win32::System::Registry::{
            RegOpenKeyExW, HKEY, KEY_READ, KEY_WOW64_64KEY, REG_SAM_FLAGS,
        };
        let path = wide(path);
        let mut handle = HKEY::default();
        let status = unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR(path.as_ptr()),
                0,
                REG_SAM_FLAGS(KEY_READ.0 | KEY_WOW64_64KEY.0),
                &mut handle,
            )
        };
        if status.0 == 0 {
            Ok(Self(handle))
        } else {
            Err(status)
        }
    }

    fn profile_path(&self) -> Result<Option<String>, String> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
        use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
        use windows::Win32::System::Registry::{
            RegQueryValueExW, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
        };
        const MAX_REGISTRY_STRING_BYTES: u32 = 65536;
        let name = wide("ProfileImagePath");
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
        if status.0 != 0
            || size > MAX_REGISTRY_STRING_BYTES
            || size % 2 != 0
            || kind != REG_SZ && kind != REG_EXPAND_SZ
        {
            return Err("invalid Composer profile registry string".to_string());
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
        if status.0 != 0 || size as usize > data.len() || size % 2 != 0 {
            return Err("invalid Composer profile registry string".to_string());
        }
        let units = data[..size as usize]
            .chunks_exact(2)
            .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
            .collect::<Vec<_>>();
        let value = String::from_utf16(&units)
            .map_err(|_| "invalid Composer profile registry string".to_string())?;
        let value = value.trim_end_matches('\0');
        let required = unsafe { ExpandEnvironmentStringsW(PCWSTR(wide(value).as_ptr()), None) };
        if required == 0 || required > 1024 {
            return Err("Composer profile expansion is unavailable".to_string());
        }
        let mut expanded = vec![0u16; required as usize];
        let written =
            unsafe { ExpandEnvironmentStringsW(PCWSTR(wide(value).as_ptr()), Some(&mut expanded)) };
        if written == 0 || written > required {
            return Err("Composer profile expansion is unavailable".to_string());
        }
        expanded.truncate(written as usize);
        let expanded = String::from_utf16(&expanded)
            .map_err(|_| "invalid expanded Composer profile path".to_string())?;
        let expanded = expanded.trim_end_matches('\0').to_owned();
        if expanded.is_empty() {
            return Err("empty Composer profile path".to_string());
        }
        Ok(Some(expanded))
    }
    fn display_icon(&self) -> Result<Option<String>, ()> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
        use windows::Win32::System::Registry::{RegQueryValueExW, REG_SZ, REG_VALUE_TYPE};
        const MAX_ICON_BYTES: u32 = 4096;
        let name = wide("DisplayIcon");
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
        if status.0 != 0 || kind != REG_SZ || size > MAX_ICON_BYTES || size % 2 != 0 {
            return Err(());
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
        if status.0 != 0 || kind != REG_SZ || size as usize > data.len() || size % 2 != 0 {
            return Err(());
        }
        let units = data[..size as usize]
            .chunks_exact(2)
            .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
            .collect::<Vec<_>>();
        let value = String::from_utf16(&units).map_err(|_| ())?;
        Ok(Some(value.trim_end_matches('\0').to_owned()))
    }
}

#[cfg(windows)]
impl Drop for ComposerRegistryKey {
    fn drop(&mut self) {
        let _ = unsafe { windows::Win32::System::Registry::RegCloseKey(self.0) };
    }
}

#[cfg(windows)]
fn composer_profile_paths() -> Result<Vec<String>, String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND,
    };
    use windows::Win32::System::Registry::{RegEnumKeyExW, HKEY_LOCAL_MACHINE};
    let profiles = ComposerRegistryKey::open(HKEY_LOCAL_MACHINE, COMPOSER_PROFILE_LIST)
        .map_err(|_| "Composer ProfileList is unavailable".to_string())?;
    let mut result = Vec::new();
    for index in 0..=MAX_COMPOSER_PROFILES as u32 {
        let mut name = vec![0u16; 256];
        let mut length = name.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                profiles.0,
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
            return Ok(result);
        }
        if status.0 != 0 || length as usize >= name.len() || result.len() >= MAX_COMPOSER_PROFILES {
            return Err("Composer ProfileList enumeration is limited".to_string());
        }
        name.truncate(length as usize);
        let subkey = String::from_utf16(&name)
            .map_err(|_| "invalid Composer ProfileList key".to_string())?;
        let profile = match ComposerRegistryKey::open(profiles.0, &subkey) {
            Ok(profile) => profile,
            Err(error) if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND => {
                continue;
            }
            Err(_) => return Err("Composer profile key is unavailable".to_string()),
        };
        if let Some(path) = profile.profile_path()? {
            result.push(path);
        }
    }
    Err("Composer ProfileList enumeration is limited".to_string())
}

#[cfg(windows)]
fn weblogic_registry() -> Result<Option<String>, ()> {
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
    use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
    const KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Oracle WebLogic";
    match ComposerRegistryKey::open(HKEY_LOCAL_MACHINE, KEY) {
        Ok(key) => key.display_icon(),
        Err(error) if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND => Ok(None),
        Err(_) => Err(()),
    }
}

#[cfg(windows)]
fn native_composer_scope(roots: &[WalkRoot]) -> bool {
    roots
        .iter()
        .all(|root| root.mount == PathBuf::from(&root.path))
}

fn binary_extension(path: &Path) -> bool {
    path.extension()
        .and_then(OsStr::to_str)
        .map(|extension| {
            matches!(
                extension.to_ascii_lowercase().as_str(),
                "exe" | "dll" | "sys" | "ocx" | "cpl" | "scr" | "com" | "drv"
            )
        })
        .unwrap_or(false)
}

fn windows_virtual_memory_file(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && ["pagefile.sys", "swapfile.sys", "hiberfil.sys"]
            .iter()
            .any(|name| path[3..].eq_ignore_ascii_case(name))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileEvidence {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) vendor: String,
    pub(crate) architecture: Option<String>,
    pub(crate) product_version: Option<String>,
    pub(crate) file_version: Option<String>,
}

#[derive(Debug)]
pub(crate) struct EvidenceError {
    pub(crate) access_denied: bool,
    operation: &'static str,
    raw_os_error: Option<i32>,
}

impl EvidenceError {
    fn new(operation: &'static str, error: &std::io::Error) -> Self {
        Self {
            access_denied: error.kind() == std::io::ErrorKind::PermissionDenied,
            operation,
            raw_os_error: error.raw_os_error(),
        }
    }

    fn other(operation: &'static str) -> Self {
        Self {
            access_denied: false,
            operation,
            raw_os_error: None,
        }
    }
}

fn evidence_error(outcome: &mut WalkOutcome, path: &str, error: EvidenceError) {
    outcome.errors += 1;
    if error.access_denied {
        outcome.access_denied += 1;
    }
    record_failure(outcome, error.operation, path, error.raw_os_error);
}

#[cfg(windows)]
fn version_query(data: &[u8], query: &str) -> Option<(*const core::ffi::c_void, u32)> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::VerQueryValueW;
    let query = wide(query);
    let mut buffer = std::ptr::null_mut();
    let mut length = 0u32;
    let queried = unsafe {
        VerQueryValueW(
            data.as_ptr().cast_mut().cast(),
            PCWSTR(query.as_ptr()),
            &mut buffer,
            &mut length,
        )
    };
    if queried.as_bool() && !buffer.is_null() && length > 0 && (length as usize) <= data.len() {
        Some((buffer, length))
    } else {
        None
    }
}

#[cfg(windows)]
fn version_string(data: &[u8], translations: &[String], name: &str) -> Option<String> {
    for translation in translations {
        let query = format!("\\StringFileInfo\\{translation}\\{name}");
        let Some((buffer, length)) = version_query(data, &query) else {
            continue;
        };
        if length as usize > 32768 {
            return None;
        }
        let units = unsafe { std::slice::from_raw_parts(buffer.cast::<u16>(), length as usize) };
        if let Ok(value) = String::from_utf16(units) {
            let value = value.trim_end_matches('\0').trim().to_string();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

#[cfg(windows)]
fn fixed_file_version(data: &[u8]) -> Option<String> {
    let (buffer, length) = version_query(data, "\\")?;
    if length != 52 {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(buffer.cast::<u8>(), length as usize) };
    let word = |offset: usize| -> Option<u32> {
        Some(u32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?))
    };
    if word(0)? != 0xFEEF04BD {
        return None;
    }
    let ms = word(8)?;
    let ls = word(12)?;
    Some(format!(
        "{}.{}.{}.{}",
        ms >> 16,
        ms & 0xffff,
        ls >> 16,
        ls & 0xffff
    ))
}

// Some localized FileVersion labels are e.g. "4.2 Build 7". The label
// is not a four-part version and the suffix is not a revision number.
#[cfg(windows)]
fn decorated_version_prefix(raw: &str) -> Option<&str> {
    let mut words = raw.split_ascii_whitespace();
    let (prefix, label, number) = (words.next()?, words.next()?, words.next()?);
    let (major, minor) = prefix.split_once('.')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    (digits(major)
        && digits(minor)
        && label.bytes().all(|c| c.is_ascii_alphabetic())
        && digits(number)
        && words.next().is_none())
    .then_some(prefix)
}

#[cfg(windows)]
pub(crate) fn read_file_evidence(path: &Path) -> Result<Option<FileEvidence>, EvidenceError> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW};
    let mut file =
        fs::File::open(path).map_err(|error| EvidenceError::new("evidence_open", &error))?;
    let wide_path = wide(&path.to_string_lossy());
    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide_path.as_ptr()), None) };
    if size == 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::PermissionDenied || error.raw_os_error() == Some(32)
        {
            return Err(EvidenceError::new("evidence_open", &error));
        }
        return Ok(None);
    }
    if size > 1024 * 1024 {
        return Err(EvidenceError::other("version_info_size"));
    }
    let mut data = vec![0u8; size as usize];
    unsafe {
        GetFileVersionInfoW(
            PCWSTR(wide_path.as_ptr()),
            0,
            size,
            data.as_mut_ptr().cast(),
        )
    }
    .map_err(|_| EvidenceError::new("version_info_read", &std::io::Error::last_os_error()))?;
    let mut translations = Vec::new();
    if let Some((buffer, length)) = version_query(&data, "\\VarFileInfo\\Translation") {
        if length <= 256 && length % 4 == 0 {
            let values =
                unsafe { std::slice::from_raw_parts(buffer.cast::<u32>(), (length / 4) as usize) };
            translations.extend(
                values
                    .iter()
                    .map(|value| format!("{:04x}{:04x}", value & 0xffff, value >> 16)),
            );
        }
    }
    if translations.is_empty() {
        translations.push("040904b0".to_string());
    }
    let Some(name) = version_string(&data, &translations, "ProductName") else {
        return Ok(None);
    };
    let product_version = version_string(&data, &translations, "ProductVersion");
    let translated = version_string(&data, &translations, "FileVersion");
    if translated.is_none() && product_version.is_none() {
        return Ok(None);
    }
    let raw = translated.as_deref().unwrap_or("");
    let numeric = || fixed_file_version(&data).filter(|value| value != "0.0.0.0");
    let fixed = if raw.contains('(') {
        numeric()
    } else if let Some(prefix) = decorated_version_prefix(raw) {
        numeric().filter(|full| full.strip_prefix(prefix).is_some_and(|tail| tail.starts_with('.')))
    } else {
        None
    };
    let file_version = if fixed.is_some() { translated.clone() } else { None };
    // A ProductVersion-only resource still identifies the product. It gives
    // no translated FileVersion. Leave that comparison unavailable.
    let version = fixed.or(translated).unwrap_or_default();
    let vendor = version_string(&data, &translations, "CompanyName").unwrap_or_default();
    let architecture = pe_architecture(&mut file).map(str::to_string);
    Ok(Some(FileEvidence {
        name,
        version,
        vendor,
        architecture,
        product_version,
        file_version,
    }))
}

#[cfg(not(windows))]
fn read_file_evidence(_path: &Path) -> Result<Option<FileEvidence>, EvidenceError> {
    Ok(None)
}

#[derive(Debug)]
struct EntryJob {
    sequence: usize,
    logical: String,
    path: PathBuf,
    name: OsString,
    binary: bool,
    inspect_file: bool,
}

#[derive(Debug, Clone, Copy)]
enum EntryKind {
    Reparse,
    Directory,
    File,
}

#[derive(Debug)]
struct EntryResult {
    job: EntryJob,
    kind: std::io::Result<EntryKind>,
    text: Option<std::io::Result<Option<Vec<String>>>>,
    evidence: Option<Result<Option<FileEvidence>, EvidenceError>>,
    metadata_ms: u64,
    text_ms: u64,
    evidence_ms: u64,
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn process_entry(job: EntryJob) -> EntryResult {
    let metadata_started = Instant::now();
    let metadata = fs::symlink_metadata(&job.path);
    let metadata_ms = elapsed_ms(metadata_started);
    let kind = metadata.map(|metadata| {
        if is_reparse(&metadata) {
            EntryKind::Reparse
        } else if metadata.is_dir() {
            EntryKind::Directory
        } else {
            EntryKind::File
        }
    });
    let mut text = None;
    let mut evidence = None;
    let mut text_ms = 0;
    let mut evidence_ms = 0;
    if matches!(&kind, Ok(EntryKind::File)) && job.inspect_file {
        let text_started = Instant::now();
        text = Some(read_textfilecontent(&job.path));
        text_ms = elapsed_ms(text_started);
        let evidence_started = Instant::now();
        evidence = Some(read_file_evidence(&job.path));
        evidence_ms = elapsed_ms(evidence_started);
    }
    EntryResult {
        job,
        kind,
        text,
        evidence,
        metadata_ms,
        text_ms,
        evidence_ms,
    }
}

const WORKER_THREAD_PREFIX: &str = "auditledger-file-walk-";
static INSTALL_WORKER_PANIC_HOOK: Once = Once::new();

fn install_worker_panic_hook() {
    INSTALL_WORKER_PANIC_HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic| {
            let is_walk_worker = std::thread::current()
                .name()
                .is_some_and(|name| name.starts_with(WORKER_THREAD_PREFIX));
            if !is_walk_worker {
                previous(panic);
            }
        }));
    });
}

enum WorkerMessage {
    Completed(EntryResult),
    Panicked,
}

struct EntryWorkerPool {
    jobs: Option<SyncSender<EntryJob>>,
    results: Receiver<WorkerMessage>,
    workers: Vec<JoinHandle<()>>,
}

impl EntryWorkerPool {
    fn new(worker_count: usize, processor: fn(EntryJob) -> EntryResult) -> Self {
        install_worker_panic_hook();
        let (job_sender, job_receiver) = sync_channel::<EntryJob>(worker_count);
        let shared_receiver = Arc::new(Mutex::new(job_receiver));
        let (result_sender, result_receiver) = sync_channel::<WorkerMessage>(worker_count);
        let mut workers = Vec::with_capacity(worker_count);
        for index in 0..worker_count {
            let jobs = Arc::clone(&shared_receiver);
            let results = result_sender.clone();
            workers.push(
                std::thread::Builder::new()
                    .name(format!("{WORKER_THREAD_PREFIX}{index}"))
                    .spawn(move || loop {
                        let job = jobs.lock().ok().and_then(|receiver| receiver.recv().ok());
                        let Some(job) = job else { break };
                        let message = match catch_unwind(AssertUnwindSafe(|| processor(job))) {
                            Ok(result) => WorkerMessage::Completed(result),
                            Err(_) => WorkerMessage::Panicked,
                        };
                        let panicked = matches!(message, WorkerMessage::Panicked);
                        if results.send(message).is_err() || panicked {
                            break;
                        }
                    })
                    .expect("file walk worker thread creation failed"),
            );
        }
        drop(result_sender);
        Self {
            jobs: Some(job_sender),
            results: result_receiver,
            workers,
        }
    }

    fn map(
        &self,
        jobs: Vec<EntryJob>,
        outcome: &mut WalkOutcome,
    ) -> Result<Vec<EntryResult>, String> {
        let count = jobs.len();
        // Оба канала и каждая отправленная пачка ограничены значением worker_count.
        // Это также ограничивает число спекулятивных буферов разрешённых текстовых файлов значением worker_count.
        outcome.entry_tasks = outcome.entry_tasks.saturating_add(count as u64);
        outcome.max_in_flight = outcome.max_in_flight.max(count);
        for job in jobs {
            let started = Instant::now();
            self.jobs
                .as_ref()
                .ok_or_else(|| "file walk worker pool is closed".to_string())?
                .send(job)
                .map_err(|_| "file walk worker stopped unexpectedly".to_string())?;
            outcome.dispatch_wait_ms = outcome.dispatch_wait_ms.saturating_add(elapsed_ms(started));
        }
        let mut results = Vec::with_capacity(count);
        for _ in 0..count {
            let started = Instant::now();
            let message = self
                .results
                .recv()
                .map_err(|_| "file walk worker stopped unexpectedly".to_string())?;
            outcome.result_wait_ms = outcome.result_wait_ms.saturating_add(elapsed_ms(started));
            match message {
                WorkerMessage::Completed(result) => results.push(result),
                WorkerMessage::Panicked => return Err("file walk worker panicked".to_string()),
            }
        }
        results.sort_by_key(|result| result.job.sequence);
        // Применяем завершённые операции ввода-вывода в порядке каталогов, чтобы записи и курсоры сохраняли семантику DFS.
        Ok(results)
    }
}

impl Drop for EntryWorkerPool {
    fn drop(&mut self) {
        self.jobs.take();
        while let Some(worker) = self.workers.pop() {
            let _ = worker.join();
        }
    }
}

fn final_stop_reason(complete: bool, stop_reason: WalkStopReason) -> WalkStopReason {
    if complete {
        WalkStopReason::Complete
    } else if stop_reason == WalkStopReason::Complete {
        WalkStopReason::DirectoryBatch
    } else {
        stop_reason
    }
}

pub fn collect_pass(
    roots: &[WalkRoot],
    stamp: &str,
    cursor: Option<&Cursor>,
    limits: WalkLimits,
) -> Result<WalkOutcome, String> {
    let mut seen_products = SeenProducts::new();
    collect_pass_with_workers_and_processor(
        roots,
        stamp,
        cursor,
        limits,
        DEFAULT_WALK_WORKERS,
        process_entry,
        &mut seen_products,
    )
}

pub(crate) fn collect_pass_with_seen(
    roots: &[WalkRoot],
    stamp: &str,
    cursor: Option<&Cursor>,
    limits: WalkLimits,
    seen_products: &mut SeenProducts,
) -> Result<WalkOutcome, String> {
    collect_pass_with_workers_and_processor(
        roots,
        stamp,
        cursor,
        limits,
        DEFAULT_WALK_WORKERS,
        process_entry,
        seen_products,
    )
}

pub fn collect_pass_with_workers(
    roots: &[WalkRoot],
    stamp: &str,
    cursor: Option<&Cursor>,
    limits: WalkLimits,
    worker_count: usize,
) -> Result<WalkOutcome, String> {
    let mut seen_products = SeenProducts::new();
    collect_pass_with_workers_and_processor(
        roots,
        stamp,
        cursor,
        limits,
        worker_count,
        process_entry,
        &mut seen_products,
    )
}

fn collect_pass_with_workers_and_processor(
    roots: &[WalkRoot],
    stamp: &str,
    cursor: Option<&Cursor>,
    limits: WalkLimits,
    worker_count: usize,
    processor: fn(EntryJob) -> EntryResult,
    seen_products: &mut SeenProducts,
) -> Result<WalkOutcome, String> {
    let started = Instant::now();
    if roots.is_empty() || limits.directory_entries == 0 || limits.records == 0 || stamp.len() != 64
    {
        return Err("invalid file walk scope".to_string());
    }
    if worker_count == 0 || worker_count > MAX_WALK_WORKERS {
        return Err("invalid file walk worker count".to_string());
    }
    let resumed = cursor
        .map(|cursor| cursor.resumes(roots, stamp))
        .unwrap_or(false);
    let mut root_index = if resumed { cursor.unwrap().root } else { 0 };
    let mut frames = if resumed {
        cursor
            .unwrap()
            .frames
            .clone()
            .into_iter()
            .map(Frame::from)
            .collect::<Vec<_>>()
    } else {
        vec![Frame::from(CursorFrame {
            path: roots[0].path.clone(),
            after: String::new(),
        })]
    };
    let mut outcome = WalkOutcome {
        resumed,
        roots: roots.iter().map(|root| root.path.clone()).collect(),
        directory_entry_limit: limits.directory_entries,
        record_limit: limits.records,
        worker_count,
        worker_queue_capacity: worker_count,
        ..Default::default()
    };
    #[cfg(windows)]
    if !resumed && native_composer_scope(roots) {
        if composer_profile_paths()
            .and_then(|profiles| collect_composer_at_profiles(roots, &profiles, &mut outcome))
            .is_err()
        {
            local_error(&mut outcome, "composer_scope", COMPOSER_PROFILE_LIST);
        }
        let registry = weblogic_registry();
        let registry_failed = registry.is_err();
        collect_weblogic_scoped(roots, registry, &mut outcome);
        if registry_failed {
            local_error(
                &mut outcome,
                "weblogic_registry",
                WEBLOGIC_REGISTRY_REFERENCE,
            );
        }
    }
    let mut software_budget = FileWalkSoftwareBudget::default();
    let worker_pool = EntryWorkerPool::new(worker_count, processor);

    while root_index < roots.len() && !outcome.limited {
        if Instant::now() >= limits.deadline {
            outcome.stop_reason = WalkStopReason::Deadline;
            outcome.limited = true;
            break;
        }
        let root = &roots[root_index];
        let frame_index = frames.len() - 1;
        let logical_path = frames[frame_index].cursor.path.clone();
        let after = frames[frame_index].cursor.after.clone();
        if frames[frame_index].entries.is_none() {
            let path = actual_path(root, &logical_path);
            let metadata_started = Instant::now();
            let directory_metadata = fs::symlink_metadata(&path);
            outcome.directory_metadata_ms = outcome
                .directory_metadata_ms
                .saturating_add(elapsed_ms(metadata_started));
            match directory_metadata {
                Ok(metadata) if is_reparse(&metadata) => {
                    outcome.reparse_skipped += 1;
                    frames.pop();
                    if frames.is_empty() {
                        root_index += 1;
                        if root_index < roots.len() {
                            frames.push(Frame::from(CursorFrame {
                                path: roots[root_index].path.clone(),
                                after: String::new(),
                            }));
                        }
                    }
                    continue;
                }
                Ok(metadata) if !metadata.is_dir() => {
                    local_error(&mut outcome, "directory_required", &logical_path);
                    frames.pop();
                    if frames.is_empty() {
                        root_index += 1;
                        if root_index < roots.len() {
                            frames.push(Frame::from(CursorFrame {
                                path: roots[root_index].path.clone(),
                                after: String::new(),
                            }));
                        }
                    }
                    continue;
                }
                Ok(_) => {}
                Err(error) => {
                    read_error(&mut outcome, "directory_metadata", &logical_path, &error);
                    frames.pop();
                    if frames.is_empty() {
                        root_index += 1;
                        if root_index < roots.len() {
                            frames.push(Frame::from(CursorFrame {
                                path: roots[root_index].path.clone(),
                                after: String::new(),
                            }));
                        }
                    }
                    continue;
                }
            }
            let mut selector = BatchSelector::new(OsString::from(&after), limits.directory_entries);
            let mut incomplete = false;
            let enumeration_started = Instant::now();
            match fs::read_dir(&path) {
                Ok(iterator) => {
                    outcome.directory_batches += 1;
                    for entry in iterator {
                        outcome.directory_entries_scanned += 1;
                        if Instant::now() >= limits.deadline {
                            outcome.stop_reason = WalkStopReason::Deadline;
                            outcome.limited = true;
                            incomplete = true;
                            break;
                        }
                        match entry {
                            Ok(entry) => {
                                let name = entry.file_name();
                                let is_dir =
                                    entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
                                selector.push(name, is_dir);
                            }
                            Err(error) => {
                                read_error(&mut outcome, "read_dir_entry", &logical_path, &error)
                            }
                        }
                    }
                }
                Err(error) => read_error(&mut outcome, "read_dir", &logical_path, &error),
            }
            outcome.enumeration_ms = outcome
                .enumeration_ms
                .saturating_add(elapsed_ms(enumeration_started));
            let (entries, capped) = selector.finish();
            let entries = if incomplete { Vec::new() } else { entries };
            frames[frame_index].entries = Some(entries);
            frames[frame_index].index = 0;
            frames[frame_index].capped = capped || incomplete;
        }

        let mut finish_frame = false;
        let mut descend = None;
        let mut jobs = None;
        {
            let frame = &mut frames[frame_index];
            let entries = frame.entries.as_ref().unwrap();
            if frame.index >= entries.len() {
                if frame.capped {
                    frame.entries = None;
                } else {
                    finish_frame = true;
                }
            } else {
                let start = frame.index;
                // В известные каталоги спускаемся сразу; спекулятивный обход дальше них не выполняем.
                let batch_size = if entries[start].is_dir {
                    1
                } else {
                    worker_count
                };
                let end = (start + batch_size).min(entries.len());
                jobs = Some(
                    entries[start..end]
                        .iter()
                        .enumerate()
                        .map(|(offset, entry)| {
                            let name = &entry.name;
                            let logical = if logical_path.len() == 3 {
                                format!("{}{}", logical_path, name.to_string_lossy())
                            } else {
                                format!("{}\\{}", logical_path, name.to_string_lossy())
                            };
                            let path = actual_path(root, &logical);
                            let binary = binary_extension(&path);
                            let inspect_file = !windows_virtual_memory_file(&logical)
                                && (binary || textfilecontent_candidate(&path));
                            EntryJob {
                                sequence: start + offset,
                                logical,
                                path,
                                name: name.clone(),
                                binary,
                                inspect_file,
                            }
                        })
                        .collect::<Vec<_>>(),
                );
            }
        }
        if let Some(jobs) = jobs {
            let results = worker_pool.map(jobs, &mut outcome)?;
            for (position, result) in results.into_iter().enumerate() {
                if position > 0 && Instant::now() >= limits.deadline {
                    outcome.stop_reason = WalkStopReason::Deadline;
                    outcome.limited = true;
                    break;
                }
                let EntryResult {
                    job,
                    kind,
                    text,
                    evidence,
                    metadata_ms,
                    text_ms,
                    evidence_ms,
                } = result;
                outcome.entry_metadata_ms = outcome.entry_metadata_ms.saturating_add(metadata_ms);
                outcome.textfilecontent_ms = outcome.textfilecontent_ms.saturating_add(text_ms);
                outcome.evidence_ms = outcome.evidence_ms.saturating_add(evidence_ms);
                let name = job.name;
                let logical = job.logical;
                let binary = job.binary;
                let inspect_file = job.inspect_file;
                let frame = &mut frames[frame_index];
                frame.index += 1;
                let previous_after = frame.cursor.after.clone();
                frame.cursor.after = name.to_string_lossy().into_owned();
                match kind {
                    Ok(EntryKind::Reparse) => outcome.reparse_skipped += 1,
                    Ok(EntryKind::Directory) => {
                        if frames.len() >= MAX_CURSOR_FRAMES
                            || logical.encode_utf16().count() > MAX_LOCAL_PATH
                        {
                            let operation = if frames.len() >= MAX_CURSOR_FRAMES {
                                "depth_limit"
                            } else {
                                "path_limit"
                            };
                            local_error(&mut outcome, operation, &logical);
                        } else {
                            descend = Some(logical);
                        }
                    }
                    Ok(EntryKind::File) => {
                        outcome.files_seen += 1;
                        if inspect_file {
                            outcome.binaries_seen += u64::from(binary);
                            match text.unwrap() {
                                Ok(Some(lines)) => {
                                    outcome.textfilecontent54.insert(
                                        logical.clone(),
                                        serde_json::json!({"status":"complete", "lines":lines}),
                                    );
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    outcome.textfilecontent54.insert(
                                        logical.clone(),
                                        serde_json::json!({
                                            "status":"unavailable",
                                            "reason":if error.kind() == std::io::ErrorKind::PermissionDenied { "access_denied" } else { "read_failed" },
                                        }),
                                    );
                                }
                            }
                            if binary {
                                match evidence.as_ref() {
                                    Some(Ok(Some(_))) => outcome.pe_files_opened += 1,
                                    Some(Ok(None)) => outcome.pe_open_skipped += 1,
                                    Some(Err(error)) if error.operation == "evidence_open" => {
                                        outcome.pe_files_opened += 1
                                    }
                                    _ => {}
                                }
                            }
                            match evidence.unwrap() {
                                Ok(Some(evidence)) => {
                                    if !seen_products.contains(&logical) {
                                        if outcome.software.len() >= limits.records {
                                            frame.cursor.after = previous_after;
                                            outcome.stop_reason = WalkStopReason::RecordCount;
                                            outcome.limited = true;
                                        } else {
                                            let record = SoftwareRecord {
                                                name: evidence.name,
                                                version: evidence.version,
                                                vendor: evidence.vendor,
                                                reference: logical.clone(),
                                                scope: String::new(),
                                                source: "files".to_string(),
                                                architecture: evidence.architecture,
                                                install_home: None,
                                                install_location: None,
                                                product_version: evidence.product_version,
                                                file_version: evidence.file_version,
                                                value: None,
                                            };
                                            if software_budget.charge(&record) {
                                                outcome.software.push(record);
                                                // Фиксируем путь только после charge+push, чтобы ограниченный проход повторил запись.
                                                seen_products.insert(logical);
                                            } else {
                                                frame.cursor.after = previous_after;
                                                outcome.stop_reason = WalkStopReason::RecordBytes;
                                                outcome.records_limited = true;
                                                outcome.limited = true;
                                            }
                                        }
                                    }
                                }
                                Ok(None) => {}
                                Err(error) => evidence_error(&mut outcome, &logical, error),
                            }
                        }
                    }
                    Err(error) => read_error(&mut outcome, "entry_metadata", &logical, &error),
                }
                if descend.is_some() || outcome.limited {
                    break;
                }
            }
        }
        if let Some(logical) = descend {
            frames.push(Frame::from(CursorFrame {
                path: logical,
                after: String::new(),
            }));
        } else if finish_frame {
            outcome.directories_seen += 1;
            frames.pop();
            if frames.is_empty() {
                root_index += 1;
                if root_index < roots.len() {
                    frames.push(Frame::from(CursorFrame {
                        path: roots[root_index].path.clone(),
                        after: String::new(),
                    }));
                }
            }
        }
    }
    outcome.stop_reason = final_stop_reason(frames.is_empty(), outcome.stop_reason);
    if frames.is_empty() {
        outcome.limited = false;
    } else {
        outcome.next = Some(Cursor {
            version: 1,
            stamp: stamp.to_string(),
            root: root_index,
            frames: frames.into_iter().map(|frame| frame.cursor).collect(),
        });
        outcome.limited = true;
    }
    outcome.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if outcome.next.is_some() && outcome.next.as_ref() == cursor {
        return Err("file walk made no progress".to_string());
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::path::Path;

    const STAMP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn driver_extension_is_included_in_binary_inventory() {
        assert!(binary_extension(Path::new(r"C:\Windows\System32\winspool.drv")));
        assert!(binary_extension(Path::new(r"C:\Windows\System32\WINSPOOL.DRV")));
    }

    fn root(path: &Path) -> WalkRoot {
        WalkRoot::new("C:\\", 0x1234abcd, path.to_path_buf())
    }

    fn cursor(path: &Path, after: &str) -> Cursor {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        Cursor {
            version: 1,
            stamp: STAMP.into(),
            root: 0,
            frames: vec![
                CursorFrame {
                    path: "C:\\".into(),
                    after: name.clone(),
                },
                CursorFrame {
                    path: format!("C:\\{}", name),
                    after: after.into(),
                },
            ],
        }
    }

    fn fixture() -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "auditledger-rust-walk-{}-{}",
            std::process::id(),
            sequence
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("app")).unwrap();
        fs::write(path.join("app/a.exe"), b"a").unwrap();
        fs::write(path.join("app/b.exe"), b"b").unwrap();
        fs::write(path.join("end.txt"), b"end").unwrap();
        path
    }

    fn empty_fixture() -> PathBuf {
        let path = fixture();
        fs::remove_dir_all(path.join("app")).unwrap();
        fs::remove_file(path.join("end.txt")).unwrap();
        path
    }

    #[cfg(windows)]
    fn locked_evidence_file(path: &Path) -> fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .share_mode(0)
            .open(path)
            .unwrap()
    }

    #[test]
    fn cursor_rejects_foreign_stale_and_changed_disk_identities() {
        let path = fixture();
        let roots = vec![root(&path)];
        let valid = cursor(&path.join("app"), "a.exe");
        assert!(valid.resumes(&roots, STAMP));
        assert!(!valid.resumes(&roots, &"b".repeat(64)));
        let other = vec![WalkRoot::new("D:\\", 0x1234abcd, path.clone())];
        assert!(!valid.resumes(&other, STAMP));
        for invalid in [
            "\\\\server\\share",
            "relative",
            "C:\\..",
            "C:\\CON",
            "C:\\space. ",
        ] {
            let mut changed = valid.clone();
            changed.frames[0].path = invalid.into();
            assert!(!changed.resumes(&roots, STAMP), "{invalid}");
        }
        let mut broken = valid.clone();
        broken.frames[0].after = "not-the-next-child".into();
        assert!(!broken.resumes(&roots, STAMP));
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn disk_stamp_binds_machine_build_revision_and_volume_serials() {
        let path = fixture();
        let roots = vec![root(&path)];
        let first = disk_stamp("HOST", "26100", Some(100), &roots);
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(first, disk_stamp("HOST", "26100", Some(100), &roots));
        assert_ne!(first, disk_stamp("OTHER", "26100", Some(100), &roots));
        assert_ne!(first, disk_stamp("HOST", "26101", Some(100), &roots));
        assert_ne!(first, disk_stamp("HOST", "26100", Some(101), &roots));
        let changed = vec![WalkRoot::new("C:\\", 0x1234abce, path.clone())];
        assert_ne!(first, disk_stamp("HOST", "26100", Some(100), &changed));
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn walk_resumes_after_saved_name_without_restarting_or_duplicates() {
        let path = fixture();
        let roots = vec![root(&path)];
        let resume = cursor(&path.join("app"), "a.exe");
        let outcome = collect_pass(&roots, STAMP, Some(&resume), WalkLimits::seconds(20)).unwrap();
        assert!(outcome.resumed);
        assert!(outcome.next.is_none());
        assert_eq!(outcome.files_seen, 2, "{resume:#?}\n{outcome:#?}");
        assert!(outcome.software.is_empty());
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn zero_time_budget_leaves_a_resumable_cursor() {
        let path = fixture();
        let roots = vec![root(&path)];
        let limits = WalkLimits {
            deadline: Instant::now(),
            directory_entries: 16,
            records: 16,
        };
        let first = collect_pass(&roots, STAMP, None, limits).unwrap();
        assert!(first.limited);
        assert_eq!(first.files_seen, 0);
        assert_eq!(first.stop_reason, WalkStopReason::Deadline);
        assert_eq!(first.directory_batches, 0);
        assert_eq!(first.directory_entries_scanned, 0);
        let next = first.next.expect("continuation");
        let second = collect_pass(&roots, STAMP, Some(&next), WalkLimits::seconds(20)).unwrap();
        assert!(second.resumed);
        assert!(second.next.is_none());
        assert_eq!(second.files_seen, 3);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn resumed_zero_deadline_is_deadline_but_remains_no_progress() {
        let path = fixture();
        let resume = cursor(&path.join("app"), "a.exe");
        assert_eq!(
            final_stop_reason(false, WalkStopReason::Deadline),
            WalkStopReason::Deadline
        );
        let error = collect_pass(
            &[root(&path)],
            STAMP,
            Some(&resume),
            WalkLimits {
                deadline: Instant::now(),
                directory_entries: 16,
                records: 16,
            },
        )
        .unwrap_err();
        assert_eq!(error, "file walk made no progress");
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn bounded_directory_batch_sizes_complete_exactly_once_in_one_pass() {
        for directory_entries in [1, 2, 4] {
            let path = fixture();
            fs::remove_dir_all(path.join("app")).unwrap();
            fs::remove_file(path.join("end.txt")).unwrap();
            let mut expected = std::collections::BTreeMap::new();
            for index in 0..5 {
                let directory = path.join(format!("item{index:02}"));
                fs::create_dir_all(&directory).unwrap();
                fs::write(
                    directory.join("channel-prefs.js"),
                    format!("channel-{index}\n"),
                )
                .unwrap();
                expected.insert(
                    format!(r"C:\item{index:02}\channel-prefs.js"),
                    json!({"status":"complete","lines":[format!("channel-{index}"), ""]}),
                );
            }
            let outcome = collect_pass(
                &[root(&path)],
                STAMP,
                None,
                WalkLimits {
                    deadline: Instant::now() + Duration::from_secs(20),
                    directory_entries,
                    records: 16,
                },
            )
            .unwrap();
            assert!(!outcome.limited, "directory_entries={directory_entries}");
            assert_eq!(outcome.next, None, "directory_entries={directory_entries}");
            assert_eq!(
                outcome.files_seen, 5,
                "directory_entries={directory_entries}"
            );
            assert_eq!(
                outcome.directories_seen, 6,
                "directory_entries={directory_entries}"
            );
            assert_eq!(outcome.stop_reason, WalkStopReason::Complete);
            let (batches, scanned) = match directory_entries {
                1 => (10, 30),
                2 => (8, 20),
                4 => (7, 15),
                _ => unreachable!(),
            };
            assert_eq!(outcome.directory_batches, batches);
            assert_eq!(outcome.directory_entries_scanned, scanned);
            assert_eq!(outcome.directory_entry_limit, directory_entries);
            assert_eq!(outcome.record_limit, 16);
            assert_eq!(
                outcome.textfilecontent54, expected,
                "directory_entries={directory_entries}"
            );
            let _ = fs::remove_dir_all(path);
        }
    }

    #[test]
    fn capped_directory_finishes_all_batches_without_continuation() {
        let path = fixture();
        fs::remove_dir_all(path.join("app")).unwrap();
        fs::remove_file(path.join("end.txt")).unwrap();
        for name in ["a.txt", "b.txt", "c.txt"] {
            fs::write(path.join(name), name).unwrap();
        }
        let roots = vec![root(&path)];
        let limits = WalkLimits {
            deadline: Instant::now() + Duration::from_secs(20),
            directory_entries: 2,
            records: 16,
        };
        let outcome = collect_pass(&roots, STAMP, None, limits).unwrap();
        assert!(!outcome.limited);
        assert_eq!(outcome.stop_reason, WalkStopReason::Complete);
        assert_eq!(outcome.files_seen, 3);
        assert_eq!(outcome.directories_seen, 1);
        assert_eq!(outcome.directory_batches, 2);
        assert_eq!(outcome.directory_entries_scanned, 6);
        assert_eq!(outcome.next, None);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn capped_directory_batches_preserve_every_allowlisted_file_once() {
        let path = fixture();
        fs::remove_dir_all(path.join("app")).unwrap();
        fs::remove_file(path.join("end.txt")).unwrap();
        for index in 0..10 {
            let directory = path.join(format!("item{index:02}"));
            fs::create_dir_all(&directory).unwrap();
            fs::write(
                directory.join("channel-prefs.js"),
                format!("channel-{index}\n"),
            )
            .unwrap();
        }
        let roots = vec![root(&path)];
        let mut saved = None;
        let mut counts = Vec::new();
        let mut observed = std::collections::BTreeMap::new();
        for _ in 0..4 {
            let outcome = collect_pass(
                &roots,
                STAMP,
                saved.as_ref(),
                WalkLimits {
                    deadline: Instant::now() + Duration::from_secs(20),
                    directory_entries: 4,
                    records: 16,
                },
            )
            .unwrap();
            counts.push(outcome.files_seen);
            for (name, value) in outcome.textfilecontent54 {
                assert!(observed.insert(name, value).is_none());
            }
            if outcome.next.is_none() {
                assert!(!outcome.limited);
                break;
            }
            saved = outcome.next;
        }
        assert_eq!(counts, [10]);
        assert_eq!(observed.len(), 10);
        for index in 0..10 {
            let name = format!(r"C:\item{index:02}\channel-prefs.js");
            assert_eq!(observed[&name]["lines"][0], format!("channel-{index}"));
        }
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn bounded_batches_and_records_continue_without_losing_files() {
        let path = fixture();
        let roots = vec![root(&path)];
        let mut saved = None;
        let mut files = 0;
        let mut records = 0;
        let mut records_limited = false;
        for _ in 0..10 {
            let limits = WalkLimits {
                deadline: Instant::now() + Duration::from_secs(20),
                directory_entries: 1,
                records: 1,
            };
            let outcome = collect_pass(&roots, STAMP, saved.as_ref(), limits).unwrap();
            assert!(outcome.software.len() <= 1);
            files += outcome.files_seen;
            records += outcome.software.len();
            records_limited |= outcome.records_limited;
            if outcome.next.is_none() {
                assert!(!outcome.limited);
                assert!(!records_limited);
                assert_eq!(files, 3);
                assert_eq!(records, 0);
                return;
            }
            saved = outcome.next;
        }
        panic!("bounded walk did not finish");
    }

    #[test]
    fn dirname_preserves_the_drive_root_for_first_level_frames() {
        assert_eq!(dirname("C:\\app"), "C:\\");
        assert_eq!(basename("C:\\app"), "app");
        let path = fixture();
        let valid = cursor(&path.join("app"), "a.exe");
        assert_eq!(dirname(&valid.frames[1].path), valid.frames[0].path);
        assert_eq!(basename(&valid.frames[1].path), valid.frames[0].after);
        assert!(valid.resumes(&[root(&path)], STAMP));
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn shuffled_directory_batches_return_every_name_exactly_once() {
        let mut after = OsString::new();
        let mut remaining = vec!["z.exe", "a.exe", "m.exe", "b.exe", "y.exe", "c.exe"]
            .into_iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        let mut observed = Vec::new();
        for _ in 0..=remaining.len() {
            let (batch, has_more) = select_batch(remaining.clone(), &after, 1);
            if batch.is_empty() {
                assert!(!has_more);
                break;
            }
            assert!(has_more || observed.len() + batch.len() == remaining.len());
            after = batch.last().unwrap().clone();
            observed.extend(batch);
        }
        assert_eq!(
            observed,
            vec!["a.exe", "b.exe", "c.exe", "m.exe", "y.exe", "z.exe"]
        );
        remaining.sort();
        assert_eq!(observed, remaining);
    }

    #[test]
    fn failures_sanitize_io_errors_and_account_for_overflow() {
        let mut outcome = WalkOutcome::default();
        for index in 0..MAX_WALK_FAILURES + 7 {
            let error = std::io::Error::new(
                ErrorKind::Other,
                format!("synthetic-credential-secret-{index}"),
            );
            read_error(
                &mut outcome,
                "read_dir_entry",
                r"C:\private\file.exe",
                &error,
            );
        }
        assert_eq!(outcome.errors, (MAX_WALK_FAILURES + 7) as u64);
        assert_eq!(outcome.failures.len(), MAX_WALK_FAILURES);
        assert_eq!(outcome.failures_dropped, 7);
        assert_eq!(
            outcome.failures.len() as u64 + outcome.failures_dropped,
            outcome.errors
        );
        assert_eq!(outcome.failures[0].operation, "read_dir_entry");
        assert_eq!(outcome.failures[0].path, r"C:\private\file.exe");
        assert_eq!(outcome.failures[0].raw_os_error, None);
        let serialized = serde_json::to_string(&outcome.failures).unwrap();
        assert!(!serialized.contains("synthetic-credential-secret"));
        assert!(!format!("{outcome:?}").contains("synthetic-credential-secret"));
    }

    #[cfg(windows)]
    #[test]
    fn access_denied_failure_retains_raw_code_five_without_os_error_text() {
        let mut outcome = WalkOutcome::default();
        let error = std::io::Error::from_raw_os_error(5);
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        read_error(&mut outcome, "entry_metadata", r"C:\app\denied.exe", &error);
        assert_eq!(outcome.errors, 1);
        assert_eq!(outcome.access_denied, 1);
        assert_eq!(outcome.failures.len(), 1);
        assert_eq!(outcome.failures_dropped, 0);
        assert_eq!(outcome.failures[0].operation, "entry_metadata");
        assert_eq!(outcome.failures[0].path, r"C:\app\denied.exe");
        assert_eq!(outcome.failures[0].raw_os_error, Some(5));
        assert!(!serde_json::to_string(&outcome.failures)
            .unwrap()
            .contains(&error.to_string()));
    }

    #[test]
    fn missing_resumed_directory_records_only_its_logical_path() {
        let path = fixture();
        let resume = cursor(&path.join("app"), "a.exe");
        fs::remove_dir_all(path.join("app")).unwrap();
        let outcome = collect_pass(
            &[root(&path)],
            STAMP,
            Some(&resume),
            WalkLimits::seconds(20),
        )
        .unwrap();
        assert_eq!(outcome.errors, 1);
        assert_eq!(outcome.failures.len(), 1);
        assert_eq!(outcome.failures_dropped, 0);
        assert_eq!(outcome.failures[0].operation, "directory_metadata");
        assert_eq!(outcome.failures[0].path, r"C:\app");
        assert!(outcome.failures[0].raw_os_error.is_some());
        assert_eq!(
            outcome.failures.len() as u64 + outcome.failures_dropped,
            outcome.errors
        );
        let serialized = serde_json::to_string(&outcome.failures).unwrap();
        assert!(!serialized.contains(&path.to_string_lossy().as_ref()));
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn file_where_resumed_directory_was_expected_is_directory_required_failure() {
        let path = fixture();
        fs::remove_dir_all(path.join("app")).unwrap();
        fs::write(path.join("app"), b"not a directory").unwrap();
        let resume = cursor(&path.join("app"), "a.exe");
        let outcome = collect_pass(
            &[root(&path)],
            STAMP,
            Some(&resume),
            WalkLimits::seconds(20),
        )
        .unwrap();
        assert_eq!(outcome.errors, 1);
        assert_eq!(outcome.failures.len(), 1);
        assert_eq!(outcome.failures[0].operation, "directory_required");
        assert_eq!(outcome.failures[0].path, r"C:\app");
        assert_eq!(outcome.failures[0].raw_os_error, None);
        assert_eq!(outcome.access_denied, 0);
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    fn align(bytes: &mut Vec<u8>) {
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
    }

    #[cfg(windows)]
    fn resource_block(
        key: &str,
        value_type: u16,
        value_length: u16,
        value: Vec<u8>,
        children: Vec<Vec<u8>>,
    ) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&value_length.to_le_bytes());
        bytes.extend_from_slice(&value_type.to_le_bytes());
        bytes.extend_from_slice(
            &key.encode_utf16()
                .chain(std::iter::once(0))
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
        );
        align(&mut bytes);
        bytes.extend_from_slice(&value);
        align(&mut bytes);
        for child in children {
            bytes.extend_from_slice(&child);
        }
        align(&mut bytes);
        let length = bytes.len() as u16;
        bytes[..2].copy_from_slice(&length.to_le_bytes());
        bytes
    }

    #[cfg(windows)]
    fn text_resource(key: &str, value: &str) -> Vec<u8> {
        let units = value
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let bytes = units
            .iter()
            .flat_map(|unit| unit.to_le_bytes())
            .collect::<Vec<_>>();
        resource_block(key, 1, units.len() as u16, bytes, Vec::new())
    }

    #[cfg(windows)]
    fn version_resource_with_versions(
        file_version: &str,
        product_version: Option<&str>,
        fixed_file_version: Option<(u32, u32)>,
    ) -> Vec<u8> {
        let mut strings = vec![
            text_resource("ProductName", "QA Synthetic Product"),
            text_resource("FileVersion", file_version),
            text_resource("CompanyName", "QA Vendor"),
        ];
        if let Some(product_version) = product_version {
            strings.push(text_resource("ProductVersion", product_version));
        }
        let table = resource_block("040904b0", 1, 0, Vec::new(), strings);
        let string_info = resource_block("StringFileInfo", 1, 0, Vec::new(), vec![table]);
        let translation = resource_block(
            "Translation",
            0,
            4,
            0x04b00409u32.to_le_bytes().to_vec(),
            Vec::new(),
        );
        let variable_info = resource_block("VarFileInfo", 1, 0, Vec::new(), vec![translation]);
        let (file_version_ms, file_version_ls) =
            fixed_file_version.unwrap_or((0x00010002, 0x00030004));
        let fixed = [
            0xFEEF04BDu32,
            0x00010000,
            file_version_ms,
            file_version_ls,
            0x00040003,
            0x00020001,
            0x3f,
            0,
            0x00040004,
            1,
            0,
            0,
            0,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
        resource_block(
            "VS_VERSION_INFO",
            0,
            52,
            fixed,
            vec![string_info, variable_info],
        )
    }

    #[cfg(windows)]
    fn write_versioned_pe_with_versions(
        path: &Path,
        file_version: &str,
        product_version: Option<&str>,
        fixed_file_version: Option<(u32, u32)>,
    ) {
        use windows::core::PCWSTR;
        use windows::Win32::System::LibraryLoader::{
            BeginUpdateResourceW, EndUpdateResourceW, UpdateResourceW,
        };
        fs::copy(std::env::current_exe().unwrap(), path).unwrap();
        let resource = version_resource_with_versions(file_version, product_version, fixed_file_version);
        let wide_path = wide(&path.to_string_lossy());
        unsafe {
            let handle = BeginUpdateResourceW(PCWSTR(wide_path.as_ptr()), false).unwrap();
            UpdateResourceW(
                handle,
                PCWSTR(16u16 as _),
                PCWSTR(1u16 as _),
                0x409,
                Some(resource.as_ptr().cast()),
                resource.len() as u32,
            )
            .unwrap();
            EndUpdateResourceW(handle, false).unwrap();
        }
    }

    #[cfg(windows)]
    fn write_versioned_pe(path: &Path, include_product_version: bool) {
        write_versioned_pe_with_versions(
            path,
            "4.3.2.1",
            include_product_version.then_some("4.3.2.1"),
            None,
        );
    }

    #[cfg(windows)]
    #[test]
    fn file_version_is_primary_when_product_version_is_older() {
        let path = fixture();
        write_versioned_pe_with_versions(
            &path.join("app/driver.sys"),
            "6.1.7601.25829",
            Some("6.1.7600.16385"),
            None,
        );

        let evidence = read_file_evidence(&path.join("app/driver.sys"))
            .unwrap()
            .unwrap();
        assert_eq!(evidence.version, "6.1.7601.25829");
        assert_eq!(evidence.product_version.as_deref(), Some("6.1.7600.16385"));
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    #[test]
    fn fixed_file_version_overrides_stale_translated_file_version() {
        let path = fixture();
        write_versioned_pe_with_versions(
            &path.join("app/driver.sys"),
            "6.1.7600.16385 (win7_rtm.090713-1255)",
            Some("6.1.7600.16385"),
            Some((0x00060001, 0x1db164e5)),
        );

        let evidence = read_file_evidence(&path.join("app/driver.sys"))
            .unwrap()
            .unwrap();
        assert_eq!(evidence.version, "6.1.7601.25829");
        assert_eq!(evidence.product_version.as_deref(), Some("6.1.7600.16385"));
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    #[test]
    fn decorated_file_version_uses_numeric_resource_from_the_same_file() {
        let path = fixture();
        let binary = path.join("app/labels.dll");
        write_versioned_pe_with_versions(
            &binary, "4.2 Build 7", Some("4.2 Build 7"), Some((0x00040002, 0x00030019)),
        );
        let evidence = read_file_evidence(&binary).unwrap().unwrap();
        // The label carries neither the build nor the revision reliably.
        assert_eq!(evidence.version, "4.2.3.25");
        assert_eq!(evidence.product_version.as_deref(), Some("4.2 Build 7"));
        assert_eq!(evidence.file_version.as_deref(), Some("4.2 Build 7"));
        let pass = collect_pass(
            &[root(&path)], STAMP, None,
            WalkLimits {
                deadline: Instant::now() + Duration::from_secs(20),
                directory_entries: 12,
                records: 8,
            },
        ).unwrap();
        assert_eq!(pass.software.len(), 1);
        let row = &pass.software[0];
        let wire = serde_json::to_value(row).unwrap();
        assert_eq!(wire["version"], "4.2.3.25");
        assert_eq!(wire["file_version"], "4.2 Build 7");
        assert_eq!(wire["product_version"], "4.2 Build 7");
        let mut short = row.clone();
        short.file_version = None;
        assert!(serde_json::to_value(&short).unwrap().get("file_version").is_none());
        let weights = |entry: &SoftwareRecord| {
            let mut walk = FileWalkSoftwareBudget::default();
            let mut total = crate::inventory::basic::SoftwareBudget::default();
            assert!(walk.charge(entry) && total.charge(entry));
            (walk.estimated_bytes, total.estimated_bytes())
        };
        let (a, b) = weights(&short);
        let extra = 24 + 6 * "4.2 Build 7".encode_utf16().count();
        assert_eq!(weights(row), (a + extra, b + extra));
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    #[test]
    fn conflicting_or_zero_fixed_file_versions_do_not_replace_a_build_label() {
        let path = fixture();
        for (name, parts) in [("other.dll", (0x00050002, 7)), ("empty.dll", (0, 0))] {
            let file = path.join("app").join(name);
            write_versioned_pe_with_versions(&file, "4.2 Build 7", Some("4.2"), Some(parts));
            let row = read_file_evidence(&file).unwrap().unwrap();
            assert_eq!(row.version, "4.2 Build 7");
            assert_eq!(row.file_version, None);
        }
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    #[test]
    fn product_metadata_does_not_supply_a_missing_file_version() {
        let path = fixture();
        let file = path.join("app/product.dll");
        write_versioned_pe_with_versions(&file, "", Some("9.8"), Some((0, 0)));
        let row = read_file_evidence(&file).unwrap().unwrap();
        assert!(row.version.is_empty());
        assert_eq!(row.file_version, None);
        assert_eq!(row.product_version.as_deref(), Some("9.8"));
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    #[test]
    fn short_file_version_without_build_suffix_is_preserved() {
        let path = fixture();
        write_versioned_pe_with_versions(
            &path.join("app/7za.exe"),
            "26.02",
            Some("26.02"),
            Some((0x001a0002, 0x00000000)),
        );

        let evidence = read_file_evidence(&path.join("app/7za.exe"))
            .unwrap()
            .unwrap();
        assert_eq!(evidence.version, "26.02");
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    #[test]
    fn native_version_resources_drive_evidence_path_retention_and_budget() {
        let path = fixture();
        write_versioned_pe(&path.join("app/a.exe"), true);
        write_versioned_pe(&path.join("app/b.exe"), false);
        fs::create_dir_all(path.join("Windows/WinSxS")).unwrap();
        write_versioned_pe(&path.join("Windows/WinSxS/cached.exe"), true);
        fs::write(path.join("empty.exe"), b"not a versioned PE").unwrap();
        let roots = vec![root(&path)];
        let limits = WalkLimits {
            deadline: Instant::now() + Duration::from_secs(20),
            directory_entries: 16,
            records: 10,
        };
        let outcome = collect_pass(&roots, STAMP, None, limits).unwrap();
        assert_eq!(outcome.files_seen, 5);
        assert_eq!(outcome.binaries_seen, 4);
        assert_eq!(outcome.software.len(), 3);
        assert!(outcome
            .software
            .iter()
            .all(|row| row.name == "QA Synthetic Product"
                && row.vendor == "QA Vendor"
                && !row.version.is_empty()));
        assert!(outcome.software.iter().all(|row| row.version == "4.3.2.1"));
        assert!(outcome
            .software
            .iter()
            .all(|row| row.architecture.as_deref() == Some("x64")));
        assert_eq!(
            read_file_evidence(&path.join("app/a.exe"))
                .unwrap()
                .unwrap()
                .product_version
                .as_deref(),
            Some("4.3.2.1")
        );
        let fallback = read_file_evidence(&path.join("app/b.exe"))
            .unwrap()
            .unwrap();
        assert_eq!(fallback.version, "4.3.2.1");
        assert_eq!(fallback.product_version, None);

        let limits = WalkLimits {
            deadline: Instant::now() + Duration::from_secs(20),
            directory_entries: 16,
            records: 1,
        };
        let limited = collect_pass(&roots, STAMP, None, limits).unwrap();
        assert!(!limited.records_limited);
        assert!(limited.limited);
        assert_eq!(limited.stop_reason, WalkStopReason::RecordCount);
        assert!(limited.directory_batches > 0);
        assert!(limited.directory_entries_scanned > 0);
        assert_eq!(limited.directory_entry_limit, 16);
        assert_eq!(limited.record_limit, 1);
        assert_eq!(limited.software.len(), 1);
        let next = limited.next.expect("per-pass continuation");
        assert_ne!(next.frames.last().unwrap().after, "cached.exe");

        let limits = WalkLimits {
            deadline: Instant::now() + Duration::from_secs(20),
            directory_entries: 16,
            records: 2,
        };
        let final_pass = collect_pass(&roots, STAMP, Some(&next), limits).unwrap();
        assert!(final_pass.resumed);
        assert!(final_pass.next.is_none());
        assert!(!final_pass.limited);
        assert!(!final_pass.records_limited);
        assert_eq!(final_pass.stop_reason, WalkStopReason::Complete);
        assert_eq!(final_pass.software.len(), 2);
        let _ = fs::remove_dir_all(path);
    }

    fn synthetic_budget_entry(job: EntryJob) -> EntryResult {
        let kind = fs::symlink_metadata(&job.path).map(|metadata| {
            if metadata.is_dir() {
                EntryKind::Directory
            } else {
                EntryKind::File
            }
        });
        let evidence = job.inspect_file.then(|| {
            Ok(Some(FileEvidence {
                name: "N".to_string(),
                version: "V".to_string(),
                vendor: "V".to_string(),
                architecture: None,
                product_version: None,
                file_version: None,
            }))
        });
        EntryResult {
            job,
            kind,
            text: Some(Ok(None)),
            evidence,
            metadata_ms: 0,
            text_ms: 0,
            evidence_ms: 0,
        }
    }

    #[test]
    fn file_walk_byte_budget_preserves_paths_above_legacy_limit_and_stays_fail_closed() {
        const RECORD_BYTES: usize = 436;
        const LEGACY_OVERFLOW: usize = 12_025;
        const NEW_BYTE_LIMIT: usize = 8 * 1024 * 1024;
        const NEW_ACCEPTED: usize = NEW_BYTE_LIMIT / RECORD_BYTES;

        // При 436 байтах на запись старые 5 MiB принимают ровно 12 024 записи.
        let mut legacy_budget = crate::inventory::basic::SoftwareBudget::default();
        let mut legacy_accepted = 0;
        for index in 0..LEGACY_OVERFLOW {
            let reference = format!(r"C:\{:025}f.exe", index);
            assert_eq!(reference.encode_utf16().count(), 33);
            let record = SoftwareRecord {
                name: "N".to_string(),
                version: "V".to_string(),
                vendor: "V".to_string(),
                reference,
                scope: String::new(),
                source: "files".to_string(),
                architecture: None,
                install_home: None,
                install_location: None,
                product_version: None,
                file_version: None,
                value: None,
            };
            legacy_accepted += usize::from(legacy_budget.charge(&record));
        }
        assert_eq!(legacy_accepted, LEGACY_OVERFLOW - 1);

        let path = empty_fixture();
        for index in 0..LEGACY_OVERFLOW {
            fs::write(path.join(format!("{:025}f.exe", index)), []).unwrap();
        }
        let roots = vec![root(&path)];
        let mut seen = SeenProducts::new();
        let complete = collect_pass_with_workers_and_processor(
            &roots,
            STAMP,
            None,
            WalkLimits {
                deadline: Instant::now() + Duration::from_secs(120),
                directory_entries: LEGACY_OVERFLOW + 1,
                records: LEGACY_OVERFLOW,
            },
            2,
            synthetic_budget_entry,
            &mut seen,
        )
        .unwrap();
        assert_eq!(complete.software.len(), LEGACY_OVERFLOW);
        assert_eq!(complete.next, None);
        assert!(!complete.limited);
        assert!(!complete.records_limited);
        assert_eq!(complete.stop_reason, WalkStopReason::Complete);
        assert_eq!(seen.len(), LEGACY_OVERFLOW);

        for index in LEGACY_OVERFLOW..=NEW_ACCEPTED {
            fs::write(path.join(format!("{:025}f.exe", index)), []).unwrap();
        }
        let mut seen = SeenProducts::new();
        let limited = collect_pass_with_workers_and_processor(
            &roots,
            STAMP,
            None,
            WalkLimits {
                deadline: Instant::now() + Duration::from_secs(120),
                directory_entries: NEW_ACCEPTED + 2,
                records: NEW_ACCEPTED + 1,
            },
            2,
            synthetic_budget_entry,
            &mut seen,
        )
        .unwrap();
        assert_eq!(limited.software.len(), NEW_ACCEPTED);
        assert!(limited.limited);
        assert!(limited.records_limited);
        assert_eq!(limited.stop_reason, WalkStopReason::RecordBytes);
        let next = limited.next.clone().expect("byte-limit continuation");
        let pending_reference = format!(r"C:\{:025}f.exe", NEW_ACCEPTED);
        assert!(!seen.contains(&pending_reference));
        assert!(!limited
            .software
            .iter()
            .any(|row| row.reference == pending_reference));
        assert_eq!(seen.len(), NEW_ACCEPTED);

        let resumed = collect_pass_with_workers_and_processor(
            &roots,
            STAMP,
            Some(&next),
            WalkLimits {
                deadline: Instant::now() + Duration::from_secs(120),
                directory_entries: NEW_ACCEPTED + 2,
                records: 1,
            },
            2,
            synthetic_budget_entry,
            &mut seen,
        )
        .unwrap();
        assert_eq!(resumed.software.len(), 1);
        assert_eq!(resumed.software[0].reference, pending_reference);
        assert_eq!(resumed.next, None);
        assert!(!resumed.limited);
        assert!(!resumed.records_limited);
        let unique = limited
            .software
            .iter()
            .chain(resumed.software.iter())
            .map(|row| row.reference.as_str())
            .collect::<HashSet<_>>();
        assert_eq!(unique.len(), NEW_ACCEPTED + 1);
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    #[test]
    fn continuation_persistent_seen_products_match_single_pass_path_order() {
        let path = fixture();
        write_versioned_pe(&path.join("app/a.exe"), true);
        write_versioned_pe(&path.join("app/b.exe"), true);
        fs::create_dir_all(path.join("windows/WinSxS")).unwrap();
        write_versioned_pe(&path.join("windows/WinSxS/cached.exe"), true);
        let roots = vec![root(&path)];
        let single = collect_pass(
            &roots,
            STAMP,
            None,
            WalkLimits {
                deadline: Instant::now() + Duration::from_secs(20),
                directory_entries: 16,
                records: 10,
            },
        )
        .unwrap();
        assert_eq!(single.software.len(), 3);
        assert!(single.software[0].reference.ends_with(r"app\a.exe"));
        assert!(single.software[1].reference.ends_with(r"app\b.exe"));
        assert!(single.software[2]
            .reference
            .ends_with(r"windows\WinSxS\cached.exe"));

        let mut seen = SeenProducts::new();
        let first = collect_pass_with_seen(
            &roots,
            STAMP,
            None,
            WalkLimits {
                deadline: Instant::now() + Duration::from_secs(20),
                directory_entries: 16,
                records: 1,
            },
            &mut seen,
        )
        .unwrap();
        assert_eq!(first.software.len(), 1);
        assert!(first.software[0].reference.ends_with(r"app\a.exe"));
        let next = first
            .next
            .expect("continuation after the first retained path");
        let final_pass = collect_pass_with_seen(
            &roots,
            STAMP,
            Some(&next),
            WalkLimits {
                deadline: Instant::now() + Duration::from_secs(20),
                directory_entries: 16,
                records: 10,
            },
            &mut seen,
        )
        .unwrap();
        assert!(final_pass.next.is_none());
        assert_eq!(final_pass.software.len(), 2);
        assert!(final_pass.software[0].reference.ends_with(r"app\b.exe"));
        assert!(final_pass.software[1]
            .reference
            .ends_with(r"windows\WinSxS\cached.exe"));

        let continued = first
            .software
            .iter()
            .chain(final_pass.software.iter())
            .map(|row| row.reference.clone())
            .collect::<Vec<_>>();
        let expected = single
            .software
            .iter()
            .map(|row| row.reference.clone())
            .collect::<Vec<_>>();
        assert_eq!(continued, expected);
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    #[test]
    fn continuation_bounded_passes_preserve_every_versioned_path_and_metadata_once() {
        let path = fixture();
        write_versioned_pe(&path.join("app/a.exe"), true);
        write_versioned_pe(&path.join("app/b.exe"), false);
        fs::create_dir_all(path.join("windows/WinSxS")).unwrap();
        write_versioned_pe(&path.join("windows/WinSxS/cached.exe"), true);
        let roots = vec![root(&path)];
        let single = collect_pass(
            &roots,
            STAMP,
            None,
            WalkLimits {
                deadline: Instant::now() + Duration::from_secs(20),
                directory_entries: 16,
                records: 10,
            },
        )
        .unwrap();

        let mut seen = SeenProducts::new();
        let mut saved = None;
        let mut continued = Vec::new();
        let mut complete = false;
        for _ in 0..8 {
            let outcome = collect_pass_with_seen(
                &roots,
                STAMP,
                saved.as_ref(),
                WalkLimits {
                    deadline: Instant::now() + Duration::from_secs(20),
                    directory_entries: 16,
                    records: 1,
                },
                &mut seen,
            )
            .unwrap();
            assert!(outcome.software.len() <= 1);
            continued.extend(outcome.software);
            if outcome.next.is_none() {
                assert!(!outcome.limited);
                complete = true;
                break;
            }
            saved = outcome.next;
        }
        assert!(complete, "ограниченные проходы не завершили обход");

        let expected_paths = [
            r"C:\app\a.exe".to_string(),
            r"C:\app\b.exe".to_string(),
            r"C:\windows\WinSxS\cached.exe".to_string(),
        ];
        let continued_paths = continued
            .iter()
            .map(|row| row.reference.clone())
            .collect::<Vec<_>>();
        let single_paths = single
            .software
            .iter()
            .map(|row| row.reference.clone())
            .collect::<Vec<_>>();
        assert_eq!(continued_paths, expected_paths);
        assert_eq!(single_paths, expected_paths);

        let expected = single
            .software
            .iter()
            .map(|row| (row.reference.clone(), row.clone()))
            .collect::<BTreeMap<_, _>>();
        let mut actual = BTreeMap::new();
        for row in &continued {
            assert!(
                actual.insert(row.reference.clone(), row.clone()).is_none(),
                "путь повторился между continuation passes: {}",
                row.reference
            );
        }
        assert_eq!(actual, expected);
        assert_eq!(
            actual[r"C:\app\a.exe"].product_version.as_deref(),
            Some("4.3.2.1")
        );
        assert_eq!(actual[r"C:\app\b.exe"].product_version, None);
        assert_eq!(
            actual[r"C:\windows\WinSxS\cached.exe"]
                .product_version
                .as_deref(),
            Some("4.3.2.1")
        );
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    #[test]
    fn missing_architecture_is_not_an_error_and_permission_denied_is_counted() {
        let path = fixture();
        write_versioned_pe(&path.join("app/managed.exe"), true);
        let mut managed = fs::read(path.join("app/managed.exe")).unwrap();
        managed[60..64].copy_from_slice(&128u32.to_le_bytes());
        managed[376..380].copy_from_slice(&1u32.to_le_bytes());
        fs::write(path.join("app/managed.exe"), managed).unwrap();
        assert!(read_file_evidence(&path.join("app/managed.exe"))
            .unwrap()
            .unwrap()
            .architecture
            .is_none());
        fs::write(path.join("invalid.exe"), b"not a PE").unwrap();
        assert!(read_file_evidence(&path.join("invalid.exe"))
            .unwrap()
            .is_none());

        let roots = vec![root(&path)];
        let outcome = collect_pass(&roots, STAMP, None, WalkLimits::seconds(20)).unwrap();
        assert_eq!(outcome.errors, 0);
        assert!(outcome
            .software
            .iter()
            .any(|row| row.reference.ends_with("managed.exe") && row.architecture.is_none()));
        assert!(outcome
            .software
            .iter()
            .all(|row| !row.reference.ends_with("invalid.exe")));

        let denied = path.join("denied.exe");
        fs::write(&denied, b"denied").unwrap();
        let username = std::env::var("USERNAME").unwrap();
        let status = std::process::Command::new("icacls.exe")
            .arg(&denied)
            .args(["/deny", &format!("{username}:R")])
            .status()
            .unwrap();
        assert!(status.success());
        let denied_outcome = collect_pass(&roots, STAMP, None, WalkLimits::seconds(20)).unwrap();
        let reset = std::process::Command::new("icacls.exe")
            .arg(&denied)
            .args(["/reset"])
            .status()
            .unwrap();
        assert!(reset.success());
        assert_eq!(denied_outcome.errors, 1);
        assert_eq!(denied_outcome.access_denied, 1);
        assert_eq!(denied_outcome.failures.len(), 1);
        assert_eq!(denied_outcome.failures_dropped, 0);
        assert_eq!(denied_outcome.failures[0].operation, "evidence_open");
        assert_eq!(denied_outcome.failures[0].path, r"C:\denied.exe");
        assert_eq!(denied_outcome.failures[0].raw_os_error, Some(5));
        assert_eq!(
            denied_outcome.failures.len() as u64 + denied_outcome.failures_dropped,
            denied_outcome.errors
        );
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    #[test]
    fn exact_root_virtual_memory_files_complete_without_pe_open() {
        let path = empty_fixture();
        let names = ["pagefile.sys", "SwApFiLe.SyS", "HIBERFIL.SYS"];
        let _locks = names.map(|name| locked_evidence_file(&path.join(name)));
        for name in names {
            let error = read_file_evidence(&path.join(name)).unwrap_err();
            assert_eq!(error.raw_os_error, Some(32), "fixture must be locked");
        }

        let roots = vec![WalkRoot::new("D:\\", 0x1234abcd, path.clone())];
        let outcome = collect_pass(&roots, STAMP, None, WalkLimits::seconds(20)).unwrap();
        assert_eq!(outcome.stop_reason, WalkStopReason::Complete);
        assert!(!outcome.limited);
        assert_eq!(outcome.next, None);
        assert_eq!(outcome.files_seen, 3);
        assert_eq!(outcome.binaries_seen, 0);
        assert_eq!(outcome.errors, 0);
        assert_eq!(outcome.access_denied, 0);
        assert!(outcome.failures.is_empty());
        assert!(outcome.software.is_empty());
        drop(_locks);
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    #[test]
    fn other_root_sys_and_nested_pagefile_preserve_sharing_violation_diagnostics() {
        let path = empty_fixture();
        fs::create_dir(path.join("nested")).unwrap();
        let candidates = [
            (r"D:\other.sys", path.join("other.sys")),
            (r"D:\nested\pagefile.sys", path.join("nested/pagefile.sys")),
        ];
        let _locks = candidates
            .iter()
            .map(|(_, path)| locked_evidence_file(path))
            .collect::<Vec<_>>();
        for (_, path) in &candidates {
            let error = read_file_evidence(path).unwrap_err();
            assert_eq!(error.raw_os_error, Some(32), "fixture must be locked");
        }

        let roots = vec![WalkRoot::new("D:\\", 0x1234abcd, path.clone())];
        let outcome = collect_pass(&roots, STAMP, None, WalkLimits::seconds(20)).unwrap();
        assert_eq!(outcome.stop_reason, WalkStopReason::Complete);
        assert!(!outcome.limited);
        assert_eq!(outcome.next, None);
        assert_eq!(outcome.files_seen, 2);
        assert_eq!(outcome.binaries_seen, 2);
        assert_eq!(outcome.errors, 2);
        assert_eq!(outcome.access_denied, 0);
        assert_eq!(outcome.failures.len(), 2);
        assert_eq!(outcome.failures_dropped, 0);
        for (logical, _) in candidates {
            let failure = outcome
                .failures
                .iter()
                .find(|failure| failure.path == logical)
                .expect("sharing violation diagnostic");
            assert_eq!(failure.operation, "evidence_open");
            assert_eq!(failure.raw_os_error, Some(32));
        }
        drop(_locks);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn walk_collects_allowlisted_textfilecontent_and_ignores_other_files() {
        let path = fixture();
        let preferences = path.join("defaults/pref");
        fs::create_dir_all(&preferences).unwrap();
        fs::write(
            preferences.join("channel-prefs.js"),
            b"pref(\"app.update.channel\", \"release\");\n",
        )
        .unwrap();
        fs::write(preferences.join("unrelated.js"), b"not evidence\n").unwrap();
        let roots = vec![root(&path)];
        let outcome = collect_pass(&roots, STAMP, None, WalkLimits::seconds(20)).unwrap();
        let recorded = outcome
            .textfilecontent54
            .get(r"C:\defaults\pref\channel-prefs.js")
            .expect("channel preferences must be collected by the real walk");
        assert_eq!(recorded["status"], "complete");
        assert_eq!(
            recorded["lines"][0],
            "pref(\"app.update.channel\", \"release\");"
        );
        assert!(!outcome
            .textfilecontent54
            .contains_key(r"C:\defaults\pref\unrelated.js"));
        assert!(!outcome.textfilecontent54.contains_key(r"C:\end.txt"));
        assert_eq!(outcome.reparse_skipped, 0);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn product_conf_allowlist_is_case_insensitive_bounded_and_preserves_final_newline() {
        let path = fixture();
        let product = path.join("PrOdUcT.CoNf");
        fs::write(
            &product,
            b"product.version=7.2\nproduct.build_number=7260\n",
        )
        .unwrap();
        fs::write(path.join("product.conf.bak"), b"must not be read").unwrap();
        let outcome = collect_pass(&[root(&path)], STAMP, None, WalkLimits::seconds(20)).unwrap();
        let logical = outcome
            .textfilecontent54
            .keys()
            .find(|path| path.ends_with("PrOdUcT.CoNf"))
            .expect("case-insensitive product.conf allowlist")
            .clone();
        assert_eq!(
            outcome.textfilecontent54[&logical]["lines"],
            json!(["product.version=7.2", "product.build_number=7260", ""])
        );
        assert!(!outcome
            .textfilecontent54
            .keys()
            .any(|path| path.ends_with("product.conf.bak")));
        fs::write(&product, vec![b'x'; MAX_TEXTFILECONTENT_BYTES + 1]).unwrap();
        assert!(read_textfilecontent(&product).is_err());
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn capped_batches_preserve_product_conf_exactly_once() {
        let path = fixture();
        fs::remove_dir_all(path.join("app")).unwrap();
        fs::remove_file(path.join("end.txt")).unwrap();
        for index in 0..8 {
            let directory = path.join(format!("item{index:02}"));
            fs::create_dir_all(&directory).unwrap();
            fs::write(
                directory.join("product.conf"),
                format!("product.version=7.2\nproduct.build_number={index}\n"),
            )
            .unwrap();
        }
        let roots = vec![root(&path)];
        let mut saved = None;
        let mut observed = std::collections::BTreeMap::new();
        for _ in 0..6 {
            let outcome = collect_pass(
                &roots,
                STAMP,
                saved.as_ref(),
                WalkLimits {
                    deadline: Instant::now() + Duration::from_secs(20),
                    directory_entries: 3,
                    records: 16,
                },
            )
            .unwrap();
            for (name, value) in outcome.textfilecontent54 {
                assert!(observed.insert(name, value).is_none());
            }
            if outcome.next.is_none() {
                assert!(!outcome.limited);
                break;
            }
            saved = outcome.next;
        }
        assert_eq!(observed.len(), 8);
        for index in 0..8 {
            let name = format!(r"C:\item{index:02}\product.conf");
            assert_eq!(
                observed[&name]["lines"],
                json!([
                    "product.version=7.2",
                    format!("product.build_number={index}"),
                    ""
                ])
            );
        }
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn sqlite_textfilecontent_is_bounded_and_path_specific() {
        let path = fixture();
        let sqlite = path.join("sqlite3.dll");
        fs::write(&sqlite, b"SQLite version 3.41.0\0").unwrap();
        let lines = read_textfilecontent(&sqlite).unwrap().unwrap();
        assert!(lines.iter().any(|line| line.contains("3.41.0")));
        assert!(read_textfilecontent(&path.join("other.dll"))
            .unwrap()
            .is_none());
        let history = path.join("build-history.txt");
        fs::write(&history, b"90100 addedBy QA\n").unwrap();
        assert!(read_textfilecontent(&history)
            .unwrap()
            .is_some_and(|lines| lines.iter().any(|line| line == "90100 addedBy QA")));
        let properties = path.join("About.properties");
        fs::write(&properties, b"product=Manager\nbuild.number=16424\n").unwrap();
        assert!(read_textfilecontent(&properties)
            .unwrap()
            .is_some_and(|lines| lines.iter().any(|line| line == "build.number=16424")));
        let preferences = path.join("channel-prefs.js");
        fs::write(
            &preferences,
            b"pref(\"app.update.channel\", \"release\");\n",
        )
        .unwrap();
        assert!(read_textfilecontent(&preferences)
            .unwrap()
            .is_some_and(|lines| lines.iter().any(|line| line.contains("release"))));
        let release = path.join("release");
        fs::write(&release, b"JAVA_VERSION=\"17.0.12\"\n").unwrap();
        assert!(read_textfilecontent(&release)
            .unwrap()
            .is_some_and(|lines| lines.iter().any(|line| line == "JAVA_VERSION=\"17.0.12\"")));
        fs::write(&sqlite, vec![b'x'; MAX_TEXTFILECONTENT_BYTES + 1]).unwrap();
        assert!(read_textfilecontent(&sqlite).is_err());
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn composer_scoped_collection_reads_exact_profile_files_once_without_disk_walk() {
        let path = fixture();
        let installed =
            path.join("Users/alice/AppData/Roaming/Composer/vendor/composer/installed.json");
        fs::create_dir_all(installed.parent().unwrap()).unwrap();
        fs::write(&installed, b"{\"packages\":[]}\n").unwrap();
        fs::create_dir_all(path.join("other")).unwrap();
        fs::write(path.join("other/installed.json"), b"must not be read").unwrap();
        let mut outcome = WalkOutcome::default();
        collect_composer_at_profiles(
            &[root(&path)],
            &[r"C:\Users\alice".to_owned(), r"c:\users\alice".to_owned()],
            &mut outcome,
        )
        .unwrap();
        assert_eq!(outcome.textfilecontent54.len(), 1);
        let logical = outcome.textfilecontent54.keys().next().unwrap();
        assert!(logical.ends_with(r"AppData\Roaming\Composer\vendor\composer\installed.json"));
        assert_eq!(
            outcome.textfilecontent54[logical]["lines"],
            json!(["{\"packages\":[]}", ""])
        );
        assert!(!outcome
            .textfilecontent54
            .keys()
            .any(|path| path.contains("other")));
        assert_eq!(outcome.files_seen, 0);
        assert_eq!(outcome.directory_batches, 0);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn composer_scoped_collection_distinguishes_absent_oversized_and_exact_limit() {
        let path = fixture();
        let roots = vec![root(&path)];
        let mut missing = WalkOutcome::default();
        collect_composer_at_profiles(&roots, &[r"C:\Users\missing".to_owned()], &mut missing)
            .unwrap();
        assert_eq!(missing.errors, 0);
        assert_eq!(missing.textfilecontent54.len(), 1);
        assert_eq!(
            missing.textfilecontent54.values().next().unwrap()["status"],
            "absent"
        );

        let installed =
            path.join("Users/alice/AppData/Roaming/Composer/vendor/composer/installed.json");
        fs::create_dir_all(installed.parent().unwrap()).unwrap();
        fs::write(&installed, vec![b'x'; MAX_TEXTFILECONTENT_BYTES]).unwrap();
        let mut exact = WalkOutcome::default();
        collect_composer_at_profiles(&roots, &[r"C:\Users\alice".to_owned()], &mut exact).unwrap();
        let evidence = exact.textfilecontent54.values().next().unwrap();
        assert_eq!(evidence["status"], "complete");
        assert_eq!(
            evidence["lines"][0].as_str().unwrap().len(),
            MAX_TEXTFILECONTENT_BYTES
        );

        fs::write(&installed, vec![b'x'; MAX_TEXTFILECONTENT_BYTES + 1]).unwrap();
        let mut oversized = WalkOutcome::default();
        collect_composer_at_profiles(&roots, &[r"C:\Users\alice".to_owned()], &mut oversized)
            .unwrap();
        let evidence = oversized.textfilecontent54.values().next().unwrap();
        assert_eq!(evidence["status"], "unavailable");
        assert_ne!(evidence["status"], "absent");
        assert_eq!(oversized.errors, 1);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn composer_scoped_collection_rejects_excess_depth_path_and_profile_counts() {
        let path = fixture();
        let roots = vec![root(&path)];
        let too_many = (0..33)
            .map(|index| format!(r"C:\Users\user{index}"))
            .collect::<Vec<_>>();
        let deep = format!("C:{}", r"\user".repeat(33));
        let long = format!(r"C:\{}", "a".repeat(MAX_LOCAL_PATH));
        for profiles in [
            too_many,
            vec![deep],
            vec![long],
            vec![r"C:\Users\..\other".to_owned()],
        ] {
            let mut outcome = WalkOutcome::default();
            assert!(collect_composer_at_profiles(&roots, &profiles, &mut outcome).is_err());
            assert!(outcome.textfilecontent54.is_empty());
        }
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn weblogic_scoped_collection_reads_only_exact_derived_xml_without_disk_walk() {
        let path = fixture();
        let xml = path.join("Oracle/Middleware/Oracle_Home/wls_uninstall.xml");
        fs::create_dir_all(xml.parent().unwrap()).unwrap();
        fs::write(&xml, br#"<uninstall-definition version="12.2.1.3"/>"#).unwrap();
        fs::write(
            path.join("other.xml"),
            br#"<uninstall-definition version="14.1.1.0"/>"#,
        )
        .unwrap();
        let mut outcome = WalkOutcome::default();
        collect_weblogic_scoped(
            &[root(&path)],
            Ok(Some(
                r"C:\Oracle\Middleware\Oracle_Home\uninstall.ico".to_owned(),
            )),
            &mut outcome,
        );
        assert_eq!(outcome.textfilecontent54.len(), 2);
        assert_eq!(
            outcome.textfilecontent54[WEBLOGIC_REGISTRY_REFERENCE]["value"],
            r"C:\Oracle\Middleware\Oracle_Home\uninstall.ico"
        );
        let evidence =
            &outcome.textfilecontent54[r"C:\Oracle\Middleware\Oracle_Home\wls_uninstall.xml"];
        assert_eq!(evidence["status"], "complete");
        assert_eq!(
            evidence["lines"][0],
            r#"<uninstall-definition version="12.2.1.3"/>"#
        );
        assert!(!outcome.textfilecontent54.contains_key(r"C:\other.xml"));
        assert_eq!(outcome.files_seen, 0);
        assert_eq!(outcome.directory_batches, 0);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn weblogic_scoped_collection_distinguishes_absence_and_bounded_content() {
        let path = fixture();
        let roots = vec![root(&path)];
        let mut absent = WalkOutcome::default();
        collect_weblogic_scoped(&roots, Ok(None), &mut absent);
        assert_eq!(absent.textfilecontent54.len(), 1);
        assert_eq!(
            absent.textfilecontent54[WEBLOGIC_REGISTRY_REFERENCE]["status"],
            "absent"
        );
        assert_eq!(absent.errors, 0);

        let mut missing = WalkOutcome::default();
        collect_weblogic_scoped(
            &roots,
            Ok(Some(r"C:\missing\uninstall.ico".to_owned())),
            &mut missing,
        );
        assert_eq!(
            missing.textfilecontent54[r"C:\missing\wls_uninstall.xml"]["status"],
            "absent"
        );

        let xml = path.join("Oracle/wls_uninstall.xml");
        fs::create_dir_all(xml.parent().unwrap()).unwrap();
        fs::write(&xml, vec![b'x'; MAX_TEXTFILECONTENT_BYTES]).unwrap();
        let mut exact = WalkOutcome::default();
        collect_weblogic_scoped(
            &roots,
            Ok(Some(r"C:\Oracle\uninstall.ico".to_owned())),
            &mut exact,
        );
        let evidence = &exact.textfilecontent54[r"C:\Oracle\wls_uninstall.xml"];
        assert_eq!(evidence["status"], "complete");
        assert_eq!(
            evidence["lines"][0].as_str().unwrap().len(),
            MAX_TEXTFILECONTENT_BYTES
        );

        fs::write(&xml, vec![b'x'; MAX_TEXTFILECONTENT_BYTES + 1]).unwrap();
        let mut oversized = WalkOutcome::default();
        collect_weblogic_scoped(
            &roots,
            Ok(Some(r"C:\Oracle\uninstall.ico".to_owned())),
            &mut oversized,
        );
        assert_eq!(
            oversized.textfilecontent54[r"C:\Oracle\wls_uninstall.xml"]["status"],
            "unavailable"
        );
        assert_eq!(oversized.errors, 1);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn weblogic_scoped_collection_keeps_unavailable_and_invalid_icon_distinct_from_absence() {
        let path = fixture();
        let mut unavailable = WalkOutcome::default();
        collect_weblogic_scoped(&[root(&path)], Err(()), &mut unavailable);
        assert_eq!(
            unavailable.textfilecontent54[WEBLOGIC_REGISTRY_REFERENCE]["status"],
            "unavailable"
        );
        assert_eq!(unavailable.textfilecontent54.len(), 1);

        let mut invalid = WalkOutcome::default();
        collect_weblogic_scoped(
            &[root(&path)],
            Ok(Some(r"C:\Oracle\other.ico".to_owned())),
            &mut invalid,
        );
        assert_eq!(
            invalid.textfilecontent54[WEBLOGIC_REGISTRY_REFERENCE]["status"],
            "complete"
        );
        assert_eq!(invalid.textfilecontent54.len(), 1);
        assert_eq!(invalid.files_seen, 0);
        assert_eq!(invalid.directory_batches, 0);
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    #[test]
    fn reparse_files_and_directories_are_never_followed() {
        let path = fixture();
        let status = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(path.join("junction"))
            .arg(path.join("app"))
            .status()
            .unwrap();
        assert!(status.success());
        let roots = vec![root(&path)];
        let outcome = collect_pass(&roots, STAMP, None, WalkLimits::seconds(20)).unwrap();
        assert_eq!(outcome.reparse_skipped, 1);
        assert_eq!(outcome.files_seen, 3);
        assert!(outcome
            .software
            .iter()
            .all(|row| !row.reference.ends_with("link.exe")));
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn parallel_workers_preserve_complete_deterministic_output_without_duplicates() {
        let path = fixture();
        fs::remove_dir_all(path.join("app")).unwrap();
        fs::remove_file(path.join("end.txt")).unwrap();
        let mut expected = std::collections::BTreeMap::new();
        for branch in 0..6 {
            for leaf in 0..4 {
                let directory = path.join(format!("branch{branch:02}/leaf{leaf:02}"));
                fs::create_dir_all(&directory).unwrap();
                let content = format!("product.version={branch}.{leaf}\n");
                fs::write(directory.join("product.conf"), &content).unwrap();
                fs::write(directory.join("unversioned.exe"), b"not a PE").unwrap();
                fs::write(directory.join("notes.txt"), b"not allowlisted").unwrap();
                expected.insert(
                    format!(r"C:\branch{branch:02}\leaf{leaf:02}\product.conf"),
                    json!({"status":"complete","lines":[format!("product.version={branch}.{leaf}"), ""]}),
                );
            }
        }
        let roots = vec![root(&path)];
        let sequential =
            collect_pass_with_workers(&roots, STAMP, None, WalkLimits::seconds(30), 1).unwrap();
        assert_eq!(sequential.files_seen, 72);
        assert_eq!(sequential.directories_seen, 31);
        assert_eq!(sequential.textfilecontent54, expected);
        assert_eq!(sequential.worker_count, 1);
        assert_eq!(sequential.worker_queue_capacity, 1);
        assert!(sequential.max_in_flight <= 1);

        let default_outcome = collect_pass(&roots, STAMP, None, WalkLimits::seconds(30)).unwrap();
        assert_eq!(default_outcome.worker_count, DEFAULT_WALK_WORKERS);
        for workers in [2, 4] {
            let parallel =
                collect_pass_with_workers(&roots, STAMP, None, WalkLimits::seconds(30), workers)
                    .unwrap();
            assert_eq!(parallel.files_seen, sequential.files_seen);
            assert_eq!(parallel.directories_seen, sequential.directories_seen);
            assert_eq!(parallel.textfilecontent54, sequential.textfilecontent54);
            assert_eq!(parallel.software, sequential.software);
            assert_eq!(parallel.failures, sequential.failures);
            assert_eq!(parallel.entry_tasks, sequential.entry_tasks);
            assert_eq!(parallel.worker_count, workers);
            assert_eq!(parallel.worker_queue_capacity, workers);
            assert!(parallel.max_in_flight > 1);
            assert!(parallel.max_in_flight <= workers);
            assert_eq!(parallel.pe_files_opened, 0);
            assert_eq!(parallel.pe_open_skipped, 24);
        }
        assert_eq!(
            collect_pass_with_workers(&roots, STAMP, None, WalkLimits::seconds(30), 0).unwrap_err(),
            "invalid file walk worker count"
        );
        assert_eq!(
            collect_pass_with_workers(&roots, STAMP, None, WalkLimits::seconds(30), 5).unwrap_err(),
            "invalid file walk worker count"
        );
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn parallel_deadline_stops_before_work_and_resumes_without_duplicates() {
        let path = fixture();
        let roots = vec![root(&path)];
        let limits = WalkLimits {
            deadline: Instant::now(),
            directory_entries: 16,
            records: 16,
        };
        let first = collect_pass_with_workers(&roots, STAMP, None, limits, 4).unwrap();
        assert_eq!(first.stop_reason, WalkStopReason::Deadline);
        assert_eq!(first.files_seen, 0);
        assert_eq!(first.entry_tasks, 0);
        assert_eq!(first.max_in_flight, 0);
        let next = first.next.expect("continuation");
        let second =
            collect_pass_with_workers(&roots, STAMP, Some(&next), WalkLimits::seconds(20), 4)
                .unwrap();
        assert_eq!(second.files_seen, 3);
        assert_eq!(second.next, None);
        let _ = fs::remove_dir_all(path);
    }

    #[cfg(windows)]
    #[test]
    fn parallel_record_stop_cursor_and_software_order_match_sequential_walk() {
        let path = fixture();
        write_versioned_pe(&path.join("app/a.exe"), true);
        write_versioned_pe(&path.join("app/b.exe"), false);
        fs::create_dir_all(path.join("Windows/WinSxS")).unwrap();
        write_versioned_pe(&path.join("Windows/WinSxS/cached.exe"), true);
        let roots = vec![root(&path)];

        let run = |workers| {
            let mut saved = None;
            let mut records = Vec::new();
            let mut files = 0;
            let mut cursors = Vec::new();
            for _ in 0..8 {
                let outcome = collect_pass_with_workers(
                    &roots,
                    STAMP,
                    saved.as_ref(),
                    WalkLimits {
                        deadline: Instant::now() + Duration::from_secs(30),
                        directory_entries: 2,
                        records: 1,
                    },
                    workers,
                )
                .unwrap();
                files += outcome.files_seen;
                records.extend(outcome.software);
                if outcome.next.is_none() {
                    assert!(!outcome.limited);
                    return (files, records, cursors);
                }
                saved = outcome.next;
                cursors.push(saved.clone());
            }
            panic!("bounded parallel walk did not finish");
        };

        let sequential = run(1);
        let parallel = run(4);
        assert_eq!(parallel, sequential);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn directory_hints_stay_bounded_for_one_hundred_thousand_subdirectories() {
        let mut selector = BatchSelector::new(OsString::new(), 4);
        for index in 0..100_000 {
            selector.push(OsString::from(format!("child{index:06}")), true);
        }
        assert_eq!(selector.entries.len(), 4);
        assert_eq!(
            selector.entries.iter().filter(|entry| entry.is_dir).count(),
            4
        );
        let (entries, has_more) = selector.finish();
        assert!(has_more);
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.name.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            ["child000000", "child000001", "child000002", "child000003"]
        );
    }

    #[test]
    fn bounded_directory_metadata_resumes_every_entry_exactly_once() {
        const TOTAL: usize = 64;
        let mut after = OsString::new();
        let mut observed = Vec::new();
        for _ in 0..=TOTAL / 4 {
            let mut selector = BatchSelector::new(after.clone(), 4);
            for index in 0..TOTAL {
                selector.push(OsString::from(format!("child{index:03}")), true);
            }
            assert!(selector.entries.len() <= 4);
            assert!(selector.entries.iter().filter(|entry| entry.is_dir).count() <= 4);
            let (entries, has_more) = selector.finish();
            if entries.is_empty() {
                assert!(!has_more);
                break;
            }
            assert_eq!(has_more, observed.len() + entries.len() < TOTAL);
            after = entries.last().unwrap().name.clone();
            observed.extend(entries.into_iter().map(|entry| entry.name));
        }
        assert_eq!(observed.len(), TOTAL);
        observed.sort();
        observed.dedup();
        assert_eq!(observed.len(), TOTAL);
        for (index, name) in observed.iter().enumerate() {
            assert_eq!(name, &OsString::from(format!("child{index:03}")));
        }
    }

    fn panic_on_b_executable(job: EntryJob) -> EntryResult {
        if job.name == OsStr::new("b.exe") {
            panic!(
                "synthetic-credential-secret in worker panic at {}",
                job.path.display()
            );
        }
        process_entry(job)
    }

    #[test]
    fn worker_panic_returns_sanitized_error_and_same_cursor_can_retry() {
        let path = fixture();
        let resume = cursor(&path.join("app"), "a.exe");
        let original_resume = resume.clone();
        let roots = vec![root(&path)];
        let (sender, receiver) = std::sync::mpsc::sync_channel(0);
        let worker = std::thread::spawn(move || {
            let mut seen_products = SeenProducts::new();
            let error = collect_pass_with_workers_and_processor(
                &roots,
                STAMP,
                Some(&resume),
                WalkLimits::seconds(20),
                2,
                panic_on_b_executable,
                &mut seen_products,
            )
            .unwrap_err();
            let retried =
                collect_pass_with_workers(&roots, STAMP, Some(&resume), WalkLimits::seconds(20), 2)
                    .unwrap();
            sender.send((error, resume, retried)).unwrap();
        });
        let (error, resumed_cursor, retried) = receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("worker panic must not deadlock the pass or pool cleanup");
        worker.join().unwrap();
        assert_eq!(resumed_cursor, original_resume);
        assert_eq!(error, "file walk worker panicked");
        assert!(!error.contains("synthetic-credential-secret"));
        assert!(!error.contains("b.exe"));
        assert!(!error.contains("C:\\"));
        assert!(retried.resumed);
        assert_eq!(retried.files_seen, 2);
        assert_eq!(retried.next, None);
        let _ = fs::remove_dir_all(path);
    }
}
