use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

use crate::auth::AuthError;

const MAX_RELEASE: u64 = 120 * 1024 * 1024;
const MAX_ENTRIES: usize = 4000;
const MAX_MANIFEST: u64 = 1024 * 1024;
const MAX_SIGNATURE: u64 = 8192;
const RUST_REQUIRED: [&str; 4] = [
    "rust-release.json",
    "bin/auditledger-server.exe",
    "bin/audit-worker.exe",
    "bin/audit_worker.dll",
];
const LEGACY_REQUIRED: [&str; 3] = [
    "pyproject.toml",
    "auditledger/__main__.py",
    "auditledger/app.py",
];

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Info {
    pub(crate) version: String,
    pub(crate) layout: String,
    pub(crate) signer: String,
    pub(crate) manifest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    product: String,
    version: String,
    target: String,
}

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn release_version(value: &str) -> Result<&str, AuthError> {
    let valid = !value.is_empty()
        && value.len() <= 24
        && value.split('.').count() == 3
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 6
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (part == "0" || !part.starts_with('0'))
        });
    if valid {
        Ok(value)
    } else {
        Err(invalid("Версия выпуска должна иметь формат X.Y.Z."))
    }
}

fn safe_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 240
        || name.starts_with('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return false;
    }
    name.split('/').all(|part| {
        if part.is_empty() || matches!(part, "." | "..") || part.ends_with(['.', ' ']) {
            return false;
        }
        let stem = part
            .split('.')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || stem.strip_prefix("COM").is_some_and(|suffix| {
                suffix.len() == 1 && suffix.bytes().all(|byte| byte.is_ascii_digit())
            })
            || stem.strip_prefix("LPT").is_some_and(|suffix| {
                suffix.len() == 1 && suffix.bytes().all(|byte| byte.is_ascii_digit())
            });
        !reserved
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    })
}

fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn ordinary_file(path: &Path) -> Result<u64, AuthError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| invalid("Файл выпуска недоступен."))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(invalid(
            "В дереве выпуска допускаются только обычные файлы.",
        ));
    }
    Ok(metadata.len())
}

struct RemoveDirectory(PathBuf);
impl Drop for RemoveDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct RemoveFile(PathBuf);
impl Drop for RemoveFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn temporary_file(parent: &Path, prefix: &str) -> Result<(PathBuf, File), AuthError> {
    for _ in 0..16 {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| AuthError::Unavailable)?;
        let suffix = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let path = parent.join(format!(".{prefix}-{suffix}.tmp"));
        match File::options()
            .write(true)
            .read(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(invalid("Не удалось создать временный файл выпуска.")),
        }
    }
    Err(invalid("Не удалось выделить временный файл выпуска."))
}

fn replace_file(source: &Path, destination: &Path) -> Result<(), AuthError> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;
        let source = source
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        let destination = destination
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        // MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH: никогда не удаляем старый указатель первым.
        let moved = unsafe {
            windows_sys::Win32::Storage::FileSystem::MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                0x1 | 0x8,
            )
        };
        if moved == 0 {
            return Err(invalid("Не удалось атомарно заменить файл выпуска."));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(source, destination)
            .map_err(|_| invalid("Не удалось атомарно заменить файл выпуска."))
    }
}

fn collect_files(
    root: &Path,
    directory: &Path,
    output: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), AuthError> {
    let canonical_root = root
        .canonicalize()
        .map_err(|_| invalid("Каталог сборки выпуска недоступен."))?;
    let mut entries = fs::read_dir(directory)
        .map_err(|_| invalid("Не удалось прочитать дерево выпуска."))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid("Не удалось прочитать дерево выпуска."))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|_| invalid("Не удалось проверить файл дерева выпуска."))?;
        if kind.is_symlink() {
            return Err(invalid("Обнаружена ссылка в дереве выпуска."));
        }
        if kind.is_dir() {
            collect_files(root, &path, output)?;
            continue;
        }
        if !kind.is_file() {
            return Err(invalid(
                "В дереве выпуска обнаружен неподдерживаемый объект.",
            ));
        }
        let name = path
            .strip_prefix(root)
            .map_err(|_| invalid("Файл находится вне дерева выпуска."))?
            .components()
            .map(|part| {
                part.as_os_str()
                    .to_str()
                    .ok_or_else(|| invalid("Некорректное имя файла выпуска."))
            })
            .collect::<Result<Vec<_>, _>>()?
            .join("/");
        if !safe_name(&name)
            || !path
                .canonicalize()
                .map_err(|_| invalid("Файл выпуска недоступен."))?
                .starts_with(&canonical_root)
        {
            return Err(invalid("Небезопасный путь в дереве выпуска."));
        }
        let file = File::open(&path).map_err(|_| invalid("Не удалось открыть файл выпуска."))?;
        let size = ordinary_file(&path)?;
        let total = output
            .values()
            .try_fold(size, |sum: u64, data: &Vec<u8>| {
                sum.checked_add(data.len() as u64)
            })
            .ok_or_else(|| invalid("Выпуск превысил допустимый размер."))?;
        if size == 0 || total > MAX_RELEASE {
            return Err(invalid("Выпуск превысил допустимый размер."));
        }
        let mut data = Vec::with_capacity(size.min(1024 * 1024) as usize);
        file.take(MAX_RELEASE + 1)
            .read_to_end(&mut data)
            .map_err(|_| invalid("Не удалось прочитать файл выпуска."))?;
        if data.len() as u64 != size {
            return Err(invalid("Файл изменился во время сборки выпуска."));
        }
        output.insert(name, data);
    }
    Ok(())
}

fn descriptor(data: &[u8]) -> Result<Descriptor, AuthError> {
    serde_json::from_slice(data).map_err(|_| invalid("Некорректный rust-release.json."))
}

pub(crate) fn build_at(
    output: &Path,
    build_root: &Path,
    signing_key: &Path,
) -> Result<String, AuthError> {
    let mut members = BTreeMap::new();
    collect_files(build_root, build_root, &mut members)?;
    if RUST_REQUIRED
        .iter()
        .any(|name| !members.contains_key(*name))
    {
        return Err(invalid("Не найдены обязательные файлы Rust-сервера."));
    }
    let release = descriptor(&members["rust-release.json"])?;
    if release.product != "AuditLedger" || release.target != "windows-x86_64" {
        return Err(invalid(
            "Некорректный продукт или целевая платформа выпуска.",
        ));
    }
    release_version(&release.version)?;
    let files = members
        .iter()
        .map(|(name, data)| (name.clone(), serde_json::json!(digest(data))))
        .collect::<serde_json::Map<_, _>>();
    let manifest = crate::canonical::encode(&serde_json::json!({
        "format": 2, "product": "AuditLedger", "version": release.version, "files": files,
    }));
    let signature = crate::package_signatures::sign(&manifest, Some(signing_key))?
        .ok_or_else(|| invalid("Для сборки требуется закрытый ключ Ed25519."))?;
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|_| invalid("Не удалось создать каталог выпуска."))?;
    let (temporary, file) = temporary_file(parent, "release")?;
    let cleanup = RemoveFile(temporary.clone());
    let mut archive = ZipWriter::new(file);
    for (name, data) in members
        .iter()
        .map(|(name, data)| (name.as_str(), data.as_slice()))
        .chain([
            ("release.json", manifest.as_slice()),
            ("signature.json", signature.as_slice()),
        ])
    {
        archive
            .start_file(
                name,
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated),
            )
            .map_err(|_| invalid("Не удалось создать ZIP выпуска."))?;
        archive
            .write_all(data)
            .map_err(|_| invalid("Не удалось записать ZIP выпуска."))?;
    }
    archive
        .finish()
        .map_err(|_| invalid("Не удалось завершить ZIP выпуска."))?
        .sync_all()
        .map_err(|_| invalid("Не удалось сохранить ZIP выпуска."))?;
    if ordinary_file(&temporary)? == 0 || ordinary_file(&temporary)? > MAX_RELEASE {
        return Err(invalid("Архив выпуска превысил допустимый размер."));
    }
    replace_file(&temporary, output)?;
    drop(cleanup);
    Ok(release.version)
}

fn read_entry(
    archive: &mut ZipArchive<File>,
    index: usize,
    maximum: u64,
) -> Result<Vec<u8>, AuthError> {
    let entry = archive
        .by_index(index)
        .map_err(|_| invalid("Не удалось открыть файл в выпуске."))?;
    if entry.size() > maximum {
        return Err(invalid("Файл выпуска превышает допустимый размер."));
    }
    let size = entry.size();
    let mut data = Vec::with_capacity(size.min(1024 * 1024) as usize);
    entry
        .take(maximum + 1)
        .read_to_end(&mut data)
        .map_err(|_| invalid("Не удалось проверить содержимое и CRC выпуска."))?;
    if data.len() as u64 != size || data.len() as u64 > maximum {
        return Err(invalid("Размер файла выпуска не совпадает с ZIP."));
    }
    Ok(data)
}

pub(crate) fn inspect_at(
    path: &Path,
    trust_dir: &Path,
    extract: Option<&Path>,
) -> Result<Info, AuthError> {
    if ordinary_file(path)? == 0 || ordinary_file(path)? > MAX_RELEASE {
        return Err(invalid("Архив выпуска превысил допустимый размер."));
    }
    let file = File::open(path).map_err(|_| invalid("Не удалось открыть архив выпуска."))?;
    let mut archive =
        ZipArchive::new(file).map_err(|_| invalid("Не удалось прочитать выпуск AuditLedger."))?;
    if archive.is_empty() || archive.len() > MAX_ENTRIES {
        return Err(invalid("Некорректное число файлов в выпуске."));
    }
    let mut names = BTreeMap::new();
    let mut expanded = 0u64;
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|_| invalid("Не удалось прочитать ZIP выпуска."))?;
        let name = entry.name();
        let kind = entry.unix_mode().unwrap_or(0) & 0o170000;
        if entry.is_dir()
            || !safe_name(name)
            || entry.encrypted()
            || !matches!(kind, 0 | 0o100000)
            || names.insert(name.to_lowercase(), index).is_some()
        {
            return Err(invalid("Небезопасный или повторяющийся файл в выпуске."));
        }
        expanded = expanded
            .checked_add(entry.size())
            .ok_or_else(|| invalid("Превышен предел распаковки выпуска."))?;
        if expanded > MAX_RELEASE {
            return Err(invalid("Превышен предел распаковки выпуска."));
        }
    }
    let manifest_index = *names
        .get("release.json")
        .ok_or_else(|| invalid("В выпуске отсутствует release.json."))?;
    let signature_index = *names
        .get("signature.json")
        .ok_or_else(|| invalid("В выпуске отсутствует signature.json."))?;
    let manifest_data = read_entry(&mut archive, manifest_index, MAX_MANIFEST)?;
    let signature_data = read_entry(&mut archive, signature_index, MAX_SIGNATURE)?;
    let signer = crate::package_signatures::verify(
        &manifest_data,
        Some(&signature_data),
        Some(trust_dir),
        true,
    )?
    .ok_or_else(|| invalid("Требуется подпись выпуска."))?;
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_data)
        .map_err(|_| invalid("Некорректный манифест выпуска."))?;
    let fields = manifest
        .as_object()
        .ok_or_else(|| invalid("Некорректный манифест выпуска."))?;
    if fields.len() != 4
        || fields.get("product").and_then(serde_json::Value::as_str) != Some("AuditLedger")
    {
        return Err(invalid("Некорректный манифест выпуска AuditLedger."));
    }
    let layout = match fields.get("format").and_then(serde_json::Value::as_u64) {
        Some(1) => "legacy-python",
        Some(2) => "rust",
        _ => return Err(invalid("Неподдерживаемый формат выпуска.")),
    };
    let version = fields
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("В манифесте отсутствует версия."))?;
    release_version(version)?;
    let declared = fields
        .get("files")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| invalid("В манифесте отсутствуют файлы."))?;
    let required = if layout == "rust" {
        &RUST_REQUIRED[..]
    } else {
        &LEGACY_REQUIRED[..]
    };
    if declared.is_empty()
        || required.iter().any(|name| !declared.contains_key(*name))
        || declared.len() + 2 != names.len()
        || declared.keys().any(|name| {
            matches!(name.as_str(), "release.json" | "signature.json")
                || !names.contains_key(&name.to_lowercase())
        })
    {
        return Err(invalid("Состав архива выпуска отличается от манифеста."));
    }
    for (name, expected) in declared {
        let expected = expected
            .as_str()
            .filter(|value| {
                value.len() == 64
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
            .ok_or_else(|| invalid("Недопустимый SHA-256 в манифесте выпуска."))?;
        if !safe_name(name) {
            return Err(invalid("Небезопасный путь в манифесте выпуска."));
        }
        let data = read_entry(&mut archive, names[&name.to_lowercase()], MAX_RELEASE)?;
        if digest(&data) != expected {
            return Err(invalid(
                "Хеш содержимого выпуска не совпадает с манифестом.",
            ));
        }
        if layout == "rust" && name == "rust-release.json" {
            let descriptor = descriptor(&data)?;
            if descriptor.product != "AuditLedger"
                || descriptor.version != version
                || descriptor.target != "windows-x86_64"
            {
                return Err(invalid("Дескриптор не соответствует Rust-выпуску."));
            }
        }
        if layout == "legacy-python" && name == "pyproject.toml" {
            let text =
                std::str::from_utf8(&data).map_err(|_| invalid("Некорректный pyproject.toml."))?;
            let expected = format!("version = \"{version}\"");
            if !text.lines().any(|line| line.trim() == expected) {
                return Err(invalid(
                    "Версии приложения и манифеста выпуска не совпадают.",
                ));
            }
        }
        if let Some(root) = extract {
            let target = root.join(name.split('/').collect::<PathBuf>());
            let parent = target
                .parent()
                .ok_or_else(|| invalid("Некорректный путь распаковки выпуска."))?;
            fs::create_dir_all(parent)
                .map_err(|_| invalid("Не удалось создать каталог распаковки выпуска."))?;
            let mut file = File::options()
                .write(true)
                .create_new(true)
                .open(&target)
                .map_err(|_| invalid("Не удалось создать распакованный файл выпуска."))?;
            file.write_all(&data)
                .map_err(|_| invalid("Не удалось записать распакованный файл выпуска."))?;
            file.sync_all()
                .map_err(|_| invalid("Не удалось сохранить распакованный файл выпуска."))?;
        }
    }
    Ok(Info {
        version: version.to_owned(),
        layout: layout.to_owned(),
        signer,
        manifest: digest(&manifest_data),
    })
}

pub(crate) fn prepare_at(path: &Path, store: &Path, trust_dir: &Path) -> Result<Info, AuthError> {
    fs::create_dir_all(store).map_err(|_| invalid("Не удалось создать хранилище выпусков."))?;
    let metadata =
        fs::symlink_metadata(store).map_err(|_| invalid("Хранилище выпусков недоступно."))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(invalid("Хранилище выпусков должно быть обычным каталогом."));
    }
    let archives = store.join("archives");
    fs::create_dir_all(&archives)
        .map_err(|_| invalid("Не удалось создать каталог архивов выпусков."))?;
    let metadata = fs::symlink_metadata(&archives)
        .map_err(|_| invalid("Каталог архивов выпусков недоступен."))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(invalid(
            "Каталог архивов выпусков должен быть обычным каталогом.",
        ));
    }
    let (temporary, mut file) = temporary_file(&archives, "verified")?;
    let cleanup = RemoveFile(temporary.clone());
    let source = File::open(path).map_err(|_| invalid("Не удалось открыть архив выпуска."))?;
    let copied = std::io::copy(&mut source.take(MAX_RELEASE + 1), &mut file)
        .map_err(|_| invalid("Не удалось скопировать архив выпуска."))?;
    if copied == 0 || copied > MAX_RELEASE {
        return Err(invalid("Архив выпуска превысил допустимый размер."));
    }
    file.sync_all()
        .map_err(|_| invalid("Не удалось сохранить архив выпуска."))?;
    drop(file);
    let info = inspect_at(&temporary, trust_dir, None)?;
    let target = archives.join(format!("{}.zip", info.version));
    if target.exists() {
        let existing = inspect_at(&target, trust_dir, None)?;
        if existing != info {
            return Err(invalid("Эта версия уже подготовлена с другим содержимым."));
        }
        return Ok(info);
    }
    match fs::hard_link(&temporary, &target) {
        Ok(()) => Ok(info),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = inspect_at(&target, trust_dir, None)?;
            if existing == info {
                Ok(info)
            } else {
                Err(invalid("Эта версия уже подготовлена с другим содержимым."))
            }
        }
        Err(_) => Err(invalid("Не удалось опубликовать подготовленный выпуск.")),
    }
    .map(|info| {
        drop(cleanup);
        info
    })
}

pub(crate) fn selected(store: &Path) -> Result<Option<String>, AuthError> {
    let pointer = store.join("active");
    if !pointer.exists() {
        return Ok(None);
    }
    if ordinary_file(&pointer)? > 64 {
        return Err(invalid("Некорректный указатель активного выпуска."));
    }
    let value = fs::read_to_string(pointer)
        .map_err(|_| invalid("Не удалось прочитать активный выпуск."))?;
    Ok(Some(release_version(value.trim())?.to_owned()))
}

pub(crate) fn versions(store: &Path) -> Result<Vec<String>, AuthError> {
    let archives = store.join("archives");
    if !archives.exists() {
        return Ok(Vec::new());
    }
    let mut versions = Vec::new();
    for entry in
        fs::read_dir(archives).map_err(|_| invalid("Не удалось прочитать список выпусков."))?
    {
        let entry = entry.map_err(|_| invalid("Не удалось прочитать список выпусков."))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(version) = name.strip_suffix(".zip") else {
            continue;
        };
        if release_version(version).is_ok()
            && entry
                .file_type()
                .is_ok_and(|kind| kind.is_file() && !kind.is_symlink())
        {
            versions.push(version.to_owned());
        }
    }
    versions.sort_by(|left, right| {
        let parse = |value: &str| {
            value
                .split('.')
                .map(|part| part.parse::<u64>().unwrap_or(0))
                .collect::<Vec<_>>()
        };
        parse(left).cmp(&parse(right)).then_with(|| left.cmp(right))
    });
    versions.dedup();
    Ok(versions)
}

pub(crate) fn activate_at(
    store: &Path,
    version: &str,
    trust_dir: &Path,
) -> Result<Info, AuthError> {
    release_version(version)?;
    let archive = store.join("archives").join(format!("{version}.zip"));
    let info = inspect_at(&archive, trust_dir, None)?;
    if info.version != version {
        return Err(invalid("Версия подготовленного выпуска изменилась."));
    }
    let (temporary, mut file) = temporary_file(store, "active")?;
    let cleanup = RemoveFile(temporary.clone());
    file.write_all(format!("{version}\n").as_bytes())
        .map_err(|_| invalid("Не удалось записать активный выпуск."))?;
    file.sync_all()
        .map_err(|_| invalid("Не удалось сохранить активный выпуск."))?;
    drop(file);
    replace_file(&temporary, &store.join("active"))?;
    drop(cleanup);
    Ok(info)
}

pub(crate) fn run(store: &Path, action: &str, trust_dir: &Path) -> Result<ExitStatus, AuthError> {
    if !matches!(action, "migrate" | "serve" | "scheduler") {
        return Err(invalid("Недопустимая команда выпуска."));
    }
    let release = selected(store)?
        .ok_or_else(|| invalid("Сначала выберите выпуск через software-activate."))?;
    let temporary = store.join(format!(".run-{}", std::process::id()));
    if temporary.exists() {
        return Err(invalid("Временный каталог запуска уже существует."));
    }
    fs::create_dir(&temporary)
        .map_err(|_| invalid("Не удалось создать частный каталог запуска."))?;
    let cleanup = RemoveDirectory(temporary.clone());
    let source = temporary.join("source");
    fs::create_dir(&source)
        .map_err(|_| invalid("Не удалось создать каталог проверенного выпуска."))?;
    let info = inspect_at(
        &store.join("archives").join(format!("{release}.zip")),
        trust_dir,
        Some(&source),
    )?;
    if info.version != release {
        return Err(invalid("Версия выбранного выпуска изменилась."));
    }
    if info.layout != "rust" {
        return Err(invalid(
            "Выбран Python-пакет старого формата, а не исполняемый Rust-выпуск.",
        ));
    }
    let executable = source.join("bin/auditledger-server.exe");
    let command = if action == "scheduler" {
        "schedule"
    } else {
        action
    };
    let status = Command::new(&executable)
        .arg(command)
        .current_dir(&source)
        .status()
        .map_err(|_| invalid("Не удалось запустить проверенный Rust-выпуск."))?;
    drop(cleanup);
    Ok(status)
}

fn configured_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

fn locations() -> Result<(PathBuf, PathBuf), AuthError> {
    let root = configured_path("AUDIT_UPDATE_ROOT")
        .ok_or_else(|| invalid("Задайте абсолютный каталог AUDIT_UPDATE_ROOT на сервере."))?;
    let trust = configured_path("AUDIT_SOFTWARE_TRUST_DIR").ok_or_else(|| {
        invalid("Задайте абсолютный каталог AUDIT_SOFTWARE_TRUST_DIR на сервере.")
    })?;
    Ok((root.join("software"), trust))
}

pub(crate) fn build(output: &Path, build_root: &Path) -> Result<String, AuthError> {
    let key = configured_path("AUDIT_SOFTWARE_SIGNING_KEY").ok_or_else(|| {
        invalid("Задайте абсолютный путь AUDIT_SOFTWARE_SIGNING_KEY к закрытому ключу Ed25519.")
    })?;
    build_at(output, build_root, &key)
}

pub(crate) fn inspect(path: &Path) -> Result<Info, AuthError> {
    let (_, trust) = locations()?;
    inspect_at(path, &trust, None)
}

pub(crate) fn prepare(path: &Path) -> Result<serde_json::Value, AuthError> {
    let (store, trust) = locations()?;
    let info = prepare_at(path, &store, &trust)?;
    serde_json::to_value(info).map_err(|_| AuthError::Unavailable)
}

pub(crate) fn activate(version: &str) -> Result<serde_json::Value, AuthError> {
    let (store, trust) = locations()?;
    let info = activate_at(&store, version, &trust)?;
    serde_json::to_value(info).map_err(|_| AuthError::Unavailable)
}

pub(crate) fn run_selected(action: &str) -> Result<ExitStatus, AuthError> {
    let (store, trust) = locations()?;
    run(&store, action, &trust)
}

pub(crate) fn state() -> serde_json::Value {
    let root = configured_path("AUDIT_UPDATE_ROOT");
    let ready = root.is_some() && configured_path("AUDIT_SOFTWARE_TRUST_DIR").is_some();
    let store = root.map(|root| root.join("software"));
    let selected = store
        .as_deref()
        .map(|store| match selected(store) {
            Ok(selected) => selected,
            Err(_) => Some("Ошибка выбора выпуска".into()),
        })
        .unwrap_or(None);
    let versions = store
        .as_deref()
        .map(|store| versions(store).unwrap_or_default())
        .unwrap_or_default();
    serde_json::json!({
        "software_ready": ready,
        "running": env!("CARGO_PKG_VERSION"),
        "selected": selected,
        "versions": versions,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        fs,
        io::{Read as _, Write as _},
        path::{Path, PathBuf},
    };

    use ed25519_dalek::{
        SigningKey,
        pkcs8::{EncodePrivateKey as _, EncodePublicKey as _, spki::der::pem::LineEnding},
    };
    use serde_json::{Value, json};
    use sha2::{Digest as _, Sha256};
    use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

    struct Fixture {
        root: PathBuf,
        build: PathBuf,
        trust: PathBuf,
        key: PathBuf,
        store: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let root = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target/test-fixtures")
                .join(format!("software-release-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let build = root.join("payload");
            let trust = root.join("trust");
            let store = root.join("store");
            fs::create_dir_all(build.join("bin")).unwrap();
            fs::create_dir_all(&trust).unwrap();
            fs::write(
                build.join("rust-release.json"),
                serde_json::to_vec(&json!({
                    "product":"AuditLedger", "version":"1.2.3", "target":"windows-x86_64"
                }))
                .unwrap(),
            )
            .unwrap();
            fs::write(build.join("LICENSE"), b"MIT fixture").unwrap();
            for (file, content) in [
                (
                    "auditledger-server.exe",
                    b"MZ signed server fixture".as_slice(),
                ),
                ("audit-worker.exe", b"MZ signed worker fixture".as_slice()),
                ("audit_worker.dll", b"MZ signed library fixture".as_slice()),
            ] {
                fs::write(build.join("bin").join(file), content).unwrap();
            }
            let signing = SigningKey::from_bytes(&[73u8; 32]);
            let fingerprint = format!("{:x}", Sha256::digest(signing.verifying_key().as_bytes()));
            fs::write(
                trust.join(format!("{fingerprint}.pem")),
                signing
                    .verifying_key()
                    .to_public_key_pem(LineEnding::LF)
                    .unwrap(),
            )
            .unwrap();
            let key = root.join("signing.pem");
            fs::write(
                &key,
                signing.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
            )
            .unwrap();
            Self {
                root,
                build,
                trust,
                key,
                store,
            }
        }

        fn signed_archive(
            &self,
            path: &Path,
            manifest: Value,
            members: &BTreeMap<String, Vec<u8>>,
        ) {
            let manifest = crate::canonical::encode(&manifest);
            let signature = crate::package_signatures::sign(&manifest, Some(&self.key))
                .unwrap()
                .unwrap();
            let mut archive = ZipWriter::new(fs::File::create(path).unwrap());
            for (name, data) in members
                .iter()
                .map(|(name, data)| (name.as_str(), data.as_slice()))
                .chain([
                    ("release.json", manifest.as_slice()),
                    ("signature.json", signature.as_slice()),
                ])
            {
                archive
                    .start_file(name, SimpleFileOptions::default())
                    .unwrap();
                archive.write_all(data).unwrap();
            }
            archive.finish().unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn signed_rust_release_prepare_activate_and_tamper_recovery() {
        let fixture = Fixture::new("lifecycle");
        let archive = fixture.root.join("release.zip");
        assert_eq!(
            super::build_at(&archive, &fixture.build, &fixture.key).unwrap(),
            "1.2.3"
        );
        let info = super::inspect_at(&archive, &fixture.trust, None).unwrap();
        assert_eq!(info.version, "1.2.3");
        assert_eq!(info.layout, "rust");
        assert_eq!(
            super::prepare_at(&archive, &fixture.store, &fixture.trust).unwrap(),
            info
        );
        assert_eq!(super::selected(&fixture.store).unwrap(), None);
        assert_eq!(super::versions(&fixture.store).unwrap(), ["1.2.3"]);
        assert_eq!(
            super::activate_at(&fixture.store, "1.2.3", &fixture.trust).unwrap(),
            info
        );
        assert_eq!(
            super::selected(&fixture.store).unwrap().as_deref(),
            Some("1.2.3")
        );

        let altered = fixture.root.join("altered.zip");
        let mut input = ZipArchive::new(fs::File::open(&archive).unwrap()).unwrap();
        let mut output = ZipWriter::new(fs::File::create(&altered).unwrap());
        for index in 0..input.len() {
            let mut entry = input.by_index(index).unwrap();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            if entry.name() == "bin/auditledger-server.exe" {
                data = b"MZ tampered".to_vec();
            }
            output
                .start_file(entry.name(), SimpleFileOptions::default())
                .unwrap();
            output.write_all(&data).unwrap();
        }
        output.finish().unwrap();
        assert!(super::inspect_at(&altered, &fixture.trust, None).is_err());
        assert!(super::prepare_at(&altered, &fixture.store, &fixture.trust).is_err());
        fs::write(
            fixture.store.join("archives/1.2.3.zip"),
            b"corrupted archive",
        )
        .unwrap();
        assert!(super::activate_at(&fixture.store, "1.2.3", &fixture.trust).is_err());
        assert_eq!(
            super::selected(&fixture.store).unwrap().as_deref(),
            Some("1.2.3")
        );
    }

    #[test]
    fn duplicate_version_with_different_content_and_unsafe_members_are_rejected() {
        let fixture = Fixture::new("duplicates");
        let first = fixture.root.join("first.zip");
        super::build_at(&first, &fixture.build, &fixture.key).unwrap();
        super::prepare_at(&first, &fixture.store, &fixture.trust).unwrap();
        fs::write(
            fixture.build.join("bin/auditledger-server.exe"),
            b"MZ another signed build",
        )
        .unwrap();
        let second = fixture.root.join("second.zip");
        super::build_at(&second, &fixture.build, &fixture.key).unwrap();
        assert!(super::prepare_at(&second, &fixture.store, &fixture.trust).is_err());

        let mut members: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        members.insert(
            "rust-release.json".into(),
            serde_json::to_vec(&json!({
                "product":"AuditLedger", "version":"2.0.0", "target":"windows-x86_64"
            }))
            .unwrap(),
        );
        members.insert("../outside.exe".into(), b"MZ escape".to_vec());
        members.insert("bin/auditledger-server.exe".into(), b"MZ server".to_vec());
        members.insert("bin/audit-worker.exe".into(), b"MZ worker".to_vec());
        members.insert("bin/audit_worker.dll".into(), b"MZ library".to_vec());
        let files = members
            .iter()
            .map(|(name, data)| (name.clone(), json!(format!("{:x}", Sha256::digest(data)))))
            .collect::<serde_json::Map<_, _>>();
        let unsafe_archive = fixture.root.join("unsafe.zip");
        fixture.signed_archive(
            &unsafe_archive,
            json!({"format":2,"product":"AuditLedger","version":"2.0.0","files":files}),
            &members,
        );
        assert!(super::inspect_at(&unsafe_archive, &fixture.trust, None).is_err());
        assert!(!fixture.root.parent().unwrap().join("outside.exe").exists());
    }

    #[test]
    fn windows_reserved_names_are_rejected_case_insensitively() {
        let fixture = Fixture::new("reserved");
        let members: BTreeMap<String, Vec<u8>> = BTreeMap::from([
            (
                "rust-release.json".into(),
                serde_json::to_vec(&json!({
                    "product":"AuditLedger", "version":"2.0.0", "target":"windows-x86_64"
                }))
                .unwrap(),
            ),
            ("bin/auditledger-server.exe".into(), b"MZ server".to_vec()),
            ("bin/audit-worker.exe".into(), b"MZ worker".to_vec()),
            ("bin/audit_worker.dll".into(), b"MZ library".to_vec()),
        ]);
        for (index, name) in ["bin/CoM1", "bin/lPt9.exe", "bin/nUl.dll"]
            .into_iter()
            .enumerate()
        {
            let mut candidate = members.clone();
            candidate.insert(name.into(), b"MZ reserved".to_vec());
            let files = candidate
                .iter()
                .map(|(name, data)| (name.clone(), json!(format!("{:x}", Sha256::digest(data)))))
                .collect::<serde_json::Map<_, _>>();
            let archive = fixture.root.join(format!("reserved-{index}.zip"));
            fixture.signed_archive(
                &archive,
                json!({"format":2,"product":"AuditLedger","version":"2.0.0","files":files}),
                &candidate,
            );
            assert!(
                super::inspect_at(&archive, &fixture.trust, None).is_err(),
                "accepted {name}"
            );
        }
    }

    #[test]
    fn prepared_rust_release_can_run_repeatedly_without_stale_runtime_files() {
        let fixture = Fixture::new("repeat-run");
        fs::copy(
            r"C:\Windows\System32\where.exe",
            fixture.build.join("bin/auditledger-server.exe"),
        )
        .unwrap();
        let archive = fixture.root.join("release.zip");
        super::build_at(&archive, &fixture.build, &fixture.key).unwrap();
        super::prepare_at(&archive, &fixture.store, &fixture.trust).unwrap();
        super::activate_at(&fixture.store, "1.2.3", &fixture.trust).unwrap();
        for _ in 0..2 {
            let status = super::run(&fixture.store, "migrate", &fixture.trust).unwrap();
            assert!(!status.success());
            assert!(
                !fixture
                    .store
                    .join(format!(".run-{}", std::process::id()))
                    .exists()
            );
        }
    }

    #[test]
    fn legacy_python_packages_can_be_verified_but_are_not_a_rust_runtime() {
        let fixture = Fixture::new("legacy");
        let members: BTreeMap<String, Vec<u8>> = BTreeMap::from([
            (
                "pyproject.toml".into(),
                b"[project]\nversion = \"3.4.5\"\n".to_vec(),
            ),
            (
                "auditledger/__main__.py".into(),
                b"print('legacy')\n".to_vec(),
            ),
            ("auditledger/app.py".into(), b"# legacy\n".to_vec()),
        ]);
        let files = members
            .iter()
            .map(|(name, data)| (name.clone(), json!(format!("{:x}", Sha256::digest(data)))))
            .collect::<serde_json::Map<_, _>>();
        let archive = fixture.root.join("legacy.zip");
        fixture.signed_archive(
            &archive,
            json!({"format":1,"product":"AuditLedger","version":"3.4.5","files":files}),
            &members,
        );
        let info = super::inspect_at(&archive, &fixture.trust, None).unwrap();
        assert_eq!(info.layout, "legacy-python");
        assert!(super::prepare_at(&archive, &fixture.store, &fixture.trust).is_ok());
        assert!(super::activate_at(&fixture.store, "3.4.5", &fixture.trust).is_ok());
        assert!(super::run(&fixture.store, "migrate", &fixture.trust).is_err());
    }
}
