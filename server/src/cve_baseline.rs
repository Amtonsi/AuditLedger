use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use zip::ZipArchive;

use crate::auth::AuthError;

const MAX_BASELINE: u64 = 2 * 1024 * 1024 * 1024;
const MAX_RECORD: u64 = 4 * 1024 * 1024;
const MAX_EXPANDED: u64 = 8 * 1024 * 1024 * 1024;
const MAX_ENTRIES: usize = 700_000;
const BATCH_RECORDS: usize = 200;
const BATCH_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const RANGE_BYTES: usize = 1024 * 1024;
const RELEASE_FILES: &str = "https://github.com/CVEProject/cvelistV5/releases/download/";

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Asset {
    pub(crate) date: String,
    pub(crate) asset: String,
    pub(crate) url: String,
    pub(crate) size: u64,
    pub(crate) sha256: String,
}

fn ascii_digits(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn valid_date(value: &str) -> bool {
    value.is_ascii()
        && value.len() == 10
        && value.as_bytes()[4] == b'-'
        && value.as_bytes()[7] == b'-'
        && ascii_digits(&value[..4], 4)
        && ascii_digits(&value[5..7], 2)
        && ascii_digits(&value[8..], 2)
}

fn asset_date(name: &str) -> Option<&str> {
    let date = name.get(..10).filter(|date| valid_date(date))?;
    if matches!(
        &name[10..],
        "_all_CVEs_at_midnight.zip" | "_all_CVEs_at_midnight.zip.zip"
    ) {
        Some(date)
    } else {
        None
    }
}

fn release_tag(url: &str) -> Option<(&str, &str)> {
    let suffix = url.strip_prefix(RELEASE_FILES)?;
    let (tag, name) = suffix.split_once('/')?;
    if !tag.is_ascii() {
        return None;
    }
    let date = tag
        .strip_prefix("cve_")?
        .get(..10)
        .filter(|date| valid_date(date))?;
    let expected = format!("cve_{date}_");
    if !tag.starts_with(&expected)
        || tag.len() != expected.len() + 5
        || !tag.ends_with('Z')
        || !ascii_digits(&tag[expected.len()..expected.len() + 4], 4)
        || name.is_empty()
        || name.contains('/')
    {
        return None;
    }
    Some((tag, name))
}

impl Asset {
    fn validate_common(&self) -> Result<(), AuthError> {
        if asset_date(&self.asset) != Some(self.date.as_str())
            || self.size == 0
            || self.size > MAX_BASELINE
            || self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            || !self.url.starts_with("https://")
            || self.url.len() > 1024
            || self.url.chars().any(char::is_whitespace)
        {
            return Err(invalid(
                "Метаданные ежедневного архива CVE недействительны.",
            ));
        }
        Ok(())
    }

    fn validate_official(&self) -> Result<(), AuthError> {
        self.validate_common()?;
        let Some((tag, name)) = release_tag(&self.url) else {
            return Err(invalid("Архив CVE имеет неподдерживаемый официальный URL."));
        };
        if name != self.asset {
            return Err(invalid("URL архива CVE не соответствует имени файла."));
        }
        let _ = tag;
        Ok(())
    }
}

pub(crate) fn verified_metadata(data: &[u8]) -> Result<Asset, AuthError> {
    let document = crate::catalog_records::json_document(data, 4096)?;
    let asset: Asset = serde_json::from_value(document)
        .map_err(|_| invalid("Метаданные архива CVE недействительны."))?;
    asset.validate_official()?;
    Ok(asset)
}

pub(crate) fn select_baseline(data: &[u8]) -> Result<Asset, AuthError> {
    let document = crate::catalog_records::json_document(data, 4 * 1024 * 1024)?;
    let releases = document
        .as_array()
        .ok_or_else(|| invalid("GitHub вернул неожиданный список выпусков CVE."))?;
    let mut matches = Vec::new();
    for release in releases {
        let Some(object) = release.as_object() else {
            continue;
        };
        if object
            .get("draft")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        let Some(tag) = object.get("tag_name").and_then(Value::as_str) else {
            continue;
        };
        let Some(assets) = object.get("assets").and_then(Value::as_array) else {
            continue;
        };
        for asset in assets {
            let Some(item) = asset.as_object() else {
                continue;
            };
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Some(date) = asset_date(name) else {
                continue;
            };
            let url = format!("{RELEASE_FILES}{tag}/{name}");
            if item.get("browser_download_url").and_then(Value::as_str) != Some(url.as_str())
                || release_tag(&url).is_none()
            {
                continue;
            }
            let candidate = Asset {
                date: date.to_owned(),
                asset: name.to_owned(),
                url,
                size: item.get("size").and_then(Value::as_u64).unwrap_or(0),
                sha256: item
                    .get("digest")
                    .and_then(Value::as_str)
                    .and_then(|value| value.strip_prefix("sha256:"))
                    .unwrap_or("")
                    .to_owned(),
            };
            matches.push((date.to_owned(), tag.to_owned(), name.to_owned(), candidate));
        }
    }
    let (_, _, _, asset) = matches
        .into_iter()
        .max_by(|left, right| (&left.0, &left.1, &left.2).cmp(&(&right.0, &right.1, &right.2)))
        .ok_or_else(|| invalid("В выпусках CVE Project не найден ежедневный полный архив."))?;
    asset.validate_official()?;
    Ok(asset)
}

pub(crate) fn file_sha256(path: &Path) -> Result<String, AuthError> {
    let mut file = File::open(path).map_err(|_| invalid("Не удалось открыть архив CVE."))?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|_| invalid("Не удалось прочитать архив CVE."))?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn verified_file(path: &Path, asset: &Asset) -> bool {
    if fs::metadata(path).is_ok_and(|metadata| metadata.len() != asset.size || !metadata.is_file())
        || fs::metadata(path).is_err()
    {
        return false;
    }
    if file_sha256(path).ok().as_deref() != Some(asset.sha256.as_str()) {
        return false;
    }
    File::open(path)
        .ok()
        .and_then(|file| ZipArchive::new(file).ok())
        .is_some()
}

pub(crate) fn range_header(start: usize, size: u64) -> String {
    let end = std::cmp::min(start as u64 + RANGE_BYTES as u64, size) - 1;
    format!("bytes={start}-{end}")
}

fn random_hex() -> Result<String, AuthError> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| AuthError::Unavailable)?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

struct TemporaryFile {
    path: PathBuf,
}
impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn temporary_file(directory: &Path, prefix: &str) -> Result<(TemporaryFile, File), AuthError> {
    let path = directory.join(format!(".{prefix}-{}.tmp", random_hex()?));
    let file = OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .open(&path)
        .map_err(|_| invalid("Не удалось создать временный файл архива CVE."))?;
    Ok((TemporaryFile { path }, file))
}

pub(crate) struct ChunkStore {
    pub(crate) directory: PathBuf,
    asset: Asset,
}

impl ChunkStore {
    pub(crate) fn new(root: &Path, asset: &Asset) -> Result<Self, AuthError> {
        asset.validate_official()?;
        let directory = root.join(format!(".cve-{}.chunks", asset.sha256));
        fs::create_dir_all(&directory)
            .map_err(|_| invalid("Не удалось создать каталог частей CVE."))?;
        if directory
            .symlink_metadata()
            .map_err(|_| invalid("Каталог частей CVE недоступен."))?
            .file_type()
            .is_symlink()
        {
            return Err(invalid("Каталог частей CVE не должен быть ссылкой."));
        }
        Ok(Self {
            directory,
            asset: asset.clone(),
        })
    }

    fn expected(&self, start: usize) -> Result<usize, AuthError> {
        if start % RANGE_BYTES != 0 || start as u64 >= self.asset.size {
            return Err(invalid("Некорректное смещение диапазона CVE."));
        }
        Ok(std::cmp::min(RANGE_BYTES as u64, self.asset.size - start as u64) as usize)
    }

    pub(crate) fn missing_parts(&self) -> Result<Vec<usize>, AuthError> {
        let mut missing = Vec::new();
        let mut start = 0usize;
        while (start as u64) < self.asset.size {
            let expected = self.expected(start)?;
            let valid = fs::metadata(self.directory.join(start.to_string()))
                .is_ok_and(|metadata| metadata.is_file() && metadata.len() == expected as u64);
            if !valid {
                missing.push(start);
            }
            start = start
                .checked_add(RANGE_BYTES)
                .ok_or_else(|| invalid("Переполнение диапазона CVE."))?;
        }
        Ok(missing)
    }

    pub(crate) fn write_part(&self, start: usize, data: &[u8]) -> Result<(), AuthError> {
        if data.len() != self.expected(start)? {
            return Err(invalid("Получен неполный диапазон архива CVE."));
        }
        let destination = self.directory.join(start.to_string());
        if fs::metadata(&destination)
            .is_ok_and(|metadata| metadata.is_file() && metadata.len() == data.len() as u64)
        {
            return Ok(());
        }
        let (temporary, mut file) = temporary_file(&self.directory, &format!("range-{start}"))?;
        file.write_all(data)
            .map_err(|_| invalid("Не удалось сохранить диапазон CVE."))?;
        file.sync_all()
            .map_err(|_| invalid("Не удалось синхронизировать диапазон CVE."))?;
        drop(file);
        if destination.exists() {
            fs::remove_file(&destination)
                .map_err(|_| invalid("Не удалось заменить повреждённый диапазон CVE."))?;
        }
        fs::rename(&temporary.path, &destination)
            .map_err(|_| invalid("Не удалось зафиксировать диапазон CVE."))?;
        Ok(())
    }

    pub(crate) fn assemble(&self, destination: &Path) -> Result<(), AuthError> {
        if !self.missing_parts()?.is_empty() {
            return Err(invalid(
                "Архив CVE загружен не полностью; сохранённые части можно продолжить.",
            ));
        }
        let (temporary, mut output) = temporary_file(
            destination
                .parent()
                .ok_or_else(|| invalid("Некорректный путь архива CVE."))?,
            "assembled",
        )?;
        let mut total = 0u64;
        let mut start = 0usize;
        while (start as u64) < self.asset.size {
            let mut part = File::open(self.directory.join(start.to_string()))
                .map_err(|_| invalid("Диапазон CVE исчез до сборки архива."))?;
            total = total
                .checked_add(
                    std::io::copy(&mut part, &mut output)
                        .map_err(|_| invalid("Не удалось собрать архив CVE."))?,
                )
                .ok_or_else(|| invalid("Размер архива CVE переполнен."))?;
            start += RANGE_BYTES;
        }
        if total != self.asset.size {
            return Err(invalid("Собранный архив CVE имеет неверный размер."));
        }
        output
            .sync_all()
            .map_err(|_| invalid("Не удалось синхронизировать архив CVE."))?;
        drop(output);
        if !verified_file(&temporary.path, &self.asset) {
            return Err(invalid(
                "SHA-256 или структура собранного архива CVE не совпадает с выпуском.",
            ));
        }
        fs::rename(&temporary.path, destination)
            .map_err(|_| invalid("Не удалось установить проверенный архив CVE."))?;
        let mut start = 0usize;
        while (start as u64) < self.asset.size {
            let _ = fs::remove_file(self.directory.join(start.to_string()));
            start += RANGE_BYTES;
        }
        let _ = fs::remove_dir(&self.directory);
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct Entry {
    name: String,
    index: usize,
    size: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct Member {
    name: String,
    index: usize,
    size: u64,
    external_id: String,
}

#[derive(Debug)]
pub(crate) struct BatchRecord {
    name: String,
    external_id: String,
    data: Vec<u8>,
}

fn safe_archive_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 240
        && name.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
        })
}

fn archive_entries<R: Read + Seek>(archive: &mut ZipArchive<R>) -> Result<Vec<Entry>, AuthError> {
    if archive.len() > MAX_ENTRIES {
        return Err(invalid(
            "Ежедневный архив CVE содержит слишком много файлов.",
        ));
    }
    let mut names = BTreeSet::new();
    let mut total = 0u64;
    let mut entries = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|_| invalid("Повреждённый ежедневный архив CVE."))?;
        let name = entry.name().strip_suffix('/').unwrap_or(entry.name());
        let mode = entry.unix_mode().unwrap_or(0) & 0o170000;
        if !safe_archive_name(name)
            || !names.insert(name.to_lowercase())
            || entry.encrypted()
            || !matches!(mode, 0 | 0o100000 | 0o040000)
            || (!entry.is_dir() && mode == 0o040000)
        {
            return Err(invalid("Небезопасный или повторяющийся файл в архиве CVE."));
        }
        total = total
            .checked_add(entry.size())
            .ok_or_else(|| invalid("Превышен предел распаковки CVE."))?;
        if total > MAX_EXPANDED {
            return Err(invalid(
                "Ежедневный архив CVE превышает 8 ГиБ после распаковки.",
            ));
        }
        if !entry.is_dir() {
            entries.push(Entry {
                name: name.to_owned(),
                index,
                size: entry.size(),
            });
        }
    }
    Ok(entries)
}

fn metadata_name(name: &str) -> bool {
    matches!(
        name.rsplit('/').next(),
        Some("deltaLog.json" | "delta.json")
    )
}

fn archive_members(entries: Vec<Entry>) -> Result<Vec<Member>, AuthError> {
    let mut identifiers = BTreeSet::new();
    let mut members = Vec::new();
    for entry in entries {
        let Entry { name, index, size } = entry;
        if metadata_name(&name) {
            continue;
        }
        let path = name.strip_prefix("cves/").unwrap_or(&name);
        let mut parts = path.split('/');
        let (Some(year), Some(group), Some(filename), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid("Неизвестный файл в ежедневном архиве CVE."));
        };
        let external = filename.strip_suffix(".json").unwrap_or("");
        let sequence = external.strip_prefix(&format!("CVE-{year}-")).unwrap_or("");
        if !ascii_digits(year, 4)
            || !group.strip_suffix("xxx").is_some_and(|prefix| {
                !prefix.is_empty() && prefix.bytes().all(|byte| byte.is_ascii_digit())
            })
            || !(4..=19).contains(&sequence.len())
            || !sequence.bytes().all(|byte| byte.is_ascii_digit())
            || size == 0
            || size > MAX_RECORD
            || !identifiers.insert(external.to_owned())
        {
            return Err(invalid(
                "Некорректный или повторный файл записи в архиве CVE.",
            ));
        }
        let external = external.to_owned();
        members.push(Member {
            name,
            index,
            size,
            external_id: external,
        });
    }
    if members.is_empty() {
        return Err(invalid("Ежедневный архив CVE пуст."));
    }
    members.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(members)
}

pub(crate) struct DailyArchive {
    archive: ZipArchive<File>,
    pub(crate) members: Vec<Member>,
}

impl DailyArchive {
    pub(crate) fn open(path: &Path) -> Result<Self, AuthError> {
        let file =
            File::open(path).map_err(|_| invalid("Не удалось открыть ежедневный архив CVE."))?;
        let mut outer =
            ZipArchive::new(file).map_err(|_| invalid("Повреждённый ежедневный архив CVE."))?;
        let entries = archive_entries(&mut outer)?;
        if let Some(nested) = entries.iter().find(|entry| entry.name == "cves.zip") {
            if entries
                .iter()
                .any(|entry| entry.name != "cves.zip" && !metadata_name(&entry.name))
                || nested.size == 0
                || nested.size > MAX_BASELINE
            {
                return Err(invalid("Некорректный вложенный архив CVE."));
            }
            // The source may be read-only (installer media, a shared mirror).
            // Keep a single scratch handle, removed by the OS when it closes.
            let mut output = tempfile::tempfile()
                .map_err(|_| invalid("Не удалось создать временный файл архива CVE."))?;
            let copied = {
                let entry = outer
                    .by_index(nested.index)
                    .map_err(|_| invalid("Не удалось открыть вложенный архив CVE."))?;
                let mut limited = entry.take(nested.size + 1);
                std::io::copy(&mut limited, &mut output)
                    .map_err(|_| invalid("Не удалось распаковать вложенный архив CVE."))?
            };
            if copied != nested.size {
                return Err(invalid("Вложенный архив CVE имеет неверный размер."));
            }
            output.rewind().map_err(|_| AuthError::Unavailable)?;
            let mut inner = ZipArchive::new(output)
                .map_err(|_| invalid("Повреждённый вложенный архив CVE."))?;
            let entries = archive_entries(&mut inner)?;
            let members = archive_members(entries)?;
            return Ok(Self {
                archive: inner,
                members,
            });
        }
        let members = archive_members(entries)?;
        Ok(Self {
            archive: outer,
            members,
        })
    }

    pub(crate) fn read_batch(&mut self, members: &[Member]) -> Result<Vec<BatchRecord>, AuthError> {
        let mut batch = Vec::with_capacity(members.len());
        for member in members {
            let mut data = Vec::with_capacity(member.size as usize);
            let entry = self
                .archive
                .by_index(member.index)
                .map_err(|_| invalid("Не удалось открыть запись CVE."))?;
            if entry.size() != member.size || entry.is_dir() {
                return Err(invalid("Запись CVE изменилась во время импорта."));
            }
            entry
                .take(member.size + 1)
                .read_to_end(&mut data)
                .map_err(|_| invalid("Не удалось прочитать запись CVE и её CRC."))?;
            if data.len() as u64 != member.size {
                return Err(invalid("Неполная запись CVE."));
            }
            batch.push(BatchRecord {
                name: member.name.clone(),
                external_id: member.external_id.clone(),
                data,
            });
        }
        Ok(batch)
    }
}

fn asset_redirect(location: &str) -> Result<String, AuthError> {
    if location.len() > 16 * 1024
        || location.chars().any(char::is_whitespace)
        || location.contains('@')
    {
        return Err(invalid("Некорректный адрес перенаправления архива CVE."));
    }
    let rest = location
        .strip_prefix("https://")
        .ok_or_else(|| invalid("Архив CVE перенаправлен без HTTPS."))?;
    let host = rest.split('/').next().unwrap_or("");
    if !matches!(
        host,
        "release-assets.githubusercontent.com" | "objects.githubusercontent.com"
    ) {
        return Err(invalid(
            "Архив CVE перенаправлен на неподдерживаемый адрес.",
        ));
    }
    Ok(location.to_owned())
}

fn response_part(
    response: &mut crate::source_http::Response,
    start: usize,
    asset: &Asset,
) -> Result<Vec<u8>, AuthError> {
    let end = std::cmp::min(start as u64 + RANGE_BYTES as u64, asset.size) - 1;
    let expected = format!("bytes {start}-{end}/{}", asset.size);
    if response.status().as_u16() != 206
        || crate::source_http::header(response, "content-range") != Some(expected.as_str())
    {
        return Err(invalid("Сервер вернул неожиданный диапазон байтов CVE."));
    }
    crate::source_http::read_body(response, end - start as u64 + 1, false)
}

fn install_verified(source: &Path, destination: &Path, asset: &Asset) -> Result<(), AuthError> {
    if !verified_file(source, asset) {
        return Err(invalid(
            "SHA-256 или структура архива CVE не совпадает с выпуском.",
        ));
    }
    fs::rename(source, destination)
        .map_err(|_| invalid("Не удалось установить проверенный архив CVE."))
}

fn download_to_cache(
    client: &crate::source_http::HttpClient,
    asset: &Asset,
    path: &Path,
    initial_url: &str,
) -> Result<(), AuthError> {
    asset.validate_common()?;
    if verified_file(path, asset) {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid("Некорректный путь кэша CVE."))?;
    fs::create_dir_all(parent).map_err(|_| invalid("Не удалось создать кэш CVE."))?;
    let staged = parent.join(format!(".cve-{}.partial", asset.sha256));
    if staged.exists() {
        if verified_file(&staged, asset) {
            return install_verified(&staged, path, asset);
        }
        fs::remove_file(&staged)
            .map_err(|_| invalid("Не удалось удалить повреждённую неполную загрузку CVE."))?;
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60 * 60);
    let first_range = range_header(0, asset.size);
    let mut url = initial_url.to_owned();
    let mut response = client.get(&url, &[("Range", first_range.as_str())])?;
    if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        let location = crate::source_http::header(&response, "location")
            .ok_or_else(|| invalid("Перенаправление CVE не содержит Location."))?;
        url = asset_redirect(location)?;
        response = client.get(&url, &[("Range", first_range.as_str())])?;
    }
    match response.status().as_u16() {
        200 => {
            let (temporary, mut output) = temporary_file(parent, "cve-download")?;
            let received =
                crate::source_http::copy_body(&mut response, &mut output, asset.size, deadline)?;
            if received != asset.size {
                return Err(invalid(
                    "Загружена только часть архива CVE. Повторите загрузку.",
                ));
            }
            output
                .sync_all()
                .map_err(|_| invalid("Не удалось синхронизировать архив CVE."))?;
            drop(output);
            install_verified(&temporary.path, path, asset)
        }
        206 => {
            let store = ChunkStore::new(parent, asset)?;
            let data = response_part(&mut response, 0, asset)?;
            store.write_part(0, &data)?;
            for start in store.missing_parts()? {
                if std::time::Instant::now() > deadline {
                    return Err(invalid("Истекло время загрузки диапазонов CVE."));
                }
                let mut completed = false;
                let mut last_error = None;
                for attempt in 0..3 {
                    let range = range_header(start, asset.size);
                    match client.get(&url, &[("Range", range.as_str())]) {
                        Ok(mut partial) if partial.status().as_u16() == 206 => {
                            match response_part(&mut partial, start, asset) {
                                Ok(data) => {
                                    store.write_part(start, &data)?;
                                    completed = true;
                                    break;
                                }
                                Err(error) => last_error = Some(error),
                            }
                        }
                        Ok(partial)
                            if matches!(partial.status().as_u16(), 429 | 500 | 502 | 503 | 504) =>
                        {
                            last_error = Some(invalid(format!(
                                "Источник CVE вернул HTTP {}.",
                                partial.status().as_u16()
                            )));
                        }
                        Ok(partial) => {
                            return Err(invalid(format!(
                                "Источник CVE вернул HTTP {} для диапазона.",
                                partial.status().as_u16()
                            )));
                        }
                        Err(error) => last_error = Some(error),
                    }
                    if attempt < 2 {
                        std::thread::sleep(std::time::Duration::from_secs(attempt + 1));
                    }
                }
                if !completed {
                    let _ = last_error;
                    return Err(invalid(
                        "Архив CVE загружен не полностью. Повторная загрузка продолжится с сохранённых частей.",
                    ));
                }
            }
            store.assemble(path)
        }
        status => Err(invalid(format!(
            "Загрузка архива CVE завершилась с HTTP {status}."
        ))),
    }
}

pub(crate) fn download_baseline(
    client: &crate::source_http::HttpClient,
    asset: &Asset,
    directory: &Path,
) -> Result<PathBuf, AuthError> {
    let path = directory.join("cve-baseline.zip");
    let mut last_error = None;
    for attempt in 0..2 {
        match download_to_cache(client, asset, &path, &asset.url) {
            Ok(()) => return Ok(path),
            Err(error) => {
                last_error = Some(error);
                if attempt == 0 {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            }
        }
    }
    Err(last_error.unwrap_or(AuthError::Unavailable))
}

fn pending_asset(directory: &Path) -> Option<Asset> {
    let metadata = fs::read(directory.join("cve-baseline.json")).ok()?;
    let asset = verified_metadata(&metadata).ok()?;
    let parts = directory.join(format!(".cve-{}.chunks", asset.sha256));
    let pending =
        fs::read_dir(parts).ok()?.flatten().any(|entry| {
            entry.file_name().to_str().is_some_and(|name| {
                name.is_ascii() && name.bytes().all(|byte| byte.is_ascii_digit())
            }) && entry.file_type().is_ok_and(|kind| kind.is_file())
        });
    pending.then_some(asset)
}

fn write_metadata(directory: &Path, asset: &Asset) -> Result<(), AuthError> {
    let (temporary, mut file) = temporary_file(directory, "cve-metadata")?;
    let data =
        crate::canonical::encode(&serde_json::to_value(asset).map_err(|_| AuthError::Unavailable)?);
    file.write_all(&data)
        .map_err(|_| invalid("Не удалось сохранить метаданные CVE."))?;
    file.sync_all()
        .map_err(|_| invalid("Не удалось синхронизировать метаданные CVE."))?;
    drop(file);
    fs::rename(&temporary.path, directory.join("cve-baseline.json"))
        .map_err(|_| invalid("Не удалось установить метаданные CVE."))
}

pub(crate) fn download_official(directory: &Path) -> Result<(PathBuf, Asset), AuthError> {
    fs::create_dir_all(directory)
        .map_err(|_| invalid("Не удалось создать каталог загрузки CVE."))?;
    let client =
        crate::source_http::HttpClient::for_source("cve", std::time::Duration::from_secs(45))?;
    let asset = match pending_asset(directory) {
        Some(asset) => asset,
        None => {
            let token = std::env::var("AUDIT_CVE_GITHUB_TOKEN").unwrap_or_default();
            let authorization;
            let mut headers = vec![("Accept", "application/vnd.github+json")];
            if !token.is_empty() {
                if token.len() > 4096 || token.contains(['\r', '\n']) {
                    return Err(invalid("Некорректный AUDIT_CVE_GITHUB_TOKEN."));
                }
                authorization = format!("Bearer {token}");
                headers.push(("Authorization", authorization.as_str()));
            }
            let releases = crate::source_http::retrieve(
                &client,
                "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=40",
                &headers,
                4 * 1024 * 1024,
            )?;
            let asset = select_baseline(&releases)?;
            write_metadata(directory, &asset)?;
            asset
        }
    };
    let path = download_baseline(&client, &asset, directory)?;
    Ok((path, asset))
}

#[cfg(test)]
mod download_tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    use sha2::Digest as _;
    use zip::{ZipWriter, write::SimpleFileOptions};

    use super::{Asset, ChunkStore, RANGE_BYTES};

    #[test]
    fn official_download_resumes_saved_ranges_and_preserves_content() {
        let folder = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../target/cve-http-ranges-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let original = folder.join("original.zip");
        let mut zip = ZipWriter::new(std::fs::File::create(&original).unwrap());
        zip.start_file(
            "padding.bin",
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
        )
        .unwrap();
        zip.write_all(&vec![42; RANGE_BYTES + 1024]).unwrap();
        zip.finish().unwrap();
        let bytes = Arc::new(std::fs::read(&original).unwrap());
        let asset = Asset {
            date: "2099-01-02".into(), asset: "2099-01-02_all_CVEs_at_midnight.zip.zip".into(),
            url: "https://github.com/CVEProject/cvelistV5/releases/download/cve_2099-01-02_1200Z/2099-01-02_all_CVEs_at_midnight.zip.zip".into(),
            size: bytes.len() as u64, sha256: format!("{:x}", sha2::Sha256::digest(bytes.as_slice())),
        };
        let store = ChunkStore::new(&folder, &asset).unwrap();
        store.write_part(0, &bytes[..RANGE_BYTES]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/asset", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let server_requests = requests.clone();
        let server_bytes = bytes.clone();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                loop {
                    let count = stream.read(&mut buffer).unwrap();
                    request.extend_from_slice(&buffer[..count]);
                    if request.windows(4).any(|part| part == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8(request).unwrap();
                let range = request
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("Range: bytes=")
                            .or_else(|| line.strip_prefix("range: bytes="))
                    })
                    .unwrap();
                let (start, end) = range.trim().split_once('-').unwrap();
                let start: usize = start.parse().unwrap();
                let end: usize = end.parse().unwrap();
                server_requests.lock().unwrap().push((start, end));
                let body = &server_bytes[start..=end];
                let headers = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    server_bytes.len(),
                    body.len()
                );
                stream.write_all(headers.as_bytes()).unwrap();
                stream.write_all(body).unwrap();
            }
        });
        let client =
            crate::source_http::HttpClient::for_source("test", std::time::Duration::from_secs(5))
                .unwrap();
        let destination = folder.join("cve-baseline.zip");
        super::download_to_cache(&client, &asset, &destination, &url).unwrap();
        server.join().unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), bytes.as_slice());
        assert_eq!(
            *requests.lock().unwrap(),
            [(0, RANGE_BYTES - 1), (RANGE_BYTES, bytes.len() - 1)]
        );
        let _ = std::fs::remove_dir_all(folder);
    }
}

#[derive(Debug)]
struct Fact {
    kind: &'static str,
    content: String,
    digest: String,
    original_hash: String,
}

fn normalize_serial(batch: &[BatchRecord]) -> Result<Vec<Fact>, AuthError> {
    batch
        .iter()
        .map(|entry| {
            let record = crate::catalog_records::cve(&entry.data).map_err(|_| {
                invalid(format!(
                    "{}: запись не соответствует CVE Program.",
                    entry.external_id
                ))
            })?;
            if record.external_id != entry.external_id {
                return Err(invalid("Идентификатор CVE расходится с именем файла."));
            }
            let content = String::from_utf8(crate::canonical::encode(&record.normalized))
                .map_err(|_| AuthError::Unavailable)?;
            Ok(Fact {
                kind: record.kind,
                digest: crate::canonical::digest(&record.normalized),
                original_hash: format!("{:x}", Sha256::digest(&entry.data)),
                content,
            })
        })
        .collect()
}

fn normalize_batch(batch: &[BatchRecord], workers: usize) -> Result<Vec<Fact>, AuthError> {
    if !(1..=8).contains(&workers) {
        return Err(invalid("AUDIT_CVE_IMPORT_WORKERS должен быть от 1 до 8."));
    }
    if workers == 1 || batch.len() < 2 {
        return normalize_serial(batch);
    }
    let chunk_size = batch.len().div_ceil(workers);
    let groups = std::thread::scope(|scope| {
        let handles = batch
            .chunks(chunk_size)
            .map(|chunk| scope.spawn(move || normalize_serial(chunk)))
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|handle| {
                handle.join().map_err(|_| {
                    eprintln!("CVE normalization worker panicked");
                    AuthError::Unavailable
                })?
            })
            .collect::<Result<Vec<_>, AuthError>>()
    })?;
    Ok(groups.into_iter().flatten().collect())
}

fn push_copy_text(row: &mut String, value: &str) {
    for character in value.chars() {
        match character {
            '\\' => row.push_str("\\\\"),
            '\t' => row.push_str("\\t"),
            '\n' => row.push_str("\\n"),
            '\r' => row.push_str("\\r"),
            other => row.push(other),
        }
    }
}

fn push_hex(row: &mut String, data: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    row.reserve(data.len() * 2);
    for byte in data {
        row.push(HEX[(byte >> 4) as usize] as char);
        row.push(HEX[(byte & 15) as usize] as char);
    }
}

fn copy_batch(
    transaction: &mut postgres::Transaction,
    batch: &[BatchRecord],
    facts: &[Fact],
    revision: &str,
    url: &str,
) -> Result<(), AuthError> {
    if batch.len() != facts.len() {
        return Err(AuthError::Unavailable);
    }
    let mut documents = transaction.copy_in("COPY catalog_documents (revision_id,original_name,upstream_url,original,sha256) FROM STDIN WITH (FORMAT text)")?;
    for (entry, fact) in batch.iter().zip(facts) {
        let mut row = String::new();
        push_copy_text(&mut row, revision);
        row.push('\t');
        push_copy_text(&mut row, &entry.name);
        row.push('\t');
        push_copy_text(&mut row, url);
        row.push_str("\t\\\\x");
        push_hex(&mut row, &entry.data);
        row.push('\t');
        push_copy_text(&mut row, &fact.original_hash);
        row.push('\n');
        documents
            .write_all(row.as_bytes())
            .map_err(|_| AuthError::Unavailable)?;
    }
    documents.finish()?;
    let mut records = transaction.copy_in("COPY catalog_records (revision_id,external_id,kind,normalized,original_name,sha256) FROM STDIN WITH (FORMAT text)")?;
    for (entry, fact) in batch.iter().zip(facts) {
        let mut row = String::new();
        push_copy_text(&mut row, revision);
        row.push('\t');
        push_copy_text(&mut row, &entry.external_id);
        row.push('\t');
        push_copy_text(&mut row, fact.kind);
        row.push('\t');
        push_copy_text(&mut row, &fact.content);
        row.push('\t');
        push_copy_text(&mut row, &entry.name);
        row.push('\t');
        push_copy_text(&mut row, &fact.digest);
        row.push('\n');
        records
            .write_all(row.as_bytes())
            .map_err(|_| AuthError::Unavailable)?;
    }
    records.finish()?;
    Ok(())
}

fn import_workers() -> Result<usize, AuthError> {
    let default = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(4);
    match std::env::var("AUDIT_CVE_IMPORT_WORKERS") {
        Ok(value) => value
            .parse::<usize>()
            .ok()
            .filter(|workers| (1..=8).contains(workers))
            .ok_or_else(|| invalid("AUDIT_CVE_IMPORT_WORKERS должен быть от 1 до 8.")),
        Err(_) => Ok(default),
    }
}

pub(crate) fn publish(
    database: &mut postgres::Client,
    path: &Path,
    asset: &Asset,
) -> Result<Value, AuthError> {
    asset.validate_common()?;
    if fs::metadata(path)
        .map_err(|_| invalid("Ежедневный архив CVE отсутствует."))?
        .len()
        != asset.size
    {
        return Err(invalid(
            "Размер ежедневного архива CVE расходится с выпуском.",
        ));
    }
    if file_sha256(path)? != asset.sha256 {
        return Err(invalid("Хеш ежедневного архива CVE расходится с выпуском."));
    }
    let workers = import_workers()?;
    let mut transaction = database.transaction()?;
    transaction.execute("SET LOCAL statement_timeout = '15min'", &[])?;
    let previous = transaction.query_one(
        "SELECT s.active_revision::text, r.manifest FROM catalog_sources s
        LEFT JOIN catalog_revisions r ON s.active_revision = r.id WHERE s.name = 'cve'",
        &[],
    )?;
    let previous_id = previous.get::<_, Option<String>>(0);
    let previous_manifest = previous.get::<_, Option<Value>>(1);
    if previous_manifest
        .as_ref()
        .and_then(|manifest| manifest.get("date"))
        .and_then(Value::as_str)
        .is_some_and(|date| date > asset.date.as_str())
    {
        return Err(invalid("Ежедневный архив старше активной базы CVE."));
    }
    if let Some(existing) = transaction.query_opt("SELECT id::text, record_count FROM catalog_revisions WHERE source='cve' AND content_sha256=$1", &[&asset.sha256])? {
        let revision = existing.get::<_, String>(0);
        let activated = previous_id.as_ref().is_none_or(|id| id == &revision);
        if activated {
            transaction.execute("UPDATE catalog_sources SET active_revision=$1::text::uuid,last_success=clock_timestamp(),last_error=NULL WHERE name='cve'", &[&revision])?;
        } else {
            transaction.execute("UPDATE catalog_sources SET last_error=NULL WHERE name='cve'", &[])?;
        }
        let records = existing.get::<_, i32>(1);
        transaction.commit()?;
        return Ok(json!({"revision":revision,"records":records,"duplicate":true,"coverage":"complete","activated":activated}));
    }
    let mut daily = DailyArchive::open(path)?;
    let members = daily.members.clone();
    let count = i32::try_from(members.len()).map_err(|_| invalid("Слишком много записей CVE."))?;
    let manifest = json!({"kind":"daily-cve","date":asset.date,"asset":asset.asset,"url":asset.url,"size":asset.size,"sha256":asset.sha256});
    let revision: String = transaction.query_one("INSERT INTO catalog_revisions(source,content_sha256,revision_label,coverage,manifest,record_count)
        VALUES ('cve',$1,$2,'complete',$3,$4) RETURNING id::text", &[&asset.sha256,&format!("daily:{}",asset.date),&manifest,&count])?.get(0);
    let mut position = 0usize;
    while position < members.len() {
        let mut end = position;
        let mut bytes = 0u64;
        while end < members.len() && end - position < BATCH_RECORDS {
            let next = members[end].size;
            if end > position && bytes + next > BATCH_BYTES {
                break;
            }
            bytes += next;
            end += 1;
        }
        let batch = daily.read_batch(&members[position..end])?;
        let facts = normalize_batch(&batch, workers)?;
        copy_batch(&mut transaction, &batch, &facts, &revision, &asset.url)?;
        position = end;
    }
    let changes = if let Some(previous_id) = previous_id {
        let delta = transaction.query_one("WITH n AS (SELECT external_id,sha256 FROM catalog_records WHERE revision_id=$1::text::uuid),
            o AS (SELECT external_id,sha256 FROM catalog_records WHERE revision_id=$2::text::uuid)
            SELECT count(*) FILTER (WHERE o.external_id IS NULL),count(*) FILTER (WHERE n.sha256<>o.sha256),count(*) FILTER (WHERE n.external_id IS NULL)
            FROM n FULL OUTER JOIN o USING(external_id)", &[&revision,&previous_id])?;
        json!({"added":delta.get::<_,i64>(0),"changed":delta.get::<_,i64>(1),"absent_from_new_snapshot":delta.get::<_,i64>(2)})
    } else {
        json!({"added":count,"changed":0,"absent_from_new_snapshot":0})
    };
    transaction.execute("UPDATE catalog_sources SET active_revision=$1::text::uuid,last_success=clock_timestamp(),last_error=NULL WHERE name='cve'", &[&revision])?;
    transaction.commit()?;
    Ok(
        json!({"revision":revision,"records":count,"coverage":"complete","duplicate":false,"activated":true,
        "added":changes["added"],"changed":changes["changed"],"absent_from_new_snapshot":changes["absent_from_new_snapshot"]}),
    )
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::{Path, PathBuf};

    use serde_json::json;
    use sha2::Digest as _;
    use zip::{ZipWriter, write::SimpleFileOptions};

    use super::{Asset, ChunkStore, RANGE_BYTES};

    fn root(name: &str) -> PathBuf {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../target/cve-baseline-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn record(identifier: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "dataType":"CVE_RECORD","dataVersion":"5.1",
            "cveMetadata":{"cveId":identifier,"state":"REJECTED","dateRejected":"2026-01-01T01:01:00.000Z",
                "assignerOrgId":"b76a2107-4410-4e73-b5be-84171fd7555d"},
            "containers":{"cna":{"providerMetadata":{"orgId":"b76a2107-4410-4e73-b5be-84171fd7555d"},
                "rejectedReasons":[{"lang":"en","value":"Synthetic test."}]}}}
        )).unwrap()
    }

    fn nested_archive(path: &Path, name: &str, identifier: &str) -> Asset {
        let mut inner = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        inner
            .start_file(name, SimpleFileOptions::default())
            .unwrap();
        inner.write_all(&record(identifier)).unwrap();
        let inner = inner.finish().unwrap().into_inner();
        let mut outer = ZipWriter::new(std::fs::File::create(path).unwrap());
        outer
            .start_file("cves.zip", SimpleFileOptions::default())
            .unwrap();
        outer.write_all(&inner).unwrap();
        outer.finish().unwrap();
        Asset {
            date: "2099-01-02".into(), asset: "2099-01-02_all_CVEs_at_midnight.zip.zip".into(),
            url: "https://github.com/CVEProject/cvelistV5/releases/download/cve_2099-01-02_1200Z/2099-01-02_all_CVEs_at_midnight.zip.zip".into(),
            size: std::fs::metadata(path).unwrap().len(), sha256: super::file_sha256(path).unwrap(),
        }
    }

    #[test]
    fn release_metadata_is_official_and_ranges_resume_only_missing_parts() {
        let folder = root("ranges");
        let path = folder.join("daily.zip");
        let mut archive = ZipWriter::new(std::fs::File::create(&path).unwrap());
        archive
            .start_file(
                "padding.bin",
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
            )
            .unwrap();
        archive.write_all(&vec![42; RANGE_BYTES + 1024]).unwrap();
        archive.finish().unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let asset = Asset {
            date: "2099-01-02".into(), asset: "2099-01-02_all_CVEs_at_midnight.zip.zip".into(),
            url: "https://github.com/CVEProject/cvelistV5/releases/download/cve_2099-01-02_1200Z/2099-01-02_all_CVEs_at_midnight.zip.zip".into(),
            size: bytes.len() as u64, sha256: format!("{:x}", sha2::Sha256::digest(&bytes)),
        };
        let metadata = serde_json::to_vec(&asset).unwrap();
        assert_eq!(super::verified_metadata(&metadata).unwrap(), asset);
        let mut wrong = serde_json::to_value(&asset).unwrap();
        wrong["date"] = json!("2099-01-01");
        assert!(super::verified_metadata(&serde_json::to_vec(&wrong).unwrap()).is_err());

        let releases = serde_json::to_vec(&json!([
            {"tag_name":"cve_2099-01-01_2359Z","draft":false,"assets":[{"name":"2099-01-01_all_CVEs_at_midnight.zip.zip",
                "browser_download_url":"https://github.com/CVEProject/cvelistV5/releases/download/cve_2099-01-01_2359Z/2099-01-01_all_CVEs_at_midnight.zip.zip",
                "size":123,"digest":format!("sha256:{}", "1".repeat(64))}]},
            {"tag_name":"cve_2099-01-02_1200Z","draft":false,"assets":[{"name":asset.asset,
                "browser_download_url":asset.url,"size":asset.size,"digest":format!("sha256:{}",asset.sha256)}]}
        ])).unwrap();
        assert_eq!(super::select_baseline(&releases).unwrap(), asset);

        let store = ChunkStore::new(&folder, &asset).unwrap();
        assert!(store.missing_parts().unwrap().len() >= 2);
        let first = store.missing_parts().unwrap()[0];
        let end = std::cmp::min(first + RANGE_BYTES, bytes.len());
        store.write_part(first, &bytes[first..end]).unwrap();
        let remaining = store.missing_parts().unwrap();
        assert!(!remaining.contains(&first));
        for start in remaining {
            let end = std::cmp::min(start + RANGE_BYTES, bytes.len());
            store.write_part(start, &bytes[start..end]).unwrap();
        }
        assert!(store.missing_parts().unwrap().is_empty());
        assert_eq!(
            super::range_header(RANGE_BYTES, bytes.len() as u64),
            format!(
                "bytes={RANGE_BYTES}-{}",
                std::cmp::min(2 * RANGE_BYTES, bytes.len()) - 1
            )
        );
        let installed = folder.join("installed.zip");
        store.assemble(&installed).unwrap();
        assert_eq!(std::fs::read(&installed).unwrap(), bytes);
        assert!(!store.directory.exists());
        let replacement = ChunkStore::new(&folder, &asset).unwrap();
        let first = replacement.missing_parts().unwrap()[0];
        let end = std::cmp::min(first + RANGE_BYTES, bytes.len());
        replacement.write_part(first, &bytes[first..end]).unwrap();
        assert!(replacement.assemble(&installed).is_err());
        assert_eq!(std::fs::read(&installed).unwrap(), bytes);
        for start in replacement.missing_parts().unwrap() {
            let end = std::cmp::min(start + RANGE_BYTES, bytes.len());
            replacement.write_part(start, &bytes[start..end]).unwrap();
        }
        replacement.assemble(&installed).unwrap();
        assert_eq!(std::fs::read(&installed).unwrap(), bytes);
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn daily_archive_accepts_variable_width_groups_and_rejects_bad_layout() {
        fn entry(name: &str) -> super::Entry {
            super::Entry {
                name: name.into(),
                index: 0,
                size: 1,
            }
        }
        let members = super::archive_members(vec![
            entry("cves/2021/24xxx/CVE-2021-24812.json"),
            entry("cves/2021/100xxx/CVE-2021-100001.json"),
        ])
        .unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].external_id, "CVE-2021-100001");
        assert_eq!(members[1].external_id, "CVE-2021-24812");
        assert_eq!(members[0].size, 1);
        for group in [
            "24xx", "24xxxx", "x24xxx", "a24xxx", "24Xxx", "24xxX", "xxx", "",
        ] {
            let name = format!("cves/2021/{group}/CVE-2021-24812.json");
            assert!(
                super::archive_members(vec![entry(&name)]).is_err(),
                "accepted group {group:?}"
            );
        }
        assert!(
            super::archive_members(vec![
                entry("cves/2021/24xxx/CVE-2021-24812.json"),
                entry("cves/2021/100xxx/CVE-2021-24812.json")
            ])
            .is_err()
        );
        assert!(super::archive_members(vec![entry("cves/2021/24xxx/CVE-2021-248A.json")]).is_err());
        assert!(
            super::archive_members(vec![entry("cves/2021/24xxx/CVE-2021-24812.json/extra")])
                .is_err()
        );
        assert!(
            super::archive_members(vec![super::Entry {
                name: "cves/2021/24xxx/CVE-2021-24812.json".into(),
                index: 0,
                size: 0
            }])
            .is_err()
        );
    }

    #[test]
    fn opening_nested_archive_leaves_seed_directory_unchanged() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("daily.zip");
        nested_archive(&path, "cves/2099/0xxx/CVE-2099-0001.json", "CVE-2099-0001");
        let names = || {
            std::fs::read_dir(folder.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect::<Vec<_>>()
        };
        let before = names();
        let mut archive = super::DailyArchive::open(&path).unwrap();
        assert_eq!(names(), before);
        assert_eq!(
            archive.read_batch(&archive.members.clone()).unwrap().len(),
            1
        );
        drop(archive);
        assert_eq!(names(), before);
    }

    #[test]
    fn nested_daily_archive_validates_members_and_record_identity() {
        let folder = root("layout");
        let path = folder.join("daily.zip");
        nested_archive(&path, "cves/2099/0xxx/CVE-2099-0001.json", "CVE-2099-0001");
        let mut daily = super::DailyArchive::open(&path).unwrap();
        assert_eq!(daily.members.len(), 1);
        let batch = daily.read_batch(&daily.members.clone()).unwrap();
        assert_eq!(super::normalize_batch(&batch, 1).unwrap().len(), 1);
        let mismatch = folder.join("mismatch.zip");
        nested_archive(
            &mismatch,
            "cves/2099/0xxx/CVE-2099-0002.json",
            "CVE-2099-0001",
        );
        let mut daily = super::DailyArchive::open(&mismatch).unwrap();
        let batch = daily.read_batch(&daily.members.clone()).unwrap();
        assert!(super::normalize_batch(&batch, 1).is_err());
        let _ = std::fs::remove_dir_all(folder);
    }
}
