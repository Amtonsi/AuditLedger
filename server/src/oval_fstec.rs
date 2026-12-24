use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use chrono::NaiveDate;
use fancy_regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::{auth::AuthError, canonical, oval};

const URL: &str = "https://bdu.fstec.ru/files/scanoval.zip";
const MAX_ARCHIVE: usize = 64 * 1024 * 1024;
const MAX_PARTS: usize = 8;
const XMLDSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}
fn sha256(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn profile(value: &str) -> bool {
    value
        .strip_prefix("fstec-windows-part")
        .is_some_and(|number| {
            !number.is_empty()
                && number.len() <= 18
                && !number.starts_with('0')
                && number.bytes().all(|byte| byte.is_ascii_digit())
        })
}
fn part_name(name: &str) -> Option<(u32, u32, u32, u32)> {
    let expression =
        Regex::new(r"(?i)^AllForFSTEC_(\d{4})_(\d{2})_(\d{2})_create_sign_part([1-9]\d*)\.xml$")
            .ok()?;
    let captures = expression.captures(name).ok()??;
    Some((
        captures.get(1)?.as_str().parse().ok()?,
        captures.get(2)?.as_str().parse().ok()?,
        captures.get(3)?.as_str().parse().ok()?,
        captures.get(4)?.as_str().parse().ok()?,
    ))
}
fn temporary(parent: &Path) -> Result<PathBuf, AuthError> {
    let mut random = [0u8; 12];
    getrandom::fill(&mut random).map_err(|_| AuthError::Unavailable)?;
    let path = parent.join(format!(
        ".import-{}",
        data_encoding::HEXLOWER.encode(&random)
    ));
    fs::create_dir(&path).map_err(|_| AuthError::Unavailable)?;
    Ok(path)
}
struct RemoveDirectory(PathBuf);
impl Drop for RemoveDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn replace(source: &Path, destination: &Path) -> Result<(), AuthError> {
    match fs::rename(source, destination) {
        Ok(()) => Ok(()),
        Err(_) if destination.exists() => {
            fs::remove_file(destination).map_err(|_| AuthError::Unavailable)?;
            fs::rename(source, destination).map_err(|_| AuthError::Unavailable)
        }
        Err(_) => Err(AuthError::Unavailable),
    }
}

pub(crate) fn describe(path: &Path) -> Result<Value, AuthError> {
    let raw = fs::read(path).map_err(|_| AuthError::Unavailable)?;
    let root = oval::document(
        &raw,
        oval::MAX_DEFINITIONS_FILE,
        "Ожидается документ определений OVAL.",
    )?;
    if !root.is(oval::DEFINITIONS_NS, "oval_definitions") {
        return Err(invalid("Ожидается документ определений OVAL."));
    }
    let mut classes = Map::new();
    let mut tests = Map::new();
    let mut ids = BTreeSet::new();
    if let Some(definitions) = root.child(oval::DEFINITIONS_NS, "definitions") {
        for definition in definitions.children(oval::DEFINITIONS_NS, "definition") {
            let id = definition.attribute("id");
            if !oval::valid_id(id, "def")
                || !ids.insert(id.to_owned())
                || ids.len() > oval::MAX_DEFINITIONS
            {
                return Err(invalid(
                    "Некорректный или повторный идентификатор определения OVAL.",
                ));
            }
            let class = definition
                .attributes
                .get("class")
                .map_or("unknown", String::as_str);
            classes.insert(
                class.into(),
                json!(classes.get(class).and_then(Value::as_u64).unwrap_or(0) + 1),
            );
        }
    }
    if let Some(group) = root.child(oval::DEFINITIONS_NS, "tests") {
        for test in &group.children {
            tests.insert(
                test.name.clone(),
                json!(tests.get(&test.name).and_then(Value::as_u64).unwrap_or(0) + 1),
            );
        }
    }
    let timestamp = root
        .path(&[
            (oval::DEFINITIONS_NS, "generator"),
            (oval::COMMON_NS, "timestamp"),
        ])
        .map(|node| node.text.clone());
    let schema = root
        .path(&[
            (oval::DEFINITIONS_NS, "generator"),
            (oval::COMMON_NS, "schema_version"),
        ])
        .map(|node| node.text.clone());
    let signed = root.children(XMLDSIG, "Signature").next().is_some();
    if classes
        .get("vulnerability")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        == 0
        || timestamp.is_none()
        || schema.is_none()
        || !signed
    {
        return Err(invalid(
            "В части ФСТЭК отсутствуют правила, метаданные OVAL или XML-подпись.",
        ));
    }
    Ok(
        json!({"sha256":sha256(&raw), "records":ids.len(), "classes":classes, "tests":tests,
        "rules_timestamp":timestamp, "schema_version":schema, "xml_signature_present":signed}),
    )
}

pub(crate) fn import_archive(
    source: &Path,
    root: &Path,
    expected_sha256: Option<&str>,
    official_download: bool,
) -> Result<Value, AuthError> {
    if !official_download && !expected_sha256.is_some_and(hash) {
        return Err(invalid(
            "Для локального ZIP ФСТЭК требуется закреплённый SHA-256.",
        ));
    }
    let base = root.join("oval-fstec");
    fs::create_dir_all(&base).map_err(|_| AuthError::Unavailable)?;
    let temporary = RemoveDirectory(temporary(&base)?);
    let raw =
        fs::read(source).map_err(|_| invalid("Архив ФСТЭК отсутствует или превышает 64 МиБ."))?;
    if raw.is_empty() || raw.len() > MAX_ARCHIVE {
        return Err(invalid("Архив ФСТЭК отсутствует или превышает 64 МиБ."));
    }
    let digest = sha256(&raw);
    if expected_sha256.is_some_and(|expected| expected != digest) {
        return Err(invalid(
            "SHA-256 архива ФСТЭК не совпадает с закреплённым значением.",
        ));
    }
    let stage = temporary.0.join("edition");
    fs::create_dir(&stage).map_err(|_| AuthError::Unavailable)?;
    let mut archive = ZipArchive::new(std::io::Cursor::new(raw))
        .map_err(|_| invalid("Не удалось проверить ZIP редакции OVAL ФСТЭК."))?;
    if archive.is_empty() || archive.len() > MAX_PARTS {
        return Err(invalid(
            "ZIP ФСТЭК должен содержать от двух до восьми частей.",
        ));
    }
    let mut members = BTreeMap::new();
    let mut total = 0u64;
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|_| invalid("Не удалось проверить ZIP редакции OVAL ФСТЭК."))?;
        if part_name(entry.name()).is_none()
            || entry.is_dir()
            || entry.encrypted()
            || entry.size() == 0
            || entry.size() > oval::MAX_DEFINITIONS_FILE as u64
            || entry
                .unix_mode()
                .is_some_and(|mode| mode & 0o170000 != 0 && mode & 0o170000 != 0o100000)
        {
            return Err(invalid("Неподдерживаемый файл в ZIP ФСТЭК."));
        }
        let folded = entry.name().to_lowercase();
        if members.insert(folded, index).is_some() {
            return Err(invalid("Повторяющийся файл в ZIP ФСТЭК."));
        }
        total = total
            .checked_add(entry.size())
            .ok_or_else(|| invalid("Превышен лимит распаковки OVAL ФСТЭК."))?;
        if total > (oval::MAX_DEFINITIONS_FILE * MAX_PARTS) as u64 {
            return Err(invalid("Превышен лимит распаковки OVAL ФСТЭК."));
        }
    }
    let mut parts = Vec::new();
    for (_, index) in members {
        let mut entry = archive
            .by_index(index)
            .map_err(|_| invalid("Не удалось проверить ZIP редакции OVAL ФСТЭК."))?;
        let name = entry.name().to_owned();
        let (year, month, day, part) =
            part_name(&name).ok_or_else(|| invalid("Неподдерживаемый файл в ZIP ФСТЭК."))?;
        let issued = NaiveDate::from_ymd_opt(year as i32, month, day)
            .ok_or_else(|| invalid("Некорректная дата редакции ФСТЭК."))?;
        let profile = format!("fstec-windows-part{part}");
        let path = stage.join(format!("{profile}.xml"));
        let mut target = fs::File::create_new(&path).map_err(|_| AuthError::Unavailable)?;
        let copied = std::io::copy(
            &mut entry.by_ref().take(oval::MAX_DEFINITIONS_FILE as u64 + 1),
            &mut target,
        )
        .map_err(|_| invalid("Не удалось распаковать часть OVAL ФСТЭК."))?;
        target.sync_all().map_err(|_| AuthError::Unavailable)?;
        if copied == 0 || copied > oval::MAX_DEFINITIONS_FILE as u64 {
            return Err(invalid("Часть OVAL ФСТЭК превышает допустимый размер."));
        }
        let mut info = describe(&path)?;
        if !info["rules_timestamp"]
            .as_str()
            .is_some_and(|stamp| stamp.starts_with(&format!("{}T", issued.format("%Y-%m-%d"))))
        {
            return Err(invalid("Даты файла и генератора OVAL расходятся."));
        }
        let object = info.as_object_mut().expect("description object");
        object.insert("part".into(), json!(part));
        object.insert("profile".into(), json!(profile));
        object.insert("platform".into(), json!("windows"));
        object.insert("filename".into(), json!(name));
        object.insert("origin".into(), json!(URL));
        object.insert(
            "published_date".into(),
            json!(issued.format("%Y-%m-%d").to_string()),
        );
        parts.push(info);
    }
    parts.sort_by_key(|part| part["part"].as_u64().unwrap_or(0));
    let consecutive = parts.len() >= 2
        && parts
            .iter()
            .enumerate()
            .all(|(index, part)| part["part"].as_u64() == Some(index as u64 + 1));
    let one_day = parts.first().is_some_and(|first| {
        parts
            .iter()
            .all(|part| part["published_date"] == first["published_date"])
    });
    if !consecutive || !one_day {
        return Err(invalid(
            "ZIP ФСТЭК должен содержать все последовательные части одной редакции.",
        ));
    }
    let records = parts
        .iter()
        .map(|part| part["records"].as_u64().unwrap_or(0))
        .sum::<u64>();
    let mut info = json!({"format":1, "sha256":digest, "origin":URL, "parts":parts,
        "published_date":parts[0]["published_date"], "records":records,
        "verification":if official_download { "official-https" } else { "pinned-sha256" }, "xml_signatures_verified":false});
    fs::write(stage.join("manifest.json"), canonical::encode(&info))
        .map_err(|_| AuthError::Unavailable)?;
    let destination = base.join(&digest);
    if destination.exists() {
        let existing = read_edition(&destination)
            .ok_or_else(|| invalid("Существующая редакция ФСТЭК повреждена."))?;
        if existing["parts"] != info["parts"] {
            return Err(invalid(
                "Существующая редакция ФСТЭК не совпадает с импортом.",
            ));
        }
        info = existing;
    } else if fs::rename(&stage, &destination).is_err() {
        let existing = read_edition(&destination).ok_or_else(|| AuthError::Unavailable)?;
        if existing["parts"] != info["parts"] {
            return Err(AuthError::Unavailable);
        }
        info = existing;
    }
    let active_path = temporary.0.join("active.json");
    fs::write(&active_path, canonical::encode(&json!({"sha256":digest})))
        .map_err(|_| AuthError::Unavailable)?;
    replace(&active_path, &base.join("active.json"))?;
    Ok(info)
}

pub(crate) fn read_edition(directory: &Path) -> Option<Value> {
    let data = fs::read(directory.join("manifest.json")).ok()?;
    if data.len() > 64 * 1024 {
        return None;
    }
    let info: Value = serde_json::from_slice(&data).ok()?;
    (info.get("sha256")?.as_str()? == directory.file_name()?.to_str()?
        && info.get("origin")?.as_str()? == URL)
        .then_some(info)
}

pub(crate) fn active(root: &Path) -> Option<Value> {
    let base = root.join("oval-fstec");
    let data = fs::read(base.join("active.json")).ok()?;
    if data.len() > 256 {
        return None;
    }
    let active: Value = serde_json::from_slice(&data).ok()?;
    let digest = active.get("sha256")?.as_str()?;
    hash(digest)
        .then(|| read_edition(&base.join(digest)))
        .flatten()
}

pub(crate) fn fetch(root: &Path) -> Result<Value, AuthError> {
    fetch_from(root, URL)
}

fn content_range(value: &str, previous: u64) -> Option<u64> {
    let (range, total) = value.strip_prefix("bytes ")?.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let start = start.parse::<u64>().ok()?;
    let end = end.parse::<u64>().ok()?;
    let total = total.parse::<u64>().ok()?;
    if start != previous
        || end < start
        || end + 1 != total
        || total == 0
        || total > MAX_ARCHIVE as u64
    {
        return None;
    }
    Some(total - start)
}

fn save_response(
    response: &mut crate::source_http::Response,
    path: &Path,
    append: bool,
    maximum: u64,
) -> Result<u64, AuthError> {
    let declared = crate::source_http::header(response, "content-length")
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| invalid("Некорректный Content-Length источника OVAL ФСТЭК."))
        })
        .transpose()?;
    let mut options = fs::OpenOptions::new();
    options.create(true);
    if append {
        options.append(true);
    } else {
        options.write(true).truncate(true);
    }
    let mut output = options
        .open(path)
        .map_err(|_| invalid("Не удалось открыть файл загрузки OVAL ФСТЭК."))?;
    let copied = std::io::copy(
        &mut response
            .body_mut()
            .as_reader()
            .take(maximum.saturating_add(1)),
        &mut output,
    )
    .map_err(|_| invalid("Загрузка OVAL ФСТЭК оборвалась."))?;
    output
        .sync_all()
        .map_err(|_| invalid("Не удалось сохранить загрузку OVAL ФСТЭК."))?;
    if copied == 0 || copied > maximum || declared.is_some_and(|size| size != copied) {
        return Err(invalid(
            "Ответ источника OVAL ФСТЭК пуст, неполон или превышает 64 МиБ.",
        ));
    }
    Ok(copied)
}

fn fetch_from(root: &Path, url: &str) -> Result<Value, AuthError> {
    let client = crate::source_http::HttpClient::for_source(
        "oval_fstec",
        std::time::Duration::from_secs(90),
    )?;
    let base = root.join("oval-fstec");
    fs::create_dir_all(&base).map_err(|_| AuthError::Unavailable)?;
    let staging = RemoveDirectory(temporary(&base)?);
    let path = staging.0.join("scanoval.zip");
    let mut last_error = None;
    for attempt in 0..5u64 {
        let previous = fs::metadata(&path)
            .ok()
            .filter(|metadata| metadata.is_file())
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        if previous > MAX_ARCHIVE as u64 {
            return Err(invalid("Загрузка OVAL ФСТЭК превышает 64 МиБ."));
        }
        let range = (previous > 0).then(|| format!("bytes={previous}-"));
        let headers = range
            .as_deref()
            .map(|value| vec![("Range", value)])
            .unwrap_or_default();
        match client.get(url, &headers) {
            Ok(mut response) if response.status().as_u16() == 200 => {
                match save_response(&mut response, &path, false, MAX_ARCHIVE as u64) {
                    Ok(_) => return import_archive(&path, root, None, true),
                    Err(error) => last_error = Some(error),
                }
            }
            Ok(mut response) if response.status().as_u16() == 206 && previous > 0 => {
                let expected = crate::source_http::header(&response, "content-range")
                    .and_then(|value| content_range(value, previous))
                    .ok_or_else(|| {
                        invalid("Источник OVAL ФСТЭК вернул некорректный Content-Range.")
                    });
                match expected.and_then(|size| save_response(&mut response, &path, true, size)) {
                    Ok(_) => return import_archive(&path, root, None, true),
                    Err(error) => last_error = Some(error),
                }
            }
            Ok(response)
                if response.status().as_u16() == 416
                    && previous > 0
                    && crate::source_http::header(&response, "content-range")
                        == Some(format!("bytes */{previous}").as_str()) =>
            {
                return import_archive(&path, root, None, true);
            }
            Ok(response) => {
                let status = response.status().as_u16();
                last_error = Some(invalid(format!(
                    "Источник OVAL ФСТЭК вернул HTTP {status}."
                )));
                if !matches!(status, 429 | 500 | 502 | 503 | 504) {
                    break;
                }
            }
            Err(error) => last_error = Some(error),
        }
        if attempt < 4 {
            std::thread::sleep(std::time::Duration::from_secs(attempt + 1));
        }
    }
    Err(last_error.unwrap_or_else(|| invalid("Источник OVAL ФСТЭК недоступен после повторов.")))
}

pub(crate) fn resolve(
    root: &Path,
    profile_name: &str,
    digest: &str,
) -> Result<(Vec<u8>, Value), AuthError> {
    if !profile(profile_name) || !hash(digest) {
        return Err(invalid("Укажите идентификатор части ФСТЭК и SHA-256 XML."));
    }
    let base = root.join("oval-fstec");
    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        Err(_) => {
            return Err(invalid(
                "Закреплённая редакция OVAL ФСТЭК отсутствует на сервере.",
            ));
        }
    };
    let mut directories = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    directories.sort();
    for directory in directories {
        if !directory
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(hash)
        {
            continue;
        }
        let Some(info) = read_edition(&directory) else {
            continue;
        };
        if !info["parts"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|part| part["profile"] == profile_name && part["sha256"] == digest)
        {
            continue;
        }
        let data = fs::read(directory.join(format!("{profile_name}.xml")))
            .map_err(|_| AuthError::Unavailable)?;
        if data.len() > oval::MAX_DEFINITIONS_FILE || sha256(&data) != digest {
            return Err(invalid(
                "Сохранённый XML ФСТЭК не совпадает с закреплённой редакцией.",
            ));
        }
        return Ok((
            data,
            json!({"profile":profile_name, "source_sha256":info["sha256"],
            "verification":info["verification"], "xml_signature_verified":false}),
        ));
    }
    Err(invalid(
        "Закреплённая редакция OVAL ФСТЭК отсутствует на сервере.",
    ))
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::Write,
        path::{Path, PathBuf},
    };

    use sha2::{Digest, Sha256};
    use zip::{ZipWriter, write::SimpleFileOptions};

    fn temporary() -> PathBuf {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!(
            "auditledger-fstec-{}",
            data_encoding::HEXLOWER.encode(&random)
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    fn archive(path: &Path, numbers: &[u32], day: u32) -> String {
        let mut archive = ZipWriter::new(fs::File::create(path).unwrap());
        for number in numbers {
            archive
                .start_file(
                    format!("AllForFSTEC_2026_11_{day:02}_create_sign_part{number}.xml"),
                    SimpleFileOptions::default(),
                )
                .unwrap();
            write!(archive, r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-{day:02}T11:08:01</c:timestamp></generator><definitions><definition id="oval:test.fstec:def:{number}" version="1" class="vulnerability"/></definitions><ds:Signature/></oval_definitions>"#).unwrap();
        }
        archive.finish().unwrap();
        format!("{:x}", Sha256::digest(fs::read(path).unwrap()))
    }

    #[test]
    fn multipart_resolution_and_bad_update_preserve_active_edition() {
        let root = temporary();
        let first = root.join("first.zip");
        let checksum = archive(&first, &[2, 1], 11);
        assert!(super::import_archive(&first, &root, Some(&"1".repeat(64)), false).is_err());
        let edition = super::import_archive(&first, &root, Some(&checksum), false).unwrap();
        assert_eq!(edition["records"], 2);
        assert_eq!(edition["verification"], "pinned-sha256");
        assert_eq!(edition["xml_signatures_verified"], false);
        let part = &edition["parts"][0];
        let (raw, provenance) = crate::oval_profiles::resolve(
            &root,
            part["profile"].as_str().unwrap(),
            part["sha256"].as_str().unwrap(),
            "windows",
        )
        .unwrap();
        assert!(
            String::from_utf8(raw)
                .unwrap()
                .contains("oval:test.fstec:def:1")
        );
        assert_eq!(provenance["source_sha256"], checksum);
        let bad = root.join("bad.zip");
        let wrong = archive(&bad, &[1], 12);
        assert!(super::import_archive(&bad, &root, Some(&wrong), false).is_err());
        assert_eq!(super::active(&root).unwrap()["sha256"], checksum);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn official_download_resumes_an_interrupted_range() {
        use std::io::{Read as _, Write as _};
        let root = temporary();
        let package = root.join("official.zip");
        archive(&package, &[1, 2], 11);
        let data = fs::read(&package).unwrap();
        let split = data.len() / 2;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let expected = data.clone();
        let server = std::thread::spawn(move || {
            let mut range = String::new();
            for attempt in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut buffer = [0u8; 2048];
                loop {
                    let count = stream.read(&mut buffer).unwrap();
                    request.extend_from_slice(&buffer[..count]);
                    if request.windows(4).any(|part| part == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8(request).unwrap();
                if attempt == 0 {
                    assert!(!request.to_ascii_lowercase().contains("\r\nrange:"));
                    stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", expected.len()).as_bytes()).unwrap();
                    stream.write_all(&expected[..split]).unwrap();
                } else {
                    range = request
                        .lines()
                        .find(|line| line.to_ascii_lowercase().starts_with("range:"))
                        .unwrap_or("")
                        .to_owned();
                    stream.write_all(format!("HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nConnection: close\r\n\r\n", expected.len() - split, split, expected.len() - 1, expected.len()).as_bytes()).unwrap();
                    stream.write_all(&expected[split..]).unwrap();
                }
            }
            range
        });
        let info = super::fetch_from(&root, &format!("http://{address}/scanoval.zip")).unwrap();
        assert_eq!(info["records"], 2);
        assert_eq!(info["verification"], "official-https");
        assert_eq!(
            server.join().unwrap().to_ascii_lowercase(),
            format!("range: bytes={split}-")
        );
        assert!(
            root.join("oval-fstec")
                .join(info["sha256"].as_str().unwrap())
                .is_dir()
        );
        let _ = fs::remove_dir_all(root);
    }
}
