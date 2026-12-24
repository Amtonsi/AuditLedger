use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zip::{ZipWriter, write::SimpleFileOptions};

use crate::auth::AuthError;

const MAX_FILES: usize = 200;
const MAX_ARCHIVE: u64 = 2 * 1024 * 1024 * 1024;
const MAX_NVD_DOCUMENT: u64 = 32 * 1024 * 1024;
const BDU_URL: &str = "https://bdu.fstec.ru/files/documents/vulxml.zip";
const BDA_BASE: &str = "https://bduasutp.fstec.ru";
const NVD_BASE: &str = "https://services.nvd.nist.gov/rest/json";

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

const CATALOG_TIMEOUT_SETTING: &str = "AUDIT_CATALOG_TIMEOUT_SECONDS";

fn catalog_timeout_from_value(value: Option<&str>) -> Result<std::time::Duration, AuthError> {
    let seconds = match value {
        None => 25,
        Some(value) => {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid(
                    "AUDIT_CATALOG_TIMEOUT_SECONDS должен быть целым числом от 5 до 600 секунд.",
                ));
            }
            value.parse::<u64>().map_err(|_| {
                invalid(
                    "AUDIT_CATALOG_TIMEOUT_SECONDS должен быть целым числом от 5 до 600 секунд.",
                )
            })?
        }
    };
    if !(5..=600).contains(&seconds) {
        return Err(invalid(
            "AUDIT_CATALOG_TIMEOUT_SECONDS должен быть целым числом от 5 до 600 секунд.",
        ));
    }
    Ok(std::time::Duration::from_secs(seconds))
}

fn catalog_timeout() -> Result<std::time::Duration, AuthError> {
    match std::env::var(CATALOG_TIMEOUT_SETTING) {
        Ok(value) => catalog_timeout_from_value(Some(&value)),
        Err(std::env::VarError::NotPresent) => catalog_timeout_from_value(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(invalid(
            "AUDIT_CATALOG_TIMEOUT_SECONDS должен быть целым числом от 5 до 600 секунд.",
        )),
    }
}

fn safe_name(name: &str) -> bool {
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

fn temporary(destination: &Path) -> Result<(PathBuf, File), AuthError> {
    let parent = destination
        .parent()
        .ok_or_else(|| invalid("Некорректный путь пакета каталога."))?;
    fs::create_dir_all(parent).map_err(|_| invalid("Не удалось создать каталог пакета."))?;
    for _ in 0..16 {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| AuthError::Unavailable)?;
        let suffix = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let path = parent.join(format!(".catalog-{suffix}.tmp"));
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .read(true)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(invalid("Не удалось создать временный пакет каталога.")),
        }
    }
    Err(invalid("Не удалось выделить имя временного пакета."))
}

struct Package {
    destination: PathBuf,
    temporary: PathBuf,
    writer: Option<ZipWriter<File>>,
    source: String,
    coverage: String,
    documents: Vec<Value>,
    names: BTreeSet<String>,
    total: u64,
}

impl Drop for Package {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temporary);
    }
}

impl Package {
    fn new(destination: &Path, source: &str, coverage: &str) -> Result<Self, AuthError> {
        if !matches!(source, "bdu" | "bda" | "nvd-cve" | "nvd-cpe" | "nvd-match")
            || !matches!(coverage, "selection" | "complete")
            || coverage == "complete" && source != "bdu"
        {
            return Err(invalid("Неподдерживаемый тип пакета каталога."));
        }
        let (temporary, file) = temporary(destination)?;
        Ok(Self {
            destination: destination.to_owned(),
            temporary,
            writer: Some(ZipWriter::new(file)),
            source: source.into(),
            coverage: coverage.into(),
            documents: Vec::new(),
            names: BTreeSet::new(),
            total: 0,
        })
    }

    fn add(&mut self, name: &str, url: &str, data: &[u8]) -> Result<(), AuthError> {
        if data.is_empty()
            || self.documents.len() >= MAX_FILES
            || !safe_name(name)
            || matches!(name, "manifest.json" | "signature.json")
            || !self.names.insert(name.to_lowercase())
            || !url.starts_with("https://")
            || url.len() > 1024
            || url.chars().any(char::is_whitespace)
        {
            return Err(invalid("Имя, URL или число документов пакета недопустимы."));
        }
        self.total = self
            .total
            .checked_add(data.len() as u64)
            .ok_or_else(|| invalid("Размер пакета переполнен."))?;
        if self.total > MAX_ARCHIVE {
            return Err(invalid("Документы каталога превышают допустимый размер."));
        }
        self.writer
            .as_mut()
            .ok_or_else(|| AuthError::Unavailable)?
            .start_file(name, SimpleFileOptions::default())
            .map_err(|_| invalid("Не удалось записать документ пакета."))?;
        self.writer
            .as_mut()
            .ok_or_else(|| AuthError::Unavailable)?
            .write_all(data)
            .map_err(|_| invalid("Не удалось записать документ пакета."))?;
        self.documents.push(json!({"name":name,"url":url,"size":data.len(),"sha256":format!("{:x}",Sha256::digest(data))}));
        Ok(())
    }

    fn finish(mut self) -> Result<(), AuthError> {
        if self.documents.is_empty() {
            return Err(invalid("Пакет каталога пуст."));
        }
        self.documents
            .sort_by(|left, right| left["name"].as_str().cmp(&right["name"].as_str()));
        let manifest = crate::canonical::encode(&json!({
            "schema_version":1,"source":self.source,"coverage":self.coverage,"documents":self.documents,
        }));
        self.writer
            .as_mut()
            .ok_or_else(|| AuthError::Unavailable)?
            .start_file("manifest.json", SimpleFileOptions::default())
            .map_err(|_| invalid("Не удалось записать манифест пакета."))?;
        self.writer
            .as_mut()
            .ok_or_else(|| AuthError::Unavailable)?
            .write_all(&manifest)
            .map_err(|_| invalid("Не удалось записать манифест пакета."))?;
        let key = std::env::var_os("AUDIT_PACKAGE_SIGNING_KEY").map(PathBuf::from);
        if let Some(signature) = crate::package_signatures::sign(&manifest, key.as_deref())? {
            self.writer
                .as_mut()
                .ok_or_else(|| AuthError::Unavailable)?
                .start_file("signature.json", SimpleFileOptions::default())
                .map_err(|_| invalid("Не удалось записать подпись пакета."))?;
            self.writer
                .as_mut()
                .ok_or_else(|| AuthError::Unavailable)?
                .write_all(&signature)
                .map_err(|_| invalid("Не удалось записать подпись пакета."))?;
        }
        let file = self
            .writer
            .take()
            .ok_or_else(|| AuthError::Unavailable)?
            .finish()
            .map_err(|_| invalid("Не удалось завершить ZIP-пакет."))?;
        file.sync_all()
            .map_err(|_| invalid("Не удалось синхронизировать пакет каталога."))?;
        if fs::metadata(&self.temporary)
            .map_err(|_| invalid("Временный пакет недоступен."))?
            .len()
            > MAX_ARCHIVE
        {
            return Err(invalid("ZIP-пакет превышает допустимый размер."));
        }
        fs::rename(&self.temporary, &self.destination)
            .map_err(|_| invalid("Не удалось установить новый пакет каталога."))
    }
}

fn software_url(page: u64) -> String {
    format!("{BDA_BASE}/bdu-service/api/v1/software-vulnerabilities?current_page={page}")
}

fn nvd_url(
    source: &str,
    offset: u64,
    size: u64,
    period: Option<&str>,
) -> Result<String, AuthError> {
    let endpoint = match source {
        "nvd-cve" => "cves",
        "nvd-cpe" => "cpes",
        "nvd-match" => "cpematch",
        _ => return Err(invalid("Неизвестная лента NVD.")),
    };
    let mut url = format!("{NVD_BASE}/{endpoint}/2.0?resultsPerPage={size}&startIndex={offset}");
    if let Some(period) = period {
        url.push_str(period);
    }
    Ok(url)
}

fn recent_period() -> String {
    let end = chrono::Utc::now().with_timezone(&chrono::Utc);
    let start = end - chrono::Duration::days(7);
    let encode = |value: chrono::DateTime<chrono::Utc>| {
        value
            .format("%Y-%m-%dT%H:%M:%S+00:00")
            .to_string()
            .replace(':', "%3A")
            .replace('+', "%2B")
    };
    format!(
        "&lastModStartDate={}&lastModEndDate={}",
        encode(start),
        encode(end)
    )
}

pub(crate) fn download_with<F, P>(
    source: &str,
    destination: &Path,
    pages: usize,
    page_size: u64,
    recent: bool,
    mut fetch: F,
    mut pace: P,
) -> Result<(), AuthError>
where
    F: FnMut(&str, &[(&str, &str)], u64) -> Result<Vec<u8>, AuthError>,
    P: FnMut(),
{
    let is_nvd = matches!(source, "nvd-cve" | "nvd-cpe" | "nvd-match");
    if !matches!(source, "bdu" | "bda" | "nvd-cve" | "nvd-cpe" | "nvd-match")
        || !is_nvd && (pages != 1 || page_size != 1 || recent)
        || is_nvd && (!(1..=MAX_FILES).contains(&pages) || !(1..=500).contains(&page_size))
    {
        return Err(invalid("Некорректные параметры загрузки каталога."));
    }
    let mut package = Package::new(
        destination,
        source,
        if source == "bdu" {
            "complete"
        } else {
            "selection"
        },
    )?;
    if source == "bdu" {
        let data = fetch(BDU_URL, &[], MAX_ARCHIVE)?;
        crate::maintenance::validate_catalog_document("bdu", &data, BDU_URL)?;
        package.add("bdu.zip", BDU_URL, &data)?;
        return package.finish();
    }
    if source == "bda" {
        let mut cards = Vec::new();
        for category in ["vulnerabilities-settings", "vulnerabilities-web-apps"] {
            let url = format!("{BDA_BASE}/{category}");
            let data = fetch(&url, &[], 8 * 1024 * 1024)?;
            cards.extend(crate::catalog_records::bda_index(&data, category)?);
        }
        if cards.len() > MAX_FILES {
            return Err(invalid("Количество карточек БДА превышает предел пакета."));
        }
        for (name, url) in cards {
            let data = fetch(&url, &[], 2 * 1024 * 1024)?;
            crate::maintenance::validate_catalog_document("bda", &data, &url)?;
            package.add(&name, &url, &data)?;
        }
        let first_url = software_url(1);
        let first = fetch(
            &first_url,
            &[("Accept", "application/json")],
            2 * 1024 * 1024,
        )?;
        crate::maintenance::validate_catalog_document("bda", &first, &first_url)?;
        let document = crate::catalog_records::json_document(&first, 2 * 1024 * 1024)?;
        let integer = |name: &str| {
            document
                .get(name)
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid("Некорректные метаданные БДА."))
        };
        let expected = (
            integer("per_page")?,
            integer("total")?,
            integer("last_page")?,
        );
        if expected.2 as usize > MAX_FILES - package.documents.len() {
            return Err(invalid("Число страниц БДА превышает предел пакета."));
        }
        let mut seen = BTreeSet::new();
        for page in 1..=expected.2 {
            let url = software_url(page);
            let data = if page == 1 {
                first.clone()
            } else {
                fetch(&url, &[("Accept", "application/json")], 2 * 1024 * 1024)?
            };
            let records = crate::maintenance::validate_catalog_document("bda", &data, &url)?;
            let document = crate::catalog_records::json_document(&data, 2 * 1024 * 1024)?;
            let current = (
                document.get("per_page").and_then(Value::as_u64),
                document.get("total").and_then(Value::as_u64),
                document.get("last_page").and_then(Value::as_u64),
            );
            if current != (Some(expected.0), Some(expected.1), Some(expected.2)) {
                return Err(invalid("Число записей БДА изменилось во время загрузки."));
            }
            for record in records {
                if !seen.insert(record.external_id) {
                    return Err(invalid("Карточка БДА встретилась на нескольких страницах."));
                }
            }
            package.add(&format!("software-page-{page:04}.json"), &url, &data)?;
        }
        if seen.len() as u64 != expected.1 {
            return Err(invalid(
                "Итоговое число записей БДА не совпадает с реестром.",
            ));
        }
        return package.finish();
    }
    let key = std::env::var("AUDIT_NVD_API_KEY").unwrap_or_default();
    if key.len() > 4096 || key.contains(['\r', '\n']) {
        return Err(invalid("Некорректный ключ NVD API."));
    }
    let authorization;
    let mut headers = Vec::new();
    if !key.is_empty() {
        authorization = key;
        headers.push(("apiKey", authorization.as_str()));
    }
    let period = recent.then(recent_period);
    let mut offset = 0u64;
    let mut total = None;
    for number in 0..pages {
        if number > 0 {
            pace();
        }
        let url = nvd_url(source, offset, page_size, period.as_deref())?;
        let data = fetch(&url, &headers, MAX_NVD_DOCUMENT)?;
        let (document, _) = crate::catalog_records::nvd_page(source, &data)?;
        let current_total = document
            .get("totalResults")
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid("NVD не вернул totalResults."))?;
        let start = document
            .get("startIndex")
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid("NVD не вернул startIndex."))?;
        let count = document
            .get("resultsPerPage")
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid("NVD не вернул resultsPerPage."))?;
        if *total.get_or_insert(current_total) != current_total
            || start != offset
            || count == 0
            || count > page_size
        {
            return Err(invalid(
                "Последовательность страниц NVD изменилась во время загрузки.",
            ));
        }
        package.add(&format!("page-{offset:09}.json"), &url, &data)?;
        offset = offset
            .checked_add(count)
            .ok_or_else(|| invalid("Смещение NVD переполнено."))?;
        if offset == current_total {
            break;
        }
    }
    package.finish()
}

pub(crate) fn download(
    source: &str,
    destination: &Path,
    pages: usize,
    page_size: u64,
    recent: bool,
) -> Result<(), AuthError> {
    let client = crate::source_http::HttpClient::for_source(source, catalog_timeout()?)?;
    let interval = if matches!(source, "nvd-cve" | "nvd-cpe" | "nvd-match") {
        std::env::var("AUDIT_NVD_REQUEST_INTERVAL")
            .unwrap_or_else(|_| "6".into())
            .parse::<u64>()
            .ok()
            .filter(|value| *value >= 6)
            .ok_or_else(|| invalid("Интервал запросов NVD должен быть не менее 6 секунд."))?
    } else {
        6
    };
    download_with(
        source,
        destination,
        pages,
        page_size,
        recent,
        |url, headers, maximum| crate::source_http::retrieve(&client, url, headers, maximum),
        || std::thread::sleep(std::time::Duration::from_secs(interval)),
    )
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

    fn root(name: &str) -> std::path::PathBuf {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../target/catalog-download-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn manifest(path: &std::path::Path) -> serde_json::Value {
        let mut archive = ZipArchive::new(std::fs::File::open(path).unwrap()).unwrap();
        let entry = archive.by_name("manifest.json").unwrap();
        serde_json::from_reader(entry).unwrap()
    }

    #[test]
    fn catalog_timeout_defaults_to_twenty_five_seconds() {
        assert_eq!(
            super::catalog_timeout_from_value(None).unwrap(),
            std::time::Duration::from_secs(25)
        );
    }

    #[test]
    fn catalog_timeout_accepts_values_within_the_configured_range() {
        for (value, seconds) in [("5", 5), ("120", 120), ("600", 600)] {
            assert_eq!(
                super::catalog_timeout_from_value(Some(value)).unwrap(),
                std::time::Duration::from_secs(seconds)
            );
        }
    }

    #[test]
    fn catalog_timeout_rejects_invalid_values_and_out_of_range_settings() {
        for value in ["", "abc", " 25", "+25", "4", "0", "601", "-1"] {
            assert!(
                super::catalog_timeout_from_value(Some(value)).is_err(),
                "accepted {value:?}"
            );
        }
    }

    #[test]
    fn bdu_download_validates_before_replacing_package() {
        let folder = root("bdu");
        let destination = folder.join("bdu.zip");
        let mut archive = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        archive
            .start_file("vul.xml", SimpleFileOptions::default())
            .unwrap();
        archive.write_all(br#"<vulnerabilities count="1"><vul><identifier>BDU:2099-00001</identifier><name>Example</name></vul></vulnerabilities>"#).unwrap();
        let official = archive.finish().unwrap().into_inner();
        super::download_with(
            "bdu",
            &destination,
            1,
            1,
            false,
            |url, _, _| {
                assert_eq!(url, super::BDU_URL);
                Ok(official.clone())
            },
            || {},
        )
        .unwrap();
        let manifest = manifest(&destination);
        assert_eq!(manifest["coverage"], "complete");
        assert_eq!(manifest["documents"].as_array().unwrap().len(), 1);
        let before = std::fs::read(&destination).unwrap();
        assert!(
            super::download_with(
                "bdu",
                &destination,
                1,
                1,
                false,
                |_, _, _| Ok(b"broken".to_vec()),
                || {}
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&destination).unwrap(), before);
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn bda_download_checks_indices_cards_and_software_total() {
        let folder = root("bda");
        let destination = folder.join("bda.zip");
        let settings = "https://bduasutp.fstec.ru/vulnerabilities-settings/f1646ba6-d934-43d2-807a-b7053e0befb9";
        let web = "https://bduasutp.fstec.ru/vulnerabilities-web-apps/856f8649-20ea-4719-8c0d-81926433ab09";
        let software = br#"{"current_page":1,"per_page":1,"last_page":1,"total":1,"data":[{"id":"aaaaaaaa-aaaa-aaaa-aaaa-000000000001","code":"BDA:2099-001","title":"Mock"}]}"#;
        super::download_with("bda", &destination, 1, 1, false, |url, _, _| {
            match url {
                "https://bduasutp.fstec.ru/vulnerabilities-settings" => Ok(format!(r#"<a href="{settings}">Card</a>"#).into_bytes()),
                "https://bduasutp.fstec.ru/vulnerabilities-web-apps" => Ok(format!(r#"<a href="{web}">Card</a>"#).into_bytes()),
                value if value == settings => Ok(r#"<article><h1>Settings</h1><h2>BDA:C010</h2><content>Description</content><table><tr><td>Типы ошибок</td><td><a>CWE-0284</a></td></tr></table></article>"#.as_bytes().to_vec()),
                value if value == web => Ok(r#"<article><h1>Web</h1><h2>BDA:W002</h2><content>Description</content><table><tr><td>Типы ошибок</td><td><a>CWE-0284</a></td></tr></table></article>"#.as_bytes().to_vec()),
                value if value == super::software_url(1) => Ok(software.to_vec()),
                _ => panic!("unexpected URL {url}"),
            }
        }, || {}).unwrap();
        let manifest = manifest(&destination);
        assert_eq!(manifest["documents"].as_array().unwrap().len(), 3);
        assert!(
            manifest["documents"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["name"] == "software-page-0001.json")
        );
        let _ = std::fs::remove_dir_all(folder);
    }

    #[test]
    fn nvd_download_preserves_page_sequence_and_recent_period() {
        let folder = root("nvd");
        let destination = folder.join("nvd.zip");
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let server_calls = calls.clone();
        super::download_with("nvd-cve", &destination, 3, 2, true, move |url, _, _| {
            server_calls.lock().unwrap().push(url.to_owned());
            if url.contains("startIndex=0") {
                Ok(br#"{"version":"2.0","startIndex":0,"resultsPerPage":2,"totalResults":3,"vulnerabilities":[{"cve":{"id":"CVE-2099-0001"}},{"cve":{"id":"CVE-2099-0002"}}]}"#.to_vec())
            } else {
                Ok(br#"{"version":"2.0","startIndex":2,"resultsPerPage":1,"totalResults":3,"vulnerabilities":[{"cve":{"id":"CVE-2099-0003"}}]}"#.to_vec())
            }
        }, || {}).unwrap();
        assert_eq!(
            manifest(&destination)["documents"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls.iter().all(|url| url.contains("lastModStartDate=")
            && url.contains("lastModEndDate=")
            && !url.contains("+00:00")));
        assert!(calls[1].contains("startIndex=2"));
        let _ = std::fs::remove_dir_all(folder);
    }
}
