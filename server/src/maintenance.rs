use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use minijinja::context;
use postgres::GenericClient;
use quick_xml::{Reader, events::Event};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::{auth::AuthError, db::connect_from_environment, server_jobs, sessions::Session, views};

const KINDS: [&str; 8] = [
    "bdu",
    "bda",
    "cve",
    "nvd-cve",
    "nvd-cpe",
    "nvd-match",
    "oval",
    "software",
];
const MAX_FILES: usize = 200;
const MAX_MANIFEST: u64 = 256 * 1024;
const MAX_ARCHIVE: u64 = 2 * 1024 * 1024 * 1024;
const MAINTENANCE_LOCK: i64 = 80_477_110;
const INTERRUPTED: &str =
    "Сервер остановился во время выполнения. Задание можно запустить повторно.";

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

pub(crate) fn require_admin(user: &Session) -> Result<(), AuthError> {
    if user.server_admin {
        Ok(())
    } else {
        Err(AuthError::Forbidden("Требуется администратор сервера."))
    }
}

fn configured_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

pub(crate) fn root() -> Result<PathBuf, AuthError> {
    configured_path("AUDIT_UPDATE_ROOT")
        .ok_or_else(|| invalid("Задайте абсолютный каталог AUDIT_UPDATE_ROOT на сервере."))
}

pub(crate) fn available(kind: &str) -> Result<Vec<String>, AuthError> {
    if !KINDS.contains(&kind) {
        return Err(invalid("Неизвестный источник обновления."));
    }
    let Some(inbox) = configured_path("AUDIT_UPDATE_INBOX") else {
        return Ok(Vec::new());
    };
    let directory = inbox.join(kind);
    if !directory.is_dir()
        || directory
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink())
    {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(directory).map_err(|_| invalid("Каталог обновлений недоступен."))?
    {
        let entry = entry.map_err(|_| invalid("Каталог обновлений недоступен."))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let metadata = entry
            .file_type()
            .map_err(|_| invalid("Не удалось проверить пакет обновления."))?;
        let valid_name = !name.is_empty()
            && name.len() <= 128
            && name.bytes().enumerate().all(|(index, byte)| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'_' | b'.' | b'-') && (index > 0 || byte != b'.')
            })
            && name
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
        let extension = if kind == "oval" {
            name.to_ascii_lowercase().ends_with(".zip")
                || name.to_ascii_lowercase().ends_with(".tar.gz")
        } else {
            name.to_ascii_lowercase().ends_with(".zip")
        };
        if valid_name && extension && metadata.is_file() && !metadata.is_symlink() {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub(crate) struct UpdateForm {
    pub csrf: String,
    pub package: String,
    pub via: String,
    pub profile: String,
}
impl Default for UpdateForm {
    fn default() -> Self {
        Self {
            csrf: String::new(),
            package: String::new(),
            via: "default".into(),
            profile: String::new(),
        }
    }
}

pub(crate) fn queue(user: &Session, kind: &str, form: &UpdateForm) -> Result<(), AuthError> {
    require_admin(user)?;
    if !KINDS.contains(&kind)
        || form.package.len() > 128
        || form.profile.len() > 63
        || !matches!(form.via.as_str(), "default" | "mirror" | "fstec")
    {
        return Err(invalid("Некорректные параметры обновления."));
    }
    if form.via == "fstec"
        && (kind != "oval"
            || !form.package.is_empty()
            || !form.profile.is_empty()
            || configured_path("AUDIT_UPDATE_ROOT").is_none())
    {
        return Err(invalid(
            "Источник ФСТЭК доступен только для обновления OVAL.",
        ));
    }
    if form.via == "mirror" {
        if !form.package.is_empty() {
            return Err(invalid("Выберите один источник обновления."));
        }
        let profile = (!form.profile.is_empty()).then_some(form.profile.as_str());
        crate::update_mirror::connection()
            .and_then(|(directory, trust)| {
                crate::update_mirror::package(&directory, kind, profile, Some(&trust))
            })
            .map(|_| ())
            .map_err(|_| invalid("Пакет зеркала отсутствует или не прошёл проверку."))?;
    }
    if form.via == "default"
        && (!form.package.is_empty() || matches!(kind, "oval" | "software"))
        && !available(kind)?.contains(&form.package)
    {
        return Err(invalid("Выберите пакет из каталога обновлений на сервере."));
    }
    let mut payload = if form.via != "default" {
        json!({form.via.clone():true})
    } else if form.package.is_empty() {
        json!({})
    } else {
        json!({"package":form.package})
    };
    if form.via == "mirror" && !form.profile.is_empty() {
        payload["profile"] = json!(form.profile);
    }
    let mut database = connect_from_environment()?;
    server_jobs::enqueue(&mut database, kind, &user.id, None, None, Some(payload))?;
    Ok(())
}

fn stamp(row: &postgres::Row, index: usize) -> Option<String> {
    row.get::<_, Option<DateTime<Utc>>>(index)
        .map(|value| value.to_rfc3339())
}

fn cve_transfer() -> Option<Value> {
    let directory = cve_cache()?;
    let asset = daily_cve_asset(&directory.join("cve-baseline.zip")).ok()?;
    let archive = directory.join("cve-baseline.zip");
    let received = if fs::metadata(&archive)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() == asset.size)
    {
        asset.size
    } else {
        let parts = directory.join(format!(".cve-{}.chunks", asset.sha256));
        fs::read_dir(parts)
            .ok()?
            .flatten()
            .filter(|entry| {
                entry.file_name().to_str().is_some_and(|name| {
                    name.is_ascii() && name.bytes().all(|byte| byte.is_ascii_digit())
                }) && entry.file_type().is_ok_and(|kind| kind.is_file())
            })
            .fold(0u64, |total, entry| {
                total.saturating_add(entry.metadata().map(|metadata| metadata.len()).unwrap_or(0))
            })
    };
    Some(json!({"date":asset.date,"total":asset.size,"received":received.min(asset.size)}))
}

pub(crate) fn page(user: &Session) -> Result<minijinja::Value, AuthError> {
    page_with_errors(user, None, None)
}

pub(crate) fn page_with_mirror_error(
    user: &Session,
    mirror_error: Option<&str>,
) -> Result<minijinja::Value, AuthError> {
    page_with_errors(user, mirror_error, None)
}

pub(crate) fn page_with_certificate_error(
    user: &Session,
    tls_error: &str,
) -> Result<minijinja::Value, AuthError> {
    page_with_errors(user, None, Some(tls_error))
}

fn page_with_errors(
    user: &Session,
    mirror_error: Option<&str>,
    tls_error: Option<&str>,
) -> Result<minijinja::Value, AuthError> {
    require_admin(user)?;
    let mut database = connect_from_environment()?;
    let catalogs = database
        .query(
            "SELECT s.name, s.last_success, s.last_error, r.coverage, r.record_count
         FROM catalog_sources s LEFT JOIN catalog_revisions r ON r.id = s.active_revision
         WHERE s.name IN ('bdu','bda','cve','nvd-cve','nvd-cpe','nvd-match')
         ORDER BY array_position(ARRAY['bdu','bda','cve','nvd-cve','nvd-cpe','nvd-match'], s.name)",
            &[],
        )?
        .into_iter()
        .map(|row| {
            json!({"name":row.get::<_,String>(0),"last_success":stamp(&row,1),
        "last_error":row.get::<_,Option<String>>(2),"coverage":row.get::<_,Option<String>>(3),
        "record_count":row.get::<_,Option<i32>>(4)})
        })
        .collect::<Vec<_>>();
    let operations = database.query(
        "SELECT id::text, kind, status, created_at, finished_at, error, result FROM server_operations
         WHERE project_id IS NULL ORDER BY created_at DESC, id DESC LIMIT 25", &[],
    )?.into_iter().map(|row| json!({"id":row.get::<_,String>(0),"kind":row.get::<_,String>(1),
        "status":row.get::<_,String>(2),"created_at":stamp(&row,3),"finished_at":stamp(&row,4),
        "error":row.get::<_,Option<String>>(5),"result":row.get::<_,Option<Value>>(6)})).collect::<Vec<_>>();
    let grouped = database.query(
        "SELECT platform, count(*) AS total,
                count(*) FILTER (WHERE last_seen >= clock_timestamp() - interval '40 seconds') AS connected
         FROM endpoint_collectors WHERE enabled GROUP BY platform", &[],
    )?.into_iter().map(|row| (row.get::<_,String>(0), (row.get::<_,i64>(1), row.get::<_,i64>(2))))
        .collect::<BTreeMap<_,_>>();
    let agent_histogram = [("windows", "Windows"), ("linux", "Linux")]
        .into_iter()
        .map(|(platform, label)| {
            let (total, connected) = grouped.get(platform).copied().unwrap_or((0, 0));
            json!({"label":label,"total":total,"connected":connected})
        })
        .collect::<Vec<_>>();
    let bda_counts = database.query("SELECT r.kind, count(*) FROM catalog_sources s JOIN catalog_records r ON r.revision_id = s.active_revision
        WHERE s.name = 'bda' GROUP BY r.kind", &[])?.into_iter().map(|row| (row.get::<_,String>(0), Value::from(row.get::<_,i64>(1)))).collect::<Map<_,_>>();
    let bda_sections = [
        (
            "ПО и промышленные протоколы",
            "industrial_software_vulnerability",
        ),
        ("Настройки и конфигурации", "configuration_weakness"),
        ("Веб-приложения", "web_application_weakness"),
    ]
    .into_iter()
    .map(|(label, kind)| {
        json!([
            label,
            bda_counts
                .get(kind)
                .cloned()
                .unwrap_or_else(|| Value::from(0))
        ])
    })
    .collect::<Vec<_>>();
    let files = KINDS
        .into_iter()
        .map(|kind| Ok((kind.to_owned(), Value::from(available(kind)?))))
        .collect::<Result<Map<_, _>, AuthError>>()?;
    let update_root = configured_path("AUDIT_UPDATE_ROOT");
    let profiles = update_root
        .as_deref()
        .map(crate::oval_profiles::installed)
        .unwrap_or_default();
    let fstec = update_root.as_deref().and_then(crate::oval_fstec::active);
    let mut state = json!({"files":files,"inbox":configured_path("AUDIT_UPDATE_INBOX").is_some(),
        "oval_ready":update_root.is_some() && (std::env::var_os("AUDIT_OVAL_ASTRA18_SPKI").is_some() || configured_path("AUDIT_OVAL_TRUST_DIR").is_some()),
        "oval_profiles":profiles,"fstec_oval_ready":update_root.is_some(),"fstec_oval":fstec,
        "mirror":crate::update_mirror::status(),
        "cve_transfer":cve_transfer(),"ovals":[]});
    let software = crate::software_release::state();
    if let (Some(target), Some(source)) = (state.as_object_mut(), software.as_object()) {
        target.extend(
            source
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
    }
    let operation_labels = json!({"queued":"В очереди","running":"Выполняется","completed":"Завершено","failed":"Сбой","cancelled":"Отменено"});
    let managed_tls = crate::server_certificates::status()?
        .map(|status| serde_json::to_value(status))
        .transpose()
        .map_err(|_| AuthError::Unavailable)?
        .unwrap_or(Value::Null);
    Ok(
        context!(request => views::request("/settings"), user => user, catalogs => catalogs, operations => operations,
        operation_labels => operation_labels, state => state, official_pages => json!({"bdu":"https://bdu.fstec.ru/vul","bda":"https://bduasutp.fstec.ru/#/vulnerabilities"}),
        bdu_download => "https://bdu.fstec.ru/files/documents/vulxml.zip", bda_sections => bda_sections,
        agent_histogram => agent_histogram, managed_tls => managed_tls, mirror_error => mirror_error, tls_error => tls_error),
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    source: String,
    coverage: String,
    documents: Vec<Document>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    name: String,
    url: String,
    size: u64,
    sha256: String,
}

#[derive(Debug)]
struct XmlNode {
    name: String,
    attributes: Map<String, Value>,
    text: String,
    children: Vec<XmlNode>,
}
impl XmlNode {
    fn new(name: &[u8]) -> Self {
        Self {
            name: String::from_utf8_lossy(name).into_owned(),
            attributes: Map::new(),
            text: String::new(),
            children: Vec::new(),
        }
    }
    fn child(&self, name: &str) -> Option<&XmlNode> {
        self.children.iter().find(|child| child.name == name)
    }
    fn normalized(self) -> Value {
        let mut value = Map::new();
        value.insert("name".into(), self.name.into());
        if !self.attributes.is_empty() {
            value.insert("attributes".into(), self.attributes.into());
        }
        let text = self.text.trim();
        if !text.is_empty() {
            value.insert("text".into(), text.into());
        }
        if !self.children.is_empty() {
            value.insert(
                "children".into(),
                self.children.into_iter().map(Self::normalized).collect(),
            );
        }
        Value::Object(value)
    }
}

fn valid_bdu(identifier: &str) -> bool {
    identifier
        .strip_prefix("BDU:")
        .and_then(|value| value.split_once('-'))
        .is_some_and(|(year, number)| {
            year.len() == 4
                && year.bytes().all(|byte| byte.is_ascii_digit())
                && !number.is_empty()
                && number.len() <= 12
                && number.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn valid_cve(identifier: &str) -> bool {
    identifier
        .strip_prefix("CVE-")
        .and_then(|value| value.split_once('-'))
        .is_some_and(|(year, number)| {
            year.len() == 4
                && year.bytes().all(|byte| byte.is_ascii_digit())
                && (4..=19).contains(&number.len())
                && number.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn bdu_records(data: &[u8]) -> Result<Vec<(String, Value)>, AuthError> {
    let mut records = Vec::new();
    visit_bdu(data, |id, value| {
        records.push((id, value));
        Ok(())
    })?;
    Ok(records)
}

// Emit each normalized vulnerability immediately. Only the enclosing transaction
// can publish the revision, after the XML trailer and count have been checked.
fn visit_bdu(
    data: &[u8],
    visit: impl FnMut(String, Value) -> Result<(), AuthError>,
) -> Result<(), AuthError> {
    if data.starts_with(b"PK") {
        const MAX_XML: u64 = 1024 * 1024 * 1024;
        let mut archive = ZipArchive::new(std::io::Cursor::new(data))
            .map_err(|_| invalid("Повреждённый или неподдерживаемый ZIP БДУ."))?;
        if archive.is_empty() || archive.len() > 60 {
            return Err(invalid(
                "Официальный ZIP БДУ превышает допустимое число файлов.",
            ));
        }
        let mut xml = None;
        let mut total = 0u64;
        let mut names = BTreeSet::new();
        for index in 0..archive.len() {
            let entry = archive
                .by_index(index)
                .map_err(|_| invalid("Повреждённый или неподдерживаемый ZIP БДУ."))?;
            let name = entry.name().strip_suffix('/').unwrap_or(entry.name());
            if !safe_archive_name(name)
                || !names.insert(name.to_lowercase())
                || entry.encrypted()
                || entry.unix_mode().is_some_and(|mode| {
                    mode & 0o170000 != 0
                        && mode & 0o170000 != 0o100000
                        && !(entry.is_dir() && mode & 0o170000 == 0o040000)
                })
            {
                return Err(invalid("Небезопасный или повторяющийся файл в ZIP БДУ."));
            }
            total = total
                .checked_add(entry.size())
                .ok_or_else(|| invalid("Превышен предел распаковки БДУ."))?;
            if total > MAX_XML {
                return Err(invalid("Превышен предел распаковки БДУ."));
            }
            if !entry.is_dir() && name.to_ascii_lowercase().ends_with(".xml") {
                if xml.is_some() || entry.size() == 0 || entry.size() > MAX_XML {
                    return Err(invalid("Ожидается один непустой XML в ZIP БДУ."));
                }
                xml = Some(index);
            }
        }
        let index = xml.ok_or_else(|| invalid("Ожидается один XML уязвимостей в ZIP БДУ."))?;
        let mut document = Vec::new();
        archive
            .by_index(index)
            .map_err(|_| invalid("Не удалось открыть XML БДУ."))?
            .take(MAX_XML + 1)
            .read_to_end(&mut document)
            .map_err(|_| invalid("Не удалось проверить XML БДУ и его CRC."))?;
        if document.is_empty() || document.len() as u64 > MAX_XML {
            return Err(invalid("XML БДУ превышает допустимый размер."));
        }
        return visit_bdu_xml(&document, visit);
    }
    visit_bdu_xml(data, visit)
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

fn visit_bdu_xml(
    data: &[u8],
    mut visit: impl FnMut(String, Value) -> Result<(), AuthError>,
) -> Result<(), AuthError> {
    let text = std::str::from_utf8(data).map_err(|_| invalid("Некорректная кодировка XML БДУ."))?;
    if text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return Err(invalid("Небезопасный XML БДУ."));
    }
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(false);
    let mut buffer = Vec::new();
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut count = 0usize;
    let mut declared = None;
    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(event)) => {
                let mut node = XmlNode::new(event.name().as_ref());
                for attribute in event.attributes() {
                    let attribute =
                        attribute.map_err(|_| invalid("Некорректные атрибуты XML БДУ."))?;
                    let key = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
                    let value = attribute
                        .unescape_value()
                        .map_err(|_| invalid("Некорректные атрибуты XML БДУ."))?;
                    node.attributes.insert(key, value.into_owned().into());
                }
                if stack.is_empty() {
                    if node.name != "vulnerabilities" {
                        return Err(invalid("Неизвестный корневой элемент БДУ."));
                    }
                    declared = node
                        .attributes
                        .get("count")
                        .and_then(Value::as_str)
                        .and_then(|value| value.parse::<usize>().ok())
                        .filter(|count| *count > 0);
                    if declared.is_none() {
                        return Err(invalid("Неверное число записей в XML БДУ."));
                    }
                } else if stack.len() == 1 && node.name != "vul" || stack.len() > 24 {
                    return Err(invalid("Неподдерживаемая структура XML БДУ."));
                }
                stack.push(node);
            }
            Ok(Event::Text(event)) => {
                if let Some(node) = stack.last_mut() {
                    node.text.push_str(
                        &event
                            .xml_content()
                            .map_err(|_| invalid("Некорректный текст XML БДУ."))?,
                    );
                }
            }
            Ok(Event::Empty(event)) => {
                let mut node = XmlNode::new(event.name().as_ref());
                for attribute in event.attributes() {
                    let attribute =
                        attribute.map_err(|_| invalid("Некорректные атрибуты XML БДУ."))?;
                    let key = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
                    let value = attribute
                        .unescape_value()
                        .map_err(|_| invalid("Некорректные атрибуты XML БДУ."))?;
                    node.attributes.insert(key, value.into_owned().into());
                }
                if stack.len() > 1 {
                    stack
                        .last_mut()
                        .ok_or(AuthError::Unavailable)?
                        .children
                        .push(node);
                } else {
                    return Err(invalid("Неподдерживаемая структура XML БДУ."));
                }
            }
            Ok(Event::End(_)) => {
                let node = stack
                    .pop()
                    .ok_or_else(|| invalid("Некорректный XML БДУ."))?;
                if node.name == "vul" {
                    let identifier = node
                        .child("identifier")
                        .map(|child| child.text.trim())
                        .filter(|value| valid_bdu(value))
                        .ok_or_else(|| invalid("Некорректный идентификатор БДУ."))?
                        .to_owned();
                    let title = node
                        .child("name")
                        .map(|child| child.text.trim())
                        .filter(|value| !value.is_empty())
                        .ok_or_else(|| invalid("Отсутствует название записи БДУ."))?
                        .to_owned();
                    let fields = node
                        .children
                        .into_iter()
                        .map(XmlNode::normalized)
                        .collect::<Vec<_>>();
                    let cve_ids = fields
                        .iter()
                        .filter(|field| field["name"] == "identifiers")
                        .flat_map(|field| field["children"].as_array().into_iter().flatten())
                        .filter(|identifier| {
                            identifier["name"] == "identifier"
                                && identifier["attributes"]["type"] == "CVE"
                                && identifier["text"].as_str().is_some_and(valid_cve)
                        })
                        .filter_map(|identifier| identifier["text"].as_str().map(str::to_owned))
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect::<Vec<_>>();
                    visit(
                        identifier,
                        json!({"title":title,"fields":fields,"cve_ids":cve_ids}),
                    )?;
                    count += 1;
                } else if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                }
            }
            Ok(Event::CData(event)) => {
                if let Some(node) = stack.last_mut() {
                    node.text.push_str(
                        &event
                            .decode()
                            .map_err(|_| invalid("Некорректный текст XML БДУ."))?,
                    );
                }
            }
            Ok(Event::GeneralRef(event)) => {
                let node = stack
                    .last_mut()
                    .ok_or_else(|| invalid("Неподдерживаемая структура XML БДУ."))?;
                let name: &[u8] = event.as_ref();
                let resolved = match name {
                    b"amp" => '&',
                    b"lt" => '<',
                    b"gt" => '>',
                    b"quot" => '"',
                    b"apos" => '\'',
                    _ => event
                        .resolve_char_ref()
                        .map_err(|_| invalid("Некорректная символьная ссылка XML БДУ."))?
                        .ok_or_else(|| invalid("Неизвестная именованная ссылка XML БДУ."))?,
                };
                node.text.push(resolved);
            }
            Ok(Event::Decl(_) | Event::Comment(_) | Event::PI(_)) => {}
            Ok(Event::Eof) => break,
            _ => return Err(invalid("Неподдерживаемый XML БДУ.")),
        }
        buffer.clear();
    }
    if !stack.is_empty() || declared != Some(count) || count == 0 {
        return Err(invalid("Число записей БДУ не совпадает с заголовком."));
    }
    Ok(())
}

fn sha256(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn package_document(
    archive: &mut ZipArchive<fs::File>,
    document: &Document,
) -> Result<Vec<u8>, AuthError> {
    let mut data = Vec::with_capacity(document.size.min(64 * 1024 * 1024) as usize);
    let entry = archive
        .by_name(&document.name)
        .map_err(|_| invalid("Документ из манифеста отсутствует в архиве."))?;
    if entry.size() != document.size {
        return Err(invalid(
            "Размер документа каталога не совпадает с манифестом.",
        ));
    }
    entry
        .take(document.size + 1)
        .read_to_end(&mut data)
        .map_err(|_| invalid("Не удалось прочитать документ каталога."))?;
    if data.len() as u64 != document.size || sha256(&data) != document.sha256 {
        return Err(invalid(
            "Размер или SHA-256 документа каталога не совпадает с манифестом.",
        ));
    }
    Ok(data)
}

fn parsed_records(
    source: &str,
    data: &[u8],
    url: &str,
) -> Result<Vec<crate::catalog_records::Record>, AuthError> {
    match source {
        "bdu" => Ok(bdu_records(data)?
            .into_iter()
            .map(|(external_id, normalized)| crate::catalog_records::Record {
                external_id,
                kind: "vulnerability",
                normalized,
            })
            .collect()),
        "bda" => crate::catalog_records::bda(data, url),
        "cve" => Ok(vec![crate::catalog_records::cve(data)?]),
        "nvd-cve" | "nvd-cpe" | "nvd-match" => {
            Ok(crate::catalog_records::nvd_page(source, data)?.1)
        }
        _ => Err(invalid("Неподдерживаемый источник каталога.")),
    }
}

pub(crate) fn validate_catalog_document(
    source: &str,
    data: &[u8],
    url: &str,
) -> Result<Vec<crate::catalog_records::Record>, AuthError> {
    let records = parsed_records(source, data, url)?;
    if records.is_empty() {
        return Err(invalid(
            "Документ официального источника не содержит записей.",
        ));
    }
    Ok(records)
}

pub(crate) fn publish_catalog(
    database: &mut impl GenericClient,
    path: &Path,
    source: &str,
) -> Result<Value, AuthError> {
    if !matches!(
        source,
        "bdu" | "bda" | "cve" | "nvd-cve" | "nvd-cpe" | "nvd-match"
    ) {
        return Err(invalid("Неподдерживаемый источник каталога."));
    }
    if fs::metadata(path)
        .map_err(|_| invalid("Пакет отсутствует в каталоге обновлений."))?
        .len()
        > MAX_ARCHIVE
    {
        return Err(invalid("Пакет каталога превышает допустимый размер."));
    }
    let file =
        fs::File::open(path).map_err(|_| invalid("Не удалось прочитать пакет обновления."))?;
    let mut archive =
        ZipArchive::new(file).map_err(|_| invalid("Повреждённый ZIP-пакет каталога."))?;
    if archive.len() > MAX_FILES + 2 {
        return Err(invalid("Слишком много файлов в пакете каталога."));
    }
    let mut members = BTreeSet::new();
    let mut expanded = 0u64;
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|_| invalid("Повреждённый ZIP-пакет каталога."))?;
        if entry.is_dir()
            || !safe_archive_name(entry.name())
            || !members.insert(entry.name().to_lowercase())
            || entry.encrypted()
            || entry
                .unix_mode()
                .is_some_and(|mode| mode & 0o170000 != 0 && mode & 0o170000 != 0o100000)
        {
            return Err(invalid(
                "Небезопасный или повторяющийся файл в пакете каталога.",
            ));
        }
        expanded = expanded
            .checked_add(entry.size())
            .ok_or_else(|| invalid("Превышен предел распаковки пакета."))?;
        if expanded > MAX_ARCHIVE + MAX_MANIFEST + 4096 {
            return Err(invalid("Превышен предел распаковки пакета."));
        }
    }
    let (manifest_data, signature_data) = {
        let mut manifest = Vec::new();
        {
            let entry = archive
                .by_name("manifest.json")
                .map_err(|_| invalid("В пакете отсутствует manifest.json."))?;
            if entry.size() > MAX_MANIFEST {
                return Err(invalid("Манифест каталога превышает допустимый размер."));
            }
            entry
                .take(MAX_MANIFEST + 1)
                .read_to_end(&mut manifest)
                .map_err(|_| invalid("Не удалось прочитать манифест."))?;
        }
        let mut signature = None;
        if let Ok(entry) = archive.by_name("signature.json") {
            if entry.size() > 4096 {
                return Err(invalid("Подпись пакета превышает допустимый размер."));
            }
            let mut data = Vec::new();
            entry
                .take(4097)
                .read_to_end(&mut data)
                .map_err(|_| invalid("Не удалось прочитать подпись пакета."))?;
            signature = Some(data);
        }
        (manifest, signature)
    };
    let trust = configured_path("AUDIT_PACKAGE_TRUST_DIR");
    let required = std::env::var("AUDIT_REQUIRE_SIGNED_PACKAGES").is_ok_and(|value| value == "1");
    let signer = crate::package_signatures::verify(
        &manifest_data,
        signature_data.as_deref(),
        trust.as_deref(),
        required,
    )?;
    let manifest: Manifest = serde_json::from_slice(&manifest_data)
        .map_err(|_| invalid("Некорректный манифест каталога."))?;
    if manifest.schema_version != 1
        || manifest.source != source
        || !matches!(manifest.coverage.as_str(), "selection" | "complete")
        || manifest.documents.is_empty()
        || manifest.documents.len() > MAX_FILES
        || manifest.coverage == "complete" && (source != "bdu" || manifest.documents.len() != 1)
    {
        return Err(invalid(
            "Неподдерживаемый пакет каталога или несоответствие источника.",
        ));
    }
    let coverage = manifest.coverage.clone();
    let mut names = BTreeSet::new();
    let mut documents = manifest.documents;
    for document in &documents {
        if !safe_archive_name(&document.name)
            || matches!(document.name.as_str(), "manifest.json" | "signature.json")
            || !document.url.starts_with("https://")
            || document.url.len() > 1024
            || document.url.chars().any(char::is_whitespace)
            || document.size == 0
            || document.size > MAX_ARCHIVE
            || document.sha256.len() != 64
            || !document
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            || !names.insert(document.name.to_lowercase())
        {
            return Err(invalid("Некорректные сведения о документе каталога."));
        }
    }
    documents.sort_by(|left, right| left.name.cmp(&right.name));
    // Проверяем каждую контрольную сумму до открытия транзакции; в памяти хранится только один развёрнутый документ.
    for document in &documents {
        let _ = package_document(&mut archive, document)?;
    }
    if members.len() != names.len() + 1 + usize::from(signature_data.is_some())
        || names.iter().any(|name| !members.contains(name))
    {
        return Err(invalid("Архив содержит файлы вне манифеста."));
    }
    let identity = json!({"schema_version":1,"source":source,"coverage":coverage,
        "documents":documents.iter().map(|document| json!({"name":document.name,"url":document.url,"size":document.size,"sha256":document.sha256})).collect::<Vec<_>>()});
    let digest = crate::canonical::digest(&identity);
    let prior = database.query_opt("SELECT r.id::text, r.coverage FROM catalog_sources s JOIN catalog_revisions r ON r.id = s.active_revision WHERE s.name = $1", &[&source])?;
    if prior
        .as_ref()
        .is_some_and(|row| row.get::<_, String>(1) == "complete")
        && coverage == "selection"
    {
        return Err(invalid(
            "Выборка не может заменить активную полную редакцию каталога.",
        ));
    }
    if let Some(existing) = database.query_opt("SELECT id::text, record_count FROM catalog_revisions WHERE source = $1 AND content_sha256 = $2", &[&source, &digest])? {
        let revision = existing.get::<_,String>(0);
        let activated = prior.as_ref().is_none_or(|row| row.get::<_,String>(0) == revision);
        if activated {
            database.execute("UPDATE catalog_sources SET active_revision = $1::text::uuid, last_success = clock_timestamp(), last_error = NULL WHERE name = $2", &[&revision, &source])?;
        } else {
            database.execute("UPDATE catalog_sources SET last_error = NULL WHERE name = $1", &[&source])?;
        }
        return Ok(json!({"revision":revision,"records":existing.get::<_,i32>(1),"coverage":coverage,"duplicate":true,"activated":activated}));
    }
    let mut transaction = database.transaction()?;
    transaction.execute("SET LOCAL statement_timeout = '15min'", &[])?;
    let revision: String = transaction.query_one("INSERT INTO catalog_revisions(source, content_sha256, revision_label, coverage, manifest, signer_sha256)
        VALUES ($1, $2, $3, $4, $5, $6) RETURNING id::text", &[&source,&digest,&format!("package-v1:{}",&digest[..16]),&coverage,&identity,&signer])?.get(0);
    let mut total = 0i32;
    let mut identifiers = BTreeSet::new();
    let insert_record = transaction.prepare(
        "INSERT INTO catalog_records VALUES ($1::text::uuid,$2,$3,$4,$5,$6)",
    )?;
    for document in documents {
        let data = package_document(&mut archive, &document)?;
        transaction.execute(
            "INSERT INTO catalog_documents VALUES ($1::text::uuid,$2,$3,$4,$5)",
            &[
                &revision,
                &document.name,
                &document.url,
                &data,
                &document.sha256,
            ],
        )?;
        let mut insert = |record: crate::catalog_records::Record| -> Result<(), AuthError> {
            if !identifiers.insert(record.external_id.clone()) {
                return Err(invalid(
                    "Повторный идентификатор записи в редакции каталога.",
                ));
            }
            transaction.execute(
                &insert_record,
                &[
                    &revision,
                    &record.external_id,
                    &record.kind,
                    &record.normalized,
                    &document.name,
                    &crate::canonical::digest(&record.normalized),
                ],
            )?;
            total = total
                .checked_add(1)
                .ok_or_else(|| invalid("Превышено допустимое число записей каталога."))?;
            Ok(())
        };
        if source == "bdu" {
            visit_bdu(&data, |external_id, normalized| {
                insert(crate::catalog_records::Record {
                    external_id,
                    kind: "vulnerability",
                    normalized,
                })
            })?;
        } else {
            let records = validate_catalog_document(source, &data, &document.url)?;
            for record in records {
                insert(record)?;
            }
        }
    }
    transaction.execute(
        "UPDATE catalog_revisions SET record_count = $1 WHERE id = $2::text::uuid",
        &[&total, &revision],
    )?;
    let changes = if let Some(prior) = prior {
        let old = prior.get::<_, String>(0);
        let delta = transaction.query_one("WITH n AS (SELECT external_id,sha256 FROM catalog_records WHERE revision_id=$1::text::uuid),
            o AS (SELECT external_id,sha256 FROM catalog_records WHERE revision_id=$2::text::uuid)
            SELECT count(*) FILTER (WHERE o.external_id IS NULL), count(*) FILTER (WHERE n.sha256<>o.sha256), count(*) FILTER (WHERE n.external_id IS NULL)
            FROM n FULL OUTER JOIN o USING(external_id)", &[&revision,&old])?;
        json!({"added":delta.get::<_,i64>(0),"changed":delta.get::<_,i64>(1),"absent_from_new_snapshot":if coverage=="complete" {delta.get::<_,i64>(2).into()} else {Value::Null}})
    } else {
        json!({"added":total,"changed":0,"absent_from_new_snapshot":0})
    };
    transaction.execute("UPDATE catalog_sources SET active_revision=$1::text::uuid,last_success=clock_timestamp(),last_error=NULL WHERE name=$2", &[&revision,&source])?;
    transaction.commit()?;
    Ok(
        json!({"revision":revision,"records":total,"coverage":coverage,"duplicate":false,"activated":true,
        "added":changes["added"],"changed":changes["changed"],"absent_from_new_snapshot":changes["absent_from_new_snapshot"]}),
    )
}

fn daily_cve_asset(archive: &Path) -> Result<crate::cve_baseline::Asset, AuthError> {
    let path = archive.with_file_name("cve-baseline.json");
    let metadata = fs::symlink_metadata(&path)
        .map_err(|_| invalid("Рядом с архивом CVE отсутствует cve-baseline.json."))?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() == 0
        || metadata.len() > 4096
    {
        return Err(invalid(
            "Метаданные cve-baseline.json должны быть обычным файлом размером до 4096 байт.",
        ));
    }
    let file =
        fs::File::open(&path).map_err(|_| invalid("Не удалось открыть cve-baseline.json."))?;
    let mut data = Vec::with_capacity(metadata.len() as usize);
    file.take(4097)
        .read_to_end(&mut data)
        .map_err(|_| invalid("Не удалось прочитать cve-baseline.json."))?;
    if data.len() > 4096 {
        return Err(invalid("Метаданные cve-baseline.json превышают 4096 байт."));
    }
    crate::cve_baseline::verified_metadata(&data)
}

struct OperationDirectory {
    path: PathBuf,
}
impl OperationDirectory {
    fn new(label: &str) -> Result<Self, AuthError> {
        let base = configured_path("AUDIT_UPDATE_ROOT").unwrap_or_else(std::env::temp_dir);
        fs::create_dir_all(&base)
            .map_err(|_| invalid("Не удалось создать корневой каталог обновлений."))?;
        for _ in 0..16 {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).map_err(|_| AuthError::Unavailable)?;
            let suffix = random
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let path = base.join(format!(".audit-{label}-{suffix}"));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(invalid("Не удалось создать временный каталог обновления.")),
            }
        }
        Err(invalid("Не удалось выделить временный каталог обновления."))
    }
}
impl Drop for OperationDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cve_cache() -> Option<PathBuf> {
    configured_path("AUDIT_CVE_CACHE_DIR")
        .or_else(|| configured_path("AUDIT_UPDATE_ROOT").map(|root| root.join("cve-download")))
}

pub(crate) fn apply(
    database: &mut postgres::Client,
    operation: &server_jobs::Operation,
) -> Result<Value, AuthError> {
    let actor = database.query_opt("SELECT 1 FROM users WHERE id=$1::text::uuid AND server_admin AND disabled_at IS NULL AND NOT must_change_password", &[&operation.requested_by])?;
    if actor.is_none() {
        return Err(AuthError::Forbidden(
            "Учётная запись администратора недоступна.",
        ));
    }
    let package = operation
        .payload
        .get("package")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mirrored = operation
        .payload
        .get("mirror")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if mirrored {
        if !package.is_empty() {
            return Err(invalid("Выберите один источник обновления."));
        }
        let profile = match operation.payload.get("profile") {
            None | Some(Value::Null) => None,
            Some(Value::String(profile)) => Some(profile.as_str()),
            Some(_) => return Err(invalid("Некорректный профиль зеркала.")),
        };
        let (directory, trust) = crate::update_mirror::connection()?;
        let (path, manifest) =
            crate::update_mirror::consume(&directory, &operation.kind, profile, Some(&trust))?;
        return match operation.kind.as_str() {
            "bdu" | "bda" => publish_catalog(database, &path, &operation.kind),
            "cve" => {
                let fields = manifest
                    .as_object()
                    .ok_or_else(|| invalid("Метаданные архива CVE недействительны."))?;
                let mut asset = Map::new();
                for name in ["date", "asset", "url", "size", "sha256"] {
                    asset.insert(
                        name.into(),
                        fields.get(name).cloned().unwrap_or(Value::Null),
                    );
                }
                let asset: crate::cve_baseline::Asset =
                    serde_json::from_value(Value::Object(asset))
                        .map_err(|_| invalid("Метаданные архива CVE недействительны."))?;
                crate::cve_baseline::publish(database, &path, &asset)
            }
            "oval" => {
                let root = configured_path("AUDIT_UPDATE_ROOT").ok_or_else(|| {
                    invalid("Задайте абсолютный каталог AUDIT_UPDATE_ROOT на сервере.")
                })?;
                crate::oval_profiles::install(&path, &root)
            }
            "software" => crate::software_release::prepare(&path),
            _ => Err(invalid(
                "Этот источник не поддерживается локальным зеркалом.",
            )),
        };
    }
    match operation.kind.as_str() {
        kind @ ("bdu" | "bda" | "cve" | "nvd-cve" | "nvd-cpe" | "nvd-match") => {
            let package = operation
                .payload
                .get("package")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !package.is_empty() && !available(kind)?.contains(&package.to_owned()) {
                return Err(invalid("Пакет отсутствует в каталоге обновлений."));
            }
            database.execute(
                "UPDATE catalog_sources SET last_attempt=clock_timestamp() WHERE name=$1",
                &[&kind],
            )?;
            if package.is_empty() {
                if kind == "cve" {
                    let temporary;
                    let directory = if let Some(cache) = cve_cache() {
                        cache
                    } else {
                        temporary = OperationDirectory::new("cve")?;
                        temporary.path.clone()
                    };
                    let (path, asset) = crate::cve_baseline::download_official(&directory)?;
                    return crate::cve_baseline::publish(database, &path, &asset);
                }
                let staging = OperationDirectory::new(kind)?;
                let path = staging.path.join(format!("{kind}.zip"));
                let nvd = kind.starts_with("nvd-");
                crate::catalog_download::download(
                    kind,
                    &path,
                    if nvd { 3 } else { 1 },
                    if nvd { 100 } else { 1 },
                    nvd,
                )?;
                return publish_catalog(database, &path, kind);
            }
            let path = configured_path("AUDIT_UPDATE_INBOX")
                .ok_or_else(|| invalid("Не задан каталог обновлений."))?
                .join(kind)
                .join(package);
            if kind == "cve" && package == "cve-baseline.zip" {
                let asset = daily_cve_asset(&path)?;
                crate::cve_baseline::publish(database, &path, &asset)
            } else {
                publish_catalog(database, &path, kind)
            }
        }
        "oval" => {
            let package = operation
                .payload
                .get("package")
                .and_then(Value::as_str)
                .unwrap_or("");
            let fstec = operation
                .payload
                .get("fstec")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if fstec && operation.payload.get("profile").is_some() {
                return Err(invalid("Выберите один источник обновления OVAL."));
            }
            if fstec && package.is_empty() {
                let root = configured_path("AUDIT_UPDATE_ROOT").ok_or_else(|| {
                    invalid("Задайте абсолютный каталог AUDIT_UPDATE_ROOT на сервере.")
                })?;
                return crate::oval_fstec::fetch(&root);
            }
            if !available("oval")?.contains(&package.to_owned()) {
                return Err(invalid("Пакет отсутствует в каталоге обновлений."));
            }
            let path = configured_path("AUDIT_UPDATE_INBOX")
                .ok_or_else(|| invalid("Не задан каталог обновлений."))?
                .join("oval")
                .join(package);
            let root = configured_path("AUDIT_UPDATE_ROOT").ok_or_else(|| {
                invalid("Задайте абсолютный каталог AUDIT_UPDATE_ROOT на сервере.")
            })?;
            if fstec {
                let expected = std::env::var("AUDIT_OVAL_FSTEC_SHA256").map_err(|_| {
                    invalid("Для локального ZIP ФСТЭК требуется закреплённый SHA-256.")
                })?;
                crate::oval_fstec::import_archive(&path, &root, Some(&expected), false)
            } else {
                crate::oval_profiles::install(&path, &root)
            }
        }
        "software" => {
            if package.is_empty() || !available("software")?.contains(&package.to_owned()) {
                return Err(invalid("Выберите пакет из каталога обновлений на сервере."));
            }
            let path = configured_path("AUDIT_UPDATE_INBOX")
                .ok_or_else(|| invalid("Не задан каталог обновлений."))?
                .join("software")
                .join(package);
            crate::software_release::prepare(&path)
        }
        _ => Err(invalid(
            "Этот импорт пока не перенесён в Rust-сервер; операция не выполнена.",
        )),
    }
}

pub(crate) fn process_next() -> Result<bool, AuthError> {
    let mut database = connect_from_environment()?;
    if !database
        .query_one("SELECT pg_try_advisory_lock($1)", &[&MAINTENANCE_LOCK])?
        .get::<_, bool>(0)
    {
        return Ok(false);
    }
    let operation = {
        let mut transaction = database.transaction()?;
        transaction.execute("UPDATE server_operations SET status='failed',finished_at=now(),error=$1 WHERE project_id IS NULL AND status='running'", &[&INTERRUPTED])?;
        let row = transaction.query_opt("UPDATE server_operations SET status='running',started_at=now() WHERE id=(
            SELECT id FROM server_operations WHERE status='queued' AND project_id IS NULL ORDER BY created_at,id LIMIT 1 FOR UPDATE SKIP LOCKED)
            RETURNING id::text AS id,kind,project_id::text,task_id::text,requested_by::text,payload,status,worker_slot", &[])?;
        transaction.commit()?;
        row.map(server_jobs::operation)
    };
    let Some(operation) = operation else {
        return Ok(false);
    };
    let processed = apply(&mut database, &operation);
    let (status, result, error) = match processed {
        Ok(result) => ("completed", Some(result), None),
        Err(error) => (
            "failed",
            None,
            Some(match error {
                AuthError::InvalidInput(message) => message,
                AuthError::NotFound(message)
                | AuthError::Forbidden(message)
                | AuthError::Conflict(message) => message.into(),
                AuthError::ConflictOwned(message) => message,
                _ => "Внутренняя ошибка. Подробности в журнале сервера.".into(),
            }),
        ),
    };
    if let Some(message) = &error {
        if matches!(
            operation.kind.as_str(),
            "bdu" | "bda" | "cve" | "nvd-cve" | "nvd-cpe" | "nvd-match"
        ) {
            database.execute(
                "UPDATE catalog_sources SET last_error=left($1,240) WHERE name=$2",
                &[message, &operation.kind],
            )?;
        }
    }
    database.execute("UPDATE server_operations SET status=$1,finished_at=now(),result=$2,error=$3,worker_slot=NULL WHERE id=$4::text::uuid AND status='running'",
        &[&status,&result,&error,&operation.id])?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use sha2::Digest as _;
    use std::io::Write;

    use zip::{ZipWriter, write::SimpleFileOptions};

    #[test]
    fn bdu_stream_propagates_sink_errors_and_checks_the_final_count() {
        let xml = br#"<vulnerabilities count="2"><vul><identifier>BDU:2024-00001</identifier><name>first</name></vul></vulnerabilities>"#;
        let mut seen = Vec::new();
        let result = super::visit_bdu(xml, |id, value| {
            seen.push((id, value["title"].clone()));
            Ok(())
        });
        assert!(result.is_err(), "a short document must not be committed");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "BDU:2024-00001");
        assert_eq!(seen[0].1, "first");
        let result = super::visit_bdu(xml, |_, _| Err(super::AuthError::Unavailable));
        assert!(matches!(result, Err(super::AuthError::Unavailable)));
    }

    #[test]
    fn bdu_official_zip_accepts_a_renamed_nested_xml_document() {
        let xml = br#"<vulnerabilities count="1"><vul><identifier>BDU:2099-00001</identifier><name>Example</name></vul></vulnerabilities>"#;
        let mut archive = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        archive
            .start_file("export/", SimpleFileOptions::default())
            .unwrap();
        archive
            .start_file("export/renamed.xml", SimpleFileOptions::default())
            .unwrap();
        archive.write_all(xml).unwrap();
        let data = archive.finish().unwrap().into_inner();
        let records = super::bdu_records(&data).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, "BDU:2099-00001");
    }

    #[test]
    fn bdu_nested_vulxml_resolves_predefined_and_numeric_references() {
        let xml = br#"<vulnerabilities count="1"><vul><identifier>BDU:2099-00001</identifier><name>A &amp; B &lt; C &gt; D &quot;Q&quot; &apos;P&apos; &#13; &#x41;</name><identifiers><identifier type="CVE">CVE-2099-0001</identifier></identifiers></vul></vulnerabilities>"#;
        let mut archive = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        archive
            .start_file("export/", SimpleFileOptions::default())
            .unwrap();
        archive
            .start_file("export/vulxml.xml", SimpleFileOptions::default())
            .unwrap();
        archive.write_all(xml).unwrap();
        let data = archive.finish().unwrap().into_inner();
        let records = super::bdu_records(&data).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].1["title"], "A & B < C > D \"Q\" 'P' \r A");
        assert_eq!(
            records[0].1["cve_ids"],
            serde_json::json!(["CVE-2099-0001"])
        );
    }

    #[test]
    fn bdu_rejects_unknown_named_entities_and_invalid_numeric_references() {
        for reference in ["&custom;", "&#0;", "&#x110000;", "&#xD800;"] {
            let xml = format!(
                "<vulnerabilities count=\"1\"><vul><identifier>BDU:2099-00001</identifier><name>{reference}</name></vul></vulnerabilities>"
            );
            assert!(
                super::bdu_records(xml.as_bytes()).is_err(),
                "accepted {reference}"
            );
        }
    }

    #[test]
    fn bdu_extracts_typed_cves_and_accepts_empty_xml_elements() {
        let xml = br#"<vulnerabilities count="1"><vul><identifier>BDU:2099-00002</identifier><name>Example</name><identifiers><identifier type="CVE">CVE-2099-0010</identifier><identifier type="CVE">CVE-2099-0002</identifier><identifier type="CVE">CVE-2099-0010</identifier><identifier type="other"/><identifier type="CVE">not-a-cve</identifier></identifiers><solution/></vul></vulnerabilities>"#;
        let records = super::bdu_records(xml).unwrap();
        assert_eq!(
            records[0].1["cve_ids"],
            serde_json::json!(["CVE-2099-0002", "CVE-2099-0010"])
        );
        assert!(
            records[0].1["fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|field| field["name"] == "solution")
        );
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn certificate_status_and_renewal_require_admin_and_csrf() {
        crate::db::migrate(false).unwrap();
        let mut database = crate::db::connect_from_environment().unwrap();
        for (username, administrator) in [("qa_owner", true), ("qa_observer", false)] {
            database.execute("INSERT INTO users(username, password_hash, must_change_password, server_admin)
                VALUES ($1, 'unused', false, $2) ON CONFLICT (username) DO UPDATE SET server_admin=$2, disabled_at=NULL, must_change_password=false",
                &[&username, &administrator]).unwrap();
        }
        let account: String = database
            .query_one("SELECT id::text FROM users WHERE username='qa_owner'", &[])
            .unwrap()
            .get(0);
        let observer: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username='qa_observer'",
                &[],
            )
            .unwrap()
            .get(0);
        for (token, user) in [("W".repeat(43), account), ("X".repeat(43), observer)] {
            database
                .execute(
                    "DELETE FROM sessions WHERE token_hash=$1",
                    &[&crate::auth::token_hash(&token)],
                )
                .unwrap();
            database
                .execute(
                    "INSERT INTO sessions(token_hash,user_id,csrf,expires_at,mfa_state)
                VALUES ($1,$2::text::uuid,'certificate-csrf',now()+interval '1 hour','verified')",
                    &[&crate::auth::token_hash(&token), &user],
                )
                .unwrap();
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!("certificate-http-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let initial =
            crate::server_certificates::initialize_at(&root, "127.0.0.1", chrono::Utc::now())
                .unwrap();
        unsafe {
            std::env::set_var("AUDIT_MANAGED_TLS_DIR", &root);
        }
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::{Body, to_bytes},
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let app = crate::web_auth::routes();
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49158)));
            let page = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/settings")
                        .header(header::COOKIE, format!("audit_session={}", "W".repeat(43)))
                        .extension(address)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(page.status(), StatusCode::OK);
            let page = String::from_utf8(
                to_bytes(page.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(page.contains(&initial.serial), "{page}");
            assert!(page.contains("Windows") && page.contains("Linux"), "{page}");
            for (token, csrf, expected) in [
                ("W".repeat(43), "wrong", StatusCode::FORBIDDEN),
                ("X".repeat(43), "certificate-csrf", StatusCode::FORBIDDEN),
                ("W".repeat(43), "certificate-csrf", StatusCode::SEE_OTHER),
            ] {
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/settings/certificates/renew")
                            .header(header::COOKIE, format!("audit_session={token}"))
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .extension(address)
                            .body(Body::from(format!("csrf={csrf}")))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = response.status();
                let location = response
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                let body = String::from_utf8(
                    to_bytes(response.into_body(), usize::MAX)
                        .await
                        .unwrap()
                        .to_vec(),
                )
                .unwrap();
                assert_eq!(status, expected, "{body}");
                if expected == StatusCode::SEE_OTHER {
                    assert_eq!(location.as_deref(), Some("/settings#agent-certificates"));
                }
            }
        });
        let rotated = crate::server_certificates::status_at(&root).unwrap();
        assert_ne!(initial.serial, rotated.serial);
        unsafe {
            std::env::remove_var("AUDIT_MANAGED_TLS_DIR");
        }
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::Body,
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let response = crate::web_auth::routes()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/settings/certificates/renew")
                        .header(header::COOKIE, format!("audit_session={}", "W".repeat(43)))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(ConnectInfo(std::net::SocketAddr::from((
                            [127, 0, 0, 1],
                            49158,
                        ))))
                        .body(Body::from("csrf=certificate-csrf"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT);
        });
        unsafe {
            std::env::set_var("AUDIT_MANAGED_TLS_DIR", &root);
        }
        std::fs::write(root.join("ca.key"), "broken").unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::{Body, to_bytes},
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let response = crate::web_auth::routes()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/settings/certificates/renew")
                        .header(header::COOKIE, format!("audit_session={}", "W".repeat(43)))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(ConnectInfo(std::net::SocketAddr::from((
                            [127, 0, 0, 1],
                            49158,
                        ))))
                        .body(Body::from("csrf=certificate-csrf"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let body = String::from_utf8(
                to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(body.contains(&rotated.serial), "{body}");
            assert!(
                body.contains("Закрытый ключ центра сертификации повреждён"),
                "{body}"
            );
        });
        unsafe {
            std::env::remove_var("AUDIT_MANAGED_TLS_DIR");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn maintenance_http_queue_and_real_bdu_import() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_owner'",
                &[],
            )
            .unwrap()
            .get(0);
        let observer: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_observer'",
                &[],
            )
            .unwrap()
            .get(0);
        database
            .execute(
                "UPDATE users SET server_admin = true WHERE id = $1::text::uuid",
                &[&account],
            )
            .unwrap();
        for (token, user) in [("U".repeat(43), &account), ("V".repeat(43), &observer)] {
            database
                .execute(
                    "DELETE FROM sessions WHERE token_hash = $1",
                    &[&crate::auth::token_hash(&token)],
                )
                .unwrap();
            database.execute("INSERT INTO sessions(token_hash, user_id, csrf, expires_at, mfa_state)
                VALUES ($1, $2::text::uuid, 'maintenance-csrf', now() + interval '1 hour', 'verified')",
                &[&crate::auth::token_hash(&token), user]).unwrap();
        }
        let root =
            std::env::temp_dir().join(format!("auditledger-maintenance-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bdu")).unwrap();
        let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<vulnerabilities count="1"><vul><identifier>BDU:2099-00001</identifier><name>Synthetic test only</name>
<vulnerable_software><soft><name>Mock</name><vendor>Example</vendor><version>1</version></soft></vulnerable_software>
<cvss><vector score="1">illustrative</vector></cvss><identifiers><identifier type="CVE">CVE-2099-0001</identifier></identifiers>
</vul></vulnerabilities>"#;
        let digest = {
            use sha2::{Digest, Sha256};
            format!("{:x}", Sha256::digest(xml))
        };
        let manifest = serde_json::to_vec(&serde_json::json!({"schema_version":1,"source":"bdu","coverage":"selection",
            "documents":[{"name":"sample.xml","url":"https://bdu.fstec.ru/files/documents/vulxml.zip","size":xml.len(),"sha256":digest}]})).unwrap();
        use ed25519_dalek::{
            Signer as _, SigningKey,
            pkcs8::{EncodePublicKey, spki::der::pem::LineEnding},
        };
        let signing_key = SigningKey::from_bytes(&[23u8; 32]);
        let fingerprint = format!(
            "{:x}",
            sha2::Sha256::digest(signing_key.verifying_key().as_bytes())
        );
        let trust = root.join("trust");
        std::fs::create_dir(&trust).unwrap();
        std::fs::write(
            trust.join(format!("{fingerprint}.pem")),
            signing_key
                .verifying_key()
                .to_public_key_pem(LineEnding::LF)
                .unwrap(),
        )
        .unwrap();
        let signature = crate::canonical::encode(
            &serde_json::json!({"algorithm":"Ed25519","signer_sha256":fingerprint,
            "signature":base64::Engine::encode(&base64::engine::general_purpose::STANDARD, signing_key.sign(&manifest).to_bytes())}),
        );
        let package = root.join("bdu/test.zip");
        let mut archive = ZipWriter::new(std::fs::File::create(&package).unwrap());
        archive
            .start_file("sample.xml", SimpleFileOptions::default())
            .unwrap();
        archive.write_all(xml).unwrap();
        archive
            .start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        archive.write_all(&manifest).unwrap();
        archive
            .start_file("signature.json", SimpleFileOptions::default())
            .unwrap();
        archive.write_all(&signature).unwrap();
        archive.finish().unwrap();
        // Тесты PostgreSQL выполняются последовательно; исходные значения этих переопределений восстанавливаются до проверок.
        unsafe {
            std::env::set_var("AUDIT_UPDATE_INBOX", &root);
            std::env::set_var("AUDIT_PACKAGE_TRUST_DIR", &trust);
            std::env::set_var("AUDIT_REQUIRE_SIGNED_PACKAGES", "1");
        }
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::{Body, to_bytes},
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let app = crate::web_auth::routes();
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49158)));
            let denied = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/settings")
                        .header(header::COOKIE, format!("audit_session={}", "V".repeat(43)))
                        .extension(address)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            let page = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/settings")
                        .header(header::COOKIE, format!("audit_session={}", "U".repeat(43)))
                        .extension(address)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(page.status(), StatusCode::OK);
            let page = String::from_utf8(
                to_bytes(page.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(page.contains("Обновить БДУ"), "{page}");
            assert!(page.contains("Ежедневный полный архив"), "{page}");
            for (uri, body, expected) in [
                (
                    "/settings/update/bdu",
                    "csrf=invalid",
                    StatusCode::FORBIDDEN,
                ),
                (
                    "/settings/update/software",
                    "csrf=maintenance-csrf&package=../outside.zip",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                (
                    "/settings/update/bdu",
                    "csrf=maintenance-csrf&package=test.zip",
                    StatusCode::SEE_OTHER,
                ),
                (
                    "/settings/update/bdu",
                    "csrf=maintenance-csrf&package=test.zip",
                    StatusCode::SEE_OTHER,
                ),
            ] {
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(uri)
                            .header(header::COOKIE, format!("audit_session={}", "U".repeat(43)))
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .extension(address)
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = response.status();
                let body = String::from_utf8(
                    to_bytes(response.into_body(), usize::MAX)
                        .await
                        .unwrap()
                        .to_vec(),
                )
                .unwrap();
                assert_eq!(status, expected, "{body}");
            }
        });
        assert!(crate::server_jobs::process_next_maintenance().unwrap());
        assert!(!crate::server_jobs::process_next_maintenance().unwrap());
        unsafe {
            std::env::remove_var("AUDIT_UPDATE_INBOX");
            std::env::remove_var("AUDIT_PACKAGE_TRUST_DIR");
            std::env::remove_var("AUDIT_REQUIRE_SIGNED_PACKAGES");
        }
        let operation = database.query_one("SELECT status, result, error FROM server_operations
            WHERE requested_by = $1::text::uuid AND project_id IS NULL ORDER BY created_at DESC, id DESC LIMIT 1", &[&account]).unwrap();
        let operation_error = operation.get::<_, Option<String>>(2);
        assert_eq!(
            operation.get::<_, String>(0),
            "completed",
            "{operation_error:?}"
        );
        let result = operation.get::<_, serde_json::Value>(1);
        let revision = result["revision"].as_str().unwrap().to_owned();
        assert_eq!(result["records"], 1);
        assert_eq!(result["coverage"], "selection");
        assert_eq!(
            database
                .query_one(
                    "SELECT signer_sha256 FROM catalog_revisions WHERE id = $1::text::uuid",
                    &[&revision]
                )
                .unwrap()
                .get::<_, Option<String>>(0)
                .as_deref(),
            Some(fingerprint.as_str())
        );
        assert_eq!(
            database
                .query_one(
                    "SELECT count(*) FROM catalog_records WHERE revision_id = $1::text::uuid",
                    &[&revision]
                )
                .unwrap()
                .get::<_, i64>(0),
            1
        );

        use ed25519_dalek::pkcs8::EncodePrivateKey as _;
        let mirror = root.join("mirror");
        let mirror_secret = root.join("mirror-signing.pem");
        std::fs::write(
            &mirror_secret,
            signing_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        unsafe {
            std::env::set_var("AUDIT_MIRROR_ROOT", &mirror);
            std::env::set_var("AUDIT_MIRROR_TRUST_DIR", &trust);
            std::env::set_var("AUDIT_MIRROR_SIGNING_KEY", &mirror_secret);
            std::env::set_var("AUDIT_PACKAGE_TRUST_DIR", &trust);
            std::env::set_var("AUDIT_REQUIRE_SIGNED_PACKAGES", "1");
        }
        crate::update_mirror::publish(&mirror, "bdu", &package, serde_json::Map::new()).unwrap();
        let (mirrored_package, _) =
            crate::update_mirror::package(&mirror, "bdu", None, Some(&trust)).unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::{Body, to_bytes},
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49158)));
            for (token, body, expected) in [
                (
                    "V".repeat(43),
                    "csrf=maintenance-csrf",
                    StatusCode::FORBIDDEN,
                ),
                ("U".repeat(43), "csrf=wrong", StatusCode::FORBIDDEN),
                (
                    "U".repeat(43),
                    "csrf=maintenance-csrf",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
            ] {
                let response = crate::web_auth::routes()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/settings/mirror/prepare")
                            .header(header::COOKIE, format!("audit_session={token}"))
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .extension(address)
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = response.status();
                let text = String::from_utf8(
                    to_bytes(response.into_body(), usize::MAX)
                        .await
                        .unwrap()
                        .to_vec(),
                )
                .unwrap();
                assert_eq!(status, expected, "{text}");
                if expected == StatusCode::UNPROCESSABLE_ENTITY {
                    assert!(
                        text.contains("настраиваются системным администратором"),
                        "{text}"
                    );
                }
            }
            for (body, expected) in [
                (
                    "csrf=maintenance-csrf&via=mirror&package=test.zip",
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                ("csrf=maintenance-csrf&via=mirror", StatusCode::SEE_OTHER),
            ] {
                let response = crate::web_auth::routes()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/settings/update/bdu")
                            .header(header::COOKIE, format!("audit_session={}", "U".repeat(43)))
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .extension(address)
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected);
                if expected == StatusCode::SEE_OTHER {
                    assert_eq!(
                        response.headers().get(header::LOCATION).unwrap(),
                        "/settings#update-history"
                    );
                }
            }
        });
        assert!(crate::server_jobs::process_next_maintenance().unwrap());
        let mirrored_operation = database.query_one("SELECT status,error FROM server_operations
            WHERE requested_by=$1::text::uuid AND kind='bdu' AND project_id IS NULL ORDER BY created_at DESC,id DESC LIMIT 1", &[&account]).unwrap();
        assert_eq!(
            mirrored_operation.get::<_, String>(0),
            "completed",
            "{:?}",
            mirrored_operation.get::<_, Option<String>>(1)
        );

        let mut damaged = std::fs::read(&mirrored_package).unwrap();
        damaged[0] ^= 1;
        std::fs::write(&mirrored_package, damaged).unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::Body,
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let response = crate::web_auth::routes()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/settings/update/bdu")
                        .header(header::COOKIE, format!("audit_session={}", "U".repeat(43)))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(ConnectInfo(std::net::SocketAddr::from((
                            [127, 0, 0, 1],
                            49158,
                        ))))
                        .body(Body::from("csrf=maintenance-csrf&via=mirror"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
        });
        assert!(crate::server_jobs::process_next_maintenance().unwrap());
        let damaged_operation = database.query_one("SELECT status,error FROM server_operations
            WHERE requested_by=$1::text::uuid AND kind='bdu' AND project_id IS NULL ORDER BY created_at DESC,id DESC LIMIT 1", &[&account]).unwrap();
        assert_eq!(damaged_operation.get::<_, String>(0), "failed");
        assert!(damaged_operation.get::<_, String>(1).contains("SHA-256"));
        crate::update_mirror::publish(&mirror, "bdu", &package, serde_json::Map::new()).unwrap();

        let managed = root.join("managed-state");
        unsafe {
            std::env::remove_var("AUDIT_MIRROR_ROOT");
            std::env::remove_var("AUDIT_MIRROR_TRUST_DIR");
            std::env::set_var("AUDIT_UPDATE_ROOT", &managed);
        }
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::{Body, to_bytes},
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49158)));
            for (token, body, expected) in [
                (
                    "V".repeat(43),
                    "csrf=maintenance-csrf",
                    StatusCode::FORBIDDEN,
                ),
                ("U".repeat(43), "csrf=wrong", StatusCode::FORBIDDEN),
            ] {
                let response = crate::web_auth::routes()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/settings/mirror/prepare")
                            .header(header::COOKIE, format!("audit_session={token}"))
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .extension(address)
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected);
            }
            assert!(!managed.exists());
            let response = crate::web_auth::routes()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/settings/mirror/prepare")
                        .header(header::COOKIE, format!("audit_session={}", "U".repeat(43)))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(address)
                        .body(Body::from("csrf=maintenance-csrf"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::SEE_OTHER,
                "{:?}",
                to_bytes(response.into_body(), usize::MAX).await
            );
            assert!(managed.join("mirror").is_dir() && managed.join("mirror-trust").is_dir());
        });
        unsafe {
            std::env::remove_var("AUDIT_UPDATE_ROOT");
            std::env::set_var("AUDIT_MIRROR_ROOT", &mirror);
            std::env::set_var("AUDIT_MIRROR_TRUST_DIR", &trust);
        }

        std::fs::create_dir_all(root.join("cve")).unwrap();
        let previous_cve = database
            .query_one(
                "SELECT active_revision::text FROM catalog_sources WHERE name='cve'",
                &[],
            )
            .unwrap()
            .get::<_, Option<String>>(0);
        let cve_record = serde_json::to_vec(&serde_json::json!({
            "dataType":"CVE_RECORD","dataVersion":"5.1",
            "cveMetadata":{"cveId":"CVE-2099-0017","state":"REJECTED","dateRejected":"2026-01-01T01:01:00.000Z",
                "assignerOrgId":"b76a2107-4410-4e73-b5be-84171fd7555d"},
            "containers":{"cna":{"providerMetadata":{"orgId":"b76a2107-4410-4e73-b5be-84171fd7555d"},
                "rejectedReasons":[{"lang":"en","value":"Synthetic HTTP baseline test."}]}}}
        )).unwrap();
        let baseline_path = root.join("cve/cve-baseline.zip");
        let mut inner = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        inner
            .start_file(
                "cves/2099/0xxx/CVE-2099-0017.json",
                SimpleFileOptions::default(),
            )
            .unwrap();
        inner.write_all(&cve_record).unwrap();
        let inner = inner.finish().unwrap().into_inner();
        let mut outer = ZipWriter::new(std::fs::File::create(&baseline_path).unwrap());
        outer
            .start_file("cves.zip", SimpleFileOptions::default())
            .unwrap();
        outer.write_all(&inner).unwrap();
        outer.finish().unwrap();
        let asset = crate::cve_baseline::Asset {
            date: "2099-02-03".into(), asset: "2099-02-03_all_CVEs_at_midnight.zip.zip".into(),
            url: "https://github.com/CVEProject/cvelistV5/releases/download/cve_2099-02-03_1200Z/2099-02-03_all_CVEs_at_midnight.zip.zip".into(),
            size: std::fs::metadata(&baseline_path).unwrap().len(), sha256: crate::cve_baseline::file_sha256(&baseline_path).unwrap(),
        };
        std::fs::write(
            root.join("cve/cve-baseline.json"),
            serde_json::to_vec(&asset).unwrap(),
        )
        .unwrap();
        unsafe {
            std::env::set_var("AUDIT_UPDATE_INBOX", &root);
        }
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::{Body, to_bytes},
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let response = crate::web_auth::routes()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/settings/update/cve")
                        .header(header::COOKIE, format!("audit_session={}", "U".repeat(43)))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(ConnectInfo(std::net::SocketAddr::from((
                            [127, 0, 0, 1],
                            49158,
                        ))))
                        .body(Body::from("csrf=maintenance-csrf&package=cve-baseline.zip"))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let body = String::from_utf8(
                to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
        });
        assert!(crate::server_jobs::process_next_maintenance().unwrap());
        unsafe {
            std::env::remove_var("AUDIT_UPDATE_INBOX");
        }
        let baseline_operation = database.query_one("SELECT status, result, error FROM server_operations
            WHERE requested_by=$1::text::uuid AND kind='cve' AND project_id IS NULL ORDER BY created_at DESC, id DESC LIMIT 1", &[&account]).unwrap();
        let baseline_error = baseline_operation.get::<_, Option<String>>(2);
        assert_eq!(
            baseline_operation.get::<_, String>(0),
            "completed",
            "{baseline_error:?}"
        );
        let baseline_result = baseline_operation.get::<_, serde_json::Value>(1);
        assert_eq!(baseline_result["records"], 1);
        assert_eq!(baseline_result["coverage"], "complete");

        let cve_extra = serde_json::to_value(&asset)
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
        crate::update_mirror::publish(&mirror, "cve", &baseline_path, cve_extra).unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::Body,
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let response = crate::web_auth::routes()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/settings/update/cve")
                        .header(header::COOKIE, format!("audit_session={}", "U".repeat(43)))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(ConnectInfo(std::net::SocketAddr::from((
                            [127, 0, 0, 1],
                            49158,
                        ))))
                        .body(Body::from("csrf=maintenance-csrf&via=mirror"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
        });
        assert!(crate::server_jobs::process_next_maintenance().unwrap());
        let mirrored_baseline = database.query_one("SELECT status,result,error FROM server_operations
            WHERE requested_by=$1::text::uuid AND kind='cve' AND project_id IS NULL ORDER BY created_at DESC,id DESC LIMIT 1", &[&account]).unwrap();
        assert_eq!(
            mirrored_baseline.get::<_, String>(0),
            "completed",
            "{:?}",
            mirrored_baseline.get::<_, Option<String>>(2)
        );
        assert_eq!(
            mirrored_baseline.get::<_, serde_json::Value>(1)["duplicate"],
            true
        );

        let oval_root = root.join("oval-state");
        let oval_package = root.join("oval-profile.zip");
        let oval_xml = std::fs::read(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../checks/windows-smb-signing.oval.xml"),
        )
        .unwrap();
        unsafe {
            std::env::set_var("AUDIT_UPDATE_ROOT", &oval_root);
            std::env::set_var("AUDIT_OVAL_SIGNING_KEY", &mirror_secret);
            std::env::set_var("AUDIT_OVAL_TRUST_DIR", &trust);
        }
        crate::oval_profiles::pack(
            "windows-smb",
            "windows",
            &oval_xml,
            &oval_package,
            "https://example.invalid/windows-smb.oval.xml",
        )
        .unwrap();
        let oval_extra =
            serde_json::Map::from_iter([("profile".into(), serde_json::json!("windows-smb"))]);
        crate::update_mirror::publish(&mirror, "oval", &oval_package, oval_extra).unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            use axum::{
                body::Body,
                extract::ConnectInfo,
                http::{Request, StatusCode, header},
            };
            use tower::ServiceExt;
            let response = crate::web_auth::routes()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/settings/update/oval")
                        .header(header::COOKIE, format!("audit_session={}", "U".repeat(43)))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .extension(ConnectInfo(std::net::SocketAddr::from((
                            [127, 0, 0, 1],
                            49158,
                        ))))
                        .body(Body::from(
                            "csrf=maintenance-csrf&via=mirror&profile=windows-smb",
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
        });
        assert!(crate::server_jobs::process_next_maintenance().unwrap());
        let mirrored_oval = database.query_one("SELECT status,error FROM server_operations
            WHERE requested_by=$1::text::uuid AND kind='oval' AND project_id IS NULL ORDER BY created_at DESC,id DESC LIMIT 1", &[&account]).unwrap();
        assert_eq!(
            mirrored_oval.get::<_, String>(0),
            "completed",
            "{:?}",
            mirrored_oval.get::<_, Option<String>>(1)
        );
        assert!(
            crate::oval_profiles::installed(&oval_root)
                .iter()
                .any(|profile| profile["profile"] == "windows-smb")
        );
        unsafe {
            std::env::remove_var("AUDIT_UPDATE_ROOT");
            std::env::remove_var("AUDIT_OVAL_SIGNING_KEY");
            std::env::remove_var("AUDIT_OVAL_TRUST_DIR");
            std::env::remove_var("AUDIT_MIRROR_ROOT");
            std::env::remove_var("AUDIT_MIRROR_TRUST_DIR");
            std::env::remove_var("AUDIT_MIRROR_SIGNING_KEY");
            std::env::remove_var("AUDIT_PACKAGE_TRUST_DIR");
            std::env::remove_var("AUDIT_REQUIRE_SIGNED_PACKAGES");
        }
        database
            .execute(
                "UPDATE catalog_sources SET active_revision=$1::text::uuid WHERE name='cve'",
                &[&previous_cve],
            )
            .unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn catalog_packages_publish_all_sources_with_deltas_and_rollback() {
        fn package(
            path: &std::path::Path,
            source: &str,
            documents: &[(&str, &str, &[u8])],
            key: &ed25519_dalek::SigningKey,
            fingerprint: &str,
            coverage: &str,
        ) {
            use ed25519_dalek::Signer as _;
            let entries = documents
                .iter()
                .map(|(name, url, data)| {
                    serde_json::json!({
                        "name":name,"url":url,"size":data.len(),"sha256":super::sha256(data),
                    })
                })
                .collect::<Vec<_>>();
            let manifest = serde_json::to_vec(&serde_json::json!({
                "schema_version":1,"source":source,"coverage":coverage,"documents":entries,
            }))
            .unwrap();
            let signature = crate::canonical::encode(
                &serde_json::json!({"algorithm":"Ed25519","signer_sha256":fingerprint,
                "signature":base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key.sign(&manifest).to_bytes())}),
            );
            let mut archive = ZipWriter::new(std::fs::File::create(path).unwrap());
            for (name, _, data) in documents {
                archive
                    .start_file(*name, SimpleFileOptions::default())
                    .unwrap();
                archive.write_all(data).unwrap();
            }
            archive
                .start_file("manifest.json", SimpleFileOptions::default())
                .unwrap();
            archive.write_all(&manifest).unwrap();
            archive
                .start_file("signature.json", SimpleFileOptions::default())
                .unwrap();
            archive.write_all(&signature).unwrap();
            archive.finish().unwrap();
        }

        let mut database = crate::db::connect_from_environment().unwrap();
        let active_before = database
            .query(
                "SELECT name, active_revision::text FROM catalog_sources",
                &[],
            )
            .unwrap()
            .into_iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, Option<String>>(1)))
            .collect::<Vec<_>>();
        let root =
            std::env::temp_dir().join(format!("auditledger-catalogs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        use ed25519_dalek::{
            SigningKey,
            pkcs8::{EncodePublicKey, spki::der::pem::LineEnding},
        };
        let key = SigningKey::from_bytes(&[47u8; 32]);
        let fingerprint = format!("{:x}", sha2::Sha256::digest(key.verifying_key().as_bytes()));
        let trust = root.join("trust");
        std::fs::create_dir(&trust).unwrap();
        std::fs::write(
            trust.join(format!("{fingerprint}.pem")),
            key.verifying_key()
                .to_public_key_pem(LineEnding::LF)
                .unwrap(),
        )
        .unwrap();
        unsafe {
            std::env::set_var("AUDIT_PACKAGE_TRUST_DIR", &trust);
            std::env::set_var("AUDIT_REQUIRE_SIGNED_PACKAGES", "1");
        }

        let software = br#"{"current_page":1,"per_page":1,"last_page":1,"total":1,"data":[{
            "id":"aaaaaaaa-aaaa-aaaa-aaaa-000000000001","code":"BDA:2099-001","title":"Mock software",
            "source_links":"CVE-2099-0001"}]}"#;
        let card = r#"<article><h1>Mock configuration</h1><h2>BDA:C901</h2><content>Synthetic description</content>
            <table><tr><td>Типы ошибок</td><td><a href="https://cwe.mitre.org/">CWE-0284</a></td></tr></table></article>"#.as_bytes();
        let card_url = "https://bduasutp.fstec.ru/vulnerabilities-settings/f1646ba6-d934-43d2-807a-b7053e0befb9";
        let bda_documents: [(&str, &str, &[u8]); 2] = [
            (
                "software-page-0001.json",
                "https://bduasutp.fstec.ru/bdu-service/api/v1/software-vulnerabilities?current_page=1",
                software,
            ),
            ("settings-card.html", card_url, card),
        ];
        let bda_path = root.join("bda.zip");
        package(
            &bda_path,
            "bda",
            &bda_documents,
            &key,
            &fingerprint,
            "selection",
        );
        let bda = super::publish_catalog(&mut database, &bda_path, "bda").unwrap();
        assert_eq!(bda["records"], 2);
        assert_eq!(bda["added"], 2);
        assert_eq!(bda["coverage"], "selection");
        let bda_revision = bda["revision"].as_str().unwrap().to_owned();
        let reversed = [bda_documents[1], bda_documents[0]];
        package(&bda_path, "bda", &reversed, &key, &fingerprint, "selection");
        let duplicate = super::publish_catalog(&mut database, &bda_path, "bda").unwrap();
        assert_eq!(duplicate["revision"], bda_revision);
        assert_eq!(duplicate["duplicate"], true);
        assert_eq!(duplicate["activated"], true);

        let cve = br#"{"dataType":"CVE_RECORD","dataVersion":"5.1.1",
            "cveMetadata":{"cveId":"CVE-2099-0001","assignerOrgId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","state":"PUBLISHED"},
            "containers":{"cna":{"providerMetadata":{"orgId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","shortName":"Example"},
            "descriptions":[{"lang":"en","value":"Synthetic test"}],
            "affected":[{"vendor":"Example","product":"Mock","versions":[{"version":"1","status":"affected"}]}],
            "references":[{"url":"https://example.invalid/advisory"}]}}}"#;
        let nvd_cve = br#"{"version":"2.0","startIndex":0,"resultsPerPage":1,"totalResults":1,
            "vulnerabilities":[{"cve":{"id":"CVE-2099-0001","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":3.2}}]}}}]}"#;
        let nvd_cpe = br#"{"version":"2.0","startIndex":0,"resultsPerPage":1,"totalResults":1,
            "products":[{"cpe":{"cpeNameId":"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"}}]}"#;
        let nvd_match = br#"{"version":"2.0","startIndex":0,"resultsPerPage":1,"totalResults":1,
            "matchStrings":[{"matchString":{"matchCriteriaId":"BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB","criteria":"cpe:2.3:a:example:mock:1:*:*:*:*:*:*:*"}}]}"#;
        for (source, data, url, kind, external) in [
            (
                "cve",
                cve.as_slice(),
                "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2099/0xxx/CVE-2099-0001.json",
                "vulnerability",
                "CVE-2099-0001",
            ),
            (
                "nvd-cve",
                nvd_cve.as_slice(),
                "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1&startIndex=0",
                "vulnerability",
                "CVE-2099-0001",
            ),
            (
                "nvd-cpe",
                nvd_cpe.as_slice(),
                "https://services.nvd.nist.gov/rest/json/cpes/2.0?resultsPerPage=1&startIndex=0",
                "cpe",
                "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            ),
            (
                "nvd-match",
                nvd_match.as_slice(),
                "https://services.nvd.nist.gov/rest/json/cpematch/2.0?resultsPerPage=1&startIndex=0",
                "cpe_match",
                "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            ),
        ] {
            let path = root.join(format!("{source}.zip"));
            let documents: [(&str, &str, &[u8]); 1] = [("page.json", url, data)];
            package(&path, source, &documents, &key, &fingerprint, "selection");
            let result = super::publish_catalog(&mut database, &path, source).unwrap();
            assert_eq!(result["records"], 1, "{source}");
            let revision = result["revision"].as_str().unwrap();
            let stored = database.query_one("SELECT kind, external_id FROM catalog_records WHERE revision_id=$1::text::uuid", &[&revision]).unwrap();
            assert_eq!(stored.get::<_, String>(0), kind);
            assert_eq!(stored.get::<_, String>(1), external);
            assert_eq!(
                database
                    .query_one(
                        "SELECT signer_sha256 FROM catalog_revisions WHERE id=$1::text::uuid",
                        &[&revision]
                    )
                    .unwrap()
                    .get::<_, Option<String>>(0)
                    .as_deref(),
                Some(fingerprint.as_str())
            );
            if source == "cve" {
                assert!(super::publish_catalog(&mut database, &path, "bda").is_err());
                package(&path, source, &documents, &key, &fingerprint, "complete");
                assert!(super::publish_catalog(&mut database, &path, source).is_err());
            }
        }

        let cpe_path = root.join("nvd-cpe.zip");
        let first_cpe: [(&str, &str, &[u8]); 1] = [(
            "page.json",
            "https://services.nvd.nist.gov/rest/json/cpes/2.0?resultsPerPage=1&startIndex=0",
            nvd_cpe,
        )];
        package(
            &cpe_path,
            "nvd-cpe",
            &first_cpe,
            &key,
            &fingerprint,
            "selection",
        );
        let first = super::publish_catalog(&mut database, &cpe_path, "nvd-cpe").unwrap();
        assert_eq!(first["duplicate"], true);
        assert_eq!(first["activated"], true);
        let changed_cpe = br#"{"version":"2.0","startIndex":0,"resultsPerPage":1,"totalResults":1,
            "products":[{"cpe":{"cpeNameId":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","cpeName":"cpe:2.3:a:example:mock:1:*:*:*:*:*:*:*"}}]}"#;
        let changed_documents: [(&str, &str, &[u8]); 1] =
            [("page.json", first_cpe[0].1, changed_cpe)];
        package(
            &cpe_path,
            "nvd-cpe",
            &changed_documents,
            &key,
            &fingerprint,
            "selection",
        );
        let changed = super::publish_catalog(&mut database, &cpe_path, "nvd-cpe").unwrap();
        assert_eq!(changed["changed"], 1);
        assert_eq!(changed["added"], 0);
        assert!(changed["absent_from_new_snapshot"].is_null());
        package(
            &cpe_path,
            "nvd-cpe",
            &first_cpe,
            &key,
            &fingerprint,
            "selection",
        );
        let older = super::publish_catalog(&mut database, &cpe_path, "nvd-cpe").unwrap();
        assert_eq!(older["duplicate"], true);
        assert_eq!(older["activated"], false);
        assert_eq!(
            database
                .query_one(
                    "SELECT active_revision::text FROM catalog_sources WHERE name='nvd-cpe'",
                    &[]
                )
                .unwrap()
                .get::<_, String>(0),
            changed["revision"]
        );

        let before: String = database
            .query_one(
                "SELECT active_revision::text FROM catalog_sources WHERE name='bda'",
                &[],
            )
            .unwrap()
            .get(0);
        let revisions_before: i64 = database
            .query_one(
                "SELECT count(*) FROM catalog_revisions WHERE source='bda'",
                &[],
            )
            .unwrap()
            .get(0);
        let broken_software = br#"{"current_page":1,"per_page":1,"last_page":1,"total":1,"data":[{
            "id":"aaaaaaaa-aaaa-aaaa-aaaa-000000000003","code":"BDA:2099-003","title":"Must roll back"}]}"#;
        let broken_documents: [(&str, &str, &[u8]); 2] = [
            (
                "software-page-0001.json",
                bda_documents[0].1,
                broken_software,
            ),
            ("broken.html", card_url, b"<html>Changed layout</html>"),
        ];
        package(
            &bda_path,
            "bda",
            &broken_documents,
            &key,
            &fingerprint,
            "selection",
        );
        assert!(super::publish_catalog(&mut database, &bda_path, "bda").is_err());
        assert_eq!(
            database
                .query_one(
                    "SELECT active_revision::text FROM catalog_sources WHERE name='bda'",
                    &[]
                )
                .unwrap()
                .get::<_, String>(0),
            before
        );
        assert_eq!(
            database
                .query_one(
                    "SELECT count(*) FROM catalog_revisions WHERE source='bda'",
                    &[]
                )
                .unwrap()
                .get::<_, i64>(0),
            revisions_before
        );
        for (name, revision) in active_before {
            database
                .execute(
                    "UPDATE catalog_sources SET active_revision=$1::text::uuid WHERE name=$2",
                    &[&revision, &name],
                )
                .unwrap();
        }
        unsafe {
            std::env::remove_var("AUDIT_PACKAGE_TRUST_DIR");
            std::env::remove_var("AUDIT_REQUIRE_SIGNED_PACKAGES");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn daily_cve_publication_is_atomic_and_repeatable() {
        fn record(identifier: &str) -> Vec<u8> {
            serde_json::to_vec(&serde_json::json!({
                "dataType":"CVE_RECORD","dataVersion":"5.1",
                "cveMetadata":{"cveId":identifier,"state":"REJECTED","dateRejected":"2026-01-01T01:01:00.000Z",
                    "assignerOrgId":"b76a2107-4410-4e73-b5be-84171fd7555d"},
                "containers":{"cna":{"providerMetadata":{"orgId":"b76a2107-4410-4e73-b5be-84171fd7555d"},
                    "rejectedReasons":[{"lang":"en","value":"Synthetic test."}]}}}
            )).unwrap()
        }
        fn archive(
            path: &std::path::Path,
            entries: &[(&str, &str)],
            date: &str,
        ) -> crate::cve_baseline::Asset {
            let mut inner = ZipWriter::new(std::io::Cursor::new(Vec::new()));
            for (name, identifier) in entries {
                inner
                    .start_file(*name, SimpleFileOptions::default())
                    .unwrap();
                inner.write_all(&record(identifier)).unwrap();
            }
            let inner = inner.finish().unwrap().into_inner();
            let mut outer = ZipWriter::new(std::fs::File::create(path).unwrap());
            outer
                .start_file("cves.zip", SimpleFileOptions::default())
                .unwrap();
            outer.write_all(&inner).unwrap();
            outer.finish().unwrap();
            crate::cve_baseline::Asset {
                date: date.into(),
                asset: format!("{date}_all_CVEs_at_midnight.zip.zip"),
                url: format!(
                    "https://github.com/CVEProject/cvelistV5/releases/download/cve_{date}_1200Z/{date}_all_CVEs_at_midnight.zip.zip"
                ),
                size: std::fs::metadata(path).unwrap().len(),
                sha256: crate::cve_baseline::file_sha256(path).unwrap(),
            }
        }

        let folder = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../target/cve-baseline-postgres-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("daily.zip");
        let asset = archive(
            &path,
            &[
                ("cves/2099/0xxx/CVE-2099-0002.json", "CVE-2099-0002"),
                ("cves/2099/0xxx/CVE-2099-0001.json", "CVE-2099-0001"),
            ],
            "2099-01-02",
        );
        let mut database = crate::db::connect_from_environment().unwrap();
        let previous = database
            .query_one(
                "SELECT active_revision::text FROM catalog_sources WHERE name='cve'",
                &[],
            )
            .unwrap()
            .get::<_, Option<String>>(0);
        let before: i64 = database
            .query_one(
                "SELECT count(*) FROM catalog_revisions WHERE source='cve'",
                &[],
            )
            .unwrap()
            .get(0);
        unsafe {
            std::env::set_var("AUDIT_CVE_IMPORT_WORKERS", "2");
        }
        let result = crate::cve_baseline::publish(&mut database, &path, &asset).unwrap();
        assert_eq!(result["records"], 2);
        assert_eq!(result["coverage"], "complete");
        assert_eq!(result["duplicate"], false);
        let revision = result["revision"].as_str().unwrap();
        assert_eq!(
            database
                .query_one(
                    "SELECT active_revision::text FROM catalog_sources WHERE name='cve'",
                    &[]
                )
                .unwrap()
                .get::<_, String>(0),
            revision
        );
        let documents = database.query("SELECT original_name, original FROM catalog_documents WHERE revision_id=$1::text::uuid ORDER BY original_name", &[&revision]).unwrap();
        assert_eq!(documents.len(), 2);
        for (index, identifier) in ["CVE-2099-0001", "CVE-2099-0002"].iter().enumerate() {
            assert_eq!(
                documents[index].get::<_, String>(0),
                format!("cves/2099/0xxx/{identifier}.json")
            );
            assert_eq!(documents[index].get::<_, Vec<u8>>(1), record(identifier));
        }
        let records = database.query("SELECT external_id FROM catalog_records WHERE revision_id=$1::text::uuid ORDER BY external_id", &[&revision]).unwrap();
        assert_eq!(
            records
                .iter()
                .map(|row| row.get::<_, String>(0))
                .collect::<Vec<_>>(),
            ["CVE-2099-0001", "CVE-2099-0002"]
        );
        let duplicate = crate::cve_baseline::publish(&mut database, &path, &asset).unwrap();
        assert_eq!(duplicate["duplicate"], true);
        assert_eq!(duplicate["activated"], true);

        let bad_path = folder.join("bad.zip");
        let bad_asset = archive(
            &bad_path,
            &[
                ("cves/2099/0xxx/CVE-2099-0003.json", "CVE-2099-0003"),
                ("cves/2099/0xxx/CVE-2099-0004.json", "CVE-2099-0001"),
            ],
            "2099-01-03",
        );
        assert!(crate::cve_baseline::publish(&mut database, &bad_path, &bad_asset).is_err());
        assert_eq!(
            database
                .query_one(
                    "SELECT active_revision::text FROM catalog_sources WHERE name='cve'",
                    &[]
                )
                .unwrap()
                .get::<_, String>(0),
            revision
        );
        assert_eq!(
            database
                .query_one(
                    "SELECT count(*) FROM catalog_revisions WHERE source='cve'",
                    &[]
                )
                .unwrap()
                .get::<_, i64>(0),
            before + 1
        );
        let older_path = folder.join("older.zip");
        std::fs::copy(&path, &older_path).unwrap();
        let older = archive(
            &older_path,
            &[
                ("cves/2099/0xxx/CVE-2099-0002.json", "CVE-2099-0002"),
                ("cves/2099/0xxx/CVE-2099-0001.json", "CVE-2099-0001"),
            ],
            "2001-01-01",
        );
        assert!(crate::cve_baseline::publish(&mut database, &older_path, &older).is_err());
        unsafe {
            std::env::remove_var("AUDIT_CVE_IMPORT_WORKERS");
        }
        database
            .execute(
                "UPDATE catalog_sources SET active_revision=$1::text::uuid WHERE name='cve'",
                &[&previous],
            )
            .unwrap();
        let _ = std::fs::remove_dir_all(folder);
    }
}
