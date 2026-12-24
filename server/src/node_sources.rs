use crate::{auth::AuthError, canonical};
use chrono::{DateTime, FixedOffset, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use postgres::GenericClient;
use rsa::{
    RsaPublicKey,
    pkcs1v15::Pkcs1v15Sign,
    pkcs8::{DecodePublicKey, EncodePublicKey},
    traits::PublicKeyParts,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    net::{IpAddr, Ipv6Addr},
    path::{Component, Path, PathBuf},
};
use subtle::ConstantTimeEq;

const MAX_CONFIG: usize = 64 * 1024;
const MAX_COLLECTION_ENTRIES: usize = 4096;
const MAX_SIGNATURE: usize = 4096;

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn hex_digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn decode_hex<const N: usize>(value: &str) -> Result<[u8; N], AuthError> {
    if value.len() != N * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("Файл подписи выгрузки имеет неверный формат."));
    }
    let mut decoded = [0u8; N];
    for (index, byte) in decoded.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| invalid("Файл подписи выгрузки имеет неверный формат."))?;
    }
    Ok(decoded)
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct CollectorKey {
    name: String,
    public_key: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExportMetadata {
    version: String,
    project: String,
    source: String,
    asset: String,
    platform: String,
    format: String,
    digest: String,
    signed_at: DateTime<FixedOffset>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedExport {
    metadata: ExportMetadata,
    signature: String,
    public_key: String,
}

fn verify_export(
    data: &[u8],
    envelope: &[u8],
    source: &Source,
    now: DateTime<Utc>,
) -> Result<Value, AuthError> {
    if envelope.is_empty() || envelope.len() > MAX_SIGNATURE {
        return Err(invalid("Файл подписи выгрузки имеет неверный формат."));
    }
    let signed: SignedExport = serde_json::from_slice(envelope)
        .map_err(|_| invalid("Файл подписи выгрузки имеет неверный формат."))?;
    let Some(trusted_key) = source
        .collector_keys
        .iter()
        .find(|key| key.public_key == signed.public_key)
    else {
        return Err(invalid(
            "Ключ сборщика отсутствует в настройках доверия источника.",
        ));
    };
    if signed.metadata.signed_at > now + chrono::Duration::minutes(5) {
        return Err(invalid(
            "Время подписи требует часового пояса и не может опережать часы сервера более чем на 5 минут.",
        ));
    }
    let metadata = &signed.metadata;
    let bound = metadata.version == "auditledger-export-v1"
        && metadata.project.eq_ignore_ascii_case(&source.project_id)
        && metadata.source == source.collection_id.as_deref().unwrap_or(&source.id)
        && metadata.asset == source.asset
        && metadata.platform == source.platform
        && metadata.format == source.format
        && metadata.digest == hex_digest(data)
        && valid_id(&metadata.source)
        && !metadata.asset.is_empty()
        && metadata.asset.len() <= 160;
    if !bound {
        return Err(invalid(
            "Подпись относится к другому файлу, узлу, формату или источнику проекта.",
        ));
    }
    let public = decode_hex::<32>(&signed.public_key)?;
    let signature = Signature::from_bytes(&decode_hex::<64>(&signed.signature)?);
    let verifying_key = VerifyingKey::from_bytes(&public)
        .map_err(|_| invalid("Файл подписи выгрузки имеет неверный формат."))?;
    let message =
        canonical::encode(&serde_json::to_value(metadata).map_err(|_| AuthError::Unavailable)?);
    verifying_key
        .verify_strict(&message, &signature)
        .map_err(|_| invalid("Подпись выгрузки не прошла проверку."))?;
    Ok(json!({"name": trusted_key.name,
        "fingerprint": hex_digest(&public), "signed_at": metadata.signed_at.to_rfc3339(),
        "format": source.format, "sha256": metadata.digest}))
}

fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>, AuthError> {
    let file = std::fs::File::open(path).map_err(|_| AuthError::Unavailable)?;
    let mut data = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| AuthError::Unavailable)?;
    if data.is_empty() || data.len() > limit {
        return Err(invalid("Выгрузка пуста или превышает допустимый размер."));
    }
    Ok(data)
}

pub(crate) fn read_verified_export(
    source: &Source,
    limit: usize,
) -> Result<(Vec<u8>, Option<Value>), AuthError> {
    let compressed =
        source.format == "windows-snapshot" && source.path.to_lowercase().ends_with(".json.gz");
    if compressed && source.collector_keys.is_empty() {
        return Err(invalid("Для сжатого снимка нужна подпись сборщика."));
    }
    let data = read_limited(Path::new(&source.path), limit)?;
    if source.collector_keys.is_empty() {
        return Ok((data, None));
    }
    let signature_path = PathBuf::from(format!("{}.sig.json", source.path));
    let envelope = read_limited(&signature_path, MAX_SIGNATURE)?;
    let mut evidence = verify_export(&data, &envelope, source, Utc::now())?;
    if !compressed {
        return Ok((data, Some(evidence)));
    }
    let payload = unpack_snapshot(&data, limit)?;
    evidence["encoding"] = json!("gzip");
    evidence["file_bytes"] = json!(data.len());
    evidence["payload_bytes"] = json!(payload.len());
    evidence["payload_sha256"] = json!(hex_digest(&payload));
    Ok((payload, Some(evidence)))
}

fn verify_definitions(
    data: &[u8],
    signature: &[u8],
    pem: &[u8],
    pinned: &str,
) -> Result<Value, AuthError> {
    let pem = std::str::from_utf8(pem)
        .map_err(|_| invalid("Не удалось прочитать открытый ключ для определений OVAL."))?;
    let key = RsaPublicKey::from_public_key_pem(pem)
        .map_err(|_| invalid("Для этой подписи определений OVAL требуется открытый ключ RSA."))?;
    let der = key
        .to_public_key_der()
        .map_err(|_| invalid("Не удалось прочитать открытый ключ для определений OVAL."))?;
    let fingerprint = hex_digest(der.as_bytes());
    if !bool::from(
        fingerprint
            .as_bytes()
            .ct_eq(pinned.to_ascii_lowercase().as_bytes()),
    ) {
        return Err(invalid(
            "Открытый ключ определений OVAL не совпадает с закреплённым отпечатком.",
        ));
    }
    key.verify(
        Pkcs1v15Sign::new::<Sha512>(),
        &Sha512::digest(data),
        signature,
    )
    .map_err(|_| invalid("Подпись файла определений OVAL не прошла проверку."))?;
    Ok(
        json!({"algorithm":"RSA PKCS#1 v1.5 / SHA-512", "spki_sha256":fingerprint, "key_bits":key.size() * 8}),
    )
}

pub(crate) fn read_definitions_at(
    config: &Value,
    root: &Path,
    limit: usize,
    platform: Option<&str>,
) -> Result<(Vec<u8>, Option<Value>), AuthError> {
    if !valid_definition(config) {
        return Err(invalid("Некорректные настройки определений OVAL."));
    }
    if let Some(path) = config.as_str() {
        return Ok((read_limited(Path::new(path), limit)?, None));
    }
    if let (Some(profile), Some(digest)) = (
        config.get("profile").and_then(Value::as_str),
        config.get("sha256").and_then(Value::as_str),
    ) {
        let platform = platform
            .filter(|platform| matches!(*platform, "windows" | "linux"))
            .ok_or_else(|| {
                invalid("Для закреплённого профиля OVAL требуется платформа источника.")
            })?;
        let (data, evidence) = crate::oval_profiles::resolve(root, profile, digest, platform)?;
        return Ok((data, Some(evidence)));
    }
    let data = read_limited(
        Path::new(config["path"].as_str().ok_or(AuthError::Unavailable)?),
        limit,
    )?;
    let signature = read_limited(
        Path::new(config["signature"].as_str().ok_or(AuthError::Unavailable)?),
        8 * 1024,
    )?;
    let pem = read_limited(
        Path::new(
            config["public_key"]
                .as_str()
                .ok_or(AuthError::Unavailable)?,
        ),
        16 * 1024,
    )?;
    let evidence = verify_definitions(
        &data,
        &signature,
        &pem,
        config["spki_sha256"]
            .as_str()
            .ok_or(AuthError::Unavailable)?,
    )?;
    Ok((data, Some(evidence)))
}

pub(crate) fn read_definitions(
    config: &Value,
    limit: usize,
    platform: Option<&str>,
) -> Result<(Vec<u8>, Option<Value>), AuthError> {
    let root = std::env::var_os("AUDIT_UPDATE_ROOT")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| invalid("Задайте абсолютный каталог AUDIT_UPDATE_ROOT на сервере."))?;
    read_definitions_at(config, &root, limit, platform)
}

pub(crate) struct FetchedOval {
    pub(crate) data: Vec<u8>,
    pub(crate) report: Value,
    pub(crate) evidence: Option<Value>,
}

pub(crate) fn fetch_oval(source: &Source) -> Result<FetchedOval, AuthError> {
    if !matches!(source.format.as_str(), "oval-results" | "oval-syschar") {
        return Err(invalid(
            "Источник не содержит отчёт или характеристики OVAL.",
        ));
    }
    let (mut data, evidence) = read_verified_export(source, crate::oval::MAX_RESULTS_FILE)?;
    let report = if source.format == "oval-syschar" {
        let definitions = source
            .definitions
            .as_ref()
            .ok_or_else(|| invalid("Для этого источника не заданы определения OVAL."))?;
        let (rules, verification) = read_definitions(
            definitions,
            crate::oval::MAX_DEFINITIONS_FILE,
            Some(&source.platform),
        )?;
        let (evaluated, mut report) =
            crate::oval_evaluator::evaluate(&data, &rules, Some(&source.platform))?;
        data = evaluated;
        if let Some(verification) = verification {
            report["evaluation"]["signature"] = verification;
        }
        report
    } else if source.definitions.as_ref().is_some_and(Value::is_object) {
        let definitions = source.definitions.as_ref().ok_or(AuthError::Unavailable)?;
        let (rules, verification) = read_definitions(
            definitions,
            crate::oval::MAX_DEFINITIONS_FILE,
            Some(&source.platform),
        )?;
        let mut report = crate::oval::parse(&data, Some(&rules))?;
        report["evaluation"] = json!({"mode":"imported-with-definitions", "definitions_sha256":hex_digest(&rules), "signature":verification});
        report
    } else {
        crate::oval::parse(&data, None)?
    };
    crate::oval::validate_node(
        &report,
        &source.platform,
        source.expected_hostname.as_deref(),
        &source.asset,
    )?;
    Ok(FetchedOval {
        data,
        report,
        evidence,
    })
}

pub(crate) fn unpack_snapshot(data: &[u8], limit: usize) -> Result<Vec<u8>, AuthError> {
    if !data.starts_with(b"\x1f\x8b") {
        return Err(AuthError::InvalidInput(
            "Ожидается снимок в формате gzip.".into(),
        ));
    }
    let decoder = flate2::read::GzDecoder::new(data);
    let mut payload = Vec::new();
    decoder
        .take(limit as u64 + 1)
        .read_to_end(&mut payload)
        .map_err(|_| AuthError::InvalidInput("Сжатый снимок повреждён.".into()))?;
    if payload.is_empty() || payload.len() > limit {
        return Err(AuthError::InvalidInput(
            "Распакованный снимок пуст или превышает допустимый размер.".into(),
        ));
    }
    Ok(payload)
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Source {
    pub(crate) id: String,
    pub(crate) project_id: String,
    pub(crate) name: String,
    pub(crate) asset: String,
    pub(crate) format: String,
    pub(crate) path: String,
    pub(crate) platform: String,
    #[serde(default)]
    pub(crate) expected_hostname: Option<String>,
    #[serde(default)]
    pub(crate) definitions: Option<Value>,
    #[serde(default)]
    collector_keys: Vec<CollectorKey>,
    #[serde(default)]
    collection_id: Option<String>,
}

impl Source {
    pub(crate) fn signed(&self) -> bool {
        !self.collector_keys.is_empty()
    }
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Collection {
    id: String,
    project_id: String,
    name: String,
    path: String,
    #[serde(default)]
    definitions: BTreeMap<String, Value>,
    #[serde(default)]
    collector_keys: Vec<CollectorKey>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    #[serde(default)]
    sources: Vec<Source>,
    #[serde(default)]
    collections: Vec<Collection>,
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

fn valid_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && !value.chars().any(|ch| ch < ' ')
        && Path::new(value).is_absolute()
        && !Path::new(value)
            .components()
            .any(|part| part == Component::ParentDir)
}

fn valid_definition(value: &Value) -> bool {
    match value {
        Value::String(path) => valid_path(path),
        Value::Object(item) if item.contains_key("profile") => {
            item.len() == 2
                && item["profile"].as_str().is_some_and(valid_id)
                && item["sha256"].as_str().is_some_and(|hash| {
                    hash.len() == 64
                        && hash
                            .bytes()
                            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                })
        }
        Value::Object(item) => {
            item.len() == 4
                && ["path", "signature", "public_key"]
                    .iter()
                    .all(|key| item[*key].as_str().is_some_and(valid_path))
                && item["spki_sha256"].as_str().is_some_and(|hash| {
                    hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
        }
        _ => false,
    }
}

fn unavailable() -> AuthError {
    AuthError::Unavailable
}

fn manifest(db: &mut impl GenericClient) -> Result<Manifest, AuthError> {
    let Some(configured) = std::env::var_os("AUDIT_NODE_SOURCES_FILE") else {
        return Ok(Manifest::default());
    };
    let path = PathBuf::from(configured);
    if !path.is_absolute() {
        return Err(unavailable());
    }
    let data = std::fs::read(&path).map_err(|_| unavailable())?;
    if data.is_empty() || data.len() > MAX_CONFIG {
        return Err(unavailable());
    }
    let text = std::str::from_utf8(data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&data))
        .map_err(|_| unavailable())?;
    let mut manifest: Manifest = serde_json::from_str(text).map_err(|_| unavailable())?;
    if manifest.sources.len() > 256 || manifest.collections.len() > 16 {
        return Err(unavailable());
    }
    let mut entries = BTreeSet::new();
    for source in &mut manifest.sources {
        if !valid_id(&source.id)
            || !valid_uuid(&source.project_id)
            || source.name.trim().is_empty()
            || source.name.chars().count() > 254
            || !valid_path(&source.path)
            || source.collector_keys.len() > 8
            || source.collection_id.is_some()
            || !matches!(
                source.format.as_str(),
                "oval-results" | "oval-syschar" | "inventory" | "windows-snapshot"
            )
            || !matches!(source.platform.as_str(), "windows" | "linux")
            || source
                .definitions
                .as_ref()
                .is_some_and(|value| !valid_definition(value))
            || !entries.insert((source.project_id.clone(), source.id.clone()))
        {
            return Err(unavailable());
        }
        source.asset = source
            .asset
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| unavailable())?
            .to_string();
    }
    for group in &manifest.collections {
        if !valid_id(&group.id)
            || !valid_uuid(&group.project_id)
            || group.name.trim().is_empty()
            || group.name.chars().count() > 254
            || !valid_path(&group.path)
            || group.collector_keys.len() > 8
            || group.definitions.len() > 2
            || group
                .definitions
                .keys()
                .any(|key| !matches!(key.as_str(), "windows" | "linux"))
            || group
                .definitions
                .values()
                .any(|value| !valid_definition(value))
            || !entries.insert((group.project_id.clone(), group.id.clone()))
        {
            return Err(unavailable());
        }
    }
    let paths = db.query(
        "SELECT project_id::text, collection_id, path FROM snapshot_folder_paths",
        &[],
    )?;
    let paths: BTreeMap<(String, String), String> = paths
        .into_iter()
        .map(|row| {
            (
                (
                    row.get::<_, &str>(0).to_owned(),
                    row.get::<_, &str>(1).to_owned(),
                ),
                row.get::<_, &str>(2).to_owned(),
            )
        })
        .collect();
    for group in &mut manifest.collections {
        if !group.collector_keys.is_empty() {
            if let Some(path) = paths.get(&(group.project_id.clone(), group.id.clone())) {
                group.path = path.clone();
            }
        }
    }
    Ok(manifest)
}

fn match_export(group: &Collection, name: &str) -> Option<Source> {
    let (version, rest) = name.split_once('-')?;
    if !matches!(version, "v4" | "v6") {
        return None;
    }
    let (platform, extension) = [".windows.", ".linux."].iter().find_map(|marker| {
        rest.split_once(marker)
            .map(|(token, extension)| (token, (&marker[1..marker.len() - 1], extension)))
    })?;
    let (token, platform) = (platform, extension.0);
    let extension = extension.1;
    let kind = [
        ("oval-results.xml", "oval-results"),
        ("oval-syschar.xml", "oval-syschar"),
        ("inventory.json", "inventory"),
        ("windows-snapshot.json.gz", "windows-snapshot"),
        ("windows-snapshot.json", "windows-snapshot"),
    ]
    .into_iter()
    .find(|(suffix, _)| extension == *suffix)?
    .1;
    if kind == "windows-snapshot" && (platform != "windows" || group.collector_keys.is_empty()) {
        return None;
    }
    let address = if version == "v4" {
        let address = token.parse::<IpAddr>().ok()?;
        if !address.is_ipv4() || address.to_string() != token {
            return None;
        }
        address
    } else {
        if token.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for (index, octet) in octets.iter_mut().enumerate() {
            *octet = u8::from_str_radix(token.get(index * 2..index * 2 + 2)?, 16).ok()?;
        }
        IpAddr::V6(Ipv6Addr::from(octets))
    };
    if address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || matches!(address, IpAddr::V4(ip) if ip.is_link_local())
        || matches!(address, IpAddr::V6(ip) if (ip.segments()[0] & 0xffc0) == 0xfe80)
    {
        return None;
    }
    let fingerprint = format!(
        "{:x}",
        Sha256::digest(format!("{}/{name}", group.id).as_bytes())
    );
    Some(Source {
        id: format!("fleet-{}", &fingerprint[..30]),
        project_id: group.project_id.clone(),
        name: group.name.clone(),
        asset: address.to_string(),
        format: kind.into(),
        path: Path::new(&group.path)
            .join(name)
            .to_string_lossy()
            .into_owned(),
        platform: platform.into(),
        expected_hostname: None,
        definitions: group.definitions.get(platform).cloned(),
        collector_keys: group.collector_keys.clone(),
        collection_id: Some(group.id.clone()),
    })
}

pub(crate) fn signed_snapshots(
    db: &mut impl GenericClient,
    project: &str,
    folder: &str,
    selected: Option<&str>,
) -> Result<Vec<Source>, AuthError> {
    let manifest = manifest(db)?;
    let mut sources = BTreeMap::new();
    for group in manifest.collections.iter().filter(|group| {
        group.project_id == project && group.id == folder && !group.collector_keys.is_empty()
    }) {
        let entries = std::fs::read_dir(&group.path).map_err(|_| AuthError::Unavailable)?;
        for (index, entry) in entries.enumerate() {
            if index >= MAX_COLLECTION_ENTRIES {
                return Err(invalid("Каталог превышает лимит в 4096 записей."));
            }
            let entry = entry.map_err(|_| AuthError::Unavailable)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(source) = match_export(group, &name).filter(|source| {
                source.format == "windows-snapshot"
                    && selected.is_none_or(|selected| selected == source.id)
            }) {
                sources.entry(source.id.clone()).or_insert(source);
            }
        }
    }
    if sources.len() > 32 {
        return Err(invalid(
            "За один запуск доступно до 32 файлов. Выберите один снимок.",
        ));
    }
    Ok(sources.into_values().collect())
}

pub(crate) fn discover(
    db: &mut impl GenericClient,
    project: &str,
) -> Result<(Vec<Source>, Vec<String>), AuthError> {
    let manifest = manifest(db)?;
    let mut sources: BTreeMap<String, Source> = manifest
        .sources
        .iter()
        .filter(|source| source.project_id == project)
        .map(|source| (source.id.clone(), source.clone()))
        .collect();
    let mut warnings = Vec::new();
    for group in manifest
        .collections
        .iter()
        .filter(|group| group.project_id == project)
    {
        let entries = match std::fs::read_dir(&group.path) {
            Ok(entries) => entries,
            Err(error) => {
                warnings.push(format!(
                    "{}: Не удалось открыть источник ({error}).",
                    group.name
                ));
                continue;
            }
        };
        let mut count = 0usize;
        for entry in entries {
            count += 1;
            if count > MAX_COLLECTION_ENTRIES {
                warnings.push(format!(
                    "{}: Каталог превышает лимит в 4096 записей.",
                    group.name
                ));
                break;
            }
            let Ok(entry) = entry else { continue };
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(source) = match_export(group, &name) {
                sources.entry(source.id.clone()).or_insert(source);
            }
        }
    }
    Ok((sources.into_values().collect(), warnings))
}

pub(crate) fn configured(
    db: &mut impl GenericClient,
    project: &str,
) -> Result<(Vec<Value>, Vec<String>, BTreeSet<String>), AuthError> {
    let (sources, warnings) = discover(db, project)?;
    let current_ids = sources.iter().map(|source| source.id.clone()).collect();
    let values = sources
        .into_iter()
        .map(|source| {
            json!({"id": source.id, "asset": source.asset, "name": source.name,
        "format": source.format, "platform": source.platform, "definitions": source.definitions,
        "signed": !source.collector_keys.is_empty(), "found": source.collection_id.is_some()})
        })
        .collect();
    Ok((values, warnings, current_ids))
}

fn range_bounds(scope: &str) -> Result<(IpAddr, IpAddr), AuthError> {
    let error = || invalid("Укажите IP, подсеть CIDR или диапазон в виде «начало-конец».");
    let scope = scope.trim().replace(['–', '—'], "-");
    if scope.is_empty() || scope.len() > 128 || scope.contains('%') {
        return Err(error());
    }
    let (first, last) = if let Some((first, last)) = scope.split_once('-') {
        (
            first.trim().parse::<IpAddr>().map_err(|_| error())?,
            last.trim().parse::<IpAddr>().map_err(|_| error())?,
        )
    } else if scope.contains('/') {
        let address = scope
            .split('/')
            .next()
            .unwrap_or("")
            .parse::<IpAddr>()
            .map_err(|_| error())?;
        let network = scope.parse::<ipnet::IpNet>().map_err(|_| error())?;
        if address != network.network() {
            return Err(error());
        }
        (network.network(), network.broadcast())
    } else {
        let address = scope.parse::<IpAddr>().map_err(|_| error())?;
        (address, address)
    };
    if first.is_ipv4() != last.is_ipv4() || first > last {
        return Err(error());
    }
    Ok((first, last))
}

pub(crate) fn select_range(sources: Vec<Value>, scope: &str) -> Result<Vec<Value>, AuthError> {
    let (first, last) = range_bounds(scope)?;
    Ok(sources
        .into_iter()
        .filter(|source| {
            source["asset"]
                .as_str()
                .and_then(|asset| asset.parse::<IpAddr>().ok())
                .is_some_and(|address| {
                    address.is_ipv4() == first.is_ipv4() && first <= address && address <= last
                })
        })
        .collect())
}

pub(crate) fn select_sources(sources: Vec<Source>, scope: &str) -> Result<Vec<Source>, AuthError> {
    let (first, last) = range_bounds(scope)?;
    Ok(sources
        .into_iter()
        .filter(|source| {
            source.asset.parse::<IpAddr>().ok().is_some_and(|address| {
                address.is_ipv4() == first.is_ipv4() && first <= address && address <= last
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_local_and_rsa_signed_definitions_and_rejects_tampering() {
        let root =
            std::env::temp_dir().join(format!("auditledger-definitions-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let rules = root.join("rules.xml");
        let signature = root.join("rules.xml.sig");
        let key = root.join("key.pem");
        std::fs::write(&rules, b"<oval_definitions/>").unwrap();
        std::fs::write(&key, "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0CyzjAlfrFN7GnAdsKwF\nbzbAiT7a+flQ5Pq6UwYT3yNKPsLDuG3oVbRW5QRx94SFynVmmUIZKVoIkyoFQdzC\n2iYYKmNnScNpte2K/J0bFbjfDdDhKb5CKsm9lnkXN2y0+l61zbF1hItzKHqX1fXu\n0rhudILoIY+4FWBHMHlAhjw8+hgDShS21cDZRZVQJzqmaykXCdLcy6wp1HbuyHF3\nuFark+J7/nxjGAUk9/T/FCwU5bk7YWvh5Dx05ermfThiABsZMV5n/4uPSmWRO8iX\n0yw+IC2SX2BcPPDBsPj+0qSo4GPnT97TlWAV2FCJK7WOP2DHQcOqPn334pnMtr1K\nEQIDAQAB\n-----END PUBLIC KEY-----\n").unwrap();
        let signature_hex = "7ad1bffce4c0d1020376eda4dd2c2ae9db491af32f02e1b04c75774115d1f3889427608a2310ad50da77035fee16a29e90e93fb8172f686da1444808162434a5cd77e59cb76a76ab37e20182da426cdcf3e60d125d8a3cf61dc9d6e71dbd0809d764d8195dcd2f75bb2b832ccded4e37d53e4416646d35d06c9e8b2434905dcbd3cf18dc1e6d49ad04387229fe1ad248d4dfb867ec880e1423f94d3ff99c0cc15c29583d1297a07d86bad64626330c88716d4a641c15e2240deada1d957d8d76d1de705d6baa7aad9b941987e0c68f0f98fdd5e8944ff1db22505c55b69394d65d77e60a8f639925553a97e5a9a4e328dfb6e15b3db1ee01b014b1d76bfb2f94";
        let signature_bytes = (0..signature_hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&signature_hex[index..index + 2], 16).unwrap())
            .collect::<Vec<_>>();
        std::fs::write(&signature, signature_bytes).unwrap();
        let (data, evidence) =
            read_definitions_at(&json!(rules.to_string_lossy()), &root, 1024, None).unwrap();
        assert_eq!(data, b"<oval_definitions/>");
        assert!(evidence.is_none());
        let config = json!({"path":rules.to_string_lossy(), "signature":signature.to_string_lossy(),
            "public_key":key.to_string_lossy(), "spki_sha256":"BDEC10A93EFA5EB36718A45D5A8E43A37B9D6875FBC6B45EEC81D6CE8A876CD8"});
        let (data, evidence) = read_definitions_at(&config, &root, 1024, None).unwrap();
        assert_eq!(data, b"<oval_definitions/>");
        assert_eq!(evidence.unwrap()["key_bits"], 2048);
        let wrong_key = json!({"path":rules.to_string_lossy(), "signature":signature.to_string_lossy(),
            "public_key":key.to_string_lossy(), "spki_sha256":"0".repeat(64)});
        assert!(read_definitions_at(&wrong_key, &root, 1024, None).is_err());
        std::fs::write(&rules, b"<oval_definitions/>\n").unwrap();
        assert!(read_definitions_at(&config, &root, 1024, None).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pinned_profile_requires_matching_platform_and_digest() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-missing-profile-{}",
            std::process::id()
        ));
        let config = json!({"profile":"windows-smb", "sha256":"a".repeat(64)});
        assert!(read_definitions_at(&config, &root, 1024, Some("linux")).is_err());
        assert!(read_definitions_at(&config, &root, 1024, Some("windows")).is_err());
    }

    #[test]
    fn recognizes_only_canonical_safe_export_names() {
        let group = Collection {
            id: "qa".into(),
            project_id: String::new(),
            name: "QA".into(),
            path: String::new(),
            definitions: BTreeMap::new(),
            collector_keys: vec![],
        };
        let source = match_export(&group, "v4-192.0.2.100.windows.inventory.json").unwrap();
        assert_eq!(source.asset, "192.0.2.100");
        assert_eq!(source.format, "inventory");
        assert!(source.id.starts_with("fleet-"));
        assert!(match_export(&group, "v4-192.168.001.1.windows.inventory.json").is_none());
        assert!(match_export(&group, "v4-127.0.0.1.windows.inventory.json").is_none());
        assert!(match_export(&group, "v4-192.0.2.100.windows.windows-snapshot.json.gz").is_none());
    }

    #[test]
    fn unpacks_only_bounded_gzip_snapshots() {
        let gzip = [
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x0a, 0xab, 0x56, 0x4a, 0xcb,
            0x2f, 0xca, 0x4d, 0x2c, 0x51, 0xb2, 0x52, 0xca, 0xc9, 0xcc, 0x2b, 0xad, 0x50, 0xaa,
            0x05, 0x00, 0xd7, 0x4b, 0x81, 0xeb, 0x12, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            unpack_snapshot(&gzip, 100).unwrap(),
            b"{\"format\":\"linux\"}"
        );
        assert!(unpack_snapshot(&gzip, 4).is_err());
        assert!(unpack_snapshot(b"not gzip", 100).is_err());
        assert!(unpack_snapshot(&gzip[..gzip.len() - 2], 100).is_err());
    }

    const PUBLIC_KEY: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    const ENVELOPE: &str = r#"{"metadata":{"asset":"192.0.2.13","digest":"7cb7cff897f8d618a554efbf12f7bc5f147b08f559596f0ab119bf1cf90fa4db","format":"windows-snapshot","platform":"windows","project":"12345678-1234-5678-1234-567812345678","signed_at":"2026-12-01T08:00:00Z","source":"local","version":"auditledger-export-v1"},"public_key":"03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8","signature":"b00c293f1278bd757175073f733655c2e1ed06ef1851f8c17acd256df924b87a5d2891da911be69dedf34bc5e35570c1829b5e2f46c4ee7476b2e1e22644310e"}"#;

    fn signed_source() -> Source {
        Source {
            id: "fleet-test".into(),
            project_id: "12345678-1234-5678-1234-567812345678".into(),
            name: "Lab".into(),
            asset: "192.0.2.13".into(),
            format: "windows-snapshot".into(),
            path: "C:\\exports\\snapshot.json.gz".into(),
            platform: "windows".into(),
            expected_hostname: None,
            definitions: None,
            collector_keys: vec![CollectorKey {
                name: "Lab collector".into(),
                public_key: PUBLIC_KEY.into(),
            }],
            collection_id: Some("local".into()),
        }
    }

    fn signed_at() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339("2026-12-01T08:01:00Z")
            .unwrap()
            .to_utc()
    }

    #[test]
    fn verifies_python_ed25519_signature_and_binds_receipt_to_compressed_bytes() {
        let receipt = verify_export(
            br#"{"format":"test"}"#,
            ENVELOPE.as_bytes(),
            &signed_source(),
            signed_at(),
        )
        .unwrap();
        assert_eq!(receipt["name"], "Lab collector");
        assert_eq!(
            receipt["fingerprint"],
            "56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c"
        );
        assert_eq!(receipt["signed_at"], "2026-12-01T08:00:00+00:00");
        assert_eq!(
            receipt["sha256"],
            "7cb7cff897f8d618a554efbf12f7bc5f147b08f559596f0ab119bf1cf90fa4db"
        );
    }

    #[test]
    fn rejects_tampered_payload_before_authenticating_metadata() {
        let error = verify_export(
            br#"{"format":"changed"}"#,
            ENVELOPE.as_bytes(),
            &signed_source(),
            signed_at(),
        );
        assert!(
            matches!(error, Err(AuthError::InvalidInput(message)) if message.contains("другому файлу"))
        );
    }

    #[test]
    fn rejects_untrusted_keys_and_excessively_future_signatures() {
        let mut source = signed_source();
        source.collector_keys[0].public_key = "00".repeat(32);
        assert!(
            verify_export(
                br#"{"format":"test"}"#,
                ENVELOPE.as_bytes(),
                &source,
                signed_at()
            )
            .is_err()
        );
        let future = chrono::DateTime::parse_from_rfc3339("2026-12-01T07:54:59Z")
            .unwrap()
            .to_utc();
        assert!(
            verify_export(
                br#"{"format":"test"}"#,
                ENVELOPE.as_bytes(),
                &signed_source(),
                future
            )
            .is_err()
        );
    }

    #[test]
    fn reads_a_verified_export_and_its_detached_signature() {
        let root =
            std::env::temp_dir().join(format!("auditledger-signed-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("snapshot.json");
        std::fs::write(&path, br#"{"format":"test"}"#).unwrap();
        std::fs::write(format!("{}.sig.json", path.display()), ENVELOPE).unwrap();
        let mut source = signed_source();
        source.path = path.to_string_lossy().into_owned();
        source.format = "windows-snapshot".into();
        let (payload, proof) = read_verified_export(&source, 1024).unwrap();
        assert_eq!(payload, br#"{"format":"test"}"#);
        assert_eq!(proof.unwrap()["name"], "Lab collector");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn source_scope_accepts_strict_cidr_and_ordered_ranges() {
        let sources = vec![
            json!({"asset":"192.0.2.10"}),
            json!({"asset":"192.0.2.30"}),
            json!({"asset":"host.example"}),
        ];
        let selected = select_range(sources.clone(), "192.0.2.0/24").unwrap();
        assert_eq!(selected.len(), 2);
        assert_eq!(
            select_range(sources.clone(), "192.0.2.11–192.0.2.30")
                .unwrap()
                .len(),
            1
        );
        assert!(select_range(sources.clone(), "192.0.2.30-192.0.2.10").is_err());
        assert!(select_range(sources, "192.0.2.1/24").is_err());
    }

    #[test]
    fn imports_and_validates_a_node_oval_result() {
        let root =
            std::env::temp_dir().join(format!("auditledger-result-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("result.xml");
        std::fs::write(&path, br#"<oval_results xmlns="http://oval.mitre.org/XMLSchema/oval-results-5" xmlns:s="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5"><results><system><definitions><definition definition_id="oval:test:def:1" version="1" class="vulnerability" result="true"/></definitions><s:oval_system_characteristics><s:system_info><s:os_name>Microsoft Windows 11</s:os_name><s:primary_host_name>LAB-PC</s:primary_host_name><s:interfaces><s:interface><s:ip_address>192.0.2.25</s:ip_address></s:interface></s:interfaces></s:system_info></s:oval_system_characteristics></system></results></oval_results>"#).unwrap();
        let source = Source {
            id: "local-result".into(),
            project_id: "12345678-1234-5678-1234-567812345678".into(),
            name: "Local".into(),
            asset: "192.0.2.25".into(),
            format: "oval-results".into(),
            path: path.to_string_lossy().into_owned(),
            platform: "windows".into(),
            expected_hostname: Some("lab-pc".into()),
            definitions: None,
            collector_keys: vec![],
            collection_id: None,
        };
        let imported = fetch_oval(&source).unwrap();
        assert_eq!(imported.report["host"], "LAB-PC");
        assert_eq!(imported.report["counts"]["true"], 1);
        let wrong = Source {
            platform: "linux".into(),
            ..source
        };
        assert!(fetch_oval(&wrong).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn compressed_snapshot_requires_a_trusted_collector_before_reading() {
        let mut source = signed_source();
        source.collector_keys.clear();
        source.path = "C:\\exports\\missing.windows-snapshot.json.gz".into();
        let error = read_verified_export(&source, 1024);
        assert!(
            matches!(error, Err(AuthError::InvalidInput(message)) if message.contains("нужна подпись"))
        );
    }
}
