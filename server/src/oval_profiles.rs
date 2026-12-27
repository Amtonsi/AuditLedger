use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{
    Signature, Signer as _, SigningKey, VerifyingKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

use crate::{auth::AuthError, canonical, oval};

const MANIFEST: &str = "oval.json";
const DEFINITIONS: &str = "definitions.xml";
const SIGNATURE: &str = "signature.json";

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}
fn sha256(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
pub(crate) fn profile_name(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}
fn hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn preset(profile: &str) -> Option<&'static str> {
    Some(match profile {
        "ubuntu-jammy" => {
            "https://security-metadata.canonical.com/oval/com.ubuntu.jammy.usn.oval.xml.bz2"
        }
        "ubuntu-noble" => {
            "https://security-metadata.canonical.com/oval/com.ubuntu.noble.usn.oval.xml.bz2"
        }
        "debian-bookworm" => {
            "https://www.debian.org/security/oval/oval-definitions-bookworm.xml.bz2"
        }
        "debian-trixie" => "https://www.debian.org/security/oval/oval-definitions-trixie.xml.bz2",
        "rhel-8" => "https://security.access.redhat.com/data/oval/v2/RHEL8/rhel-8.oval.xml.bz2",
        "rhel-9" => "https://security.access.redhat.com/data/oval/v2/RHEL9/rhel-9.oval.xml.bz2",
        "sles-15" => {
            "https://ftp.suse.com/pub/projects/security/oval/suse.linux.enterprise.15-patch.xml.bz2"
        }
        _ => return None,
    })
}

pub(crate) fn fetch(profile: &str, output: &Path) -> Result<Value, AuthError> {
    let url = preset(profile).ok_or_else(|| invalid("Неизвестный официальный профиль OVAL."))?;
    let client = crate::source_http::HttpClient::for_source(
        "oval_profiles",
        std::time::Duration::from_secs(75),
    )?;
    let raw = crate::source_http::retrieve(&client, url, &[], oval::MAX_DEFINITIONS_FILE as u64)?;
    pack(profile, "linux", &raw, output, url)
}

pub(crate) fn definitions(raw: &[u8]) -> Result<(BTreeMap<String, u64>, Value), AuthError> {
    let root = oval::document(
        raw,
        oval::MAX_DEFINITIONS_FILE,
        "Ожидается OVAL Definitions до 160 МиБ без внешних включений.",
    )?;
    if !root.is(oval::DEFINITIONS_NS, "oval_definitions") {
        return Err(invalid(
            "Ожидается OVAL Definitions до 160 МиБ без внешних включений.",
        ));
    }
    let mut counts = BTreeMap::new();
    let mut total = 0usize;
    if let Some(definitions) = root.child(oval::DEFINITIONS_NS, "definitions") {
        for definition in definitions.children(oval::DEFINITIONS_NS, "definition") {
            let class = definition
                .attributes
                .get("class")
                .map_or("unknown", String::as_str);
            *counts.entry(class.to_owned()).or_insert(0) += 1;
            total += 1;
        }
    }
    if !(1..=oval::MAX_DEFINITIONS).contains(&total) {
        return Err(invalid(
            "Число определений OVAL выходит за пределы поддерживаемого диапазона.",
        ));
    }
    let stamp = root
        .path(&[
            (oval::DEFINITIONS_NS, "generator"),
            (oval::COMMON_NS, "timestamp"),
        ])
        .map(|node| json!(node.text))
        .unwrap_or(Value::Null);
    Ok((counts, stamp))
}

pub(crate) fn unpack(raw: &[u8]) -> Result<Vec<u8>, AuthError> {
    let limit = oval::MAX_DEFINITIONS_FILE as u64 + 1;
    let mut output = Vec::new();
    if raw.starts_with(b"BZh") {
        bzip2::read::BzDecoder::new(raw)
            .take(limit)
            .read_to_end(&mut output)
            .map_err(|_| invalid("Не удалось распаковать определения OVAL."))?;
    } else if raw.starts_with(b"\x1f\x8b") {
        flate2::read::GzDecoder::new(raw)
            .take(limit)
            .read_to_end(&mut output)
            .map_err(|_| invalid("Не удалось распаковать определения OVAL."))?;
    } else {
        return Ok(raw.to_vec());
    }
    if output.len() > oval::MAX_DEFINITIONS_FILE {
        return Err(invalid(
            "Распакованные определения OVAL превышают допустимый размер.",
        ));
    }
    Ok(output)
}

fn temporary(parent: &Path) -> Result<PathBuf, AuthError> {
    let mut random = [0u8; 12];
    getrandom::fill(&mut random).map_err(|_| AuthError::Unavailable)?;
    let path = parent.join(format!(".oval-{}", data_encoding::HEXLOWER.encode(&random)));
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureMetadata {
    algorithm: String,
    signer_sha256: String,
    signature: String,
}

fn signed_manifest(manifest: &[u8], secret: &Path) -> Result<Vec<u8>, AuthError> {
    let pem = fs::read_to_string(secret)
        .map_err(|_| invalid("Не удалось загрузить ключ подписи OVAL."))?;
    let key = SigningKey::from_pkcs8_pem(&pem)
        .map_err(|_| invalid("Подпись OVAL требует закрытый ключ Ed25519 PKCS#8."))?;
    let signature = key.sign(manifest);
    Ok(canonical::encode(
        &json!({"algorithm":"Ed25519", "signer_sha256":sha256(key.verifying_key().as_bytes()),
        "signature":STANDARD.encode(signature.to_bytes())}),
    ))
}

pub(crate) fn pack(
    profile: &str,
    platform: &str,
    input: &[u8],
    output: &Path,
    origin: &str,
) -> Result<Value, AuthError> {
    if !profile_name(profile) || !matches!(platform, "windows" | "linux") {
        return Err(invalid(
            "Недопустимый идентификатор профиля OVAL или платформа.",
        ));
    }
    let raw = unpack(input)?;
    let (counts, stamp) = definitions(&raw)?;
    let records = counts.values().sum::<u64>();
    let manifest = canonical::encode(
        &json!({"format":1, "profile":profile, "platform":platform, "sha256":sha256(&raw),
        "origin":origin, "records":records, "rules_timestamp":stamp}),
    );
    let secret = std::env::var_os("AUDIT_OVAL_SIGNING_KEY")
        .map(PathBuf::from)
        .ok_or_else(|| invalid("Для подготовки профиля требуется AUDIT_OVAL_SIGNING_KEY."))?;
    let signature = signed_manifest(&manifest, &secret)?;
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stage_dir = RemoveDirectory(temporary(parent)?);
    let stage = stage_dir.0.join("profile.zip");
    let file = fs::File::create(&stage).map_err(|_| AuthError::Unavailable)?;
    let mut archive = ZipWriter::new(file);
    for (name, data) in [
        (MANIFEST, manifest.as_slice()),
        (DEFINITIONS, raw.as_slice()),
        (SIGNATURE, signature.as_slice()),
    ] {
        archive
            .start_file(
                name,
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
            )
            .map_err(|_| AuthError::Unavailable)?;
        archive
            .write_all(data)
            .map_err(|_| AuthError::Unavailable)?;
    }
    archive
        .finish()
        .map_err(|_| AuthError::Unavailable)?
        .sync_all()
        .map_err(|_| AuthError::Unavailable)?;
    replace(&stage, output)?;
    serde_json::from_slice(&manifest).map_err(|_| AuthError::Unavailable)
}

fn read_member<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    limit: usize,
) -> Result<Vec<u8>, AuthError> {
    let entry = archive
        .by_index(index)
        .map_err(|_| invalid("Архив профиля OVAL повреждён."))?;
    if entry.size() as usize > limit {
        return Err(invalid("Файл профиля OVAL превышает допустимый размер."));
    }
    let mut data = Vec::new();
    entry
        .take(limit as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| invalid("Архив профиля OVAL повреждён."))?;
    if data.len() > limit {
        return Err(invalid("Файл профиля OVAL превышает допустимый размер."));
    }
    Ok(data)
}

fn verify_signature(manifest: &[u8], metadata: &[u8]) -> Result<String, AuthError> {
    let info: SignatureMetadata = serde_json::from_slice(metadata)
        .map_err(|_| invalid("Некорректные метаданные подписи Ed25519."))?;
    if info.algorithm != "Ed25519" || !hash(&info.signer_sha256) {
        return Err(invalid("Некорректные метаданные подписи Ed25519."));
    }
    let signature = STANDARD
        .decode(&info.signature)
        .map_err(|_| invalid("Подпись профиля OVAL не прошла проверку."))?;
    if signature.len() != 64 || STANDARD.encode(&signature) != info.signature {
        return Err(invalid("Подпись профиля OVAL не прошла проверку."));
    }
    let mut bytes = [0u8; 64];
    bytes.copy_from_slice(&signature);
    let trust = std::env::var_os("AUDIT_OVAL_TRUST_DIR")
        .map(PathBuf::from)
        .ok_or_else(|| invalid("Для подписанного профиля OVAL не настроен каталог доверия."))?;
    let pem = fs::read_to_string(trust.join(format!("{}.pem", info.signer_sha256)))
        .map_err(|_| invalid("Ключ подписи профиля OVAL не найден в каталоге доверия."))?;
    let key = VerifyingKey::from_public_key_pem(&pem)
        .map_err(|_| invalid("Ключ профиля OVAL не является открытым ключом Ed25519."))?;
    if sha256(key.as_bytes()) != info.signer_sha256 {
        return Err(invalid(
            "Отпечаток ключа OVAL не соответствует настройкам доверия.",
        ));
    }
    key.verify_strict(manifest, &Signature::from_bytes(&bytes))
        .map_err(|_| invalid("Подпись профиля OVAL не прошла проверку."))?;
    Ok(info.signer_sha256)
}

pub(crate) fn verified(path: &Path) -> Result<(Value, Vec<u8>, String), AuthError> {
    let file = fs::File::open(path).map_err(|_| AuthError::Unavailable)?;
    let mut archive =
        ZipArchive::new(file).map_err(|_| invalid("Архив профиля OVAL повреждён."))?;
    if archive.len() != 3 {
        return Err(invalid(
            "Пакет профиля OVAL должен содержать XML, манифест и подпись.",
        ));
    }
    let mut members = BTreeMap::new();
    let mut total = 0u64;
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|_| invalid("Архив профиля OVAL повреждён."))?;
        let name = entry.name();
        if !matches!(name, MANIFEST | DEFINITIONS | SIGNATURE)
            || entry.is_dir()
            || entry.encrypted()
            || entry
                .unix_mode()
                .is_some_and(|mode| mode & 0o170000 != 0 && mode & 0o170000 != 0o100000)
        {
            return Err(invalid(
                "Небезопасный или повторяющийся файл в архиве профиля OVAL.",
            ));
        }
        let folded = name.to_lowercase();
        if !members.insert(folded, index).is_none() {
            return Err(invalid(
                "Небезопасный или повторяющийся файл в архиве профиля OVAL.",
            ));
        }
        total = total
            .checked_add(entry.size())
            .ok_or_else(|| invalid("Превышен лимит распаковки OVAL."))?;
        if total > (oval::MAX_DEFINITIONS_FILE + 16 * 1024) as u64 {
            return Err(invalid("Превышен лимит распаковки OVAL."));
        }
        if matches!(name, MANIFEST | SIGNATURE) && entry.size() > 8192 {
            return Err(invalid("Манифест или подпись OVAL превышает 8192 байта."));
        }
    }
    if members.len() != 3 {
        return Err(invalid(
            "Пакет профиля OVAL должен содержать XML, манифест и подпись.",
        ));
    }
    let manifest = read_member(&mut archive, members[MANIFEST], 8192)?;
    let signature = read_member(&mut archive, members[SIGNATURE], 8192)?;
    let signer = verify_signature(&manifest, &signature)?;
    let info: Value = serde_json::from_slice(&manifest)
        .map_err(|_| invalid("Некорректные метаданные профиля OVAL."))?;
    if info.get("format") != Some(&json!(1))
        || !info
            .get("profile")
            .and_then(Value::as_str)
            .is_some_and(profile_name)
        || !info
            .get("platform")
            .and_then(Value::as_str)
            .is_some_and(|platform| matches!(platform, "windows" | "linux"))
        || !info.get("sha256").and_then(Value::as_str).is_some_and(hash)
    {
        return Err(invalid("Некорректные метаданные профиля OVAL."));
    }
    let raw = read_member(
        &mut archive,
        members[DEFINITIONS],
        oval::MAX_DEFINITIONS_FILE,
    )?;
    if info["sha256"].as_str() != Some(sha256(&raw).as_str()) {
        return Err(invalid(
            "XML профиля OVAL не соответствует подписанному манифесту.",
        ));
    }
    Ok((info, raw, signer))
}

pub(crate) fn install(path: &Path, root: &Path) -> Result<Value, AuthError> {
    let (info, data, _) = verified(path)?;
    let (counts, _) = definitions(&data)?;
    let profile = info["profile"]
        .as_str()
        .ok_or_else(|| invalid("Некорректный профиль OVAL."))?;
    let digest = info["sha256"]
        .as_str()
        .ok_or_else(|| invalid("Некорректный профиль OVAL."))?;
    let base = root.join("oval-profiles").join(profile);
    fs::create_dir_all(&base).map_err(|_| AuthError::Unavailable)?;
    let destination = base.join(format!("{digest}.zip"));
    let stage_dir = RemoveDirectory(temporary(&base)?);
    let stage = stage_dir.0.join("profile.zip");
    fs::copy(path, &stage).map_err(|_| AuthError::Unavailable)?;
    let (current, _, _) = verified(&stage)?;
    if current != info {
        return Err(invalid("Профиль OVAL изменился при копировании."));
    }
    if destination.exists() {
        let (installed, _, _) = verified(&destination)?;
        if installed != info {
            return Err(invalid(
                "Такая редакция OVAL уже размещена с другими метаданными.",
            ));
        }
    } else {
        fs::hard_link(&stage, &destination)
            .or_else(|_| fs::copy(&stage, &destination).map(|_| ()))
            .map_err(|_| AuthError::Unavailable)?;
    }
    let mut metadata = info.clone();
    metadata["records"] = json!(counts.values().sum::<u64>());
    let edition = stage_dir.0.join("edition.json");
    fs::write(&edition, canonical::encode(&metadata)).map_err(|_| AuthError::Unavailable)?;
    replace(&edition, &destination.with_extension("json"))?;
    Ok(metadata)
}

pub(crate) fn installed(root: &Path) -> Vec<Value> {
    let mut editions = Vec::new();
    let Ok(profiles) = fs::read_dir(root.join("oval-profiles")) else {
        return editions;
    };
    let mut paths = profiles
        .filter_map(Result::ok)
        .filter_map(|profile| {
            let path = profile.path();
            let entries = fs::read_dir(path).ok()?;
            Some(
                entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.path())
                    .filter(|path| {
                        path.extension()
                            .is_some_and(|extension| extension == "json")
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .flatten()
        .collect::<Vec<_>>();
    paths.sort();
    for path in paths {
        if !path.with_extension("zip").is_file() {
            continue;
        }
        let Ok(data) = fs::read(&path) else {
            continue;
        };
        if data.len() > 8192 {
            continue;
        }
        if let Ok(info) = serde_json::from_slice(&data) {
            editions.push(info);
        }
    }
    editions
}

pub(crate) fn resolve(
    root: &Path,
    profile: &str,
    digest: &str,
    platform: &str,
) -> Result<(Vec<u8>, Value), AuthError> {
    if !profile_name(profile) || !hash(digest) {
        return Err(invalid("Недопустимая редакция профиля OVAL."));
    }
    if platform == "windows"
        && profile
            .strip_prefix("fstec-windows-part")
            .is_some_and(|number| {
                !number.is_empty()
                    && !number.starts_with('0')
                    && number.bytes().all(|byte| byte.is_ascii_digit())
            })
    {
        return crate::oval_fstec::resolve(root, profile, digest);
    }
    let path = root
        .join("oval-profiles")
        .join(profile)
        .join(format!("{digest}.zip"));
    let (info, rules, signer) = verified(&path)?;
    if info["profile"] != profile || info["sha256"] != digest || info["platform"] != platform {
        return Err(invalid(
            "Редакция или платформа правил OVAL не соответствует источнику.",
        ));
    }
    Ok((
        rules,
        json!({"algorithm":"Ed25519", "sha256":signer, "profile":profile}),
    ))
}

#[cfg(test)]
mod tests {
    use std::{fs, io::Write, path::PathBuf};

    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ed25519_dalek::{
        SigningKey,
        pkcs8::{EncodePrivateKey, EncodePublicKey},
    };
    use flate2::{Compression, write::GzEncoder};
    use sha2::{Digest, Sha256};

    fn temporary(name: &str) -> PathBuf {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!(
            "auditledger-profile-{name}-{}",
            data_encoding::HEXLOWER.encode(&random)
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    fn pem(tag: &str, der: &[u8]) -> String {
        let encoded = STANDARD.encode(der);
        let lines = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        format!("-----BEGIN {tag}-----\n{lines}\n-----END {tag}-----\n")
    }

    fn xml() -> &'static [u8] {
        br#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5"><generator><c:timestamp>2026-01-01T00:00:00Z</c:timestamp></generator><definitions><definition id="oval:test:def:1" version="1" class="vulnerability"/><definition id="oval:test:def:2" version="1" class="compliance"/></definitions><objects/><tests/><states/></oval_definitions>"#
    }

    #[test]
    fn unpack_is_bounded_and_accepts_gzip_and_bzip2() {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(xml()).unwrap();
        assert_eq!(super::unpack(&gzip.finish().unwrap()).unwrap(), xml());
        let mut bzip = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
        bzip.write_all(xml()).unwrap();
        assert_eq!(super::unpack(&bzip.finish().unwrap()).unwrap(), xml());
        assert!(super::unpack(b"BZh broken").is_err());
    }

    #[test]
    fn signed_profile_is_pinned_installed_and_tampering_is_rejected() {
        let _guard = crate::test_env::ENVIRONMENT.lock().unwrap();
        let root = temporary("signed");
        let trust = root.join("trust");
        fs::create_dir(&trust).unwrap();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let secret = root.join("private.pem");
        fs::write(
            &secret,
            pem("PRIVATE KEY", key.to_pkcs8_der().unwrap().as_bytes()),
        )
        .unwrap();
        let fingerprint = format!("{:x}", Sha256::digest(key.verifying_key().as_bytes()));
        fs::write(
            trust.join(format!("{fingerprint}.pem")),
            pem(
                "PUBLIC KEY",
                key.verifying_key().to_public_key_der().unwrap().as_bytes(),
            ),
        )
        .unwrap();
        unsafe {
            std::env::set_var("AUDIT_OVAL_SIGNING_KEY", &secret);
            std::env::set_var("AUDIT_OVAL_TRUST_DIR", &trust);
        }
        let bundle = root.join("oval.zip");
        let info = super::pack("windows-smb", "windows", xml(), &bundle, "local").unwrap();
        assert_eq!(info["records"], 2);
        let installed_info = super::install(&bundle, &root).unwrap();
        assert_eq!(installed_info["sha256"], info["sha256"]);
        assert_eq!(super::installed(&root).len(), 1);
        let (data, evidence) = super::resolve(
            &root,
            "windows-smb",
            info["sha256"].as_str().unwrap(),
            "windows",
        )
        .unwrap();
        assert_eq!(data, xml());
        assert_eq!(evidence["sha256"], fingerprint);
        let configured =
            serde_json::json!({"profile":"windows-smb", "sha256":info["sha256"].as_str().unwrap()});
        let (configured_data, configured_evidence) =
            crate::node_sources::read_definitions_at(&configured, &root, 1024, Some("windows"))
                .unwrap();
        assert_eq!(configured_data, xml());
        assert_eq!(configured_evidence.unwrap()["profile"], "windows-smb");
        assert!(
            crate::node_sources::read_definitions_at(&configured, &root, 1024, Some("linux"))
                .is_err()
        );
        assert!(crate::node_sources::read_definitions_at(&configured, &root, 1024, None).is_err());
        let changed_digest = serde_json::json!({"profile":"windows-smb", "sha256":"0".repeat(64)});
        assert!(
            crate::node_sources::read_definitions_at(&changed_digest, &root, 1024, Some("windows"))
                .is_err()
        );
        assert!(
            super::resolve(
                &root,
                "windows-smb",
                info["sha256"].as_str().unwrap(),
                "linux"
            )
            .is_err()
        );
        let installed = root
            .join("oval-profiles/windows-smb")
            .join(format!("{}.zip", info["sha256"].as_str().unwrap()));
        let changed = fs::read(&installed).unwrap();
        fs::write(&installed, changed).unwrap();
        assert!(
            super::resolve(
                &root,
                "windows-smb",
                info["sha256"].as_str().unwrap(),
                "windows"
            )
            .is_ok()
        );
        let source = zip::ZipArchive::new(fs::File::open(&installed).unwrap()).unwrap();
        let mut target = zip::ZipWriter::new(fs::File::create(root.join("tampered.zip")).unwrap());
        for index in 0..source.len() {
            let mut source = zip::ZipArchive::new(fs::File::open(&installed).unwrap()).unwrap();
            let mut entry = source.by_index(index).unwrap();
            let name = entry.name().to_owned();
            let mut data = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut data).unwrap();
            if name == "definitions.xml" {
                data[0] = b' ';
            }
            target
                .start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            target.write_all(&data).unwrap();
        }
        drop(source);
        target.finish().unwrap();
        fs::rename(root.join("tampered.zip"), &installed).unwrap();
        assert!(
            super::resolve(
                &root,
                "windows-smb",
                info["sha256"].as_str().unwrap(),
                "windows"
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(root);
    }
}
