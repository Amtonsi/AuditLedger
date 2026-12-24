use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::auth::AuthError;

const SOURCES: [&str; 5] = ["bdu", "bda", "cve", "oval", "software"];
const MAX_MANIFEST: usize = 32 * 1024;

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn max_bytes(kind: &str) -> Result<u64, AuthError> {
    match kind {
        "cve" => Ok(2 * 1024 * 1024 * 1024),
        "bdu" | "bda" | "oval" | "software" => Ok(128 * 1024 * 1024),
        _ => Err(invalid("Недопустимый источник или профиль зеркала.")),
    }
}

fn absolute_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Locations {
    pub(crate) directory: Option<PathBuf>,
    pub(crate) trust: Option<PathBuf>,
    pub(crate) managed: bool,
}

pub(crate) fn locations() -> Locations {
    if std::env::var_os("AUDIT_MIRROR_ROOT").is_some()
        || std::env::var_os("AUDIT_MIRROR_TRUST_DIR").is_some()
    {
        return Locations {
            directory: absolute_path("AUDIT_MIRROR_ROOT"),
            trust: absolute_path("AUDIT_MIRROR_TRUST_DIR"),
            managed: false,
        };
    }
    match absolute_path("AUDIT_UPDATE_ROOT") {
        Some(root) => Locations {
            directory: Some(root.join("mirror")),
            trust: Some(root.join("mirror-trust")),
            managed: true,
        },
        None => Locations::default(),
    }
}

fn usable_directory(path: Option<&Path>, managed: bool) -> bool {
    let Some(path) = path else {
        return false;
    };
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    metadata.is_dir()
        && (!managed
            || fs::symlink_metadata(path).is_ok_and(|metadata| !metadata.file_type().is_symlink()))
}

fn prepare_at(locations: &Locations) -> Result<(), AuthError> {
    if !locations.managed {
        return Err(invalid(
            "Для этого сервера папки зеркала настраиваются системным администратором.",
        ));
    }
    for path in [locations.directory.as_deref(), locations.trust.as_deref()] {
        let path = path.ok_or_else(|| {
            invalid("Не удалось создать папки зеркала. Проверьте права службы AuditLedger.")
        })?;
        fs::create_dir_all(path).map_err(|_| {
            invalid("Не удалось создать папки зеркала. Проверьте права службы AuditLedger.")
        })?;
        if !usable_directory(Some(path), true) {
            return Err(invalid(
                "Папки локального зеркала должны быть обычными каталогами.",
            ));
        }
    }
    Ok(())
}

pub(crate) fn prepare_folders() -> Result<(), AuthError> {
    prepare_at(&locations())
}

fn valid_profile(profile: &str) -> bool {
    !profile.is_empty()
        && profile.len() <= 63
        && profile.is_ascii()
        && profile
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && profile.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

pub(crate) fn index(
    directory: &Path,
    kind: &str,
    profile: Option<&str>,
) -> Result<PathBuf, AuthError> {
    max_bytes(kind)?;
    if profile.is_some_and(|profile| kind != "oval" || !valid_profile(profile)) {
        return Err(invalid("Недопустимый источник или профиль зеркала."));
    }
    let base = directory.join(kind);
    Ok((if let Some(profile) = profile {
        base.join(profile)
    } else {
        base
    })
    .join("latest.json"))
}

fn hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn file_sha256(path: &Path) -> Result<String, AuthError> {
    let mut file = File::open(path).map_err(|_| invalid("Не удалось открыть пакет зеркала."))?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|_| invalid("Не удалось прочитать пакет зеркала."))?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn check_file(path: &Path, manifest: &Value) -> Result<(), AuthError> {
    let expected_size = manifest
        .get("size")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("Метаданные пакета зеркала недействительны."))?;
    let expected_hash = manifest
        .get("sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Метаданные пакета зеркала недействительны."))?;
    if fs::metadata(path)
        .map_err(|_| invalid("Пакет зеркала отсутствует."))?
        .len()
        != expected_size
    {
        return Err(invalid("Размер пакета зеркала не совпадает с манифестом."));
    }
    if file_sha256(path)? != expected_hash {
        return Err(invalid("SHA-256 пакета зеркала не совпадает с манифестом."));
    }
    Ok(())
}

pub(crate) fn read_manifest(
    directory: &Path,
    kind: &str,
    profile: Option<&str>,
    trust_dir: Option<&Path>,
) -> Result<(PathBuf, Value), AuthError> {
    let locator = index(directory, kind, profile)?;
    let file = File::open(&locator).map_err(|_| invalid("Манифест зеркала отсутствует."))?;
    let mut raw = Vec::new();
    file.take(MAX_MANIFEST as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| invalid("Не удалось прочитать манифест зеркала."))?;
    if raw.len() > MAX_MANIFEST {
        return Err(invalid("Манифест зеркала слишком большой."));
    }
    let envelope = crate::catalog_records::json_document(&raw, MAX_MANIFEST)?;
    let fields = envelope
        .as_object()
        .ok_or_else(|| invalid("Некорректный манифест зеркала."))?;
    if fields.len() != 2 || !fields.contains_key("manifest") || !fields.contains_key("signature") {
        return Err(invalid("Некорректный манифест зеркала."));
    }
    let manifest = &fields["manifest"];
    let signature = crate::canonical::encode(&fields["signature"]);
    crate::package_signatures::verify(
        &crate::canonical::encode(manifest),
        Some(&signature),
        trust_dir,
        true,
    )?;
    let object = manifest
        .as_object()
        .ok_or_else(|| invalid("Метаданные пакета зеркала недействительны."))?;
    let profile_matches = match (profile, object.get("profile")) {
        (None, None) | (None, Some(Value::Null)) => true,
        (Some(expected), Some(Value::String(actual))) => expected == actual,
        _ => false,
    };
    let limit = max_bytes(kind)?;
    let size_valid = object
        .get("size")
        .and_then(Value::as_u64)
        .is_some_and(|size| size > 0 && size <= limit);
    let valid = object.get("kind").and_then(Value::as_str) == Some(kind)
        && object.get("format").and_then(Value::as_u64) == Some(1)
        && profile_matches
        && size_valid
        && object
            .get("sha256")
            .and_then(Value::as_str)
            .is_some_and(hash);
    if !valid {
        return Err(invalid("Метаданные пакета зеркала недействительны."));
    }
    let digest = object["sha256"].as_str().expect("validated digest");
    Ok((
        locator.with_file_name(format!("{digest}.bin")),
        manifest.clone(),
    ))
}

pub(crate) fn package(
    directory: &Path,
    kind: &str,
    profile: Option<&str>,
    trust_dir: Option<&Path>,
) -> Result<(PathBuf, Value), AuthError> {
    let (path, manifest) = read_manifest(directory, kind, profile, trust_dir)?;
    let size = manifest["size"].as_u64().expect("validated size");
    if !path.is_file()
        || fs::metadata(&path)
            .map_err(|_| invalid("Пакет отсутствует или его размер не совпадает с манифестом."))?
            .len()
            != size
    {
        return Err(invalid(
            "Пакет отсутствует или его размер не совпадает с манифестом.",
        ));
    }
    Ok((path, manifest))
}

pub(crate) fn consume(
    directory: &Path,
    kind: &str,
    profile: Option<&str>,
    trust_dir: Option<&Path>,
) -> Result<(PathBuf, Value), AuthError> {
    let (path, manifest) = read_manifest(directory, kind, profile, trust_dir)?;
    check_file(&path, &manifest)?;
    Ok((path, manifest))
}

fn connection_at(locations: &Locations) -> Result<(PathBuf, PathBuf), AuthError> {
    if !usable_directory(locations.directory.as_deref(), locations.managed)
        || !usable_directory(locations.trust.as_deref(), locations.managed)
    {
        return Err(invalid(
            "Папка зеркала или папка открытых ключей недоступна.",
        ));
    }
    Ok((
        locations.directory.clone().expect("usable directory"),
        locations.trust.clone().expect("usable trust"),
    ))
}

pub(crate) fn connection() -> Result<(PathBuf, PathBuf), AuthError> {
    connection_at(&locations())
}

fn status_at(locations: &Locations) -> Value {
    let mut packages = Vec::new();
    let base = |status: &str, packages: Vec<Value>| {
        json!({
            "status":status, "directory":locations.directory, "trust":locations.trust,
            "managed":locations.managed, "packages":packages,
        })
    };
    if !usable_directory(locations.directory.as_deref(), locations.managed)
        || !usable_directory(locations.trust.as_deref(), locations.managed)
    {
        return base(
            if locations.directory.is_some() || locations.trust.is_some() {
                "unavailable"
            } else {
                "unconfigured"
            },
            packages,
        );
    }
    let directory = locations.directory.as_deref().expect("usable directory");
    let trust = locations.trust.as_deref().expect("usable trust");
    let Ok(keys) = fs::read_dir(trust) else {
        return base("unavailable", packages);
    };
    let has_keys = keys.filter_map(Result::ok).any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.strip_suffix(".pem").is_some_and(hash))
            && entry.path().is_file()
    });
    if !has_keys {
        return base("no_keys", packages);
    }
    let mut candidates: Vec<(&str, Option<String>)> = Vec::new();
    for kind in SOURCES {
        if index(directory, kind, None).is_ok_and(|path| path.is_file()) {
            candidates.push((kind, None));
        }
    }
    let Ok(ovals) = fs::read_dir(directory.join("oval")) else {
        return base(
            if candidates.is_empty() {
                "empty"
            } else {
                "packages"
            },
            candidates
                .into_iter()
                .map(|(kind, profile)| {
                    let error = package(directory, kind, profile.as_deref(), Some(trust))
                        .err()
                        .map(|_| "Проверьте подпись, открытый ключ и наличие пакета.".to_owned());
                    json!({"kind":kind,"profile":profile,"error":error})
                })
                .collect(),
        );
    };
    let mut profiles = ovals
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(valid_profile)
                && path.join("latest.json").is_file()
        })
        .collect::<Vec<_>>();
    profiles.sort();
    for path in profiles {
        if let Some(profile) = path.file_name().and_then(|name| name.to_str()) {
            candidates.push(("oval", Some(profile.to_owned())));
        }
    }
    for (kind, profile) in candidates {
        let error = package(directory, kind, profile.as_deref(), Some(trust))
            .err()
            .map(|_| "Проверьте подпись, открытый ключ и наличие пакета.".to_owned());
        packages.push(json!({"kind":kind,"profile":profile,"error":error}));
    }
    base(
        if packages.is_empty() {
            "empty"
        } else {
            "packages"
        },
        packages,
    )
}

pub(crate) fn status() -> Value {
    status_at(&locations())
}

struct RemoveDirectory(PathBuf);
impl Drop for RemoveDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temporary_directory(parent: &Path) -> Result<PathBuf, AuthError> {
    for _ in 0..16 {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| AuthError::Unavailable)?;
        let suffix = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let path = parent.join(format!(".mirror-{suffix}"));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(invalid("Не удалось создать временный каталог зеркала.")),
        }
    }
    Err(invalid("Не удалось выделить временный каталог зеркала."))
}

fn replace(source: &Path, destination: &Path) -> Result<(), AuthError> {
    fs::rename(source, destination)
        .map_err(|_| invalid("Не удалось атомарно обновить пакет зеркала."))
}

pub(crate) fn publish(
    directory: &Path,
    kind: &str,
    source: &Path,
    extra: Map<String, Value>,
) -> Result<Value, AuthError> {
    let key = std::env::var_os("AUDIT_MIRROR_SIGNING_KEY").map(PathBuf::from);
    publish_with_key(directory, kind, source, extra, key.as_deref())
}

fn publish_with_key(
    directory: &Path,
    kind: &str,
    source: &Path,
    mut extra: Map<String, Value>,
    key: Option<&Path>,
) -> Result<Value, AuthError> {
    let profile = match extra.get("profile") {
        None | Some(Value::Null) => None,
        Some(Value::String(profile)) => Some(profile.as_str()),
        Some(_) => return Err(invalid("Недопустимый источник или профиль зеркала.")),
    };
    let destination = index(directory, kind, profile)?;
    let parent = destination
        .parent()
        .ok_or_else(|| invalid("Некорректный путь манифеста зеркала."))?;
    fs::create_dir_all(parent)
        .map_err(|_| invalid("Не удалось создать каталог источника зеркала."))?;
    let temporary = RemoveDirectory(temporary_directory(parent)?);
    let stage = temporary.0.join("content");
    let copied =
        fs::copy(source, &stage).map_err(|_| invalid("Не удалось скопировать пакет зеркала."))?;
    let limit = max_bytes(kind)?;
    if copied == 0
        || copied > limit
        || fs::metadata(&stage)
            .map_err(|_| invalid("Временный пакет недоступен."))?
            .len()
            != copied
    {
        return Err(invalid("Пакет зеркала выходит за пределы размера."));
    }
    let digest = file_sha256(&stage)?;
    extra.insert("format".into(), json!(1));
    extra.insert("kind".into(), json!(kind));
    extra.insert("size".into(), json!(copied));
    extra.insert("sha256".into(), json!(digest));
    let manifest = Value::Object(extra);
    check_file(&stage, &manifest)?;
    let signature = crate::package_signatures::sign(&crate::canonical::encode(&manifest), key)?
        .ok_or_else(|| invalid("Для публикации требуется AUDIT_MIRROR_SIGNING_KEY."))?;
    let signature: Value = serde_json::from_slice(&signature)
        .map_err(|_| invalid("Некорректные метаданные подписи Ed25519."))?;
    let content = destination.with_file_name(format!("{digest}.bin"));
    if check_file(&content, &manifest).is_err() {
        replace(&stage, &content)?;
    }
    let manifest_file = temporary.0.join("latest.json");
    let mut output = File::create_new(&manifest_file)
        .map_err(|_| invalid("Не удалось создать манифест зеркала."))?;
    output
        .write_all(&crate::canonical::encode(
            &json!({"manifest":manifest,"signature":signature}),
        ))
        .and_then(|()| output.sync_all())
        .map_err(|_| invalid("Не удалось записать манифест зеркала."))?;
    replace(&manifest_file, &destination)?;
    Ok(manifest)
}

pub(crate) fn refresh(directory: &Path, kind: &str) -> Result<Value, AuthError> {
    if std::env::var_os("AUDIT_MIRROR_SIGNING_KEY").is_none() {
        return Err(invalid(
            "Для публикации требуется AUDIT_MIRROR_SIGNING_KEY.",
        ));
    }
    if !matches!(kind, "bdu" | "bda" | "cve") {
        return Err(invalid(
            "Онлайн-обновление зеркала поддерживает только БДУ, БДА и CVE.",
        ));
    }
    let staging = directory.join(".downloads").join(kind);
    fs::create_dir_all(&staging)
        .map_err(|_| invalid("Не удалось создать каталог загрузки зеркала."))?;
    if kind == "cve" {
        let (path, asset) = crate::cve_baseline::download_official(&staging)?;
        let mut extra = Map::new();
        for (key, value) in [
            ("date", json!(asset.date)),
            ("asset", json!(asset.asset)),
            ("url", json!(asset.url)),
            ("size", json!(asset.size)),
            ("sha256", json!(asset.sha256)),
        ] {
            extra.insert(key.into(), value);
        }
        publish(directory, kind, &path, extra)
    } else {
        let path = staging.join(format!("{kind}.zip"));
        crate::catalog_download::download(kind, &path, 1, 1, false)?;
        publish(directory, kind, &path, Map::new())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
        sync::{
            Mutex,
            atomic::{AtomicU64, Ordering},
        },
    };

    use ed25519_dalek::pkcs8::{
        EncodePrivateKey as _, EncodePublicKey as _, spki::der::pem::LineEnding,
    };
    use serde_json::{Value, json};
    use sha2::{Digest as _, Sha256};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    static ENVIRONMENT: Mutex<()> = Mutex::new(());

    struct Fixture {
        root: PathBuf,
        mirror: PathBuf,
        trust: PathBuf,
        source: PathBuf,
        secret: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
            let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
                "../target/update-mirror-{name}-{}-{sequence}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let mirror = root.join("mirror");
            let trust = root.join("trust");
            fs::create_dir_all(&mirror).unwrap();
            fs::create_dir_all(&trust).unwrap();
            let key = ed25519_dalek::SigningKey::from_bytes(&[41u8; 32]);
            let fingerprint = format!("{:x}", Sha256::digest(key.verifying_key().as_bytes()));
            fs::write(
                trust.join(format!("{fingerprint}.pem")),
                key.verifying_key()
                    .to_public_key_pem(LineEnding::LF)
                    .unwrap(),
            )
            .unwrap();
            let secret = root.join("signing.pem");
            fs::write(
                &secret,
                key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
            )
            .unwrap();
            let source = root.join("source.zip");
            fs::write(&source, b"signed mirror fixture").unwrap();
            Self {
                root,
                mirror,
                trust,
                source,
                secret,
            }
        }

        fn publish(&self, kind: &str, extra: serde_json::Map<String, Value>) -> Value {
            super::publish_with_key(&self.mirror, kind, &self.source, extra, Some(&self.secret))
                .unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn signed_publish_consume_round_trip_and_tamper_detection() {
        let fixture = Fixture::new("round-trip");
        let expected = fixture.publish("bdu", serde_json::Map::new());
        let (path, actual) =
            super::consume(&fixture.mirror, "bdu", None, Some(&fixture.trust)).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(
            path.file_name().unwrap().to_str().unwrap(),
            format!("{}.bin", expected["sha256"].as_str().unwrap())
        );
        assert_eq!(fs::read(&path).unwrap(), b"signed mirror fixture");

        let original = fs::read(&path).unwrap();
        let mut altered = original.clone();
        altered[0] = b'X';
        fs::write(&path, altered).unwrap();
        assert!(super::package(&fixture.mirror, "bdu", None, Some(&fixture.trust)).is_ok());
        let error = super::consume(&fixture.mirror, "bdu", None, Some(&fixture.trust)).unwrap_err();
        assert!(format!("{error:?}").contains("SHA-256"));
        fixture.publish("bdu", serde_json::Map::new());
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::remove_file(&path).unwrap();
        assert!(super::package(&fixture.mirror, "bdu", None, Some(&fixture.trust)).is_err());
    }

    #[test]
    fn invalid_signature_envelope_and_metadata_are_rejected() {
        let fixture = Fixture::new("invalid-metadata");
        fixture.publish("bdu", serde_json::Map::new());
        let locator = super::index(&fixture.mirror, "bdu", None).unwrap();
        let original = fs::read(&locator).unwrap();
        let mut envelope: Value = serde_json::from_slice(&original).unwrap();
        envelope["signature"]["signature"] = Value::String(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            [0u8; 64],
        ));
        fs::write(&locator, crate::canonical::encode(&envelope)).unwrap();
        assert!(super::read_manifest(&fixture.mirror, "bdu", None, Some(&fixture.trust)).is_err());

        envelope = serde_json::from_slice(&original).unwrap();
        envelope["unexpected"] = json!(true);
        fs::write(&locator, crate::canonical::encode(&envelope)).unwrap();
        assert!(super::read_manifest(&fixture.mirror, "bdu", None, Some(&fixture.trust)).is_err());
        fs::write(&locator, vec![b' '; 32 * 1024 + 1]).unwrap();
        assert!(super::read_manifest(&fixture.mirror, "bdu", None, Some(&fixture.trust)).is_err());
    }

    #[test]
    fn source_profile_and_cve_metadata_are_validated() {
        let fixture = Fixture::new("validation");
        for (kind, profile) in [
            ("nvd-cve", None),
            ("bdu", Some("windows")),
            ("oval", Some("Windows")),
            ("oval", Some("../escape")),
        ] {
            assert!(
                super::index(&fixture.mirror, kind, profile).is_err(),
                "{kind} {profile:?}"
            );
        }
        assert!(super::index(&fixture.mirror, "oval", Some("windows-smb_part1")).is_ok());
        let mut extra = serde_json::Map::new();
        extra.insert("profile".into(), json!("windows-smb"));
        fixture.publish("oval", extra);
        assert!(
            super::consume(
                &fixture.mirror,
                "oval",
                Some("windows-smb"),
                Some(&fixture.trust)
            )
            .is_ok()
        );
        assert!(super::read_manifest(&fixture.mirror, "oval", None, Some(&fixture.trust)).is_err());
    }

    #[test]
    fn managed_preparation_and_status_transitions() {
        let _guard = ENVIRONMENT.lock().unwrap();
        let fixture = Fixture::new("status");
        let state = fixture.root.join("state");
        let locations = super::Locations {
            directory: Some(state.join("mirror")),
            trust: Some(state.join("mirror-trust")),
            managed: true,
        };
        assert_eq!(super::status_at(&locations)["status"], "unavailable");
        assert_eq!(
            super::status_at(&super::Locations::default())["status"],
            "unconfigured"
        );
        super::prepare_at(&locations).unwrap();
        super::prepare_at(&locations).unwrap();
        assert_eq!(super::status_at(&locations)["status"], "no_keys");
        let trust = locations.trust.clone().unwrap();
        fs::copy(
            fixture.trust.join(
                fs::read_dir(&fixture.trust)
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .file_name(),
            ),
            trust.join(
                fs::read_dir(&fixture.trust)
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .file_name(),
            ),
        )
        .unwrap();
        assert_eq!(super::status_at(&locations)["status"], "empty");
        assert_eq!(
            super::status_at(&super::Locations {
                directory: locations.directory.clone(),
                trust: None,
                managed: false
            })["status"],
            "unavailable"
        );

        let external = super::Locations {
            directory: Some(fixture.mirror.clone()),
            trust: Some(fixture.trust.clone()),
            managed: false,
        };
        assert!(super::prepare_at(&external).is_err());
    }

    #[test]
    fn locations_honour_explicit_and_managed_environment() {
        let _guard = ENVIRONMENT.lock().unwrap();
        let fixture = Fixture::new("locations");
        let saved: Vec<_> = [
            "AUDIT_MIRROR_ROOT",
            "AUDIT_MIRROR_TRUST_DIR",
            "AUDIT_UPDATE_ROOT",
        ]
        .into_iter()
        .map(|name| (name, std::env::var_os(name)))
        .collect();
        unsafe {
            std::env::set_var("AUDIT_UPDATE_ROOT", &fixture.root);
            std::env::remove_var("AUDIT_MIRROR_ROOT");
            std::env::remove_var("AUDIT_MIRROR_TRUST_DIR");
        }
        let managed = super::locations();
        assert!(managed.managed);
        assert_eq!(managed.directory.unwrap(), fixture.root.join("mirror"));
        unsafe {
            std::env::set_var("AUDIT_MIRROR_ROOT", &fixture.mirror);
        }
        let explicit = super::locations();
        assert!(!explicit.managed);
        assert_eq!(explicit.directory.unwrap(), fixture.mirror);
        assert_eq!(explicit.trust, None);
        for (name, value) in saved {
            unsafe {
                if let Some(value) = value {
                    std::env::set_var(name, value);
                } else {
                    std::env::remove_var(name);
                }
            }
        }
    }

    #[test]
    fn missing_signing_key_does_not_replace_existing_package() {
        let fixture = Fixture::new("missing-key");
        let expected = fixture.publish("bdu", serde_json::Map::new());
        let locator = super::index(&fixture.mirror, "bdu", None).unwrap();
        let before = fs::read(&locator).unwrap();
        assert!(
            super::publish_with_key(
                &fixture.mirror,
                "bdu",
                &fixture.source,
                serde_json::Map::new(),
                None
            )
            .is_err()
        );
        assert_eq!(fs::read(&locator).unwrap(), before);
        assert_eq!(
            super::consume(&fixture.mirror, "bdu", None, Some(&fixture.trust))
                .unwrap()
                .1,
            expected
        );
    }

    #[test]
    fn publish_reads_signing_key_from_environment() {
        let _guard = ENVIRONMENT.lock().unwrap();
        let fixture = Fixture::new("environment-key");
        let saved = std::env::var_os("AUDIT_MIRROR_SIGNING_KEY");
        unsafe {
            std::env::set_var("AUDIT_MIRROR_SIGNING_KEY", &fixture.secret);
        }
        let result = super::publish(
            &fixture.mirror,
            "bdu",
            &fixture.source,
            serde_json::Map::new(),
        );
        unsafe {
            if let Some(value) = saved {
                std::env::set_var("AUDIT_MIRROR_SIGNING_KEY", value);
            } else {
                std::env::remove_var("AUDIT_MIRROR_SIGNING_KEY");
            }
        }
        result.unwrap();
        assert!(super::consume(&fixture.mirror, "bdu", None, Some(&fixture.trust)).is_ok());
    }

    #[test]
    fn public_sources_have_expected_limits() {
        assert_eq!(super::max_bytes("cve").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(super::max_bytes("bdu").unwrap(), 128 * 1024 * 1024);
        assert!(super::max_bytes("nvd-cve").is_err());
        assert!(Path::new("latest.json").is_relative());
    }
}
