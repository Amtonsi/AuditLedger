use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

use chrono::{DateTime, Datelike, TimeZone as _, Timelike, Utc};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyUsagePurpose, PKCS_RSA_SHA256, PublicKeyData, SanType, SerialNumber,
    SignatureAlgorithm,
};
use rsa::{
    Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey,
    pkcs1::EncodeRsaPublicKey as _,
    pkcs8::{DecodePrivateKey as _, DecodePublicKey as _, EncodePrivateKey as _, LineEnding},
    rand_core::OsRng,
    traits::PublicKeyParts as _,
};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use x509_parser::{
    extensions::GeneralName,
    prelude::{FromDer as _, X509Certificate},
};
use zeroize::Zeroizing;

use crate::auth::AuthError;

static CERTIFICATE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct CertificateStatus {
    pub(crate) address: String,
    pub(crate) expires: String,
    pub(crate) serial: String,
}

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn lock() -> Result<MutexGuard<'static, ()>, AuthError> {
    CERTIFICATE_LOCK.lock().map_err(|_| AuthError::Unavailable)
}

pub(crate) fn expires_at(now: DateTime<Utc>, years: i32) -> DateTime<Utc> {
    let year = now
        .year()
        .checked_add(years)
        .expect("certificate year overflow");
    now.with_year(year).unwrap_or_else(|| {
        now.with_day(28)
            .and_then(|value| value.with_year(year))
            .expect("invalid certificate expiry")
    })
}

struct RsaSigningKey {
    private: RsaPrivateKey,
    public_pkcs1: Vec<u8>,
}

impl RsaSigningKey {
    fn generate(bits: usize) -> Result<Self, AuthError> {
        let private = RsaPrivateKey::new(&mut OsRng, bits).map_err(|_| AuthError::Unavailable)?;
        let public_pkcs1 = RsaPublicKey::from(&private)
            .to_pkcs1_der()
            .map_err(|_| AuthError::Unavailable)?
            .as_bytes()
            .to_vec();
        Ok(Self {
            private,
            public_pkcs1,
        })
    }

    fn from_pkcs8(pem: &str) -> Result<Self, AuthError> {
        let private = RsaPrivateKey::from_pkcs8_pem(pem)
            .map_err(|_| invalid("Закрытый ключ центра сертификации повреждён."))?;
        let public_pkcs1 = RsaPublicKey::from(&private)
            .to_pkcs1_der()
            .map_err(|_| AuthError::Unavailable)?
            .as_bytes()
            .to_vec();
        Ok(Self {
            private,
            public_pkcs1,
        })
    }

    fn private_pem(&self) -> Result<Zeroizing<String>, AuthError> {
        self.private
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|_| AuthError::Unavailable)
    }

    fn identifier(&self) -> KeyIdMethod {
        let digest = Sha256::digest(self.subject_public_key_info());
        KeyIdMethod::PreSpecified(digest[..20].to_vec())
    }
}

impl PublicKeyData for RsaSigningKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public_pkcs1
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_RSA_SHA256
    }
}

impl rcgen::SigningKey for RsaSigningKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let digest = Sha256::digest(message);
        self.private
            .sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

fn serial() -> Result<SerialNumber, AuthError> {
    let mut bytes = [0u8; 20];
    getrandom::fill(&mut bytes).map_err(|_| AuthError::Unavailable)?;
    bytes[0] &= 0x7f;
    if bytes.iter().all(|byte| *byte == 0) {
        bytes[19] = 1;
    }
    Ok(SerialNumber::from_slice(&bytes))
}

fn set_validity(
    params: &mut CertificateParams,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
) -> Result<(), AuthError> {
    let convert = |value: DateTime<Utc>| {
        rcgen::date_time_ymd(value.year(), value.month() as u8, value.day() as u8)
            .replace_hour(value.hour() as u8)
            .and_then(|result| result.replace_minute(value.minute() as u8))
            .and_then(|result| result.replace_second(value.second() as u8))
            .map_err(|_| invalid("Некорректный срок действия сертификата."))
    };
    params.not_before = convert(not_before)?;
    params.not_after = convert(not_after)?;
    params.serial_number = Some(serial()?);
    Ok(())
}

fn ca_params(key: &RsaSigningKey, now: DateTime<Utc>) -> Result<CertificateParams, AuthError> {
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "AuditLedger private CA");
    let mut params = CertificateParams::default();
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.key_identifier_method = key.identifier();
    params.use_authority_key_identifier_extension = true;
    set_validity(&mut params, now, expires_at(now, 25))?;
    Ok(params)
}

fn leaf_params(
    key: &RsaSigningKey,
    address: IpAddr,
    now: DateTime<Utc>,
) -> Result<CertificateParams, AuthError> {
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, address.to_string());
    let mut params = CertificateParams::default();
    params.distinguished_name = name;
    params.subject_alt_names = vec![SanType::IpAddress(address)];
    params.is_ca = IsCa::ExplicitNoCa;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.key_identifier_method = key.identifier();
    params.use_authority_key_identifier_extension = true;
    set_validity(&mut params, now, expires_at(now, 10))?;
    Ok(params)
}

fn read_regular(path: &Path, maximum: u64) -> Result<Vec<u8>, AuthError> {
    let metadata =
        fs::symlink_metadata(path).map_err(|_| invalid("Файл сертификата недоступен."))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > maximum {
        return Err(invalid("Некорректный файл сертификата."));
    }
    fs::read(path).map_err(|_| invalid("Не удалось прочитать файл сертификата."))
}

fn read_text(path: &Path, maximum: u64) -> Result<String, AuthError> {
    String::from_utf8(read_regular(path, maximum)?)
        .map_err(|_| invalid("Некорректный текстовый файл сертификата."))
}

fn write_new(path: &Path, data: &[u8]) -> Result<(), AuthError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| invalid("Не удалось создать файл сертификата."))?;
    file.write_all(data)
        .and_then(|_| file.sync_all())
        .map_err(|_| invalid("Не удалось сохранить файл сертификата."))
}

fn revision(root: &Path) -> Result<String, AuthError> {
    let value = read_text(&root.join("active"), 128)?.trim().to_owned();
    let valid = value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
            }
        })
        && value.as_bytes()[14] == b'4'
        && matches!(value.as_bytes()[19], b'8' | b'9' | b'a' | b'b');
    if valid {
        Ok(value)
    } else {
        Err(invalid("Некорректная активная версия сертификата."))
    }
}

fn new_revision() -> Result<String, AuthError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| AuthError::Unavailable)?;
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let hex = data_encoding::HEXLOWER.encode(&bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

pub(crate) fn certificate_files(root: &Path) -> Result<(PathBuf, PathBuf), AuthError> {
    let directory = root.join(revision(root)?);
    let certificate = directory.join("cert.pem");
    let key = directory.join("key.pem");
    let certificate_bytes = read_regular(&certificate, 64 * 1024)?;
    let address = read_text(&root.join("address"), 128)?
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| invalid("Некорректный адрес сертификата."))?;
    let key_bytes = Zeroizing::new(read_regular(&key, 16 * 1024)?);
    crate::agent_tls::server_config(&certificate_bytes, &key_bytes, address)
        .map_err(|_| invalid("Не удалось проверить TLS-конфигурацию."))?;
    Ok((certificate, key))
}

pub(crate) fn pem_der(data: &[u8]) -> Result<Vec<u8>, AuthError> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(data)
        .map_err(|_| invalid("Не удалось разобрать сертификат PEM."))?;
    Ok(pem.contents)
}

fn parse_certificate(der: &[u8]) -> Result<X509Certificate<'_>, AuthError> {
    let (remaining, certificate) =
        X509Certificate::from_der(der).map_err(|_| invalid("Сертификат повреждён."))?;
    if !remaining.is_empty() {
        return Err(invalid("Сертификат содержит лишние данные."));
    }
    Ok(certificate)
}

pub(crate) fn validate_ip_san(der: &[u8], address: IpAddr) -> Result<(), AuthError> {
    let leaf = parse_certificate(der)?;
    let san = leaf
        .subject_alternative_name()
        .map_err(|_| invalid("Сертификат не содержит IP SAN."))?
        .ok_or_else(|| invalid("Сертификат не содержит IP SAN."))?;
    let matches = san.value.general_names.iter().any(|name| match name {
        GeneralName::IPAddress(bytes) => match address {
            IpAddr::V4(address) => *bytes == address.octets(),
            IpAddr::V6(address) => *bytes == address.octets(),
        },
        _ => false,
    });
    if matches {
        Ok(())
    } else {
        Err(invalid(
            "IP SAN сертификата не соответствует адресу канала агентов.",
        ))
    }
}

fn status_from_files(root: &Path, certificate: &[u8]) -> Result<CertificateStatus, AuthError> {
    let der = pem_der(certificate)?;
    let leaf = parse_certificate(&der)?;
    let address = read_text(&root.join("address"), 128)?
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| invalid("Некорректный адрес сертификата."))?;
    validate_ip_san(&der, address)?;
    let expires = Utc
        .timestamp_opt(leaf.validity().not_after.timestamp(), 0)
        .single()
        .ok_or_else(|| invalid("Некорректный срок действия сертификата."))?;
    Ok(CertificateStatus {
        address: address.to_string(),
        expires: expires.to_rfc3339(),
        serial: leaf.serial.to_str_radix(16),
    })
}

pub(crate) fn status_at(root: &Path) -> Result<CertificateStatus, AuthError> {
    let (certificate, _) = certificate_files(root)?;
    status_from_files(root, &read_regular(&certificate, 64 * 1024)?)
}

struct CleanupDirectory {
    path: PathBuf,
    keep: bool,
}
impl CleanupDirectory {
    fn new(path: PathBuf) -> Self {
        Self { path, keep: false }
    }
    fn keep(&mut self) {
        self.keep = true;
    }
}
impl Drop for CleanupDirectory {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

struct CleanupFile(PathBuf);
impl Drop for CleanupFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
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
        let moved = unsafe {
            windows_sys::Win32::Storage::FileSystem::MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                0x1 | 0x8,
            )
        };
        if moved == 0 {
            return Err(invalid("Не удалось атомарно активировать сертификат."));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(source, destination)
            .map_err(|_| invalid("Не удалось атомарно активировать сертификат."))
    }
}

pub(crate) fn validate_leaf_key(der: &[u8], key: &[u8]) -> Result<(), AuthError> {
    let leaf = parse_certificate(der)?;
    let public = RsaPublicKey::from_public_key_der(leaf.public_key().raw)
        .map_err(|_| invalid("Сертификат содержит некорректный открытый ключ RSA."))?;
    let pem = Zeroizing::new(
        String::from_utf8(key.to_vec())
            .map_err(|_| invalid("Закрытый ключ сертификата повреждён."))?,
    );
    let private = RsaPrivateKey::from_pkcs8_pem(&pem)
        .map_err(|_| invalid("Закрытый ключ сертификата повреждён."))?;
    let digest = Sha256::digest(b"AuditLedger managed TLS identity validation");
    let signature = private
        .sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
        .map_err(|_| invalid("Закрытый ключ не может подписать TLS handshake."))?;
    public
        .verify(Pkcs1v15Sign::new::<Sha256>(), &digest, &signature)
        .map_err(|_| invalid("Закрытый ключ не соответствует сертификату."))
}

fn validate_tls(certificate: &[u8], key: &[u8], address: IpAddr) -> Result<(), AuthError> {
    crate::agent_tls::server_config(certificate, key, address)
        .map_err(|_| invalid("Не удалось проверить TLS-конфигурацию."))?;
    Ok(())
}

fn issue_leaf(
    root: &Path,
    address: IpAddr,
    ca_bytes: &[u8],
    issuer: &Issuer<'_, &RsaSigningKey>,
    ca_not_after: i64,
    now: DateTime<Utc>,
) -> Result<CertificateStatus, AuthError> {
    let expires = expires_at(now, 10);
    if now.timestamp() < 0 || expires.timestamp() > ca_not_after {
        return Err(invalid(
            "Срок действия центра сертификации составляет менее десяти лет.",
        ));
    }
    let key = RsaSigningKey::generate(2048)?;
    let params = leaf_params(&key, address, now)?;
    let certificate = params
        .signed_by(&key, issuer)
        .map_err(|_| AuthError::Unavailable)?;
    let leaf_pem = certificate.pem();
    let chain = [leaf_pem.as_bytes(), ca_bytes].concat();
    let key_pem = key.private_pem()?;
    validate_tls(&chain, key_pem.as_bytes(), address)?;

    let name = new_revision()?;
    let directory = root.join(&name);
    fs::create_dir(&directory).map_err(|_| invalid("Не удалось создать версию сертификата."))?;
    let mut cleanup = CleanupDirectory::new(directory.clone());
    write_new(&directory.join("cert.pem"), &chain)?;
    write_new(&directory.join("key.pem"), key_pem.as_bytes())?;
    let temporary = root.join(format!("{name}.next"));
    write_new(&temporary, format!("{name}\n").as_bytes())?;
    let pointer_cleanup = CleanupFile(temporary.clone());
    replace_file(&temporary, &root.join("active"))?;
    drop(pointer_cleanup);
    cleanup.keep();

    let der = pem_der(&chain)?;
    let leaf = parse_certificate(&der)?;
    Ok(CertificateStatus {
        address: address.to_string(),
        expires: expires.to_rfc3339(),
        serial: leaf.serial.to_str_radix(16),
    })
}

fn rotate_locked(root: &Path, now: DateTime<Utc>) -> Result<CertificateStatus, AuthError> {
    let address = read_text(&root.join("address"), 128)?
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| invalid("Некорректный адрес сертификата."))?;
    let ca_bytes = read_regular(&root.join("ca.pem"), 64 * 1024)?;
    let ca_der = pem_der(&ca_bytes)?;
    let ca = parse_certificate(&ca_der)?;
    let constraints = ca
        .basic_constraints()
        .map_err(|_| invalid("Центр сертификации повреждён."))?
        .ok_or_else(|| invalid("Отсутствуют ограничения центра сертификации."))?;
    if !constraints.critical
        || !constraints.value.ca
        || constraints.value.path_len_constraint != Some(0)
    {
        return Err(invalid("Некорректный внутренний центр сертификации."));
    }
    let usage = ca
        .key_usage()
        .map_err(|_| invalid("Центр сертификации повреждён."))?
        .ok_or_else(|| invalid("Центр сертификации не может подписывать сертификаты."))?;
    if !usage.critical
        || !usage.value.key_cert_sign()
        || !usage.value.crl_sign()
        || usage.value.digital_signature()
    {
        return Err(invalid("Некорректные разрешения центра сертификации."));
    }
    let public = RsaPublicKey::from_public_key_der(ca.public_key().raw)
        .map_err(|_| invalid("Некорректный открытый ключ центра сертификации."))?;
    if public.size() * 8 != 3072 {
        return Err(invalid("Центр сертификации должен использовать RSA 3072."));
    }
    if ca
        .subject()
        .iter_common_name()
        .next()
        .and_then(|name| name.as_str().ok())
        != Some("AuditLedger private CA")
    {
        return Err(invalid("Неожиданное имя внутреннего центра сертификации."));
    }
    if now.timestamp() < ca.validity().not_before.timestamp() {
        return Err(invalid("Центр сертификации ещё не действует."));
    }
    let private_pem = Zeroizing::new(read_text(&root.join("ca.key"), 16 * 1024)?);
    let ca_key = RsaSigningKey::from_pkcs8(&private_pem)?;
    if RsaPublicKey::from(&ca_key.private) != public {
        return Err(invalid(
            "Закрытый ключ не соответствует центру сертификации.",
        ));
    }
    let key_identifier = ca
        .iter_extensions()
        .find_map(|extension| match extension.parsed_extension() {
            x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(identifier) => {
                Some(identifier.0.to_vec())
            }
            _ => None,
        })
        .ok_or_else(|| invalid("У центра сертификации отсутствует идентификатор ключа."))?;
    let mut issuer_name = DistinguishedName::new();
    issuer_name.push(DnType::CommonName, "AuditLedger private CA");
    let mut issuer_params = CertificateParams::default();
    issuer_params.distinguished_name = issuer_name;
    issuer_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    issuer_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    issuer_params.key_identifier_method = KeyIdMethod::PreSpecified(key_identifier);
    let issuer = Issuer::from_params(&issuer_params, &ca_key);
    issue_leaf(
        root,
        address,
        &ca_bytes,
        &issuer,
        ca.validity().not_after.timestamp(),
        now,
    )
}

pub(crate) fn initialize_at(
    root: &Path,
    address: &str,
    now: DateTime<Utc>,
) -> Result<CertificateStatus, AuthError> {
    let address = address
        .parse::<IpAddr>()
        .map_err(|_| invalid("Укажите IP-адрес сервера, а не имя узла."))?;
    let _guard = lock()?;
    let parent = root
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|_| invalid("Не удалось создать родительский каталог сертификатов."))?;
    fs::create_dir(root)
        .map_err(|_| invalid("Каталог сертификатов уже существует или недоступен."))?;
    let mut cleanup = CleanupDirectory::new(root.to_path_buf());
    let ca_key = RsaSigningKey::generate(3072)?;
    let params = ca_params(&ca_key, now)?;
    let ca = params
        .self_signed(&ca_key)
        .map_err(|_| AuthError::Unavailable)?;
    let ca_bytes = ca.pem().into_bytes();
    write_new(&root.join("ca.key"), ca_key.private_pem()?.as_bytes())?;
    write_new(&root.join("ca.pem"), &ca_bytes)?;
    write_new(&root.join("address"), format!("{address}\n").as_bytes())?;
    let issuer = Issuer::from_params(&params, &ca_key);
    let status = issue_leaf(
        root,
        address,
        &ca_bytes,
        &issuer,
        expires_at(now, 25).timestamp(),
        now,
    )?;
    cleanup.keep();
    Ok(status)
}

pub(crate) fn rotate_at(root: &Path, now: DateTime<Utc>) -> Result<CertificateStatus, AuthError> {
    let _guard = lock()?;
    rotate_locked(root, now)
}

pub(crate) fn directory() -> Result<Option<PathBuf>, AuthError> {
    std::env::var_os("AUDIT_MANAGED_TLS_DIR")
        .map(PathBuf::from)
        .map(|path| {
            if path.is_absolute() {
                Ok(Some(path))
            } else {
                Err(invalid("Укажите абсолютный AUDIT_MANAGED_TLS_DIR."))
            }
        })
        .unwrap_or(Ok(None))
}

pub(crate) fn status() -> Result<Option<CertificateStatus>, AuthError> {
    directory()?.map(|root| status_at(&root)).transpose()
}

pub(crate) fn initialize(root: &Path, address: &str) -> Result<CertificateStatus, AuthError> {
    if !root.is_absolute() {
        return Err(invalid(
            "Каталог управляемых сертификатов должен быть абсолютным.",
        ));
    }
    initialize_at(root, address, Utc::now())
}

pub(crate) fn renew() -> Result<CertificateStatus, AuthError> {
    let root = directory()?.ok_or(AuthError::Conflict("Сервер использует внешний сертификат."))?;
    rotate_at(&root, Utc::now())
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        net::IpAddr,
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    };

    use chrono::{DateTime, TimeZone, Utc};
    use rcgen::{CertificateParams, DistinguishedName, DnType};
    use rsa::{RsaPublicKey, pkcs8::DecodePublicKey as _, traits::PublicKeyParts as _};
    use x509_parser::{
        extensions::GeneralName,
        prelude::{FromDer as _, X509Certificate},
    };

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        root: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let root = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target/test-fixtures")
                .join(format!(
                    "managed-certificates-{}-{}",
                    std::process::id(),
                    NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
                ));
            let _ = fs::remove_dir_all(&root);
            Self {
                root: root.join("tls"),
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some(parent) = self.root.parent() {
                let _ = fs::remove_dir_all(parent);
            }
        }
    }

    fn der(data: &[u8]) -> Vec<u8> {
        x509_parser::pem::parse_x509_pem(data).unwrap().1.contents
    }

    fn certificate(data: &[u8]) -> X509Certificate<'_> {
        X509Certificate::from_der(data).unwrap().1
    }
    fn time(value: DateTime<Utc>) -> i64 {
        value.timestamp()
    }

    #[test]
    fn managed_ca_lasts_25_years_and_leaf_10_years_with_ip_san() {
        let fixture = Fixture::new();
        let now = Utc.with_ymd_and_hms(2024, 2, 29, 12, 34, 56).unwrap();
        let status = super::initialize_at(&fixture.root, "127.0.0.1", now).unwrap();
        assert_eq!(status.address, "127.0.0.1");
        assert_eq!(status.expires, super::expires_at(now, 10).to_rfc3339());
        let ca_bytes = fs::read(fixture.root.join("ca.pem")).unwrap();
        let ca_der = der(&ca_bytes);
        let ca = certificate(&ca_der);
        assert_eq!(
            time(super::expires_at(now, 25)),
            ca.validity().not_after.timestamp()
        );
        let constraints = ca.basic_constraints().unwrap().unwrap();
        assert!(constraints.critical && constraints.value.ca);
        assert_eq!(constraints.value.path_len_constraint, Some(0));
        let key_usage = ca.key_usage().unwrap().unwrap();
        assert!(
            key_usage.critical && key_usage.value.key_cert_sign() && key_usage.value.crl_sign()
        );
        assert!(!key_usage.value.digital_signature());
        assert_eq!(
            RsaPublicKey::from_public_key_der(ca.public_key().raw)
                .unwrap()
                .size()
                * 8,
            3072
        );

        let (certificate_file, key_file) = super::certificate_files(&fixture.root).unwrap();
        let chain = fs::read(&certificate_file).unwrap();
        assert!(chain.starts_with(b"-----BEGIN CERTIFICATE-----"));
        assert!(chain.ends_with(&ca_bytes));
        let leaf_der = der(&chain);
        let leaf = certificate(&leaf_der);
        assert_eq!(
            time(super::expires_at(now, 10)),
            leaf.validity().not_after.timestamp()
        );
        assert_eq!(leaf.validity().not_before.timestamp(), now.timestamp());
        assert_eq!(leaf.serial.to_str_radix(16), status.serial);
        let constraints = leaf.basic_constraints().unwrap().unwrap();
        assert!(constraints.critical && !constraints.value.ca);
        assert!(
            leaf.extended_key_usage()
                .unwrap()
                .unwrap()
                .value
                .server_auth
        );
        let san = leaf.subject_alternative_name().unwrap().unwrap();
        assert!(
            san.value.general_names.iter().any(
                |name| matches!(name, GeneralName::IPAddress(bytes) if *bytes == [127, 0, 0, 1])
            )
        );
        assert_eq!(
            RsaPublicKey::from_public_key_der(leaf.public_key().raw)
                .unwrap()
                .size()
                * 8,
            2048
        );
        assert!(key_file.is_file());
        let managed = crate::agent_tls::ManagedCertificates::load(&fixture.root).unwrap();
        assert_eq!(managed.address, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert!(super::initialize_at(&fixture.root, "127.0.0.1", now).is_err());
    }

    #[test]
    fn managed_certificate_requires_matching_ip_san() {
        let valid = Fixture::new();
        let now = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        super::initialize_at(&valid.root, "192.168.152.1", now).unwrap();
        assert!(super::certificate_files(&valid.root).is_ok());
        assert!(super::status_at(&valid.root).is_ok());
        assert!(crate::agent_tls::ManagedCertificates::load(&valid.root).is_ok());

        let other = Fixture::new();
        super::initialize_at(&other.root, "192.168.152.10", now).unwrap();
        let revision = fs::read_to_string(valid.root.join("active")).unwrap();
        let directory = valid.root.join(revision.trim());
        let other_revision = fs::read_to_string(other.root.join("active")).unwrap();
        let other_directory = other.root.join(other_revision.trim());
        fs::copy(other_directory.join("cert.pem"), directory.join("cert.pem")).unwrap();
        fs::copy(other_directory.join("key.pem"), directory.join("key.pem")).unwrap();
        assert!(super::certificate_files(&valid.root).is_err());
        assert!(super::status_at(&valid.root).is_err());
        assert!(crate::agent_tls::ManagedCertificates::load(&valid.root).is_err());

        let key = super::RsaSigningKey::generate(2048).unwrap();
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, "192.168.152.1");
        let mut params = CertificateParams::default();
        params.distinguished_name = name;
        params.serial_number = Some(super::serial().unwrap());
        let certificate = params.self_signed(&key).unwrap();
        fs::write(directory.join("cert.pem"), certificate.pem()).unwrap();
        assert!(super::certificate_files(&valid.root).is_err());
        assert!(super::status_at(&valid.root).is_err());
        assert!(crate::agent_tls::ManagedCertificates::load(&valid.root).is_err());
    }

    #[test]
    fn rotation_is_atomic_and_never_extends_beyond_the_ca() {
        let fixture = Fixture::new();
        let now = Utc.with_ymd_and_hms(2025, 1, 2, 3, 4, 5).unwrap();
        let initial = super::initialize_at(&fixture.root, "192.168.56.10", now).unwrap();
        let active = fs::read_to_string(fixture.root.join("active")).unwrap();
        let next = super::rotate_at(
            &fixture.root,
            Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap(),
        )
        .unwrap();
        assert_ne!(initial.serial, next.serial);
        assert_ne!(
            active,
            fs::read_to_string(fixture.root.join("active")).unwrap()
        );
        assert_eq!(
            next.expires,
            Utc.with_ymd_and_hms(2036, 1, 2, 3, 4, 5)
                .unwrap()
                .to_rfc3339()
        );
        let active = fs::read_to_string(fixture.root.join("active")).unwrap();
        assert!(
            super::rotate_at(
                &fixture.root,
                Utc.with_ymd_and_hms(2041, 1, 2, 3, 4, 5).unwrap()
            )
            .is_err()
        );
        assert_eq!(
            active,
            fs::read_to_string(fixture.root.join("active")).unwrap()
        );
        assert!(super::status_at(&fixture.root).is_ok());
    }

    #[test]
    fn leap_day_is_february_28_and_invalid_addresses_are_rejected() {
        let leap = Utc.with_ymd_and_hms(2024, 2, 29, 23, 59, 58).unwrap();
        assert_eq!(
            super::expires_at(leap, 10),
            Utc.with_ymd_and_hms(2034, 2, 28, 23, 59, 58).unwrap()
        );
        let fixture = Fixture::new();
        assert!(super::initialize_at(&fixture.root, "localhost", Utc::now()).is_err());
        assert!(!fixture.root.exists());
    }
}
