use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{Read as _, Write as _},
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ed25519_dalek::{
    SigningKey,
    pkcs8::{EncodePrivateKey as _, EncodePublicKey as _},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize as _, Zeroizing};

use crate::auth::AuthError;

const MAX_SETTINGS: u64 = 64 * 1024;

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}
fn unavailable() -> AuthError {
    AuthError::Unavailable
}
fn details(error: AuthError) -> String {
    crate::web_auth::error_details(&error).1.into_owned()
}

fn random_token(bytes: usize) -> Result<Zeroizing<String>, AuthError> {
    let mut random = Zeroizing::new(vec![0u8; bytes]);
    getrandom::fill(random.as_mut_slice()).map_err(|_| unavailable())?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(random.as_slice())))
}

fn read_settings(path: &Path) -> Result<Value, AuthError> {
    let metadata =
        fs::symlink_metadata(path).map_err(|_| invalid("Файл настроек установки недоступен."))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > MAX_SETTINGS {
        return Err(invalid("Некорректный файл настроек установки."));
    }
    let file =
        fs::File::open(path).map_err(|_| invalid("Не удалось открыть настройки установки."))?;
    let mut data = Vec::new();
    file.take(MAX_SETTINGS + 1)
        .read_to_end(&mut data)
        .map_err(|_| unavailable())?;
    serde_json::from_slice(&data).map_err(|_| invalid("Повреждены настройки установки."))
}

fn write_new(path: &Path, data: &[u8]) -> Result<(), AuthError> {
    crate::keys::write_new_secret(path, data).map_err(|_| {
        invalid(format!(
            "Не удалось создать файл установки: {}",
            path.display()
        ))
    })
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<(), AuthError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| {
            invalid(format!(
                "Файл установки уже существует или недоступен: {}",
                path.display()
            ))
        })?;
    serde_json::to_writer_pretty(&mut file, value).map_err(|_| unavailable())?;
    file.write_all(b"\n")
        .and_then(|()| file.sync_all())
        .map_err(|_| unavailable())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    db_port: u16,
    web_port: u16,
    owner_password: String,
    runtime_password: String,
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.owner_password.zeroize();
        self.runtime_password.zeroize();
    }
}

fn connection(owner: &Owner, user: &str, database: &str) -> Zeroizing<String> {
    let password = if user == "audit_owner" {
        &owner.owner_password
    } else {
        &owner.runtime_password
    };
    Zeroizing::new(format!(
        "host=127.0.0.1 port={} dbname={database} user={user} password={password} connect_timeout=4",
        owner.db_port
    ))
}

fn age_recipient(install: &Path, data: &Path, label: &str) -> Result<PathBuf, AuthError> {
    let keygen = install.join("age").join("age-keygen.exe");
    let identity = data.join("admin").join(format!("{label}.agekey"));
    let output = Command::new(&keygen)
        .arg("-o")
        .arg(&identity)
        .output()
        .map_err(|_| invalid("Не удалось запустить нативный генератор ключей age."))?;
    if !output.status.success() {
        return Err(invalid("Не удалось создать ключ шифрования age."));
    }
    let output = Command::new(&keygen)
        .arg("-y")
        .arg(&identity)
        .output()
        .map_err(|_| invalid("Не удалось получить открытый ключ age."))?;
    if !output.status.success()
        || output.stdout.len() > 16 * 1024
        || !output.stdout.starts_with(b"age1")
        || !output.stdout.is_ascii()
    {
        return Err(invalid("Генератор age вернул некорректный открытый ключ."));
    }
    let recipient = String::from_utf8(output.stdout).map_err(|_| unavailable())?;
    if !recipient
        .trim_end_matches(['\r', '\n'])
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(invalid("Генератор age вернул некорректный открытый ключ."));
    }
    let path = data.join("app").join(format!("{label}.recipients"));
    write_new(&path, recipient.as_bytes())?;
    Ok(path)
}

fn signing_key(data: &Path) -> Result<(), AuthError> {
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(secret.as_mut()).map_err(|_| unavailable())?;
    let key = SigningKey::from_bytes(&secret);
    let private = key.to_pkcs8_der().map_err(|_| unavailable())?;
    let private = Zeroizing::new(pem("PRIVATE KEY", private.as_bytes()));
    write_new(&data.join("admin/oval-signing.pem"), private.as_bytes())?;
    let fingerprint = format!("{:x}", Sha256::digest(key.verifying_key().as_bytes()));
    let trust = data.join("app/oval-trust");
    fs::create_dir(&trust).map_err(|_| unavailable())?;
    let public = key
        .verifying_key()
        .to_public_key_der()
        .map_err(|_| unavailable())?;
    write_new(
        &trust.join(format!("{fingerprint}.pem")),
        pem("PUBLIC KEY", public.as_bytes()).as_bytes(),
    )
}

fn pem(label: &str, der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let lines = encoded
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect::<Vec<_>>()
        .join("\n");
    format!("-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n")
}

fn agent_address() -> Result<IpAddr, AuthError> {
    let value = std::env::var("AUDIT_INSTALL_AGENT_ADDRESS").unwrap_or_else(|_| "127.0.0.1".into());
    let address = value
        .parse::<IpAddr>()
        .map_err(|_| invalid("Укажите частный IPv4-адрес для канала агентов."))?;
    match address {
        IpAddr::V4(ip)
            if !ip.is_unspecified()
                && (ip.is_private() || ip.is_loopback() || ip.is_link_local()) =>
        {
            Ok(address)
        }
        _ => Err(invalid("Укажите частный IPv4-адрес для канала агентов.")),
    }
}

fn agent_fallback(web_port: u16) -> Result<u16, AuthError> {
    let value =
        std::env::var("AUDIT_INSTALL_AGENT_FALLBACK_PORT").unwrap_or_else(|_| "8443".into());
    if !(1..=5).contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid("Порт агента должен быть числом от 0 до 65535."));
    }
    let port = value
        .parse::<u16>()
        .map_err(|_| invalid("Порт агента выходит за допустимый диапазон."))?;
    if port == 443 || port == web_port {
        return Err(invalid(
            "Резервный порт агента должен отличаться от HTTPS и веб-порта.",
        ));
    }
    Ok(port)
}

pub(crate) fn prepare(
    data: &Path,
    db_port: u16,
    web_port: u16,
    online: bool,
) -> Result<(), AuthError> {
    if !data.is_absolute() || db_port == 0 || web_port == 0 || db_port == web_port {
        return Err(invalid(
            "Проверьте абсолютный каталог данных и свободные порты установки.",
        ));
    }
    let address = agent_address()?;
    let fallback = agent_fallback(web_port)?;
    let install = std::env::current_exe()
        .map_err(|_| unavailable())?
        .parent()
        .ok_or_else(unavailable)?
        .to_path_buf();
    for branch in ["admin", "database", "app"] {
        fs::create_dir_all(data.join(branch)).map_err(|_| unavailable())?;
    }
    fs::create_dir_all(data.join("app/reports/scheduled")).map_err(|_| unavailable())?;
    let sources = data.join("app/node-sources.json");
    if !sources.exists() {
        write_json(&sources, &json!({"collections": [], "sources": []}))?;
    }
    let mut owner = Owner {
        db_port,
        web_port,
        owner_password: random_token(40)?.to_string(),
        runtime_password: random_token(40)?.to_string(),
    };
    write_new(
        &data.join("database/init-password.txt"),
        format!("{}\n", owner.owner_password).as_bytes(),
    )?;
    write_json(
        &data.join("database/postgres.json"),
        &json!({"port": db_port}),
    )?;
    write_json(&data.join("admin/owner.json"), &owner)?;
    for name in ["snapshots.key", "mfa.key"] {
        crate::keys::create(&data.join("app").join(name))
            .map_err(|_| invalid("Не удалось создать ключ шифрования установки."))?;
    }
    signing_key(data)?;
    let tls = data.join("app/agent-tls");
    if !tls.exists() {
        crate::server_certificates::initialize(&tls, &address.to_string())?;
    } else if crate::server_certificates::status_at(&tls)?.address != address.to_string() {
        return Err(invalid(
            "Адрес канала агентов отличается от установленного сертификата.",
        ));
    }
    let reports = data.join("app/reports");
    let updates = data.join("app/updates");
    let mut environment = Map::from_iter([
        (
            "AUDIT_DATABASE_URL".into(),
            json!(connection(&owner, "audit_runtime", "audit_ledger").as_str()),
        ),
        (
            "AUDIT_HTTP_ADDR".into(),
            json!(format!("127.0.0.1:{web_port}")),
        ),
        (
            "AUDIT_AGENT_HTTPS_ADDR".into(),
            json!(format!("{address}:443")),
        ),
        ("AUDIT_MANAGED_TLS_DIR".into(), json!(tls)),
        (
            "AUDIT_WORKER_TOKEN".into(),
            json!(random_token(32)?.as_str()),
        ),
        (
            "AUDIT_INVENTORY_ENCRYPTION_KEY_FILE".into(),
            json!(data.join("app/snapshots.key")),
        ),
        ("AUDIT_INVENTORY_ENCRYPTION_REQUIRED".into(), json!("1")),
        ("AUDIT_MFA_KEY_FILE".into(), json!(data.join("app/mfa.key"))),
        ("AUDIT_ADMIN_MFA_REQUIRED".into(), json!("0")),
        (
            "AUDIT_AGE_BINARY".into(),
            json!(install.join("age/age.exe")),
        ),
        ("AUDIT_EXPORT_ENCRYPTION_REQUIRED".into(), json!("1")),
        (
            "AUDIT_EXPORT_RECIPIENTS_FILE".into(),
            json!(age_recipient(&install, data, "reports")?),
        ),
        ("AUDIT_REPORT_EXPORT_ROOT".into(), json!(reports)),
        ("AUDIT_NODE_SOURCES_FILE".into(), json!(sources)),
        (
            "AUDIT_BACKUP_RECIPIENTS_FILE".into(),
            json!(age_recipient(&install, data, "backups")?),
        ),
        ("AUDIT_UPDATE_INBOX".into(), json!(updates)),
        ("AUDIT_UPDATE_ROOT".into(), json!(data.join("app/state"))),
        ("AUDIT_SHARED_PROJECTS".into(), json!("1")),
        ("AUDIT_CVE_CACHE_DIR".into(), json!(updates.join("cve"))),
        (
            "AUDIT_OVAL_TRUST_DIR".into(),
            json!(data.join("app/oval-trust")),
        ),
    ]);
    if fallback != 0 {
        environment.insert(
            "AUDIT_AGENT_FALLBACK_PORT".into(),
            json!(fallback.to_string()),
        );
    }
    if online {
        environment.insert("AUDIT_INITIAL_CATALOG_REFRESH".into(), json!("1"));
    }
    fs::create_dir(&updates)
        .map_err(|_| invalid("Не удалось создать каталог обновлений установки."))?;
    for name in [
        "bdu",
        "bda",
        "cve",
        "nvd-cve",
        "nvd-cpe",
        "nvd-match",
        "oval",
        "software",
    ] {
        fs::create_dir(updates.join(name)).map_err(|_| unavailable())?;
    }
    write_json(
        &data.join("app/runtime.json"),
        &Value::Object(environment.clone()),
    )?;
    for value in environment.values_mut() {
        if let Value::String(value) = value {
            if value.contains(owner.runtime_password.as_str()) {
                value.zeroize();
            }
        }
    }
    owner.runtime_password.zeroize();
    println!("Нативная конфигурация AuditLedger подготовлена.");
    Ok(())
}

pub(crate) fn payload_smoke() -> Result<(), String> {
    // Only the Windows installer distributes the Windows PowerShell collector.
    // The Linux container ships the standalone binary and its embedded assets.
    #[cfg(windows)]
    crate::rpc_inventory::packaged_rpc_script()
        .map_err(|_| "Missing or mismatched windows_rpc.ps1 in the native payload".to_owned())?;
    let migrations = crate::db::embedded_migration_count();
    if migrations == 0 {
        return Err("Database migrations are not embedded".into());
    }
    let templates = crate::templates::smoke()?;
    let assets = crate::web::smoke_assets()?;
    println!(
        "Native payload: {migrations} migrations, {templates} templates, {assets} static assets."
    );
    Ok(())
}

fn install_root() -> Result<PathBuf, AuthError> {
    std::env::current_exe()
        .map_err(|_| unavailable())?
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(unavailable)
}

fn postgres_binary(data: &Path) -> Result<(PathBuf, u16), AuthError> {
    let settings = read_settings(&data.join("database/postgres.json"))?;
    let port = settings
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port > 0)
        .ok_or_else(|| invalid("Некорректный порт PostgreSQL."))?;
    Ok((install_root()?.join("postgres/bin"), port))
}

fn exit_status(status: std::process::ExitStatus) -> ExitCode {
    ExitCode::from(
        status
            .code()
            .filter(|code| (0..=255).contains(code))
            .unwrap_or(1) as u8,
    )
}

fn database(data: &Path) -> Result<ExitCode, AuthError> {
    let (postgres, port) = postgres_binary(data)?;
    let cluster = data.join("database/cluster");
    if !cluster.join("PG_VERSION").is_file() {
        let password = data.join("database/init-password.txt");
        let new_cluster = match fs::symlink_metadata(&cluster) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            _ => false,
        };
        if !new_cluster || !password.is_file() {
            return Err(invalid(
                "Кластер PostgreSQL отсутствует или повреждён. Восстановите данные из резервной копии; повторная инициализация запрещена.",
            ));
        }
        let initialized = Command::new(postgres.join("initdb.exe"))
            .arg("-D")
            .arg(&cluster)
            .args([
                "-U",
                "audit_owner",
                "-A",
                "scram-sha-256",
                "--encoding=UTF8",
                "--no-locale",
            ])
            .arg("--pwfile")
            .arg(&password)
            .status()
            .map_err(|_| invalid("Не удалось запустить initdb PostgreSQL."))?;
        if !initialized.success() {
            return Ok(exit_status(initialized));
        }
        let mut configuration = OpenOptions::new()
            .append(true)
            .open(cluster.join("postgresql.conf"))
            .map_err(|_| invalid("Не удалось настроить PostgreSQL."))?;
        configuration.write_all(format!("\nlisten_addresses='127.0.0.1'\nport={port}\npassword_encryption='scram-sha-256'\n").as_bytes())
            .and_then(|()| configuration.sync_all()).map_err(|_| unavailable())?;
        fs::remove_file(password)
            .map_err(|_| invalid("Не удалось удалить временный файл пароля инициализации."))?;
    }
    let status = Command::new(postgres.join("postgres.exe"))
        .arg("-D")
        .arg(cluster)
        .status()
        .map_err(|_| invalid("Не удалось запустить PostgreSQL."))?;
    Ok(exit_status(status))
}

fn owner(data: &Path) -> Result<Owner, AuthError> {
    serde_json::from_value(read_settings(&data.join("admin/owner.json"))?)
        .map_err(|_| invalid("Некорректные административные настройки установки."))
}

fn set_environment(environment: &BTreeMap<String, String>) {
    for (name, value) in environment {
        // Установщик настраивает среду собственного процесса до запуска рабочих потоков.
        unsafe {
            std::env::set_var(name, value);
        }
    }
}

fn initialize(data: &Path, online: bool) -> Result<(), AuthError> {
    let owner = owner(data)?;
    let mut connected = None;
    for _ in 0..90 {
        match postgres::Client::connect(
            connection(&owner, "audit_owner", "postgres").as_str(),
            postgres::NoTls,
        ) {
            Ok(client) => {
                connected = Some(client);
                break;
            }
            Err(_) => std::thread::sleep(std::time::Duration::from_secs(1)),
        }
    }
    let mut database = connected
        .ok_or_else(|| invalid("PostgreSQL не запустился. Проверьте журнал базы данных."))?;
    if database
        .query_opt(
            "SELECT 1 FROM pg_database WHERE datname = 'audit_ledger'",
            &[],
        )?
        .is_none()
    {
        database.batch_execute("CREATE DATABASE audit_ledger")?;
    }
    // Секреты остаются в среде процесса и никогда не попадают в аргументы командной строки или журналы.
    unsafe {
        std::env::set_var(
            "AUDIT_DATABASE_URL",
            connection(&owner, "audit_owner", "audit_ledger").as_str(),
        );
        std::env::set_var("AUDIT_DB_APP_PASSWORD", &owner.runtime_password);
    }
    let migrated = crate::db::migrate(true);
    unsafe {
        std::env::remove_var("AUDIT_DB_APP_PASSWORD");
    }
    migrated.map_err(invalid)?;
    let environment = runtime_environment(data)?;
    set_environment(&environment);
    import_catalogs(data, online)
}

fn checked_catalog(seed: &Path, name: &str, expected: &str) -> Result<(), AuthError> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || expected.len() != 64
        || !expected.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(invalid(
            "Некорректная запись манифеста комплекта каталогов.",
        ));
    }
    let path = seed.join(name);
    let metadata = fs::symlink_metadata(&path)
        .map_err(|_| invalid("Файл комплекта каталогов отсутствует."))?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || crate::cve_baseline::file_sha256(&path)? != expected
    {
        return Err(invalid(
            "Контрольная сумма комплекта каталогов не совпадает.",
        ));
    }
    Ok(())
}

fn import_catalogs(data: &Path, online: bool) -> Result<(), AuthError> {
    let install = install_root()?;
    let seed = install.join("catalogs");
    let manifest = read_settings(&seed.join("manifest.json"))?;
    let files = manifest
        .get("files")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("Некорректный манифест каталогов."))?;
    for (name, entry) in files {
        let digest = entry
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Нет SHA-256 каталога."))?;
        checked_catalog(&seed, name, digest)?;
    }
    let mut database = crate::db::connect_from_environment().map_err(invalid)?;
    let mut results = Map::new();
    for source in ["bdu", "bda", "cve"] {
        println!(
            "Импорт встроенного каталога {}…",
            source.to_ascii_uppercase()
        );
        let result = if source == "cve" {
            let asset = crate::cve_baseline::verified_metadata(
                &fs::read(seed.join("cve-baseline.json")).map_err(|_| unavailable())?,
            )?;
            crate::cve_baseline::publish(&mut database, &seed.join("cve-baseline.zip"), &asset)?
        } else {
            crate::maintenance::publish_catalog(
                &mut database,
                &seed.join(format!("{source}.zip")),
                source,
            )?
        };
        println!(
            "{}: {} записей.",
            source.to_ascii_uppercase(),
            result["records"].as_i64().unwrap_or(0)
        );
        results.insert(source.into(), result);
    }
    let profiles = manifest
        .get("oval")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("Нет профилей OVAL в комплекте."))?;
    let root = data.join("app/state");
    let signing = data.join("admin/oval-signing.pem");
    // Только этот недолговечный процесс установщика получает настройку ключа подписи.
    unsafe {
        std::env::set_var("AUDIT_OVAL_SIGNING_KEY", &signing);
    }
    let mut installed = Map::new();
    for (profile, item) in profiles {
        println!("Установка профиля OVAL {profile}…");
        let destination = data.join("app/updates/oval").join(format!("{profile}.zip"));
        let platform = item
            .get("platform")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Нет платформы OVAL."))?;
        let origin = item
            .get("origin")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Нет источника OVAL."))?;
        if online && platform == "linux" && crate::oval_profiles::preset(profile).is_some() {
            if let Err(error) = crate::oval_profiles::fetch(profile, &destination) {
                eprintln!(
                    "Онлайн-обновление OVAL {profile} недоступно: {}",
                    details(error)
                );
            }
        }
        if !destination.is_file() {
            let filename = item
                .get("file")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("Нет файла OVAL."))?;
            let raw = fs::read(seed.join(filename))
                .map_err(|_| invalid("Не удалось прочитать встроенный OVAL."))?;
            crate::oval_profiles::pack(profile, platform, &raw, &destination, origin)?;
        }
        installed.insert(
            profile.clone(),
            crate::oval_profiles::install(&destination, &root)?,
        );
    }
    unsafe {
        std::env::remove_var("AUDIT_OVAL_SIGNING_KEY");
    }
    results.insert("oval".into(), Value::Object(installed));
    if let Some(item) = manifest.get("fstec_oval") {
        let filename = item
            .get("file")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Нет архива ФСТЭК."))?;
        let digest = item
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("Нет SHA-256 архива ФСТЭК."))?;
        results.insert(
            "fstec_oval".into(),
            crate::oval_fstec::import_archive(&seed.join(filename), &root, Some(digest), false)?,
        );
    }
    write_json(
        &data.join("admin/catalog-results.json"),
        &Value::Object(results),
    )
}

fn service(data: &Path, component: &str) -> Result<ExitCode, AuthError> {
    if component == "database" {
        return database(data);
    }
    if !matches!(component, "serve" | "scheduler" | "worker") {
        return Err(invalid("Неизвестный компонент службы AuditLedger."));
    }
    let environment = runtime_environment(data)?;
    let dsn = environment
        .get("AUDIT_DATABASE_URL")
        .ok_or_else(|| invalid("Не задана строка подключения к PostgreSQL."))?;
    let mut connected = false;
    for _ in 0..90 {
        if let Ok(mut client) = postgres::Client::connect(dsn, postgres::NoTls) {
            if client
                .query_opt("SELECT 1 FROM schema_migrations LIMIT 1", &[])
                .is_ok()
            {
                connected = true;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    if !connected {
        return Err(invalid("Сервер не дождался готовности PostgreSQL."));
    }
    let install = install_root()?;
    let mut command = if component == "worker" {
        let mut command = Command::new(install.join("audit-worker.exe"));
        command.arg("serve");
        command
    } else {
        let mut command = Command::new(install.join("auditledger-server.exe"));
        command.arg(if component == "scheduler" {
            "schedule"
        } else {
            "serve"
        });
        command
    };
    let status = command
        .current_dir(&install)
        .envs(&environment)
        .env(
            "AUDIT_NATIVE_WINDOWS_RANGES",
            install.join("audit_worker.dll"),
        )
        .status()
        .map_err(|_| invalid("Не удалось запустить нативный компонент AuditLedger."))?;
    Ok(exit_status(status))
}

pub(crate) fn cli(data: &Path, arguments: Vec<OsString>) -> ExitCode {
    let result = (|| {
        let mut environment = runtime_environment(data)?;
        let owner = owner(data)?;
        if arguments
            .first()
            .is_some_and(|argument| argument == "backup-encrypted")
        {
            environment.insert(
                "AUDIT_DATABASE_URL".into(),
                connection(&owner, "audit_owner", "audit_ledger").to_string(),
            );
        }
        let (postgres, _) = postgres_binary(data)?;
        let path = std::env::var("PATH").unwrap_or_default();
        environment.insert("PATH".into(), format!("{};{}", postgres.display(), path));
        environment.insert(
            "AUDIT_OVAL_SIGNING_KEY".into(),
            data.join("admin/oval-signing.pem")
                .to_string_lossy()
                .into_owned(),
        );
        let install = install_root()?;
        let arguments = if arguments.is_empty() {
            vec![OsString::from("--help")]
        } else {
            arguments
        };
        let status = Command::new(install.join("auditledger-server.exe"))
            .args(arguments)
            .current_dir(&install)
            .envs(environment)
            .status()
            .map_err(|_| invalid("Не удалось запустить нативный CLI AuditLedger."))?;
        Ok(exit_status(status))
    })();
    result.unwrap_or_else(|error: AuthError| {
        eprintln!("{}", details(error));
        ExitCode::FAILURE
    })
}

pub(crate) fn run(action: &str, data: &Path, arguments: Vec<OsString>) -> ExitCode {
    let parsed: Result<ExitCode, AuthError> = (|| {
        if action == "install-database" {
            if !arguments.is_empty() {
                return Err(invalid("Лишний аргумент запуска PostgreSQL."));
            }
            return database(data);
        }
        if action == "install-initialize" {
            let online = match arguments.as_slice() {
                [] => false,
                [flag] if flag == "--online" => true,
                _ => return Err(invalid("Некорректные аргументы инициализации.")),
            };
            initialize(data, online)?;
            return Ok(ExitCode::SUCCESS);
        }
        if action == "install-service" {
            let [component] = arguments.as_slice() else {
                return Err(invalid("Укажите один компонент службы."));
            };
            let component = component
                .to_str()
                .ok_or_else(|| invalid("Некорректный компонент службы."))?;
            return service(data, component);
        }
        if action != "install-prepare" {
            return Err(invalid("Неподдерживаемая операция установки."));
        }
        let mut db_port = 55436;
        let mut web_port = 8080;
        let mut online = false;
        let mut arguments = arguments.into_iter();
        while let Some(argument) = arguments.next() {
            let argument = argument
                .into_string()
                .map_err(|_| invalid("Некорректный аргумент установки."))?;
            match argument.as_str() {
                "--online" => online = true,
                "--db-port" | "--web-port" => {
                    let value = arguments
                        .next()
                        .and_then(|value| value.into_string().ok())
                        .and_then(|value| value.parse::<u16>().ok())
                        .filter(|port| *port > 0)
                        .ok_or_else(|| invalid("Укажите корректный порт установки."))?;
                    if argument == "--db-port" {
                        db_port = value;
                    } else {
                        web_port = value;
                    }
                }
                _ => return Err(invalid("Неизвестный аргумент установки.")),
            }
        }
        prepare(data, db_port, web_port, online)?;
        Ok(ExitCode::SUCCESS)
    })();
    match parsed {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{}", details(error));
            ExitCode::FAILURE
        }
    }
}

#[allow(dead_code)]
fn runtime_environment(data: &Path) -> Result<BTreeMap<String, String>, AuthError> {
    let document = read_settings(&data.join("app/runtime.json"))?;
    let object = document
        .as_object()
        .ok_or_else(|| invalid("Некорректная конфигурация служб."))?;
    object
        .iter()
        .map(|(key, value)| {
            let value = value
                .as_str()
                .filter(|value| !value.contains(['\0', '\r', '\n']))
                .ok_or_else(|| invalid("Некорректная переменная конфигурации службы."))?;
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            {
                return Err(invalid("Некорректное имя переменной конфигурации службы."));
            }
            Ok((key.clone(), value.to_owned()))
        })
        .collect()
}
