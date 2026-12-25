use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::Read as _,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use postgres::Config;

use crate::auth::AuthError;

const BACKUP_SETTING: &str = "AUDIT_BACKUP_RECIPIENTS_FILE";

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

pub(crate) fn checked_age_binary(path: &Path) -> Result<PathBuf, AuthError> {
    if path.is_absolute() && path.is_file() {
        Ok(path.to_owned())
    } else {
        Err(invalid(
            "AUDIT_AGE_BINARY должен указывать на установленный исполняемый файл age.",
        ))
    }
}

fn age_binary() -> Result<PathBuf, AuthError> {
    checked_age_binary(
        &std::env::var_os("AUDIT_AGE_BINARY")
            .map(PathBuf::from)
            .unwrap_or_default(),
    )
}

fn recipients(path: &Path, setting: &str) -> Result<Vec<String>, AuthError> {
    if !path.is_absolute() {
        return Err(invalid(format!(
            "Укажите доступный файл открытых ключей age в {setting}."
        )));
    }
    const MAX_FILE: u64 = 256 * 1024;
    let file = fs::File::open(path).map_err(|_| {
        invalid(format!(
            "Укажите доступный файл открытых ключей age в {setting}."
        ))
    })?;
    let mut data = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut data)
        .map_err(|_| invalid("Не удалось прочитать открытые ключи age."))?;
    if data.len() as u64 > MAX_FILE {
        return Err(invalid("Файл получателей резервных копий слишком большой."));
    }
    let text = std::str::from_utf8(&data)
        .map_err(|_| invalid("Файл получателей age должен содержать ASCII."))?;
    if !text.is_ascii() {
        return Err(invalid("Файл получателей age должен содержать ASCII."));
    }
    let recipients = text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let bech32 = |byte: u8| {
        matches!(
            byte,
            b'0' | b'2'
                | b'3'
                | b'4'
                | b'5'
                | b'6'
                | b'7'
                | b'8'
                | b'9'
                | b'a'
                | b'c'
                | b'd'
                | b'e'
                | b'f'
                | b'g'
                | b'h'
                | b'j'
                | b'k'
                | b'l'
                | b'm'
                | b'n'
                | b'p'
                | b'q'
                | b'r'
                | b's'
                | b't'
                | b'u'
                | b'v'
                | b'w'
                | b'x'
                | b'y'
                | b'z'
        )
    };
    let valid = !recipients.is_empty()
        && recipients.len() <= 16
        && recipients.iter().all(|recipient| {
            recipient.len() == 62
                && recipient.starts_with("age1")
                && recipient[4..].bytes().all(bech32)
                || recipient.starts_with("age1pq1")
                    && (8..=16 * 1024).contains(&recipient.len())
                    && recipient[7..].bytes().all(bech32)
        });
    if !valid {
        return Err(invalid("Некорректный открытый ключ age."));
    }
    Ok(recipients)
}

pub(crate) fn tool_environment() -> BTreeMap<OsString, OsString> {
    std::env::vars_os()
        .filter(|(name, _)| {
            let name = name.to_string_lossy().to_ascii_uppercase();
            !name.starts_with("PG") && !name.starts_with("AUDIT_")
        })
        .collect()
}

fn percent_decode(value: &str) -> Result<String, AuthError> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let digits = bytes
                .get(index + 1..index + 3)
                .and_then(|digits| std::str::from_utf8(digits).ok())
                .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                .ok_or_else(|| invalid("Некорректное экранирование параметров PostgreSQL."))?;
            decoded.push(digits);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| invalid("Некорректная кодировка параметров PostgreSQL."))
}

fn conninfo_tokens(uri: &str) -> Result<Vec<String>, AuthError> {
    let mut tokens = Vec::new();
    let mut token = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for character in uri.chars() {
        if escaped {
            token.push(character);
            escaped = false;
            continue;
        }
        if character == '\\' {
            escaped = true;
            continue;
        }
        if character == '\'' {
            quoted = !quoted;
            continue;
        }
        if character.is_whitespace() && !quoted {
            if !token.is_empty() {
                tokens.push(std::mem::take(&mut token));
            }
        } else {
            token.push(character);
        }
    }
    if quoted || escaped {
        return Err(invalid("Некорректная строка параметров PostgreSQL."));
    }
    if !token.is_empty() {
        tokens.push(token);
    }
    Ok(tokens)
}

fn cli_tls_parameters(uri: &str) -> Result<BTreeMap<String, String>, AuthError> {
    let mut options = BTreeMap::new();
    let pairs = if uri.starts_with("postgresql://") || uri.starts_with("postgres://") {
        uri.split_once('?')
            .map(|(_, query)| {
                query
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .split('&')
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    } else {
        conninfo_tokens(uri)?
    };
    for pair in pairs {
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        let environment = match name {
            "sslmode" => "PGSSLMODE",
            "sslrootcert" => "PGSSLROOTCERT",
            "sslcert" => "PGSSLCERT",
            "sslkey" => "PGSSLKEY",
            "channel_binding" => "PGCHANNELBINDING",
            _ => continue,
        };
        if value.len() > 4096 {
            return Err(invalid(
                "Параметр TLS PostgreSQL превышает допустимый размер.",
            ));
        }
        options.insert(
            environment.to_owned(),
            if uri.starts_with("postgres") {
                percent_decode(value)?
            } else {
                value.to_owned()
            },
        );
    }
    Ok(options)
}

fn postgres_environment(empty: bool) -> Result<BTreeMap<OsString, OsString>, AuthError> {
    let uri =
        std::env::var("AUDIT_DATABASE_URL").map_err(|_| invalid("Задайте AUDIT_DATABASE_URL."))?;
    let tls = cli_tls_parameters(&uri)?;
    let settings: Config = uri
        .parse()
        .map_err(|_| invalid("Некорректная строка подключения PostgreSQL."))?;
    let mut database = crate::db::connect_from_environment()?;
    if empty
        && database
            .query_opt(
                "SELECT 1 FROM pg_class AS c JOIN pg_namespace AS n ON n.oid=c.relnamespace
        WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' LIMIT 1",
                &[],
            )?
            .is_some()
    {
        return Err(invalid(
            "Для восстановления укажите отдельную пустую PostgreSQL БД.",
        ));
    }
    let mut environment = tool_environment();
    let mut put = |name: &str, value: &[u8]| {
        environment.insert(
            OsString::from(name),
            OsString::from(String::from_utf8_lossy(value).into_owned()),
        );
    };
    if let Some(value) = settings.get_hosts().first() {
        match value {
            postgres::config::Host::Tcp(host) => put("PGHOST", host.as_bytes()),
            #[cfg(unix)]
            postgres::config::Host::Unix(path) => put("PGHOST", path.to_string_lossy().as_bytes()),
        }
    }
    if let Some(value) = settings.get_hostaddrs().first() {
        put("PGHOSTADDR", &value.to_string().into_bytes());
    }
    if let Some(value) = settings.get_ports().first() {
        put("PGPORT", value.to_string().as_bytes());
    }
    if let Some(value) = settings.get_dbname() {
        put("PGDATABASE", value.as_bytes());
    }
    if let Some(value) = settings.get_user() {
        put("PGUSER", value.as_bytes());
    }
    if let Some(value) = settings.get_password() {
        put("PGPASSWORD", value);
    }
    for (name, value) in tls {
        environment.insert(OsString::from(name), OsString::from(value));
    }
    Ok(environment)
}

fn postgres_binary(name: &str, directory: Option<&Path>) -> Result<PathBuf, AuthError> {
    let filename = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    if let Some(directory) = directory {
        let path = directory.join(&filename);
        if directory.is_absolute() && path.is_file() {
            return Ok(path);
        }
        return Err(invalid(format!(
            "Подготовьте PostgreSQL CLI {name} и укажите абсолютный каталог --pg-bin."
        )));
    }
    Ok(PathBuf::from(filename))
}

pub(crate) fn encryption_command_at(
    setting: &str,
    recipients_path: &Path,
    binary: &Path,
) -> Result<Command, AuthError> {
    let mut command = Command::new(checked_age_binary(binary)?);
    command.arg("--encrypt");
    for recipient in recipients(recipients_path, setting)? {
        command.arg("-r").arg(recipient);
    }
    Ok(command)
}

pub(crate) fn encryption_command(setting: &str) -> Result<Command, AuthError> {
    let recipients_path = std::env::var_os(setting)
        .map(PathBuf::from)
        .unwrap_or_default();
    encryption_command_at(setting, &recipients_path, &age_binary()?)
}

fn age_encrypt() -> Result<Command, AuthError> {
    encryption_command(BACKUP_SETTING)
}

fn wait_children(first: &mut Child, second: &mut Child) -> Result<(), AuthError> {
    let second_status = second.wait();
    let first_status = first.wait();
    if first_status.is_err() {
        let _ = first.kill();
    }
    if !matches!(first_status, Ok(status) if status.success())
        || !matches!(second_status, Ok(status) if status.success())
    {
        return Err(invalid("Операция PostgreSQL/age завершилась ошибкой."));
    }
    Ok(())
}

#[cfg(windows)]
struct RestoreScratch {
    directory: PathBuf,
    dump: PathBuf,
}

#[cfg(windows)]
impl RestoreScratch {
    fn create(parent: &Path) -> Result<Self, AuthError> {
        use std::io::ErrorKind;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SECURITY_ATTRIBUTES,
        };
        use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

        struct SecurityDescriptor(*mut core::ffi::c_void);
        impl Drop for SecurityDescriptor {
            fn drop(&mut self) {
                // SAFETY: указатель был выделен функцией ConvertStringSecurityDescriptorToSecurityDescriptorW.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
        // Только владелец временного каталога может обращаться к его содержимому. Непредсказуемое
        // имя каталога не позволяет другому процессу предсказать и открыть путь к дампу.
        let sddl = "D:P(A;OICI;FA;;;OW)\0".encode_utf16().collect::<Vec<_>>();
        for _ in 0..8 {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).map_err(|_| AuthError::Unavailable)?;
            let directory = parent.join(format!(
                ".restore-{}",
                data_encoding::HEXLOWER.encode(&random)
            ));
            let name = directory
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect::<Vec<_>>();
            let mut descriptor = std::ptr::null_mut();
            // SAFETY: обе строки завершаются NUL, а descriptor указывает на изменяемую область памяти.
            let converted = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut descriptor,
                    std::ptr::null_mut(),
                )
            };
            if converted == 0 {
                return Err(AuthError::Unavailable);
            }
            let descriptor = SecurityDescriptor(descriptor);
            let attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: 0,
            };
            // SAFETY: name завершается NUL, а объект attributes остаётся доступным во время вызова.
            let created = unsafe { CreateDirectoryW(name.as_ptr(), &attributes) };
            if created == 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(AuthError::Unavailable);
            }
            return Ok(Self {
                dump: directory.join("postgres.dump"),
                directory,
            });
        }
        Err(invalid(
            "Не удалось выделить защищённый каталог восстановления.",
        ))
    }
}

#[cfg(windows)]
impl Drop for RestoreScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

pub(crate) fn backup(path: &Path, pg_bin: Option<&Path>) -> Result<(), AuthError> {
    if !path.is_absolute()
        || path.extension().and_then(|value| value.to_str()) != Some("age")
        || path.exists()
    {
        return Err(invalid(
            "Укажите новый абсолютный путь к резервной копии с расширением .age.",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid("Некорректный путь резервной копии."))?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthError::Unavailable)?
        .as_nanos();
    let staging = parent.join(format!(".backup-{}-{nonce}.age", std::process::id()));
    let result = (|| {
        let dump = postgres_binary("pg_dump", pg_bin)?;
        let mut producer = Command::new(dump);
        producer
            .args([
                "--format=custom",
                "--no-password",
                "--lock-wait-timeout=10s",
            ])
            .env_clear()
            .envs(postgres_environment(false)?)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut producer = producer
            .spawn()
            .map_err(|_| invalid("Не удалось запустить pg_dump."))?;
        let output = fs::File::create_new(&staging)
            .map_err(|_| invalid("Не удалось создать временную резервную копию."))?;
        let mut consumer = age_encrypt()?;
        consumer
            .stdin(Stdio::from(
                producer.stdout.take().ok_or(AuthError::Unavailable)?,
            ))
            .stdout(Stdio::from(output))
            .stderr(Stdio::null())
            .env_clear()
            .envs(tool_environment());
        let mut consumer = consumer
            .spawn()
            .map_err(|_| invalid("Не удалось запустить age."))?;
        wait_children(&mut producer, &mut consumer)?;
        let file = fs::OpenOptions::new()
            .append(true)
            .open(&staging)
            .map_err(|_| invalid("Не удалось завершить резервную копию."))?;
        file.sync_all()
            .map_err(|_| invalid("Не удалось сохранить резервную копию на диск."))?;
        fs::hard_link(&staging, path)
            .map_err(|_| invalid("Не удалось атомарно опубликовать резервную копию."))?;
        Ok(())
    })();
    let _ = fs::remove_file(staging);
    result
}

pub(crate) fn restore(
    path: &Path,
    identity: &Path,
    pg_bin: Option<&Path>,
) -> Result<(), AuthError> {
    if !path.is_absolute() || !path.is_file() || !identity.is_absolute() || !identity.is_file() {
        return Err(invalid(
            "Укажите абсолютные пути к резервной копии и закрытому ключу получателя.",
        ));
    }
    let environment = postgres_environment(true)?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("Некорректный путь резервной копии."))?;
    let decrypt = || {
        let mut command = Command::new(age_binary()?);
        command.arg("--decrypt").arg("-i").arg(identity);
        Ok::<_, AuthError>(command)
    };
    // Проверяем весь аутентифицированный контейнер age до начала транзакции восстановления.
    let status = decrypt()?
        .arg(path)
        .env_clear()
        .envs(tool_environment())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| invalid("Не удалось запустить age."))?;
    if !status.success() {
        return Err(invalid("Копия повреждена или не подходит ключ получателя."));
    }
    let restore_binary = postgres_binary("pg_restore", pg_bin)?;
    let database = environment
        .get(&OsString::from("PGDATABASE"))
        .cloned()
        .ok_or(AuthError::Unavailable)?;
    #[cfg(windows)]
    {
        // Эта сборка PostgreSQL для Windows не может читать дамп в формате custom через анонимный канал.
        // Расшифровываем в каталог с отключённым наследованием прав, доступный только владельцу, и удаляем его при любом выходе.
        let scratch = RestoreScratch::create(parent)?;
        let output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&scratch.dump)
            .map_err(|_| invalid("Не удалось создать временный файл восстановления."))?;
        let mut producer = decrypt()?;
        let status = producer
            .arg(path)
            .env_clear()
            .envs(tool_environment())
            .stdin(Stdio::null())
            .stdout(Stdio::from(output))
            .stderr(Stdio::null())
            .status()
            .map_err(|_| invalid("Не удалось запустить age."))?;
        if !status.success() {
            return Err(invalid("Не удалось расшифровать резервную копию."));
        }
        let status = Command::new(restore_binary)
            .args([
                "--exit-on-error",
                "--no-owner",
                "--no-privileges",
                "--single-transaction",
                "--no-password",
                "-d",
            ])
            .arg(database)
            .arg(&scratch.dump)
            .env_clear()
            .envs(environment)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| invalid("Не удалось запустить pg_restore."))?;
        if !status.success() {
            return Err(invalid(
                "pg_restore завершился ошибкой; транзакция восстановления отменена.",
            ));
        }
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        let mut producer = decrypt()?;
        let mut producer = producer
            .arg(path)
            .env_clear()
            .envs(tool_environment())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| invalid("Не удалось запустить age."))?;
        let mut consumer = Command::new(restore_binary);
        let mut consumer = consumer
            .args([
                "--exit-on-error",
                "--no-owner",
                "--no-privileges",
                "--single-transaction",
                "--no-password",
                "-d",
            ])
            .arg(database)
            .env_clear()
            .envs(environment)
            .stdin(Stdio::from(
                producer.stdout.take().ok_or(AuthError::Unavailable)?,
            ))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| invalid("Не удалось запустить pg_restore."))?;
        wait_children(&mut producer, &mut consumer)
    }
}

#[cfg(test)]
pub(crate) fn qa_age_tool(name: &str) -> std::path::PathBuf {
    std::env::var_os("AUDITLEDGER_QA_AGE_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/age/bin/age")
        })
        .join(name)
        .canonicalize()
        .expect("set AUDITLEDGER_QA_AGE_DIR to the directory with age.exe and age-keygen.exe")
}

#[cfg(test)]
mod tests {
    #[test]
    fn rejects_invalid_backup_destination_before_launching_tools() {
        let relative = std::path::Path::new("backup.age");
        assert!(super::backup(relative, None).is_err());
    }

    #[test]
    fn sanitized_tool_environment_removes_database_and_audit_secrets() {
        assert!(super::tool_environment().keys().all(|name| {
            let name = name.to_string_lossy().to_ascii_uppercase();
            !name.starts_with("PG") && !name.starts_with("AUDIT_")
        }));
    }

    #[test]
    fn accepts_post_quantum_recipients_created_by_the_bundled_age() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("age-recipient-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let keygen = super::qa_age_tool("age-keygen.exe");
        let identity = root.join("identity.agekey");
        let status = std::process::Command::new(&keygen)
            .arg("-o")
            .arg(&identity)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        let output = std::process::Command::new(&keygen)
            .arg("-y")
            .arg(&identity)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(
            output.stdout.starts_with(b"age1pq1"),
            "the bundled age no longer exercises the PQ recipient format"
        );
        let recipients = root.join("recipients.txt");
        std::fs::write(&recipients, output.stdout).unwrap();
        assert_eq!(
            super::recipients(&recipients, "QA_RECIPIENTS")
                .unwrap()
                .len(),
            1
        );
        let age = keygen.with_file_name("age.exe");
        let output = super::encryption_command_at("QA_RECIPIENTS", &recipients, &age)
            .unwrap()
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stdout.starts_with(b"age-encryption.org/v1\n"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn preserves_libpq_tls_settings_without_forwarding_secrets() {
        let options = super::cli_tls_parameters(r"host=localhost dbname=audit sslmode=verify-full sslrootcert='C:\\Audit Ledger\\ca.pem' sslcert=C%3A%5Cclient.pem sslkey=client.key channel_binding=require").unwrap();
        assert_eq!(
            options.get("PGSSLMODE").map(String::as_str),
            Some("verify-full")
        );
        assert_eq!(
            options.get("PGSSLROOTCERT").map(String::as_str),
            Some("C:\\Audit Ledger\\ca.pem")
        );
        assert_eq!(
            options.get("PGSSLCERT").map(String::as_str),
            Some("C%3A%5Cclient.pem")
        );
        assert_eq!(
            options.get("PGSSLKEY").map(String::as_str),
            Some("client.key")
        );
        assert_eq!(
            options.get("PGCHANNELBINDING").map(String::as_str),
            Some("require")
        );
        assert!(options.keys().all(|name| name != "PGPASSWORD"));
        let uri = super::cli_tls_parameters("postgresql://qa@localhost/audit?sslmode=require&sslrootcert=C%3A%5Cca.pem&channel_binding=prefer").unwrap();
        assert_eq!(
            uri.get("PGSSLROOTCERT").map(String::as_str),
            Some("C:\\ca.pem")
        );
        assert_eq!(
            uri.get("PGCHANNELBINDING").map(String::as_str),
            Some("prefer")
        );
    }
}
