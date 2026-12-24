use std::{
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use crate::{auth::AuthError, backup};

pub(crate) const EXPORT_SETTING: &str = "AUDIT_EXPORT_RECIPIENTS_FILE";
pub(crate) const EXPORT_REQUIRED: &str = "AUDIT_EXPORT_ENCRYPTION_REQUIRED";
const ENCRYPTED_MEDIA_TYPE: &str = "application/octet-stream";
const ENCRYPTION_FAILED: &str =
    "Зашифрованный отчёт недоступен. Проверьте age и ключи получателей.";

pub(crate) struct Export {
    pub data: Vec<u8>,
    pub media_type: &'static str,
    pub name: String,
}

fn failed() -> AuthError {
    AuthError::ExportUnavailable(ENCRYPTION_FAILED)
}

fn required_value(value: &str) -> Result<bool, AuthError> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(AuthError::ExportUnavailable(
            "Укажите 0 или 1 для AUDIT_EXPORT_ENCRYPTION_REQUIRED.",
        )),
    }
}

pub(crate) fn required() -> bool {
    std::env::var(EXPORT_REQUIRED).is_ok_and(|value| value == "1")
}
pub(crate) fn available() -> bool {
    std::env::var_os(EXPORT_SETTING).is_some_and(|value| !value.is_empty())
}

pub(crate) fn check_configuration() -> Result<(), AuthError> {
    let required = required_value(&std::env::var(EXPORT_REQUIRED).unwrap_or_else(|_| "0".into()))?;
    if required || available() {
        let binary = configured_path("AUDIT_AGE_BINARY").unwrap_or_default();
        backup::encryption_command_at(
            EXPORT_SETTING,
            &configured_path(EXPORT_SETTING).ok_or_else(failed)?,
            &binary,
        )
        .map_err(|_| failed())?;
    }
    Ok(())
}

fn run_age(mut command: Command, data: Vec<u8>) -> Result<Vec<u8>, AuthError> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear()
        .envs(backup::tool_environment());
    let mut child = command.spawn().map_err(|_| failed())?;
    let mut input = child.stdin.take().ok_or_else(|| failed())?;
    let output = child.stdout.take().ok_or_else(|| failed())?;
    let maximum = data.len().saturating_add(1024 * 1024);
    let (sender, receiver) = mpsc::channel();
    let write_sender = sender.clone();
    let writer = thread::spawn(move || {
        let result = input.write_all(&data).and_then(|()| input.flush());
        let _ = write_sender.send("write");
        result
    });
    let reader = thread::spawn(move || {
        let mut data = Vec::new();
        let result = output
            .take(maximum as u64 + 1)
            .read_to_end(&mut data)
            .map(|_| data);
        let _ = sender.send("read");
        result
    });
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut events = 0;
    while events < 2 {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or_default();
        match receiver.recv_timeout(remaining) {
            Ok("write" | "read") => events += 1,
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed());
            }
        }
    }
    let status = child.wait().map_err(|_| failed())?;
    writer.join().map_err(|_| failed())?.map_err(|_| failed())?;
    let data = reader.join().map_err(|_| failed())?.map_err(|_| failed())?;
    if !status.success() {
        return Err(failed());
    }
    if data.len() > maximum || !data.starts_with(b"age-encryption.org/v1\n") {
        return Err(failed());
    }
    Ok(data)
}

fn prepare_export_with(
    data: Vec<u8>,
    name: &str,
    recipients: &Path,
    binary: &Path,
) -> Result<Export, AuthError> {
    let command =
        backup::encryption_command_at(EXPORT_SETTING, recipients, binary).map_err(|_| failed())?;
    let data = run_age(command, data)?;
    Ok(Export {
        data,
        media_type: ENCRYPTED_MEDIA_TYPE,
        name: format!("{name}.age"),
    })
}

fn configured_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

pub(crate) fn prepare_export(
    data: Vec<u8>,
    media_type: &'static str,
    name: &str,
    force: bool,
) -> Result<Export, AuthError> {
    let required = required_value(&std::env::var(EXPORT_REQUIRED).unwrap_or_else(|_| "0".into()))?;
    let recipients = configured_path(EXPORT_SETTING);
    if force || required || recipients.is_some() {
        let recipients = recipients.ok_or_else(|| failed())?;
        let binary = configured_path("AUDIT_AGE_BINARY").unwrap_or_default();
        prepare_export_with(data, name, &recipients, &binary)
    } else {
        Ok(Export {
            data,
            media_type,
            name: name.to_owned(),
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn download_with(
    data: Vec<u8>,
    media_type: &'static str,
    name: &str,
    force: bool,
    secure: bool,
    local: bool,
    required: &str,
    recipients: Option<&Path>,
    binary: Option<&Path>,
) -> Result<Export, AuthError> {
    if media_type == "application/pdf" && !data.starts_with(b"%PDF-") {
        return Err(AuthError::ExportUnavailable(
            "Сервер не сформировал корректный PDF.",
        ));
    }
    if force || required_value(required)? {
        let recipients = recipients.ok_or_else(|| failed())?;
        let binary = binary.ok_or_else(|| failed())?;
        prepare_export_with(data, name, recipients, binary)
    } else if !secure && !local {
        Err(AuthError::Forbidden(
            "Для скачивания отчёта откройте AuditLedger по HTTPS или напрямую на сервере.",
        ))
    } else {
        Ok(Export {
            data,
            media_type,
            name: name.to_owned(),
        })
    }
}

pub(crate) fn download(
    data: Vec<u8>,
    media_type: &'static str,
    name: &str,
    force: bool,
    secure: bool,
    local: bool,
) -> Result<Export, AuthError> {
    let required = std::env::var(EXPORT_REQUIRED).unwrap_or_else(|_| "0".into());
    let recipients = configured_path(EXPORT_SETTING);
    let binary = configured_path("AUDIT_AGE_BINARY");
    download_with(
        data,
        media_type,
        name,
        force,
        secure,
        local,
        &required,
        recipients.as_deref(),
        binary.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    fn fixture(name: &str) -> PathBuf {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!("protected-files-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn recipients(root: &Path) -> PathBuf {
        let path = root.join("recipients.txt");
        std::fs::write(&path, format!("# QA recipient\nage1{}\n", "q".repeat(58))).unwrap();
        path
    }

    fn age(root: &Path, valid: bool) -> PathBuf {
        let path = root.join(if valid { "age.cmd" } else { "broken-age.cmd" });
        let output = if valid {
            "$value=[Console]::In.ReadToEnd();[Console]::Out.Write('age-encryption.org/v1'+[char]10+$value)"
        } else {
            "[Console]::Out.Write('not an age container')"
        };
        std::fs::write(&path, format!("@echo off\r\nif defined AUDIT_TEST_EXPORT_SECRET exit /b 9\r\nif defined PG_TEST_SECRET exit /b 9\r\npowershell -NoProfile -NonInteractive -Command \"{output}\"\r\n")).unwrap();
        path
    }

    #[test]
    fn encrypts_reports_with_a_checked_age_container_and_private_tool_environment() {
        let root = fixture("success");
        // Этот секрет уровня процесса никогда не должен передаваться вспомогательной программе. Фикстура завершится ошибкой, если он будет передан.
        unsafe { std::env::set_var("AUDIT_TEST_EXPORT_SECRET", "must-not-leak") };
        let result = super::prepare_export_with(
            b"<report>QA</report>".to_vec(),
            "report.xml",
            &recipients(&root),
            &age(&root, true),
        );
        unsafe { std::env::remove_var("AUDIT_TEST_EXPORT_SECRET") };
        let export = result.unwrap();
        assert_eq!(export.name, "report.xml.age");
        assert!(
            export.data.starts_with(b"age-encryption.org/v1\n"),
            "{:?}",
            export.data
        );
        assert!(
            export.data.ends_with(b"<report>QA</report>"),
            "{:?}",
            export.data
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn rejects_bad_recipients_and_invalid_or_failed_age_output() {
        let root = fixture("validation");
        let recipients = recipients(&root);
        let binary = age(&root, true);
        let broken = age(&root, false);
        assert!(
            super::prepare_export_with(b"secret".to_vec(), "report.pdf", &recipients, &broken)
                .is_err()
        );
        let missing = root.join("missing.exe");
        assert!(
            super::prepare_export_with(b"secret".to_vec(), "report.pdf", &recipients, &missing)
                .is_err()
        );
        std::fs::write(&recipients, b"age1invalid\n").unwrap();
        assert!(
            super::prepare_export_with(b"secret".to_vec(), "report.pdf", &recipients, &binary)
                .is_err()
        );
        std::fs::write(&recipients, vec![b'q'; 8193]).unwrap();
        assert!(
            super::prepare_export_with(b"secret".to_vec(), "report.pdf", &recipients, &binary)
                .is_err()
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn enforces_report_policy_without_encrypting_unrelated_downloads() {
        let root = fixture("policy");
        let recipients = recipients(&root);
        let binary = age(&root, true);
        let encrypted = super::download_with(
            b"%PDF-QA".to_vec(),
            "application/pdf",
            "report.pdf",
            true,
            true,
            false,
            "0",
            Some(&recipients),
            Some(&binary),
        )
        .unwrap();
        assert_eq!(encrypted.media_type, "application/octet-stream");
        assert_eq!(encrypted.name, "report.pdf.age");
        let local = super::download_with(
            b"ok".to_vec(),
            "text/html",
            "report.html",
            false,
            false,
            true,
            "0",
            None,
            None,
        )
        .unwrap();
        assert_eq!(local.name, "report.html");
        assert_eq!(local.media_type, "text/html");
        assert!(
            super::download_with(
                b"secret".to_vec(),
                "text/html",
                "report.html",
                false,
                false,
                false,
                "0",
                None,
                None
            )
            .is_err()
        );
        assert!(
            super::download_with(
                b"not a PDF".to_vec(),
                "application/pdf",
                "report.pdf",
                false,
                true,
                false,
                "0",
                None,
                None
            )
            .is_err()
        );
        assert!(
            super::download_with(
                b"secret".to_vec(),
                "text/html",
                "report.html",
                false,
                true,
                false,
                "1",
                None,
                None
            )
            .is_err()
        );
        assert!(
            super::download_with(
                b"secret".to_vec(),
                "text/html",
                "report.html",
                false,
                true,
                false,
                "invalid",
                None,
                None
            )
            .is_err()
        );
        let _ = std::fs::remove_dir_all(root);
    }
}
