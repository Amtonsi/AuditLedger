use crate::https::{ClientError, ClientErrorKind};
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const LAST_ATTEMPT_FILE_NAME: &str = "last-attempt.json";
pub const MAX_LAST_ATTEMPT_BYTES: usize = 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticStage {
    Poll,
    Collect,
    Gzip,
    Send,
    Continuation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    None,
    Request,
    Certificate,
    Connect,
    Tls,
    Http,
    Response,
    Collection,
    Compression,
    Protocol,
    Timeout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LastAttempt {
    pub stage: DiagnosticStage,
    pub error_category: ErrorCategory,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gzip_bytes: Option<usize>,
    pub timestamp_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pass_in_run: Option<u64>,
}

impl LastAttempt {
    pub fn new(
        stage: DiagnosticStage,
        error_category: ErrorCategory,
        gzip_bytes: Option<usize>,
        pass_in_run: Option<u64>,
    ) -> Self {
        Self {
            stage,
            error_category,
            http_status: None,
            gzip_bytes,
            timestamp_utc: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            pass_in_run,
        }
    }

    pub fn from_client_error(
        stage: DiagnosticStage,
        error: &ClientError,
        gzip_bytes: Option<usize>,
        pass_in_run: Option<u64>,
    ) -> Self {
        let error_category = match error.kind {
            ClientErrorKind::Request => ErrorCategory::Request,
            ClientErrorKind::Certificate => ErrorCategory::Certificate,
            ClientErrorKind::Connect => ErrorCategory::Connect,
            ClientErrorKind::Tls => ErrorCategory::Tls,
            ClientErrorKind::Http => ErrorCategory::Http,
            ClientErrorKind::Response => ErrorCategory::Response,
        };
        Self {
            http_status: error.http_status,
            ..Self::new(stage, error_category, gzip_bytes, pass_in_run)
        }
    }
}

pub trait AttemptSink {
    fn record(&mut self, attempt: LastAttempt);
}

pub struct IgnoreDiagnostics;

impl AttemptSink for IgnoreDiagnostics {
    fn record(&mut self, _attempt: LastAttempt) {}
}

pub struct DiagnosticWriter {
    path: PathBuf,
}

impl DiagnosticWriter {
    pub fn new(agent_directory: &Path) -> Self {
        Self {
            path: agent_directory.join(LAST_ATTEMPT_FILE_NAME),
        }
    }

    pub fn record(&self, attempt: LastAttempt) {
        let _ = self.write(attempt);
    }

    fn write(&self, attempt: LastAttempt) -> std::io::Result<()> {
        let bytes = serde_json::to_vec(&attempt)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "encoding"))?;
        if bytes.len() > MAX_LAST_ATTEMPT_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "diagnostic size",
            ));
        }
        let parent = self
            .path
            .parent()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "parent"))?;
        let mut temporary = None;
        let mut file = None;
        for _ in 0..32 {
            let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(
                ".last-attempt-{}-{}.tmp",
                std::process::id(),
                sequence
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(opened) => {
                    temporary = Some(candidate);
                    file = Some(opened);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        let temporary = temporary
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::AlreadyExists, "temporary"))?;
        let mut file = file.unwrap();
        let written = file
            .write_all(&bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| replace_file(&temporary, &self.path));
        drop(file);
        if written.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        written
    }
}

impl AttemptSink for DiagnosticWriter {
    fn record(&mut self, attempt: LastAttempt) {
        DiagnosticWriter::record(self, attempt);
    }
}

#[cfg(not(windows))]
fn replace_file(source: &Path, destination: &Path) -> std::io::Result<()> {
    std::fs::rename(source, destination)
}

#[cfg(windows)]
fn replace_file(source: &Path, destination: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let source = source
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let destination = destination
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    unsafe {
        MoveFileExW(
            windows::core::PCWSTR(source.as_ptr()),
            windows::core::PCWSTR(destination.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    }
    .map_err(|error| std::io::Error::new(std::io::ErrorKind::Other, error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::https::{ClientError, ClientErrorKind};

    #[test]
    fn transport_mapping_retains_only_fixed_fields_status_size_and_pass() {
        let error = ClientError {
            kind: ClientErrorKind::Http,
            selected_port: Some(443),
            http_status: Some(413),
        };
        let attempt =
            LastAttempt::from_client_error(DiagnosticStage::Send, &error, Some(1_048_577), Some(1));
        let value = serde_json::to_value(&attempt).unwrap();
        assert_eq!(value["stage"], "send");
        assert_eq!(value["error_category"], "http");
        assert_eq!(value["http_status"], 413);
        assert_eq!(value["gzip_bytes"], 1_048_577);
        assert_eq!(value["pass_in_run"], 1);
        assert!(value["timestamp_utc"].as_str().unwrap().ends_with('Z'));
        assert!(value.get("selected_port").is_none());
        let serialized = serde_json::to_string(&attempt).unwrap();
        for secret in [
            "synthetic-credential-secret",
            "synthetic-host",
            "https://192.0.2.10/private",
            "C:\\private\\snapshot.json",
        ] {
            assert!(!serialized.contains(secret));
        }
    }

    #[test]
    fn local_categories_use_fixed_names_without_error_strings() {
        for (category, expected) in [
            (ErrorCategory::Collection, "collection"),
            (ErrorCategory::Compression, "compression"),
            (ErrorCategory::Protocol, "protocol"),
            (ErrorCategory::Timeout, "timeout"),
        ] {
            let attempt = LastAttempt::new(DiagnosticStage::Collect, category, None, Some(2));
            let value = serde_json::to_value(attempt).unwrap();
            assert_eq!(value["error_category"], expected);
            assert!(value.get("error").is_none());
            assert!(value.get("message").is_none());
        }
    }

    #[test]
    fn persistence_is_bounded_replaces_atomically_and_ignores_write_failures() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-last-attempt-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let writer = DiagnosticWriter::new(&root);
        writer.record(LastAttempt::new(
            DiagnosticStage::Poll,
            ErrorCategory::Connect,
            None,
            None,
        ));
        writer.record(LastAttempt::new(
            DiagnosticStage::Send,
            ErrorCategory::Request,
            Some(1_048_577),
            Some(1),
        ));
        let path = root.join(LAST_ATTEMPT_FILE_NAME);
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.len() <= MAX_LAST_ATTEMPT_BYTES);
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["stage"], "send");
        assert_eq!(value["gzip_bytes"], 1_048_577);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);

        let missing = root.join("missing").join("nested");
        DiagnosticWriter::new(&missing).record(LastAttempt::new(
            DiagnosticStage::Gzip,
            ErrorCategory::Compression,
            None,
            Some(1),
        ));
        assert!(!missing.exists());
        let _ = std::fs::remove_dir_all(root);
    }
}
