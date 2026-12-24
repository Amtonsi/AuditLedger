use crate::error::{AgentError, ErrorKind};
use chrono::DateTime;
use flate2::{write::GzEncoder, Compression};
use serde::Serialize;
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const MAX_SNAPSHOT_JSON: usize = 32 * 1024 * 1024;
const COLLECTION_TIMEOUT: Duration = Duration::from_secs(300);

pub trait Collector {
    fn collect(&mut self) -> Result<Vec<u8>, AgentError>;
}

pub struct ShellCollector {
    script: PathBuf,
    timeout: Duration,
}
impl ShellCollector {
    pub fn new(script: PathBuf) -> Self {
        Self {
            script,
            timeout: COLLECTION_TIMEOUT,
        }
    }
    pub fn script_for(executable: &Path) -> PathBuf {
        executable
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("linux_inventory.sh")
    }
}
impl Collector for ShellCollector {
    fn collect(&mut self) -> Result<Vec<u8>, AgentError> {
        let mut child = Command::new("/bin/sh")
            .arg(&self.script)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| AgentError::new(ErrorKind::Collector))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AgentError::new(ErrorKind::Collector))?;
        let (sender, receiver) = mpsc::sync_channel(1);
        let reader = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout
                .take((MAX_SNAPSHOT_JSON + 1) as u64)
                .read_to_end(&mut bytes);
            let _ = sender.send((result, bytes));
        });
        let deadline = Instant::now() + self.timeout;
        let status = loop {
            if let Some(status) = child
                .try_wait()
                .map_err(|_| AgentError::new(ErrorKind::Collector))?
            {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(AgentError::new(ErrorKind::Collector));
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let (read, bytes) = receiver
            .recv()
            .map_err(|_| AgentError::new(ErrorKind::Collector))?;
        reader
            .join()
            .map_err(|_| AgentError::new(ErrorKind::Collector))?;
        read.map_err(|_| AgentError::new(ErrorKind::Collector))?;
        if !status.success() || bytes.len() > MAX_SNAPSHOT_JSON {
            return Err(AgentError::new(ErrorKind::Collector));
        }
        Ok(bytes)
    }
}

#[derive(Serialize)]
struct Snapshot<'a> {
    format: &'static str,
    inventory: &'a str,
    captured_at: &'a str,
}

pub struct PreparedSnapshot {
    gzip: Vec<u8>,
}
impl PreparedSnapshot {
    pub fn gzip(&self) -> &[u8] {
        &self.gzip
    }
}
impl fmt::Debug for PreparedSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedSnapshot")
            .field("gzip_length", &self.gzip.len())
            .finish()
    }
}

pub fn prepare_snapshot(
    inventory: Vec<u8>,
    captured_at: String,
) -> Result<PreparedSnapshot, AgentError> {
    DateTime::parse_from_rfc3339(&captured_at).map_err(|_| AgentError::new(ErrorKind::Protocol))?;
    let inventory = String::from_utf8_lossy(&inventory);
    let json = serde_json::to_vec(&Snapshot {
        format: "auditledger-linux-agent/1",
        inventory: &inventory,
        captured_at: &captured_at,
    })
    .map_err(|_| AgentError::new(ErrorKind::Protocol))?;
    if json.len() > MAX_SNAPSHOT_JSON {
        return Err(AgentError::new(ErrorKind::SnapshotTooLarge));
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&json)
        .map_err(|_| AgentError::new(ErrorKind::Collector))?;
    let gzip = encoder
        .finish()
        .map_err(|_| AgentError::new(ErrorKind::Collector))?;
    if gzip.len() > MAX_SNAPSHOT_JSON {
        return Err(AgentError::new(ErrorKind::SnapshotTooLarge));
    }
    Ok(PreparedSnapshot { gzip })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn captured_at_must_be_rfc3339() {
        assert!(prepare_snapshot(Vec::new(), "2026-12-22 01:02:03".into()).is_err());
        assert!(prepare_snapshot(Vec::new(), "2026-12-22T01:02:03Z".into()).is_ok());
    }
    #[test]
    fn prepared_debug_contains_no_inventory() {
        let prepared = prepare_snapshot(
            b"host\tsecret-name\n".to_vec(),
            "2026-12-22T01:02:03Z".into(),
        )
        .unwrap();
        assert!(!format!("{prepared:?}").contains("secret-name"));
    }
}
