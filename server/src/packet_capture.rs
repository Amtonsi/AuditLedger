use crate::auth::AuthError;
use sha2::{Digest, Sha256};
use std::io::Read;

const SNAPLEN: u32 = 96;
const CAPTURE_ERROR: &str =
    "Wireshark не начал захват. Проверьте доступ службы к интерфейсу и драйверу.";

pub(crate) struct Summary {
    pub(crate) packets: u64,
    pub(crate) bytes: u64,
    pub(crate) sha256: String,
}

use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Default)]
struct Progress {
    packets: u64,
    bytes: u64,
    digest: Option<String>,
    partial: bool,
    finished: bool,
}

struct Capture {
    id: String,
    project: String,
    owner: String,
    loopback: bool,
    child: Mutex<Child>,
    progress: Mutex<Progress>,
    finished: Condvar,
    stopping: std::sync::atomic::AtomicBool,
}

impl Capture {
    fn create(
        config: &(PathBuf, String, bool),
        project: &str,
        owner: &str,
    ) -> Result<Arc<Self>, AuthError> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let (dumpcap, interface, loopback) = config;
        let mut command = Command::new(dumpcap);
        command
            .args(["-i", interface, "-p", "-s", "96", "-q", "-P", "-w", "-"])
            .current_dir(dumpcap.parent().unwrap_or_else(|| Path::new(".")))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x00000200);
        }
        let mut child = command
            .spawn()
            .map_err(|_| AuthError::InvalidInput(CAPTURE_ERROR.into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AuthError::InvalidInput(CAPTURE_ERROR.into()))?;
        let seed = format!(
            "{project}:{owner}:{}:{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let hex = format!("{:x}", Sha256::digest(seed.as_bytes()));
        let id = format!(
            "{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        );
        let capture = Arc::new(Self {
            id,
            project: project.into(),
            owner: owner.into(),
            loopback: *loopback,
            child: Mutex::new(child),
            progress: Mutex::new(Progress::default()),
            finished: Condvar::new(),
            stopping: std::sync::atomic::AtomicBool::new(false),
        });
        let reader = Arc::clone(&capture);
        thread::Builder::new()
            .name("wireshark-capture".into())
            .spawn(move || reader.read(stdout))
            .map_err(|_| AuthError::InvalidInput(CAPTURE_ERROR.into()))?;
        Ok(capture)
    }

    fn read(&self, stdout: impl Read) {
        let result = summarize(stdout);
        let mut status = self.child.lock().unwrap_or_else(|error| error.into_inner());
        let exit = loop {
            match status.try_wait() {
                Ok(Some(code)) => break Some(code),
                Ok(None) => {
                    drop(status);
                    thread::sleep(Duration::from_millis(20));
                    status = self.child.lock().unwrap_or_else(|error| error.into_inner());
                }
                Err(_) => break None,
            }
        };
        drop(status);
        let mut progress = self
            .progress
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match result {
            Ok(summary) => {
                progress.packets = summary.packets;
                progress.bytes = summary.bytes;
                progress.digest = Some(summary.sha256);
                progress.partial = self.stopping.load(Ordering::Acquire) == false
                    || exit.is_none_or(|code| !code.success());
            }
            Err(_) => {
                progress.partial = true;
                if exit.is_none() {
                    let _ = self
                        .child
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .kill();
                }
            }
        }
        progress.finished = true;
        self.finished.notify_all();
    }

    fn wait(&self, seconds: u64) -> bool {
        let progress = self
            .progress
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let (progress, _) = self
            .finished
            .wait_timeout_while(progress, Duration::from_secs(seconds), |progress| {
                !progress.finished
            })
            .unwrap_or_else(|error| error.into_inner());
        progress.finished
    }

    fn stop(&self) -> Result<(), AuthError> {
        if self
            .progress
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .finished
        {
            return Ok(());
        }
        self.stopping.store(true, Ordering::Release);
        let running = self
            .child
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .try_wait()
            .ok()
            .flatten()
            .is_none();
        if running {
            if !stop_process(
                self.child
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .id(),
            ) {
                let _ = self
                    .child
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .kill();
            }
        }
        if !self.wait(4) {
            let _ = self
                .child
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .kill();
            if !self.wait(2) {
                return Err(AuthError::InvalidInput(
                    "Процесс захвата ещё завершается. Повторите попытку.".into(),
                ));
            }
        }
        Ok(())
    }

    fn status(&self) -> Value {
        let progress = self
            .progress
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        json!({"id": self.id, "owner": self.owner, "loopback": self.loopback,
            "finished": progress.finished, "packets": progress.packets, "size": progress.bytes})
    }

    fn result(&self) -> Result<(Value, String), AuthError> {
        let progress = self
            .progress
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let digest = progress
            .digest
            .clone()
            .ok_or_else(|| AuthError::InvalidInput(CAPTURE_ERROR.into()))?;
        Ok((
            json!({"packets": progress.packets, "capture_bytes": progress.bytes,
            "capture_status": if progress.partial { "partial" } else { "stopped" }}),
            digest,
        ))
    }
}

fn current() -> &'static Mutex<Option<Arc<Capture>>> {
    static CURRENT: OnceLock<Mutex<Option<Arc<Capture>>>> = OnceLock::new();
    CURRENT.get_or_init(|| Mutex::new(None))
}

pub(crate) fn configuration() -> Option<(PathBuf, String, bool)> {
    #[cfg(windows)]
    {
        let root = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let dumpcap = root.join("Wireshark/dumpcap.exe");
        let default = r"\Device\NPF_Loopback".to_owned();
        let interface =
            std::env::var("AUDIT_WIRESHARK_INTERFACE").unwrap_or_else(|_| default.clone());
        let valid = interface == default
            || (interface
                .strip_prefix(r"\Device\NPF_{")
                .and_then(|value| value.strip_suffix('}'))
                .is_some_and(|guid| {
                    guid.len() == 36
                        && guid
                            .bytes()
                            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
                }));
        return (valid && dumpcap.is_file())
            .then(|| (dumpcap, interface.clone(), interface == default));
    }
    #[cfg(not(windows))]
    {
        let dumpcap = PathBuf::from("/usr/bin/dumpcap");
        let interface = std::env::var("AUDIT_WIRESHARK_INTERFACE").unwrap_or_else(|_| "lo".into());
        let valid = interface != "any"
            && !interface.is_empty()
            && interface.len() <= 32
            && interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte));
        (valid && dumpcap.is_file()).then(|| (dumpcap, interface.clone(), interface == "lo"))
    }
}

pub(crate) fn start(project: &str, owner: &str) -> Result<(), AuthError> {
    let config = configuration().ok_or_else(|| {
        AuthError::InvalidInput(
            "Захват недоступен. Проверьте установку Wireshark и настройку интерфейса сервера."
                .into(),
        )
    })?;
    let mut current = current().lock().unwrap_or_else(|error| error.into_inner());
    if current.as_ref().is_some_and(|capture| {
        !capture
            .progress
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .finished
            || capture
                .progress
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .digest
                .is_some()
    }) {
        return Err(AuthError::InvalidInput(
            "Сначала завершите текущий захват и сохраните сводку.".into(),
        ));
    }
    *current = Some(Capture::create(&config, project, owner)?);
    Ok(())
}

pub(crate) fn status(project: &str) -> Option<Value> {
    let current = current().lock().unwrap_or_else(|error| error.into_inner());
    current
        .as_ref()
        .filter(|capture| capture.project == project)
        .map(|capture| capture.status())
}

pub(crate) fn finish(
    project: &str,
    id: &str,
    actor: &str,
    administrator: bool,
) -> Result<(Value, String), AuthError> {
    let capture = {
        let current = current().lock().unwrap_or_else(|error| error.into_inner());
        let capture = current
            .as_ref()
            .filter(|capture| capture.project == project && capture.id == id)
            .cloned()
            .ok_or_else(|| {
                AuthError::InvalidInput("Этот захват уже завершён или недоступен.".into())
            })?;
        if capture.owner != actor && !administrator {
            return Err(AuthError::InvalidInput(
                "Завершить захват может его автор или администратор проекта.".into(),
            ));
        }
        capture
    };
    capture.stop()?;
    let result = capture.result()?;
    *current().lock().unwrap_or_else(|error| error.into_inner()) = None;
    Ok(result)
}

#[cfg(windows)]
fn stop_process(process: u32) -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
    }
    unsafe { GenerateConsoleCtrlEvent(1, process) != 0 }
}

#[cfg(not(windows))]
fn stop_process(process: u32) -> bool {
    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }
    unsafe { kill(process as i32, 2) == 0 }
}

fn summarize(mut stream: impl Read) -> Result<Summary, AuthError> {
    let mut header = [0u8; 24];
    stream
        .read_exact(&mut header)
        .map_err(|_| AuthError::InvalidInput(CAPTURE_ERROR.into()))?;
    let little = match &header[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => false,
        _ => return Err(AuthError::InvalidInput(CAPTURE_ERROR.into())),
    };
    let number = |bytes: &[u8]| {
        if little {
            u32::from_le_bytes(bytes.try_into().expect("four bytes"))
        } else {
            u32::from_be_bytes(bytes.try_into().expect("four bytes"))
        }
    };
    let limit = number(&header[16..20]);
    if limit == 0 || limit > SNAPLEN {
        return Err(AuthError::InvalidInput(CAPTURE_ERROR.into()));
    }
    let mut digest = Sha256::new();
    digest.update(header);
    let mut packets = 0u64;
    let mut bytes = 24u64;
    loop {
        let mut record = [0u8; 16];
        let mut read = 0usize;
        while read < record.len() {
            match stream.read(&mut record[read..]) {
                Ok(0) if read == 0 => {
                    return Ok(Summary {
                        packets,
                        bytes,
                        sha256: format!("{:x}", digest.finalize()),
                    });
                }
                Ok(0) => {
                    return Err(AuthError::InvalidInput(
                        "Последняя запись захвата неполная.".into(),
                    ));
                }
                Ok(count) => read += count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(AuthError::InvalidInput(CAPTURE_ERROR.into())),
            }
        }
        let captured = number(&record[8..12]);
        let original = number(&record[12..16]);
        if captured > limit || captured > original {
            return Err(AuthError::InvalidInput(
                "Получена некорректная запись захвата.".into(),
            ));
        }
        let mut packet = vec![0u8; captured as usize];
        stream
            .read_exact(&mut packet)
            .map_err(|_| AuthError::InvalidInput("Последняя запись захвата неполная.".into()))?;
        digest.update(record);
        digest.update(&packet);
        packets += 1;
        bytes += 16 + u64::from(captured);
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};
    use std::io::Cursor;

    fn fixture(packets: usize) -> (Vec<u8>, String) {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&4u16.to_le_bytes());
        bytes.extend_from_slice(&0i32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&96u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        let mut digest = Sha256::new();
        digest.update(&bytes);
        for index in 0..packets {
            let payload = [index as u8; 16];
            let mut record = Vec::new();
            record.extend_from_slice(&(index as u32).to_le_bytes());
            record.extend_from_slice(&0u32.to_le_bytes());
            record.extend_from_slice(&16u32.to_le_bytes());
            record.extend_from_slice(&16u32.to_le_bytes());
            digest.update(&record);
            digest.update(payload);
            bytes.extend_from_slice(&record);
            bytes.extend_from_slice(&payload);
        }
        (bytes, format!("{:x}", digest.finalize()))
    }

    #[test]
    fn summarizes_every_packet_and_hashes_the_complete_stream() {
        let (bytes, expected) = fixture(1500);
        let summary = super::summarize(Cursor::new(bytes.clone())).unwrap();
        assert_eq!(summary.packets, 1500);
        assert_eq!(summary.bytes, bytes.len() as u64);
        assert_eq!(summary.sha256, expected);
    }
}
