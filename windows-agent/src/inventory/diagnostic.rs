use serde::Serialize;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const TRACE_EVENT_LIMIT: usize = 256;
pub const TRACE_BYTE_LIMIT: usize = 128 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct FullInventoryOptions {
    pub output: PathBuf,
    pub deep_local_inventory: bool,
    pub correlation: Option<String>,
}

impl FullInventoryOptions {
    pub fn parse(arguments: &[String]) -> Result<Self, String> {
        if arguments.len() < 3
            || arguments[0] != "full-inventory-once"
            || arguments[1] != "--output"
            || arguments[2].is_empty()
        {
            return Err("invalid full-inventory-once arguments".to_string());
        }
        let mut options = Self {
            output: PathBuf::from(&arguments[2]),
            deep_local_inventory: false,
            correlation: None,
        };
        let mut index = 3;
        while index < arguments.len() {
            match arguments[index].as_str() {
                "--deep-local-inventory" if !options.deep_local_inventory => {
                    options.deep_local_inventory = true;
                    index += 1;
                }
                "--correlation" if options.correlation.is_none() => {
                    let value = arguments
                        .get(index + 1)
                        .filter(|value| is_uuid(value))
                        .ok_or_else(|| "invalid correlation".to_string())?;
                    options.correlation = Some(value.clone());
                    index += 2;
                }
                _ => return Err("invalid full-inventory-once arguments".to_string()),
            }
        }
        Ok(options)
    }
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

pub fn trace_path_for(output: &Path) -> PathBuf {
    let mut path = output.as_os_str().to_os_string();
    path.push(".trace.ndjson");
    PathBuf::from(path)
}

#[derive(Serialize)]
struct Event {
    stage_id: String,
    event: &'static str,
    timestamp: String,
    elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    item_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
}

#[derive(Serialize)]
struct WireEvent<'a> {
    #[serde(flatten)]
    event: &'a Event,
    #[serde(skip_serializing_if = "Option::is_none")]
    correlation: Option<&'a str>,
    dropped: u64,
}

pub struct Trace {
    path: PathBuf,
    correlation: Option<String>,
    started: Instant,
    events: VecDeque<Event>,
    dropped: u64,
}

impl Trace {
    pub fn create(path: &Path, correlation: Option<&str>) -> Result<Self, String> {
        std::fs::File::create(path).map_err(|_| "failed to create inventory trace".to_string())?;
        Ok(Self {
            path: path.to_path_buf(),
            correlation: correlation.map(str::to_string),
            started: Instant::now(),
            events: VecDeque::new(),
            dropped: 0,
        })
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn start(&mut self, stage_id: &str, item_index: Option<usize>) {
        self.emit(Event {
            stage_id: stage_id.to_string(),
            event: "start",
            timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            elapsed_ms: self.elapsed_ms(),
            item_index,
            result: None,
            duration_ms: None,
        });
    }

    fn end(
        &mut self,
        stage_id: &str,
        item_index: Option<usize>,
        result: &'static str,
        duration: std::time::Duration,
    ) {
        self.emit(Event {
            stage_id: stage_id.to_string(),
            event: "end",
            timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            elapsed_ms: self.elapsed_ms(),
            item_index,
            result: Some(result),
            duration_ms: Some(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)),
        });
    }

    fn encoded_len(&self) -> usize {
        self.events
            .iter()
            .map(|event| {
                serde_json::to_vec(&WireEvent {
                    event,
                    correlation: self.correlation.as_deref(),
                    dropped: self.dropped,
                })
                .map_or(TRACE_BYTE_LIMIT + 1, |encoded| encoded.len() + 1)
            })
            .sum()
    }

    fn append(&mut self) {
        let Some(event) = self.events.back() else {
            return;
        };
        let encoded = serde_json::to_vec(&WireEvent {
            event,
            correlation: self.correlation.as_deref(),
            dropped: self.dropped,
        });
        if let Ok(mut encoded) = encoded {
            encoded.push(b'\n');
            if let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(&self.path) {
                let _ = file.write_all(&encoded).and_then(|()| file.flush());
            }
        }
    }

    fn rewrite(&mut self) {
        let encoded = self
            .events
            .iter()
            .map(|event| {
                serde_json::to_vec(&WireEvent {
                    event,
                    correlation: self.correlation.as_deref(),
                    dropped: self.dropped,
                })
                .map(|mut encoded| {
                    encoded.push(b'\n');
                    encoded
                })
            })
            .collect::<Result<Vec<_>, _>>();
        if let Ok(encoded) = encoded {
            if let Ok(mut file) = std::fs::File::create(&self.path) {
                let result = encoded
                    .iter()
                    .try_for_each(|event| file.write_all(event))
                    .and_then(|()| file.flush());
                let _ = result;
            }
        }
    }

    fn emit(&mut self, event: Event) {
        self.events.push_back(event);
        let previous_dropped = self.dropped;
        while self.events.len() > TRACE_EVENT_LIMIT || self.encoded_len() > TRACE_BYTE_LIMIT {
            let _ = self.events.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
        if self.dropped == previous_dropped && self.dropped == 0 {
            self.append();
        } else {
            self.rewrite();
        }
    }

    pub fn stage<T, F>(&mut self, stage_id: &str, item_index: Option<usize>, operation: F) -> T
    where
        F: FnOnce() -> T,
    {
        let started = Instant::now();
        self.start(stage_id, item_index);
        let output = operation();
        self.end(stage_id, item_index, "completed", started.elapsed());
        output
    }

    pub fn stage_result<T, E, F>(
        &mut self,
        stage_id: &str,
        item_index: Option<usize>,
        operation: F,
    ) -> Result<T, E>
    where
        F: FnOnce() -> Result<T, E>,
    {
        let started = Instant::now();
        self.start(stage_id, item_index);
        let output = operation();
        self.end(
            stage_id,
            item_index,
            if output.is_ok() { "ok" } else { "error" },
            started.elapsed(),
        );
        output
    }
}

thread_local! {
    static ACTIVE_TRACE: RefCell<Option<Trace>> = RefCell::new(None);
}

struct ActiveTraceGuard(Option<Trace>);

impl Drop for ActiveTraceGuard {
    fn drop(&mut self) {
        let previous = self.0.take();
        ACTIVE_TRACE.with(|active| {
            *active.borrow_mut() = previous;
        });
    }
}

fn with_active_trace<T, F>(trace: Trace, operation: F) -> T
where
    F: FnOnce() -> T,
{
    let previous = ACTIVE_TRACE.with(|active| active.borrow_mut().replace(trace));
    let _guard = ActiveTraceGuard(previous);
    operation()
}

fn active_start(stage_id: &str, item_index: Option<usize>) {
    ACTIVE_TRACE.with(|active| {
        if let Some(trace) = active.borrow_mut().as_mut() {
            trace.start(stage_id, item_index);
        }
    });
}

fn active_end(stage_id: &str, item_index: Option<usize>, result: &'static str, started: Instant) {
    ACTIVE_TRACE.with(|active| {
        if let Some(trace) = active.borrow_mut().as_mut() {
            trace.end(stage_id, item_index, result, started.elapsed());
        }
    });
}

pub fn stage<T, F>(stage_id: &str, item_index: Option<usize>, operation: F) -> T
where
    F: FnOnce() -> T,
{
    let started = Instant::now();
    active_start(stage_id, item_index);
    let output = operation();
    active_end(stage_id, item_index, "completed", started);
    output
}

pub fn stage_result<T, E, F>(
    stage_id: &str,
    item_index: Option<usize>,
    operation: F,
) -> Result<T, E>
where
    F: FnOnce() -> Result<T, E>,
{
    let started = Instant::now();
    active_start(stage_id, item_index);
    let output = operation();
    active_end(
        stage_id,
        item_index,
        if output.is_ok() { "ok" } else { "error" },
        started,
    );
    output
}

pub fn run_full_inventory<F>(options: &FullInventoryOptions, collect: F) -> Result<(), String>
where
    F: FnOnce(bool) -> Result<Value, String>,
{
    let trace = Trace::create(
        &trace_path_for(&options.output),
        options.correlation.as_deref(),
    )?;
    with_active_trace(trace, || {
        let inventory = collect(options.deep_local_inventory)?;
        let json = serde_json::to_vec_pretty(&inventory)
            .map_err(|_| "failed to encode inventory".to_string())?;
        crate::write_local_output(&options.output, &json)
            .map_err(|_| "failed to write inventory output".to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_PATH: AtomicUsize = AtomicUsize::new(0);

    fn temporary_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "auditledger-full-inventory-diagnostic-{}-{}-{}",
            std::process::id(),
            NEXT_PATH.fetch_add(1, Ordering::Relaxed),
            label
        ))
    }

    fn events(path: &std::path::Path) -> Vec<Value> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn arguments(extra: &[&str]) -> Vec<String> {
        std::iter::once("full-inventory-once")
            .chain(["--output", "inventory.json"])
            .chain(extra.iter().copied())
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn full_inventory_arguments_accept_only_the_diagnostic_contract() {
        let correlation = "123e4567-e89b-42d3-a456-426614174000";
        let options = FullInventoryOptions::parse(&arguments(&[
            "--deep-local-inventory",
            "--correlation",
            correlation,
        ]))
        .unwrap();
        assert!(options.deep_local_inventory);
        assert_eq!(options.correlation.as_deref(), Some(correlation));
        assert_eq!(options.output, std::path::Path::new("inventory.json"));

        let reversed = FullInventoryOptions::parse(&arguments(&[
            "--correlation",
            correlation,
            "--deep-local-inventory",
        ]))
        .unwrap();
        assert!(reversed.deep_local_inventory);

        for invalid in [
            arguments(&["--correlation", "not-a-uuid"]),
            arguments(&["--profile", "secret.json"]),
            arguments(&["--deep-local-inventory", "--deep-local-inventory"]),
            arguments(&["--correlation", correlation, "--correlation", correlation]),
            arguments(&["--poll"]),
            arguments(&["unexpected"]),
        ] {
            assert!(FullInventoryOptions::parse(&invalid).is_err());
        }
    }

    #[test]
    fn diagnostic_entry_point_bypasses_production_and_file_walk() {
        let implementation = include_str!("../bin/auditledger-agent.rs")
            .split("fn full_inventory_once")
            .nth(1)
            .unwrap()
            .split("\nfn main()")
            .next()
            .unwrap();
        assert!(implementation.contains("inventory::full::collect"));
        for forbidden in [
            "run_native",
            "NativeCollector",
            "poll",
            "send",
            "file_walk",
            "Profile",
        ] {
            assert!(!implementation.contains(forbidden), "{}", forbidden);
        }
    }

    #[test]
    fn full_collector_exposes_all_required_stable_boundaries() {
        let full = include_str!("full.rs");
        let native = include_str!("basic/native.rs");
        let audit = include_str!("full/audit.rs");
        for boundary in ["full.collect", "appx.enumerate", "appx.find_users"] {
            assert!(full.contains(boundary), "{}", boundary);
        }
        for boundary in ["basic.once", "services.wmi", "services.evidence"] {
            assert!(native.contains(boundary), "{}", boundary);
        }
        for boundary in [
            "audit.wmi_connect",
            "audit.build",
            "audit.password_policy",
            "audit.firewall",
            "audit.smb",
            "audit.defender",
            "audit.remote_desktop",
            "audit.disk_protection",
            "audit.uac",
            "audit.hardware",
            "audit.services",
            "audit.processes",
            "audit.system_files",
            "audit.local_accounts",
            "process.evidence",
            "system_files.file",
            "system_files.sha256",
        ] {
            assert!(audit.contains(boundary), "{}", boundary);
        }
    }

    #[test]
    fn start_is_flushed_before_a_blocking_fake_and_end_follows_it() {
        let output = temporary_path("flush.json");
        let trace_path = output.with_extension("json.trace.ndjson");
        let mut trace = Trace::create(&trace_path, None).unwrap();
        let returned = trace.stage_result("services.evidence", Some(7), || {
            let visible = events(&trace_path);
            let last = visible.last().unwrap();
            assert_eq!(last["stage_id"], "services.evidence");
            assert_eq!(last["event"], "start");
            assert_eq!(last["item_index"], 7);
            Ok::<_, String>(42)
        });
        assert_eq!(returned.unwrap(), 42);

        let visible = events(&trace_path);
        assert_eq!(visible.len(), 2);
        assert_eq!(visible[0]["event"], "start");
        assert_eq!(visible[1]["event"], "end");
        assert_eq!(visible[1]["stage_id"], "services.evidence");
        assert_eq!(visible[1]["item_index"], 7);
        assert_eq!(visible[1]["result"], "ok");
        assert!(visible[1]["duration_ms"].is_u64());
        assert!(visible.iter().all(|event| event["elapsed_ms"].is_u64()));
        assert!(visible.iter().all(|event| event["timestamp"]
            .as_str()
            .is_some_and(|timestamp| timestamp.ends_with('Z'))));

        let _ = std::fs::remove_file(trace_path);
    }

    #[test]
    fn trace_is_bounded_and_reports_dropped_events() {
        let path = temporary_path("bounded.trace.ndjson");
        let mut trace = Trace::create(&path, None).unwrap();
        for index in 0..600usize {
            trace.stage("process.evidence", Some(index), || {});
        }
        let metadata = std::fs::metadata(&path).unwrap();
        assert!(metadata.len() <= TRACE_BYTE_LIMIT as u64);
        let visible = events(&path);
        assert!(visible.len() <= TRACE_EVENT_LIMIT);
        assert_eq!(visible.last().unwrap()["event"], "end");
        assert_eq!(visible.last().unwrap()["item_index"], 599);
        let dropped = visible.last().unwrap()["dropped"].as_u64().unwrap();
        assert!(dropped > 0);
        assert_eq!(dropped as usize + visible.len(), 1200);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn errors_secrets_paths_and_sids_never_reach_trace() {
        let output = temporary_path("secrets.json");
        let trace_path = trace_path_for(&output);
        let correlation = "123e4567-e89b-42d3-a456-426614174000";
        let options = FullInventoryOptions {
            output: output.clone(),
            deep_local_inventory: true,
            correlation: Some(correlation.to_string()),
        };
        let secret = "synthetic-password-do-not-log";
        let path_secret = r"C:\Users\synthetic-user\private.txt";
        let sid = "S-1-5-21-111-222-333-444";
        let result = run_full_inventory(&options, |_| {
            stage_result("basic.once", None, || {
                Err::<Value, _>(format!("{} {} {}", secret, path_secret, sid))
            })
        });
        assert!(result.is_err());
        let trace = std::fs::read_to_string(&trace_path).unwrap();
        for forbidden in [secret, path_secret, sid] {
            assert!(!trace.contains(forbidden));
        }
        assert!(trace.contains(correlation));
        assert!(!output.exists());
        let _ = std::fs::remove_file(trace_path);
    }

    #[test]
    fn full_inventory_json_is_written_without_diagnostic_fields() {
        let output = temporary_path("unchanged.json");
        let trace_path = trace_path_for(&output);
        let options = FullInventoryOptions {
            output: output.clone(),
            deep_local_inventory: false,
            correlation: None,
        };
        let expected = json!({
            "format": "auditledger-windows-offline/1",
            "inventory": {"software": [], "secret": "preserved-in-output-only"},
            "sections": {"build": {"status": "collected"}},
            "file_walk_only": false
        });
        let collect = expected.clone();
        run_full_inventory(&options, move |deep| {
            assert!(!deep);
            stage_result("full.collect", None, || Ok::<_, String>(collect))
        })
        .unwrap();
        assert_eq!(
            std::fs::read(&output).unwrap(),
            serde_json::to_vec_pretty(&expected).unwrap()
        );
        let trace = std::fs::read_to_string(&trace_path).unwrap();
        assert!(!trace.contains("preserved-in-output-only"));
        assert!(!trace.contains("software"));
        let _ = std::fs::remove_file(output);
        let _ = std::fs::remove_file(trace_path);
    }
}
