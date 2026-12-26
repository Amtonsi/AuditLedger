use crate::config::{Endpoint, Profile};
use crate::diagnostic::{
    AttemptSink, DiagnosticStage, ErrorCategory, IgnoreDiagnostics, LastAttempt,
};
use crate::file_walk::{self, Cursor, WalkOutcome, WalkRoot};
use crate::https::{self, ClientError, ClientErrorKind, PollOutcome, ResultOutcome};
use crate::inventory::basic::{self, BasicInventory, OsFacts};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct RunLimits {
    pub max_passes: usize,
    pub max_duration: Duration,
}

impl Default for RunLimits {
    fn default() -> Self {
        Self {
            max_passes: 10000,
            max_duration: Duration::from_secs(110 * 60),
        }
    }
}

#[derive(Debug)]
pub struct WalkRun {
    pub passes: usize,
    pub selected_port: u16,
    pub pending_request: bool,
}

pub trait AgentTransport {
    fn poll(
        &mut self,
        profile: &Profile,
        primary: &Endpoint,
        fallback: Option<Endpoint>,
    ) -> Result<PollOutcome, ClientError>;
    fn send(
        &mut self,
        profile: &Profile,
        primary: &Endpoint,
        fallback: Option<Endpoint>,
        request: &str,
        gzip: &[u8],
    ) -> Result<ResultOutcome, ClientError>;
}

pub struct HttpsTransport;

impl AgentTransport for HttpsTransport {
    fn poll(
        &mut self,
        profile: &Profile,
        primary: &Endpoint,
        fallback: Option<Endpoint>,
    ) -> Result<PollOutcome, ClientError> {
        https::poll_once(profile, primary, fallback)
    }

    fn send(
        &mut self,
        profile: &Profile,
        primary: &Endpoint,
        fallback: Option<Endpoint>,
        request: &str,
        gzip: &[u8],
    ) -> Result<ResultOutcome, ClientError> {
        https::send_result(profile, primary, fallback, request, gzip)
    }
}

pub trait SnapshotCollector {
    fn collect_snapshot(&mut self, cursor: Option<&Cursor>) -> Result<Value, String>;
}

pub struct NativeCollector {
    base: Option<Value>,
    os: Option<OsFacts>,
    roots: Vec<WalkRoot>,
    stamp: String,
    pass_seconds: u64,
    pass_in_run: u64,
    seen_products: file_walk::SeenProducts,
}

impl NativeCollector {
    #[cfg(windows)]
    pub fn new(deep_local_inventory: bool) -> Result<Self, String> {
        let os = basic::native::collect_os_facts()?;
        let roots = file_walk::fixed_roots()?;
        let stamp = file_walk::disk_stamp(&os.host, &os.build, os.revision, &roots);
        Ok(Self {
            base: None,
            os: Some(os),
            roots,
            stamp,
            pass_seconds: if deep_local_inventory { 45 } else { 420 },
            pass_in_run: 0,
            seen_products: Default::default(),
        })
    }

    #[cfg(windows)]
    fn full_base() -> Result<Value, String> {
        crate::inventory::full::collect(true)
    }
}

#[cfg(windows)]
impl SnapshotCollector for NativeCollector {
    fn collect_snapshot(&mut self, cursor: Option<&Cursor>) -> Result<Value, String> {
        if cursor.is_some() && self.stamp.is_empty() {
            return Err("file walk scope is not initialized".to_string());
        }
        if let Some(cursor) = cursor {
            if !self.stamp.is_empty() && !cursor.resumes(&self.roots, &self.stamp) {
                return Err("file walk cursor does not match the operation scope".to_string());
            }
            if self.stamp.is_empty()
                && self.roots.get(cursor.root).map(|root| root.path.as_str())
                    != cursor.frames.first().map(|frame| frame.path.as_str())
            {
                return Err("file walk cursor does not match the operation scope".to_string());
            }
        }
        if self.os.is_none() {
            self.os = Some(basic::native::collect_os_facts()?);
        }
        if self.stamp.is_empty() {
            let os = self.os.as_ref().unwrap();
            self.stamp = file_walk::disk_stamp(&os.host, &os.build, os.revision, &self.roots);
        }
        if cursor
            .map(|cursor| !cursor.resumes(&self.roots, &self.stamp))
            .unwrap_or(false)
        {
            return Err("file walk cursor does not match the operation scope".to_string());
        }
        let resumed = cursor.is_some();
        let walk = file_walk::collect_pass_with_seen(
            &self.roots,
            &self.stamp,
            cursor,
            file_walk::WalkLimits::seconds(self.pass_seconds),
            &mut self.seen_products,
        )?;
        let base = if resumed {
            base_modern_snapshot(basic::assemble_full_inventory(
                self.os.clone().unwrap(),
                Vec::new(),
                Default::default(),
                Ok(Vec::new()),
            ))
        } else {
            if self.base.is_none() {
                self.base = Some(Self::full_base()?);
            }
            self.base.clone().unwrap()
        };
        let mut snapshot = build_modern_snapshot(base, walk, &self.stamp);
        self.pass_in_run = self.pass_in_run.saturating_add(1);
        snapshot["inventory"]["file_walk_progress"]["pass_in_run"] = json!(self.pass_in_run);
        Ok(snapshot)
    }
}

#[cfg(not(windows))]
impl SnapshotCollector for NativeCollector {
    fn collect_snapshot(&mut self, _cursor: Option<&Cursor>) -> Result<Value, String> {
        Err("native file walk requires Windows".to_string())
    }
}

pub fn base_modern_snapshot(inventory: BasicInventory) -> Value {
    let mut snapshot = json!({
        "format": "auditledger-windows-offline/1",
        "platform": "windows",
        "captured_at": chrono::Utc::now().to_rfc3339(),
        "inventory": inventory,
        "sections": {},
        "file_walk_only": false,
    });
    snapshot["inventory"]["program_files"] = crate::inventory::basic::program_files_facts();
    snapshot["inventory"]["registry_facts"] = crate::inventory::basic::registry_facts();
    snapshot["inventory"]["java_home"] = crate::inventory::basic::java_home_fact().into();
    snapshot["inventory"]["thunderbird_home"] =
        crate::inventory::basic::thunderbird_home_fact().into();
    snapshot["inventory"]["firefox_home"] = crate::inventory::basic::firefox_home_fact();
    crate::inventory::basic::nodejs::append_facts(&mut snapshot);
    snapshot
}

pub fn build_modern_snapshot(mut base: Value, walk: WalkOutcome, stamp: &str) -> Value {
    let files = json!({
        "status": if walk.errors > 0 || walk.limited || walk.records_limited || walk.next.is_some() { "partial" } else { "complete" },
        "records": walk.software.len(),
        "errors": walk.errors,
        "access_denied": walk.access_denied,
        "failures": walk.failures,
        "failures_dropped": walk.failures_dropped,
        "limited": walk.limited || walk.records_limited || walk.next.is_some(),
        "records_limited": walk.records_limited,
        "all_local_disks": true,
        "roots": walk.roots,
        "files_seen": walk.files_seen,
        "directories_seen": walk.directories_seen,
        "binaries_seen": walk.binaries_seen,
        "reparse_skipped": walk.reparse_skipped,
        "resumed": walk.resumed,
        "continuation_pending": walk.next.is_some(),
    });
    let resumed = walk.resumed;
    base["captured_at"] = json!(chrono::Utc::now().to_rfc3339());
    base["file_walk_only"] = json!(resumed);
    if resumed {
        base["sections"] = json!({});
        base["inventory"]["software"] = serde_json::to_value(walk.software).unwrap();
        base["inventory"]["updates"] = json!([]);
        base["inventory"]["software_coverage"] = json!({});
    } else {
        let software = base["inventory"]["software"].as_array_mut().unwrap();
        software.extend(
            walk.software
                .into_iter()
                .map(|record| serde_json::to_value(record).unwrap()),
        );
    }
    base["inventory"]["software_coverage"]["files"] = files;
    let mut textfilecontent = base["inventory"]["textfilecontent54"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    for (path, evidence) in walk.textfilecontent54 {
        textfilecontent.insert(path, evidence);
    }
    base["inventory"]["textfilecontent54"] = json!(textfilecontent);
    base["inventory"]["file_walk_progress"] = json!({
        "stamp": stamp,
        "resumed": walk.resumed,
        "next": walk.next,
        "stop_reason": walk.stop_reason,
        "directory_batches": walk.directory_batches,
        "directory_entries_scanned": walk.directory_entries_scanned,
        "elapsed_ms": walk.elapsed_ms,
        "workers": {
            "configured": walk.worker_count,
            "maximum": file_walk::MAX_WALK_WORKERS,
            "queue_capacity": walk.worker_queue_capacity,
            "max_in_flight": walk.max_in_flight,
            "entry_tasks": walk.entry_tasks,
        },
        "stages_ms": {
            "directory_metadata": walk.directory_metadata_ms,
            "enumeration": walk.enumeration_ms,
            "entry_metadata": walk.entry_metadata_ms,
            "textfilecontent": walk.textfilecontent_ms,
            "evidence": walk.evidence_ms,
            "dispatch_wait": walk.dispatch_wait_ms,
            "result_wait": walk.result_wait_ms,
        },
        "pe": {
            "files_opened": walk.pe_files_opened,
            "open_skipped": walk.pe_open_skipped,
        },
        "limits": {
            "directory_entries": walk.directory_entry_limit,
            "records": walk.record_limit,
        },
        "effective_directory_entries": walk.directory_entry_limit,
        "effective_records": walk.record_limit,
    });
    base
}

pub fn gzip_snapshot(snapshot: &Value) -> Result<Vec<u8>, String> {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;
    let json = serde_json::to_vec(snapshot).map_err(|_| "failed to encode snapshot".to_string())?;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&json)
        .map_err(|_| "failed to compress snapshot".to_string())?;
    encoder
        .finish()
        .map_err(|_| "failed to compress snapshot".to_string())
}

fn response_error(port: u16) -> ClientError {
    ClientError {
        kind: ClientErrorKind::Response,
        selected_port: Some(port),
        http_status: None,
    }
}

fn diagnosed_client_error(
    diagnostics: &mut dyn AttemptSink,
    stage: DiagnosticStage,
    error: ClientError,
    gzip_bytes: Option<usize>,
    pass_in_run: Option<u64>,
) -> ClientError {
    diagnostics.record(LastAttempt::from_client_error(
        stage,
        &error,
        gzip_bytes,
        pass_in_run,
    ));
    error
}

fn diagnosed_local_error(
    diagnostics: &mut dyn AttemptSink,
    stage: DiagnosticStage,
    category: ErrorCategory,
    port: u16,
    gzip_bytes: Option<usize>,
    pass_in_run: Option<u64>,
) -> ClientError {
    diagnostics.record(LastAttempt::new(stage, category, gzip_bytes, pass_in_run));
    response_error(port)
}

fn poll_with_retry<T: AgentTransport>(
    transport: &mut T,
    profile: &Profile,
    primary: &Endpoint,
    fallback: Option<Endpoint>,
) -> Result<PollOutcome, ClientError> {
    match transport.poll(profile, primary, fallback.clone()) {
        Err(error) if error.kind == ClientErrorKind::Response => {
            std::thread::sleep(Duration::from_secs(
                crate::service::POLL_DELAY_SECONDS as u64,
            ));
            transport.poll(profile, primary, fallback)
        }
        result => result,
    }
}

fn send_with_retry<T: AgentTransport>(
    transport: &mut T,
    profile: &Profile,
    primary: &Endpoint,
    fallback: Option<Endpoint>,
    request: &str,
    gzip: &[u8],
) -> Result<ResultOutcome, ClientError> {
    match transport.send(profile, primary, fallback.clone(), request, gzip) {
        Err(error) if error.kind == ClientErrorKind::Response => {
            std::thread::sleep(Duration::from_secs(
                crate::service::POLL_DELAY_SECONDS as u64,
            ));
            transport.send(profile, primary, fallback, request, gzip)
        }
        result => result,
    }
}

pub fn run_file_walk<T: AgentTransport, C: SnapshotCollector>(
    transport: &mut T,
    collector: &mut C,
    profile: &Profile,
    primary: &Endpoint,
    fallback: Option<Endpoint>,
) -> Result<WalkRun, ClientError> {
    let mut diagnostics = IgnoreDiagnostics;
    run_file_walk_with_first(
        transport,
        collector,
        profile,
        primary,
        fallback,
        RunLimits::default(),
        None,
        &mut diagnostics,
    )
}

pub fn run_file_walk_with_limits<T: AgentTransport, C: SnapshotCollector>(
    transport: &mut T,
    collector: &mut C,
    profile: &Profile,
    primary: &Endpoint,
    fallback: Option<Endpoint>,
    limits: RunLimits,
) -> Result<WalkRun, ClientError> {
    let mut diagnostics = IgnoreDiagnostics;
    run_file_walk_with_first(
        transport,
        collector,
        profile,
        primary,
        fallback,
        limits,
        None,
        &mut diagnostics,
    )
}

fn run_file_walk_with_first<T: AgentTransport, C: SnapshotCollector>(
    transport: &mut T,
    collector: &mut C,
    profile: &Profile,
    primary: &Endpoint,
    fallback: Option<Endpoint>,
    limits: RunLimits,
    first: Option<PollOutcome>,
    diagnostics: &mut dyn AttemptSink,
) -> Result<WalkRun, ClientError> {
    if limits.max_passes == 0 || limits.max_duration.is_zero() {
        return Err(diagnosed_local_error(
            diagnostics,
            DiagnosticStage::Poll,
            ErrorCategory::Timeout,
            primary.port,
            None,
            None,
        ));
    }
    let started = Instant::now();
    let mut expected: Option<(String, Cursor)> = None;
    let mut first = first;
    for pass in 0..limits.max_passes {
        if started.elapsed() >= limits.max_duration {
            return Err(diagnosed_local_error(
                diagnostics,
                if pass == 0 {
                    DiagnosticStage::Poll
                } else {
                    DiagnosticStage::Continuation
                },
                ErrorCategory::Timeout,
                primary.port,
                None,
                if pass == 0 { None } else { Some(pass as u64) },
            ));
        }
        let polled = match first.take() {
            Some(polled) => polled,
            None => {
                poll_with_retry(transport, profile, primary, fallback.clone()).map_err(|error| {
                    diagnosed_client_error(
                        diagnostics,
                        if pass == 0 {
                            DiagnosticStage::Poll
                        } else {
                            DiagnosticStage::Continuation
                        },
                        error,
                        None,
                        if pass == 0 { None } else { Some(pass as u64) },
                    )
                })?
            }
        };
        let selected_port = polled.selected_port;
        let Some(request) = polled.request else {
            if expected.is_some() {
                return Err(diagnosed_local_error(
                    diagnostics,
                    DiagnosticStage::Continuation,
                    ErrorCategory::Protocol,
                    selected_port,
                    None,
                    Some(pass as u64),
                ));
            }
            diagnostics.record(LastAttempt::new(
                DiagnosticStage::Poll,
                ErrorCategory::None,
                None,
                None,
            ));
            return Ok(WalkRun {
                passes: pass,
                selected_port,
                pending_request: false,
            });
        };
        let pass_in_run = Some(pass as u64 + 1);
        let cursor = file_walk::parse_cursor(polled.file_walk.as_ref()).map_err(|_| {
            diagnosed_local_error(
                diagnostics,
                DiagnosticStage::Poll,
                ErrorCategory::Protocol,
                selected_port,
                None,
                pass_in_run,
            )
        })?;
        if let Some((previous_request, expected_cursor)) = &expected {
            if &request == previous_request || cursor.as_ref() != Some(expected_cursor) {
                return Err(diagnosed_local_error(
                    diagnostics,
                    DiagnosticStage::Continuation,
                    ErrorCategory::Protocol,
                    selected_port,
                    None,
                    pass_in_run,
                ));
            }
        }
        let snapshot = collector.collect_snapshot(cursor.as_ref()).map_err(|_| {
            diagnosed_local_error(
                diagnostics,
                DiagnosticStage::Collect,
                ErrorCategory::Collection,
                selected_port,
                None,
                pass_in_run,
            )
        })?;
        let next = file_walk::parse_cursor(
            snapshot
                .pointer("/inventory/file_walk_progress/next")
                .and_then(|value| if value.is_null() { None } else { Some(value) }),
        )
        .map_err(|_| {
            diagnosed_local_error(
                diagnostics,
                DiagnosticStage::Collect,
                ErrorCategory::Protocol,
                selected_port,
                None,
                pass_in_run,
            )
        })?;
        if next.is_some() && next == cursor {
            return Err(diagnosed_local_error(
                diagnostics,
                DiagnosticStage::Continuation,
                ErrorCategory::Protocol,
                selected_port,
                None,
                pass_in_run,
            ));
        }
        let gzip = gzip_snapshot(&snapshot).map_err(|_| {
            diagnosed_local_error(
                diagnostics,
                DiagnosticStage::Gzip,
                ErrorCategory::Compression,
                selected_port,
                None,
                pass_in_run,
            )
        })?;
        let saved = send_with_retry(
            transport,
            profile,
            primary,
            fallback.clone(),
            &request,
            &gzip,
        )
        .map_err(|error| {
            diagnosed_client_error(
                diagnostics,
                DiagnosticStage::Send,
                error,
                Some(gzip.len()),
                pass_in_run,
            )
        })?;
        if saved.continuation {
            if next.is_none() {
                return Err(diagnosed_local_error(
                    diagnostics,
                    DiagnosticStage::Continuation,
                    ErrorCategory::Protocol,
                    selected_port,
                    Some(gzip.len()),
                    pass_in_run,
                ));
            }
            diagnostics.record(LastAttempt::new(
                DiagnosticStage::Continuation,
                ErrorCategory::None,
                Some(gzip.len()),
                pass_in_run,
            ));
            expected = Some((request, next.unwrap()));
            std::thread::sleep(Duration::from_secs(
                crate::service::CONTINUATION_DELAY_SECONDS,
            ));
        } else {
            if next.is_some() {
                return Err(diagnosed_local_error(
                    diagnostics,
                    DiagnosticStage::Continuation,
                    ErrorCategory::Protocol,
                    selected_port,
                    Some(gzip.len()),
                    pass_in_run,
                ));
            }
            diagnostics.record(LastAttempt::new(
                DiagnosticStage::Send,
                ErrorCategory::None,
                Some(gzip.len()),
                pass_in_run,
            ));
            return Ok(WalkRun {
                passes: pass + 1,
                selected_port: saved.selected_port,
                pending_request: false,
            });
        }
    }
    Err(diagnosed_local_error(
        diagnostics,
        DiagnosticStage::Continuation,
        ErrorCategory::Timeout,
        primary.port,
        None,
        Some(limits.max_passes as u64),
    ))
}

#[cfg(windows)]
pub fn run_native(
    profile: &Profile,
    primary: &Endpoint,
    fallback: Option<Endpoint>,
    deep_local_inventory: bool,
) -> Result<WalkRun, ClientError> {
    let mut diagnostics = IgnoreDiagnostics;
    run_native_with_diagnostics(
        profile,
        primary,
        fallback,
        deep_local_inventory,
        &mut diagnostics,
    )
}

#[cfg(windows)]
pub(crate) fn run_native_with_diagnostics(
    profile: &Profile,
    primary: &Endpoint,
    fallback: Option<Endpoint>,
    deep_local_inventory: bool,
    diagnostics: &mut dyn AttemptSink,
) -> Result<WalkRun, ClientError> {
    let mut transport = HttpsTransport;
    let first =
        poll_with_retry(&mut transport, profile, primary, fallback.clone()).map_err(|error| {
            diagnosed_client_error(diagnostics, DiagnosticStage::Poll, error, None, None)
        })?;
    let selected_port = first.selected_port;
    if first.request.is_none() {
        diagnostics.record(LastAttempt::new(
            DiagnosticStage::Poll,
            ErrorCategory::None,
            None,
            None,
        ));
        return Ok(WalkRun {
            passes: 0,
            selected_port,
            pending_request: false,
        });
    }
    let mut collector = NativeCollector::new(deep_local_inventory).map_err(|_| {
        diagnosed_local_error(
            diagnostics,
            DiagnosticStage::Collect,
            ErrorCategory::Collection,
            selected_port,
            None,
            Some(1),
        )
    })?;
    run_file_walk_with_first(
        &mut transport,
        &mut collector,
        profile,
        primary,
        fallback,
        RunLimits::default(),
        Some(first),
        diagnostics,
    )
}

#[cfg(not(windows))]
pub fn run_native(
    _profile: &Profile,
    primary: &Endpoint,
    _fallback: Option<Endpoint>,
    _deep_local_inventory: bool,
) -> Result<WalkRun, ClientError> {
    Err(response_error(primary.port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file_walk::{CursorFrame, WalkFailure};
    use crate::inventory::basic::OsFacts;
    use flate2::read::GzDecoder;
    use std::collections::VecDeque;
    use std::io::Read;

    const REQUEST_ONE: &str = "123e4567-e89b-42d3-a456-426614174000";
    const REQUEST_TWO: &str = "123e4567-e89b-42d3-a456-426614174001";
    const STAMP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn profile() -> Profile {
        Profile {
            id: "agent".into(),
            credential: "credential".into(),
            hostname: "host".into(),
            platform: "windows".into(),
            server_ca: String::new(),
            server: None,
            fallback_port: None,
        }
    }

    fn endpoint() -> Endpoint {
        crate::config::parse_endpoint("https://192.0.2.10", None)
            .unwrap()
            .0
    }

    fn cursor_after(after: &str) -> Cursor {
        Cursor {
            version: 1,
            stamp: STAMP.into(),
            root: 0,
            frames: vec![
                CursorFrame {
                    path: "C:\\".into(),
                    after: "app".into(),
                },
                CursorFrame {
                    path: "C:\\app".into(),
                    after: after.into(),
                },
            ],
        }
    }

    fn cursor() -> Cursor {
        cursor_after("a.exe")
    }

    fn poll(request: &str, cursor: Option<Cursor>) -> PollOutcome {
        PollOutcome {
            request: Some(request.into()),
            file_walk: Some(
                cursor.map_or_else(|| json!({}), |value| serde_json::to_value(value).unwrap()),
            ),
            selected_port: 443,
        }
    }

    fn snapshot(next: Option<Cursor>, resumed: bool) -> Value {
        json!({
            "format":"auditledger-windows-offline/1", "platform":"windows", "captured_at":"2026-12-16T00:00:00Z",
            "file_walk_only":resumed, "sections":if resumed {json!({})} else {json!({"services":{"status":"collected","value":{"entries":[]}}})},
            "inventory":{
                "platform":"windows", "host":"HOST", "os":"Windows 11", "release":"10.0.26100", "build":"26100", "architecture":"64-bit", "role":"workstation", "product_type":1,
                "software":[], "software_coverage":{"files":{"status":if next.is_some(){"partial"}else{"complete"},"all_local_disks":true,"records":0}},
                "file_walk_progress":{"stamp":STAMP,"resumed":resumed,"next":next}
            }
        })
    }

    struct FakeTransport {
        polls: VecDeque<Result<PollOutcome, ClientError>>,
        sends: VecDeque<Result<ResultOutcome, ClientError>>,
        requests: Vec<String>,
        snapshots: Vec<Value>,
        gzip_sizes: Vec<usize>,
        gzip_payloads: Vec<Vec<u8>>,
    }

    impl AgentTransport for FakeTransport {
        fn poll(
            &mut self,
            _profile: &Profile,
            _primary: &Endpoint,
            _fallback: Option<Endpoint>,
        ) -> Result<PollOutcome, ClientError> {
            self.polls.pop_front().unwrap()
        }

        fn send(
            &mut self,
            _profile: &Profile,
            _primary: &Endpoint,
            _fallback: Option<Endpoint>,
            request: &str,
            gzip: &[u8],
        ) -> Result<ResultOutcome, ClientError> {
            self.requests.push(request.into());
            self.gzip_sizes.push(gzip.len());
            self.gzip_payloads.push(gzip.to_vec());
            let mut decoder = GzDecoder::new(gzip);
            let mut bytes = Vec::new();
            decoder.read_to_end(&mut bytes).unwrap();
            self.snapshots.push(serde_json::from_slice(&bytes).unwrap());
            self.sends.pop_front().unwrap()
        }
    }

    struct FakeCollector {
        snapshots: VecDeque<Value>,
        cursors: Vec<Option<Cursor>>,
    }

    impl SnapshotCollector for FakeCollector {
        fn collect_snapshot(&mut self, cursor: Option<&Cursor>) -> Result<Value, String> {
            self.cursors.push(cursor.cloned());
            self.snapshots
                .pop_front()
                .ok_or_else(|| "unexpected collection".into())
        }
    }

    fn transport(
        polls: Vec<Result<PollOutcome, ClientError>>,
        sends: Vec<Result<ResultOutcome, ClientError>>,
    ) -> FakeTransport {
        FakeTransport {
            polls: polls.into(),
            sends: sends.into(),
            requests: Vec::new(),
            snapshots: Vec::new(),
            gzip_sizes: Vec::new(),
            gzip_payloads: Vec::new(),
        }
    }

    fn saved(continuation: bool) -> ResultOutcome {
        ResultOutcome {
            continuation,
            selected_port: 443,
        }
    }

    #[test]
    fn first_pass_and_resume_send_modern_gzip_and_new_receipts() {
        let next = cursor();
        let mut transport = transport(
            vec![
                Ok(poll(REQUEST_ONE, None)),
                Ok(poll(REQUEST_TWO, Some(next.clone()))),
            ],
            vec![Ok(saved(true)), Ok(saved(false))],
        );
        let mut collector = FakeCollector {
            snapshots: vec![snapshot(Some(next.clone()), false), snapshot(None, true)].into(),
            cursors: Vec::new(),
        };
        let result = run_file_walk(
            &mut transport,
            &mut collector,
            &profile(),
            &endpoint(),
            None,
        )
        .unwrap();
        assert_eq!(result.passes, 2);
        assert!(!result.pending_request);
        assert_eq!(collector.cursors, vec![None, Some(next)]);
        assert_eq!(transport.requests, vec![REQUEST_ONE, REQUEST_TWO]);
        assert_eq!(
            transport.snapshots[0]["format"],
            "auditledger-windows-offline/1"
        );
        assert_eq!(transport.snapshots[0]["file_walk_only"], false);
        assert_eq!(
            transport.snapshots[0]["sections"]["services"]["status"],
            "collected"
        );
        assert_eq!(transport.snapshots[1]["file_walk_only"], true);
        assert_eq!(
            transport.snapshots[1]["inventory"]["file_walk_progress"]["resumed"],
            true
        );
    }

    #[test]
    fn new_operation_does_not_reuse_an_old_cursor() {
        let mut transport = transport(vec![Ok(poll(REQUEST_ONE, None))], vec![Ok(saved(false))]);
        let mut collector = FakeCollector {
            snapshots: vec![snapshot(None, false)].into(),
            cursors: Vec::new(),
        };
        run_file_walk(
            &mut transport,
            &mut collector,
            &profile(),
            &endpoint(),
            None,
        )
        .unwrap();
        assert_eq!(collector.cursors, vec![None]);
    }

    #[test]
    fn invalid_or_foreign_cursor_is_not_replaced_with_a_full_scan() {
        let mut invalid = serde_json::to_value(cursor()).unwrap();
        invalid["version"] = json!(99);
        let mut transport = transport(
            vec![Ok(PollOutcome {
                request: Some(REQUEST_ONE.into()),
                file_walk: Some(invalid),
                selected_port: 443,
            })],
            vec![],
        );
        let mut collector = FakeCollector {
            snapshots: vec![].into(),
            cursors: Vec::new(),
        };
        let error = run_file_walk(
            &mut transport,
            &mut collector,
            &profile(),
            &endpoint(),
            None,
        )
        .unwrap_err();
        assert_eq!(error.kind, ClientErrorKind::Response);
        assert!(collector.cursors.is_empty());
    }

    #[test]
    fn poll_and_send_errors_preserve_their_classification() {
        let mut collector = FakeCollector {
            snapshots: vec![].into(),
            cursors: Vec::new(),
        };
        let mut polling = transport(
            vec![Err(ClientError {
                kind: ClientErrorKind::Connect,
                selected_port: Some(443),
                http_status: None,
            })],
            vec![],
        );
        assert_eq!(
            run_file_walk(&mut polling, &mut collector, &profile(), &endpoint(), None)
                .unwrap_err()
                .kind,
            ClientErrorKind::Connect
        );
        assert!(collector.cursors.is_empty());

        let mut collector = FakeCollector {
            snapshots: vec![snapshot(None, false)].into(),
            cursors: Vec::new(),
        };
        let mut sending = transport(
            vec![Ok(poll(REQUEST_ONE, None))],
            vec![Err(ClientError {
                kind: ClientErrorKind::Http,
                selected_port: Some(443),
                http_status: Some(413),
            })],
        );
        assert_eq!(
            run_file_walk(&mut sending, &mut collector, &profile(), &endpoint(), None)
                .unwrap_err()
                .kind,
            ClientErrorKind::Http
        );
    }

    #[derive(Default)]
    struct RecordingDiagnostics {
        attempts: Vec<LastAttempt>,
    }

    impl AttemptSink for RecordingDiagnostics {
        fn record(&mut self, attempt: LastAttempt) {
            self.attempts.push(attempt);
        }
    }

    #[test]
    fn response_send_retries_identical_gzip_without_collecting_again() {
        let mut transport = transport(
            vec![Ok(poll(REQUEST_ONE, None))],
            vec![
                Err(ClientError {
                    kind: ClientErrorKind::Response,
                    selected_port: Some(443),
                    http_status: None,
                }),
                Ok(saved(false)),
            ],
        );
        let mut collector = FakeCollector {
            snapshots: vec![snapshot(None, false)].into(),
            cursors: Vec::new(),
        };
        let outcome = run_file_walk_with_first(
            &mut transport,
            &mut collector,
            &profile(),
            &endpoint(),
            None,
            RunLimits::default(),
            None,
            &mut IgnoreDiagnostics,
        )
        .unwrap();
        assert_eq!(outcome.passes, 1);
        assert_eq!(collector.cursors, vec![None]);
        assert_eq!(transport.requests, vec![REQUEST_ONE, REQUEST_ONE]);
        assert_eq!(transport.gzip_payloads.len(), 2);
        assert_eq!(transport.gzip_payloads[0], transport.gzip_payloads[1]);
        assert_eq!(transport.snapshots.len(), 2);
        assert_eq!(transport.snapshots[0], transport.snapshots[1]);
    }

    #[test]
    fn response_poll_retries_without_another_collection() {
        let mut transport = transport(
            vec![
                Err(ClientError {
                    kind: ClientErrorKind::Response,
                    selected_port: Some(443),
                    http_status: None,
                }),
                Ok(poll(REQUEST_ONE, None)),
            ],
            vec![Ok(saved(false))],
        );
        let mut collector = FakeCollector {
            snapshots: vec![snapshot(None, false)].into(),
            cursors: Vec::new(),
        };
        run_file_walk_with_first(
            &mut transport,
            &mut collector,
            &profile(),
            &endpoint(),
            None,
            RunLimits::default(),
            None,
            &mut IgnoreDiagnostics,
        )
        .unwrap();
        assert_eq!(collector.cursors, vec![None]);
        assert_eq!(transport.requests, vec![REQUEST_ONE]);
    }

    #[test]
    fn send_diagnostic_retains_http_status_gzip_size_and_pass_without_secrets() {
        let mut transport = transport(
            vec![Ok(poll(REQUEST_ONE, None))],
            vec![Err(ClientError {
                kind: ClientErrorKind::Http,
                selected_port: Some(443),
                http_status: Some(413),
            })],
        );
        let mut collector = FakeCollector {
            snapshots: vec![snapshot(None, false)].into(),
            cursors: Vec::new(),
        };
        let mut diagnostics = RecordingDiagnostics::default();
        let error = run_file_walk_with_first(
            &mut transport,
            &mut collector,
            &profile(),
            &endpoint(),
            None,
            RunLimits::default(),
            None,
            &mut diagnostics,
        )
        .unwrap_err();
        assert_eq!(error.kind, ClientErrorKind::Http);
        assert_eq!(diagnostics.attempts.len(), 1);
        let attempt = &diagnostics.attempts[0];
        assert_eq!(attempt.stage, DiagnosticStage::Send);
        assert_eq!(attempt.error_category, ErrorCategory::Http);
        assert_eq!(attempt.http_status, Some(413));
        assert_eq!(attempt.gzip_bytes, Some(transport.gzip_sizes[0]));
        assert_eq!(attempt.pass_in_run, Some(1));
        let serialized = serde_json::to_string(attempt).unwrap();
        assert!(!serialized.contains("credential"));
        assert!(!serialized.contains("HOST"));
        assert!(!serialized.contains("192.0.2.10"));
        assert!(!serialized.contains("synthetic-credential-secret"));
    }

    #[test]
    fn collector_diagnostic_discards_the_error_string() {
        let mut transport = transport(vec![Ok(poll(REQUEST_ONE, None))], vec![]);
        let mut diagnostics = RecordingDiagnostics::default();
        let error = run_file_walk_with_first(
            &mut transport,
            &mut FailingCollector,
            &profile(),
            &endpoint(),
            None,
            RunLimits::default(),
            None,
            &mut diagnostics,
        )
        .unwrap_err();
        assert_eq!(error.kind, ClientErrorKind::Response);
        assert_eq!(diagnostics.attempts.len(), 1);
        let attempt = &diagnostics.attempts[0];
        assert_eq!(attempt.stage, DiagnosticStage::Collect);
        assert_eq!(attempt.error_category, ErrorCategory::Collection);
        assert_eq!(attempt.pass_in_run, Some(1));
        assert!(!serde_json::to_string(attempt)
            .unwrap()
            .contains("synthetic-credential-secret"));
    }

    #[test]
    fn diagnostic_write_failure_does_not_change_a_completed_pass() {
        let mut transport = transport(vec![Ok(poll(REQUEST_ONE, None))], vec![Ok(saved(false))]);
        let mut collector = FakeCollector {
            snapshots: vec![snapshot(None, false)].into(),
            cursors: Vec::new(),
        };
        let missing = std::env::temp_dir()
            .join(format!("auditledger-no-diagnostic-{}", std::process::id()))
            .join("missing");
        let _ = std::fs::remove_dir_all(&missing);
        let mut diagnostics = crate::diagnostic::DiagnosticWriter::new(&missing);
        let outcome = run_file_walk_with_first(
            &mut transport,
            &mut collector,
            &profile(),
            &endpoint(),
            None,
            RunLimits::default(),
            None,
            &mut diagnostics,
        )
        .unwrap();
        assert_eq!(outcome.passes, 1);
        assert_eq!(transport.requests, vec![REQUEST_ONE]);
        assert!(!missing.exists());
    }

    #[test]
    fn process_restart_repeats_the_unaccepted_pass_from_the_same_cursor() {
        let resume = cursor();
        let mut first_transport = transport(
            vec![Ok(poll(REQUEST_ONE, Some(resume.clone())))],
            vec![
                Err(ClientError {
                    kind: ClientErrorKind::Response,
                    selected_port: Some(443),
                    http_status: None,
                }),
                Err(ClientError {
                    kind: ClientErrorKind::Response,
                    selected_port: Some(443),
                    http_status: None,
                }),
            ],
        );
        let mut first_collector = FakeCollector {
            snapshots: vec![snapshot(None, true)].into(),
            cursors: Vec::new(),
        };
        assert!(run_file_walk(
            &mut first_transport,
            &mut first_collector,
            &profile(),
            &endpoint(),
            None
        )
        .is_err());

        let mut second_transport = transport(
            vec![Ok(poll(REQUEST_TWO, Some(resume.clone())))],
            vec![Ok(saved(false))],
        );
        let mut second_collector = FakeCollector {
            snapshots: vec![snapshot(None, true)].into(),
            cursors: Vec::new(),
        };
        run_file_walk(
            &mut second_transport,
            &mut second_collector,
            &profile(),
            &endpoint(),
            None,
        )
        .unwrap();
        assert_eq!(first_collector.cursors, second_collector.cursors);
        assert_eq!(second_collector.cursors, vec![Some(resume)]);
    }

    #[test]
    fn duplicate_cursor_and_unaccepted_pending_cursor_are_errors() {
        let resume = cursor();
        let mut duplicate_transport =
            transport(vec![Ok(poll(REQUEST_ONE, Some(resume.clone())))], vec![]);
        let mut duplicate_collector = FakeCollector {
            snapshots: vec![snapshot(Some(resume.clone()), true)].into(),
            cursors: Vec::new(),
        };
        assert_eq!(
            run_file_walk(
                &mut duplicate_transport,
                &mut duplicate_collector,
                &profile(),
                &endpoint(),
                None
            )
            .unwrap_err()
            .kind,
            ClientErrorKind::Response
        );
        assert!(duplicate_transport.requests.is_empty());

        let mut pending_transport =
            transport(vec![Ok(poll(REQUEST_ONE, None))], vec![Ok(saved(false))]);
        let mut pending_collector = FakeCollector {
            snapshots: vec![snapshot(Some(cursor()), false)].into(),
            cursors: Vec::new(),
        };
        assert_eq!(
            run_file_walk(
                &mut pending_transport,
                &mut pending_collector,
                &profile(),
                &endpoint(),
                None
            )
            .unwrap_err()
            .kind,
            ClientErrorKind::Response
        );
    }

    #[test]
    fn foreign_cursor_is_rejected_before_any_native_collection() {
        let root = file_walk::WalkRoot::new("C:\\", 0x1234abcd, std::env::temp_dir());
        for (stamp, path) in [("b".repeat(64), "C:\\"), (STAMP.into(), "D:\\")] {
            let mut foreign = cursor();
            foreign.stamp = stamp;
            foreign.frames[0].path = path.into();
            let mut collector = NativeCollector {
                base: None,
                os: None,
                roots: vec![root.clone()],
                stamp: STAMP.into(),
                pass_seconds: 45,
                pass_in_run: 0,
                seen_products: Default::default(),
            };
            assert!(collector.collect_snapshot(Some(&foreign)).is_err());
            assert!(collector.os.is_none());
            assert!(collector.base.is_none());
        }
        let mut foreign = cursor();
        foreign.stamp = "b".repeat(64);
        let mut collector = NativeCollector {
            base: None,
            os: None,
            roots: vec![root],
            stamp: String::new(),
            pass_seconds: 45,
            pass_in_run: 0,
            seen_products: Default::default(),
        };
        assert!(collector.collect_snapshot(Some(&foreign)).is_err());
        assert!(collector.os.is_none());
        assert!(collector.base.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn native_collector_numbers_each_pass_within_its_own_run() {
        let path = std::env::temp_dir().join(format!(
            "auditledger-native-collector-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let os = OsFacts {
            host: "HOST".into(),
            os: "Windows 11".into(),
            release: "10.0.26100".into(),
            build: "26100".into(),
            architecture: "64-bit".into(),
            os_source: "registry".into(),
            role: "workstation".into(),
            product_type: 1,
            service_pack: None,
            installation_type: None,
            revision: Some(100),
            display_version: None,
            manager: "registry".into(),
        };
        let inventory = basic::assemble_full_inventory(
            os.clone(),
            Vec::new(),
            Default::default(),
            Ok(Vec::new()),
        );
        let mut collector = NativeCollector {
            base: Some(base_modern_snapshot(inventory)),
            os: Some(os),
            roots: vec![file_walk::WalkRoot::new("C:\\", 0x1234abcd, path.clone())],
            stamp: STAMP.into(),
            pass_seconds: 20,
            pass_in_run: 0,
            seen_products: Default::default(),
        };
        let first = collector.collect_snapshot(None).unwrap();
        let second = collector.collect_snapshot(None).unwrap();
        assert_eq!(first["inventory"]["file_walk_progress"]["pass_in_run"], 1);
        assert_eq!(second["inventory"]["file_walk_progress"]["pass_in_run"], 2);
        assert_eq!(
            first["inventory"]["file_walk_progress"]["stop_reason"],
            "complete"
        );
        assert_eq!(
            second["inventory"]["file_walk_progress"]["stop_reason"],
            "complete"
        );
        assert_eq!(
            first["inventory"]["file_walk_progress"]["directory_batches"],
            1
        );
        assert_eq!(
            first["inventory"]["file_walk_progress"]["directory_entries_scanned"],
            0
        );
        assert!(first["inventory"]["file_walk_progress"]["elapsed_ms"].is_u64());
        assert_eq!(
            first["inventory"]["file_walk_progress"]["limits"],
            json!({"directory_entries":4096,"records":512})
        );
        assert_eq!(
            first["inventory"]["file_walk_progress"]["effective_directory_entries"],
            4096
        );
        assert_eq!(
            first["inventory"]["file_walk_progress"]["effective_records"],
            512
        );
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn modern_snapshot_never_marks_partial_walk_complete() {
        let os = OsFacts {
            host: "HOST".into(),
            os: "Windows 11".into(),
            release: "10.0.26100".into(),
            build: "26100".into(),
            architecture: "64-bit".into(),
            os_source: "registry".into(),
            role: "workstation".into(),
            product_type: 1,
            service_pack: None,
            installation_type: None,
            revision: Some(100),
            display_version: None,
            manager: "registry".into(),
        };
        let inventory =
            basic::assemble_full_inventory(os, Vec::new(), Default::default(), Ok(Vec::new()));
        let base = base_modern_snapshot(inventory);
        let walk = WalkOutcome {
            errors: 1,
            records_limited: true,
            stop_reason: file_walk::WalkStopReason::RecordBytes,
            directory_batches: 3,
            directory_entries_scanned: 17,
            elapsed_ms: 9,
            directory_entry_limit: 4,
            record_limit: 1,
            worker_count: 2,
            worker_queue_capacity: 2,
            max_in_flight: 2,
            entry_tasks: 17,
            directory_metadata_ms: 1,
            enumeration_ms: 2,
            entry_metadata_ms: 3,
            textfilecontent_ms: 4,
            evidence_ms: 5,
            dispatch_wait_ms: 6,
            result_wait_ms: 7,
            pe_files_opened: 8,
            pe_open_skipped: 9,
            next: Some(cursor()),
            ..Default::default()
        };
        let value = build_modern_snapshot(base, walk, STAMP);
        assert_eq!(
            value["inventory"]["software_coverage"]["files"]["status"],
            "partial"
        );
        assert_eq!(
            value["inventory"]["software_coverage"]["files"]["limited"],
            true
        );
        assert_eq!(
            value["inventory"]["software_coverage"]["files"]["continuation_pending"],
            true
        );
        let progress = &value["inventory"]["file_walk_progress"];
        assert_eq!(progress["stop_reason"], "record_bytes");
        assert_eq!(progress["directory_batches"], 3);
        assert_eq!(progress["directory_entries_scanned"], 17);
        assert_eq!(progress["elapsed_ms"], 9);
        assert_eq!(
            progress["limits"],
            json!({"directory_entries":4,"records":1})
        );
        assert!(value["inventory"]["software_coverage"]["files"]
            .get("agent_deadline")
            .is_none());
        assert_eq!(
            progress["workers"],
            json!({"configured":2,"maximum":4,"queue_capacity":2,"max_in_flight":2,"entry_tasks":17})
        );
        assert_eq!(
            progress["stages_ms"],
            json!({"directory_metadata":1,"enumeration":2,"entry_metadata":3,"textfilecontent":4,"evidence":5,"dispatch_wait":6,"result_wait":7})
        );
        assert_eq!(progress["pe"], json!({"files_opened":8,"open_skipped":9}));
    }

    #[test]
    fn modern_snapshot_serializes_bounded_sanitized_walk_failures() {
        let os = OsFacts {
            host: "HOST".into(),
            os: "Windows 11".into(),
            release: "10.0.26100".into(),
            build: "26100".into(),
            architecture: "64-bit".into(),
            os_source: "registry".into(),
            role: "workstation".into(),
            product_type: 1,
            service_pack: None,
            installation_type: None,
            revision: Some(100),
            display_version: None,
            manager: "registry".into(),
        };
        let inventory =
            basic::assemble_full_inventory(os, Vec::new(), Default::default(), Ok(Vec::new()));
        let walk = WalkOutcome {
            errors: 2,
            access_denied: 1,
            failures: vec![WalkFailure {
                operation: "entry_metadata",
                path: r"C:\app\denied.exe".into(),
                raw_os_error: Some(5),
            }],
            failures_dropped: 1,
            ..Default::default()
        };
        let snapshot = build_modern_snapshot(base_modern_snapshot(inventory), walk, STAMP);
        let files = &snapshot["inventory"]["software_coverage"]["files"];
        assert_eq!(files["errors"], 2);
        assert_eq!(files["access_denied"], 1);
        assert_eq!(files["failures_dropped"], 1);
        assert_eq!(
            files["failures"],
            json!([{
                "operation": "entry_metadata",
                "path": r"C:\app\denied.exe",
                "raw_os_error": 5,
            }])
        );
        assert_eq!(
            files["failures"].as_array().unwrap().len() as u64
                + files["failures_dropped"].as_u64().unwrap(),
            files["errors"].as_u64().unwrap()
        );
        let serialized = serde_json::to_string(files).unwrap();
        assert!(!serialized.contains("synthetic-credential-secret"));
        assert!(!serialized.contains("C:\\mount\\actual"));
    }

    #[test]
    fn next_poll_requires_new_uuid_and_exact_accepted_cursor() {
        for (request, supplied) in [
            (REQUEST_ONE, Some(cursor())),
            (REQUEST_TWO, None),
            (REQUEST_TWO, Some(cursor_after("other.exe"))),
        ] {
            let accepted = cursor();
            let mut transport = transport(
                vec![Ok(poll(REQUEST_ONE, None)), Ok(poll(request, supplied))],
                vec![Ok(saved(true)), Ok(saved(false))],
            );
            let mut collector = FakeCollector {
                snapshots: vec![
                    snapshot(Some(accepted.clone()), false),
                    snapshot(None, true),
                ]
                .into(),
                cursors: Vec::new(),
            };
            assert_eq!(
                run_file_walk(
                    &mut transport,
                    &mut collector,
                    &profile(),
                    &endpoint(),
                    None
                )
                .unwrap_err()
                .kind,
                ClientErrorKind::Response
            );
            assert_eq!(transport.requests, vec![REQUEST_ONE]);
            assert_eq!(collector.cursors, vec![None]);
        }
    }

    #[test]
    fn idle_after_continuation_is_an_error_without_more_collection_or_sends() {
        let accepted = cursor();
        let idle = PollOutcome {
            request: None,
            file_walk: None,
            selected_port: 443,
        };
        let mut transport = transport(
            vec![Ok(poll(REQUEST_ONE, None)), Ok(idle)],
            vec![Ok(saved(true))],
        );
        let mut collector = FakeCollector {
            snapshots: vec![snapshot(Some(accepted), false)].into(),
            cursors: Vec::new(),
        };
        assert_eq!(
            run_file_walk(
                &mut transport,
                &mut collector,
                &profile(),
                &endpoint(),
                None
            )
            .unwrap_err()
            .kind,
            ClientErrorKind::Response
        );
        assert_eq!(collector.cursors, vec![None]);
        assert_eq!(transport.requests, vec![REQUEST_ONE]);
    }

    #[test]
    fn run_is_bounded_against_endless_continuation_and_zero_time_budget() {
        let first = cursor_after("a.exe");
        let second = cursor_after("b.exe");
        let mut bounded_transport = transport(
            vec![
                Ok(poll(REQUEST_ONE, None)),
                Ok(poll(REQUEST_TWO, Some(first.clone()))),
            ],
            vec![Ok(saved(true)), Ok(saved(true))],
        );
        let mut collector = FakeCollector {
            snapshots: vec![
                snapshot(Some(first.clone()), false),
                snapshot(Some(second.clone()), true),
            ]
            .into(),
            cursors: Vec::new(),
        };
        let limits = RunLimits {
            max_passes: 2,
            max_duration: Duration::from_secs(60),
        };
        assert_eq!(
            run_file_walk_with_limits(
                &mut bounded_transport,
                &mut collector,
                &profile(),
                &endpoint(),
                None,
                limits
            )
            .unwrap_err()
            .kind,
            ClientErrorKind::Response
        );
        assert_eq!(bounded_transport.requests, vec![REQUEST_ONE, REQUEST_TWO]);

        let mut transport = transport(vec![Ok(poll(REQUEST_ONE, None))], vec![]);
        let mut collector = FakeCollector {
            snapshots: vec![].into(),
            cursors: Vec::new(),
        };
        let limits = RunLimits {
            max_passes: 10,
            max_duration: Duration::ZERO,
        };
        assert_eq!(
            run_file_walk_with_limits(
                &mut transport,
                &mut collector,
                &profile(),
                &endpoint(),
                None,
                limits
            )
            .unwrap_err()
            .kind,
            ClientErrorKind::Response
        );
        assert!(collector.cursors.is_empty());
        assert!(transport.requests.is_empty());
    }

    struct FailingCollector;
    impl SnapshotCollector for FailingCollector {
        fn collect_snapshot(&mut self, _cursor: Option<&Cursor>) -> Result<Value, String> {
            Err("synthetic-credential-secret".into())
        }
    }

    #[test]
    fn collector_errors_are_classified_without_secret_leakage() {
        let mut transport = transport(vec![Ok(poll(REQUEST_ONE, None))], vec![]);
        let error = run_file_walk(
            &mut transport,
            &mut FailingCollector,
            &profile(),
            &endpoint(),
            None,
        )
        .unwrap_err();
        assert_eq!(error.kind, ClientErrorKind::Response);
        assert!(!format!("{error:?}").contains("synthetic-credential-secret"));
        assert!(transport.requests.is_empty());
    }

    #[test]
    fn initial_snapshot_preserves_full_sections_and_continuation_is_file_only() {
        let os = OsFacts {
            host: "HOST".into(),
            os: "Windows 11".into(),
            release: "10.0.26100".into(),
            build: "26100".into(),
            architecture: "64-bit".into(),
            os_source: "registry".into(),
            role: "workstation".into(),
            product_type: 1,
            service_pack: None,
            installation_type: None,
            revision: Some(100),
            display_version: None,
            manager: "registry".into(),
        };
        let inventory =
            basic::assemble_full_inventory(os, Vec::new(), Default::default(), Ok(Vec::new()));
        let mut base = base_modern_snapshot(inventory);
        base["sections"] = json!({"services":{"status":"collected","value":{"entries":[{"name":"QA"}]}},"system_files":{"status":"collected","value":{"files":[]}}});
        let initial = build_modern_snapshot(base, WalkOutcome::default(), STAMP);
        assert_eq!(initial["file_walk_only"], false);
        assert_eq!(initial["sections"]["services"]["status"], "collected");
        assert_eq!(initial["sections"]["system_files"]["status"], "collected");

        let continuation = build_modern_snapshot(
            initial,
            WalkOutcome {
                resumed: true,
                ..Default::default()
            },
            STAMP,
        );
        assert_eq!(continuation["file_walk_only"], true);
        assert_eq!(continuation["sections"], json!({}));
    }

    #[test]
    fn continuation_drops_all_previous_non_file_software_updates_and_coverage() {
        let os = OsFacts {
            host: "HOST".into(),
            os: "Windows 11".into(),
            release: "10.0.26100".into(),
            build: "26100".into(),
            architecture: "64-bit".into(),
            os_source: "registry".into(),
            role: "workstation".into(),
            product_type: 1,
            service_pack: None,
            installation_type: None,
            revision: Some(100),
            display_version: None,
            manager: "registry".into(),
        };
        let record = |source: &str, name: &str| crate::inventory::basic::SoftwareRecord {
            name: name.into(),
            version: "1".into(),
            vendor: "Vendor".into(),
            reference: name.into(),
            scope: String::new(),
            source: source.into(),
            architecture: None,
            install_home: None,
            install_location: None,
            product_version: None,
            file_version: None,
            value: None,
        };
        let inventory = basic::assemble_full_inventory(
            os,
            vec![
                record("registry", "Registry"),
                record("msi", "MSI"),
                record("user_registry", "User"),
            ],
            Default::default(),
            Ok(vec!["KB5000001".into()]),
        );
        let base = base_modern_snapshot(inventory);
        let walk = WalkOutcome {
            resumed: true,
            software: vec![record("files", "current.exe")],
            next: None,
            ..Default::default()
        };
        let continuation = build_modern_snapshot(base, walk, STAMP);
        let software = continuation["inventory"]["software"].as_array().unwrap();
        assert_eq!(software.len(), 1);
        assert_eq!(software[0]["source"], "files");
        assert_eq!(software[0]["name"], "current.exe");
        assert_eq!(continuation["inventory"]["updates"], json!([]));
        assert_eq!(
            continuation["inventory"]["software_coverage"]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            vec!["files"]
        );
    }

    #[test]
    fn full_base_has_no_powershell_production_path() {
        let implementation = include_str!("production.rs")
            .split("fn full_base()")
            .nth(1)
            .unwrap()
            .split("#[cfg(windows)]\nimpl SnapshotCollector")
            .next()
            .unwrap();
        assert!(!implementation.contains("powershell.exe"));
        assert!(!implementation.contains("collect_windows_snapshot.ps1"));
        assert!(!implementation.contains("std::process::Command"));
    }

    #[cfg(windows)]
    #[test]
    fn native_full_base_preserves_snapshot_sections_and_non_file_inventory() {
        let snapshot = NativeCollector::full_base().unwrap();
        assert_eq!(snapshot["format"], "auditledger-windows-offline/1");
        assert_eq!(snapshot["file_walk_only"], false);
        assert_eq!(snapshot["netbios_name"], snapshot["inventory"]["host"]);
        assert_eq!(
            snapshot["inventory"]["software_coverage"]["files"]["status"],
            "not_configured"
        );
        for source in ["registry", "user_registry", "msi", "appx", "services"] {
            assert!(
                snapshot["inventory"]["software_coverage"]
                    .get(source)
                    .is_some(),
                "missing {source} coverage"
            );
        }
        for section in [
            "build",
            "servicing",
            "password_policy",
            "firewall",
            "smb",
            "defender",
            "remote_desktop",
            "secure_boot",
            "disk_protection",
            "uac",
            "hardware",
            "services",
            "tcp",
            "udp",
            "system_files",
            "local_accounts",
            "processes",
        ] {
            assert!(
                snapshot["sections"].get(section).is_some(),
                "missing {section} section"
            );
        }
        let install = snapshot["inventory"]["registry_facts"]
            .as_object()
            .unwrap()
            .iter()
            .flat_map(|(reference, views)| {
                views
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(move |fact| (reference, fact))
            })
            .find(|(reference, fact)| {
                reference.ends_with(r"NDP\v4\Full!Install") && fact["windows_view"] == "64_bit"
            })
            .map(|(_, fact)| fact)
            .expect("64-bit .NET Install fact");
        assert_eq!(install["status"], "complete");
    }
}
