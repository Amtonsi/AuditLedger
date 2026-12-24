mod common;

use auditledger_linux_agent::collector::{prepare_snapshot, Collector, PreparedSnapshot};
use auditledger_linux_agent::error::{AgentError, ErrorKind};
use auditledger_linux_agent::service::{run_once, AgentApi, POLL_INTERVAL};
use auditledger_linux_agent::transport::{HttpsTransport, Router};
use flate2::read::GzDecoder;
use serde_json::Value;
use std::io::Read;
use std::time::Duration;

const RECEIPT: &str = "123e4567-e89b-42d3-a456-426614174000";

struct FakeApi {
    receipt: Option<String>,
    uploads: Vec<Vec<u8>>,
}
impl AgentApi for FakeApi {
    fn poll(&mut self) -> Result<Option<String>, AgentError> {
        Ok(self.receipt.clone())
    }
    fn upload(&mut self, receipt: &str, gzip: &[u8]) -> Result<(), AgentError> {
        assert_eq!(receipt, RECEIPT);
        self.uploads.push(gzip.to_vec());
        Ok(())
    }
}
struct FakeCollector {
    calls: usize,
    inventory: Vec<u8>,
}
impl Collector for FakeCollector {
    fn collect(&mut self) -> Result<Vec<u8>, AgentError> {
        self.calls += 1;
        Ok(self.inventory.clone())
    }
}

#[test]
fn pending_request_collects_once_and_emits_linux_snapshot() {
    let mut api = FakeApi {
        receipt: Some(RECEIPT.into()),
        uploads: Vec::new(),
    };
    let mut collector = FakeCollector {
        calls: 0,
        inventory: b"host\tlinux-01\nos\tLinux\n\xff".to_vec(),
    };
    let captured = "2026-12-22T01:02:03+00:00";
    assert!(run_once(&mut api, &mut collector, || captured.to_string()).unwrap());
    assert_eq!(collector.calls, 1);
    assert_eq!(api.uploads.len(), 1);
    let mut decoder = GzDecoder::new(api.uploads[0].as_slice());
    let mut json = String::new();
    decoder.read_to_string(&mut json).unwrap();
    let document: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(document["format"], "auditledger-linux-agent/1");
    assert_eq!(document["inventory"], "host\tlinux-01\nos\tLinux\n�");
    assert_eq!(document["captured_at"], captured);
}

#[test]
fn idle_poll_never_collects() {
    let mut api = FakeApi {
        receipt: None,
        uploads: Vec::new(),
    };
    let mut collector = FakeCollector {
        calls: 0,
        inventory: Vec::new(),
    };
    assert!(!run_once(&mut api, &mut collector, || unreachable!()).unwrap());
    assert_eq!(collector.calls, 0);
    assert!(api.uploads.is_empty());
}

#[test]
fn poll_interval_is_twelve_seconds() {
    assert_eq!(POLL_INTERVAL, Duration::from_secs(12));
}

#[test]
fn snapshot_json_limit_is_exactly_32_mib() {
    let error = prepare_snapshot(
        vec![b'x'; 32 * 1024 * 1024],
        "2026-12-22T01:02:03Z".to_string(),
    )
    .unwrap_err();
    assert_eq!(error.kind, ErrorKind::SnapshotTooLarge);
    assert!(!error.to_string().contains("xxxxx"));
}

#[test]
fn prepared_snapshot_reuses_exact_gzip_bytes() {
    let prepared: PreparedSnapshot = prepare_snapshot(
        b"host\tlinux-01\n".to_vec(),
        "2026-12-22T01:02:03Z".to_string(),
    )
    .unwrap();
    assert_eq!(prepared.gzip(), prepared.gzip());
}

struct NoSleepRouter(Router);
impl AgentApi for NoSleepRouter {
    fn poll(&mut self) -> Result<Option<String>, AgentError> {
        self.0.poll()
    }
    fn upload(&mut self, receipt: &str, gzip: &[u8]) -> Result<(), AgentError> {
        self.0.upload_with(receipt, gzip, |_| {})
    }
}

#[test]
fn https_retry_does_not_run_inventory_twice() {
    let server = common::FakeServer::https(vec![
        common::http_response(200, &format!(r#"{{"request":"{RECEIPT}"}}"#), ""),
        common::http_response(503, "{}", ""),
        common::http_response(200, r#"{"saved":true}"#, ""),
    ]);
    let transport =
        HttpsTransport::new(&common::profile(common::CA), server.endpoint.clone()).unwrap();
    let mut api = NoSleepRouter(Router::new(Box::new(transport), None));
    let mut collector = FakeCollector {
        calls: 0,
        inventory: b"host\tlinux-01\nos\tLinux\n".to_vec(),
    };
    assert!(run_once(&mut api, &mut collector, || "2026-12-22T01:02:03Z".into()).unwrap());
    assert_eq!(collector.calls, 1);
    let records = server.http.lock().unwrap();
    assert_eq!(records.len(), 3);
    assert_eq!(records[1].body, records[2].body);
    assert!(!records[1].body.is_empty());
    drop(records);
    server.join();
}
