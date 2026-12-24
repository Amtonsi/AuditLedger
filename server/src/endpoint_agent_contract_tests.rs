use std::{net::SocketAddr, path::Path, process::Command};

use chrono::{DateTime, Utc};
use flate2::{Compression, write::GzEncoder};
use postgres::Client;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_native_tls::{TlsConnector, native_tls};

use super::*;
use crate::agent_tls::{AgentConnection, AgentListener, ManagedCertificates};

fn gzip(document: &Value) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&serde_json::to_vec(document).unwrap())
        .unwrap();
    encoder.finish().unwrap()
}

fn new_operation(db: &mut Client, project: &str, user: &str) -> String {
    db.query_one(
        "INSERT INTO server_operations(kind, project_id, requested_by, status)
         VALUES ('snapshot-folder', $1::text::uuid, $2::text::uuid, 'running') RETURNING id::text",
        &[&project, &user],
    )
    .unwrap()
    .get(0)
}

fn finish_operation(db: &mut Client, operation: &str) {
    db.execute(
        "UPDATE server_operations SET status = 'completed' WHERE id = $1::text::uuid",
        &[&operation],
    )
    .unwrap();
}

fn request(db: &mut Client, project: &str, operation: &str, agent: &str) -> String {
    db.query_one(
        "INSERT INTO endpoint_collection_requests(project_id, operation_id, collector_id, expires_at)
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, clock_timestamp() + interval '1 hour')
         RETURNING id::text",
        &[&project, &operation, &agent],
    )
    .unwrap()
    .get(0)
}

fn collector(
    db: &mut Client,
    project: &str,
    asset: &str,
    hostname: &str,
    platform: &str,
    credential_sha256: &str,
) -> String {
    db.query_one(
        "INSERT INTO endpoint_collectors(project_id, asset, hostname, platform, credential_sha256)
         VALUES ($1::text::uuid, $2::text::inet, $3, $4, $5) RETURNING id::text",
        &[&project, &asset, &hostname, &platform, &credential_sha256],
    )
    .unwrap()
    .get(0)
}

fn stored_request(
    db: &mut Client,
    operation: &str,
) -> (String, String, Option<Value>, Option<String>, DateTime<Utc>) {
    let row = db
        .query_one(
            "SELECT id::text, status, snapshot, snapshot_sha256, expires_at
             FROM endpoint_collection_requests WHERE operation_id = $1::text::uuid",
            &[&operation],
        )
        .unwrap();
    (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4))
}

fn open_stored(stored: &Value, project: &str, operation: &str, asset: &str, digest: &str) -> Value {
    snapshot_storage::open(stored, project, operation, asset, digest).unwrap()
}

fn compact_chunks(stored: &Value, limit: usize) -> usize {
    assert_eq!(stored["_at_rest"], "aes-256-gcm-v1");
    assert_eq!(stored["encoding"], "zlib-v1");
    let chunks = stored["data"].as_array().unwrap();
    assert!(
        chunks
            .iter()
            .all(|chunk| { chunk.as_str().is_some_and(|chunk| chunk.len() <= limit) })
    );
    chunks.len()
}

fn python_tls_request(
    address: SocketAddr,
    ca: &Path,
    route: &str,
    authorization: &str,
    payload: &[u8],
) -> Value {
    let script = r#"
import importlib.util
import json
import ssl
import sys

spec = importlib.util.spec_from_file_location("old_linux_agent", sys.argv[1])
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)
context = ssl.create_default_context(cafile=sys.argv[2])
context.minimum_version = ssl.TLSVersion.TLSv1_2
headers = {"Authorization": sys.argv[4], "Content-Type": "application/gzip"}
payload = bytes.fromhex(sys.argv[5]) if sys.argv[5] else None
reply = agent.tls_request("127.0.0.1", int(sys.argv[3]), context, headers, sys.argv[6], payload)
print(json.dumps(reply, separators=(",", ":")))
"#;
    let payload_hex = payload
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output =
        Command::new(std::env::var_os("AUDIT_TEST_PYTHON").unwrap_or_else(|| "python".into()))
            .arg("-c")
            .arg(script)
            .arg(root.join("../auditledger/endpoint_agent_linux.py"))
            .arg(ca)
            .arg(address.port().to_string())
            .arg(authorization)
            .arg(payload_hex)
            .arg(route)
            .output()
            .unwrap();
    assert!(
        output.status.success(),
        "old Python tls_request failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

async fn https_request(
    address: SocketAddr,
    ca: &Path,
    route: &str,
    authorization: &str,
    file_walk: bool,
    payload: &[u8],
) -> (u16, Value) {
    let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
    let ca = native_tls::Certificate::from_pem(&std::fs::read(ca).unwrap()).unwrap();
    let connector = TlsConnector::from(
        native_tls::TlsConnector::builder()
            .add_root_certificate(ca)
            .build()
            .unwrap(),
    );
    let mut stream = connector.connect("127.0.0.1", tcp).await.unwrap();
    let mut request = format!(
        "POST /api/v1/endpoint-agent/{route} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {authorization}\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    if file_walk {
        request.push_str("X-AuditLedger-File-Walk: 1\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.write_all(payload).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let status = std::str::from_utf8(&response[9..12])
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let body_offset = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|offset| offset + 4)
        .unwrap();
    (
        status,
        serde_json::from_slice(&response[body_offset..]).unwrap(),
    )
}

fn agent_authorization(agent: &str) -> String {
    format!("Bearer {agent}.{}", "A".repeat(43))
}

fn tls_certificates(root: &Path) -> ManagedCertificates {
    ManagedCertificates::load(root).unwrap()
}

fn linux_snapshot() -> Vec<u8> {
    gzip(&json!({
        "format": "auditledger-linux-agent/1",
        "inventory": concat!(
            "host\tframed-linux\nos\tLinux\nrelease\t6.1\narchitecture\tx86_64\n",
            "manager\tdpkg\npkg\tbase\t1\tamd64\nPRETTY_NAME\t\"Test Linux\"\n"
        ),
        "captured_at": Utc::now().to_rfc3339(),
    }))
}

fn windows_snapshot(captured_at: &str, next: Value, resumed: bool, bulk: usize) -> Vec<u8> {
    let stamp = "c".repeat(64);
    let files = if resumed {
        json!({"status":"complete", "all_local_disks":true, "records":1, "files_seen":3,
            "errors":2, "failures_dropped":2,
            "failures":[{"operation":"entry_metadata", "path":r"C:\New\app.exe", "raw_os_error":5}]})
    } else {
        json!({"status":"partial", "all_local_disks":true, "records":1, "files_seen":2,
            "errors":1, "access_denied":1, "failures_dropped":1,
            "failures":[{"operation":"read_dir", "path":r"C:\Old", "raw_os_error":5}]})
    };
    let progress = if resumed {
        json!({"stamp":stamp, "resumed":true, "next":next, "stop_reason":"complete",
            "directory_batches":3, "directory_entries_scanned":5000, "elapsed_ms":150,
            "limits":{"directory_entries":2048, "records":256}, "pass_in_run":2})
    } else {
        json!({"stamp":stamp, "resumed":false, "next":next, "stop_reason":"directory_batch",
            "directory_batches":2, "directory_entries_scanned":4096, "elapsed_ms":100,
            "limits":{"directory_entries":4096, "records":512}, "pass_in_run":1})
    };
    let mut document = json!({
        "format":"auditledger-windows-offline/1", "platform":"windows", "captured_at":captured_at,
        "sections":{},
        "inventory":{
            "platform":"windows", "host":"FRAMED-WIN", "os":"Microsoft Windows 10 Pro", "release":"10.0.19045",
            "build":"19045", "revision":4000, "architecture":"64-bit", "role":"workstation",
            "product_type":1, "software":[], "software_coverage":{
                "registry":{"status":"complete", "records":0}, "files":files
            },
            "file_walk_progress":progress
        }
    });
    if bulk > 0 {
        document["sections"]["password_policy"] = json!({
            "status": "collected",
            "value": {"records": (0..bulk).map(|index| json!({
                "id": format!("audit-{index:05}"),
                "payload": format!("{index:05}-{}", "lossless-evidence-".repeat(12))
            })).collect::<Vec<_>>()}
        });
    }
    if resumed {
        document["file_walk_only"] = json!(true);
        document["inventory"]["software"] = json!([{
            "name":"two.exe", "version":"2", "vendor":"Vendor", "source":"files",
            "reference":r"C:\two.exe"
        }]);
    } else {
        document["inventory"]["software"] = json!([{
            "name":"one.exe", "version":"1", "vendor":"Vendor", "source":"files",
            "reference":r"C:\one.exe"
        }]);
    }
    gzip(&document)
}

#[test]
fn channel_metadata_does_not_change_the_logical_snapshot_or_repeat_digest() {
    let logical = json!({"host":"framed-linux", "os":"Linux", "warnings":[]});
    let mut first_tls = logical.clone();
    let mut second_tls = logical.clone();
    let mut https = logical.clone();
    set_agent_channel(&mut first_tls, AgentChannel::Tls);
    set_agent_channel(&mut second_tls, AgentChannel::Tls);
    set_agent_channel(&mut https, AgentChannel::Https);
    assert_eq!(first_tls, second_tls);
    assert_eq!(
        crate::canonical::digest(&first_tls),
        crate::canonical::digest(&second_tls)
    );
    assert_eq!(first_tls["agent_channel"], "tls");
    assert_eq!(https["agent_channel"], "https");
    first_tls["agent_channel"] = Value::Null;
    https["agent_channel"] = Value::Null;
    assert_eq!(first_tls, https);
}

#[test]
#[ignore = "requires AUDIT_TEST_DATABASE_URL for an isolated PostgreSQL test database"]
fn postgres_receipt_digest_cursor_and_channel_contracts() {
    let _guard = crate::test_env::ENVIRONMENT.lock().unwrap();
    let url = std::env::var("AUDIT_TEST_DATABASE_URL")
        .expect("Set AUDIT_TEST_DATABASE_URL to a dedicated test database");
    let mut restore = crate::test_env::EnvRestore::new();
    restore.set("AUDIT_DATABASE_URL", url.clone());
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target/test-fixtures")
        .join(format!("large-envelope-{}", std::process::id()));
    std::fs::create_dir_all(&fixture).unwrap();
    let tls = fixture.join("tls");
    crate::server_certificates::initialize_at(&tls, "127.0.0.1", Utc::now()).unwrap();
    let ca = tls.join("ca.pem");
    let key = fixture.join("snapshots.key");
    std::fs::write(&key, [23u8; 32]).unwrap();
    restore.set("AUDIT_INVENTORY_ENCRYPTION_KEY_FILE", &key);
    restore.set("AUDIT_INVENTORY_ENCRYPTION_REQUIRED", "1");
    restore.set("AUDIT_TEST_SNAPSHOT_JSONB_STRING_BYTES", "512");
    crate::db::migrate(false).unwrap();
    let mut db = crate::db::connect_from_environment().unwrap();
    let unique = format!("framed-contract-{}", std::process::id());
    let user: String = db
        .query_one(
            "INSERT INTO users(username, password_hash) VALUES ($1, 'fixture') RETURNING id::text",
            &[&unique],
        )
        .unwrap()
        .get(0);
    let project: String = db
        .query_one(
            "INSERT INTO projects(name) VALUES ($1) RETURNING id::text",
            &[&unique],
        )
        .unwrap()
        .get(0);
    let token = "A".repeat(43);
    let placeholder = "00000000-0000-0000-0000-000000000000";
    let (_, credential_sha256) = credentials(&format!("Bearer {placeholder}.{token}")).unwrap();

    let agent = collector(
        &mut db,
        &project,
        "192.168.152.71",
        "framed-linux",
        "linux",
        &credential_sha256,
    );
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime
        .block_on(AgentListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            &tls_certificates(&tls),
        ))
        .unwrap();
    let address = listener.socket_addr().unwrap();
    let server = runtime.spawn(async move {
        axum::serve(
            listener,
            crate::web_auth::agent_routes()
                .into_make_service_with_connect_info::<AgentConnection>(),
        )
        .await
        .unwrap();
    });
    let authorization = agent_authorization(&agent);
    let payload = linux_snapshot();
    let mut tls_reports = Vec::new();
    for _ in 0..2 {
        let operation = new_operation(&mut db, &project, &user);
        let receipt = request(&mut db, &project, &operation, &agent);
        let poll = python_tls_request(address, &ca, "poll", &authorization, &[]);
        assert_eq!(poll["request"], receipt);
        assert_eq!(
            python_tls_request(
                address,
                &ca,
                &format!("result/{receipt}"),
                &authorization,
                &payload,
            ),
            json!({"saved":true})
        );
        let (_, status, stored, digest, _) = stored_request(&mut db, &operation);
        assert_eq!(status, "ready");
        let stored = stored.expect("ready TLS request must store a snapshot");
        let digest = digest.expect("ready TLS request must store a digest");
        assert_eq!(
            python_tls_request(
                address,
                &ca,
                &format!("result/{receipt}"),
                &authorization,
                b"duplicate must not be unpacked",
            ),
            json!({"saved":true})
        );
        assert_eq!(
            stored_request(&mut db, &operation).3.as_deref(),
            Some(digest.as_str())
        );
        let report = open_stored(&stored, &project, &operation, "192.168.152.71", &digest);
        assert_eq!(report["agent_channel"], "tls");
        assert_eq!(crate::canonical::digest(&report), digest);
        tls_reports.push((report, digest));
        finish_operation(&mut db, &operation);
    }
    assert_eq!(tls_reports[0], tls_reports[1]);

    let operation = new_operation(&mut db, &project, &user);
    let receipt = request(&mut db, &project, &operation, &agent);
    let (poll_status, poll) =
        runtime.block_on(https_request(address, &ca, "poll", &authorization, false, &[]));
    assert_eq!(poll_status, 200);
    assert_eq!(poll["request"], receipt);
    let (result_status, result) = runtime.block_on(https_request(
        address,
        &ca,
        &format!("result/{receipt}"),
        &authorization,
        false,
        &payload,
    ));
    assert_eq!(result_status, 200);
    assert_eq!(result, json!({"saved":true}));
    let (_, _, stored, https_digest, _) = stored_request(&mut db, &operation);
    let stored = stored.expect("ready HTTPS request must store a snapshot");
    let https_digest = https_digest.expect("ready HTTPS request must store a digest");
    let https = open_stored(
        &stored,
        &project,
        &operation,
        "192.168.152.71",
        &https_digest,
    );
    assert_eq!(https["agent_channel"], "https");
    let mut without_channel = https.clone();
    without_channel["agent_channel"] = Value::Null;
    let mut tls_without_channel = tls_reports[0].0.clone();
    tls_without_channel["agent_channel"] = Value::Null;
    assert_eq!(without_channel, tls_without_channel);
    assert_ne!(https_digest, tls_reports[0].1);
    finish_operation(&mut db, &operation);

    let windows_agent = collector(
        &mut db,
        &project,
        "192.168.152.72",
        "FRAMED-WIN",
        "windows",
        &credential_sha256,
    );
    let windows_authorization = agent_authorization(&windows_agent);
    let operation = new_operation(&mut db, &project, &user);
    let original_receipt = request(&mut db, &project, &operation, &windows_agent);
    let original_expiry = stored_request(&mut db, &operation).4;
    let (poll_status, poll) = runtime.block_on(https_request(
        address,
        &ca,
        "poll",
        &windows_authorization,
        false,
        &[],
    ));
    assert_eq!(poll_status, 200);
    assert_eq!(poll["request"], original_receipt);
    let stamp = "c".repeat(64);
    let cursor = json!({"version":1, "stamp":stamp, "root":0,
        "frames":[{"path":r"C:\", "after":"Windows"}, {"path":r"C:\Windows", "after":""}]});
    let first = windows_snapshot(&Utc::now().to_rfc3339(), cursor.clone(), false, 2048);
    let (result_status, result) = runtime.block_on(https_request(
        address,
        &ca,
        &format!("result/{original_receipt}"),
        &windows_authorization,
        false,
        &first,
    ));
    assert_eq!(result_status, 200);
    assert_eq!(result, json!({"saved":true, "continuation":true}));
    let (next_receipt, status, first_stored, first_digest, extended_expiry) =
        stored_request(&mut db, &operation);
    assert_eq!(status, "pending");
    assert_ne!(next_receipt, original_receipt);
    assert!(extended_expiry > original_expiry);
    let first_stored = first_stored.expect("continuation must store its compact snapshot");
    let first_digest = first_digest.expect("continuation must store its original digest");
    assert!(compact_chunks(&first_stored, 512) > 1);
    let first_report = open_stored(
        &first_stored,
        &project,
        &operation,
        "192.168.152.72",
        &first_digest,
    );
    assert_eq!(crate::canonical::digest(&first_report), first_digest);
    assert_eq!(
        first_report["audit"]["sections"]["password_policy"]["value"]["records"]
            .as_array()
            .unwrap()
            .len(),
        2048
    );
    let first_envelope_bytes = serde_json::to_vec(&first_stored).unwrap().len();
    let (duplicate_status, _) = runtime.block_on(https_request(
        address,
        &ca,
        &format!("result/{original_receipt}"),
        &windows_authorization,
        false,
        &first,
    ));
    assert_eq!(duplicate_status, 409);
    let (poll_status, resumed) = runtime.block_on(https_request(
        address,
        &ca,
        "poll",
        &windows_authorization,
        true,
        &[],
    ));
    assert_eq!(poll_status, 200);
    assert_eq!(resumed["request"], next_receipt);
    assert_eq!(resumed["file_walk"], cursor);

    let final_pass = windows_snapshot(&Utc::now().to_rfc3339(), Value::Null, true, 0);
    assert!(final_pass.len() < first.len());
    let (result_status, result) = runtime.block_on(https_request(
        address,
        &ca,
        &format!("result/{next_receipt}"),
        &windows_authorization,
        false,
        &final_pass,
    ));
    assert_eq!(result_status, 200);
    assert_eq!(result, json!({"saved":true}));
    let (_, status, stored, final_digest, _) = stored_request(&mut db, &operation);
    assert_eq!(status, "ready");
    let stored = stored.expect("ready Windows continuation must store a snapshot");
    let final_digest = final_digest.expect("ready Windows continuation must store a digest");
    let (duplicate_status, duplicate) = runtime.block_on(https_request(
        address,
        &ca,
        &format!("result/{next_receipt}"),
        &windows_authorization,
        false,
        b"duplicate must not be unpacked",
    ));
    assert_eq!(duplicate_status, 200);
    assert_eq!(duplicate, json!({"saved":true}));
    assert_eq!(
        stored_request(&mut db, &operation).3.as_deref(),
        Some(final_digest.as_str())
    );
    let final_report = open_stored(
        &stored,
        &project,
        &operation,
        "192.168.152.72",
        &final_digest,
    );
    assert_eq!(final_report["agent_channel"], "https");
    assert!(compact_chunks(&stored, 512) > 1);
    assert_eq!(final_report["audit"], first_report["audit"]);
    assert_eq!(crate::canonical::digest(&final_report), final_digest);
    eprintln!(
        "large Windows envelopes: continuation={} bytes, final={} bytes",
        first_envelope_bytes,
        serde_json::to_vec(&stored).unwrap().len()
    );
    assert_eq!(final_report["file_walk"]["cursor"], Value::Null);
    assert_eq!(
        final_report["software_coverage"]["files"]["continuation_pending"],
        false
    );

    finish_operation(&mut db, &operation);
    db.execute(
        "DELETE FROM projects WHERE id = $1::text::uuid",
        &[&project],
    )
    .unwrap();
    db.execute("DELETE FROM users WHERE id = $1::text::uuid", &[&user])
        .unwrap();
    server.abort();
    drop(restore);
    let _ = std::fs::remove_dir_all(fixture);
}
