mod common;
use auditledger_linux_agent::transport::{HttpsTransport, Request, Router, Transport};
use common::*;

#[test]
fn https_poll_uses_pinned_ca_bearer_and_exact_route() {
    let server = FakeServer::https(vec![http_response(200, r#"{"request":null}"#, "")]);
    let mut transport = HttpsTransport::new(&profile(CA), server.endpoint.clone()).unwrap();
    let reply = transport.round_trip(&Request::poll()).unwrap();
    assert_eq!(reply["request"], serde_json::Value::Null);
    {
        let records = server.http.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].request_line,
            "POST /api/v1/endpoint-agent/poll HTTP/1.1"
        );
        assert!(records[0]
            .headers
            .contains(&format!("Authorization: Bearer {ID}.{TOKEN}")));
        assert!(records[0].headers.contains("Content-Length: 0"));
        assert!(records[0].body.is_empty());
    }
    server.join();
}

#[test]
fn https_retries_gateway_errors_with_retry_after_and_same_gzip() {
    let server = FakeServer::https(vec![
        http_response(503, &"x".repeat(4097), "Retry-After: 0002\r\n"),
        http_response(502, "{}", ""),
        http_response(200, r#"{"saved":true}"#, ""),
    ]);
    let transport = HttpsTransport::new(&profile(CA), server.endpoint.clone()).unwrap();
    let mut router = Router::new(Box::new(transport), None);
    let gzip = b"\x1f\x8bidentical-gzip-payload".to_vec();
    let mut delays = Vec::new();
    router
        .upload_with(RECEIPT, &gzip, |delay| delays.push(delay))
        .unwrap();
    assert_eq!(delays, [std::time::Duration::from_secs(2); 2]);
    let records = server.http.lock().unwrap();
    assert_eq!(records.len(), 3);
    for (index, record) in records.iter().enumerate() {
        assert_eq!(
            record.request_line,
            format!("POST /api/v1/endpoint-agent/result/{RECEIPT} HTTP/1.1")
        );
        assert!(record
            .headers
            .contains(&format!("Authorization: Bearer {ID}.{TOKEN}")));
        assert!(record.headers.contains("Content-Type: application/gzip"));
        assert_eq!(record.body, gzip, "body changed at attempt {index}");
    }
    drop(records);
    server.join();
}

#[test]
fn https_rejects_oversized_json_reply() {
    let body = "x".repeat(4097);
    let server = FakeServer::https(vec![http_response(200, &body, "")]);
    let mut transport = HttpsTransport::new(&profile(CA), server.endpoint.clone()).unwrap();
    assert!(transport.round_trip(&Request::poll()).is_err());
    server.join();
}

#[test]
fn https_rejects_wrong_ca_without_accepting_invalid_certificate() {
    let server = FakeServer::https(vec![http_response(200, r#"{"request":null}"#, "")]);
    let mut transport = HttpsTransport::new(&profile(WRONG_CA), server.endpoint.clone()).unwrap();
    let error = transport.round_trip(&Request::poll()).unwrap_err();
    assert!(!error.is_temporary());
    server.join();
}

#[test]
fn https_rejects_certificate_without_matching_ip_san() {
    let server = FakeServer::https(vec![http_response(200, r#"{"request":null}"#, "")]);
    let endpoint = auditledger_linux_agent::config::Endpoint::with_port(
        "127.0.0.2".parse().unwrap(),
        server.endpoint.port,
    );
    let mut transport = HttpsTransport::new(&profile(CA), endpoint).unwrap();
    let error = transport.round_trip(&Request::poll()).unwrap_err();
    assert!(!error.is_temporary());
    server.join();
}
