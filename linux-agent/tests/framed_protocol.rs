mod common;
use auditledger_linux_agent::transport::{FramedTransport, Request, Router, Transport};
use common::*;

#[test]
fn framed_fallback_uses_legacy_poll_frame() {
    let server = FakeServer::framed(vec![framed_response(
        200,
        serde_json::json!({"request":null}),
    )]);
    let fallback = FramedTransport::new(&profile(CA), server.endpoint.clone()).unwrap();
    let mut router = Router::new(Box::new(failing_transport()), Some(Box::new(fallback)));
    let reply = router.request(&Request::poll()).unwrap();
    assert_eq!(reply["request"], serde_json::Value::Null);
    let frames = server.frames.lock().unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].header["protocol"], "auditledger-agent/1");
    assert_eq!(
        frames[0].header["authorization"],
        format!("Bearer {ID}.{TOKEN}")
    );
    assert_eq!(frames[0].header["operation"], "poll");
    assert_eq!(frames[0].header["size"], 0);
    assert!(frames[0].body.is_empty());
    drop(frames);
    server.join();
}

#[test]
fn framed_fallback_result_contains_receipt_payload_and_json_reply() {
    let server = FakeServer::framed(vec![framed_response(
        200,
        serde_json::json!({"saved":true}),
    )]);
    let fallback = FramedTransport::new(&profile(CA), server.endpoint.clone()).unwrap();
    let mut router = Router::new(Box::new(failing_transport()), Some(Box::new(fallback)));
    let gzip = b"\x1f\x8blegacy-gzip".to_vec();
    router.upload_with(RECEIPT, &gzip, |_| {}).unwrap();
    let frames = server.frames.lock().unwrap();
    assert_eq!(frames[0].header["operation"], "result");
    assert_eq!(frames[0].header["receipt"], RECEIPT);
    assert_eq!(frames[0].header["size"], gzip.len());
    assert_eq!(frames[0].body, gzip);
    drop(frames);
    server.join();
}

#[test]
fn framed_retry_reuses_same_payload() {
    let server = FakeServer::framed(vec![
        framed_response(503, serde_json::Value::Null),
        framed_response(200, serde_json::json!({"saved":true})),
    ]);
    let fallback = FramedTransport::new(&profile(CA), server.endpoint.clone()).unwrap();
    let mut router = Router::new(Box::new(failing_transport()), Some(Box::new(fallback)));
    let gzip = b"\x1f\x8bnever-reinventory".to_vec();
    let mut delays = Vec::new();
    router
        .upload_with(RECEIPT, &gzip, |delay| delays.push(delay))
        .unwrap();
    assert_eq!(delays, [std::time::Duration::from_secs(2)]);
    let frames = server.frames.lock().unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].body, gzip);
    assert_eq!(frames[1].body, gzip);
    drop(frames);
    server.join();
}

#[test]
fn framed_reply_length_is_bounded() {
    let server = FakeServer::framed(vec![(131073_u32).to_be_bytes().to_vec()]);
    let mut transport = FramedTransport::new(&profile(CA), server.endpoint.clone()).unwrap();
    assert!(transport.round_trip(&Request::poll()).is_err());
    server.join();
}
