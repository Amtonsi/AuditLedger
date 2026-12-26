#![allow(dead_code)]

use auditledger_linux_agent::config::{Endpoint, Profile};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

pub const ID: &str = "123e4567-e89b-42d3-a456-426614174000";
pub const TOKEN: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
pub const RECEIPT: &str = "123e4567-e89b-42d3-a456-426614174001";
const CERT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/cert.pem"
));
const KEY: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/key.pem"
));
pub const CA: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/ca.pem"
));
pub const WRONG_CA: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/wrong-ca.pem"
));

#[derive(Debug)]
pub struct HttpRecord {
    pub request_line: String,
    pub headers: String,
    pub body: Vec<u8>,
}
#[derive(Debug)]
pub struct FrameRecord {
    pub header: Value,
    pub body: Vec<u8>,
}

pub struct FakeServer {
    pub endpoint: Endpoint,
    pub http: Arc<Mutex<Vec<HttpRecord>>>,
    pub frames: Arc<Mutex<Vec<FrameRecord>>>,
    task: Option<JoinHandle<()>>,
}
impl FakeServer {
    #[allow(deprecated)]
    fn acceptor() -> Arc<ServerConfig> {
        let certificates = rustls_pemfile::certs(&mut &CERT[..])
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = rustls_pemfile::private_key(&mut &KEY[..]).unwrap().unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certificates, key)
                .unwrap(),
        )
    }
    pub fn https(responses: Vec<Vec<u8>>) -> Self {
        Self::https_on(Ipv4Addr::LOCALHOST, responses)
    }
    pub fn https_on(ip: Ipv4Addr, responses: Vec<Vec<u8>>) -> Self {
        assert!(ip.is_loopback());
        let listener = TcpListener::bind((ip, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let endpoint = Endpoint::with_port(address.ip(), address.port());
        let acceptor = Self::acceptor();
        let records = Arc::new(Mutex::new(Vec::new()));
        let captured = records.clone();
        let task = thread::spawn(move || {
            for response in responses {
                let Ok((tcp, _)) = listener.accept() else {
                    return;
                };
                let connection = ServerConnection::new(acceptor.clone()).unwrap();
                let mut tls = StreamOwned::new(connection, tcp);
                let Some(record) = read_http(&mut tls) else {
                    continue;
                };
                captured.lock().unwrap().push(record);
                tls.write_all(&response).unwrap();
            }
        });
        Self {
            endpoint,
            http: records,
            frames: Arc::new(Mutex::new(Vec::new())),
            task: Some(task),
        }
    }
    pub fn framed(responses: Vec<Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = Endpoint::with_port(
            listener.local_addr().unwrap().ip(),
            listener.local_addr().unwrap().port(),
        );
        let acceptor = Self::acceptor();
        let records = Arc::new(Mutex::new(Vec::new()));
        let captured = records.clone();
        let task = thread::spawn(move || {
            for response in responses {
                let Ok((tcp, _)) = listener.accept() else {
                    return;
                };
                let connection = ServerConnection::new(acceptor.clone()).unwrap();
                let mut tls = StreamOwned::new(connection, tcp);
                let Some(record) = read_frame(&mut tls) else {
                    continue;
                };
                captured.lock().unwrap().push(record);
                tls.write_all(&response).unwrap();
            }
        });
        Self {
            endpoint,
            http: Arc::new(Mutex::new(Vec::new())),
            frames: records,
            task: Some(task),
        }
    }
    pub fn join(mut self) {
        self.task.take().unwrap().join().unwrap();
    }
}

fn read_exact(stream: &mut impl Read, size: usize) -> Option<Vec<u8>> {
    let mut data = vec![0; size];
    stream.read_exact(&mut data).ok()?;
    Some(data)
}
fn read_http(stream: &mut impl Read) -> Option<HttpRecord> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") && head.len() < 16384 {
        let byte = read_exact(stream, 1)?;
        head.push(byte[0]);
    }
    let text = String::from_utf8(head).ok()?;
    let (head, _) = text.split_once("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?.to_string();
    let headers = lines.collect::<Vec<_>>().join("\r\n");
    let length = headers
        .split("\r\n")
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let body = read_exact(stream, length)?;
    Some(HttpRecord {
        request_line,
        headers,
        body,
    })
}
fn read_frame(stream: &mut impl Read) -> Option<FrameRecord> {
    let length = u32::from_be_bytes(read_exact(stream, 4)?.try_into().ok()?) as usize;
    let header: Value = serde_json::from_slice(&read_exact(stream, length)?).ok()?;
    let body = read_exact(stream, header["size"].as_u64()? as usize)?;
    Some(FrameRecord { header, body })
}

pub fn profile(ca: &[u8]) -> Profile {
    let der = rustls_pemfile::certs(&mut &ca[..]).next().unwrap().unwrap();
    Profile::from_json(&format!(r#"{{"id":"{ID}","credential":"{TOKEN}","hostname":"linux-01","platform":"linux","server_ca":"{}"}}"#, STANDARD.encode(der.as_ref()))).unwrap()
}
pub fn http_response(status: u16, body: &str, extra_headers: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status} synthetic\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n{body}", body.len()).into_bytes()
}
pub fn framed_response(status: u16, reply: Value) -> Vec<u8> {
    let body = serde_json::to_vec(&serde_json::json!({"status":status,"reply":reply})).unwrap();
    let mut output = (body.len() as u32).to_be_bytes().to_vec();
    output.extend(body);
    output
}
pub struct FailTransport;
impl auditledger_linux_agent::transport::Transport for FailTransport {
    fn round_trip(
        &mut self,
        _request: &auditledger_linux_agent::transport::Request<'_>,
    ) -> Result<Value, auditledger_linux_agent::error::AgentError> {
        Err(auditledger_linux_agent::error::AgentError::new(
            auditledger_linux_agent::error::ErrorKind::Network,
        ))
    }
}
pub fn failing_transport() -> FailTransport {
    FailTransport
}
