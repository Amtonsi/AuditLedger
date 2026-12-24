use crate::collector::MAX_SNAPSHOT_JSON;
use crate::config::{canonical_uuid, Endpoint, Profile};
use crate::error::{AgentError, ErrorKind};
use crate::service::AgentApi;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroize;

const MAX_HTTPS_REPLY: usize = 4096;
const MAX_HTTP_HEADERS: usize = 16 * 1024;
const MAX_FRAME_HEADER: usize = 4096;
const MAX_FRAME_REPLY: usize = 131072;
const MAX_ATTEMPTS: usize = 3;

#[derive(Clone, Copy)]
pub enum Operation<'a> {
    Poll,
    Result(&'a str),
}
pub struct Request<'a> {
    operation: Operation<'a>,
    body: &'a [u8],
    file_walk: bool,
}
impl<'a> Request<'a> {
    pub fn poll() -> Self {
        Self {
            operation: Operation::Poll,
            body: &[],
            file_walk: false,
        }
    }
    pub fn result(receipt: &'a str, body: &'a [u8]) -> Self {
        Self {
            operation: Operation::Result(receipt),
            body,
            file_walk: false,
        }
    }
    pub fn with_file_walk(mut self) -> Self {
        self.file_walk = true;
        self
    }
    fn timeout(&self) -> Duration {
        Duration::from_secs(if matches!(self.operation, Operation::Poll) {
            15
        } else {
            45
        })
    }
}

pub trait Transport {
    fn round_trip(&mut self, request: &Request<'_>) -> Result<Value, AgentError>;
}

struct TlsClient {
    endpoint: Endpoint,
    config: std::sync::Arc<ClientConfig>,
    authorization: String,
}
impl TlsClient {
    fn new(
        profile: &Profile,
        endpoint: Endpoint,
        state: Option<&Path>,
    ) -> Result<Self, AgentError> {
        let mut roots = RootCertStore::empty();
        if let Some(encoded) = &profile.server_ca {
            let der = STANDARD
                .decode(encoded)
                .map_err(|_| AgentError::new(ErrorKind::Certificate))?;
            roots
                .add(CertificateDer::from(der))
                .map_err(|_| AgentError::new(ErrorKind::Certificate))?;
        } else if let Some(path) = state
            .map(|state| state.join("ca.pem"))
            .filter(|path| path.is_file())
        {
            let pem = std::fs::read(path).map_err(|_| AgentError::new(ErrorKind::Certificate))?;
            let certificates = rustls_pemfile::certs(&mut &pem[..])
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| AgentError::new(ErrorKind::Certificate))?;
            if certificates.is_empty() {
                return Err(AgentError::new(ErrorKind::Certificate));
            }
            for certificate in certificates {
                roots
                    .add(certificate)
                    .map_err(|_| AgentError::new(ErrorKind::Certificate))?;
            }
        } else {
            let native = rustls_native_certs::load_native_certs();
            if native.certs.is_empty() || !native.errors.is_empty() {
                return Err(AgentError::new(ErrorKind::Certificate));
            }
            for certificate in native.certs {
                roots
                    .add(certificate)
                    .map_err(|_| AgentError::new(ErrorKind::Certificate))?;
            }
        }
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| AgentError::new(ErrorKind::Certificate))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            endpoint,
            config: std::sync::Arc::new(config),
            authorization: profile.authorization(),
        })
    }
    fn connect(
        &self,
        timeout: Duration,
    ) -> Result<StreamOwned<ClientConnection, TcpStream>, AgentError> {
        let address = SocketAddr::new(self.endpoint.ip, self.endpoint.port);
        let tcp =
            TcpStream::connect_timeout(&address, Duration::from_secs(10)).map_err(|error| {
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    AgentError::new(ErrorKind::Timeout)
                } else {
                    AgentError::new(ErrorKind::Connect)
                }
            })?;
        tcp.set_read_timeout(Some(timeout))
            .map_err(|_| AgentError::new(ErrorKind::Network))?;
        tcp.set_write_timeout(Some(timeout))
            .map_err(|_| AgentError::new(ErrorKind::Network))?;
        let server_name = ServerName::IpAddress(self.endpoint.ip.into());
        let connection = ClientConnection::new(self.config.clone(), server_name)
            .map_err(|_| AgentError::new(ErrorKind::Tls))?;
        let mut stream = StreamOwned::new(connection, tcp);
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock).map_err(|error| {
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    AgentError::new(ErrorKind::Timeout)
                } else {
                    AgentError::new(ErrorKind::Tls)
                }
            })?;
        }
        Ok(stream)
    }
}
impl Drop for TlsClient {
    fn drop(&mut self) {
        self.authorization.zeroize();
    }
}

pub struct HttpsTransport {
    client: TlsClient,
}
impl HttpsTransport {
    pub fn new(profile: &Profile, endpoint: Endpoint) -> Result<Self, AgentError> {
        Ok(Self {
            client: TlsClient::new(profile, endpoint, None)?,
        })
    }
    fn with_state(profile: &Profile, endpoint: Endpoint, state: &Path) -> Result<Self, AgentError> {
        Ok(Self {
            client: TlsClient::new(profile, endpoint, Some(state))?,
        })
    }
}
impl Transport for HttpsTransport {
    fn round_trip(&mut self, request: &Request<'_>) -> Result<Value, AgentError> {
        let wire = https_request(&self.client.endpoint, &self.client.authorization, request)?;
        let mut stream = self.client.connect(request.timeout())?;
        stream.write_all(&wire).map_err(io_failure)?;
        stream.flush().map_err(io_failure)?;
        let response = read_https_response(&mut stream)?;
        if matches!(response.status, 502..=504) {
            return Err(AgentError::unavailable(response.retry_after));
        }
        if response.status != 200 {
            return Err(AgentError::new(ErrorKind::Http(response.status)));
        }
        serde_json::from_slice(&response.body).map_err(|_| AgentError::new(ErrorKind::Protocol))
    }
}

pub struct FramedTransport {
    client: TlsClient,
}
impl FramedTransport {
    pub fn new(profile: &Profile, endpoint: Endpoint) -> Result<Self, AgentError> {
        Ok(Self {
            client: TlsClient::new(profile, endpoint, None)?,
        })
    }
    fn with_state(profile: &Profile, endpoint: Endpoint, state: &Path) -> Result<Self, AgentError> {
        Ok(Self {
            client: TlsClient::new(profile, endpoint, Some(state))?,
        })
    }
}
impl Transport for FramedTransport {
    fn round_trip(&mut self, request: &Request<'_>) -> Result<Value, AgentError> {
        let (operation, receipt) = match request.operation {
            Operation::Poll => ("poll", None),
            Operation::Result(receipt) => (
                "result",
                Some(canonical_uuid(receipt).ok_or_else(|| AgentError::new(ErrorKind::Protocol))?),
            ),
        };
        if request.body.len() > MAX_SNAPSHOT_JSON {
            return Err(AgentError::new(ErrorKind::SnapshotTooLarge));
        }
        let mut header = serde_json::json!({
            "protocol": "auditledger-agent/1",
            "authorization": self.client.authorization,
            "operation": operation,
            "size": request.body.len(),
        });
        if request.file_walk {
            header["file_walk"] = Value::Bool(true);
        }
        if let Some(receipt) = receipt {
            header["receipt"] = Value::String(receipt);
        }
        let header =
            serde_json::to_vec(&header).map_err(|_| AgentError::new(ErrorKind::Protocol))?;
        if header.is_empty()
            || header.len() > MAX_FRAME_HEADER
            || request.body.len() > u32::MAX as usize
        {
            return Err(AgentError::new(ErrorKind::Protocol));
        }
        let mut stream = self.client.connect(Duration::from_secs(45))?;
        stream
            .write_all(&(header.len() as u32).to_be_bytes())
            .map_err(io_failure)?;
        stream.write_all(&header).map_err(io_failure)?;
        if !request.body.is_empty() {
            stream.write_all(request.body).map_err(io_failure)?;
        }
        stream.flush().map_err(io_failure)?;
        let mut prefix = [0u8; 4];
        stream.read_exact(&mut prefix).map_err(io_failure)?;
        let size = u32::from_be_bytes(prefix) as usize;
        if !(1..=MAX_FRAME_REPLY).contains(&size) {
            return Err(AgentError::new(ErrorKind::Protocol));
        }
        let mut body = vec![0u8; size];
        stream.read_exact(&mut body).map_err(io_failure)?;
        let response: Value =
            serde_json::from_slice(&body).map_err(|_| AgentError::new(ErrorKind::Protocol))?;
        let status = response
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|status| u16::try_from(status).ok())
            .ok_or_else(|| AgentError::new(ErrorKind::Protocol))?;
        if matches!(status, 502..=504) {
            return Err(AgentError::unavailable(0));
        }
        if status != 200 {
            return Err(AgentError::new(ErrorKind::Http(status)));
        }
        response
            .get("reply")
            .cloned()
            .ok_or_else(|| AgentError::new(ErrorKind::Protocol))
    }
}

pub struct Router {
    primary: Box<dyn Transport>,
    fallback: Option<Box<dyn Transport>>,
}
impl Router {
    pub fn new(primary: Box<dyn Transport>, fallback: Option<Box<dyn Transport>>) -> Self {
        Self { primary, fallback }
    }
    pub fn production(
        profile: &Profile,
        primary: Endpoint,
        fallback: Option<Endpoint>,
        state: &Path,
    ) -> Result<Self, AgentError> {
        let primary = HttpsTransport::with_state(profile, primary, state)?;
        let fallback = match fallback {
            Some(endpoint) => Some(
                Box::new(FramedTransport::with_state(profile, endpoint, state)?)
                    as Box<dyn Transport>,
            ),
            None => None,
        };
        Ok(Self::new(Box::new(primary), fallback))
    }
    pub fn request(&mut self, request: &Request<'_>) -> Result<Value, AgentError> {
        let primary = self.primary.round_trip(request);
        match primary {
            Ok(reply) => Ok(reply),
            Err(error) if error.is_temporary() => {
                if let Some(fallback) = &mut self.fallback {
                    fallback.round_trip(request).map_err(|fallback_error| {
                        if fallback_error.is_temporary() {
                            AgentError::unavailable(
                                error.retry_after.max(fallback_error.retry_after),
                            )
                        } else {
                            fallback_error
                        }
                    })
                } else {
                    Err(error)
                }
            }
            Err(error) => Err(error),
        }
    }
    pub fn upload_with(
        &mut self,
        receipt: &str,
        gzip: &[u8],
        mut sleep: impl FnMut(Duration),
    ) -> Result<(), AgentError> {
        if gzip.len() > MAX_SNAPSHOT_JSON {
            return Err(AgentError::new(ErrorKind::SnapshotTooLarge));
        }
        for attempt in 0..MAX_ATTEMPTS {
            let result = self
                .request(&Request::result(receipt, gzip))
                .and_then(|reply| {
                    if reply.get("saved").and_then(Value::as_bool) == Some(true) {
                        Ok(())
                    } else {
                        Err(AgentError::unavailable(0))
                    }
                });
            match result {
                Ok(()) => return Ok(()),
                Err(error) if error.is_temporary() && attempt + 1 < MAX_ATTEMPTS => {
                    sleep(Duration::from_secs(2).max(Duration::from_secs(error.retry_after)));
                }
                Err(error) => return Err(error),
            }
        }
        Err(AgentError::unavailable(0))
    }
}
impl AgentApi for Router {
    fn poll(&mut self) -> Result<Option<String>, AgentError> {
        let reply = self.request(&Request::poll())?;
        match reply.get("request") {
            Some(Value::Null) => Ok(None),
            Some(Value::String(receipt)) => canonical_uuid(receipt)
                .map(Some)
                .ok_or_else(|| AgentError::new(ErrorKind::Protocol)),
            _ => Err(AgentError::new(ErrorKind::Protocol)),
        }
    }
    fn upload(&mut self, receipt: &str, gzip: &[u8]) -> Result<(), AgentError> {
        self.upload_with(receipt, gzip, std::thread::sleep)
    }
}

fn https_request(
    endpoint: &Endpoint,
    authorization: &str,
    request: &Request<'_>,
) -> Result<Vec<u8>, AgentError> {
    if request.body.len() > MAX_SNAPSHOT_JSON {
        return Err(AgentError::new(ErrorKind::SnapshotTooLarge));
    }
    let path = match request.operation {
        Operation::Poll => "/api/v1/endpoint-agent/poll".to_string(),
        Operation::Result(receipt) => format!(
            "/api/v1/endpoint-agent/result/{}",
            canonical_uuid(receipt).ok_or_else(|| AgentError::new(ErrorKind::Protocol))?
        ),
    };
    let file_walk = if request.file_walk {
        "X-AuditLedger-File-Walk: 1\r\n"
    } else {
        ""
    };
    let headers = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: {authorization}\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\n{file_walk}Connection: close\r\nAccept: application/json\r\n\r\n",
        endpoint.authority(),
        request.body.len(),
    );
    if headers.len() > MAX_HTTP_HEADERS {
        return Err(AgentError::new(ErrorKind::Protocol));
    }
    let mut wire = headers.into_bytes();
    wire.extend_from_slice(request.body);
    Ok(wire)
}

struct HttpResponse {
    status: u16,
    retry_after: u64,
    body: Vec<u8>,
}
fn read_https_response(stream: &mut impl Read) -> Result<HttpResponse, AgentError> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HTTP_HEADERS {
            return Err(AgentError::new(ErrorKind::Protocol));
        }
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).map_err(io_failure)?;
        head.push(byte[0]);
    }
    let text = String::from_utf8(head).map_err(|_| AgentError::new(ErrorKind::Protocol))?;
    let text = text
        .strip_suffix("\r\n\r\n")
        .ok_or_else(|| AgentError::new(ErrorKind::Protocol))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| AgentError::new(ErrorKind::Protocol))?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or("");
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(AgentError::new(ErrorKind::Protocol));
    }
    let status = status_parts
        .next()
        .and_then(|status| status.parse::<u16>().ok())
        .filter(|status| *status >= 100)
        .ok_or_else(|| AgentError::new(ErrorKind::Protocol))?;
    let mut content_length = None;
    let mut chunked = false;
    let mut retry_after = 0;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| AgentError::new(ErrorKind::Protocol))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        {
            return Err(AgentError::new(ErrorKind::Protocol));
        }
        let value = value.trim_matches(|character| character == ' ' || character == '\t');
        if value
            .bytes()
            .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
        {
            return Err(AgentError::new(ErrorKind::Protocol));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some()
                || value.is_empty()
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(AgentError::new(ErrorKind::Protocol));
            }
            let length = value
                .parse::<usize>()
                .map_err(|_| AgentError::new(ErrorKind::Protocol))?;
            if length > MAX_HTTPS_REPLY && status == 200 {
                return Err(AgentError::new(ErrorKind::Protocol));
            }
            content_length = Some(length);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(AgentError::new(ErrorKind::Protocol));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("retry-after") {
            retry_after = parse_retry_after(value);
        }
    }
    if chunked && content_length.is_some() {
        return Err(AgentError::new(ErrorKind::Protocol));
    }
    let body = if status != 200 {
        Vec::new()
    } else if chunked {
        read_chunked(stream)?
    } else if let Some(length) = content_length {
        let mut body = vec![0u8; length];
        stream.read_exact(&mut body).map_err(io_failure)?;
        body
    } else {
        let mut body = Vec::new();
        stream
            .take((MAX_HTTPS_REPLY + 1) as u64)
            .read_to_end(&mut body)
            .map_err(io_failure)?;
        if body.len() > MAX_HTTPS_REPLY {
            return Err(AgentError::new(ErrorKind::Protocol));
        }
        body
    };
    Ok(HttpResponse {
        status,
        retry_after,
        body,
    })
}

fn parse_retry_after(value: &str) -> u64 {
    if value.is_empty() || value.len() > 4 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return 0;
    }
    value.parse::<u64>().unwrap_or(0).min(30)
}

fn read_crlf_line(stream: &mut impl Read, budget: &mut usize) -> Result<String, AgentError> {
    let mut line = Vec::new();
    loop {
        if *budget == 0 {
            return Err(AgentError::new(ErrorKind::Protocol));
        }
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).map_err(io_failure)?;
        *budget -= 1;
        if byte[0] == b'\n' {
            if line.pop() != Some(b'\r') {
                return Err(AgentError::new(ErrorKind::Protocol));
            }
            return String::from_utf8(line).map_err(|_| AgentError::new(ErrorKind::Protocol));
        }
        line.push(byte[0]);
    }
}
fn read_chunked(stream: &mut impl Read) -> Result<Vec<u8>, AgentError> {
    let mut body = Vec::new();
    let mut budget = MAX_HTTP_HEADERS;
    loop {
        let line = read_crlf_line(stream, &mut budget)?;
        let size_text = line.split(';').next().unwrap_or("");
        if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(AgentError::new(ErrorKind::Protocol));
        }
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| AgentError::new(ErrorKind::Protocol))?;
        if size == 0 {
            loop {
                if read_crlf_line(stream, &mut budget)?.is_empty() {
                    return Ok(body);
                }
            }
        }
        if size > MAX_HTTPS_REPLY - body.len() {
            return Err(AgentError::new(ErrorKind::Protocol));
        }
        let start = body.len();
        body.resize(start + size, 0);
        stream.read_exact(&mut body[start..]).map_err(io_failure)?;
        let mut delimiter = [0u8; 2];
        stream.read_exact(&mut delimiter).map_err(io_failure)?;
        if delimiter != *b"\r\n" {
            return Err(AgentError::new(ErrorKind::Protocol));
        }
    }
}

fn io_failure(error: std::io::Error) -> AgentError {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            AgentError::new(ErrorKind::Timeout)
        }
        std::io::ErrorKind::UnexpectedEof => AgentError::new(ErrorKind::Incomplete),
        _ => AgentError::new(ErrorKind::Network),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retry_after_matches_python_bounds() {
        for (value, expected) in [
            ("0", 0),
            ("0002", 2),
            ("30", 30),
            ("31", 30),
            ("9999", 30),
            ("10000", 0),
            (" 2 ", 0),
            ("2.5", 0),
            ("", 0),
        ] {
            assert_eq!(parse_retry_after(value), expected);
        }
    }
    #[test]
    fn chunked_replies_remain_bounded() {
        let mut wire = &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n{\"request\":null}\r\n0\r\n\r\n"[..];
        let response = read_https_response(&mut wire).unwrap();
        assert_eq!(response.body, b"{\"request\":null}");
    }

    struct CountingTransport {
        calls: std::rc::Rc<std::cell::Cell<usize>>,
        error: AgentError,
    }
    impl Transport for CountingTransport {
        fn round_trip(&mut self, _request: &Request<'_>) -> Result<Value, AgentError> {
            self.calls.set(self.calls.get() + 1);
            Err(self.error)
        }
    }

    #[test]
    fn permanent_errors_never_activate_fallback() {
        for kind in [ErrorKind::Http(401), ErrorKind::Tls, ErrorKind::Protocol] {
            let fallback_calls = std::rc::Rc::new(std::cell::Cell::new(0));
            let primary = CountingTransport {
                calls: std::rc::Rc::new(std::cell::Cell::new(0)),
                error: AgentError::new(kind),
            };
            let fallback = CountingTransport {
                calls: fallback_calls.clone(),
                error: AgentError::new(ErrorKind::Network),
            };
            let mut router = Router::new(Box::new(primary), Some(Box::new(fallback)));
            assert_eq!(router.request(&Request::poll()).unwrap_err().kind, kind);
            assert_eq!(fallback_calls.get(), 0);
        }
    }

    #[test]
    fn no_pinned_ca_uses_native_system_trust() {
        let profile = Profile::from_json(
            r#"{"id":"123e4567-e89b-42d3-a456-426614174000","credential":"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ","hostname":"linux-01","platform":"linux"}"#,
        )
        .unwrap();
        let endpoint = Endpoint::new("192.0.2.1".parse().unwrap());
        assert!(HttpsTransport::new(&profile, endpoint).is_ok());
    }
}
