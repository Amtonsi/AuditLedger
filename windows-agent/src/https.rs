use crate::config::{Endpoint, Profile};
use base64::Engine as _;
use rustls::pki_types::CertificateDer;
use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_ATTEMPTS: usize = 3;
const MAX_RETRY_AFTER_SECS: u64 = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);

pub struct PreparedRequest {
    bytes: Vec<u8>,
}

impl PreparedRequest {
    fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for PreparedRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedRequest")
            .field("length", &self.bytes.len())
            .finish()
    }
}

fn bearer_token(profile: &Profile) -> Result<String, String> {
    for component in [&profile.id, &profile.credential] {
        if component.is_empty()
            || component.len() > MAX_REQUEST_HEADER_BYTES / 2
            || component.bytes().any(|byte| byte <= 0x20 || byte >= 0x7f)
        {
            return Err("invalid bearer component".to_string());
        }
    }
    Ok(format!("{}.{}", profile.id, profile.credential))
}

fn build_request(
    endpoint: &Endpoint,
    profile: &Profile,
    path: &str,
    content_type: Option<&str>,
    file_walk: bool,
    body: &[u8],
) -> Result<PreparedRequest, String> {
    if body.len() > MAX_REQUEST_BODY_BYTES {
        return Err("request body exceeds the size limit".to_string());
    }
    let host = host_header(endpoint)?;
    let bearer = bearer_token(profile)?;
    let content_type = content_type
        .map(|value| format!("Content-Type: {}\r\n", value))
        .unwrap_or_default();
    let file_walk = if file_walk {
        "X-AuditLedger-File-Walk: 1\r\n"
    } else {
        ""
    };
    let headers = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n{}Content-Length: {}\r\n{}Connection: close\r\nAccept: application/json\r\n\r\n",
        path,
        host,
        bearer,
        content_type,
        body.len(),
        file_walk
    );
    if headers.len() > MAX_REQUEST_HEADER_BYTES {
        return Err("request headers exceed the size limit".to_string());
    }
    let mut bytes = headers.into_bytes();
    bytes.extend_from_slice(body);
    Ok(PreparedRequest { bytes })
}

fn valid_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn socket_address(endpoint: &Endpoint) -> Result<SocketAddr, String> {
    if endpoint.port == 0 {
        return Err("endpoint port must be nonzero".to_string());
    }
    let host = endpoint
        .host
        .parse::<IpAddr>()
        .map_err(|_| "endpoint host must be a numeric IP address".to_string())?;
    Ok(SocketAddr::new(host, endpoint.port))
}

fn host_header(endpoint: &Endpoint) -> Result<String, String> {
    let address = socket_address(endpoint)?;
    let authority = match address.ip() {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => format!("[{}]", address),
    };
    if endpoint.port == 443 {
        Ok(authority)
    } else {
        Ok(format!("{}:{}", authority, endpoint.port))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TransportErrorKind {
    Connect,
    Tls,
    Response,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TransportError {
    kind: TransportErrorKind,
}

impl TransportError {
    fn connect(_message: impl Into<String>) -> Self {
        Self {
            kind: TransportErrorKind::Connect,
        }
    }

    fn tls(_message: impl Into<String>) -> Self {
        Self {
            kind: TransportErrorKind::Tls,
        }
    }

    fn response(_message: impl Into<String>) -> Self {
        Self {
            kind: TransportErrorKind::Response,
        }
    }
}

trait Transport {
    fn exchange(&mut self, endpoint: &Endpoint, request: &[u8])
        -> Result<Response, TransportError>;
}

fn retry_delay(attempt: usize, response: &Response) -> Option<Duration> {
    if attempt + 1 >= MAX_ATTEMPTS || !retryable_status(response.status) {
        return None;
    }
    let seconds = response
        .retry_after()
        .unwrap_or(0)
        .min(MAX_RETRY_AFTER_SECS);
    Some(Duration::from_secs(seconds))
}

fn parse_server_ca(value: &str) -> Result<CertificateDer<'static>, String> {
    let value = value.trim();
    if value.is_empty() || value.len() > MAX_RESPONSE_BYTES {
        return Err("invalid pinned server CA".to_string());
    }
    if value.starts_with("-----BEGIN CERTIFICATE-----") {
        let mut input = value.as_bytes();
        let certificates = rustls_pemfile::certs(&mut input)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "invalid pinned server CA".to_string())?;
        if certificates.len() != 1 {
            return Err("invalid pinned server CA".to_string());
        }
        Ok(certificates.into_iter().next().unwrap())
    } else {
        let der = base64::engine::general_purpose::STANDARD
            .decode(value)
            .map_err(|_| "invalid pinned server CA".to_string())?;
        Ok(CertificateDer::from(der))
    }
}

struct TlsTransport {
    connector: Arc<rustls::ClientConfig>,
}

impl TlsTransport {
    #[allow(deprecated)]
    fn new(profile: &Profile) -> Result<Self, String> {
        let certificate = parse_server_ca(&profile.server_ca)?;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(certificate)
            .map_err(|_| "invalid pinned server CA".to_string())?;
        let connector = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| "failed to initialize pinned TLS".to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Self {
            connector: Arc::new(connector),
        })
    }
}

impl Transport for TlsTransport {
    fn exchange(
        &mut self,
        endpoint: &Endpoint,
        request: &[u8],
    ) -> Result<Response, TransportError> {
        let address = socket_address(endpoint).map_err(TransportError::connect)?;
        let stream = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT)
            .map_err(|_| TransportError::connect("TCP connect failed"))?;
        stream
            .set_read_timeout(Some(IO_TIMEOUT))
            .map_err(|_| TransportError::connect("failed to set TLS read timeout"))?;
        stream
            .set_write_timeout(Some(IO_TIMEOUT))
            .map_err(|_| TransportError::connect("failed to set TLS write timeout"))?;
        let server_name = rustls::pki_types::ServerName::IpAddress(address.ip().into());
        let connection = rustls::ClientConnection::new(self.connector.clone(), server_name)
            .map_err(|_| TransportError::tls("failed to initialize TLS session"))?;
        let mut stream = rustls::StreamOwned::new(connection, stream);
        while stream.conn.is_handshaking() {
            stream
                .conn
                .complete_io(&mut stream.sock)
                .map_err(|_| TransportError::tls("TLS handshake failed"))?;
        }
        stream
            .write_all(request)
            .map_err(|_| TransportError::response("failed to write HTTPS request"))?;
        stream
            .flush()
            .map_err(|_| TransportError::response("failed to flush HTTPS request"))?;
        read_response(&mut BufReader::new(stream)).map_err(TransportError::response)
    }
}

pub const POLL_PATH: &str = "/api/v1/endpoint-agent/poll";
pub const RESULT_PATH_PREFIX: &str = "/api/v1/endpoint-agent/result/";
pub const MAX_REQUEST_BODY_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024;

#[derive(Debug)]
pub struct PollResponse {
    pub request: Option<String>,
    pub file_walk: Option<serde_json::Value>,
}

#[derive(Debug)]
pub struct PollOutcome {
    pub request: Option<String>,
    pub file_walk: Option<serde_json::Value>,
    pub selected_port: u16,
}

#[derive(Debug)]
pub struct ResultOutcome {
    pub continuation: bool,
    pub selected_port: u16,
}

#[derive(Debug)]
pub struct SendOutcome {
    pub response: Response,
    pub selected_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientErrorKind {
    Request,
    Certificate,
    Connect,
    Tls,
    Http,
    Response,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientError {
    pub kind: ClientErrorKind,
    pub selected_port: Option<u16>,
    pub http_status: Option<u16>,
}

impl ClientError {
    fn new(kind: ClientErrorKind, selected_port: Option<u16>) -> Self {
        Self {
            kind,
            selected_port,
            http_status: None,
        }
    }

    fn with_http_status(mut self, status: u16) -> Self {
        self.http_status = Some(status);
        self
    }
}

pub fn prepare_poll_request(
    endpoint: &Endpoint,
    profile: &Profile,
) -> Result<PreparedRequest, String> {
    build_request(endpoint, profile, POLL_PATH, None, true, &[])
}

pub fn prepare_result_request(
    endpoint: &Endpoint,
    profile: &Profile,
    request_uuid: &str,
    gzip_json: &[u8],
) -> Result<PreparedRequest, String> {
    if !valid_uuid(request_uuid) {
        return Err("invalid request UUID".to_string());
    }
    let path = format!("{}{}", RESULT_PATH_PREFIX, request_uuid);
    build_request(
        endpoint,
        profile,
        &path,
        Some("application/gzip"),
        false,
        gzip_json,
    )
}

pub fn parse_poll_response(body: &[u8]) -> Result<PollResponse, String> {
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "invalid poll JSON".to_string())?;
    let object = value
        .as_object()
        .ok_or_else(|| "poll response must be an object".to_string())?;
    let request = match object
        .get("request")
        .ok_or_else(|| "poll response is missing request".to_string())?
    {
        serde_json::Value::Null => None,
        serde_json::Value::String(value) if valid_uuid(value) => Some(value.clone()),
        _ => return Err("invalid poll request UUID".to_string()),
    };
    let file_walk = match object.get("file_walk") {
        None => None,
        Some(value) if value.is_object() => Some(value.clone()),
        _ => return Err("invalid file_walk object".to_string()),
    };
    Ok(PollResponse { request, file_walk })
}

pub fn parse_result_response(body: &[u8]) -> Result<bool, String> {
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "invalid result JSON".to_string())?;
    let object = value
        .as_object()
        .ok_or_else(|| "result response must be an object".to_string())?;
    if object.get("saved").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err("result was not saved".to_string());
    }
    match object.get("continuation") {
        None => Ok(false),
        Some(serde_json::Value::Bool(value)) => Ok(*value),
        _ => Err("invalid result continuation".to_string()),
    }
}

fn send_requests_with_transport<T: Transport, S: FnMut(Duration)>(
    transport: &mut T,
    endpoints: &[Endpoint],
    requests: &[PreparedRequest],
    mut sleep: S,
) -> Result<SendOutcome, ClientError> {
    if endpoints.is_empty() || endpoints.len() != requests.len() {
        return Err(ClientError::new(ClientErrorKind::Request, None));
    }
    'endpoints: for (index, (endpoint, request)) in endpoints.iter().zip(requests).enumerate() {
        for attempt in 0..MAX_ATTEMPTS {
            match transport.exchange(endpoint, request.bytes()) {
                Ok(response) => {
                    if retryable_status(response.status) {
                        if let Some(delay) = retry_delay(attempt, &response) {
                            sleep(delay);
                            continue;
                        }
                        if index + 1 < endpoints.len() {
                            continue 'endpoints;
                        }
                    }
                    return Ok(SendOutcome {
                        response,
                        selected_port: endpoint.port,
                    });
                }
                Err(error)
                    if matches!(
                        error.kind,
                        TransportErrorKind::Connect | TransportErrorKind::Tls
                    ) =>
                {
                    if index + 1 < endpoints.len() {
                        continue 'endpoints;
                    }
                    if attempt + 1 < MAX_ATTEMPTS {
                        sleep(Duration::from_millis(200));
                        continue;
                    }
                    let kind = if error.kind == TransportErrorKind::Tls {
                        ClientErrorKind::Tls
                    } else {
                        ClientErrorKind::Connect
                    };
                    return Err(ClientError::new(kind, Some(endpoint.port)));
                }
                Err(_) => {
                    return Err(ClientError::new(
                        ClientErrorKind::Response,
                        Some(endpoint.port),
                    ))
                }
            }
        }
    }
    Err(ClientError::new(ClientErrorKind::Request, None))
}

fn execute_requests(
    profile: &Profile,
    endpoints: Vec<Endpoint>,
    requests: Vec<PreparedRequest>,
) -> Result<SendOutcome, ClientError> {
    let primary_port = endpoints.first().map(|endpoint| endpoint.port);
    let mut transport = TlsTransport::new(profile)
        .map_err(|_| ClientError::new(ClientErrorKind::Certificate, primary_port))?;
    send_requests_with_transport(&mut transport, &endpoints, &requests, std::thread::sleep)
}

fn request_endpoints(primary: &Endpoint, fallback: Option<Endpoint>) -> Vec<Endpoint> {
    let mut endpoints = vec![primary.clone()];
    if let Some(fallback) = fallback {
        endpoints.push(fallback);
    }
    endpoints
}

fn require_success(outcome: &SendOutcome) -> Result<(), ClientError> {
    if (200..300).contains(&outcome.response.status) {
        Ok(())
    } else {
        Err(
            ClientError::new(ClientErrorKind::Http, Some(outcome.selected_port))
                .with_http_status(outcome.response.status),
        )
    }
}

pub fn poll_once(
    profile: &Profile,
    primary: &Endpoint,
    fallback: Option<Endpoint>,
) -> Result<PollOutcome, ClientError> {
    let endpoints = request_endpoints(primary, fallback);
    let requests = endpoints
        .iter()
        .map(|endpoint| prepare_poll_request(endpoint, profile))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ClientError::new(ClientErrorKind::Request, Some(primary.port)))?;
    let outcome = execute_requests(profile, endpoints, requests)?;
    require_success(&outcome)?;
    let parsed = parse_poll_response(&outcome.response.body)
        .map_err(|_| ClientError::new(ClientErrorKind::Response, Some(outcome.selected_port)))?;
    Ok(PollOutcome {
        request: parsed.request,
        file_walk: parsed.file_walk,
        selected_port: outcome.selected_port,
    })
}

pub fn send_result(
    profile: &Profile,
    primary: &Endpoint,
    fallback: Option<Endpoint>,
    request_uuid: &str,
    gzip_json: &[u8],
) -> Result<ResultOutcome, ClientError> {
    let endpoints = request_endpoints(primary, fallback);
    let requests = endpoints
        .iter()
        .map(|endpoint| prepare_result_request(endpoint, profile, request_uuid, gzip_json))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ClientError::new(ClientErrorKind::Request, Some(primary.port)))?;
    let outcome = execute_requests(profile, endpoints, requests)?;
    require_success(&outcome)?;
    let continuation = parse_result_response(&outcome.response.body)
        .map_err(|_| ClientError::new(ClientErrorKind::Response, Some(outcome.selected_port)))?;
    Ok(ResultOutcome {
        continuation,
        selected_port: outcome.selected_port,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn retry_after(&self) -> Option<u64> {
        self.headers.get("retry-after")?.parse().ok()
    }
}

pub fn read_response<R: BufRead>(reader: &mut R) -> Result<Response, String> {
    let mut header_budget = MAX_RESPONSE_BYTES;
    let status_line = read_crlf_line(reader, &mut header_budget)?;
    let status_text = status_line
        .strip_prefix("HTTP/1.1 ")
        .ok_or_else(|| "expected an HTTP/1.1 response".to_string())?;
    if status_text.len() < 3
        || !status_text.as_bytes()[..3].iter().all(u8::is_ascii_digit)
        || status_text
            .as_bytes()
            .get(3)
            .map_or(false, |byte| *byte != b' ')
    {
        return Err("invalid HTTP status line".to_string());
    }
    let status = status_text[..3]
        .parse::<u16>()
        .map_err(|_| "invalid HTTP status".to_string())?;
    if status < 100 {
        return Err("invalid HTTP status".to_string());
    }
    if (300..400).contains(&status) {
        return Err("redirect responses are not accepted".to_string());
    }

    let mut headers = BTreeMap::new();
    let mut content_length = None;
    let mut transfer_encoding = None;
    loop {
        let line = read_crlf_line(reader, &mut header_budget)?;
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "malformed HTTP header".to_string())?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
            || value
                .bytes()
                .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
        {
            return Err("invalid HTTP header".to_string());
        }
        let name = name.to_ascii_lowercase();
        let value = value
            .trim_matches(|character| character == ' ' || character == '\t')
            .to_string();
        match name.as_str() {
            "content-length" => {
                if content_length.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return Err("invalid or duplicate Content-Length".to_string());
                }
                let length = value
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length".to_string())?;
                if length > MAX_RESPONSE_BYTES {
                    return Err("response body exceeds the size limit".to_string());
                }
                content_length = Some(length);
            }
            "transfer-encoding" => {
                if transfer_encoding.is_some() {
                    return Err("duplicate Transfer-Encoding".to_string());
                }
                transfer_encoding = Some(value.clone());
            }
            _ => {}
        }
        headers
            .entry(name)
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(&value);
            })
            .or_insert(value);
    }

    if content_length.is_some() && transfer_encoding.is_some() {
        return Err("ambiguous response framing".to_string());
    }
    let body = if (100..200).contains(&status) || status == 204 || status == 304 {
        Vec::new()
    } else if let Some(encoding) = transfer_encoding {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err("unsupported Transfer-Encoding".to_string());
        }
        read_chunked_body(reader)?
    } else if let Some(length) = content_length {
        let mut body = Vec::new();
        reader
            .take(length as u64)
            .read_to_end(&mut body)
            .map_err(|_| "failed to read response body".to_string())?;
        body
    } else {
        return Err("response has no bounded body framing".to_string());
    };

    Ok(Response {
        status,
        headers,
        body,
    })
}

fn read_crlf_line<R: BufRead>(reader: &mut R, budget: &mut usize) -> Result<String, String> {
    let mut line = Vec::new();
    loop {
        if *budget == 0 {
            return Err("HTTP headers exceed the size limit".to_string());
        }
        let mut byte = [0u8; 1];
        reader
            .read_exact(&mut byte)
            .map_err(|_| "truncated HTTP headers".to_string())?;
        *budget -= 1;
        if byte[0] == b'\n' {
            if line.pop() != Some(b'\r') {
                return Err("HTTP lines must end with CRLF".to_string());
            }
            return String::from_utf8(line).map_err(|_| "non-UTF-8 HTTP header".to_string());
        }
        line.push(byte[0]);
    }
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    let mut framing_budget = MAX_RESPONSE_BYTES;
    loop {
        let line = read_crlf_line(reader, &mut framing_budget)?;
        if line.is_empty() || !line.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid chunk size".to_string());
        }
        let size =
            usize::from_str_radix(&line, 16).map_err(|_| "invalid chunk size".to_string())?;
        if size == 0 {
            loop {
                if read_crlf_line(reader, &mut framing_budget)?.is_empty() {
                    return Ok(body);
                }
            }
        }
        if size > MAX_RESPONSE_BYTES - body.len() {
            return Err("response body exceeds the size limit".to_string());
        }
        let start = body.len();
        body.resize(start + size, 0);
        reader
            .read_exact(&mut body[start..])
            .map_err(|_| "truncated chunk".to_string())?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|_| "truncated chunk delimiter".to_string())?;
        if crlf != *b"\r\n" {
            return Err("invalid chunk delimiter".to_string());
        }
    }
}

pub fn retryable_status(status: u16) -> bool {
    matches!(status, 502 | 503 | 504)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::{BufReader, Cursor};

    fn response(raw: &[u8]) -> Result<Response, String> {
        read_response(&mut BufReader::new(Cursor::new(raw)))
    }

    #[test]
    fn reads_content_length_response() {
        let parsed = response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\nRetry-After: 5\r\n\r\n{\"request\":null}\n",
        )
        .unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, b"{\"request\":null}\n");
        assert_eq!(parsed.retry_after(), Some(5));
    }

    #[test]
    fn reads_chunked_response() {
        let parsed = response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n5\r\n:1}\r\n\r\n0\r\n\r\n").unwrap();
        assert_eq!(parsed.body, b"{\"a\":1}\r\n");
    }

    #[test]
    fn rejects_ambiguous_or_unbounded_responses() {
        for raw in [
            &b"HTTP/1.1 200 OK\r\n\r\nnull"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                [..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n"[..],
        ] {
            assert!(response(raw).is_err());
        }
    }

    #[test]
    fn accepts_bodyless_status_without_length() {
        let parsed = response(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        assert!(parsed.body.is_empty());
    }

    #[test]
    fn retries_only_temporary_gateway_statuses() {
        for status in [502, 503, 504] {
            assert!(retryable_status(status));
        }
        for status in [200, 400, 401, 403, 404, 409, 500, 501] {
            assert!(!retryable_status(status));
        }
    }

    const REQUEST_UUID: &str = "123e4567-e89b-42d3-a456-426614174000";
    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIDOzCCAiOgAwIBAgIJAIdx973umC+lMA0GCSqGSIb3DQEBCwUAMEUxCzAJBgNV\nBAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBX\naWRnaXRzIFB0eSBMdGQwHhcNMTYwODE0MTcwMDAzWhcNMzcxMjMxMjM1OTU5WjBa\nMQswCQYDVQQGEwJBVTETMBEGA1UECAwKU29tZS1TdGF0ZTEhMB8GA1UECgwYSW50\nZXJuZXQgV2lkZ2l0cyBQdHkgTHRkMRMwEQYDVQQDDApmb29iYXIuY29tMIIBIjAN\nBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqPQljESzF6NQhf4jkYfQeDYbSRf/\nLUfT5RvebDb8lrkEP/I33r/vMxK6ZcXy5LdKSanKImRvIPTVNJFOqOU/v9UIGXJQ\ngKGWktCasZqKNmJP9ULI9eqZzAXNdLkg5OlfWiUl9bysDjVTUsIhwNTIV/ou1n+/\nytJ4qvpO4TpIZXhZFoGbVKuNYF4dVXzroJGu1JLWJ5PZqwWwDI5mpaGTZ9qTDAEM\nVYOE4Yi5t877lqr1wEls1GXOyAHdRmzeALQ7obNudnqhPROIkx5OxdeMAEtSVqr+\nuuoUXhh65mSRsdMUEzPbzw9RzebdlNyk34Tv5k5QFFlcoPbQrTs26CoLNQIDAQAB\noxkwFzAVBgNVHREEDjAMggpmb29iYXIuY29tMA0GCSqGSIb3DQEBCwUAA4IBAQCZ\nGV/9YOKs4fKLPJvyt+enPsQyWKZuWgLm2DErwxFIVhD60vqdKGqDLaEtyxXU42nk\nqeu8mcXFa5ovvQtea0Ciz+eS9sURtaP3pkIyAsawsoc6t9PWe6yHkwCHfEjpoxn9\nqyY6JvVBhVamrHvKW5RDJZB9S5V3m5yIAGk8JH0uqkgfYTolXG0mVUOZfvENsrV3\nc2vVTmBJ/oKm3My/XvFeJ6G9CgZsd0fPdwoKVAS2UZmTDYIAoaHX8HVj7ZbC5/Ow\n/RiL+A3kAk/X/1MieqEkA09g9cwY7WivfwJa/G373uNW/KpfuQPi9uPtVUdpPcie\nr6+uIHZ2EaIRvkIIYS/7\n-----END CERTIFICATE-----\n";

    fn endpoint(value: &str) -> Endpoint {
        crate::config::parse_endpoint(value, None).unwrap().0
    }

    fn profile() -> Profile {
        Profile {
            id: "agent-id".to_string(),
            credential: "credential-secret".to_string(),
            hostname: "synthetic-host".to_string(),
            platform: "windows".to_string(),
            server_ca: TEST_CA_PEM.to_string(),
            server: None,
            fallback_port: None,
        }
    }

    fn gzip_json() -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut encoder, br#"{"snapshot":[1,2,3]}"#).unwrap();
        encoder.finish().unwrap()
    }

    fn status_response(status: u16, retry_after: Option<u64>) -> Response {
        let mut headers = BTreeMap::new();
        if let Some(value) = retry_after {
            headers.insert("retry-after".to_string(), value.to_string());
        }
        Response {
            status,
            headers,
            body: Vec::new(),
        }
    }

    #[test]
    fn prepared_request_redacts_credential_from_debug() {
        let profile = profile();
        let request = prepare_result_request(
            &endpoint("https://192.0.2.10"),
            &profile,
            REQUEST_UUID,
            &gzip_json(),
        )
        .unwrap();
        let debug = format!("{:?}", request);
        assert!(!debug.contains(&profile.credential));
        assert!(!debug.contains(&profile.id));
        assert!(!debug.contains("Authorization"));
        assert!(!debug.contains(TEST_CA_PEM));
    }

    #[test]
    fn prepared_request_uses_correct_host_and_fixed_headers() {
        for (value, host) in [
            ("https://192.0.2.10", "192.0.2.10"),
            ("https://192.0.2.10:8443", "192.0.2.10:8443"),
            ("https://[fd00::1]", "[fd00::1]"),
            ("https://[fd00::1]:444", "[fd00::1]:444"),
        ] {
            let request =
                prepare_result_request(&endpoint(value), &profile(), REQUEST_UUID, &gzip_json())
                    .unwrap();
            let headers_end = request
                .bytes()
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .unwrap();
            let headers = String::from_utf8(request.bytes()[..headers_end].to_vec()).unwrap();
            assert!(headers.starts_with(
                "POST /api/v1/endpoint-agent/result/123e4567-e89b-42d3-a456-426614174000 HTTP/1.1\r\n"
            ));
            assert!(headers.contains(&format!("Host: {}\r\n", host)));
            assert!(headers.contains("Authorization: Bearer agent-id.credential-secret\r\n"));
            assert!(headers.contains("Content-Type: application/gzip\r\n"));
            assert!(!headers.contains("Content-Encoding"));
            assert!(headers.contains("Connection: close\r\n"));
        }
    }

    #[test]
    fn result_request_preserves_the_existing_gzip_snapshot() {
        let gzip = gzip_json();
        let request = prepare_result_request(
            &endpoint("https://192.0.2.10"),
            &profile(),
            REQUEST_UUID,
            &gzip,
        )
        .unwrap();
        let headers_end = request
            .bytes()
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap();
        let headers = String::from_utf8(request.bytes()[..headers_end].to_vec()).unwrap();
        assert!(headers.contains(&format!("Content-Length: {}\r\n", gzip.len())));
        assert_eq!(&request.bytes()[headers_end + 4..], gzip);
    }

    #[test]
    fn poll_request_has_empty_body_and_file_walk_marker() {
        let request = prepare_poll_request(&endpoint("https://192.0.2.10"), &profile()).unwrap();
        let headers_end = request
            .bytes()
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap();
        let headers = String::from_utf8(request.bytes()[..headers_end].to_vec()).unwrap();
        assert!(headers.starts_with("POST /api/v1/endpoint-agent/poll HTTP/1.1\r\n"));
        assert!(headers.contains("Authorization: Bearer agent-id.credential-secret\r\n"));
        assert!(headers.contains("Content-Length: 0\r\n"));
        assert!(headers.contains("X-AuditLedger-File-Walk: 1\r\n"));
        assert!(headers.contains("Connection: close\r\n"));
        assert_eq!(&request.bytes()[headers_end + 4..], b"");
    }

    #[test]
    fn retry_policy_rejects_permanent_statuses_and_bounds_delay() {
        for status in [400, 401, 403, 404, 409, 500] {
            assert_eq!(retry_delay(0, &status_response(status, Some(60))), None);
        }
        for status in [502, 503, 504] {
            let delay = retry_delay(0, &status_response(status, Some(60))).unwrap();
            assert_eq!(delay, Duration::from_secs(MAX_RETRY_AFTER_SECS));
            assert_eq!(
                retry_delay(MAX_ATTEMPTS - 1, &status_response(status, Some(60))),
                None
            );
        }
    }

    struct RecordingTransport {
        attempts: Vec<(u16, Vec<u8>)>,
        outcomes: std::collections::VecDeque<Result<Response, TransportError>>,
    }

    impl Transport for RecordingTransport {
        fn exchange(
            &mut self,
            endpoint: &Endpoint,
            request: &[u8],
        ) -> Result<Response, TransportError> {
            self.attempts.push((endpoint.port, request.to_vec()));
            self.outcomes.pop_front().unwrap()
        }
    }

    #[test]
    fn retries_reuse_the_exact_same_prepared_bytes() {
        let endpoint = endpoint("https://192.0.2.10:8443");
        let request =
            prepare_result_request(&endpoint, &profile(), REQUEST_UUID, &gzip_json()).unwrap();
        let mut transport = RecordingTransport {
            attempts: Vec::new(),
            outcomes: [
                Err(TransportError::connect("synthetic connect failure")),
                Ok(status_response(502, Some(0))),
                Ok(status_response(200, None)),
            ]
            .into_iter()
            .collect(),
        };
        let outcome = send_requests_with_transport(
            &mut transport,
            std::slice::from_ref(&endpoint),
            std::slice::from_ref(&request),
            |_| {},
        )
        .unwrap();
        assert_eq!(outcome.response.status, 200);
        assert_eq!(transport.attempts.len(), MAX_ATTEMPTS);
        assert!(transport
            .attempts
            .iter()
            .all(|(port, bytes)| *port == 8443 && bytes == request.bytes()));
    }

    #[test]
    fn server_ca_accepts_strict_base64_der_and_pem() {
        use base64::Engine as _;

        let pem_base64 = TEST_CA_PEM
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>();
        let der = base64::engine::general_purpose::STANDARD
            .decode(pem_base64)
            .unwrap();
        let mut der_profile = profile();
        der_profile.server_ca = base64::engine::general_purpose::STANDARD.encode(der);
        assert!(TlsTransport::new(&der_profile).is_ok());
        assert!(TlsTransport::new(&profile()).is_ok());

        for invalid in ["synthetic-ca-secret", "QUJD RA==", "!!!!"] {
            let mut invalid_profile = profile();
            invalid_profile.server_ca = invalid.to_string();
            let error = TlsTransport::new(&invalid_profile).err().unwrap();
            assert!(!error.contains(invalid));
            assert!(!error.contains(&invalid_profile.credential));
        }
    }

    #[test]
    fn bearer_components_reject_injection_without_leaking_secrets() {
        for (id, credential) in [
            ("bad\r\nid", "credential-secret"),
            ("agent-id", "bad\ncredential"),
            ("bad id", "credential-secret"),
            ("agent-id", "bad credential"),
            ("агент", "credential-secret"),
        ] {
            let mut profile = profile();
            profile.id = id.to_string();
            profile.credential = credential.to_string();
            let error =
                prepare_poll_request(&endpoint("https://192.0.2.10"), &profile).unwrap_err();
            assert!(!error.contains(id));
            assert!(!error.contains(credential));
        }
    }

    #[test]
    fn result_uuid_is_validated_before_path_construction() {
        for invalid in [
            "",
            "not-a-uuid",
            "123e4567-e89b-42d3-a456-42661417400",
            "123e4567-e89b-42d3-a456-426614174000/extra",
            "123e4567-e89b-42d3-a456-42661417400g",
            "123e4567-e89b-42d3-a456-426614174000\r\nX-Test: injected",
        ] {
            assert!(prepare_result_request(
                &endpoint("https://192.0.2.10"),
                &profile(),
                invalid,
                &gzip_json(),
            )
            .is_err());
        }
        assert!(prepare_result_request(
            &endpoint("https://192.0.2.10"),
            &profile(),
            REQUEST_UUID,
            &gzip_json(),
        )
        .is_ok());
    }

    #[test]
    fn poll_response_validates_uuid_and_file_walk_shape() {
        let idle = parse_poll_response(br#"{"request":null}"#).unwrap();
        assert_eq!(idle.request, None);
        assert!(idle.file_walk.is_none());

        let pending = parse_poll_response(
            br#"{"request":"123e4567-e89b-42d3-a456-426614174000","file_walk":{"roots":[]}}"#,
        )
        .unwrap();
        assert_eq!(pending.request.as_deref(), Some(REQUEST_UUID));
        assert!(pending.file_walk.unwrap().is_object());

        for invalid in [
            &br#"{"request":"not-a-uuid"}"#[..],
            &br#"{"request":42}"#[..],
            &br#"{"request":null,"file_walk":[]}"#[..],
            &br#"not json"#[..],
        ] {
            assert!(parse_poll_response(invalid).is_err());
        }
    }

    #[test]
    fn result_response_requires_saved_true_and_boolean_continuation() {
        assert_eq!(
            parse_result_response(br#"{"saved":true,"continuation":true}"#).unwrap(),
            true
        );
        assert_eq!(
            parse_result_response(br#"{"saved":true,"continuation":false}"#).unwrap(),
            false
        );
        assert_eq!(parse_result_response(br#"{"saved":true}"#).unwrap(), false);
        for invalid in [
            &br#"{"saved":false,"continuation":false}"#[..],
            &br#"{"saved":"true","continuation":false}"#[..],
            &br#"{"saved":true,"continuation":"false"}"#[..],
            &br#"{"saved":true,"continuation":null}"#[..],
            &br#"not json"#[..],
        ] {
            assert!(parse_result_response(invalid).is_err());
        }
    }

    #[test]
    fn fallback_is_used_only_for_retryable_outcomes() {
        let endpoints = [
            endpoint("https://192.0.2.10"),
            endpoint("https://192.0.2.10:8443"),
        ];
        let requests = endpoints
            .iter()
            .map(|endpoint| {
                prepare_result_request(endpoint, &profile(), REQUEST_UUID, &gzip_json()).unwrap()
            })
            .collect::<Vec<_>>();

        for status in [400, 401, 403, 404, 409, 500] {
            let mut transport = RecordingTransport {
                attempts: Vec::new(),
                outcomes: [Ok(status_response(status, None))].into_iter().collect(),
            };
            let outcome =
                send_requests_with_transport(&mut transport, &endpoints, &requests, |_| {})
                    .unwrap();
            assert_eq!(outcome.response.status, status);
            assert_eq!(outcome.selected_port, 443);
            assert_eq!(transport.attempts.len(), 1);
        }

        for status in [502, 503, 504] {
            let mut transport = RecordingTransport {
                attempts: Vec::new(),
                outcomes: [
                    Ok(status_response(status, Some(0))),
                    Ok(status_response(status, Some(0))),
                    Ok(status_response(status, Some(0))),
                    Ok(status_response(200, None)),
                ]
                .into_iter()
                .collect(),
            };
            let outcome =
                send_requests_with_transport(&mut transport, &endpoints, &requests, |_| {})
                    .unwrap();
            assert_eq!(outcome.response.status, 200);
            assert_eq!(outcome.selected_port, 8443);
            assert_eq!(transport.attempts.len(), MAX_ATTEMPTS + 1);
            assert!(transport.attempts[..MAX_ATTEMPTS]
                .iter()
                .all(|(port, bytes)| *port == 443 && bytes == requests[0].bytes()));
            assert_eq!(transport.attempts[MAX_ATTEMPTS].1, requests[1].bytes());
        }

        for error in [
            TransportError::connect("synthetic"),
            TransportError::tls("synthetic"),
        ] {
            let mut transport = RecordingTransport {
                attempts: Vec::new(),
                outcomes: [Err(error), Ok(status_response(200, None))]
                    .into_iter()
                    .collect(),
            };
            let outcome =
                send_requests_with_transport(&mut transport, &endpoints, &requests, |_| {})
                    .unwrap();
            assert_eq!(outcome.selected_port, 8443);
            assert_eq!(transport.attempts.len(), 2);
        }
    }

    #[test]
    fn request_body_and_headers_are_bounded() {
        assert!(prepare_result_request(
            &endpoint("https://192.0.2.10"),
            &profile(),
            REQUEST_UUID,
            &vec![0; MAX_REQUEST_BODY_BYTES + 1],
        )
        .is_err());
        let mut profile = profile();
        profile.id = "x".repeat(MAX_REQUEST_HEADER_BYTES);
        assert!(prepare_poll_request(&endpoint("https://192.0.2.10"), &profile).is_err());
    }

    #[test]
    fn result_request_boundary_matches_server_without_changing_response_limit() {
        assert_eq!(MAX_RESPONSE_BYTES, 1024 * 1024);
        assert_eq!(MAX_REQUEST_BODY_BYTES, 32 * 1024 * 1024);
        let just_over_response_limit = vec![0x5a; MAX_RESPONSE_BYTES + 1];
        let prepared = prepare_result_request(
            &endpoint("https://192.0.2.10"),
            &profile(),
            REQUEST_UUID,
            &just_over_response_limit,
        )
        .unwrap();
        assert!(prepared.bytes().len() > just_over_response_limit.len());

        let over_request_limit = vec![0x5a; MAX_REQUEST_BODY_BYTES + 1];
        let error = prepare_result_request(
            &endpoint("https://192.0.2.10"),
            &profile(),
            REQUEST_UUID,
            &over_request_limit,
        )
        .unwrap_err();
        assert!(!error.contains("credential-secret"));
        assert!(!error.contains("agent-id"));
        assert!(!error.contains("192.0.2.10"));
        assert!(!error.contains(REQUEST_UUID));
    }

    #[test]
    fn oversized_result_is_a_sanitized_request_error_before_tls() {
        let oversized = vec![0; MAX_REQUEST_BODY_BYTES + 1];
        let error = send_result(
            &profile(),
            &endpoint("https://192.0.2.10"),
            None,
            REQUEST_UUID,
            &oversized,
        )
        .unwrap_err();
        assert_eq!(error.kind, ClientErrorKind::Request);
        assert_eq!(error.http_status, None);
        let debug = format!("{error:?}");
        assert!(!debug.contains("credential-secret"));
        assert!(!debug.contains("agent-id"));
        assert!(!debug.contains("192.0.2.10"));
    }

    #[test]
    fn http_error_retains_numeric_status_without_response_content() {
        let mut response = status_response(413, None);
        response.body = b"synthetic-credential-secret".to_vec();
        let error = require_success(&SendOutcome {
            response,
            selected_port: 443,
        })
        .unwrap_err();
        assert_eq!(error.kind, ClientErrorKind::Http);
        assert_eq!(error.http_status, Some(413));
        let debug = format!("{error:?}");
        assert!(!debug.contains("synthetic-credential-secret"));
        assert!(!debug.contains("Authorization"));
    }

    #[test]
    fn tls_transport_uses_windows7_compatible_backend_without_weakening_validation() {
        let implementation = include_str!("https.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        for required in [
            "rustls::ClientConfig",
            "rustls::crypto::ring::default_provider",
            "with_root_certificates",
            "rustls::version::TLS12",
            "rustls::pki_types::ServerName::IpAddress",
        ] {
            assert!(implementation.contains(required), "missing {required}");
        }
    }

    #[test]
    fn tls_implementation_has_no_certificate_or_hostname_bypasses() {
        let implementation = include_str!("https.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        assert!(implementation.contains("rustls::RootCertStore::empty"));
        assert!(implementation.contains("rustls::version::TLS12"));
        assert!(implementation.contains("rustls_pemfile::certs"));
        assert!(implementation.contains("with_root_certificates"));
        for forbidden in [
            concat!("accept_", "invalid_certs"),
            concat!("accept_", "invalid_hostnames"),
            concat!("danger_accept_", "invalid_certs"),
            concat!("danger_accept_", "invalid_hostnames"),
            "with_custom_certificate_verifier",
            "set_certificate_verifier",
        ] {
            assert!(!implementation.contains(forbidden), "found {forbidden}");
        }
    }
}
