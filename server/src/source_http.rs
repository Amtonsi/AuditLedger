use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ureq::tls::{PemItem, RootCerts, TlsConfig, TlsProvider};

use crate::auth::AuthError;

pub(crate) type Response = ureq::http::Response<ureq::Body>;
const MAX_CA_BUNDLE: u64 = 4 * 1024 * 1024;

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn loopback_url(url: &str) -> bool {
    url.strip_prefix("http://")
        .and_then(|rest| rest.split(['/', ':']).next())
        .is_some_and(|host| host == "127.0.0.1" || host == "localhost" || host == "[::1]")
}

fn valid_url(url: &str) -> bool {
    if url.len() > 16 * 1024 || url.chars().any(char::is_whitespace) || url.contains('@') {
        return false;
    }
    if url.starts_with("https://") {
        return url[8..]
            .split('/')
            .next()
            .is_some_and(|host| !host.is_empty());
    }
    cfg!(test) && loopback_url(url)
}

#[derive(Clone)]
pub(crate) struct HttpClient {
    agent: ureq::Agent,
}

impl HttpClient {
    pub(crate) fn for_source(source: &str, timeout: Duration) -> Result<Self, AuthError> {
        let setting = format!(
            "AUDIT_{}_CA_BUNDLE",
            source.to_ascii_uppercase().replace('-', "_")
        );
        let bundle =
            std::env::var_os(&setting).or_else(|| std::env::var_os("AUDIT_SOURCE_CA_BUNDLE"));
        let roots = if let Some(path) = bundle {
            let path = Path::new(&path);
            let metadata = std::fs::symlink_metadata(path)
                .map_err(|_| invalid("Файл доверенных сертификатов источника недоступен."))?;
            if !metadata.is_file()
                || metadata.file_type().is_symlink()
                || metadata.len() == 0
                || metadata.len() > MAX_CA_BUNDLE
            {
                return Err(invalid(
                    "Некорректный файл доверенных сертификатов источника.",
                ));
            }
            let pem = std::fs::read(path)
                .map_err(|_| invalid("Не удалось прочитать доверенные сертификаты источника."))?;
            let mut certificates = Vec::new();
            for item in ureq::tls::parse_pem(&pem) {
                match item.map_err(|_| invalid("Повреждён PEM-файл доверенных сертификатов."))?
                {
                    PemItem::Certificate(certificate) => certificates.push(certificate),
                    _ => {
                        return Err(invalid(
                            "Файл доверенных сертификатов содержит посторонние данные.",
                        ));
                    }
                }
            }
            if certificates.is_empty() {
                return Err(invalid("В PEM-файле нет доверенных сертификатов."));
            }
            RootCerts::Specific(Arc::new(certificates))
        } else {
            RootCerts::PlatformVerifier
        };
        let tls = TlsConfig::builder()
            .provider(TlsProvider::NativeTls)
            .root_certs(roots)
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(!cfg!(test))
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .timeout_global(Some(timeout))
            .timeout_connect(Some(Duration::from_secs(12)))
            .build()
            .new_agent();
        Ok(Self { agent })
    }

    pub(crate) fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<Response, AuthError> {
        if !valid_url(url) {
            return Err(invalid("Запрещённый или некорректный URL источника."));
        }
        let mut request = self
            .agent
            .get(url)
            .header(
                "User-Agent",
                concat!(
                    "AuditLedger/",
                    env!("CARGO_PKG_VERSION"),
                    " catalog updater"
                ),
            )
            .header("Accept-Encoding", "identity");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.call().map_err(|error| {
            eprintln!("Catalog request failed: {}", error);
            invalid(
                "Соединение с официальным источником не удалось. Проверьте сеть и TLS-сертификат.",
            )
        })
    }
}

pub(crate) fn header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
}

pub(crate) fn read_body(
    response: &mut Response,
    maximum: u64,
    allow_empty: bool,
) -> Result<Vec<u8>, AuthError> {
    let mut data = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(maximum.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|_| invalid("Ответ источника оборвался или превысил время ожидания."))?;
    if data.len() as u64 > maximum || data.is_empty() && !allow_empty {
        return Err(invalid(
            "Ответ источника пуст или превышает допустимый размер.",
        ));
    }
    Ok(data)
}

pub(crate) fn copy_body(
    response: &mut Response,
    output: &mut impl std::io::Write,
    expected: u64,
    deadline: Instant,
) -> Result<u64, AuthError> {
    let mut reader = response.body_mut().as_reader();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        if Instant::now() > deadline {
            return Err(invalid("Истекло время загрузки архива CVE."));
        }
        let count = reader
            .read(&mut buffer)
            .map_err(|_| invalid("Загрузка архива CVE оборвалась."))?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| invalid("Размер загрузки переполнен."))?;
        if total > expected {
            return Err(invalid("Загруженный архив больше заявленного размера."));
        }
        output
            .write_all(&buffer[..count])
            .map_err(|_| invalid("Не удалось сохранить загруженный архив."))?;
    }
    Ok(total)
}

fn retry_delay(response: Option<&Response>, attempt: u32) -> Result<Duration, AuthError> {
    let base = Duration::from_millis(500 * 2u64.pow(attempt));
    let requested = response
        .and_then(|response| header(response, "retry-after"))
        .map(|value| {
            if value.bytes().all(|byte| byte.is_ascii_digit()) {
                return value
                    .parse::<u64>()
                    .map(Duration::from_secs)
                    .map_err(|_| invalid("Некорректный Retry-After источника."));
            }
            let date = chrono::DateTime::parse_from_rfc2822(value)
                .map_err(|_| invalid("Некорректный Retry-After источника."))?;
            Ok(Duration::from_millis(
                (date.with_timezone(&chrono::Utc) - chrono::Utc::now())
                    .num_milliseconds()
                    .max(0) as u64,
            ))
        })
        .transpose()?;
    let delay = base.max(requested.unwrap_or(Duration::ZERO));
    if delay > Duration::from_secs(30) {
        return Err(invalid(
            "Retry-After источника превышает предел ожидания 30 секунд.",
        ));
    }
    Ok(delay)
}

pub(crate) fn retrieve(
    client: &HttpClient,
    url: &str,
    headers: &[(&str, &str)],
    maximum: u64,
) -> Result<Vec<u8>, AuthError> {
    let mut last_status = None;
    for attempt in 0..3 {
        match client.get(url, headers) {
            Ok(mut response) if response.status().as_u16() == 200 => {
                return read_body(&mut response, maximum, false);
            }
            Ok(response) if matches!(response.status().as_u16(), 429 | 500 | 502 | 503 | 504) => {
                last_status = Some(response.status().as_u16());
                if attempt < 2 {
                    std::thread::sleep(retry_delay(Some(&response), attempt)?);
                }
            }
            Ok(response) => {
                return Err(invalid(format!(
                    "Официальный источник вернул HTTP {}.",
                    response.status().as_u16()
                )));
            }
            Err(error) => {
                if attempt == 2 {
                    return Err(error);
                }
                std::thread::sleep(retry_delay(None, attempt)?);
            }
        }
    }
    Err(invalid(format!(
        "Официальный источник недоступен после повторов (HTTP {}).",
        last_status.unwrap_or(0)
    )))
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;

    fn server(responses: Vec<&'static str>) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut bytes = Vec::new();
                let mut buffer = [0u8; 4096];
                loop {
                    let count = stream.read(&mut buffer).unwrap();
                    bytes.extend_from_slice(&buffer[..count]);
                    if bytes.windows(4).any(|part| part == b"\r\n\r\n") || count == 0 {
                        break;
                    }
                }
                requests.push(String::from_utf8_lossy(&bytes).into_owned());
                stream.write_all(response.as_bytes()).unwrap();
            }
            requests
        });
        (format!("http://{address}/catalog"), handle)
    }

    #[test]
    fn retries_bounded_documents_and_never_follows_redirects() {
        let (url, handle) = server(vec![
            "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        ]);
        let client =
            super::HttpClient::for_source("test", std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(super::retrieve(&client, &url, &[], 16).unwrap(), b"ok");
        assert_eq!(handle.join().unwrap().len(), 2);
        let (url, handle) = server(vec![
            "HTTP/1.1 302 Found\r\nLocation: https://example.invalid/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ]);
        let response = client.get(&url, &[]).unwrap();
        assert_eq!(response.status().as_u16(), 302);
        assert_eq!(
            super::header(&response, "location"),
            Some("https://example.invalid/")
        );
        assert_eq!(handle.join().unwrap().len(), 1);
        assert!(client.get("http://example.invalid/", &[]).is_err());
    }

    #[test]
    fn rejects_large_bodies_and_excessive_retry_after() {
        let (url, handle) = server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nabcdef",
        ]);
        let client =
            super::HttpClient::for_source("test", std::time::Duration::from_secs(5)).unwrap();
        assert!(super::retrieve(&client, &url, &[], 4).is_err());
        handle.join().unwrap();
        let (url, handle) = server(vec![
            "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 31\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ]);
        assert!(super::retrieve(&client, &url, &[], 16).is_err());
        handle.join().unwrap();
    }
}
