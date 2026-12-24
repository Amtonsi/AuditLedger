use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    extract::connect_info::Connected,
    serve::{IncomingStream, Listener},
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsStream};

#[derive(Clone, Debug)]
pub(crate) struct AgentConnection {
    #[allow(dead_code)]
    pub(crate) peer: SocketAddr,
}

fn pem_items<'a>(mut input: &'a [u8], begin: &[u8]) -> io::Result<Vec<rustls_pemfile::Item>> {
    let mut items = Vec::new();
    loop {
        let offset = input
            .iter()
            .position(|byte| !byte.is_ascii_whitespace())
            .unwrap_or(input.len());
        input = &input[offset..];
        if input.is_empty() {
            return Ok(items);
        }
        if !input.starts_with(begin) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Неожиданные данные или PEM-блок в TLS identity.",
            ));
        }
        let (item, remainder) = rustls_pemfile::read_one_from_slice(input)
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Не удалось разобрать PEM TLS identity: {error:?}"),
                )
            })?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Не удалось разобрать PEM TLS identity.",
                )
            })?;
        if remainder.len() >= input.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Некорректный PEM TLS identity.",
            ));
        }
        items.push(item);
        input = remainder;
    }
}

#[allow(deprecated)]
fn agent_crypto_provider() -> rustls::crypto::CryptoProvider {
    // Закреплённый поставщик ring: постквантовые алгоритмы отсутствуют; TLS по-прежнему ограничен версиями 1.2 и 1.3.
    rustls::crypto::ring::default_provider()
}

pub(crate) fn server_config(
    certificate: &[u8],
    key: &[u8],
    address: IpAddr,
) -> io::Result<Arc<ServerConfig>> {
    let certificates = pem_items(certificate, b"-----BEGIN CERTIFICATE-----")?;
    if certificates.len() != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS identity требует leaf и CA сертификаты в указанном порядке.",
        ));
    }
    let certificates = certificates
        .into_iter()
        .map(|item| match item {
            rustls_pemfile::Item::X509Certificate(certificate) => Ok(certificate),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Неожиданный PEM-блок в цепочке сертификатов.",
            )),
        })
        .collect::<io::Result<Vec<CertificateDer>>>()?;
    crate::server_certificates::validate_ip_san(certificates[0].as_ref(), address)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}")))?;
    crate::server_certificates::validate_leaf_key(certificates[0].as_ref(), key)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}")))?;
    let mut keys = pem_items(key, b"-----BEGIN PRIVATE KEY-----")?;
    if keys.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS identity требует ровно один PKCS#8 ключ.",
        ));
    }
    let key = match keys.pop().unwrap() {
        rustls_pemfile::Item::Pkcs8Key(key) => PrivateKeyDer::from(key),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS identity требует ключ PKCS#8.",
            ));
        }
    };
    let config = ServerConfig::builder_with_provider(Arc::new(agent_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Не удалось ограничить протоколы TLS агентов: {error}"),
            )
        })?
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Не удалось настроить TLS агентов: {error}"),
            )
        })?;
    Ok(Arc::new(config))
}

pub(crate) struct ManagedCertificates {
    config: Arc<ServerConfig>,
    pub(crate) address: IpAddr,
    root: PathBuf,
    revision: String,
}

impl ManagedCertificates {
    pub(crate) fn load(root: &Path) -> io::Result<Self> {
        if !root.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Укажите абсолютный AUDIT_MANAGED_TLS_DIR.",
            ));
        }
        let active = std::fs::read_to_string(root.join("active"))?;
        let revision = active.trim();
        let valid_revision = revision.len() == 36
            && revision.bytes().enumerate().all(|(index, byte)| {
                matches!(index, 8 | 13 | 18 | 23) && byte == b'-'
                    || !matches!(index, 8 | 13 | 18 | 23) && byte.is_ascii_hexdigit()
            });
        if !valid_revision {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Некорректная активная версия сертификата.",
            ));
        }
        let directory = root.join(revision);
        let certificate = std::fs::read(directory.join("cert.pem"))?;
        let key = std::fs::read(directory.join("key.pem"))?;
        let address = std::fs::read_to_string(root.join("address"))?
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Некорректный адрес сертификата агентов.",
                )
            })?;
        let config = server_config(&certificate, &key, address)?;
        Ok(Self {
            config,
            address,
            root: root.to_path_buf(),
            revision: revision.to_owned(),
        })
    }
}

pub(crate) struct AgentConfiguration {
    pub(crate) address: SocketAddr,
    pub(crate) fallback_port: Option<u16>,
    pub(crate) certificates: ManagedCertificates,
}

fn validate_addresses(
    address: SocketAddr,
    ui: SocketAddr,
    fallback_port: Option<u16>,
) -> io::Result<()> {
    let invalid = address.ip().is_unspecified()
        || address.ip().is_multicast()
        || address.port() == 0
        || address == ui;
    let invalid_fallback = fallback_port.is_some_and(|port| {
        port == 0 || port == address.port() || SocketAddr::new(address.ip(), port) == ui
    });
    if invalid || invalid_fallback {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Канал агентов требует конкретный IP, отдельный ненулевой порт и отдельный резервный порт.",
        ));
    }
    Ok(())
}

impl AgentConfiguration {
    pub(crate) fn from_environment(ui: SocketAddr) -> io::Result<Option<Self>> {
        let address = std::env::var_os("AUDIT_AGENT_HTTPS_ADDR");
        let fallback = std::env::var_os("AUDIT_AGENT_FALLBACK_PORT");
        let Some(address) = address else {
            if fallback.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Для резервного порта настройте AUDIT_AGENT_HTTPS_ADDR.",
                ));
            }
            return Ok(None);
        };
        let address = address
            .into_string()
            .ok()
            .and_then(|value| value.parse::<SocketAddr>().ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Проверьте AUDIT_AGENT_HTTPS_ADDR.",
                )
            })?;
        let fallback_port = match fallback {
            None => None,
            Some(value) => {
                let value = value
                    .into_string()
                    .ok()
                    .filter(|value| {
                        !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    .and_then(|value| value.parse::<u16>().ok())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Проверьте AUDIT_AGENT_FALLBACK_PORT.",
                        )
                    })?;
                Some(value)
            }
        };
        validate_addresses(address, ui, fallback_port)?;
        let root = std::env::var_os("AUDIT_MANAGED_TLS_DIR")
            .map(std::path::PathBuf::from)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Для канала агентов настройте AUDIT_MANAGED_TLS_DIR.",
                )
            })?;
        let certificates = ManagedCertificates::load(&root)?;
        if certificates.address != address.ip() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Адрес канала агентов должен совпадать с адресом сертификата.",
            ));
        }
        Ok(Some(Self {
            address,
            fallback_port,
            certificates,
        }))
    }
}

fn tls_acceptor(config: Arc<ServerConfig>) -> io::Result<TlsAcceptor> {
    Ok(TlsAcceptor::from(config))
}

pub(crate) struct AgentStream {
    inner: TlsStream<TcpStream>,
    prefix: [u8; 4],
    position: usize,
}

impl AgentStream {
    fn new(inner: TlsStream<TcpStream>) -> Self {
        Self {
            inner,
            prefix: [0; 4],
            position: 0,
        }
    }

    async fn read_prefix(&mut self) -> io::Result<()> {
        self.inner.read_exact(&mut self.prefix).await?;
        Ok(())
    }

    fn is_https(&self) -> bool {
        matches!(
            &self.prefix,
            b"POST" | b"GET " | b"HEAD" | b"PUT " | b"DELE" | b"OPTI" | b"PATC" | b"TRAC"
                | b"CONN"
        )
    }
}

impl AsyncRead for AgentStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.position < self.prefix.len() && buffer.remaining() > 0 {
            let count = buffer
                .remaining()
                .min(self.prefix.len() - self.position);
            buffer.put_slice(&self.prefix[self.position..self.position + count]);
            self.position += count;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl AsyncWrite for AgentStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, data)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

pub(crate) struct AgentListener {
    tcp: TcpListener,
    root: PathBuf,
    address: IpAddr,
    acceptor: RwLock<(String, TlsAcceptor)>,
    handshakes: Arc<Semaphore>,
    dispatcher: Arc<dyn crate::agent_framed::FrameDispatch>,
    sender: mpsc::Sender<(AgentStream, AgentConnection)>,
    incoming: mpsc::Receiver<(AgentStream, AgentConnection)>,
}

impl AgentListener {
    pub(crate) async fn bind(
        address: SocketAddr,
        certificates: &ManagedCertificates,
    ) -> io::Result<Self> {
        Self::bind_inner(address, certificates, crate::agent_framed::endpoint_dispatch()).await
    }

    #[cfg(test)]
    async fn bind_with_dispatcher(
        address: SocketAddr,
        certificates: &ManagedCertificates,
        dispatcher: Arc<dyn crate::agent_framed::FrameDispatch>,
    ) -> io::Result<Self> {
        Self::bind_inner(address, certificates, dispatcher).await
    }

    async fn bind_inner(
        address: SocketAddr,
        certificates: &ManagedCertificates,
        dispatcher: Arc<dyn crate::agent_framed::FrameDispatch>,
    ) -> io::Result<Self> {
        let acceptor = tls_acceptor(certificates.config.clone())?;
        let tcp = TcpListener::bind(address).await?;
        let (sender, incoming) = mpsc::channel(32);
        Ok(Self {
            tcp,
            root: certificates.root.clone(),
            address: certificates.address,
            acceptor: RwLock::new((certificates.revision.clone(), acceptor)),
            handshakes: Arc::new(Semaphore::new(32)),
            dispatcher,
            sender,
            incoming,
        })
    }

    fn current_acceptor(&self) -> io::Result<TlsAcceptor> {
        let active = std::fs::read_to_string(self.root.join("active"))?;
        let revision = active.trim();
        {
            let current = self
                .acceptor
                .read()
                .map_err(|_| io::Error::other("Блокировка TLS агентов повреждена."))?;
            if current.0 == revision {
                return Ok(current.1.clone());
            }
        }
        let certificates = ManagedCertificates::load(&self.root)?;
        if certificates.address != self.address {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Изменился адрес сертификата агентов.",
            ));
        }
        let acceptor = tls_acceptor(certificates.config)?;
        let mut current = self
            .acceptor
            .write()
            .map_err(|_| io::Error::other("Блокировка TLS агентов повреждена."))?;
        if current.0 == certificates.revision {
            return Ok(current.1.clone());
        }
        *current = (certificates.revision, acceptor.clone());
        Ok(acceptor)
    }
}

impl Listener for AgentListener {
    type Io = AgentStream;
    type Addr = AgentConnection;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                accepted = self.tcp.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(value) => value,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = self.handshakes.clone().try_acquire_owned() else { continue };
                    let acceptor = match self.current_acceptor() {
                        Ok(acceptor) => acceptor,
                        Err(error) => {
                            eprintln!("Agent TLS certificate reload failed: {error}");
                            continue;
                        }
                    };
                    let sender = self.sender.clone();
                    let dispatcher = self.dispatcher.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        match timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
                            Ok(Ok(stream)) => {
                                let mut stream = AgentStream::new(TlsStream::Server(stream));
                                match timeout(Duration::from_secs(10), stream.read_prefix()).await {
                                    Ok(Ok(())) if stream.is_https() => {
                                        let _ = sender.send((stream, AgentConnection { peer })).await;
                                    }
                                    Ok(Ok(())) => {
                                        if let Err(error) = crate::agent_framed::serve(stream, dispatcher).await {
                                            eprintln!("Agent framed request ended: {:?}", error.kind());
                                        }
                                    }
                                    Ok(Err(error)) => eprintln!("Agent TLS request prefix ended: {:?}", error.kind()),
                                    Err(_) => eprintln!("Agent TLS request prefix timed out"),
                                }
                            }
                            Ok(Err(error)) => eprintln!("Agent TLS handshake failed: {error}"),
                            Err(_) => eprintln!("Agent TLS handshake timed out"),
                        }
                    });
                }
                ready = self.incoming.recv() => {
                    if let Some(value) = ready { return value; }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr().map(|peer| AgentConnection { peer })
    }
}

impl Connected<IncomingStream<'_, AgentListener>> for AgentConnection {
    fn connect_info(stream: IncomingStream<'_, AgentListener>) -> Self {
        stream.remote_addr().clone()
    }
}

impl AgentListener {
    pub(crate) fn socket_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_native_tls::{TlsConnector, native_tls};

    fn fixture() -> &'static Path {
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/tls"))
    }

    fn client(ca: &[u8]) -> TlsConnector {
        let certificate = native_tls::Certificate::from_pem(ca).unwrap();
        TlsConnector::from(
            native_tls::TlsConnector::builder()
                .add_root_certificate(certificate)
                .build()
                .unwrap(),
        )
    }

    async fn request(address: SocketAddr, ca: &[u8], path: &str) -> Result<Vec<u8>, String> {
        let tcp = tokio::net::TcpStream::connect(address)
            .await
            .map_err(|error| format!("tcp: {error}"))?;
        let connector = client(ca);
        let mut stream = connector
            .connect("127.0.0.1", tcp)
            .await
            .map_err(|error| format!("tls: {error}"))?;
        stream.write_all(format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.map_err(|error| format!("write: {error}"))?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.map_err(|error| {
            format!(
                "read: {error}; partial={}",
                String::from_utf8_lossy(&response)
            )
        })?;
        Ok(response)
    }

    async fn framed_request(
        address: SocketAddr,
        ca: &[u8],
        header: serde_json::Value,
        payload: &[u8],
    ) -> Result<serde_json::Value, String> {
        let tcp = tokio::net::TcpStream::connect(address)
            .await
            .map_err(|error| format!("tcp: {error}"))?;
        let mut stream = client(ca)
            .connect("127.0.0.1", tcp)
            .await
            .map_err(|error| format!("tls: {error}"))?;
        let header = serde_json::to_vec(&header).unwrap();
        stream.write_all(&(header.len() as u32).to_be_bytes()).await.unwrap();
        stream.write_all(&header).await.unwrap();
        stream.write_all(payload).await.unwrap();
        let mut length = [0u8; 4];
        timeout(Duration::from_secs(2), stream.read_exact(&mut length))
            .await
            .map_err(|_| "framed response timed out".to_owned())?
            .map_err(|error| format!("framed length: {error}"))?;
        let length = u32::from_be_bytes(length) as usize;
        assert!((1..=131072).contains(&length), "invalid framed response length {length}");
        let mut response = vec![0u8; length];
        stream.read_exact(&mut response).await.unwrap();
        serde_json::from_slice(&response).map_err(|error| format!("framed JSON: {error}"))
    }

    async fn peer_serial(address: SocketAddr, ca: &[u8]) -> Result<String, String> {
        use x509_parser::prelude::{FromDer as _, X509Certificate};
        let tcp = tokio::net::TcpStream::connect(address)
            .await
            .map_err(|error| format!("tcp: {error}"))?;
        let stream = client(ca)
            .connect("127.0.0.1", tcp)
            .await
            .map_err(|error| format!("tls: {error}"))?;
        let certificate = stream
            .get_ref()
            .peer_certificate()
            .map_err(|error| format!("peer certificate: {error}"))?
            .ok_or_else(|| "server did not present a certificate".to_owned())?;
        let der = certificate
            .to_der()
            .map_err(|error| format!("peer DER: {error}"))?;
        let (_, certificate) =
            X509Certificate::from_der(&der).map_err(|error| format!("peer X509: {error}"))?;
        Ok(certificate.serial.to_str_radix(16))
    }

    #[test]
    fn loads_active_managed_certificate_chain() {
        let certificates = ManagedCertificates::load(fixture()).unwrap();
        assert_eq!(
            certificates.address,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn validates_network_agent_and_fallback_addresses() {
        let ui = "127.0.0.1:8080".parse().unwrap();
        validate_addresses("192.168.152.1:443".parse().unwrap(), ui, None).unwrap();
        validate_addresses("192.168.152.1:443".parse().unwrap(), ui, Some(8443)).unwrap();
        for (address, fallback) in [
            ("0.0.0.0:443", None),
            ("224.0.0.1:443", None),
            ("192.168.152.1:0", None),
            ("127.0.0.1:8080", None),
            ("192.168.152.1:443", Some(443)),
            ("127.0.0.1:443", Some(8080)),
        ] {
            assert!(
                validate_addresses(address.parse().unwrap(), ui, fallback).is_err(),
                "accepted {address} {fallback:?}"
            );
        }
    }

    #[tokio::test]
    async fn native_tls_accepts_agent_channel_without_exposing_ui() {
        let certificates = ManagedCertificates::load(fixture()).unwrap();
        let listener = AgentListener::bind("127.0.0.1:0".parse().unwrap(), &certificates)
            .await
            .unwrap();
        let address = listener.socket_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                crate::web_auth::agent_routes()
                    .into_make_service_with_connect_info::<AgentConnection>(),
            )
            .await
            .unwrap();
        });
        let ca = include_bytes!("../tests/tls/ca.pem");
        let response = request(address, ca, "/api/v1/endpoint-agent/poll")
            .await
            .unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 401"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        let response = request(address, ca, "/").await.unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 404"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        let error = request(
            address,
            include_bytes!("../tests/tls/wrong-ca.pem"),
            "/api/v1/endpoint-agent/poll",
        )
        .await
        .unwrap_err();
        assert!(!error.is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn old_linux_framed_protocol_is_accepted_on_primary_and_fallback() {
        let certificates = ManagedCertificates::load(fixture()).unwrap();
        for _port_role in ["primary", "fallback"] {
            let listener = AgentListener::bind("127.0.0.1:0".parse().unwrap(), &certificates)
                .await
                .unwrap();
            let address = listener.socket_addr().unwrap();
            let server = tokio::spawn(async move {
                axum::serve(
                    listener,
                    crate::web_auth::agent_routes()
                        .into_make_service_with_connect_info::<AgentConnection>(),
                )
                .await
                .unwrap();
            });
            let response = framed_request(
                address,
                include_bytes!("../tests/tls/ca.pem"),
                serde_json::json!({"protocol":"auditledger-agent/1", "authorization":"invalid",
                    "operation":"poll", "size":0}),
                &[],
            )
                .await
                .unwrap();
            assert_eq!(response, serde_json::json!({"status": 401}));
            server.abort();
        }
    }

    #[tokio::test]
    async fn legacy_linux_poll_and_result_reach_shared_dispatch_on_both_ports() {
        const AGENT: &str = "123e4567-e89b-12d3-a456-426614174000";
        const RECEIPT: &str = "123e4567-e89b-12d3-a456-426614174001";
        struct Stub {
            polls: std::sync::atomic::AtomicUsize,
            results: std::sync::Mutex<Vec<Vec<u8>>>,
        }
        impl crate::agent_framed::FrameDispatch for Stub {
            fn poll(&self, _: &str, _: &str, _: bool) -> Result<serde_json::Value, crate::auth::AuthError> {
                self.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(serde_json::json!({"request": RECEIPT}))
            }

            fn accept(&self, _: &str, _: &str, receipt: &str, payload: &[u8])
                -> Result<serde_json::Value, crate::auth::AuthError> {
                assert_eq!(receipt, RECEIPT);
                self.results.lock().unwrap().push(payload.to_vec());
                Ok(serde_json::json!({"saved": true, "continuation": true}))
            }
        }

        let dispatcher = Arc::new(Stub {
            polls: std::sync::atomic::AtomicUsize::new(0),
            results: std::sync::Mutex::new(Vec::new()),
        });
        let certificates = ManagedCertificates::load(fixture()).unwrap();
        let payload = b"\x1f\x8bold-linux-agent-snapshot";
        for _port_role in ["primary", "fallback"] {
            let listener = AgentListener::bind_with_dispatcher(
                "127.0.0.1:0".parse().unwrap(),
                &certificates,
                dispatcher.clone(),
            )
            .await
            .unwrap();
            let address = listener.socket_addr().unwrap();
            let server = tokio::spawn(async move {
                axum::serve(
                    listener,
                    crate::web_auth::agent_routes()
                        .into_make_service_with_connect_info::<AgentConnection>(),
                )
                .await
                .unwrap();
            });
            let authorization = format!("Bearer {AGENT}.{}", "A".repeat(43));
            let poll = framed_request(
                address,
                include_bytes!("../tests/tls/ca.pem"),
                serde_json::json!({"protocol":"auditledger-agent/1", "authorization":authorization,
                    "operation":"poll", "size":0, "file_walk":true}),
                &[],
            )
            .await
            .unwrap();
            assert_eq!(poll, serde_json::json!({"status":200, "reply":{"request":RECEIPT}}));
            let result = framed_request(
                address,
                include_bytes!("../tests/tls/ca.pem"),
                serde_json::json!({"protocol":"auditledger-agent/1", "authorization":authorization,
                    "operation":"result", "size":payload.len(), "receipt":RECEIPT}),
                payload,
            )
            .await
            .unwrap();
            assert_eq!(
                result,
                serde_json::json!({"status":200, "reply":{"saved":true, "continuation":true}})
            );
            server.abort();
        }
        assert_eq!(dispatcher.polls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(dispatcher.results.lock().unwrap().as_slice(), [payload, payload]);
    }

    #[tokio::test]
    async fn windows_https_fallback_is_not_changed_by_framed_multiplexing() {
        let certificates = ManagedCertificates::load(fixture()).unwrap();
        let listener = AgentListener::bind("127.0.0.1:0".parse().unwrap(), &certificates)
            .await
            .unwrap();
        let address = listener.socket_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                crate::web_auth::agent_routes()
                    .into_make_service_with_connect_info::<AgentConnection>(),
            )
            .await
            .unwrap();
        });
        let response = request(
            address,
            include_bytes!("../tests/tls/ca.pem"),
            "/api/v1/endpoint-agent/result/123e4567-e89b-12d3-a456-426614174000",
        )
        .await
        .unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 401"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        server.abort();
    }

    #[tokio::test]
    async fn plain_http_never_reaches_agent_application() {
        let certificates = ManagedCertificates::load(fixture()).unwrap();
        let listener = AgentListener::bind("127.0.0.1:0".parse().unwrap(), &certificates)
            .await
            .unwrap();
        let address = listener.socket_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                crate::web_auth::agent_routes()
                    .into_make_service_with_connect_info::<AgentConnection>(),
            )
            .await
            .unwrap();
        });
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.write_all(b"POST /api/v1/endpoint-agent/poll HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        let mut response = Vec::new();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_to_end(&mut response),
        )
        .await;
        assert!(
            result.is_err() || !response.starts_with(b"HTTP/1.1 401"),
            "plain HTTP reached application"
        );
        server.abort();
    }

    #[test]
    fn managed_identity_rejects_unexpected_pem_and_trailing_key_data() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!("agent-tls-strict-pem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let active = std::fs::read_to_string(fixture().join("active")).unwrap();
        let directory = root.join(active.trim());
        std::fs::create_dir_all(&directory).unwrap();
        for name in ["active", "address"] {
            std::fs::copy(fixture().join(name), root.join(name)).unwrap();
        }
        let certificate = std::fs::read(fixture().join(active.trim()).join("cert.pem")).unwrap();
        let key = std::fs::read(fixture().join(active.trim()).join("key.pem")).unwrap();
        let extra = b"\n-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----\n";
        std::fs::write(
            directory.join("cert.pem"),
            [&certificate[..], &extra[..]].concat(),
        )
        .unwrap();
        std::fs::write(directory.join("key.pem"), &key).unwrap();
        assert!(
            ManagedCertificates::load(&root).is_err(),
            "unexpected certificate PEM block accepted"
        );

        std::fs::write(directory.join("cert.pem"), &certificate).unwrap();
        std::fs::write(directory.join("key.pem"), [&key[..], &extra[..]].concat()).unwrap();
        assert!(
            ManagedCertificates::load(&root).is_err(),
            "unexpected key PEM block accepted"
        );

        std::fs::write(
            directory.join("key.pem"),
            [&key[..], &b"trailing data\n"[..]].concat(),
        )
        .unwrap();
        assert!(
            ManagedCertificates::load(&root).is_err(),
            "key trailing data accepted"
        );

        const END: &[u8] = b"-----END CERTIFICATE-----";
        let leaf_end = certificate
            .windows(END.len())
            .position(|window| window == END)
            .unwrap()
            + END.len();
        std::fs::write(directory.join("key.pem"), &key).unwrap();
        std::fs::write(directory.join("cert.pem"), &certificate[..leaf_end]).unwrap();
        assert!(
            ManagedCertificates::load(&root).is_err(),
            "chain without CA accepted"
        );
        std::fs::write(
            directory.join("cert.pem"),
            [&certificate[leaf_end..], &certificate[..leaf_end]].concat(),
        )
        .unwrap();
        assert!(
            ManagedCertificates::load(&root).is_err(),
            "reversed chain accepted"
        );
        std::fs::write(directory.join("cert.pem"), &certificate).unwrap();
        std::fs::write(directory.join("key.pem"), [&key[..], &key[..]].concat()).unwrap();
        assert!(
            ManagedCertificates::load(&root).is_err(),
            "second PKCS#8 key accepted"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn generated_identity_completes_handshake_and_mismatched_key_is_rejected() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!("agent-tls-key-match-{}", std::process::id()));
        let other_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!("agent-tls-other-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&other_root);
        let now = chrono::Utc::now();
        crate::server_certificates::initialize_at(&root, "127.0.0.1", now).unwrap();
        crate::server_certificates::initialize_at(&other_root, "127.0.0.1", now).unwrap();
        let ca = std::fs::read(root.join("ca.pem")).unwrap();
        let certificates = ManagedCertificates::load(&root).unwrap();
        let listener = AgentListener::bind("127.0.0.1:0".parse().unwrap(), &certificates)
            .await
            .unwrap();
        let address = listener.socket_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                crate::web_auth::agent_routes()
                    .into_make_service_with_connect_info::<AgentConnection>(),
            )
            .await
            .unwrap();
        });
        let response = request(address, &ca, "/api/v1/endpoint-agent/poll")
            .await
            .unwrap();
        assert!(
            response.starts_with(b"HTTP/1.1 401"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        server.abort();

        let active = std::fs::read_to_string(root.join("active")).unwrap();
        let other_active = std::fs::read_to_string(other_root.join("active")).unwrap();
        std::fs::copy(
            other_root.join(other_active.trim()).join("key.pem"),
            root.join(active.trim()).join("key.pem"),
        )
        .unwrap();
        assert!(crate::server_certificates::certificate_files(&root).is_err());
        assert!(crate::server_certificates::status_at(&root).is_err());
        assert!(ManagedCertificates::load(&root).is_err());
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&other_root);
    }

    #[tokio::test]
    async fn listener_reloads_rotated_certificate_and_rejects_broken_revision() {
        use chrono::Utc;
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-fixtures")
            .join(format!("agent-tls-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let now = Utc::now();
        let initial = crate::server_certificates::initialize_at(&root, "127.0.0.1", now).unwrap();
        let ca = std::fs::read(root.join("ca.pem")).unwrap();
        let certificates = ManagedCertificates::load(&root).unwrap();
        let listener = AgentListener::bind("127.0.0.1:0".parse().unwrap(), &certificates)
            .await
            .unwrap();
        let address = listener.socket_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                crate::web_auth::agent_routes()
                    .into_make_service_with_connect_info::<AgentConnection>(),
            )
            .await
            .unwrap();
        });
        assert_eq!(peer_serial(address, &ca).await.unwrap(), initial.serial);
        let barrier = Arc::new(tokio::sync::Barrier::new(7));
        let mut connections = Vec::new();
        for _ in 0..6 {
            let barrier = barrier.clone();
            let ca = ca.clone();
            connections.push(tokio::spawn(async move {
                barrier.wait().await;
                let mut serials = Vec::new();
                for _ in 0..4 {
                    serials.push(peer_serial(address, &ca).await?);
                }
                Ok::<Vec<String>, String>(serials)
            }));
        }
        barrier.wait().await;
        let rotation_root = root.clone();
        let rotated = tokio::task::spawn_blocking(move || {
            crate::server_certificates::rotate_at(&rotation_root, now)
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(peer_serial(address, &ca).await.unwrap(), rotated.serial);
        for connection in connections {
            for serial in connection.await.unwrap().unwrap() {
                assert!(
                    serial == initial.serial || serial == rotated.serial,
                    "unexpected certificate during concurrent reload"
                );
            }
        }
        std::fs::write(root.join("active"), "broken").unwrap();
        assert!(
            peer_serial(address, &ca).await.is_err(),
            "broken active revision silently reused the old certificate"
        );
        server.abort();
        let _ = std::fs::remove_dir_all(&root);
    }
}
