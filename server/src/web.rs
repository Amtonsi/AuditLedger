use std::net::{IpAddr, SocketAddr};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, uri::Authority},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
};
use serde_json::json;

include!(concat!(env!("OUT_DIR"), "/asset_manifest.rs"));

pub(crate) fn smoke_assets() -> Result<usize, String> {
    if ASSETS.is_empty()
        || ASSETS.windows(2).any(|pair| pair[0].0 >= pair[1].0)
        || ASSETS
            .iter()
            .any(|(name, data)| data.is_empty() || name.starts_with('/') || name.contains(".."))
    {
        return Err("Embedded static assets are missing or invalid".into());
    }
    Ok(ASSETS.len())
}

pub async fn serve(address: SocketAddr, database: bool) -> std::io::Result<()> {
    if !address.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "The Rust preview requires a loopback address",
        ));
    }
    let agent = crate::agent_tls::AgentConfiguration::from_environment(address)?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    let agents = match agent {
        Some(configuration) => {
            let primary = crate::agent_tls::AgentListener::bind(
                configuration.address,
                &configuration.certificates,
            )
            .await?;
            let fallback = match configuration.fallback_port {
                Some(port) => Some(
                    crate::agent_tls::AgentListener::bind(
                        SocketAddr::new(configuration.address.ip(), port),
                        &configuration.certificates,
                    )
                    .await?,
                ),
                None => None,
            };
            Some((primary, fallback))
        }
        None => None,
    };
    let mode = if database { "server" } else { "preview" };
    println!(
        "AuditLedger Rust {mode} listening on {}",
        listener.local_addr()?
    );
    if let Some((primary, fallback)) = &agents {
        println!(
            "AuditLedger Rust agent HTTPS listening on {}",
            primary.socket_addr()?
        );
        if let Some(fallback) = fallback {
            println!(
                "AuditLedger Rust agent HTTPS fallback listening on {}",
                fallback.socket_addr()?
            );
        }
    }
    let web = axum::serve(
        listener,
        router_with_mode(address.ip(), database)
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    });
    match agents {
        None => web.await,
        Some((primary, fallback)) => {
            let primary = serve_agent(primary);
            if let Some(fallback) = fallback {
                let fallback = serve_agent(fallback);
                tokio::select! { result = web => result, result = primary => result, result = fallback => result }
            } else {
                tokio::select! { result = web => result, result = primary => result }
            }
        }
    }
}

async fn serve_agent(listener: crate::agent_tls::AgentListener) -> std::io::Result<()> {
    axum::serve(
        listener,
        crate::web_auth::agent_routes()
            .into_make_service_with_connect_info::<crate::agent_tls::AgentConnection>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

#[cfg(test)]
fn router(bind_ip: IpAddr) -> Router {
    router_with_mode(bind_ip, false)
}

// All synchronous PostgreSQL clients live on blocking threads. A fresh
// transaction and the file checks are mandatory for every successful probe.
type Probe = tokio::sync::oneshot::Sender<bool>;
type TimedClient = (postgres::Client, std::time::Instant);

type ProbeLogin = Result<TimedClient, String>;
type LoginQueue = std::sync::mpsc::SyncSender<std::sync::mpsc::Sender<ProbeLogin>>;

struct ProbeSession {
    active: Option<TimedClient>,
    connector: LoginQueue,
    renewal: Option<std::sync::mpsc::Receiver<ProbeLogin>>,
}

// Windows can take seconds to create a thread while the machine is busy.
// Keep one connector for the lifetime of the probe queue. One outstanding
// renewal is enough, and each response belongs to exactly one request.
fn login_queue(open: impl Fn() -> ProbeLogin + Send + 'static) -> std::io::Result<LoginQueue> {
    let (sender, requests) = std::sync::mpsc::sync_channel::<std::sync::mpsc::Sender<ProbeLogin>>(1);
    std::thread::Builder::new()
        .name("readiness-pg".into())
        .spawn(move || {
            while let Ok(reply) = requests.recv() {
                let _ = reply.send(open());
            }
        })?;
    Ok(sender)
}

impl ProbeSession {
    fn new() -> std::io::Result<Self> {
        Ok(Self { active: None, connector: login_queue(Self::open)?, renewal: None })
    }

    fn open() -> Result<TimedClient, String> {
        Ok((
            crate::db::connect_from_environment()?,
            std::time::Instant::now(),
        ))
    }

    fn take(&mut self) -> Result<TimedClient, crate::auth::AuthError> {
        let mut client = self.active.take();
        let usable = |c: &TimedClient| !c.0.is_closed() && c.1.elapsed().as_secs() < 60;
        // On Windows starting a PostgreSQL backend can take several seconds
        // under load. Renew early, keeping the current client only until its
        // original deadline. Never fall back after a known login failure.
        if let Some(pending) = self.renewal.take() {
            use std::sync::mpsc::TryRecvError;
            match pending.try_recv() {
                Ok(login) => client = Some(login?),
                Err(TryRecvError::Empty) if client.as_ref().is_some_and(usable) => {
                    self.renewal = Some(pending);
                }
                Err(TryRecvError::Empty) => {
                    client = Some(pending.recv().map_err(|_| crate::auth::AuthError::Unavailable)??);
                }
                Err(TryRecvError::Disconnected) => return Err(crate::auth::AuthError::Unavailable),
            }
        }
        let current = match client.filter(usable) {
            Some(client) => client,
            None => Self::open()?,
        };
        if current.1.elapsed().as_secs() >= 40 && self.renewal.is_none() {
            let (reply, pending) = std::sync::mpsc::channel();
            self.connector.try_send(reply).map_err(|_| crate::auth::AuthError::Unavailable)?;
            self.renewal = Some(pending);
        }
        Ok(current)
    }
}

fn production_readiness(session: &mut ProbeSession) -> Result<(), crate::auth::AuthError> {
    crate::snapshot_storage::load_key(false)?;
    crate::protected_files::check_configuration()?;
    let (mut database, since) = session.take()?;
    let mut transaction = database.transaction()?;
    transaction.query_opt("SELECT name FROM catalog_sources LIMIT 1", &[])?;
    let required = crate::mfa::required(&mut transaction)?;
    let have_factors = transaction
        .query_opt("SELECT 1 FROM account_mfa LIMIT 1", &[])?
        .is_some();
    transaction.commit()?;
    crate::mfa::check_key(required || have_factors)?;
    session.active = Some((database, since));
    Ok(())
}

fn readiness_queue() -> tokio::sync::mpsc::Sender<Probe> {
    let (sender, mut requests) = tokio::sync::mpsc::channel::<Probe>(64);
    std::thread::spawn(move || {
        let Ok(mut session) = ProbeSession::new() else { return };
        while let Some(reply) = requests.blocking_recv() {
            if !reply.is_closed() {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    production_readiness(&mut session)
                }));
                let _ = reply.send(matches!(result, Ok(Ok(()))));
            }
        }
    });
    sender
}

async fn ready_response(
    queue: Option<tokio::sync::mpsc::Sender<Probe>>,
) -> (StatusCode, Json<serde_json::Value>) {
    let (reply, result) = tokio::sync::oneshot::channel();
    let ready = queue.is_some_and(|sender| sender.try_send(reply).is_ok())
        && matches!(
            tokio::time::timeout(std::time::Duration::from_secs(3), result).await,
            Ok(Ok(true))
        );
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({"status": if ready { "ready" } else { "unavailable" }})),
    )
}

fn router_with_mode(bind_ip: IpAddr, database: bool) -> Router {
    let probes = database.then(readiness_queue);
    let routes = if database {
        crate::web_auth::routes()
    } else {
        Router::new().route("/", get(login_page)).route(
            "/login",
            get(|| async { Redirect::to("/") }).post(login_unavailable),
        )
    };
    routes
        .route("/healthz", get(|| async { Json(json!({"status": "ok"})) }))
        .route("/readyz", get(move || ready_response(probes.clone())))
        .route(
            "/favicon.ico",
            get(|| async { Redirect::permanent("/static/icons/ledger.svg") }),
        )
        .route("/static/{*name}", get(asset))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(bind_ip, guard))
}

async fn guard(State(bind_ip): State<IpAddr>, request: Request, next: Next) -> Response {
    let request_hosts = request.headers().get_all(header::HOST);
    let mut hosts = request_hosts.iter();
    let host = hosts.next().and_then(|value| value.to_str().ok());
    let valid_host = hosts.next().is_none()
        && host.is_some_and(|value| {
            !value.contains('@')
                && value.parse::<Authority>().is_ok_and(|authority| {
                    let host = authority.host();
                    host.eq_ignore_ascii_case("localhost")
                        || host
                            .trim_start_matches('[')
                            .trim_end_matches(']')
                            .parse::<IpAddr>()
                            .is_ok_and(|ip| {
                                ip == bind_ip
                                    || ip == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                                    || ip == IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                            })
                })
        });
    let mut response = match host.filter(|_| valid_host) {
        None => (StatusCode::BAD_REQUEST, "Invalid host header").into_response(),
        Some(host) if !allowed_origin(request.method(), request.headers(), host) => (
            StatusCode::FORBIDDEN,
            Json(json!({"detail": "Недопустимый источник запроса"})),
        )
            .into_response(),
        Some(_) => next.run(request).await,
    };
    let headers = response.headers_mut();
    for (name, value) in [
        ("referrer-policy", "same-origin"),
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=(), payment=()",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(concat!(
            "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; ",
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        )));
    response
}

fn allowed_origin(method: &Method, headers: &HeaderMap, host: &str) -> bool {
    if !matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return true;
    }
    if headers
        .get("sec-fetch-site")
        .is_some_and(|value| value == "cross-site")
    {
        return false;
    }
    let all = headers.get_all(header::ORIGIN);
    let mut origins = all.iter();
    let Some(origin) = origins.next() else {
        return true;
    };
    // Этот слушатель использует HTTP на loopback. Ожидаемый источник (origin) вычисляется из проверенного заголовка Host.
    origins.next().is_none() && origin.as_bytes() == format!("http://{host}").as_bytes()
}

const LOGIN_UNAVAILABLE: &str = "В предварительной версии вход ещё недоступен.";

async fn login_page() -> Response {
    html(
        crate::templates::login(Some(LOGIN_UNAVAILABLE)),
        StatusCode::OK,
        true,
    )
}

pub(crate) fn html(result: Result<String, String>, code: StatusCode, portal: bool) -> Response {
    match result {
        Ok(page) => (
            code,
            [(
                header::CONTENT_SECURITY_POLICY,
                if portal {
                    concat!(
                        "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; ",
                        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'; ",
                        "script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'"
                    )
                } else {
                    concat!(
                        "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; ",
                        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'; ",
                        "script-src 'self'; connect-src 'self'"
                    )
                },
            )],
            Html(page),
        )
            .into_response(),
        Err(error) => {
            eprintln!("Template rendering failed: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn login_unavailable() -> impl IntoResponse {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"detail": LOGIN_UNAVAILABLE})),
    )
}

async fn asset(Path(name): Path<String>) -> Response {
    let Ok(index) = ASSETS.binary_search_by(|entry| entry.0.cmp(name.as_str())) else {
        return not_found().await.into_response();
    };
    let (_, content) = ASSETS[index];
    let media_type = match name.rsplit_once('.').map(|(_, extension)| extension) {
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("png") => "image/png",
        Some("svg") => "image/svg+xml",
        Some("ttf") => "font/ttf",
        Some("txt") => "text/plain; charset=utf-8",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    };
    (
        [(header::CONTENT_TYPE, media_type)],
        Bytes::from_static(content),
    )
        .into_response()
}

async fn not_found() -> impl IntoResponse {
    (StatusCode::NOT_FOUND, Json(json!({"detail": "Not Found"})))
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt;

    use super::*;

    async fn request(path: &str, host: &str) -> Response {
        router(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::HOST, host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn serves_the_workspace_transition_sheet_and_matching_site_icon() {
        let redirect = request("/favicon.ico", "localhost").await;
        assert_eq!(redirect.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(
            redirect.headers()[header::LOCATION],
            "/static/icons/ledger.svg"
        );
        for (url, mime, expected) in [
            (
                "/static/icons/ledger.svg",
                "image/svg+xml",
                &include_bytes!("../../auditledger/static/icons/ledger.svg")[..],
            ),
            (
                "/static/navigation.css",
                "text/css; charset=utf-8",
                &include_bytes!("../../auditledger/static/navigation.css")[..],
            ),
        ] {
            let response = request(url, "localhost").await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_TYPE], mime);
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert_eq!(&bytes[..], expected);
        }
    }

    #[tokio::test]
    async fn preserves_asset_bytes_and_limits_paths_to_embedded_files() {
        let response = request("/static/app.css", "localhost:8080").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/css; charset=utf-8"
        );
        assert_eq!(response.headers()["x-content-type-options"], "nosniff");
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            &bytes[..],
            include_bytes!("../../auditledger/static/app.css")
        );
        assert_eq!(
            request("/static/%2e%2e/Cargo.toml", "localhost")
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn distinguishes_liveness_from_readiness_and_rejects_external_hosts() {
        assert_eq!(
            request("/healthz", "[::1]:8080").await.status(),
            StatusCode::OK
        );
        assert_eq!(
            request("/readyz", "localhost").await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            request("/healthz", "example.com").await.status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn renders_live_supernova_without_enabling_authentication() {
        let response = request("/", "localhost").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("'wasm-unsafe-eval'")
        );
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let html = std::str::from_utf8(&bytes).unwrap().replace("&#x2f;", "/");
        for expected in [
            "Вход в AuditLedger",
            "/static/app.css",
            "/static/login.js",
            "/static/sentinel.js",
            "portal-star",
            "portal-canvas",
            "portal-remnant",
            "data-supernova",
        ] {
            assert!(html.contains(expected), "Missing {expected}");
        }
        assert!(html.contains(LOGIN_UNAVAILABLE));
        for asset in [
            "/static/app.css",
            "/static/login.js",
            "/static/sentinel.js",
            "/static/form-validation.js",
            "/static/supernova.js",
            "/static/supernova.wasm",
            "/static/star-renderer.js",
        ] {
            assert_eq!(request(asset, "localhost").await.status(), StatusCode::OK);
        }

        let response = router(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/login")
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["detail"], LOGIN_UNAVAILABLE);
    }

    #[tokio::test]
    #[ignore = "requires the isolated PostgreSQL fixture and native age binary"]
    async fn production_readiness_checks_schema_and_required_key_material() {
        struct Restore(Vec<(&'static str, Option<std::ffi::OsString>)>);
        impl Restore {
            fn set(&mut self, name: &'static str, value: impl Into<std::ffi::OsString>) {
                self.0.push((name, std::env::var_os(name)));
                unsafe {
                    std::env::set_var(name, value.into());
                }
            }
        }
        impl Drop for Restore {
            fn drop(&mut self) {
                for (name, value) in self.0.drain(..).rev() {
                    if let Some(value) = value {
                        unsafe {
                            std::env::set_var(name, value);
                        }
                    } else {
                        unsafe {
                            std::env::remove_var(name);
                        }
                    }
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("readiness-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let snapshots = root.join("snapshots.key");
        std::fs::write(&snapshots, [42u8; 32]).unwrap();
        let mfa = root.join("mfa.key");
        std::fs::write(&mfa, [43u8; 32]).unwrap();
        let recipients = root.join("recipients.txt");
        std::fs::write(&recipients, format!("age1{}\n", "q".repeat(58))).unwrap();
        let age = crate::backup::qa_age_tool("age.exe");
        let mut restore = Restore(Vec::new());
        restore.set("AUDIT_INVENTORY_ENCRYPTION_KEY_FILE", snapshots.as_os_str());
        restore.set("AUDIT_INVENTORY_ENCRYPTION_REQUIRED", "1");
        restore.set("AUDIT_EXPORT_RECIPIENTS_FILE", recipients.as_os_str());
        restore.set("AUDIT_EXPORT_ENCRYPTION_REQUIRED", "1");
        restore.set("AUDIT_AGE_BINARY", age.as_os_str());
        restore.set("AUDIT_ADMIN_MFA_REQUIRED", "0");
        restore.set("AUDIT_MFA_KEY_FILE", mfa.as_os_str());
        tokio::task::spawn_blocking(|| crate::db::migrate(false))
            .await
            .unwrap()
            .unwrap();
        let request = || {
            Request::builder()
                .uri("/readyz")
                .header(header::HOST, "localhost")
                .body(Body::empty())
                .unwrap()
        };
        let app = router_with_mode(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), true);
        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["status"],
            "ready"
        );
        std::fs::remove_file(&snapshots).unwrap();
        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        std::fs::write(&snapshots, [42u8; 32]).unwrap();
        let response = app.oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        tokio::task::spawn_blocking(|| {
            let mut session = ProbeSession::new().unwrap();
            let pid = |session: &mut ProbeSession| -> i32 {
                session
                    .active
                    .as_mut()
                    .unwrap()
                    .0
                    .query_one("SELECT pg_backend_pid()", &[])
                    .unwrap()
                    .get(0)
            };
            production_readiness(&mut session).unwrap();
            let first = pid(&mut session);
            production_readiness(&mut session).unwrap();
            assert_eq!(first, pid(&mut session));
            // Renewal is off the request path. An unfinished connection must not
            // block the current login, nor may a failed renewal be ignored.
            session.active.as_mut().unwrap().1 -= std::time::Duration::from_secs(41);
            production_readiness(&mut session).unwrap();
            assert_eq!(first, pid(&mut session));
            assert!(session.renewal.is_some());
            session.active.as_mut().unwrap().1 -= std::time::Duration::from_secs(61);
            production_readiness(&mut session).unwrap();
            assert_ne!(first, pid(&mut session));
            assert!(session.renewal.is_none());
            let (tx, rx) = std::sync::mpsc::channel();
            session.renewal = Some(rx);
            production_readiness(&mut session).unwrap();
            tx.send(Err("login failed".into())).unwrap();
            // A known failure invalidates even a still-current connection.
            assert!(production_readiness(&mut session).is_err());
            assert!(session.active.is_none() && session.renewal.is_none());
            production_readiness(&mut session).unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            session.renewal = Some(rx);
            drop(tx);
            assert!(production_readiness(&mut session).is_err());
            assert!(session.active.is_none() && session.renewal.is_none());
            production_readiness(&mut session).unwrap();
            let database = &mut session.active.as_mut().unwrap().0;
            assert!(database.batch_execute("BEGIN; SELECT 1/0").is_err());
            assert!(production_readiness(&mut session).is_err());
            assert!(session.active.is_none());
            production_readiness(&mut session).unwrap();
        })
        .await
        .unwrap();
        drop(restore);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn readiness_renewals_share_a_bounded_connector_and_stop_with_the_session() {
        use std::sync::mpsc::{RecvTimeoutError, channel};
        let (ids, seen) = channel();
        let worker = login_queue(move || {
            ids.send(std::thread::current().id()).unwrap();
            Err("fixture".into())
        }).unwrap();
        let login = || {
            let (reply, result) = channel();
            worker.try_send(reply).unwrap();
            assert!(matches!(result.recv_timeout(std::time::Duration::from_secs(2)), Ok(Err(_))));
            seen.recv().unwrap()
        };
        let first = login();
        assert_ne!(first, std::thread::current().id());
        assert_eq!(first, login());
        drop(worker);
        assert_eq!(seen.recv_timeout(std::time::Duration::from_secs(2)), Err(RecvTimeoutError::Disconnected));
    }

    #[tokio::test]
    async fn readiness_fails_closed_when_the_queue_is_full_or_closed() {
        let (tx, rx) = tokio::sync::mpsc::channel::<Probe>(1);
        let (one, _receive) = tokio::sync::oneshot::channel();
        tx.try_send(one).unwrap();
        for status in [
            ready_response(None).await,
            ready_response(Some(tx.clone())).await,
        ] {
            assert_eq!(status.0, StatusCode::SERVICE_UNAVAILABLE);
        }
        drop(rx);
        assert_eq!(
            ready_response(Some(tx)).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn refuses_cross_site_and_ambiguous_origins() {
        let mut request = HeaderMap::new();
        request.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://localhost:8080"),
        );
        assert!(allowed_origin(&Method::POST, &request, "localhost:8080"));
        assert!(!allowed_origin(&Method::POST, &request, "localhost:8081"));
        request.append(
            header::ORIGIN,
            HeaderValue::from_static("http://localhost:8080"),
        );
        assert!(!allowed_origin(&Method::POST, &request, "localhost:8080"));
        request.remove(header::ORIGIN);
        request.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(!allowed_origin(&Method::POST, &request, "localhost:8080"));
        assert!(allowed_origin(&Method::GET, &request, "localhost:8080"));
    }
}
