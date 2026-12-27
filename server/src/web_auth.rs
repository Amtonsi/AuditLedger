use std::net::{IpAddr, SocketAddr};

use axum::{
    Form, Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts, uri::Authority},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use minijinja::context;
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::{
    accounts,
    auth::{self, AuthError},
    catalog, consolidation, coverage,
    db::connect_from_environment,
    endpoint_agents, exchange_ui, execution, maintenance, managed_inventory, mfa, network,
    nmap_diagnostics, oval_export, packet_capture, projects, queue, remediation, reports,
    retention, security, segmentation,
    sessions::{self, Session},
    siem_templates,
    snapshots::RunInput,
    storage, task_admin, task_compare, task_profiles, task_reports, tasks, templates, topology,
    user_admin, views,
    web::html,
};

const SESSION: &str = "audit_session";
static AUTH_WORK: Semaphore = Semaphore::const_new(4);

pub(crate) fn routes() -> Router {
    Router::new()
        .route("/", get(home))
        .route("/login", get(|| async { Redirect::to("/") }).post(login))
        .route("/welcome", get(welcome))
        .route("/logout", post(logout))
        .route("/session/activity", get(activity).post(touch_activity))
        .route("/account", get(account_page))
        .route("/account/sessions", post(revoke))
        .route("/account/password", post(change_password))
        .route("/account/mfa", get(mfa_page).post(activate_mfa))
        .route("/account/mfa/disable", post(disable_mfa))
        .route("/projects", post(create_project))
        .route("/settings", get(settings_page))
        .route(
            "/settings/certificates/renew",
            post(settings_certificate_renew),
        )
        .route("/settings/mirror/prepare", post(settings_mirror_prepare))
        .route("/settings/update/{kind}", post(settings_update))
        .route("/settings/storage", get(storage_page).post(storage_update))
        .route(
            "/settings/security",
            get(security_page).post(security_policy_update),
        )
        .route(
            "/settings/security/session-timeout",
            post(security_timeout_update),
        )
        .route("/settings/security/mfa/connect", post(security_mfa_connect))
        .route("/settings/users", get(users_page).post(user_create))
        .route("/settings/users/{account}", post(user_edit))
        .route("/api/v1/session", get(session_api))
        .route("/api/v1/projects", get(projects_api))
        .route("/api/v1/projects/{project}/assets", post(asset_api))
        .route("/api/v1/projects/{project}/runs", post(run_api))
        .route("/projects/{project}", get(project_page))
        .route("/projects/{project}/assets", post(asset_form))
        .route("/projects/{project}/runs", post(run_form))
        .route("/projects/{project}/runs/{run}", get(run_page))
        .route("/projects/{project}/runs/{run}/cancel", post(cancel_form))
        .route(
            "/projects/{project}/runs/{run}/reassess",
            post(reassess_form),
        )
        .route(
            "/projects/{project}/tasks",
            get(task_page).post(task_create),
        )
        .route(
            "/projects/{project}/tasks/reports/{operation}/package",
            get(task_package_download),
        )
        .route(
            "/projects/{project}/tasks/reports/{operation}/siem",
            get(task_siem_download),
        )
        .route(
            "/projects/{project}/tasks/reports/{operation}",
            get(task_report_download),
        )
        .route("/projects/{project}/tasks/subnets", post(task_subnets))
        .route(
            "/projects/{project}/tasks/audit-accounts",
            post(task_audit_account),
        )
        .route(
            "/projects/{project}/tasks/audit-accounts/{account}/delete",
            post(task_audit_account_delete),
        )
        .route(
            "/projects/{project}/tasks/inventory-groups",
            post(task_inventory_group),
        )
        .route(
            "/projects/{project}/tasks/inventory-groups/{group}/delete",
            post(task_inventory_group_delete),
        )
        .route(
            "/projects/{project}/tasks/profiles",
            get(task_profiles_page).post(task_profile_create),
        )
        .route(
            "/projects/{project}/tasks/profiles/{profile}",
            post(task_profile_edit),
        )
        .route(
            "/projects/{project}/tasks/report-templates",
            get(task_report_templates_page).post(task_report_template_create),
        )
        .route(
            "/projects/{project}/tasks/report-templates/{template}",
            post(task_report_template_edit),
        )
        .route("/projects/{project}/tasks/compare", get(task_compare_page))
        .route("/projects/{project}/tasks/{task}/edit", post(task_edit))
        .route(
            "/projects/{project}/tasks/{task}/{action}",
            post(task_action),
        )
        .route("/api/v1/projects/{project}/runs/{run}", get(run_detail_api))
        .route(
            "/api/v1/projects/{project}/runs/{run}/cancel",
            post(cancel_api),
        )
        .route(
            "/api/v1/projects/{project}/runs/{run}/reassess",
            post(reassess_api),
        )
        .route(
            "/api/v1/projects/{project}/runs/{run}/report.json",
            get(report_json_api),
        )
        .route(
            "/api/v1/projects/{project}/runs/{run}/report.csv",
            get(report_csv_api),
        )
        .route("/api/v1/catalog", get(catalog_api))
        .route("/catalog", get(catalog_page))
        .route("/catalog/compare", get(catalog_compare_page))
        .route("/catalog/record/{revision}", get(catalog_record_page))
        .route(
            "/catalog/record/{revision}/remediation",
            post(catalog_remediation_form),
        )
        .route(
            "/api/v1/catalog/{revision}/document",
            get(catalog_document_api),
        )
        .route(
            "/projects/{project}/network/remediation",
            get(remediation_page),
        )
        .route(
            "/projects/{project}/network/siem-templates",
            get(siem_templates_page).post(siem_template_create),
        )
        .route(
            "/projects/{project}/network/siem-templates/{template}",
            post(siem_template_edit),
        )
        .route(
            "/projects/{project}/network/consolidation",
            get(consolidation_page),
        )
        .route(
            "/projects/{project}/network/consolidation/origins",
            post(consolidation_origin_save),
        )
        .route(
            "/projects/{project}/network/consolidation/import",
            post(consolidation_import)
                .layer(DefaultBodyLimit::max(consolidation::MAX_PACKAGE + 65536)),
        )
        .route(
            "/projects/{project}/network/consolidation/siem",
            get(consolidation_siem_download),
        )
        .route(
            "/projects/{project}/network",
            get(network_page).post(network_upload),
        )
        .route(
            "/projects/{project}/network/applicability",
            get(applicability_view).post(applicability_upload),
        )
        .route(
            "/projects/{project}/network/applicability/example",
            get(applicability_example),
        )
        .route(
            "/projects/{project}/network/node-reports",
            get(node_reports_page).post(node_report_upload),
        )
        .route(
            "/projects/{project}/network/managed-inventory",
            get(managed_inventory_page),
        )
        .route(
            "/projects/{project}/network/snapshot-folder",
            get(snapshot_folder_page),
        )
        .route(
            "/projects/{project}/network/managed-inventory/{report}/download",
            get(managed_inventory_download),
        )
        .route(
            "/projects/{project}/network/managed-inventory/{report}/reassess",
            post(managed_inventory_reassess),
        )
        .route(
            "/projects/{project}/network/node-reports/compare",
            get(node_reports_compare_page),
        )
        .route(
            "/projects/{project}/network/node-reports/{report}/export",
            get(node_report_export),
        )
        .route(
            "/projects/{project}/network/node-reports/{report}/targeted",
            post(node_report_targeted),
        )
        .route(
            "/projects/{project}/network/node-reports/pull",
            post(node_reports_pull),
        )
        .route(
            "/projects/{project}/network/node-reports/coverage",
            post(node_report_coverage),
        )
        .route(
            "/projects/{project}/network/topology/revision",
            get(topology_revision_api),
        )
        .route("/projects/{project}/network/topology", get(topology_page))
        .route(
            "/projects/{project}/network/topology/role",
            post(topology_role_form),
        )
        .route(
            "/projects/{project}/network/monitor",
            get(network_monitor_page),
        )
        .route(
            "/projects/{project}/network/monitor/baseline",
            post(network_baseline_form),
        )
        .route(
            "/projects/{project}/network/analysis",
            get(network_analysis_page).post(network_analysis_upload),
        )
        .route(
            "/projects/{project}/network/analysis/nmap",
            post(network_nmap_form),
        )
        .route(
            "/projects/{project}/network/analysis/capture",
            post(network_capture_start),
        )
        .route(
            "/projects/{project}/network/analysis/capture/{capture}/stop",
            post(network_capture_stop),
        )
        .route(
            "/projects/{project}/network/segmentation",
            get(segmentation_page).post(segmentation_form),
        )
        .route(
            "/projects/{project}/network/segmentation/sample/{kind}",
            get(segmentation_sample),
        )
        .route(
            "/projects/{project}/network/coverage",
            get(network_coverage_page),
        )
        .route(
            "/projects/{project}/network/coverage/settings",
            post(network_coverage_settings_form),
        )
        .route(
            "/projects/{project}/network/coverage/inventory",
            post(network_coverage_inventory_form),
        )
        .route(
            "/projects/{project}/network/coverage/inventory/{feed}/remove",
            post(network_coverage_remove_form),
        )
        .route(
            "/projects/{project}/network/endpoint-agents",
            get(endpoint_agents_page).post(package_endpoint_agent),
        )
        .route(
            "/projects/{project}/network/endpoint-agents/{agent}/disable",
            post(disable_endpoint_agent),
        )
        .route("/api/v1/endpoint-agent/poll", post(endpoint_agent_poll))
        .route(
            "/api/v1/endpoint-agent/result/{request}",
            post(endpoint_agent_result)
                .layer(DefaultBodyLimit::max(endpoint_agents::MAX_SNAPSHOT_BYTES)),
        )
        .route("/internal/v1/lease", post(worker_lease))
        .route("/internal/v1/runs/{run}/heartbeat", post(worker_heartbeat))
        .route("/internal/v1/runs/{run}/complete", post(worker_complete))
        .layer(DefaultBodyLimit::max(256 * 1024))
}

pub(crate) fn agent_routes() -> Router {
    Router::new()
        .route("/api/v1/endpoint-agent/poll", post(endpoint_agent_poll))
        .route(
            "/api/v1/endpoint-agent/result/{request}",
            post(endpoint_agent_result)
                .layer(DefaultBodyLimit::max(endpoint_agents::MAX_SNAPSHOT_BYTES)),
        )
        .layer(DefaultBodyLimit::max(256 * 1024))
}

struct RequestIdentity {
    address: String,
    path: String,
    local_setup: bool,
    secure: bool,
    token: String,
    json: bool,
    csrf_header: String,
}

impl<S: Send + Sync> FromRequestParts<S> for RequestIdentity {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let address = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
            .0
            .ip();
        let header = &parts.headers;
        let native_tls = parts
            .extensions
            .get::<ConnectInfo<crate::agent_tls::AgentConnection>>()
            .is_some();
        let protocols = header.get_all("x-forwarded-proto");
        let mut protocols = protocols.iter();
        let secure = native_tls
            || address.is_loopback()
                && protocols
                    .next()
                    .is_some_and(|value| value.as_bytes() == b"https")
                && protocols.next().is_none();
        Ok(Self {
            address: address.to_string(),
            path: parts.uri.path().to_owned(),
            local_setup: local_setup(address, header),
            secure,
            token: cookie(header),
            json: header
                .get(header::ACCEPT)
                .is_some_and(|value| value == "application/json"),
            csrf_header: header
                .get("x-csrf-token")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
                .to_owned(),
        })
    }
}

impl RequestIdentity {
    fn session(&self, touch: bool, csrf: Option<&str>) -> Result<Session, AuthError> {
        sessions::load(
            &self.token,
            &self.path,
            self.local_setup,
            false,
            touch,
            csrf,
        )
    }
}

fn local_setup(address: IpAddr, headers: &HeaderMap) -> bool {
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<Authority>().ok());
    address.is_loopback()
        && host
            .as_ref()
            .is_some_and(|value| matches!(value.host(), "127.0.0.1" | "[::1]" | "localhost"))
        && ![
            "forwarded",
            "via",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
        ]
        .iter()
        .any(|name| headers.contains_key(*name))
}

fn cookie(headers: &HeaderMap) -> String {
    let mut tokens = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|field| field.trim().split_once('='))
        .filter_map(|(name, value)| (name == SESSION).then_some(value));
    let token = tokens.next().unwrap_or("");
    if tokens.next().is_none() {
        token.to_owned()
    } else {
        String::new()
    }
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
    #[serde(default)]
    otp: String,
}

#[derive(Deserialize)]
struct Csrf {
    csrf: String,
}

#[derive(Deserialize)]
struct PasswordChange {
    csrf: String,
    current: String,
    new: String,
    confirmation: String,
}

#[derive(Deserialize)]
struct OtpForm {
    csrf: String,
    otp: String,
}

#[derive(Deserialize)]
struct DisableMfa {
    csrf: String,
    password: String,
    otp: String,
}

#[derive(Deserialize)]
struct ProjectForm {
    csrf: String,
    name: String,
    #[serde(default = "default_project_kind")]
    kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetInput {
    label: String,
}

fn default_project_kind() -> String {
    "work".into()
}

async fn login(identity: RequestIdentity, Form(form): Form<Credentials>) -> Response {
    dispatch(move || {
        let password = Zeroizing::new(form.password);
        let otp = Zeroizing::new(form.otp);
        let result = auth::login(
            &form.username,
            &password,
            &identity.address,
            identity.local_setup,
            false,
            &otp,
        );
        match result {
            Ok(login) => {
                let mut response = if identity.json {
                    Json(json!({"location": login.location})).into_response()
                } else {
                    Redirect::to(login.location).into_response()
                };
                set_cookie(&mut response, &login.token, auth::SESSION_SECONDS);
                Ok(response)
            }
            Err(error) if !identity.json => {
                let (status, message) = error_details(&error);
                Ok(error_headers(
                    html(templates::login(Some(&message)), status, true),
                    &error,
                ))
            }
            Err(error) => Err(error),
        }
    })
    .await
}

async fn home(identity: RequestIdentity) -> Response {
    dispatch(move || home_view(&identity, false)).await
}

async fn welcome(identity: RequestIdentity) -> Response {
    dispatch(move || home_view(&identity, true)).await
}

fn home_view(identity: &RequestIdentity, assembly: bool) -> Result<Response, AuthError> {
    let user = match identity.session(true, None) {
        Ok(user) => user,
        Err(AuthError::Invalid) if assembly => return Ok(Redirect::to("/").into_response()),
        Err(AuthError::Invalid) => return Ok(html(templates::login(None), StatusCode::OK, true)),
        Err(error) => return Err(error),
    };
    if user.must_change_password {
        return Ok(Redirect::to("/account").into_response());
    }
    if user.mfa_state == "pending" {
        return Ok(Redirect::to("/account/mfa").into_response());
    }
    Ok(html(
        templates::render("home.html", views::home(&user, assembly, None)?),
        StatusCode::OK,
        true,
    ))
}

async fn logout(identity: RequestIdentity, Form(form): Form<Csrf>) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        sessions::end(&user, Some(&identity.token))?;
        Ok(signed_out())
    })
    .await
}

async fn revoke(identity: RequestIdentity, Form(form): Form<Csrf>) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        sessions::end(&user, None)?;
        Ok(signed_out())
    })
    .await
}

async fn activity(identity: RequestIdentity) -> Response {
    dispatch(move || {
        Ok(session_activity(
            identity.session(false, Some(&identity.csrf_header))?,
        ))
    })
    .await
}

async fn touch_activity(identity: RequestIdentity, Form(form): Form<Csrf>) -> Response {
    dispatch(move || Ok(session_activity(identity.session(true, Some(&form.csrf))?))).await
}

fn session_activity(user: Session) -> Response {
    Json(json!({"seconds_left": user.session_seconds_left})).into_response()
}

async fn account_page(identity: RequestIdentity) -> Response {
    dispatch(move || account_view(&identity.session(true, None)?, None)).await
}

fn account_view(user: &Session, error: Option<&AuthError>) -> Result<Response, AuthError> {
    let detail = error.map(error_details);
    let fields = views::account(user, detail.as_ref().map(|(_, message)| message.as_ref()))?;
    let response = html(
        templates::render("account.html", fields),
        detail.map_or(StatusCode::OK, |(code, _)| code),
        false,
    );
    Ok(if let Some(error) = error {
        error_headers(response, error)
    } else {
        response
    })
}

async fn change_password(identity: RequestIdentity, Form(form): Form<PasswordChange>) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        let current = Zeroizing::new(form.current);
        let new = Zeroizing::new(form.new);
        let confirmation = Zeroizing::new(form.confirmation);
        match accounts::change_password(&user, &identity.address, &current, &new, &confirmation) {
            Ok(()) => Ok(signed_out()),
            Err(error) => account_view(&user, Some(&error)),
        }
    })
    .await
}

async fn mfa_page(identity: RequestIdentity) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        if user.mfa_state != "pending" {
            return Ok(Redirect::to("/account").into_response());
        }
        Ok(mfa_view(&user, StatusCode::OK, None))
    })
    .await
}

async fn activate_mfa(identity: RequestIdentity, Form(form): Form<OtpForm>) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        if form.otp.chars().count() > 6 {
            return Err(AuthError::InvalidInput("Введите шестизначный код.".into()));
        }
        if mfa::activate(&user, &identity.address, &form.otp)? {
            Ok(signed_out())
        } else {
            Ok(mfa_view(
                &user,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("Код неверен или срок настройки истёк."),
            ))
        }
    })
    .await
}

async fn disable_mfa(identity: RequestIdentity, Form(form): Form<DisableMfa>) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        let password = Zeroizing::new(form.password);
        let otp = Zeroizing::new(form.otp);
        match mfa::disable(&user, &identity.address, &password, &otp) {
            Ok(()) => Ok(signed_out()),
            Err(error) => account_view(&user, Some(&error)),
        }
    })
    .await
}

fn mfa_view(user: &Session, status: StatusCode, message: Option<&str>) -> Response {
    let fields =
        context!(request => views::request("/account/mfa"), user => user, message => message);
    html(templates::render("mfa.html", fields), status, false)
}

async fn create_project(identity: RequestIdentity, Form(form): Form<ProjectForm>) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        match views::create_project(&user, &form.name, &form.kind) {
            Ok(id) => Ok(Redirect::to(&format!("/projects/{id}")).into_response()),
            Err(AuthError::InvalidInput(error)) => {
                let fields = views::home(&user, false, Some(&error))?;
                Ok(html(
                    templates::render("home.html", fields),
                    StatusCode::UNPROCESSABLE_ENTITY,
                    true,
                ))
            }
            Err(error) => Err(error),
        }
    })
    .await
}

async fn session_api(identity: RequestIdentity) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        Ok(Json(json!({"username": user.username, "csrf": user.csrf})).into_response())
    })
    .await
}

async fn projects_api(identity: RequestIdentity) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let projects = projects::visible(&mut connect_from_environment()?, &user)?;
        Ok(Json(projects).into_response())
    })
    .await
}

async fn asset_api(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Json(input): Json<AssetInput>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&identity.csrf_header))?;
        let asset = projects::add_asset(&user, &project, &input.label)?;
        Ok((StatusCode::CREATED, Json(asset)).into_response())
    })
    .await
}

async fn run_api(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Json(input): Json<RunInput>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&identity.csrf_header))?;
        let run = queue::add(&user, &project, input)?;
        Ok((StatusCode::CREATED, Json(run)).into_response())
    })
    .await
}

async fn cancel_api(
    identity: RequestIdentity,
    Path((project, run)): Path<(String, String)>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&identity.csrf_header))?;
        Ok(Json(execution::cancel(&user, &project, &run)?).into_response())
    })
    .await
}

async fn reassess_api(
    identity: RequestIdentity,
    Path((project, run)): Path<(String, String)>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&identity.csrf_header))?;
        Ok((
            StatusCode::CREATED,
            Json(queue::reassess(&user, &project, &run)?),
        )
            .into_response())
    })
    .await
}

async fn project_page(identity: RequestIdentity, Path(project): Path<String>) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let fields = views::project(&user, &project, None)?;
        Ok(html(
            templates::render("project.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

#[derive(Deserialize)]
struct AssetForm {
    csrf: String,
    label: String,
}

async fn asset_form(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<AssetForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        projects::add_asset(&user, &project, &form.label)?;
        Ok(Redirect::to(&format!("/projects/{project}")).into_response())
    })
    .await
}

async fn run_form(
    identity: RequestIdentity,
    Path(project): Path<String>,
    mut multipart: axum::extract::Multipart,
) -> Response {
    let mut csrf = String::new();
    let mut asset_id = String::new();
    let mut snapshot = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => {
                return error_response(AuthError::InvalidInput(
                    "Не удалось прочитать форму загрузки.".into(),
                ));
            }
        };
        let name = field.name().unwrap_or("").to_owned();
        match name.as_str() {
            "csrf" => csrf = field.text().await.unwrap_or_default(),
            "asset_id" => asset_id = field.text().await.unwrap_or_default(),
            "snapshot" => {
                snapshot = match field.bytes().await {
                    Ok(bytes) => Some(bytes),
                    Err(_) => {
                        return error_response(AuthError::InvalidInput(
                            "Файл снимка слишком большой.".into(),
                        ));
                    }
                };
            }
            _ => {}
        }
    }
    dispatch(move || {
        let user = identity.session(true, Some(&csrf))?;
        let input = snapshot
            .filter(|bytes| bytes.len() <= 256 * 1024)
            .and_then(|bytes| serde_json::from_slice::<crate::snapshots::Snapshot>(&bytes).ok())
            .map(|snapshot| RunInput {
                asset_id: asset_id.clone(),
                snapshot,
                disabled: Vec::new(),
            });
        let Some(input) = input else {
            let fields = views::project(
                &user,
                &project,
                Some("Файл не соответствует формату снимка v1."),
            )?;
            return Ok(html(
                templates::render("project.html", fields),
                StatusCode::UNPROCESSABLE_ENTITY,
                true,
            ));
        };
        let run = queue::add(&user, &project, input)?;
        Ok(Redirect::to(&format!(
            "/projects/{project}/runs/{}",
            run["id"].as_str().unwrap_or("")
        ))
        .into_response())
    })
    .await
}

async fn run_page(
    identity: RequestIdentity,
    Path((project, run)): Path<(String, String)>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let fields = views::run_page(&user, &project, &run)?;
        Ok(html(
            templates::render("run.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn cancel_form(
    identity: RequestIdentity,
    Path((project, run)): Path<(String, String)>,
    Form(form): Form<Csrf>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        execution::cancel(&user, &project, &run)?;
        Ok(Redirect::to(&format!("/projects/{project}/runs/{run}")).into_response())
    })
    .await
}

async fn reassess_form(
    identity: RequestIdentity,
    Path((project, run)): Path<(String, String)>,
    Form(form): Form<Csrf>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        let launch = queue::reassess(&user, &project, &run)?;
        Ok(Redirect::to(&format!(
            "/projects/{project}/runs/{}",
            launch["id"].as_str().unwrap_or("")
        ))
        .into_response())
    })
    .await
}

async fn task_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<tasks::TaskQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let fields = tasks::page_with_security(&user, &project, &query, identity.local_setup)?;
        Ok(html(
            templates::render("tasks.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn task_compare_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<task_compare::CompareQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        match task_compare::page(&user, &project, query)? {
            task_compare::CompareOutcome::Redirect(location) => {
                Ok(Redirect::to(&location).into_response())
            }
            task_compare::CompareOutcome::Page(fields) => {
                let status = if !fields["error"].is_null() {
                    StatusCode::UNPROCESSABLE_ENTITY
                } else {
                    StatusCode::OK
                };
                Ok(html(
                    templates::render(
                        "task_compare.html",
                        minijinja::Value::from_serialize(fields),
                    ),
                    status,
                    true,
                ))
            }
            task_compare::CompareOutcome::Download {
                data,
                media_type,
                name,
                force,
            } => report_download(
                data,
                media_type,
                &name,
                force,
                identity.secure,
                identity.local_setup,
            ),
        }
    })
    .await
}

async fn siem_templates_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<task_profiles::ProfileQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let fields = siem_templates::page(&user, &project, query.edit.as_deref(), None, None)?;
        Ok(html(
            templates::render("siem_templates.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn save_siem_template(
    identity: RequestIdentity,
    project: String,
    template: Option<String>,
    form: siem_templates::SiemTemplateForm,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        siem_templates::save(&user, &project, template.as_deref(), &form)?;
        Ok(Redirect::to(&format!("/projects/{project}/network/siem-templates")).into_response())
    })
    .await
}

async fn siem_template_create(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<siem_templates::SiemTemplateForm>,
) -> Response {
    save_siem_template(identity, project, None, form).await
}

async fn siem_template_edit(
    identity: RequestIdentity,
    Path((project, template)): Path<(String, String)>,
    Form(form): Form<siem_templates::SiemTemplateForm>,
) -> Response {
    save_siem_template(identity, project, Some(template), form).await
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct StorageQuery {
    saved: bool,
}

async fn settings_page(identity: RequestIdentity) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let fields = maintenance::page(&user)?;
        Ok(html(
            templates::render("settings.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn settings_certificate_renew(identity: RequestIdentity, Form(form): Form<Csrf>) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        maintenance::require_admin(&user)?;
        match crate::server_certificates::renew() {
            Ok(_) => Ok(Redirect::to("/settings#agent-certificates").into_response()),
            Err(AuthError::Conflict(message)) => Err(AuthError::Conflict(message)),
            Err(error) => {
                let message = match error {
                    AuthError::InvalidInput(message) => message,
                    _ => "Ошибка записи сертификата.".into(),
                };
                let fields = maintenance::page_with_certificate_error(&user, &message)?;
                Ok(html(
                    templates::render("settings.html", fields),
                    StatusCode::UNPROCESSABLE_ENTITY,
                    true,
                ))
            }
        }
    })
    .await
}

async fn settings_mirror_prepare(identity: RequestIdentity, Form(form): Form<Csrf>) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        maintenance::require_admin(&user)?;
        if let Err(error) = crate::update_mirror::prepare_folders() {
            let message = match error {
                AuthError::InvalidInput(message) => message,
                _ => "Ошибка подготовки папок зеркала.".into(),
            };
            let fields = maintenance::page_with_mirror_error(&user, Some(&message))?;
            return Ok(html(
                templates::render("settings.html", fields),
                StatusCode::UNPROCESSABLE_ENTITY,
                true,
            ));
        }
        Ok(Redirect::to("/settings#mirror").into_response())
    })
    .await
}

async fn settings_update(
    identity: RequestIdentity,
    Path(kind): Path<String>,
    Form(form): Form<maintenance::UpdateForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        maintenance::queue(&user, &kind, &form)?;
        let location = if form.via == "mirror" {
            "/settings#update-history"
        } else {
            "/settings"
        };
        Ok(Redirect::to(location).into_response())
    })
    .await
}

async fn storage_page(identity: RequestIdentity, Query(query): Query<StorageQuery>) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let fields = storage::page(&user, None, None, query.saved)?;
        Ok(html(
            templates::render("storage.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn storage_update(
    identity: RequestIdentity,
    Form(form): Form<storage::StorageForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        storage::validate(&form)?;
        if form.intent == "preview" {
            let mut database = connect_from_environment()?;
            let preview = retention::preview(&mut database, form.reports_days, form.catalogs_days)?
                .into_iter()
                .collect::<serde_json::Map<_, _>>();
            let fields = storage::page(&user, Some(&form), Some(preview), false)?;
            return Ok(html(
                templates::render("storage.html", fields),
                StatusCode::OK,
                true,
            ));
        }
        storage::save(&user, &form)?;
        Ok(Redirect::to("/settings/storage?saved=1").into_response())
    })
    .await
}

fn security_view(
    user: &Session,
    query: security::SecurityQuery,
    error: Option<&AuthError>,
    enrollment: Option<(&str, &str)>,
    recovery: Option<&[String]>,
) -> Result<Response, AuthError> {
    let detail = error.map(error_details);
    let fields = security::page(
        user,
        &query,
        detail.as_ref().map(|(_, message)| message.as_ref()),
        enrollment,
        recovery,
    )?;
    let response = html(
        templates::render("server_security.html", fields),
        detail.map_or(StatusCode::OK, |(code, _)| code),
        true,
    );
    Ok(if let Some(error) = error {
        error_headers(response, error)
    } else {
        response
    })
}

async fn security_page(
    identity: RequestIdentity,
    Query(query): Query<security::SecurityQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        security_view(&user, query, None, None, None)
    })
    .await
}

async fn security_timeout_update(
    identity: RequestIdentity,
    Form(form): Form<security::TimeoutForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        security::set_idle_minutes(&user, form.minutes)?;
        Ok(Redirect::to("/settings/security?timeout_saved=1#session-timeout").into_response())
    })
    .await
}

async fn security_policy_update(
    identity: RequestIdentity,
    Form(form): Form<security::PolicyForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        let required = match form.mode.as_str() {
            "required" => true,
            "optional" => false,
            _ => {
                return Err(AuthError::InvalidInput(
                    "Выберите режим двухэтапной аутентификации.".into(),
                ));
            }
        };
        let password = Zeroizing::new(form.password);
        let otp = Zeroizing::new(form.otp);
        match security::set_policy(&user, required, &password, &otp, &identity.address) {
            Ok(()) => Ok(Redirect::to("/settings/security?saved=1").into_response()),
            Err(error) => security_view(
                &user,
                security::SecurityQuery {
                    change: true,
                    ..Default::default()
                },
                Some(&error),
                None,
                None,
            ),
        }
    })
    .await
}

async fn security_mfa_connect(
    identity: RequestIdentity,
    Form(form): Form<security::ConnectForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        if !identity.secure && !identity.local_setup {
            return Err(AuthError::Forbidden(
                "Для подключения MFA откройте AuditLedger по HTTPS или напрямую на сервере.",
            ));
        }
        if form.password.chars().count() > 256
            || form.otp.chars().count() > 6
            || form.ticket.len() > 76
        {
            return Err(AuthError::InvalidInput(
                "Проверьте данные подключения второго фактора.".into(),
            ));
        }
        let password = Zeroizing::new(form.password);
        if form.ticket.is_empty() {
            match mfa::prepare_web(&user, &password, &identity.address) {
                Ok((key, ticket)) => security_view(
                    &user,
                    security::SecurityQuery {
                        change: true,
                        ..Default::default()
                    },
                    None,
                    Some((key.as_str(), ticket.as_str())),
                    None,
                ),
                Err(error) => security_view(
                    &user,
                    security::SecurityQuery {
                        change: true,
                        ..Default::default()
                    },
                    Some(&error),
                    None,
                    None,
                ),
            }
        } else {
            match mfa::confirm_web(&user, &password, &form.otp, &form.ticket, &identity.address) {
                Ok(recovery) => security_view(
                    &user,
                    security::SecurityQuery {
                        saved: true,
                        ..Default::default()
                    },
                    None,
                    None,
                    Some(recovery.as_slice()),
                ),
                Err(error) => {
                    let preserve = matches!(
                        error,
                        AuthError::InvalidCurrentPassword
                            | AuthError::InvalidInput(_)
                            | AuthError::Limited
                    );
                    security_view(
                        &user,
                        security::SecurityQuery {
                            change: true,
                            ..Default::default()
                        },
                        Some(&error),
                        preserve.then_some(("", form.ticket.as_str())),
                        None,
                    )
                }
            }
        }
    })
    .await
}

fn users_view(user: &Session, error: Option<&AuthError>) -> Result<Response, AuthError> {
    let detail = error.map(error_details);
    let fields = user_admin::page(
        user,
        &user_admin::UsersQuery::default(),
        detail.as_ref().map(|(_, message)| message.as_ref()),
        false,
    )?;
    let response = html(
        templates::render("server_users.html", fields),
        detail.map_or(StatusCode::OK, |(code, _)| code),
        true,
    );
    Ok(if let Some(error) = error {
        error_headers(response, error)
    } else {
        response
    })
}

async fn users_page(
    identity: RequestIdentity,
    Query(query): Query<user_admin::UsersQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let saved = query.saved;
        let fields = user_admin::page(&user, &query, None, saved)?;
        Ok(html(
            templates::render("server_users.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn user_create(
    identity: RequestIdentity,
    Form(form): Form<user_admin::CreateUserForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        if !identity.secure && !identity.local_setup {
            return Err(AuthError::Forbidden("Для выдачи временного пароля откройте AuditLedger по HTTPS или напрямую на сервере."));
        }
        let administrator = user_admin::administrator(&form.role)?;
        let password = Zeroizing::new(form.password);
        let confirmation = Zeroizing::new(form.confirmation);
        match user_admin::create(&user.id, &form.username, &password, &confirmation, administrator) {
            Ok(_) => Ok(Redirect::to("/settings/users?saved=1").into_response()),
            Err(error) => users_view(&user, Some(&error)),
        }
    }).await
}

async fn user_edit(
    identity: RequestIdentity,
    Path(account): Path<String>,
    Form(form): Form<user_admin::EditUserForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        let administrator = user_admin::administrator(&form.role)?;
        let enabled = user_admin::enabled(&form.enabled)?;
        match user_admin::edit(&user.id, &account, &form.username, administrator, enabled) {
            Ok(()) => Ok(Redirect::to("/settings/users?saved=1").into_response()),
            Err(error) => users_view(&user, Some(&error)),
        }
    })
    .await
}

async fn consolidation_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<exchange_ui::ConsolidationQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let fields = exchange_ui::page(&user, &project, &query)?;
        Ok(html(
            templates::render("consolidation.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn consolidation_origin_save(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<exchange_ui::OriginForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        exchange_ui::save_origin(&user, &project, &form)?;
        Ok(Redirect::to(&format!(
            "/projects/{project}/network/consolidation#sources"
        ))
        .into_response())
    })
    .await
}

async fn consolidation_import(
    identity: RequestIdentity,
    Path(project): Path<String>,
    mut multipart: axum::extract::Multipart,
) -> Response {
    let mut csrf = String::new();
    let mut package = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => {
                return error_response(AuthError::InvalidInput(
                    "Не удалось прочитать форму загрузки.".into(),
                ));
            }
        };
        match field.name().unwrap_or("") {
            "csrf" => csrf = field.text().await.unwrap_or_default(),
            "package" => package = field.bytes().await.ok(),
            _ => {}
        }
    }
    dispatch(move || {
        let user = identity.session(true, Some(&csrf))?;
        let package = package.ok_or_else(|| AuthError::InvalidInput("Выберите файл пакета размером до 8 МиБ.".into()))?;
        let mut database = connect_from_environment()?;
        projects::access(&mut database, &user, &project, &["administrator", "operator"])?;
        let training: bool = database.query_one("SELECT training FROM projects WHERE id = $1::text::uuid", &[&project])?.get(0);
        if training { return Err(AuthError::InvalidInput("Для обмена отчётами выберите рабочий проект.".into())); }
        let envelope = consolidation::decode(&package)?;
        let (report, duplicate) = consolidation::accept(&mut database, &project, &user.id, &envelope, package.len())?;
        let state = if duplicate { "duplicate" } else { "added" };
        Ok(Redirect::to(&format!("/projects/{project}/network/consolidation?report={report}&imported={state}#imported-run")).into_response())
    }).await
}

async fn consolidation_siem_download(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(fields): Query<Vec<(String, String)>>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let mut template = String::new();
        let mut ids = Vec::new();
        for (key, value) in fields {
            match key.as_str() { "template" => template = value, "bundle" => ids.push(value), _ => {} }
        }
        ids.sort(); ids.dedup();
        if ids.is_empty() || ids.len() > 20 { return Err(AuthError::InvalidInput("Выберите от 1 до 20 отчётов.".into())); }
        let mut database = connect_from_environment()?;
        projects::access(&mut database, &user, &project, &reports::READERS)?;
        let template = saved_siem_template(&mut database, &project, &template)?;
        let placeholders = ids.iter().enumerate().map(|(index, _)| format!("${}::text::uuid", index + 2)).collect::<Vec<_>>().join(",");
        let sql = format!("SELECT payload, payload_size, findings FROM project_exchange_reports
            WHERE project_id = $1::text::uuid AND id IN ({placeholders}) ORDER BY finished_at, origin_project, origin_run");
        let mut parameters: Vec<&(dyn postgres::types::ToSql + Sync)> = vec![&project];
        parameters.extend(ids.iter().map(|id| id as &(dyn postgres::types::ToSql + Sync)));
        let rows = database.query(&sql, &parameters)?;
        if rows.len() != ids.len() { return Err(AuthError::NotFound("Один из выбранных отчётов не найден.")); }
        if rows.iter().map(|row| row.get::<_, i32>(1) as usize).sum::<usize>() > 16 * 1024 * 1024
            || rows.iter().map(|row| row.get::<_, i32>(2) as usize).sum::<usize>() > 24_000
        { return Err(AuthError::InvalidInput("Слишком большой набор. Выберите меньше отчётов.".into())); }
        let mut reports = Vec::new();
        for row in rows {
            reports.push(serde_json::from_value::<consolidation::Report>(row.get(0)).map_err(|_| AuthError::Unavailable)?);
        }
        let body = consolidation::siem(&project, &template, &reports)?;
        Ok(export_download(body, "application/xml", &format!("auditledger-siem-{}.xml", template.id))?)
    }).await
}

#[derive(Deserialize)]
struct SiemDownloadQuery {
    template: String,
}

fn saved_siem_template(
    database: &mut postgres::Client,
    project: &str,
    template: &str,
) -> Result<consolidation::SiemTemplate, AuthError> {
    let row = database
        .query_opt(
            "SELECT id::text, name, selection, titles, references_enabled, diagnostics, policies
        FROM project_siem_templates WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
            &[&project, &template],
        )?
        .ok_or(AuthError::NotFound("Шаблон SIEM не найден."))?;
    Ok(consolidation::SiemTemplate {
        id: row.get(0),
        name: row.get(1),
        selection: row.get(2),
        titles: row.get(3),
        references_enabled: row.get(4),
        diagnostics: row.get(5),
        policies: row.get(6),
    })
}

async fn task_siem_download(
    identity: RequestIdentity,
    Path((project, operation)): Path<(String, String)>,
    Query(query): Query<SiemDownloadQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let mut database = connect_from_environment()?;
        projects::access(&mut database, &user, &project, &reports::READERS)?;
        let template = saved_siem_template(&mut database, &project, &query.template)?;
        let report = consolidation::local_report(&mut database, &project, &operation)?;
        let body = consolidation::siem(&project, &template, &[report])?;
        Ok(export_download(
            body,
            "application/xml",
            &format!("auditledger-siem-{operation}.xml"),
        )?)
    })
    .await
}

async fn task_package_download(
    identity: RequestIdentity,
    Path((project, operation)): Path<(String, String)>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let mut database = connect_from_environment()?;
        projects::access(
            &mut database,
            &user,
            &project,
            &["administrator", "operator"],
        )?;
        let training: bool = database
            .query_one(
                "SELECT training FROM projects WHERE id = $1::text::uuid",
                &[&project],
            )?
            .get(0);
        if training {
            return Err(AuthError::InvalidInput(
                "Для обмена отчётами выберите рабочий проект.".into(),
            ));
        }
        let key =
            std::env::var_os("AUDIT_CONSOLIDATION_SIGNING_KEY").ok_or(AuthError::Unavailable)?;
        let key = std::path::PathBuf::from(key);
        if !key.is_absolute() {
            return Err(AuthError::Unavailable);
        }
        let report = consolidation::local_report(&mut database, &project, &operation)?;
        let body = consolidation::encode(&report, &key)?;
        Ok(export_download(
            body,
            "application/json",
            &format!("auditledger-segment-{operation}.json"),
        )?)
    })
    .await
}

#[derive(Deserialize)]
struct TaskReportQuery {
    #[serde(default = "task_report_html", rename = "format")]
    output_format: String,
    #[serde(default)]
    template: String,
    #[serde(default)]
    encrypted: bool,
}
fn task_report_html() -> String {
    "html".into()
}

async fn task_report_download(
    identity: RequestIdentity,
    Path((project, operation)): Path<(String, String)>,
    Query(query): Query<TaskReportQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        if !matches!(query.output_format.as_str(), "html" | "xml" | "pdf") {
            return Err(AuthError::InvalidInput("Выберите формат PDF, HTML или XML.".into()));
        }
        if query.output_format == "xml" && !matches!(query.template.as_str(), "" | "standard") {
            return Err(AuthError::InvalidInput("Шаблон доступен только для PDF или HTML.".into()));
        }
        let mut database = connect_from_environment()?;
        projects::access(&mut database, &user, &project, &reports::READERS)?;
        let row = database.query_opt(
            "SELECT id::text, kind, project_id::text, task_id::text, requested_by::text, payload, status, worker_slot,
                    result, finished_at FROM server_operations
             WHERE project_id = $1::text::uuid AND id = $2::text::uuid AND status = 'completed'
               AND (result ? 'stages' OR result ? 'managed_inventory' OR result ? 'counts')",
            &[&project, &operation],
        )?.ok_or(AuthError::NotFound("Сводный отчёт запуска не найден."))?;
        let result = row.get::<_, Option<Value>>("result").ok_or(AuthError::Unavailable)?;
        let finished = row.get::<_, Option<chrono::DateTime<chrono::Utc>>>("finished_at").ok_or(AuthError::Unavailable)?;
        let mut saved = crate::server_jobs::operation(row);
        if query.output_format != "xml" {
            if query.template == "standard" || (query.template.is_empty() && result.get("managed_inventory").is_some()) {
                if let Some(payload) = saved.payload.as_object_mut() { payload.remove("report_template"); }
            } else if !query.template.is_empty() {
                let template = database.query_opt(
                    "SELECT id::text, name, severities, sections FROM project_report_templates
                     WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
                    &[&project, &query.template],
                )?.ok_or(AuthError::NotFound("Шаблон отчёта не найден."))?;
                saved.payload["report_template"] = json!({
                    "id": template.get::<_, String>(0), "name": template.get::<_, String>(1),
                    "severities": template.get::<_, Vec<String>>(2), "sections": template.get::<_, Vec<String>>(3),
                });
            }
        }
        let media_type = match query.output_format.as_str() {
            "html" => "text/html", "xml" => "application/xml", _ => "application/pdf",
        };
        let body = task_reports::render(&mut database, &saved, &result, &query.output_format, finished)?;
        Ok(report_download(body, media_type, &format!("auditledger-task-{operation}.{}", query.output_format),
            query.encrypted, identity.secure, identity.local_setup)?)
    }).await
}

#[derive(Deserialize)]
struct TaskSubmission {
    csrf: String,
    #[serde(flatten)]
    form: tasks::TaskForm,
}

async fn save_task_request(
    identity: RequestIdentity,
    project: String,
    task: Option<String>,
    submission: TaskSubmission,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&submission.csrf))?;
        tasks::save(&user, &project, task.as_deref(), &submission.form)?;
        Ok(Redirect::to(&format!("/projects/{project}/tasks?saved=1#saved-tasks")).into_response())
    })
    .await
}

async fn task_create(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<TaskSubmission>,
) -> Response {
    save_task_request(identity, project, None, form).await
}

async fn task_edit(
    identity: RequestIdentity,
    Path((project, task)): Path<(String, String)>,
    Form(form): Form<TaskSubmission>,
) -> Response {
    save_task_request(identity, project, Some(task), form).await
}

#[derive(Deserialize)]
struct TaskSubnetsForm {
    csrf: String,
    #[serde(default)]
    subnets: String,
}

async fn task_subnets(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<TaskSubnetsForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        task_admin::save_subnets(&user, &project, &form.subnets)?;
        Ok(Redirect::to(&format!("/projects/{project}/tasks#task-subnets")).into_response())
    })
    .await
}

async fn task_audit_account(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<task_admin::AuditAccountForm>,
) -> Response {
    dispatch(move || {
        let secure = identity.local_setup;
        let user = identity.session(true, Some(&form.csrf))?;
        task_admin::save_account(&user, &project, &form, secure)?;
        Ok(Redirect::to(&format!("/projects/{project}/tasks#audit-accounts")).into_response())
    })
    .await
}

async fn task_audit_account_delete(
    identity: RequestIdentity,
    Path((project, account)): Path<(String, String)>,
    Form(form): Form<Csrf>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        task_admin::delete_account(&user, &project, &account)?;
        Ok(Redirect::to(&format!(
            "/projects/{project}/tasks?account_deleted=1#audit-accounts"
        ))
        .into_response())
    })
    .await
}

fn inventory_group_fields(fields: Vec<(String, String)>) -> task_admin::InventoryGroupForm {
    let mut form = task_admin::InventoryGroupForm::default();
    for (key, value) in fields {
        match key.as_str() {
            "csrf" => form.csrf = value,
            "group_id" => form.group_id = value,
            "name" => form.name = value,
            "option" => form.option = value,
            "account" => form.account = value,
            "winrm_network" => form.winrm_network = value,
            "winrm_suffix" => form.winrm_suffix = value,
            "winrm_allow_http" => {
                form.winrm_allow_http = matches!(value.as_str(), "true" | "on" | "1")
            }
            "rpc_registry" => form.rpc_registry = value,
            "rpc_groups" => form.rpc_groups.push(value),
            _ => {}
        }
    }
    form
}

async fn task_inventory_group(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    dispatch(move || {
        let form = inventory_group_fields(fields);
        let secure = identity.local_setup;
        let user = identity.session(true, Some(&form.csrf))?;
        task_admin::save_group(&user, &project, &form, secure)?;
        Ok(Redirect::to(&format!(
            "/projects/{project}/tasks?group_saved=1#task-inventory-groups"
        ))
        .into_response())
    })
    .await
}

async fn task_inventory_group_delete(
    identity: RequestIdentity,
    Path((project, group)): Path<(String, String)>,
    Form(form): Form<Csrf>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        task_admin::delete_group(&user, &project, &group)?;
        Ok(Redirect::to(&format!(
            "/projects/{project}/tasks?group_deleted=1#task-inventory-groups"
        ))
        .into_response())
    })
    .await
}

async fn task_profiles_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<task_profiles::ProfileQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let fields =
            task_profiles::profile_page(&user, &project, query.edit.as_deref(), None, None)?;
        Ok(html(
            templates::render("assessment_profiles.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn save_task_profile(
    identity: RequestIdentity,
    project: String,
    profile: Option<String>,
    form: task_profiles::ProfileForm,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        task_profiles::save_profile(&user, &project, profile.as_deref(), &form)?;
        Ok(Redirect::to(&format!("/projects/{project}/tasks/profiles")).into_response())
    })
    .await
}

async fn task_profile_create(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<task_profiles::ProfileForm>,
) -> Response {
    save_task_profile(identity, project, None, form).await
}

async fn task_profile_edit(
    identity: RequestIdentity,
    Path((project, profile)): Path<(String, String)>,
    Form(form): Form<task_profiles::ProfileForm>,
) -> Response {
    save_task_profile(identity, project, Some(profile), form).await
}

async fn task_report_templates_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<task_profiles::ProfileQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let fields = task_profiles::report_template_page(
            &user,
            &project,
            query.edit.as_deref(),
            None,
            None,
        )?;
        Ok(html(
            templates::render("report_templates.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

fn report_template_fields(
    fields: Vec<(String, String)>,
) -> (String, task_profiles::ReportTemplateForm) {
    let mut csrf = String::new();
    let mut form = task_profiles::ReportTemplateForm::default();
    for (key, value) in fields {
        match key.as_str() {
            "csrf" => csrf = value,
            "name" => form.name = value,
            "severities" => form.severities.push(value),
            "sections" => form.sections.push(value),
            _ => {}
        }
    }
    (csrf, form)
}

async fn save_task_report_template(
    identity: RequestIdentity,
    project: String,
    template: Option<String>,
    fields: Vec<(String, String)>,
) -> Response {
    dispatch(move || {
        let (csrf, form) = report_template_fields(fields);
        let user = identity.session(true, Some(&csrf))?;
        task_profiles::save_report_template(&user, &project, template.as_deref(), &form)?;
        Ok(Redirect::to(&format!("/projects/{project}/tasks/report-templates")).into_response())
    })
    .await
}

async fn task_report_template_create(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    save_task_report_template(identity, project, None, fields).await
}

async fn task_report_template_edit(
    identity: RequestIdentity,
    Path((project, template)): Path<(String, String)>,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    save_task_report_template(identity, project, Some(template), fields).await
}

#[derive(Deserialize)]
struct TaskAction {
    csrf: String,
    #[serde(default)]
    confirmed: bool,
    operation_id: Option<String>,
}

async fn task_action(
    identity: RequestIdentity,
    Path((project, task, action)): Path<(String, String, String)>,
    Form(form): Form<TaskAction>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        let location = tasks::action(
            &user,
            &project,
            &task,
            &action,
            form.confirmed,
            form.operation_id.as_deref(),
        )?;
        Ok(Redirect::to(&location).into_response())
    })
    .await
}

async fn run_detail_api(
    identity: RequestIdentity,
    Path((project, run)): Path<(String, String)>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        Ok(Json(reports::detail(&user, &project, &run)?).into_response())
    })
    .await
}

async fn report_json_api(
    identity: RequestIdentity,
    Path((project, run)): Path<(String, String)>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let detail = reports::detail(&user, &project, &run)?;
        let body = serde_json::to_vec_pretty(&detail).map_err(|_| AuthError::Unavailable)?;
        Ok(export_download(
            body,
            "application/json",
            &format!("{run}.json"),
        )?)
    })
    .await
}

async fn report_csv_api(
    identity: RequestIdentity,
    Path((project, run)): Path<(String, String)>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let detail = reports::detail(&user, &project, &run)?;
        let body = reports::report_csv(&detail)?.into_bytes();
        Ok(export_download(body, "text/csv", &format!("{run}.csv"))?)
    })
    .await
}

fn catalog_constant(value: &str) -> Result<serde_json::Value, AuthError> {
    serde_json::from_str(value).map_err(|_| AuthError::Unavailable)
}

async fn catalog_api(
    identity: RequestIdentity,
    Query(query): Query<catalog::CatalogQuery>,
) -> Response {
    dispatch(move || {
        let _user = identity.session(true, None)?;
        let filters = catalog::filters(&query)?;
        let mut result = catalog::page(
            &mut connect_from_environment()?,
            &query.source,
            query.limit.unwrap_or(40),
            &query.after,
            query.revision.as_deref(),
            &filters,
        )?;
        if let Some(revision) = result
            .get_mut("revision")
            .and_then(serde_json::Value::as_object_mut)
        {
            revision.remove("created_at");
        }
        Ok(Json(result).into_response())
    })
    .await
}

async fn catalog_page(
    identity: RequestIdentity,
    Query(query): Query<catalog::CatalogQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let filters = catalog::filters(&query)?;
        let result = catalog::page(
            &mut connect_from_environment()?,
            &query.source,
            40,
            &query.after,
            query.revision.as_deref(),
            &filters,
        )?;
        let fields = context!(
            request => views::request("/catalog"), user => user, catalog => result,
            names => catalog_constant(catalog::NAMES)?, kinds => catalog_constant(catalog::KINDS)?,
            filters => filters.as_json(), facets => catalog::facets(&query.source),
            field_labels => catalog_constant(catalog::FIELDS)?,
            severities => catalog_constant(catalog::SEVERITY_LABELS)?,
        );
        Ok(html(
            templates::render("catalog.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn catalog_record_page(
    identity: RequestIdentity,
    Path(revision): Path<String>,
    Query(query): Query<catalog::CatalogQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        catalog::filters(&query)?;
        if query.identifier.is_empty() {
            return Err(AuthError::InvalidInput(
                "Укажите идентификатор записи.".into(),
            ));
        }
        let item = catalog::detail(
            &mut connect_from_environment()?,
            &query.source,
            &revision,
            &query.identifier,
            &user.id,
        )?;
        let fields = context!(
            request => views::request("/catalog"), user => user, source => query.source,
            item => item, fields => catalog_constant(catalog::FIELDS)?,
            names => catalog_constant(catalog::NAMES)?, kinds => catalog_constant(catalog::KINDS)?,
            statuses => catalog_constant(remediation::STATUS_LABELS)?,
        );
        Ok(html(
            templates::render("catalog_record.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn catalog_compare_page(
    identity: RequestIdentity,
    Query(query): Query<catalog::CatalogQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        catalog::filters(&query)?;
        let delta = catalog::compare(
            &mut connect_from_environment()?,
            &query.source,
            query.baseline.as_deref(),
            query.current.as_deref(),
            &query.after,
            &query.change,
        )?;
        let fields = context!(
            request => views::request("/catalog"), user => user, source => query.source,
            delta => delta, change => query.change, names => catalog_constant(catalog::NAMES)?,
        );
        Ok(html(
            templates::render("catalog_compare.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

#[derive(Deserialize)]
struct RemediationForm {
    csrf: String,
    source: String,
    identifier: String,
    project: String,
    report: String,
    due: String,
    note: String,
}

async fn catalog_remediation_form(
    identity: RequestIdentity,
    Path(revision): Path<String>,
    Form(form): Form<RemediationForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        let note = form.note.trim().to_owned();
        remediation::save(
            &user,
            &form.project,
            &form.source,
            &revision,
            &form.identifier,
            &form.report,
            &form.due,
            &note,
        )?;
        Ok(Redirect::to(&format!(
            "/catalog/record/{revision}?source={}&identifier={}#remediation",
            form.source, form.identifier
        ))
        .into_response())
    })
    .await
}

#[derive(Deserialize)]
struct DocumentQuery {
    #[serde(default)]
    name: String,
}

fn safe_document_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 240
        && name.split('/').all(|part| {
            let mut bytes = part.bytes();
            bytes
                .next()
                .is_some_and(|first| first.is_ascii_alphanumeric() || first == b'_')
                && bytes
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
        })
}

async fn catalog_document_api(
    identity: RequestIdentity,
    Path(revision): Path<String>,
    Query(query): Query<DocumentQuery>,
) -> Response {
    dispatch(move || {
        let _user = identity.session(true, None)?;
        if !safe_document_name(&query.name) {
            return Err(AuthError::InvalidInput("Недопустимое имя документа".into()));
        }
        let row = connect_from_environment()?
            .query_opt(
                "SELECT original, sha256 FROM catalog_documents
             WHERE revision_id = $1::text::uuid AND original_name = $2",
                &[&revision, &query.name],
            )?
            .ok_or(AuthError::NotFound("Документ не найден"))?;
        let name = query.name.rsplit('/').next().unwrap_or(&query.name);
        let mut response = download(row.get::<_, Vec<u8>>(0), "application/octet-stream", name);
        let sha256: &str = row.get(1);
        if let Ok(value) = HeaderValue::from_str(sha256) {
            response.headers_mut().insert("x-content-sha256", value);
        }
        Ok(response)
    })
    .await
}

#[derive(Deserialize)]
struct DeadlineQuery {
    #[serde(default)]
    after_due: Option<String>,
    #[serde(default)]
    after_id: Option<String>,
}

async fn remediation_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<DeadlineQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let mut db = connect_from_environment()?;
        let role = projects::access(&mut db, &user, &project, &reports::READERS)?;
        let project_row = db.query_opt("SELECT name, training FROM projects WHERE id = $1::text::uuid", &[&project])?
            .ok_or(AuthError::NotFound("Проект не найден"))?;
        let (rows, more) = remediation::project_deadlines(&mut db, &project,
            query.after_due.as_deref(), query.after_id.as_deref())?;
        let fields = context!(
            request => views::request(&format!("/projects/{project}/network/remediation")),
            project => json!({"id": project, "name": project_row.get::<_, &str>(0), "training": project_row.get::<_, bool>(1)}),
            user => user, role => role, rows => rows, more => more,
            statuses => catalog_constant(remediation::STATUS_LABELS)?,
        );
        Ok(html(templates::render("remediation.html", fields), StatusCode::OK, true))
    }).await
}

fn network_fields(
    user: &Session,
    project: &str,
    message: Option<&str>,
) -> Result<minijinja::Value, AuthError> {
    let mut db = connect_from_environment()?;
    let role = projects::access(&mut db, user, project, &reports::READERS)?;
    let workspace = views::workspace_project(&mut db, project)?;
    let training = workspace.training;
    let reports: Vec<_> = db.query(
        "SELECT source, sha256, summary, to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
         FROM network_observations WHERE project_id = $1::text::uuid ORDER BY created_at DESC, id LIMIT 20", &[&project],
    )?.into_iter().map(|row| json!({"source": row.get::<_, &str>(0), "sha256": row.get::<_, &str>(1),
        "summary": row.get::<_, serde_json::Value>(2), "created_at": row.get::<_, &str>(3)})).collect();
    Ok(
        context!(request => views::request(&format!("/projects/{project}/network")), project_id => project, project => workspace,
        user => user, can_write => !training && matches!(role.as_str(), "administrator" | "operator"),
        reports => reports, message => message, source_labels => catalog_constant(views::NETWORK_SOURCES)?),
    )
}

async fn network_page(identity: RequestIdentity, Path(project): Path<String>) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        Ok(html(
            templates::render("network.html", network_fields(&user, &project, None)?),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn network_upload(
    identity: RequestIdentity,
    Path(project): Path<String>,
    mut multipart: axum::extract::Multipart,
) -> Response {
    let mut csrf = String::new();
    let mut source = String::new();
    let mut data = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => {
                return error_response(AuthError::InvalidInput(
                    "Не удалось прочитать форму загрузки.".into(),
                ));
            }
        };
        match field.name().unwrap_or("") {
            "csrf" => csrf = field.text().await.unwrap_or_default(),
            "source" => source = field.text().await.unwrap_or_default(),
            "report" => data = field.bytes().await.ok(),
            _ => {}
        }
    }
    dispatch(move || {
        let user = identity.session(true, Some(&csrf))?;
        let data = data.unwrap_or_default();
        match network::save(&user, &project, &source, &data) {
            Ok(_) => Ok(Redirect::to(&format!("/projects/{project}/network")).into_response()),
            Err(AuthError::InvalidInput(message)) => Ok(html(
                templates::render(
                    "network.html",
                    network_fields(&user, &project, Some(&message))?,
                ),
                StatusCode::UNPROCESSABLE_ENTITY,
                true,
            )),
            Err(error) => Err(error),
        }
    })
    .await
}

#[derive(Deserialize)]
struct ApplicabilityQuery {
    #[serde(default)]
    asset: String,
    report_id: Option<String>,
    scenario: Option<String>,
}

async fn applicability_view(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<ApplicabilityQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        if query.asset.chars().count() > 160
            || query
                .scenario
                .as_deref()
                .is_some_and(|scenario| !matches!(scenario, "affected" | "patched" | "incomplete"))
        {
            return Err(AuthError::InvalidInput(
                "Некорректный узел или учебный сценарий.".into(),
            ));
        }
        let asset = if query.asset.trim().is_empty() {
            String::new()
        } else {
            reports::normalize_asset(&query.asset)?
        };
        let fields = reports::applicability_page(
            &user,
            &project,
            &asset,
            query.report_id.as_deref(),
            query.scenario.as_deref(),
            None,
        )?;
        Ok(html(
            templates::render("applicability.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn applicability_example(identity: RequestIdentity, Path(project): Path<String>) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        projects::access(
            &mut connect_from_environment()?,
            &user,
            &project,
            &reports::READERS,
        )?;
        let example = crate::applicability::demo("affected")?;
        let mut response = Json(example["inventory"].clone()).into_response();
        response.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"inventory-example.json\""),
        );
        Ok(response)
    })
    .await
}

async fn applicability_upload(
    identity: RequestIdentity,
    Path(project): Path<String>,
    mut multipart: axum::extract::Multipart,
) -> Response {
    let mut csrf = String::new();
    let mut data = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => {
                return error_response(AuthError::InvalidInput(
                    "Не удалось прочитать форму загрузки.".into(),
                ));
            }
        };
        match field.name().unwrap_or("") {
            "csrf" => csrf = field.text().await.unwrap_or_default(),
            "report" => data = field.bytes().await.ok(),
            _ => {}
        }
    }
    dispatch(move || {
        let user = identity.session(true, Some(&csrf))?;
        match reports::import_applicability(&user, &project, data.as_deref().unwrap_or_default()) {
            Ok(id) => Ok(Redirect::to(&format!(
                "/projects/{project}/network/applicability?report_id={id}"
            ))
            .into_response()),
            Err(AuthError::InvalidInput(_)) => {
                let fields = reports::applicability_page(
                    &user,
                    &project,
                    "",
                    None,
                    None,
                    Some("Проверьте формат JSON-инвентаризации и размер файла."),
                )?;
                Ok(html(
                    templates::render("applicability.html", fields),
                    StatusCode::UNPROCESSABLE_ENTITY,
                    true,
                ))
            }
            Err(error) => Err(error),
        }
    })
    .await
}

#[derive(Deserialize)]
struct NodeReportsQuery {
    #[serde(default)]
    asset: String,
    #[serde(default)]
    scope: String,
    report_id: Option<String>,
    #[serde(default = "first_page")]
    page: usize,
}
fn first_page() -> usize {
    1
}

async fn node_reports_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<NodeReportsQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        if query.asset.chars().count() > 160 || query.scope.chars().count() > 128 {
            return Err(AuthError::InvalidInput(
                "Слишком длинный адрес или диапазон узлов.".into(),
            ));
        }
        let asset = if query.asset.trim().is_empty() {
            String::new()
        } else {
            reports::normalize_asset(&query.asset)?
        };
        let fields = reports::node_page(
            &user,
            &project,
            &asset,
            query.scope.trim(),
            query.report_id.as_deref(),
            query.page,
            None,
            None,
            None,
        )?;
        Ok(html(
            templates::render("node_reports.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn node_report_upload(
    identity: RequestIdentity,
    Path(project): Path<String>,
    mut multipart: axum::extract::Multipart,
) -> Response {
    let mut csrf = String::new();
    let mut asset = String::new();
    let mut platform = String::new();
    let mut data = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => {
                return error_response(AuthError::InvalidInput(
                    "Не удалось прочитать форму загрузки.".into(),
                ));
            }
        };
        match field.name().unwrap_or("") {
            "csrf" => csrf = field.text().await.unwrap_or_default(),
            "asset" => asset = field.text().await.unwrap_or_default(),
            "platform" => platform = field.text().await.unwrap_or_default(),
            "report" => data = field.bytes().await.ok(),
            _ => {}
        }
    }
    dispatch(move || {
        let user = identity.session(true, Some(&csrf))?;
        match reports::import_oval(
            &user,
            &project,
            &asset,
            &platform,
            data.as_deref().unwrap_or_default(),
        ) {
            Ok(id) => Ok(Redirect::to(&format!(
                "/projects/{project}/network/node-reports?report_id={id}"
            ))
            .into_response()),
            Err(AuthError::InvalidInput(message)) => {
                let fields = reports::node_page(
                    &user,
                    &project,
                    "",
                    "",
                    None,
                    1,
                    Some(&message),
                    None,
                    None,
                )?;
                Ok(html(
                    templates::render("node_reports.html", fields),
                    StatusCode::UNPROCESSABLE_ENTITY,
                    true,
                ))
            }
            Err(error) => Err(error),
        }
    })
    .await
}

#[derive(Deserialize)]
struct TargetedNodeReportForm {
    csrf: String,
    group_id: String,
    definition_id: String,
}

async fn node_report_targeted(
    identity: RequestIdentity,
    Path((project, report)): Path<(String, String)>,
    Form(form): Form<TargetedNodeReportForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        if form.group_id.len() > 48 || form.definition_id.len() > 150 {
            return Err(AuthError::InvalidInput(
                "Некорректная группа или определение OVAL.".into(),
            ));
        }
        match reports::targeted_oval(
            &user,
            &project,
            &report,
            &form.group_id,
            &form.definition_id,
        ) {
            Ok(id) => Ok(Redirect::to(&format!(
                "/projects/{project}/network/node-reports?report_id={id}"
            ))
            .into_response()),
            Err(AuthError::InvalidInput(message)) => {
                let fields = reports::node_page(
                    &user,
                    &project,
                    "",
                    "",
                    Some(&report),
                    1,
                    Some(&message),
                    None,
                    None,
                )?;
                Ok(html(
                    templates::render("node_reports.html", fields),
                    StatusCode::UNPROCESSABLE_ENTITY,
                    true,
                ))
            }
            Err(error) => Err(error),
        }
    })
    .await
}

#[derive(Deserialize)]
struct PullNodeReportsForm {
    csrf: String,
    #[serde(default)]
    source_id: String,
    #[serde(default)]
    scope: String,
}

async fn node_reports_pull(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<PullNodeReportsForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        if form.source_id.len() > 48 || form.scope.chars().count() > 128 {
            return Err(AuthError::InvalidInput(
                "Некорректный источник или диапазон.".into(),
            ));
        }
        match reports::pull_oval(&user, &project, &form.source_id, form.scope.trim()) {
            Ok((outcomes, redirect)) => {
                if let Some(link) = redirect {
                    return Ok(Redirect::to(&link).into_response());
                }
                let status = if form.source_id.is_empty() {
                    StatusCode::OK
                } else {
                    StatusCode::from_u16(
                        outcomes
                            .first()
                            .and_then(|item| item["status"].as_u64())
                            .unwrap_or(200) as u16,
                    )
                    .unwrap_or(StatusCode::OK)
                };
                let fields = reports::node_page(
                    &user,
                    &project,
                    "",
                    form.scope.trim(),
                    None,
                    1,
                    None,
                    Some(outcomes),
                    None,
                )?;
                Ok(html(
                    templates::render("node_reports.html", fields),
                    status,
                    true,
                ))
            }
            Err(AuthError::InvalidInput(message)) => {
                let fields = reports::node_page(
                    &user,
                    &project,
                    "",
                    form.scope.trim(),
                    None,
                    1,
                    Some(&message),
                    None,
                    None,
                )?;
                Ok(html(
                    templates::render("node_reports.html", fields),
                    StatusCode::UNPROCESSABLE_ENTITY,
                    true,
                ))
            }
            Err(error) => Err(error),
        }
    })
    .await
}

async fn node_report_coverage(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<PullNodeReportsForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        match reports::coverage_oval(&user, &project, &form.source_id) {
            Ok((asset, coverage)) => {
                let fields = reports::node_page(
                    &user,
                    &project,
                    &asset,
                    "",
                    None,
                    1,
                    None,
                    None,
                    Some(coverage),
                )?;
                Ok(html(
                    templates::render("node_reports.html", fields),
                    StatusCode::OK,
                    true,
                ))
            }
            Err(AuthError::InvalidInput(message)) => {
                let fields = reports::node_page(
                    &user,
                    &project,
                    "",
                    "",
                    None,
                    1,
                    Some(&message),
                    None,
                    None,
                )?;
                Ok(html(
                    templates::render("node_reports.html", fields),
                    StatusCode::UNPROCESSABLE_ENTITY,
                    true,
                ))
            }
            Err(error) => Err(error),
        }
    })
    .await
}

async fn managed_inventory_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<managed_inventory::SnapshotQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let fields = managed_inventory::page(&user, &project, &query)?;
        Ok(html(
            templates::render("managed_inventory.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

#[derive(Deserialize)]
struct SnapshotFolderQuery {
    run: Option<String>,
}

async fn snapshot_folder_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<SnapshotFolderQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let fields =
            managed_inventory::snapshot_folder_page(&user, &project, query.run.as_deref())?;
        Ok(html(
            templates::render("snapshot_folder.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn managed_inventory_reassess(
    identity: RequestIdentity,
    Path((project, report)): Path<(String, String)>,
    Form(form): Form<Csrf>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        let queued = managed_inventory::reassess(&user, &project, &report)?;
        Ok(Redirect::to(&format!(
            "/projects/{project}/tasks?operation={queued}#task-result"
        ))
        .into_response())
    })
    .await
}

#[derive(Deserialize)]
struct ManagedInventoryDownloadQuery {
    #[serde(default = "managed_inventory_json", rename = "format")]
    output_format: String,
    #[serde(default)]
    encrypted: bool,
}
fn managed_inventory_json() -> String {
    "json".into()
}

fn managed_inventory_download_response(
    saved: Value,
    output_format: &str,
    report: &str,
    encrypted: bool,
    secure: bool,
    local: bool,
) -> Result<Response, AuthError> {
    let (body, media_type, extension) = match output_format {
        "json" => (
            serde_json::to_vec(&saved).map_err(|_| AuthError::Unavailable)?,
            "application/json",
            "json",
        ),
        "html" => (
            crate::managed_audit_report::render_html(&saved)?,
            "text/html",
            "html",
        ),
        "pdf" => (
            crate::managed_audit_report::render_pdf(&saved)?,
            "application/pdf",
            "pdf",
        ),
        _ => {
            return Err(AuthError::InvalidInput(
                "Выберите формат JSON, PDF или HTML.".into(),
            ));
        }
    };
    report_download(
        body,
        media_type,
        &format!("inventory-{report}.{extension}"),
        encrypted,
        secure,
        local,
    )
}

async fn managed_inventory_download(
    identity: RequestIdentity,
    Path((project, report)): Path<(String, String)>,
    Query(query): Query<ManagedInventoryDownloadQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let saved = managed_inventory::snapshot_json(&user, &project, &report)?;
        managed_inventory_download_response(
            saved,
            &query.output_format,
            &report,
            query.encrypted,
            identity.secure,
            identity.local_setup,
        )
    })
    .await
}

#[derive(Deserialize)]
struct CompareNodeReportsQuery {
    report_id: String,
    baseline_id: String,
    status: Option<String>,
    #[serde(default = "first_page")]
    page: usize,
}

async fn node_reports_compare_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<CompareNodeReportsQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let fields = reports::compare_node_reports(
            &user,
            &project,
            &query.report_id,
            &query.baseline_id,
            query.status.as_deref(),
            query.page,
        )?;
        Ok(html(
            templates::render("node_reports_compare.html", fields),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

#[derive(Deserialize)]
struct NodeReportExportQuery {
    #[serde(default = "node_report_pdf", rename = "format")]
    output_format: String,
    #[serde(default)]
    encrypted: bool,
}
fn node_report_pdf() -> String {
    "pdf".into()
}

async fn node_report_export(
    identity: RequestIdentity,
    Path((project, report)): Path<(String, String)>,
    Query(query): Query<NodeReportExportQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let mut db = connect_from_environment()?;
        projects::access(&mut db, &user, &project, &reports::READERS)?;
        let saved = reports::get_node_report(&mut db, &project, &report)?;
        let context = oval_export::report_context(&saved)?;
        let (body, media_type) = match query.output_format.as_str() {
            "xml" => (oval_export::render_xml(&context)?, "application/xml"),
            "html" => (oval_export::render_html(&context)?, "text/html"),
            "pdf" => (oval_export::render_pdf(&context)?, "application/pdf"),
            _ => {
                return Err(AuthError::InvalidInput(
                    "Выберите формат PDF, XML или HTML.".into(),
                ));
            }
        };
        Ok(report_download(
            body,
            media_type,
            &format!("auditledger-oval-{report}.{}", query.output_format),
            query.encrypted,
            identity.secure,
            identity.local_setup,
        )?)
    })
    .await
}

async fn topology_revision_api(identity: RequestIdentity, Path(project): Path<String>) -> Response {
    dispatch(move || {
        let user = identity.session(false, None)?;
        let mut db = connect_from_environment()?;
        projects::access(&mut db, &user, &project, &reports::READERS)?;
        Ok(Json(json!({"revision": topology::revision(&mut db, &project)?})).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct TopologyQuery {
    #[serde(default)]
    refresh: bool,
}

async fn topology_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<TopologyQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(!query.refresh, None)?;
        let mut db = connect_from_environment()?;
        let role = projects::access(&mut db, &user, &project, &reports::READERS)?;
        let row = db.query_opt("SELECT name, training, subnet_presets FROM projects WHERE id = $1::text::uuid", &[&project])?
            .ok_or(AuthError::NotFound("Проект не найден"))?;
        let training: bool = row.get(1);
        let presets: Vec<String> = row.get(2);
        let revision = topology::revision(&mut db, &project)?;
        let latest = topology::latest_reports(&mut db, &project)?;
        let (graph, observations) = topology::project_graph(&mut db, &project, Some(&latest))?;
        let policy = db.query_opt("SELECT policy FROM segmentation_reports WHERE project_id = $1::text::uuid
            ORDER BY created_at DESC, id DESC LIMIT 1", &[&project])?;
        let mut declared: Vec<String> = presets.clone();
        if let Some(policy) = policy {
            let policy: serde_json::Value = policy.get(0);
            for rule in policy["rules"].as_array().into_iter().flatten() {
                for key in ["src", "dst"] {
                    if let Some(network) = rule[key].as_str() { declared.push(network.to_owned()); }
                }
            }
        }
        let map_layout = topology::layout_zones(&graph, &declared);
        let by_address: std::collections::BTreeMap<_, _> = graph["nodes"].as_array().into_iter().flatten()
            .filter_map(|node| node["address"].as_str().map(|address| (address.to_owned(), node.clone()))).collect();
        let mut connections: std::collections::BTreeMap<String, Vec<serde_json::Value>> = by_address.keys().map(|ip| (ip.clone(), Vec::new())).collect();
        for edge in graph["edges"].as_array().into_iter().flatten() {
            let (Some(a), Some(b)) = (edge["a"].as_str(), edge["b"].as_str()) else { continue };
            if let (Some(left), Some(right)) = (by_address.get(a), by_address.get(b)) {
                connections.entry(a.to_owned()).or_default().push(right.clone());
                connections.entry(b.to_owned()).or_default().push(left.clone());
            }
        }
        let fields = context!(request => views::request(&format!("/projects/{project}/network/topology")),
            project_id => project, project => json!({"id": project, "name": row.get::<_, &str>(0), "training": training, "subnet_presets": presets}),
            user => user, can_write => !training && matches!(role.as_str(), "administrator" | "operator"),
            graph => graph, map_layout => map_layout, reports => observations, latest => latest, revision => revision,
            connections => connections, source_labels => catalog_constant(views::NETWORK_SOURCES)?,
            device_labels => catalog_constant(views::DEVICE_LABELS)?);
        Ok(html(templates::render("topology.html", fields), StatusCode::OK, true))
    }).await
}

#[derive(Deserialize)]
struct DeviceRoleForm {
    csrf: String,
    address: String,
    role: String,
}

async fn topology_role_form(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<DeviceRoleForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        topology::assign_role(&user, &project, &form.address, &form.role)?;
        Ok(Redirect::to(&format!("/projects/{project}/network/topology")).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct MonitorQuery {
    status: Option<String>,
    page: Option<usize>,
}

async fn network_monitor_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<MonitorQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        if query.status.as_deref().is_some_and(|status| !matches!(status, "changed" | "new" | "missing" | "known" | "unreviewed")) {
            return Err(AuthError::InvalidInput("Неизвестный статус узла.".into()));
        }
        let mut db = connect_from_environment()?;
        let role = projects::access(&mut db, &user, &project, &reports::READERS)?;
        let workspace = views::workspace_project(&mut db, &project)?;
        let training = workspace.training;
        let baseline = network::latest_baseline(&mut db, &project)?;
        let inventory = network::inventory(&network::observations(&mut db, &project, false)?);
        let current = serde_json::to_value(&inventory).map_err(|_| AuthError::Unavailable)?;
        let (mut rows, counts) = network::compare(baseline.as_ref().map(|row| &row["inventory"]), &inventory);
        if let Some(status) = &query.status { rows.retain(|row| row["status"].as_str() == Some(status)); }
        let page = query.page.unwrap_or(1).max(1);
        let pages = rows.len().div_ceil(50).max(1);
        if page > pages { return Err(AuthError::NotFound("Страница контроля узлов не найдена.")); }
        rows = rows.into_iter().skip((page - 1) * 50).take(50).collect();
        let segmentation_report = db.query_opt("SELECT id::text, policy, results, to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
            FROM segmentation_reports WHERE project_id = $1::text::uuid ORDER BY created_at DESC, id DESC LIMIT 1", &[&project])?
            .map(|row| json!({"id": row.get::<_, &str>(0), "policy": row.get::<_, serde_json::Value>(1),
                "results": row.get::<_, serde_json::Value>(2), "created_at": row.get::<_, &str>(3)}));
        let mut violations = Vec::new();
        if let Some(report) = &segmentation_report {
            for (rule, outcome) in report["policy"]["rules"].as_array().into_iter().flatten().zip(report["results"]["outcomes"].as_array().into_iter().flatten()) {
                if outcome["status"] == "violation" { violations.push(json!({"name": rule["name"], "count": outcome["count"], "samples": outcome["samples"]})); }
            }
        }
        let fingerprint = if inventory.is_empty() { serde_json::Value::Null } else { json!(crate::canonical::digest(&current)) };
        let fields = context!(request => views::request(&format!("/projects/{project}/network/monitor")), project_id => project, project => workspace,
            user => user, baseline => baseline, fingerprint => fingerprint, can_approve => !training && role == "administrator",
            inventory_size => inventory.len(), rows => rows, counts => counts, status => query.status, page_number => page, pages => pages,
            statuses => catalog_constant(network::MONITOR_STATUSES)?, identifiers => json!({"name": "Имя узла", "mac": "MAC-адрес", "role": "Тип устройства"}),
            source_labels => catalog_constant(views::NETWORK_SOURCES)?, device_labels => catalog_constant(views::DEVICE_LABELS)?,
            segmentation_report => segmentation_report, violations => violations);
        Ok(html(templates::render("network_monitor.html", fields), StatusCode::OK, true))
    }).await
}

#[derive(Deserialize)]
struct BaselineForm {
    csrf: String,
    fingerprint: String,
}

async fn network_baseline_form(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<BaselineForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        network::approve_baseline(&user, &project, &form.fingerprint)?;
        Ok(Redirect::to(&format!("/projects/{project}/network/monitor")).into_response())
    })
    .await
}

#[derive(Deserialize)]
struct AnalysisQuery {
    #[serde(default = "analysis_tool")]
    tool: String,
    report_id: Option<String>,
    #[serde(default)]
    q: String,
    port: Option<u16>,
    min_packets: Option<u64>,
}
fn analysis_tool() -> String {
    "nmap".into()
}

fn analysis_fields(
    user: &Session,
    project: &str,
    query: &AnalysisQuery,
    message: Option<&str>,
    source: Option<&str>,
    nmap_command: &str,
    nmap_output: Option<&str>,
) -> Result<minijinja::Value, AuthError> {
    if !matches!(query.tool.as_str(), "nmap" | "wireshark") || query.port == Some(0) {
        return Err(AuthError::InvalidInput(
            "Проверьте параметры анализа.".into(),
        ));
    }
    let sources: Vec<String> = if query.tool == "nmap" {
        vec!["nmap".into()]
    } else {
        vec![
            "wireshark".into(),
            "wireshark-ipv4".into(),
            "wireshark-ipv6".into(),
        ]
    };
    let mut db = connect_from_environment()?;
    let role = projects::access(&mut db, user, project, &reports::READERS)?;
    let workspace = views::workspace_project(&mut db, project)?;
    let training = workspace.training;
    let history: Vec<_> = db.query("SELECT id::text, source, sha256, to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
        FROM network_observations WHERE project_id = $1::text::uuid AND source = ANY($2) ORDER BY created_at DESC, id DESC LIMIT 20", &[&project, &sources])?
        .into_iter().map(|row| json!({"id": row.get::<_, &str>(0), "source": row.get::<_, &str>(1), "sha256": row.get::<_, &str>(2), "created_at": row.get::<_, &str>(3)})).collect::<Vec<_>>();
    let selected_id = query.report_id.clone().or_else(|| {
        history
            .first()
            .and_then(|row| row["id"].as_str().map(str::to_owned))
    });
    let selected = if let Some(id) = selected_id {
        let row = db.query_opt("SELECT id::text, source, sha256, to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'), summary
            FROM network_observations WHERE project_id = $1::text::uuid AND source = ANY($2) AND id = $3::text::uuid", &[&project, &sources, &id])?;
        if query.report_id.is_some() && row.is_none() {
            return Err(AuthError::NotFound(
                "Отчёт инструмента не найден в этом проекте.",
            ));
        }
        row.map(|row| json!({"id": row.get::<_, &str>(0), "source": row.get::<_, &str>(1), "sha256": row.get::<_, &str>(2),
            "created_at": row.get::<_, &str>(3), "summary": row.get::<_, serde_json::Value>(4)}))
    } else {
        None
    };
    let summary = selected
        .as_ref()
        .map(|row| row["summary"].clone())
        .unwrap_or_else(|| json!({}));
    let needle = query.q.trim().to_lowercase();
    let mut hosts = Vec::new();
    let mut edges = Vec::new();
    if query.tool == "nmap" {
        for host in summary["hosts"].as_array().into_iter().flatten() {
            let ports: Vec<_> = host["ports"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|port| {
                    query
                        .port
                        .is_none_or(|number| port["number"].as_u64() == Some(number.into()))
                })
                .cloned()
                .collect();
            if query.port.is_some() && ports.is_empty() {
                continue;
            }
            let names: Vec<_> = host["identities"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|pair| pair.get(0).and_then(serde_json::Value::as_str) == Some("name"))
                .filter_map(|pair| pair.get(1).and_then(serde_json::Value::as_str))
                .collect::<Vec<_>>();
            let services: Vec<_> = ports
                .iter()
                .filter_map(|port| port["service"].as_str())
                .collect();
            let matches = host["addresses"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .chain(names.iter().copied())
                .chain(services)
                .any(|value| value.to_lowercase().contains(&needle));
            if matches {
                hosts.push(json!({"addresses": host["addresses"], "names": names, "ports": ports}));
            }
        }
    } else {
        edges = summary["edges"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|edge| {
                edge["packets"].as_u64().unwrap_or(0) >= query.min_packets.unwrap_or(0)
                    && (edge["a"]
                        .as_str()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(&needle)
                        || edge["b"]
                            .as_str()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&needle))
            })
            .cloned()
            .collect();
        edges.sort_by(|a, b| {
            b["packets"]
                .as_u64()
                .cmp(&a["packets"].as_u64())
                .then(a["a"].as_str().cmp(&b["a"].as_str()))
                .then(a["b"].as_str().cmp(&b["b"].as_str()))
        });
    }
    let can_write = !training && matches!(role.as_str(), "administrator" | "operator");
    let capture_config = packet_capture::configuration()
        .map(|(path, interface, loopback)| json!([path.display().to_string(), interface, loopback]))
        .unwrap_or(Value::Null);
    let capture = packet_capture::status(project).unwrap_or(Value::Null);
    let can_stop_capture =
        capture["owner"].as_str() == Some(user.id.as_str()) || role == "administrator";
    Ok(
        context!(request => views::request(&format!("/projects/{project}/network/analysis")), project_id => project, project => workspace, user => user,
        can_write => can_write, tool => query.tool, sources => sources, source_labels => catalog_constant(views::NETWORK_SOURCES)?,
        history => history, selected => selected, summary => summary, q => query.q, port => query.port, min_packets => query.min_packets,
        hosts => hosts, edges => edges, message => message, source => source, report_limit => network::MAX_REPORT / 1024,
        capture_config => capture_config, capture => capture, can_stop_capture => can_stop_capture,
        nmap_examples => nmap_diagnostics::EXAMPLES, nmap_command => nmap_command, nmap_output => nmap_output),
    )
}

async fn network_analysis_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<AnalysisQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        Ok(html(
            templates::render(
                "network_analysis.html",
                analysis_fields(&user, &project, &query, None, None, "", None)?,
            ),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn network_analysis_upload(
    identity: RequestIdentity,
    Path(project): Path<String>,
    mut multipart: axum::extract::Multipart,
) -> Response {
    let mut csrf = String::new();
    let mut source = String::new();
    let mut data = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => {
                return error_response(AuthError::InvalidInput(
                    "Не удалось прочитать форму загрузки.".into(),
                ));
            }
        };
        match field.name().unwrap_or("") {
            "csrf" => csrf = field.text().await.unwrap_or_default(),
            "source" => source = field.text().await.unwrap_or_default(),
            "report" => data = field.bytes().await.ok(),
            _ => {}
        }
    }
    dispatch(move || {
        let user = identity.session(true, Some(&csrf))?;
        let tool = if source == "nmap" {
            "nmap"
        } else {
            "wireshark"
        };
        let query = AnalysisQuery {
            tool: tool.into(),
            report_id: None,
            q: String::new(),
            port: None,
            min_packets: None,
        };
        if !matches!(
            source.as_str(),
            "nmap" | "wireshark" | "wireshark-ipv4" | "wireshark-ipv6"
        ) {
            return Ok(html(
                templates::render(
                    "network_analysis.html",
                    analysis_fields(
                        &user,
                        &project,
                        &query,
                        Some("Неизвестный формат отчёта."),
                        Some(&source),
                        "",
                        None,
                    )?,
                ),
                StatusCode::UNPROCESSABLE_ENTITY,
                true,
            ));
        }
        match network::save(
            &user,
            &project,
            &source,
            data.as_deref().unwrap_or_default(),
        ) {
            Ok(id) => Ok(Redirect::to(&format!(
                "/projects/{project}/network/analysis?tool={tool}&report_id={id}"
            ))
            .into_response()),
            Err(AuthError::InvalidInput(message)) => Ok(html(
                templates::render(
                    "network_analysis.html",
                    analysis_fields(
                        &user,
                        &project,
                        &query,
                        Some(&message),
                        Some(&source),
                        "",
                        None,
                    )?,
                ),
                StatusCode::UNPROCESSABLE_ENTITY,
                true,
            )),
            Err(error) => Err(error),
        }
    })
    .await
}

#[derive(Deserialize)]
struct NmapForm {
    csrf: String,
    command: String,
}

async fn network_nmap_form(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<NmapForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        let query = AnalysisQuery {
            tool: "nmap".into(),
            report_id: None,
            q: String::new(),
            port: None,
            min_packets: None,
        };
        match nmap_diagnostics::run(&form.command) {
            Ok(output) => Ok(html(
                templates::render(
                    "network_analysis.html",
                    analysis_fields(
                        &user,
                        &project,
                        &query,
                        None,
                        None,
                        &form.command,
                        Some(&output),
                    )?,
                ),
                StatusCode::OK,
                true,
            )),
            Err(AuthError::InvalidInput(message)) => Ok(html(
                templates::render(
                    "network_analysis.html",
                    analysis_fields(
                        &user,
                        &project,
                        &query,
                        Some(&message),
                        None,
                        &form.command,
                        None,
                    )?,
                ),
                StatusCode::UNPROCESSABLE_ENTITY,
                true,
            )),
            Err(error) => Err(error),
        }
    })
    .await
}

async fn network_capture_start(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<Csrf>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        let mut db = connect_from_environment()?;
        network::require_write(&mut db, &user, &project)?;
        packet_capture::start(&project, &user.id)?;
        Ok(Redirect::to(&format!(
            "/projects/{project}/network/analysis?tool=wireshark"
        ))
        .into_response())
    })
    .await
}

async fn network_capture_stop(
    identity: RequestIdentity,
    Path((project, capture)): Path<(String, String)>,
    Form(form): Form<Csrf>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        let mut db = connect_from_environment()?;
        let role = network::require_write(&mut db, &user, &project)?;
        let (summary, digest) =
            packet_capture::finish(&project, &capture, &user.id, role == "administrator")?;
        let mut transaction = db.transaction()?;
        let id = network::store(
            &mut transaction,
            &user,
            &project,
            "wireshark",
            summary,
            &digest,
        )?;
        transaction.commit()?;
        Ok(Redirect::to(&format!(
            "/projects/{project}/network/analysis?tool=wireshark&report_id={id}"
        ))
        .into_response())
    })
    .await
}

#[derive(Deserialize)]
struct SegmentationQuery {
    report_id: Option<String>,
    #[serde(default)]
    demo: bool,
}

fn segmentation_fields(
    user: &Session,
    project: &str,
    query: &SegmentationQuery,
    message: Option<&str>,
) -> Result<minijinja::Value, AuthError> {
    let mut db = connect_from_environment()?;
    let role = projects::access(&mut db, user, project, &reports::READERS)?;
    let workspace = views::workspace_project(&mut db, project)?;
    let training = workspace.training;
    let observations = segmentation::observations(&mut db, project)?;
    let reports: Vec<_> = db.query("SELECT id::text, policy->>'name', to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
        FROM segmentation_reports WHERE project_id = $1::text::uuid ORDER BY created_at DESC, id LIMIT 20", &[&project])?
        .into_iter().map(|row| json!({"id": row.get::<_, &str>(0), "name": row.get::<_, &str>(1), "created_at": row.get::<_, &str>(2)})).collect();
    let mut selected = if let Some(id) = &query.report_id {
        let row = db
            .query_opt(
                "SELECT r.policy, r.policy_sha256, r.evaluator_version, r.results, n.sha256,
            to_char(n.created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM') FROM segmentation_reports r
            JOIN network_observations n ON (n.id, n.project_id) = (r.observation_id, r.project_id)
            WHERE r.project_id = $1::text::uuid AND r.id = $2::text::uuid",
                &[&project, &id],
            )?
            .ok_or(AuthError::NotFound("Отчёт не найден"))?;
        Some(
            json!({"policy": row.get::<_, serde_json::Value>(0), "policy_sha256": row.get::<_, &str>(1), "evaluator_version": row.get::<_, i32>(2),
            "results": row.get::<_, serde_json::Value>(3), "log_sha256": row.get::<_, &str>(4), "imported_at": row.get::<_, &str>(5)}),
        )
    } else {
        None
    };
    if query.demo && selected.is_none() {
        selected = Some(segmentation::demo()?);
    }
    Ok(
        context!(request => views::request(&format!("/projects/{project}/network/segmentation")), project_id => project, project => workspace, user => user,
        reports => reports, can_write => !training && matches!(role.as_str(), "administrator" | "operator"), observations => observations,
        selected => selected, message => message),
    )
}

async fn segmentation_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<SegmentationQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        Ok(html(
            templates::render(
                "segmentation.html",
                segmentation_fields(&user, &project, &query, None)?,
            ),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

async fn segmentation_sample(
    identity: RequestIdentity,
    Path((project, kind)): Path<(String, String)>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        let mut db = connect_from_environment()?;
        projects::access(&mut db, &user, &project, &reports::READERS)?;
        match kind.as_str() {
            "policy" => {
                let mut response = download(
                    serde_json::to_vec_pretty(&segmentation::example_policy())
                        .map_err(|_| AuthError::Unavailable)?,
                    "application/json",
                    "segmentation-example.json",
                );
                response.headers_mut().remove(header::CONTENT_DISPOSITION);
                if let Ok(value) =
                    HeaderValue::from_str("attachment; filename=\"segmentation-example.json\"")
                {
                    response
                        .headers_mut()
                        .insert(header::CONTENT_DISPOSITION, value);
                }
                Ok(response)
            }
            "log" => Ok(download(
                segmentation::EXAMPLE_LOG.to_vec(),
                "application/x-ndjson",
                "conn-example.log",
            )),
            _ => Err(AuthError::NotFound("Пример не найден")),
        }
    })
    .await
}

async fn segmentation_form(
    identity: RequestIdentity,
    Path(project): Path<String>,
    mut multipart: axum::extract::Multipart,
) -> Response {
    let mut csrf = String::new();
    let mut observation = String::new();
    let mut data = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => {
                return error_response(AuthError::InvalidInput(
                    "Не удалось прочитать форму загрузки.".into(),
                ));
            }
        };
        match field.name().unwrap_or("") {
            "csrf" => csrf = field.text().await.unwrap_or_default(),
            "observation_id" => observation = field.text().await.unwrap_or_default(),
            "report" => data = field.bytes().await.ok(),
            _ => {}
        }
    }
    dispatch(move || {
        let user = identity.session(true, Some(&csrf))?;
        match segmentation::assess(
            &user,
            &project,
            &observation,
            data.as_deref().unwrap_or_default(),
        ) {
            Ok(id) => Ok(Redirect::to(&format!(
                "/projects/{project}/network/segmentation?report_id={id}"
            ))
            .into_response()),
            Err(AuthError::InvalidInput(message)) => {
                let query = SegmentationQuery {
                    report_id: None,
                    demo: false,
                };
                Ok(html(
                    templates::render(
                        "segmentation.html",
                        segmentation_fields(&user, &project, &query, Some(&message))?,
                    ),
                    StatusCode::UNPROCESSABLE_ENTITY,
                    true,
                ))
            }
            Err(error) => Err(error),
        }
    })
    .await
}

#[derive(Deserialize)]
struct CoverageQuery {
    scope: Option<String>,
    #[serde(default)]
    status: String,
    saved: Option<String>,
    page: Option<usize>,
}

fn coverage_fields(
    user: &Session,
    project: &str,
    query: &CoverageQuery,
    error: Option<&str>,
    open_panel: &str,
) -> Result<minijinja::Value, AuthError> {
    if !matches!(
        query.status.as_str(),
        "" | "denied"
            | "error"
            | "partial"
            | "unsigned"
            | "undated"
            | "stale"
            | "ready"
            | "configured"
            | "seen"
            | "listed"
            | "checked"
    ) {
        return Err(AuthError::InvalidInput(
            "Неизвестный статус покрытия.".into(),
        ));
    }
    let mut db = connect_from_environment()?;
    let role = projects::access(&mut db, user, project, &reports::READERS)?;
    let workspace = views::workspace_project(&mut db, project)?;
    let training = workspace.training;
    let settings = coverage::settings(&mut db, project)?;
    let mut effective = settings.clone();
    if let Some(scope) = &query.scope {
        effective["scope"] = json!(scope.trim());
    }
    let mut message = query
        .saved
        .as_deref()
        .and_then(|saved| match saved {
            "settings" => Some("Настройки проекта сохранены."),
            "inventory" => Some("Инвентарь обработан."),
            "removed" => Some("Источник удалён из инвентаря."),
            _ => None,
        })
        .map(str::to_owned);
    let mut open_panel = open_panel.to_owned();
    if let Err(AuthError::InvalidInput(reason)) =
        coverage::range_bounds(effective["scope"].as_str().unwrap_or(""))
    {
        if !effective["scope"].as_str().unwrap_or("").is_empty() {
            message = Some(reason);
            open_panel = "filters".into();
            effective["scope"] = settings["scope"].clone();
        }
    }
    let mut result = coverage::evaluate(&mut db, project, &effective)?;
    let bounds = match effective["scope"].as_str().unwrap_or("") {
        "" => None,
        scope => Some(coverage::range_bounds(scope)?),
    };
    let known = result.rows.len();
    if !query.status.is_empty() {
        result
            .rows
            .retain(|row| row["status"].as_str() == Some(query.status.as_str()));
    }
    let page = query.page.unwrap_or(1).max(1);
    let pages = result.rows.len().div_ceil(50).max(1);
    if page > pages {
        return Err(AuthError::NotFound("Страница покрытия не найдена."));
    }
    result.rows = result
        .rows
        .into_iter()
        .skip((page - 1) * 50)
        .take(50)
        .collect();
    let scope_input = query
        .scope
        .clone()
        .unwrap_or_else(|| settings["scope"].as_str().unwrap_or("").to_owned());
    let mut paging = String::new();
    if let Some(scope) = &query.scope {
        paging.push_str("scope=");
        paging.push_str(
            &scope
                .replace('%', "%25")
                .replace(' ', "%20")
                .replace('/', "%2F"),
        );
    }
    if !query.status.is_empty() {
        if !paging.is_empty() {
            paging.push('&');
        }
        paging.push_str("status=");
        paging.push_str(&query.status);
    }
    let read_query = if effective["scope"].as_str().unwrap_or("").is_empty() {
        String::new()
    } else {
        format!(
            "scope={}",
            effective["scope"]
                .as_str()
                .unwrap_or("")
                .replace('/', "%2F")
        )
    };
    let form_error = error.is_some() || open_panel == "filters";
    if let Some(error) = error {
        message = Some(error.to_owned());
    }
    Ok(
        context!(request => views::request(&format!("/projects/{project}/network/coverage")), project_id => project, project => workspace, user => user,
        settings => settings, effective => effective, scope_input => scope_input, bounds => bounds, range_size => result.range_size,
        known => known, rows => result.rows, counts => result.counts, statuses => catalog_constant(coverage::STATUSES)?, status => query.status,
        pages => pages, page_number => page, paging => paging, read_query => read_query,
        can_configure => !training && role == "administrator", can_import => !training && matches!(role.as_str(), "administrator" | "operator"),
        feeds => result.feeds, kinds => catalog_constant(coverage::KINDS)?, warnings => result.warnings, message => message,
        form_error => form_error, open_panel => open_panel, source_labels => catalog_constant(views::NETWORK_SOURCES)?),
    )
}

async fn network_coverage_page(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Query(query): Query<CoverageQuery>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        Ok(html(
            templates::render(
                "network_coverage.html",
                coverage_fields(&user, &project, &query, None, "")?,
            ),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

#[derive(Deserialize)]
struct CoverageSettingsForm {
    csrf: String,
    observation_hours: i32,
    inventory_hours: i32,
    audit_hours: i32,
    #[serde(default)]
    scope: String,
    signed_only: Option<String>,
}

async fn network_coverage_settings_form(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<CoverageSettingsForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        coverage::save_settings(
            &user,
            &project,
            form.scope.trim(),
            form.observation_hours,
            form.inventory_hours,
            form.audit_hours,
            form.signed_only.is_some(),
        )?;
        Ok(Redirect::to(&format!(
            "/projects/{project}/network/coverage?saved=settings#settings"
        ))
        .into_response())
    })
    .await
}

async fn network_coverage_inventory_form(
    identity: RequestIdentity,
    Path(project): Path<String>,
    mut multipart: axum::extract::Multipart,
) -> Response {
    let mut csrf = String::new();
    let mut kind = String::new();
    let mut name = String::new();
    let mut data = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => {
                return error_response(AuthError::InvalidInput(
                    "Не удалось прочитать форму загрузки.".into(),
                ));
            }
        };
        match field.name().unwrap_or("") {
            "csrf" => csrf = field.text().await.unwrap_or_default(),
            "kind" => kind = field.text().await.unwrap_or_default(),
            "name" => name = field.text().await.unwrap_or_default(),
            "inventory" => data = field.bytes().await.ok(),
            _ => {}
        }
    }
    dispatch(move || {
        let user = identity.session(true, Some(&csrf))?;
        let label = name.split_whitespace().collect::<Vec<_>>().join(" ");
        match coverage::save_inventory(
            &user,
            &project,
            &kind,
            &label,
            data.as_deref().unwrap_or_default(),
        ) {
            Ok(_) => Ok(Redirect::to(&format!(
                "/projects/{project}/network/coverage?saved=inventory#inventory"
            ))
            .into_response()),
            Err(AuthError::InvalidInput(message)) => {
                let query = CoverageQuery {
                    scope: None,
                    status: String::new(),
                    saved: None,
                    page: None,
                };
                Ok(html(
                    templates::render(
                        "network_coverage.html",
                        coverage_fields(&user, &project, &query, Some(&message), "inventory")?,
                    ),
                    StatusCode::UNPROCESSABLE_ENTITY,
                    true,
                ))
            }
            Err(error) => Err(error),
        }
    })
    .await
}

async fn network_coverage_remove_form(
    identity: RequestIdentity,
    Path((project, feed)): Path<(String, String)>,
    Form(form): Form<Csrf>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        coverage::remove_feed(&user, &project, &feed)?;
        Ok(Redirect::to(&format!(
            "/projects/{project}/network/coverage?saved=removed#inventory"
        ))
        .into_response())
    })
    .await
}

fn endpoint_agents_fields(
    user: &Session,
    project: &str,
    error: Option<&str>,
) -> Result<minijinja::Value, AuthError> {
    let mut db = connect_from_environment()?;
    projects::access(&mut db, user, project, &["administrator"])?;
    let row = db
        .query_opt(
            "SELECT name, training FROM projects WHERE id = $1::text::uuid",
            &[&project],
        )?
        .ok_or(AuthError::NotFound("Проект не найден"))?;
    let agents = endpoint_agents::list(&mut db, project)?;
    Ok(
        context!(request => views::request(&format!("/projects/{project}/network/endpoint-agents")),
        project => json!({"id": project, "name": row.get::<_, &str>(0), "training": row.get::<_, bool>(1)}),
        user => user, agents => agents, error => error),
    )
}

async fn endpoint_agents_page(identity: RequestIdentity, Path(project): Path<String>) -> Response {
    dispatch(move || {
        let user = identity.session(true, None)?;
        Ok(html(
            templates::render(
                "endpoint_agents.html",
                endpoint_agents_fields(&user, &project, None)?,
            ),
            StatusCode::OK,
            true,
        ))
    })
    .await
}

#[derive(Deserialize)]
struct EndpointAgentForm {
    csrf: String,
    asset: String,
    hostname: String,
    #[serde(default = "windows_agent")]
    platform: String,
}
fn windows_agent() -> String {
    "windows".into()
}

async fn package_endpoint_agent(
    identity: RequestIdentity,
    Path(project): Path<String>,
    Form(form): Form<EndpointAgentForm>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        if !identity.local_setup {
            return Err(AuthError::Forbidden(
                "Для получения комплекта агента откройте AuditLedger через HTTPS.",
            ));
        }
        let package = (|| {
            let mut db = connect_from_environment()?;
            let mut transaction = db.transaction()?;
            projects::access(&mut transaction, &user, &project, &["administrator"])?;
            let training: bool = transaction
                .query_one(
                    "SELECT training FROM projects WHERE id = $1::text::uuid",
                    &[&project],
                )?
                .get(0);
            if training {
                return Err(AuthError::InvalidInput("Выберите рабочий проект.".into()));
            }
            let hostname = form.hostname.trim().trim_end_matches('.').to_owned();
            let (id, credential) = endpoint_agents::enroll(
                &mut transaction,
                &project,
                &form.asset,
                &hostname,
                &form.platform,
            )?;
            let package = endpoint_agents::bundle(&id, &credential, &hostname, &form.platform)?;
            transaction.commit()?;
            Ok(package)
        })();
        match package {
            Ok(package) => {
                let filename = format!(
                    "AuditLedger-Agent-{}.zip",
                    if form.platform == "linux" {
                        "Linux"
                    } else {
                        "Windows"
                    }
                );
                Ok(download(package, "application/zip", &filename))
            }
            Err(AuthError::InvalidInput(message)) => Ok(html(
                templates::render(
                    "endpoint_agents.html",
                    endpoint_agents_fields(&user, &project, Some(&message))?,
                ),
                StatusCode::UNPROCESSABLE_ENTITY,
                true,
            )),
            Err(error) => Err(error),
        }
    })
    .await
}

async fn disable_endpoint_agent(
    identity: RequestIdentity,
    Path((project, agent)): Path<(String, String)>,
    Form(form): Form<Csrf>,
) -> Response {
    dispatch(move || {
        let user = identity.session(true, Some(&form.csrf))?;
        let mut db = connect_from_environment()?;
        let mut transaction = db.transaction()?;
        projects::access(&mut transaction, &user, &project, &["administrator"])?;
        endpoint_agents::disable(&mut transaction, &project, &agent)?;
        transaction.commit()?;
        Ok(Redirect::to(&format!("/projects/{project}/network/endpoint-agents")).into_response())
    })
    .await
}

fn export_download(
    body: Vec<u8>,
    media_type: &'static str,
    name: &str,
) -> Result<Response, AuthError> {
    let exported = crate::protected_files::prepare_export(body, media_type, name, false)?;
    Ok(download(exported.data, exported.media_type, &exported.name))
}

fn report_download(
    body: Vec<u8>,
    media_type: &'static str,
    name: &str,
    encrypted: bool,
    secure: bool,
    local: bool,
) -> Result<Response, AuthError> {
    let exported =
        crate::protected_files::download(body, media_type, name, encrypted, secure, local)?;
    Ok(download(exported.data, exported.media_type, &exported.name))
}

fn download(body: Vec<u8>, media_type: &'static str, name: &str) -> Response {
    let mut response = ([(header::CONTENT_TYPE, media_type)], body).into_response();
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

struct AgentRequest {
    id: String,
    credential_sha256: String,
    file_walk: bool,
}

impl<S: Send + Sync> FromRequestParts<S> for AgentRequest {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let secure_proxy = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .is_some_and(|peer| peer.0.ip().is_loopback());
        let protocols = parts.headers.get_all("x-forwarded-proto");
        let mut protocol_values = protocols.iter();
        let native_tls = parts
            .extensions
            .get::<ConnectInfo<crate::agent_tls::AgentConnection>>()
            .is_some();
        let https = native_tls
            || secure_proxy
                && protocol_values
                    .next()
                    .is_some_and(|value| value.as_bytes() == b"https")
                && protocol_values.next().is_none();
        if !https {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"detail": "Для агента требуется HTTPS."})),
            )
                .into_response());
        }
        let values = parts.headers.get_all(header::AUTHORIZATION);
        let mut values = values.iter();
        let authorization = values
            .next()
            .and_then(|value| value.to_str().ok())
            .filter(|_| values.next().is_none())
            .unwrap_or("");
        let (id, credential_sha256) =
            endpoint_agents::credentials(authorization).map_err(|()| {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"detail": "Учётные данные агента требуются."})),
                )
                    .into_response()
            })?;
        let file_walk = parts
            .headers
            .get("X-AuditLedger-File-Walk")
            .is_some_and(|value| value.as_bytes() == b"1");
        Ok(Self {
            id,
            credential_sha256,
            file_walk,
        })
    }
}

async fn endpoint_agent_poll(agent: AgentRequest) -> Response {
    dispatch(move || {
        Ok(Json(endpoint_agents::poll(
            &agent.id,
            &agent.credential_sha256,
            agent.file_walk,
        )?)
        .into_response())
    })
    .await
}

async fn endpoint_agent_result(
    agent: AgentRequest,
    Path(request): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    dispatch(move || {
        Ok(Json(endpoint_agents::accept(
            &agent.id,
            &agent.credential_sha256,
            &request,
            &body,
        )?)
        .into_response())
    })
    .await
}

struct WorkerAuthorization;

impl<S: Send + Sync> FromRequestParts<S> for WorkerAuthorization {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let local = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .is_some_and(|peer| matches!(peer.0.ip().to_string().as_str(), "127.0.0.1" | "::1"));
        if !local {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"detail": "API исполнителя доступен на loopback"})),
            )
                .into_response());
        }
        let configured = std::env::var("AUDIT_WORKER_TOKEN").unwrap_or_default();
        if configured.len() < 32 {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"detail": "Ключ исполнителя не настроен"})),
            )
                .into_response());
        }
        let expected = Zeroizing::new(format!("Bearer {configured}"));
        let both = parts.headers.get_all(header::AUTHORIZATION);
        let mut values = both.iter();
        let valid = values
            .next()
            .is_some_and(|value| bool::from(value.as_bytes().ct_eq(expected.as_bytes())))
            && values.next().is_none();
        if !valid {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "Неверный ключ исполнителя"})),
            )
                .into_response());
        }
        Ok(Self)
    }
}

async fn worker_lease(_: WorkerAuthorization, Json(call): Json<execution::WorkerCall>) -> Response {
    dispatch(move || Ok(Json(execution::lease(call)?).into_response())).await
}

async fn worker_heartbeat(
    _: WorkerAuthorization,
    Path(run): Path<String>,
    Json(call): Json<execution::LeaseCall>,
) -> Response {
    dispatch(move || Ok(Json(execution::heartbeat(&run, call)?).into_response())).await
}

async fn worker_complete(
    _: WorkerAuthorization,
    Path(run): Path<String>,
    Json(call): Json<execution::Completion>,
) -> Response {
    dispatch(move || Ok(Json(execution::complete(&run, call)?).into_response())).await
}

fn signed_out() -> Response {
    let mut response = Redirect::to("/").into_response();
    set_cookie(&mut response, "", 0);
    response
}

fn set_cookie(response: &mut Response, token: &str, max_age: i32) {
    let cookie = format!("{SESSION}={token}; HttpOnly; Max-Age={max_age}; Path=/; SameSite=Strict");
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("URL-safe session cookie"),
    );
}

async fn dispatch(run: impl FnOnce() -> Result<Response, AuthError> + Send + 'static) -> Response {
    // Перегрузка ждёт auth-slot без PostgreSQL-подключения; реальные ошибки обработчика сохраняются.
    let Ok(permit) = AUTH_WORK.acquire().await else {
        return error_response(AuthError::Unavailable);
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        run()
    })
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => error_response(error),
        Err(_) => error_response(AuthError::Unavailable),
    }
}

fn error_response(error: AuthError) -> Response {
    let (code, message) = error_details(&error);
    error_headers(
        (code, Json(json!({"detail": message}))).into_response(),
        &error,
    )
}

fn error_headers(mut response: Response, error: &AuthError) -> Response {
    if *error == AuthError::Limited {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("300"));
    }
    response
}

pub(crate) fn error_details(error: &AuthError) -> (StatusCode, std::borrow::Cow<'_, str>) {
    let (code, message) = match error {
        AuthError::Invalid => (StatusCode::UNAUTHORIZED, "Войдите в систему"),
        AuthError::InvalidCurrentPassword => (StatusCode::UNAUTHORIZED, "Текущий пароль неверен."),
        AuthError::Limited => (
            StatusCode::TOO_MANY_REQUESTS,
            "Повторите вход через несколько минут",
        ),
        AuthError::QueueFull => (
            StatusCode::TOO_MANY_REQUESTS,
            "Очередь для этого актива заполнена",
        ),
        AuthError::Forbidden(message) => (StatusCode::FORBIDDEN, *message),
        AuthError::Conflict(message) => (StatusCode::CONFLICT, *message),
        AuthError::ConflictOwned(message) => (StatusCode::CONFLICT, message.as_str()),
        AuthError::InvalidInput(message) => (StatusCode::UNPROCESSABLE_ENTITY, message.as_str()),
        AuthError::NotFound(message) => (StatusCode::NOT_FOUND, *message),
        AuthError::FactorStorage => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Хранилище второго фактора недоступно.",
        ),
        AuthError::ExportUnavailable(message) => (StatusCode::SERVICE_UNAVAILABLE, *message),
        AuthError::CatalogReadTimeout | AuthError::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Сервер временно недоступен.",
        ),
    };
    (code, message.into())
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        extract::ConnectInfo,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    #[tokio::test]
    async fn snapshot_folder_route_requires_auth_and_rejects_writes() {
        let app = super::routes();
        let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49160)));
        let path = "/projects/11111111-1111-1111-1111-111111111111/network/snapshot-folder";
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .extension(address)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .extension(address)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn session_bursts_wait_for_auth_slots_without_503_or_transaction_leaks() {
        use std::{
            sync::{Arc, Barrier},
            thread,
            time::{Duration, Instant},
        };

        use axum::http::header;

        crate::db::migrate(false).unwrap();
        let mut database = crate::db::connect_from_environment().unwrap();
        database
            .execute(
                "INSERT INTO users(username, password_hash) VALUES ('qa_session_burst', 'test_fixture')
                 ON CONFLICT (username) DO UPDATE SET disabled_at = NULL, must_change_password = false",
                &[],
            )
            .unwrap();
        let account: String = database
            .query_one(
                "SELECT id::text FROM users WHERE username = 'qa_session_burst'",
                &[],
            )
            .unwrap()
            .get(0);
        let token = "R".repeat(43);
        let csrf = "S".repeat(43);
        database
            .execute(
                "DELETE FROM sessions WHERE token_hash = $1",
                &[&crate::auth::token_hash(&token)],
            )
            .unwrap();
        database
            .execute(
                "INSERT INTO sessions(token_hash, user_id, csrf, expires_at, mfa_state)
                 VALUES ($1, $2::text::uuid, $3, now() + interval '1 hour', 'verified')",
                &[&crate::auth::token_hash(&token), &account, &csrf],
            )
            .unwrap();

        // All clients share a running scheduler as in the server. Starting
        // six multi-thread runtimes after the barrier measured thread setup
        // instead of backpressure on the four PostgreSQL slots.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        for (method, path) in [
            ("GET", "/"),
            ("GET", "/account"),
            ("POST", "/session/activity"),
        ] {
            let mut blocker = crate::db::connect_from_environment().unwrap();
            let mut transaction = blocker.transaction().unwrap();
            transaction
                .query_one(
                    "SELECT minutes FROM session_idle_policy WHERE singleton FOR UPDATE",
                    &[],
                )
                .unwrap();

            // Четыре потока ждут PostgreSQL, ещё два запроса обязаны ждать auth-slot в async-очереди.
            let barrier = Arc::new(Barrier::new(7));
            let mut requests = Vec::new();
            for _ in 0..6 {
                let app = super::routes();
                let barrier = Arc::clone(&barrier);
                let token = token.clone();
                let csrf = csrf.clone();
                let method = method.to_owned();
                let path = path.to_owned();
                let scheduler = runtime.handle().clone();
                requests.push(thread::spawn(move || {
                    let body = if method == "POST" {
                        format!("csrf={csrf}")
                    } else {
                        String::new()
                    };
                    barrier.wait();
                    let response = scheduler
                        .block_on(
                            app.oneshot(
                                Request::builder()
                                    .method(method.as_str())
                                    .uri(path.clone())
                                    .header(header::HOST, "localhost")
                                    .header(header::COOKIE, format!("audit_session={token}"))
                                    .header("x-csrf-token", &csrf)
                                    .header(
                                        header::CONTENT_TYPE,
                                        "application/x-www-form-urlencoded",
                                    )
                                    .extension(ConnectInfo(std::net::SocketAddr::from((
                                        [127, 0, 0, 1],
                                        49162,
                                    ))))
                                    .body(Body::from(body))
                                    .unwrap(),
                            ),
                        )
                        .unwrap();
                    eprintln!("session burst {method} {path}: {}", response.status());
                    response.status()
                }));
            }
            barrier.wait();

            let deadline = Instant::now() + Duration::from_secs(5);
            let waiting = loop {
                let count = database
                    .query_one(
                        "SELECT count(*) FROM pg_stat_activity
                         WHERE pid <> pg_backend_pid() AND datname = current_database()
                           AND wait_event_type = 'Lock'",
                        &[],
                    )
                    .unwrap()
                    .get::<_, i64>(0);
                if count >= 4 {
                    break count;
                }
                if Instant::now() >= deadline {
                    let activity = database
                        .query(
                            "SELECT state, wait_event_type, left(query, 180) FROM pg_stat_activity
                             WHERE pid <> pg_backend_pid() AND datname = current_database()",
                            &[],
                        )
                        .unwrap();
                    for row in activity {
                        eprintln!(
                            "PostgreSQL activity: state={:?} wait={:?} query={:?}",
                            row.get::<_, Option<String>>(0),
                            row.get::<_, Option<String>>(1),
                            row.get::<_, String>(2)
                        );
                    }
                    break count;
                }
                thread::sleep(Duration::from_millis(10));
            };
            let available = super::AUTH_WORK.available_permits();
            // Always release the lock and join all six clients, even on a timeout.
            transaction.rollback().unwrap();

            let mut statuses = Vec::new();
            for request in requests {
                statuses.push(request.join().unwrap());
            }
            assert_eq!(waiting, 4, "PostgreSQL concurrency for {method} {path}");
            assert_eq!(available, 0, "all four auth slots should be occupied");
            assert_eq!(super::AUTH_WORK.available_permits(), 4, "auth slot leak");
            assert_eq!(
                statuses,
                vec![StatusCode::OK; 6],
                "unexpected statuses for {method} {path}"
            );
            let leaked = database
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity
                     WHERE pid <> pg_backend_pid() AND datname = current_database()
                       AND state = 'idle in transaction'",
                    &[],
                )
                .unwrap()
                .get::<_, i64>(0);
            assert_eq!(leaked, 0, "request transaction leak after {method} {path}");
        }
    }

    #[test]
    fn managed_inventory_html_download_returns_ok() {
        let response = super::managed_inventory_download_response(
            crate::managed_audit_report::rich_snapshot(),
            "html",
            "snapshot-1",
            false,
            false,
            true,
        )
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[axum::http::header::CONTENT_TYPE],
            "text/html"
        );
    }

    #[test]
    fn inventory_download_accepts_pdf_and_preserves_attachment_type() {
        let _guard = crate::test_env::ENVIRONMENT.lock().unwrap();
        let mut restore = crate::test_env::EnvRestore::new();
        restore.set(crate::protected_files::EXPORT_REQUIRED, "0");
        let uri = "/download?format=pdf&encrypted=true".parse().unwrap();
        let query = axum::extract::Query::<super::ManagedInventoryDownloadQuery>::try_from_uri(&uri)
            .unwrap();
        assert!(query.0.encrypted);
        assert_eq!(query.0.output_format, "pdf");
        let response = super::managed_inventory_download_response(
            crate::managed_audit_report::rich_snapshot(),
            "pdf",
            "snapshot-1",
            false,
            false,
            true,
        )
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[axum::http::header::CONTENT_TYPE],
            "application/pdf"
        );
        assert_eq!(
            response.headers()[axum::http::header::CONTENT_DISPOSITION],
            r#"attachment; filename="inventory-snapshot-1.pdf""#
        );
        assert!(matches!(
            super::managed_inventory_download_response(
                serde_json::json!({}), "zip", "snapshot-1", false, false, true
            ),
            Err(crate::auth::AuthError::InvalidInput(_))
        ));
    }

    #[test]
    fn encrypted_node_report_button_submits_a_deserializable_boolean() {
        let _guard = crate::test_env::ENVIRONMENT.lock().unwrap();
        let mut restore = crate::test_env::EnvRestore::new();
        restore.set(crate::protected_files::EXPORT_SETTING, "qa-recipients.txt");
        restore.set(crate::protected_files::EXPORT_REQUIRED, "0");
        let selected = serde_json::json!({"id":"r1", "asset":"192.0.2.10", "platform":"windows", "source_name":"QA",
            "source_key":"upload", "input_sha256":"a", "created_at":"2026-12-13T00:00:00+00:00", "collector_evidence":null,
            "report":{"os":"Windows 11", "results":[], "policy_results":[], "counts":{}, "total":0}});
        let rendered = crate::templates::render(
            "node_reports.html",
            minijinja::context!(request => serde_json::json!({"url":{"path":"/projects/p/network/node-reports"}}),
                project => serde_json::Value::from(()), project_id => "p", user => false, asset => "", scope => "", can_write => false,
                sources => Vec::<serde_json::Value>::new(), source_warnings => Vec::<String>::new(), reports => Vec::<serde_json::Value>::new(),
                managed_reports => Vec::<serde_json::Value>::new(), rows => Vec::<serde_json::Value>::new(), pages => 0, page_number => 1,
                selected => selected, baselines => Vec::<serde_json::Value>::new(), message => "", batch => Vec::<serde_json::Value>::new(),
                coverage_preview => serde_json::Value::from(()), targeted_groups => Vec::<serde_json::Value>::new(),
                result_labels => serde_json::json!({}), evaluation_reasons => serde_json::json!({})),
        )
        .unwrap();
        let form = &rendered[rendered
            .find("<form class=\"actions report-export\"")
            .unwrap()..];
        let form = &form[..form.find("</form>").unwrap() + "</form>".len()];
        let mut reader = quick_xml::Reader::from_str(form);
        let mut encrypted_value = None;
        loop {
            match reader.read_event().unwrap() {
                quick_xml::events::Event::Start(tag) if tag.name().as_ref() == b"button" => {
                    let mut encrypted = false;
                    let mut value = None;
                    for attribute in tag.attributes().map(Result::unwrap) {
                        match attribute.key.as_ref() {
                            b"name" => {
                                encrypted = attribute.value.as_ref() == b"encrypted";
                            }
                            b"value" => {
                                value =
                                    Some(String::from_utf8_lossy(&attribute.value).into_owned());
                            }
                            _ => {}
                        }
                    }
                    if encrypted {
                        encrypted_value = value;
                    }
                }
                quick_xml::events::Event::Eof => break,
                _ => {}
            }
        }
        let submitted = format!(
            "format=pdf&encrypted={}",
            encrypted_value.expect("rendered encrypted download button value")
        );
        let legacy = "/export?format=pdf&encrypted=1".parse().unwrap();
        assert!(
            axum::extract::Query::<super::NodeReportExportQuery>::try_from_uri(&legacy).is_err()
        );
        let uri = format!("/export?{submitted}").parse().unwrap();
        let query = axum::extract::Query::<super::NodeReportExportQuery>::try_from_uri(&uri)
            .unwrap_or_else(|error| panic!("rendered submission {submitted:?} failed: {error}"));
        assert!(query.0.encrypted);
        assert_eq!(query.0.output_format, "pdf");
    }

    #[tokio::test]
    async fn encrypted_task_report_button_submits_true_to_http_export_handler() {
        let _guard = crate::test_env::ENVIRONMENT.lock().unwrap();
        let mut restore = crate::test_env::EnvRestore::new();
        restore.set(crate::protected_files::EXPORT_SETTING, "qa-recipients.txt");
        restore.set(crate::protected_files::EXPORT_REQUIRED, "0");
        let rendered = crate::templates::render(
            "tasks.html",
            minijinja::context!(
                request => serde_json::json!({"url":{"path":"/projects/p/tasks"}}),
                user => false,
                project => serde_json::json!({"id":"p", "name":"QA", "training":false,
                    "subnet_presets":Vec::<String>::new(), "inventory_groups":Vec::<serde_json::Value>::new()}),
                can_manage => false,
                tasks => Vec::<serde_json::Value>::new(),
                runs => Vec::<serde_json::Value>::new(),
                selected => serde_json::json!({"id":"op", "task_id":"task", "payload":{},
                    "result":{"counts":{}}, "status":"completed", "error":serde_json::Value::Null}),
                modes => serde_json::json!({}),
                operation_labels => serde_json::json!({"completed":"Завершено"}),
                coverage_status => serde_json::json!({}),
                form_error => serde_json::Value::Null,
                draft => serde_json::json!({}),
                edit => Option::<String>::None,
                profiles => Vec::<serde_json::Value>::new(),
                task_deleted => false,
                task_action_error => serde_json::Value::Null,
                task_saved => false,
                can_export_package => false,
                siem_templates => Vec::<serde_json::Value>::new(),
                inventory_groups => serde_json::json!({}),
                inventory_options => serde_json::json!({}),
                inventory_error => serde_json::Value::Null,
                audit_accounts => serde_json::json!({}),
                account_deleted => false,
                group_error => serde_json::Value::Null,
                group_draft => serde_json::Value::Null,
                group_saved => false,
                subnet_draft => serde_json::Value::Null,
                subnet_error => serde_json::Value::Null,
                group_deleted => false,
                open_groups => false,
                web_winrm => false,
                rpc_registries => serde_json::json!({}),
                rpc_member_groups => serde_json::json!({}),
                inventory_labels => serde_json::json!({}),
                inventory_service_labels => serde_json::json!({}),
                agent_states => serde_json::json!({}),
                pdf_html_templates => serde_json::json!([{"id":"custom", "name":"Custom"}]),
            ),
        )
        .unwrap();
        let form = &rendered[rendered
            .find("<form class=\"exchange-inline\"")
            .unwrap_or_else(|| panic!("task report form not rendered: {rendered}"))..];
        let form = &form[..form.find("</form>").unwrap() + "</form>".len()];
        let mut reader = quick_xml::Reader::from_str(form);
        let mut encrypted_value = None;
        loop {
            match reader.read_event().unwrap() {
                quick_xml::events::Event::Start(tag) if tag.name().as_ref() == b"button" => {
                    let mut encrypted = false;
                    let mut value = None;
                    for attribute in tag.attributes().map(Result::unwrap) {
                        match attribute.key.as_ref() {
                            b"name" => encrypted = attribute.value.as_ref() == b"encrypted",
                            b"value" => {
                                value =
                                    Some(String::from_utf8_lossy(&attribute.value).into_owned());
                            }
                            _ => {}
                        }
                    }
                    if encrypted {
                        encrypted_value = value;
                    }
                }
                quick_xml::events::Event::Eof => break,
                _ => {}
            }
        }
        assert_eq!(encrypted_value.as_deref(), Some("true"));
        let submitted = format!(
            "/projects/p/tasks/reports/op?template=standard&format=pdf&encrypted={}",
            encrypted_value.unwrap()
        );
        let app = super::routes();
        let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49161)));
        let legacy = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/projects/p/tasks/reports/op?template=standard&format=pdf&encrypted=1")
                    .extension(address)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(legacy.status(), StatusCode::BAD_REQUEST);
        let response = app
            .oneshot(
                Request::builder()
                    .uri(submitted)
                    .extension(address)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
