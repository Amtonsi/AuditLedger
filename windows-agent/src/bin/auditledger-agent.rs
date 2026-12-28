use auditledger_windows_agent::config::{parse_endpoint, Profile};
use auditledger_windows_agent::https::ClientErrorKind;
use auditledger_windows_agent::production::run_native;
use serde::Serialize;

#[derive(Serialize)]
struct CertificateError {
    kind: &'static str,
}

#[derive(Serialize)]
struct Output {
    success: bool,
    selected_port: Option<u16>,
    pending_request: bool,
    passes: usize,
    certificate_error: Option<CertificateError>,
}

impl Output {
    fn success(selected_port: u16, pending_request: bool, passes: usize) -> Self {
        Self {
            success: true,
            selected_port: Some(selected_port),
            pending_request,
            passes,
            certificate_error: None,
        }
    }

    fn failure(kind: &'static str, selected_port: Option<u16>) -> Self {
        Self {
            success: false,
            selected_port,
            pending_request: false,
            passes: 0,
            certificate_error: Some(CertificateError { kind }),
        }
    }
}

fn run(arguments: Vec<String>) -> Output {
    let service_mode = arguments.first().map(String::as_str) == Some("service");
    if arguments.len() != 3
        || (!service_mode && arguments[0] != "poll-once")
        || arguments[1] != "--profile"
    {
        return Output::failure("arguments", None);
    }
    let profile_json = match std::fs::read_to_string(&arguments[2]) {
        Ok(value) => value,
        Err(_) => return Output::failure("profile", None),
    };
    let profile: Profile = match serde_json::from_str(&profile_json) {
        Ok(value) => value,
        Err(_) => return Output::failure("profile", None),
    };
    let server = match profile.server.as_deref() {
        Some(value) => value,
        None => return Output::failure("configuration", None),
    };
    let (primary, fallback) = match parse_endpoint(server, profile.fallback_port) {
        Ok(value) => value,
        Err(_) => return Output::failure("configuration", None),
    };
    let outcome = if service_mode {
        auditledger_windows_agent::service::run(&profile, &primary, fallback.clone())
            .map(|()| auditledger_windows_agent::production::WalkRun {
                passes: 0,
                selected_port: primary.port,
                pending_request: false,
            })
            .map_err(|_| auditledger_windows_agent::https::ClientError {
                kind: ClientErrorKind::Response,
                selected_port: Some(primary.port),
                http_status: None,
            })
    } else {
        run_native(&profile, &primary, fallback.clone(), true)
    };
    match outcome {
        Ok(outcome) => Output::success(
            outcome.selected_port,
            outcome.pending_request,
            outcome.passes,
        ),
        Err(error) => {
            let kind = match error.kind {
                ClientErrorKind::Request => "request",
                ClientErrorKind::Certificate | ClientErrorKind::Tls => "certificate",
                ClientErrorKind::Connect => "connect",
                ClientErrorKind::Http => "http",
                ClientErrorKind::Response => "response",
            };
            Output::failure(kind, error.selected_port)
        }
    }
}

fn inventory_once(arguments: &[String]) -> Result<(), String> {
    let deep_local_inventory = arguments.len() == 4 && arguments[3] == "--deep-local-inventory";
    if (arguments.len() != 3 && !deep_local_inventory) || arguments[1] != "--output" {
        return Err("invalid inventory-once arguments".to_string());
    }
    let inventory =
        auditledger_windows_agent::inventory::basic::collect_once(deep_local_inventory)?;
    let json = serde_json::to_vec_pretty(&inventory)
        .map_err(|_| "failed to encode inventory".to_string())?;
    auditledger_windows_agent::write_local_output(std::path::Path::new(&arguments[2]), &json)
        .map_err(|_| "failed to write inventory output".to_string())
}

fn full_inventory_once(arguments: &[String]) -> Result<(), String> {
    let options =
        auditledger_windows_agent::inventory::diagnostic::FullInventoryOptions::parse(arguments)?;
    auditledger_windows_agent::inventory::diagnostic::run_full_inventory(
        &options,
        auditledger_windows_agent::inventory::full::collect,
    )
}

fn main() {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments.as_slice() == ["--version"] {
        println!(concat!(env!("CARGO_PKG_NAME"), " [", env!("CARGO_PKG_VERSION"), "]"));
        return;
    }
    if arguments.first().map(String::as_str) == Some("full-inventory-once") {
        if full_inventory_once(&arguments).is_err() {
            eprintln!("full-inventory-once failed");
            std::process::exit(1);
        }
        return;
    }
    if arguments.first().map(String::as_str) == Some("inventory-once") {
        if inventory_once(&arguments).is_err() {
            eprintln!("inventory-once failed");
            std::process::exit(1);
        }
        return;
    }
    let output = run(arguments);
    let success = output.success;
    match serde_json::to_string(&output) {
        Ok(json) => println!("{}", json),
        Err(_) => println!(
            "{{\"success\":false,\"selected_port\":null,\"pending_request\":false,\"certificate_error\":{{\"kind\":\"output\"}}}}"
        ),
    }
    if !success {
        std::process::exit(1);
    }
}
