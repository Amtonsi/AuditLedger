mod accounts;
mod agent_framed;
mod agent_tls;
mod applicability;
mod audit_accounts;
mod auth;
mod backup;
mod canonical;
mod catalog;
mod catalog_download;
mod catalog_records;
mod consolidation;
mod coverage;
mod cve_baseline;
mod db;
mod endpoint_agents;
mod exchange_ui;
mod execution;
mod fact_reuse;
mod file_inventory;
mod installer;
mod inventory;
mod keys;
mod linux_cpe;
mod maintenance;
mod managed_audit_report;
mod managed_inventory;
mod managed_linux_oval;
mod managed_run_report;
mod managed_targeted;
mod mfa;
mod network;
mod nmap_diagnostics;
mod node_identity;
mod node_sources;
mod oval;
mod oval_altex;
mod oval_compare;
mod oval_evaluator;
mod oval_export;
mod oval_fstec;
mod oval_profiles;
mod oval_reuse;
mod oval_windows_facts;
mod package_signatures;
mod packet_capture;
mod projects;
mod protected_files;
mod queue;
mod remediation;
mod reports;
mod retention;
mod rpc_inventory;
mod runtime_role;
mod scheduler;
mod security;
mod segmentation;
mod server_certificates;
mod server_jobs;
mod sessions;
mod siem_templates;
mod snapshot_storage;
mod snapshots;
mod software_release;
mod source_http;
mod storage;
mod task_admin;
mod task_compare;
mod task_comparison_export;
mod task_profiles;
mod task_reports;
mod task_windows;
mod tasks;
mod templates;
#[cfg(test)]
mod test_env;
mod topology;
mod update_mirror;
mod user_admin;
mod views;
mod web;
mod web_auth;
mod windows_audit;
mod windows_catalog;
mod windows_legacy_oval;
mod windows_platform;
mod windows_snapshots;

use std::{env, io::Read as _, net::SocketAddr, process::ExitCode};

const USAGE: &str = "Usage: auditledger-server <command>\n\
    Commands:\n  migrate [--provision-runtime]\n  user-add USERNAME\n  project-add NAME ADMINISTRATOR [--training]\n  \
    grant PROJECT_ID USERNAME ROLE\n  mfa-key OUTPUT\n  mfa-prepare USERNAME OUTPUT [--replace]\n  \
    inventory-storage-key OUTPUT\n  \
    serve [IP:PORT]\n  serve-preview [IP:PORT]\n  schedule\n  backup-encrypted OUTPUT [--pg-bin PATH]\n  \
    restore-encrypted BACKUP --identity PATH [--pg-bin PATH]\n  \
    mirror-refresh DIRECTORY SOURCE\n  mirror-add DIRECTORY KIND PACKAGE\n  \
    oval-pack PROFILE PLATFORM DEFINITIONS OUTPUT\n  \
    oval-fstec-import ARCHIVE --sha256 SHA256\n  oval-fstec-update\n  \
    software-pack OUTPUT BUILD_ROOT\n  software-activate VERSION\n  software-run ACTION\n  \
    init-managed-tls DIRECTORY ADDRESS\n  \
    agent-payload DIRECTORY PLATFORM\n  \
    install-prepare DATA [--db-port PORT] [--web-port PORT] [--online]\n  \
    install-database DATA\n  install-initialize DATA [--online]\n  \
    install-service DATA COMPONENT\n  install-cli DATA [ARGUMENTS...]\n  \
    native-payload-smoke";

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    match (
        args.next().as_deref().and_then(|arg| arg.to_str()),
        args.next(),
    ) {
        (Some("--version"), None) => {
            println!(concat!(env!("CARGO_PKG_NAME"), " [", env!("CARGO_PKG_VERSION"), "]"));
            ExitCode::SUCCESS
        }
        (Some("native-payload-smoke"), None) if args.next().is_none() => {
            status(installer::payload_smoke())
        }
        (
            Some(
                command @ ("install-prepare" | "install-database" | "install-initialize"
                | "install-service"),
            ),
            Some(data),
        ) => installer::run(command, std::path::Path::new(&data), args.collect()),
        (Some("install-cli"), Some(data)) => {
            installer::cli(std::path::Path::new(&data), args.collect())
        }
        (Some("agent-payload"), Some(directory)) => {
            let platform = args.next();
            match (
                directory.to_str(),
                platform.as_deref().and_then(|value| value.to_str()),
            ) {
                (Some(directory), Some(platform)) if args.next().is_none() => status(
                    endpoint_agents::write_payload(std::path::Path::new(directory), platform)
                        .map_err(|error| web_auth::error_details(&error).1.into_owned()),
                ),
                _ => usage_error(),
            }
        }
        (Some("migrate"), flag)
            if flag
                .as_ref()
                .is_none_or(|value| value == "--provision-runtime")
                && args.next().is_none() =>
        {
            status(db::migrate(flag.is_some()).map(|count| {
                println!("Applied {count} database migrations.");
            }))
        }
        (Some("user-add"), Some(username)) if args.next().is_none() => match username.to_str() {
            Some(username) => status(accounts::add(username)),
            None => usage_error(),
        },
        (Some("mfa-key" | "inventory-storage-key"), Some(path)) if args.next().is_none() => {
            status(keys::create(std::path::Path::new(&path)))
        }
        (Some("mfa-prepare"), Some(username)) => {
            let output = args.next();
            let replace = args.next();
            match (username.to_str(), output) {
                (Some(username), Some(output))
                    if replace.as_ref().is_none_or(|value| value == "--replace")
                        && args.next().is_none() =>
                {
                    status(
                        mfa::prepare(username, std::path::Path::new(&output), replace.is_some())
                            .map(|()| {
                                println!("Материалы MFA сохранены. Срок активации — 30 минут.")
                            })
                            .map_err(|error| web_auth::error_details(&error).1.into_owned()),
                    )
                }
                _ => usage_error(),
            }
        }
        (Some("project-add"), Some(name)) => {
            let administrator = args.next();
            let training = args.next();
            match (
                name.to_str(),
                administrator.as_deref().and_then(|value| value.to_str()),
            ) {
                (Some(name), Some(administrator))
                    if training.as_ref().is_none_or(|value| value == "--training")
                        && args.next().is_none() =>
                {
                    status(
                        projects::add(name, administrator, training.is_some()).map(|id| {
                            println!("{id}");
                        }),
                    )
                }
                _ => usage_error(),
            }
        }
        (Some("grant"), Some(project)) => {
            let username = args.next();
            let role = args.next();
            match (
                project.to_str(),
                username.as_deref().and_then(|value| value.to_str()),
                role.as_deref().and_then(|value| value.to_str()),
            ) {
                (Some(project), Some(username), Some(role)) if args.next().is_none() => {
                    status(projects::grant(project, username, role))
                }
                _ => usage_error(),
            }
        }
        (Some("backup-encrypted"), Some(output)) => {
            let flag = args.next();
            let directory = args.next();
            match (flag.as_deref(), directory) {
                (None, None) => status(
                    backup::backup(std::path::Path::new(&output), None)
                        .map(|()| println!("Зашифрованная резервная копия создана."))
                        .map_err(|error| web_auth::error_details(&error).1.into_owned()),
                ),
                (Some(flag), Some(directory)) if flag == "--pg-bin" && args.next().is_none() => {
                    status(
                        backup::backup(
                            std::path::Path::new(&output),
                            Some(std::path::Path::new(&directory)),
                        )
                        .map(|()| println!("Зашифрованная резервная копия создана."))
                        .map_err(|error| web_auth::error_details(&error).1.into_owned()),
                    )
                }
                _ => usage_error(),
            }
        }
        (Some("restore-encrypted"), Some(source)) => {
            let identity_flag = args.next();
            let identity = args.next();
            let pg_flag = args.next();
            let pg_directory = args.next();
            match (identity_flag, identity, pg_flag, pg_directory) {
                (Some(flag), Some(identity), None, None)
                    if flag == "--identity" && args.next().is_none() =>
                {
                    status(
                        backup::restore(
                            std::path::Path::new(&source),
                            std::path::Path::new(&identity),
                            None,
                        )
                        .map(|()| println!("Зашифрованная резервная копия восстановлена."))
                        .map_err(|error| web_auth::error_details(&error).1.into_owned()),
                    )
                }
                (Some(flag), Some(identity), Some(pg_flag), Some(directory))
                    if flag == "--identity" && pg_flag == "--pg-bin" && args.next().is_none() =>
                {
                    status(
                        backup::restore(
                            std::path::Path::new(&source),
                            std::path::Path::new(&identity),
                            Some(std::path::Path::new(&directory)),
                        )
                        .map(|()| println!("Зашифрованная резервная копия восстановлена."))
                        .map_err(|error| web_auth::error_details(&error).1.into_owned()),
                    )
                }
                _ => usage_error(),
            }
        }
        (Some("mirror-refresh"), Some(directory)) => {
            let source = args.next();
            match (
                directory.to_str(),
                source.as_deref().and_then(|value| value.to_str()),
            ) {
                (Some(directory), Some(kind @ ("bdu" | "bda" | "cve")))
                    if args.next().is_none() =>
                {
                    json_status(update_mirror::refresh(
                        std::path::Path::new(directory),
                        kind,
                    ))
                }
                _ => usage_error(),
            }
        }
        (Some("mirror-add"), Some(directory)) => {
            let kind = args.next();
            let package = args.next();
            match (
                directory.to_str(),
                kind.as_deref().and_then(|value| value.to_str()),
                package,
            ) {
                (Some(directory), Some("oval"), Some(package)) if args.next().is_none() => {
                    let result = oval_profiles::verified(std::path::Path::new(&package)).and_then(
                        |(info, _, _)| {
                            let profile = info
                                .get("profile")
                                .and_then(serde_json::Value::as_str)
                                .ok_or_else(|| {
                                auth::AuthError::InvalidInput("Некорректный профиль OVAL.".into())
                            })?;
                            let extra = serde_json::Map::from_iter([(
                                "profile".into(),
                                serde_json::json!(profile),
                            )]);
                            update_mirror::publish(
                                std::path::Path::new(directory),
                                "oval",
                                std::path::Path::new(&package),
                                extra,
                            )
                        },
                    );
                    json_status(result)
                }
                (Some(directory), Some("software"), Some(package)) if args.next().is_none() => {
                    let package = std::path::Path::new(&package);
                    let result = software_release::inspect(package).and_then(|_| {
                        update_mirror::publish(
                            std::path::Path::new(directory),
                            "software",
                            package,
                            serde_json::Map::new(),
                        )
                    });
                    json_status(result)
                }
                _ => usage_error(),
            }
        }
        (Some("oval-pack"), Some(profile)) => {
            let platform = args.next();
            let definitions = args.next();
            let output = args.next();
            match (
                profile.to_str(),
                platform.as_deref().and_then(|value| value.to_str()),
                definitions,
                output,
            ) {
                (
                    Some(profile),
                    Some(platform @ ("windows" | "linux")),
                    Some(definitions),
                    Some(output),
                ) if args.next().is_none() => {
                    let result = (|| {
                        let file = std::fs::File::open(&definitions).map_err(|_| {
                            auth::AuthError::InvalidInput(
                                "Не удалось открыть определения OVAL.".into(),
                            )
                        })?;
                        let mut data = Vec::new();
                        file.take(oval::MAX_DEFINITIONS_FILE as u64 + 1)
                            .read_to_end(&mut data)
                            .map_err(|_| {
                                auth::AuthError::InvalidInput(
                                    "Не удалось прочитать определения OVAL.".into(),
                                )
                            })?;
                        if data.len() > oval::MAX_DEFINITIONS_FILE {
                            return Err(auth::AuthError::InvalidInput(
                                "Файл определений OVAL превышает допустимый размер.".into(),
                            ));
                        }
                        oval_profiles::pack(
                            profile,
                            platform,
                            &data,
                            std::path::Path::new(&output),
                            "local-file",
                        )
                    })();
                    json_status(result)
                }
                _ => usage_error(),
            }
        }
        (Some("oval-fstec-import"), Some(archive)) => {
            let flag = args.next();
            let digest = args.next();
            match (
                flag.as_deref(),
                digest.as_deref().and_then(|value| value.to_str()),
            ) {
                (Some(flag), Some(digest)) if flag == "--sha256" && args.next().is_none() => {
                    let result = maintenance::root().and_then(|root| {
                        oval_fstec::import_archive(
                            std::path::Path::new(&archive),
                            &root,
                            Some(digest),
                            false,
                        )
                    });
                    json_status(result)
                }
                _ => usage_error(),
            }
        }
        (Some("oval-fstec-update"), None) if args.next().is_none() => {
            json_status(maintenance::root().and_then(|root| oval_fstec::fetch(&root)))
        }
        (Some("init-managed-tls"), Some(directory)) => {
            let address = args.next();
            match (
                directory.to_str(),
                address.as_deref().and_then(|value| value.to_str()),
            ) {
                (Some(directory), Some(address)) if args.next().is_none() => status(
                    server_certificates::initialize(std::path::Path::new(directory), address)
                        .map(|certificate| {
                            println!("Сертификат сервера выпущен до {}.", certificate.expires)
                        })
                        .map_err(|error| web_auth::error_details(&error).1.into_owned()),
                ),
                _ => usage_error(),
            }
        }
        (Some("software-pack"), Some(output)) => {
            let build_root = args.next();
            match (
                output.to_str(),
                build_root.as_deref().and_then(|value| value.to_str()),
            ) {
                (Some(output), Some(build_root)) if args.next().is_none() => status(
                    software_release::build(
                        std::path::Path::new(output),
                        std::path::Path::new(build_root),
                    )
                    .map(|version| println!("{version}"))
                    .map_err(|error| web_auth::error_details(&error).1.into_owned()),
                ),
                _ => usage_error(),
            }
        }
        (Some("software-activate"), Some(version)) if args.next().is_none() => {
            match version.to_str() {
                Some(version) => json_status(software_release::activate(version)),
                None => usage_error(),
            }
        }
        (Some("software-run"), Some(action)) if args.next().is_none() => match action.to_str() {
            Some(action) => match software_release::run_selected(action) {
                Ok(result) => ExitCode::from(
                    result
                        .code()
                        .filter(|code| (0..=255).contains(code))
                        .unwrap_or(1) as u8,
                ),
                Err(error) => {
                    eprintln!("{}", web_auth::error_details(&error).1);
                    ExitCode::FAILURE
                }
            },
            None => usage_error(),
        },
        (Some(command @ ("serve" | "serve-preview")), address) if args.next().is_none() => {
            let address = match address {
                Some(value) => value
                    .to_str()
                    .and_then(|value| value.parse::<SocketAddr>().ok()),
                None if command == "serve" => env::var("AUDIT_HTTP_ADDR")
                    .ok()
                    .or_else(|| Some("127.0.0.1:8080".into()))
                    .and_then(|value| value.parse::<SocketAddr>().ok()),
                None => Some(SocketAddr::from(([127, 0, 0, 1], 8080))),
            };
            let Some(address) = address else {
                eprintln!("Set a valid IP address and port for the preview.");
                return ExitCode::from(2);
            };
            let result = tokio::runtime::Runtime::new()
                .and_then(|runtime| runtime.block_on(web::serve(address, command == "serve")));
            status(result)
        }
        (Some("schedule"), None) if args.next().is_none() => status(scheduler::schedule()),
        (Some("--help" | "-h"), None) => {
            println!(
                "{USAGE}\nSet AUDIT_DATABASE_URL to the PostgreSQL owner connection string.\nSet AUDIT_DB_APP_PASSWORD when provisioning the runtime role."
            );
            ExitCode::SUCCESS
        }
        _ => usage_error(),
    }
}

fn json_status(result: Result<serde_json::Value, auth::AuthError>) -> ExitCode {
    status(
        result
            .map(|value| println!("{value}"))
            .map_err(|error| web_auth::error_details(&error).1.into_owned()),
    )
}

fn status(result: Result<(), impl std::fmt::Display>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn usage_error() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}
