use crate::collector::{prepare_snapshot, Collector, ShellCollector};
use crate::config::{canonical_uuid, Cli, Profile};
use crate::error::AgentError;
use crate::transport::Router;
use std::time::Duration;

pub const POLL_INTERVAL: Duration = Duration::from_secs(12);

pub trait AgentApi {
    fn poll(&mut self) -> Result<Option<String>, AgentError>;
    fn upload(&mut self, receipt: &str, gzip: &[u8]) -> Result<(), AgentError>;
}

pub fn run_once<Clock>(
    api: &mut impl AgentApi,
    collector: &mut impl Collector,
    captured_at: Clock,
) -> Result<bool, AgentError>
where
    Clock: FnOnce() -> String,
{
    let Some(receipt) = api.poll()? else {
        return Ok(false);
    };
    let receipt = canonical_uuid(&receipt)
        .ok_or_else(|| AgentError::new(crate::error::ErrorKind::Protocol))?;
    let inventory = collector.collect()?;
    let snapshot = prepare_snapshot(inventory, captured_at())?;
    api.upload(&receipt, snapshot.gzip())?;
    Ok(true)
}

pub fn check_configuration(cli: &Cli) -> Result<(), AgentError> {
    let profile = Profile::load(&cli.state)?;
    let (primary, fallback) =
        crate::config::Endpoint::with_fallback(cli.server, profile.fallback_port)?;
    Router::production(&profile, primary, fallback, &cli.state).map(|_| ())
}

fn run_service(cli: Cli) -> Result<(), AgentError> {
    let profile = Profile::load(&cli.state)?;
    let (primary, fallback) =
        crate::config::Endpoint::with_fallback(cli.server, profile.fallback_port)?;
    let mut router = Router::production(&profile, primary, fallback, &cli.state)?;
    let executable =
        std::env::current_exe().map_err(|_| AgentError::new(crate::error::ErrorKind::Config))?;
    let mut collector = ShellCollector::new(ShellCollector::script_for(&executable));
    loop {
        if let Err(error) = run_once(&mut router, &mut collector, || {
            chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
        }) {
            println!("AuditLedger agent request failed: {error}");
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

pub fn main_entry() {
    let arguments = std::env::args().collect::<Vec<_>>();
    if arguments.get(1).map(String::as_str) == Some("check-config") {
        let cli = Cli::parse_from(
            std::iter::once(arguments[0].clone()).chain(arguments.iter().skip(2).cloned()),
        );
        match cli {
            Ok(cli) => match check_configuration(&cli) {
                Ok(()) => println!("AuditLedger agent configuration is valid."),
                Err(error) => {
                    eprintln!("AuditLedger agent configuration failed: {error}");
                    std::process::exit(1);
                }
            },
            Err(_) => {
                eprintln!(
                    "Usage: auditledger-linux-agent check-config <numeric-server-ip> [--state <directory>]"
                );
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _linux_only = run_service;
        eprintln!("This agent requires Linux.");
        std::process::exit(2);
    }
    #[cfg(target_os = "linux")]
    {
        let cli = match Cli::parse_from(arguments) {
            Ok(cli) => cli,
            Err(_) => {
                eprintln!(
                    "Usage: auditledger-linux-agent <numeric-server-ip> [--state <directory>]"
                );
                std::process::exit(2);
            }
        };
        if let Err(error) = run_service(cli) {
            eprintln!("AuditLedger agent configuration failed: {error}");
            std::process::exit(1);
        }
    }
}
