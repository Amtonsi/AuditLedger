use std::env;
use std::error::Error;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::thread;
use std::time::Duration;

use audit_worker::{ENGINE, Input, MAX_BODY, PROTOCOL, evaluate};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Job {
    protocol: u8,
    engine_version: String,
    run_id: String,
    fencing_token: u32,
    #[serde(flatten)]
    input: Input,
}

#[derive(Deserialize)]
struct LeaseResponse {
    job: Option<Job>,
}

#[derive(Deserialize)]
struct Heartbeat {
    cancel: bool,
}

#[derive(Debug)]
struct WorkerError {
    category: &'static str,
    stage: &'static str,
    http_status: Option<u16>,
}

impl WorkerError {
    fn new(category: &'static str, stage: &'static str) -> Self {
        Self {
            category,
            stage,
            http_status: None,
        }
    }

    fn classify(stage: &'static str, error: &(dyn Error + 'static)) -> Self {
        if let Some(error) = error.downcast_ref::<Self>() {
            return Self {
                category: error.category,
                stage: error.stage,
                http_status: error.http_status,
            };
        }
        if let Some(ureq::Error::StatusCode(status)) = error.downcast_ref::<ureq::Error>() {
            return Self {
                category: "http",
                stage,
                http_status: Some(*status),
            };
        }
        let category = if error.is::<ureq::Error>() {
            "transport"
        } else if error.is::<io::Error>() {
            "io"
        } else if error.is::<serde_json::Error>() {
            "serialization"
        } else {
            "internal"
        };
        Self::new(category, stage)
    }
}

impl std::fmt::Display for WorkerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "category={} stage={}", self.category, self.stage)?;
        if let Some(status) = self.http_status {
            write!(formatter, " http_status={status}")?;
        }
        Ok(())
    }
}

impl Error for WorkerError {}

struct Client {
    agent: ureq::Agent,
    endpoint: SocketAddr,
    token: String,
    worker: String,
}

impl Client {
    fn configure() -> Result<Self, Box<dyn Error>> {
        let endpoint: SocketAddr = env::var("AUDIT_HTTP_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:8080".into())
            .parse()?;
        if !matches!(endpoint.ip(), IpAddr::V4(ip) if ip.is_loopback())
            && !matches!(endpoint.ip(), IpAddr::V6(ip) if ip.is_loopback())
        {
            return Err("Worker only accepts a loopback API address".into());
        }
        let token = env::var("AUDIT_WORKER_TOKEN")?;
        if token.len() < 32
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err("Invalid worker token configuration".into());
        }
        let worker = env::var("AUDIT_WORKER_NAME").unwrap_or_else(|_| "local-worker".into());
        if worker.is_empty()
            || worker.len() > 48
            || !worker
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err("Invalid worker name".into());
        }
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(5)))
            .build()
            .into();
        Ok(Self {
            agent,
            endpoint,
            token: format!("Bearer {token}"),
            worker,
        })
    }

    fn post<T: DeserializeOwned>(
        &self,
        stage: &'static str,
        path: &str,
        body: &Value,
    ) -> Result<T, Box<dyn Error>> {
        let mut response = self
            .agent
            .post(format!("http://{}/internal/v1/{path}", self.endpoint))
            .header("Authorization", self.token.as_str())
            .send_json(body)
            .map_err(|error| WorkerError::classify(stage, &error))?;
        if !response.status().is_success() {
            return Err(WorkerError {
                category: "http",
                stage,
                http_status: Some(response.status().as_u16()),
            }
            .into());
        }
        let mut payload = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(MAX_BODY + 1)
            .read_to_end(&mut payload)
            .map_err(|error| WorkerError::classify(stage, &error))?;
        if payload.len() as u64 > MAX_BODY {
            return Err(WorkerError::new("response", stage).into());
        }
        Ok(serde_json::from_slice(&payload)
            .map_err(|error| WorkerError::classify(stage, &error))?)
    }

    fn one(&self) -> Result<bool, Box<dyn Error>> {
        let call = json!({"protocol":PROTOCOL,"engine_version":ENGINE,"worker":self.worker});
        let LeaseResponse { job } = self.post("lease", "lease", &call)?;
        let Some(job) = job else {
            return Ok(false);
        };
        if job.protocol != PROTOCOL
            || job.engine_version != ENGINE
            || job.fencing_token == 0
            || job.run_id.len() != 36
            || !job
                .run_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            return Err(WorkerError::new("protocol", "lease").into());
        }
        let path = format!("runs/{}", job.run_id);
        let mut payload = call;
        payload["fencing_token"] = json!(job.fencing_token);
        let heartbeat: Heartbeat =
            self.post("heartbeat", &format!("{path}/heartbeat"), &payload)?;
        payload["results"] = if heartbeat.cancel {
            json!([])
        } else {
            let results =
                evaluate(&job.input).map_err(|_| WorkerError::new("evaluation", "evaluation"))?;
            serde_json::to_value(results)
                .map_err(|error| WorkerError::classify("evaluation", &error))?
        };
        let _: Value = self.post("completion", &format!("{path}/complete"), &payload)?;
        Ok(true)
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    match env::args().nth(1).as_deref() {
        Some("evaluate") => {
            let mut data = Vec::new();
            io::stdin()
                .lock()
                .take(MAX_BODY + 1)
                .read_to_end(&mut data)?;
            if data.len() as u64 > MAX_BODY {
                return Err("Assessment input too large".into());
            }
            let input = serde_json::from_slice::<Input>(&data)?;
            serde_json::to_writer(io::stdout().lock(), &evaluate(&input)?)?;
            println!();
            Ok(())
        }
        Some("serve") => {
            let client = Client::configure()?;
            loop {
                match client.one() {
                    Ok(true) => continue,
                    Ok(false) => thread::sleep(Duration::from_millis(750)),
                    Err(error) => {
                        let error = WorkerError::classify("request", error.as_ref());
                        eprintln!("Worker request or evaluation failed: {error}");
                        thread::sleep(Duration::from_secs(3));
                    }
                }
            }
        }
        _ => Err("Usage: audit-worker [evaluate|serve]".into()),
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::WorkerError;
    use std::error::Error;
    use std::fmt;

    #[derive(Debug)]
    struct SensitiveError;

    impl fmt::Display for SensitiveError {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str(
                "Authorization: Bearer super-secret-token; response_body={\"secret\":true}; \
                 snapshot={\"private\":true}; dsn=postgres://user:password@example/db",
            )
        }
    }

    impl Error for SensitiveError {}

    #[test]
    fn generic_errors_are_classified_and_sanitized() {
        let rendered = WorkerError::classify("evaluation", &SensitiveError).to_string();

        assert_eq!(rendered, "category=internal stage=evaluation");
        for secret in [
            "Authorization",
            "Bearer",
            "super-secret-token",
            "response_body",
            "snapshot",
            "postgres://",
            "password",
        ] {
            assert!(!rendered.contains(secret));
        }
    }

    #[test]
    fn http_errors_include_only_safe_diagnostics() {
        let error = ureq::Error::StatusCode(503);

        assert_eq!(
            WorkerError::classify("lease", &error).to_string(),
            "category=http stage=lease http_status=503"
        );
    }
}
