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
        if token.len() < 32 || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err("Invalid worker token configuration".into());
        }
        let worker = env::var("AUDIT_WORKER_NAME").unwrap_or_else(|_| "local-worker".into());
        if worker.is_empty() || worker.len() > 48
            || !worker.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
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

    fn post<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T, Box<dyn Error>> {
        let mut response = self.agent
            .post(format!("http://{}/internal/v1/{path}", self.endpoint))
            .header("Authorization", self.token.as_str())
            .send_json(body)?;
        if !response.status().is_success() {
            return Err("Unexpected response status".into());
        }
        let mut payload = Vec::new();
        response.body_mut().as_reader().take(MAX_BODY + 1).read_to_end(&mut payload)?;
        if payload.len() as u64 > MAX_BODY {
            return Err("API response too large".into());
        }
        Ok(serde_json::from_slice(&payload)?)
    }

    fn one(&self) -> Result<bool, Box<dyn Error>> {
        let call = json!({"protocol":PROTOCOL,"engine_version":ENGINE,"worker":self.worker});
        let LeaseResponse { job } = self.post("lease", &call)?;
        let Some(job) = job else {
            return Ok(false);
        };
        if job.protocol != PROTOCOL || job.engine_version != ENGINE || job.fencing_token == 0
            || job.run_id.len() != 36
            || !job.run_id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        {
            return Err("Invalid lease contract".into());
        }
        let path = format!("runs/{}", job.run_id);
        let mut payload = call;
        payload["fencing_token"] = json!(job.fencing_token);
        let heartbeat: Heartbeat = self.post(&format!("{path}/heartbeat"), &payload)?;
        payload["results"] = if heartbeat.cancel {
            json!([])
        } else {
            serde_json::to_value(evaluate(&job.input)?)?
        };
        let _: Value = self.post(&format!("{path}/complete"), &payload)?;
        Ok(true)
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    match env::args().nth(1).as_deref() {
        Some("evaluate") => {
            let mut data = Vec::new();
            io::stdin().lock().take(MAX_BODY + 1).read_to_end(&mut data)?;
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
                    Err(_) => {
                        eprintln!("Worker request or evaluation failed");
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
