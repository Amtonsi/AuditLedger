use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const ID: &str = "123e4567-e89b-42d3-a456-426614174000";
const TOKEN: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct State(PathBuf);
impl State {
    fn new(credential: &str) -> Self {
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "auditledger-linux-check-config-{}-{sequence}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        let ca = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ca.pem"
        ));
        let der = rustls_pemfile::certs(&mut &ca[..]).next().unwrap().unwrap();
        let encoded = STANDARD.encode(der.as_ref());
        std::fs::write(
            path.join("agent.json"),
            format!(r#"{{"id":"{ID}","credential":"{credential}","hostname":"linux-01","platform":"linux","server_ca":"{encoded}"}}"#),
        )
        .unwrap();
        Self(path)
    }
}
impl Drop for State {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn check(server: &str, state: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_auditledger-linux-agent"))
        .arg("check-config")
        .arg(server)
        .arg("--state")
        .arg(state)
        .output()
        .unwrap()
}
fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}
fn assert_no_secrets(output: &Output) {
    let text = text(output);
    assert!(!text.contains(ID), "{text}");
    assert!(!text.contains(TOKEN), "{text}");
    assert!(!text.contains("synthetic-credential-secret"), "{text}");
}

#[test]
fn check_config_validates_profile_and_returns_without_service_loop() {
    let state = State::new(TOKEN);
    let output = check("192.168.152.1", &state.0);
    assert!(output.status.success(), "{}", text(&output));
    assert_no_secrets(&output);
}

#[test]
fn check_config_rejects_non_numeric_server() {
    let state = State::new(TOKEN);
    let output = check("server.example.org", &state.0);
    assert!(!output.status.success());
    assert_no_secrets(&output);
}

#[test]
fn check_config_rejects_invalid_profile_without_secret_output() {
    let state = State::new("synthetic-credential-secret");
    let output = check("192.168.152.1", &state.0);
    assert!(!output.status.success());
    assert_no_secrets(&output);
}
