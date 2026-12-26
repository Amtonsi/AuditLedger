use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn fixture(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new().prefix(name).tempdir().unwrap()
}

fn source(relative: &str) -> String {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(relative),
    )
    .unwrap()
}

fn server() -> Command {
    Command::new(env!("CARGO_BIN_EXE_auditledger-server"))
}

fn database_incident_fixture(name: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let directory = fixture(name);
    let root = directory.path();
    let install = root.join("install");
    let data = root.join("data");
    fs::create_dir_all(install.join("postgres/bin")).unwrap();
    fs::create_dir_all(data.join("database")).unwrap();
    fs::create_dir_all(data.join("app")).unwrap();
    fs::copy(
        env!("CARGO_BIN_EXE_auditledger-server"),
        install.join("auditledger-server.exe"),
    )
    .unwrap();
    fs::write(data.join("database/postgres.json"), "{\"port\":55436}\n").unwrap();
    fs::write(data.join("app/runtime.json"), "{\"AUDIT_DATABASE_URL\":\"configured\"}\n")
        .unwrap();
    (directory, install, data)
}

fn database_output(install: &Path, data: &Path) -> std::process::Output {
    Command::new(install.join("auditledger-server.exe"))
        .arg("install-database")
        .arg(data)
        .output()
        .unwrap()
}

#[test]
fn production_installer_does_not_install_or_launch_python() {
    for path in [
        "installer/windows/service.ps1",
        "installer/windows/bootstrap.ps1",
        "installer/windows/rollback.ps1",
    ] {
        let content = source(path);
        assert!(
            !content.contains("runtime.py"),
            "{path} still depends on runtime.py"
        );
        assert!(
            !content.to_ascii_lowercase().contains("python.exe"),
            "{path} still launches Python"
        );
        assert!(
            !content.contains("PYTHONUTF8") && !content.contains("PYTHONIOENCODING"),
            "{path} retains Python environment"
        );
    }
    let build = source("installer/windows/build.py");
    for forbidden in [
        "python.zip",
        "copy_packages",
        "python314._pth",
        "payload / \"auditledger\\app\"",
        "importlib.metadata",
        "sysconfig",
    ] {
        assert!(
            !build.contains(forbidden),
            "build.py still stages {forbidden}"
        );
    }
    assert!(build.contains("if (payload / \"python\").exists() or (payload / \"runtime.py\").exists() or (payload / \"app\").exists():"), "build.py must reject legacy Python payload files");
    assert!(
        build.contains("\"server\""),
        "build.py must require the Rust server executable"
    );
}

#[test]
fn native_prepare_separates_owner_and_runtime_credentials() {
    let directory = fixture("prepare");
    let root = directory.path();
    let data = root.join("data");
    let install = root.join("install");
    fs::create_dir_all(install.join("age")).unwrap();
    fs::copy(
        env!("CARGO_BIN_EXE_auditledger-server"),
        install.join("auditledger-server.exe"),
    )
    .unwrap();
    fs::copy(
        std::env::var_os("AUDITLEDGER_QA_AGE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/age/bin/age"))
            .join("age-keygen.exe"),
        install.join("age/age-keygen.exe"),
    )
    .unwrap();
    let output = Command::new(install.join("auditledger-server.exe"))
        .args(["install-prepare"])
        .arg(&data)
        .args(["--db-port", "55436", "--web-port", "8080"])
        .env("AUDIT_INSTALL_AGENT_ADDRESS", "127.0.0.1")
        .env("AUDIT_INSTALL_AGENT_FALLBACK_PORT", "0")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let owner: serde_json::Value =
        serde_json::from_slice(&fs::read(data.join("admin/owner.json")).unwrap()).unwrap();
    let runtime: serde_json::Value =
        serde_json::from_slice(&fs::read(data.join("app/runtime.json")).unwrap()).unwrap();
    for key in ["owner_password", "runtime_password"] {
        let secret = owner[key].as_str().unwrap();
        assert!((43..=128).contains(&secret.len()));
        assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
    }
    let runtime_file = fs::read_to_string(data.join("app/runtime.json")).unwrap();
    assert!(
        !runtime_file.contains(owner["owner_password"].as_str().unwrap()),
        "runtime configuration exposes the database owner password"
    );
    assert_eq!(
        runtime_file
            .matches(owner["runtime_password"].as_str().unwrap())
            .count(),
        1,
        "runtime password must appear only in its own database DSN"
    );
    assert_ne!(owner["owner_password"], owner["runtime_password"]);
    assert!(
        runtime["AUDIT_DATABASE_URL"]
            .as_str()
            .unwrap()
            .contains("audit_runtime")
    );
    assert!(
        !runtime["AUDIT_DATABASE_URL"]
            .as_str()
            .unwrap()
            .contains("audit_owner")
    );
    assert_eq!(runtime["AUDIT_HTTP_ADDR"], "127.0.0.1:8080");
    assert_eq!(runtime["AUDIT_AGENT_HTTPS_ADDR"], "127.0.0.1:443");
    assert_eq!(runtime["AUDIT_ADMIN_MFA_REQUIRED"], "0");
    assert!(runtime.get("PYTHONUTF8").is_none());
    for key in ["snapshots.key", "mfa.key"] {
        assert_eq!(fs::metadata(data.join("app").join(key)).unwrap().len(), 32);
    }
    assert!(
        fs::read_to_string(data.join("admin/oval-signing.pem"))
            .unwrap()
            .starts_with("-----BEGIN PRIVATE KEY-----")
    );
    assert_eq!(
        fs::read_dir(data.join("app/oval-trust")).unwrap().count(),
        1
    );
    assert!(data.join("app/agent-tls/ca.pem").is_file());
    assert!(data.join("app/agent-tls/active").is_file());
    directory.close().unwrap();
}

#[test]
fn native_prepare_rejects_unsafe_agent_network_settings() {
    let directory = fixture("validation");
    let root = directory.path();
    for address in ["8.8.8.8", "::1", "0.0.0.0"] {
        let output = server()
            .arg("install-prepare")
            .arg(root.join(address.replace(':', "_")))
            .env("AUDIT_INSTALL_AGENT_ADDRESS", address)
            .env("AUDIT_INSTALL_AGENT_FALLBACK_PORT", "0")
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "unsafe agent address was accepted: {address}"
        );
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("Usage:"),
            "validation command is missing"
        );
    }
    for port in ["443", "8080", "-1", "65536", "http"] {
        let output = server()
            .arg("install-prepare")
            .arg(root.join(format!("port-{port}")))
            .env("AUDIT_INSTALL_AGENT_ADDRESS", "127.0.0.1")
            .env("AUDIT_INSTALL_AGENT_FALLBACK_PORT", port)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "unsafe agent port was accepted: {port}"
        );
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("Usage:"),
            "validation command is missing"
        );
    }
}

#[test]
fn native_database_missing_cluster_fails_closed_without_initdb() {
    let (_directory, install, data) = database_incident_fixture("missing-cluster");
    let marker = data.join("database/keep.txt");
    fs::write(&marker, b"existing runtime data").unwrap();

    let output = database_output(&install, &data);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Кластер PostgreSQL отсутствует или повреждён"),
        "unsafe lifecycle error: {stderr}"
    );
    assert!(!stderr.contains("initdb"), "destructive init was attempted: {stderr}");
    assert_eq!(fs::read(&marker).unwrap(), b"existing runtime data");
    assert!(!data.join("database/cluster").exists());
}

#[test]
fn native_database_unexpected_cluster_fails_closed_and_preserves_files() {
    let (_directory, install, data) = database_incident_fixture("unexpected-cluster");
    let cluster = data.join("database/cluster");
    fs::create_dir(&cluster).unwrap();
    let marker = cluster.join("keep.txt");
    let password = data.join("database/init-password.txt");
    fs::write(&marker, b"unexpected cluster contents").unwrap();
    fs::write(&password, b"one-time password must survive").unwrap();

    let output = database_output(&install, &data);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Кластер PostgreSQL отсутствует или повреждён"),
        "unsafe lifecycle error: {stderr}"
    );
    assert!(!stderr.contains("initdb"), "destructive init was attempted: {stderr}");
    assert_eq!(fs::read(&marker).unwrap(), b"unexpected cluster contents");
    assert_eq!(fs::read(&password).unwrap(), b"one-time password must survive");
}

#[test]
fn native_database_initialize_service_and_cli_commands_are_available() {
    let directory = fixture("runtime-commands");
    let root = directory.path();
    for arguments in [
        vec!["install-database"],
        vec!["install-initialize"],
        vec!["install-service", "serve"],
        vec!["install-cli", "--help"],
    ] {
        let output = server()
            .arg(&arguments[0])
            .arg(data_path(root))
            .args(&arguments[1..])
            .output()
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("Usage: auditledger-server"),
            "missing native runtime command: {arguments:?}"
        );
    }
}

#[test]
fn native_agent_payload_is_exported_without_python_server_imports() {
    let build = source("installer/agents/build.py");
    assert!(
        !build.contains("from auditledger") && !build.contains("sys.path"),
        "agent builder still imports the legacy Python server"
    );
    assert!(
        build.contains("agent-payload"),
        "agent builder must use the Rust payload exporter"
    );
    let directory = fixture("agent-payload");
    let root = directory.path();
    let payload = root.join("payload");
    let output = server()
        .arg("agent-payload")
        .arg(&payload)
        .arg("windows")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let names = fs::read_dir(&payload)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert_eq!(names.len(), 7);
    assert!(names.iter().all(|name| !name.ends_with(".py")));
    assert!(payload.join("install_endpoint_agent.ps1").is_file());
    assert!(payload.join("auditledger-agent.exe").is_file());
}

#[test]
fn native_service_wrapper_passes_data_directory_before_component() {
    let wrapper = source("installer/windows/service.ps1");
    assert!(
        wrapper.contains("install-service $Data $Component"),
        "service wrapper must follow the native DATA COMPONENT contract"
    );
    assert!(
        !wrapper.contains("install-service $Component $Data"),
        "service wrapper reverses the native command arguments"
    );
}

fn data_path(root: &Path) -> PathBuf {
    root.join("data")
}

#[test]
fn native_payload_smoke_checks_real_embedded_server_assets() {
    #[cfg(not(windows))]
    let output = server().arg("native-payload-smoke").output().unwrap();
    #[cfg(windows)]
    let output = {
        let directory = fixture("payload-smoke");
        let root = directory.path();
        let exe = root.join("auditledger-server.exe");
        let companion = root.join("auditledger/windows_rpc.ps1");
        fs::copy(env!("CARGO_BIN_EXE_auditledger-server"), &exe).unwrap();
        let script = source("auditledger/windows_rpc.ps1");
        let normalized = script.trim_start_matches('\u{feff}').replace("\r\n", "\n");
        let expected = format!("\u{feff}{normalized}");
        let external = root.join("external.ps1");
        fs::write(&external, &expected).unwrap();
        let smoke = || {
            Command::new(&exe)
                .arg("native-payload-smoke")
                .env("AUDIT_WINDOWS_RPC_SCRIPT", &external)
                .output()
                .unwrap()
        };
        fs::create_dir_all(companion.parent().unwrap()).unwrap();
        for contents in [None, Some(normalized.as_str()), Some("\u{feff}modified")] {
            if let Some(value) = contents {
                fs::write(&companion, value).unwrap();
            }
            let bad = smoke();
            assert!(!bad.status.success());
            assert!(String::from_utf8_lossy(&bad.stderr).contains("windows_rpc.ps1"));
        }
        fs::write(&companion, expected).unwrap();
        let valid = smoke();
        directory.close().unwrap();
        valid
    };
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("migrations"));
    assert!(String::from_utf8_lossy(&output.stdout).contains("templates"));
    assert!(String::from_utf8_lossy(&output.stdout).contains("static assets"));
}
