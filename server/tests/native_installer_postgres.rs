//! Фактическая приёмка нативного установщика на изолированном экземпляре PostgreSQL.
//! Записи каталога намеренно синтетические и никогда не представляют данные внешних источников.

use std::{
    fs::{self, OpenOptions},
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use zip::{ZipWriter, write::SimpleFileOptions};

fn run(install: &Path, arguments: &[&str]) -> Output {
    Command::new(install.join("auditledger-server.exe"))
        .args(arguments)
        .output()
        .unwrap()
}

fn copy_tree(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        assert!(
            !entry.file_type().unwrap().is_symlink(),
            "test payload must not contain links"
        );
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn catalog_package(path: &Path, source: &str, coverage: &str, name: &str, url: &str, data: &[u8]) {
    let manifest = json!({"schema_version":1,"source":source,"coverage":coverage,
        "documents":[{"name":name,"url":url,"size":data.len(),"sha256":digest(data)}]});
    let file = fs::File::create(path).unwrap();
    let mut archive = ZipWriter::new(file);
    for (name, data) in [
        ("manifest.json", serde_json::to_vec(&manifest).unwrap()),
        (name, data.to_vec()),
    ] {
        archive
            .start_file(name, SimpleFileOptions::default())
            .unwrap();
        archive.write_all(&data).unwrap();
    }
    archive.finish().unwrap();
}

fn seed_catalogs(install: &Path) {
    let seed = install.join("catalogs");
    fs::create_dir_all(&seed).unwrap();
    let bdu = br#"<?xml version="1.0" encoding="utf-8"?>
        <vulnerabilities count="1"><vul><identifier>BDU:2099-00001</identifier><name>Synthetic native installer test</name>
        <vulnerable_software><soft><name>Mock</name><vendor>Example</vendor><version>1</version></soft></vulnerable_software>
        <identifiers><identifier type="CVE">CVE-2099-0001</identifier></identifiers></vul></vulnerabilities>"#;
    catalog_package(
        &seed.join("bdu.zip"),
        "bdu",
        "complete",
        "vul.xml",
        "https://bdu.fstec.ru/files/documents/vulxml.zip",
        bdu,
    );
    let bda = serde_json::to_vec(&json!({"current_page":1,"per_page":1,"last_page":1,"total":1,"data":[{
        "id":"aaaaaaaa-aaaa-aaaa-aaaa-000000000001","code":"BDA:2099-001","title":"Synthetic native installer test",
        "source_links":"CVE-2099-0001 and BDU:2099-00001"}]})).unwrap();
    catalog_package(
        &seed.join("bda.zip"),
        "bda",
        "selection",
        "software-1.json",
        "https://bduasutp.fstec.ru/bdu-service/api/v1/software-vulnerabilities?current_page=1",
        &bda,
    );
    let record = serde_json::to_vec(&json!({"dataType":"CVE_RECORD","dataVersion":"5.1",
        "cveMetadata":{"cveId":"CVE-2099-0001","state":"REJECTED","dateRejected":"2026-01-01T01:01:00.000Z",
            "assignerOrgId":"b76a2107-4410-4e73-b5be-84171fd7555d"},
        "containers":{"cna":{"providerMetadata":{"orgId":"b76a2107-4410-4e73-b5be-84171fd7555d"},
            "rejectedReasons":[{"lang":"en","value":"Synthetic native installer test."}]}}})).unwrap();
    let cve_path = seed.join("cve-baseline.zip");
    let mut archive = ZipWriter::new(fs::File::create(&cve_path).unwrap());
    archive
        .start_file(
            "cves/2099/0xxx/CVE-2099-0001.json",
            SimpleFileOptions::default(),
        )
        .unwrap();
    archive.write_all(&record).unwrap();
    archive.finish().unwrap();
    let cve = fs::read(&cve_path).unwrap();
    let asset = json!({"date":"2099-01-02","asset":"2099-01-02_all_CVEs_at_midnight.zip.zip",
        "url":"https://github.com/CVEProject/cvelistV5/releases/download/cve_2099-01-02_1200Z/2099-01-02_all_CVEs_at_midnight.zip.zip",
        "size":cve.len(),"sha256":digest(&cve)});
    fs::write(
        seed.join("cve-baseline.json"),
        serde_json::to_vec(&asset).unwrap(),
    )
    .unwrap();
    let oval_name = "windows-smb-signing.oval.xml";
    fs::write(
        seed.join(oval_name),
        include_bytes!("../../checks/windows-smb-signing.oval.xml"),
    )
    .unwrap();
    let mut files = serde_json::Map::new();
    for name in [
        "bdu.zip",
        "bda.zip",
        "cve-baseline.zip",
        "cve-baseline.json",
        oval_name,
    ] {
        let data = fs::read(seed.join(name)).unwrap();
        files.insert(
            name.into(),
            json!({"sha256":digest(&data),"bytes":data.len()}),
        );
    }
    let manifest = json!({"cve":asset,"oval":{"windows-smb-signing":{"platform":"windows","file":oval_name,
        "origin":"AuditLedger","timestamp":"2026-11-28T00:00:00Z","rules":2}},"files":files});
    fs::write(
        seed.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(Some(_))) {
            return;
        }
        #[cfg(windows)]
        let _ = Command::new("taskkill.exe")
            .args(["/PID", &self.0.id().to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        #[cfg(not(windows))]
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn service(install: &Path, data: &Path, component: &str, log: &Path) -> ChildGuard {
    let output = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .unwrap();
    let errors = output.try_clone().unwrap();
    let child = Command::new(install.join("auditledger-server.exe"))
        .arg("install-service")
        .arg(data)
        .arg(component)
        .stdout(output)
        .stderr(errors)
        .spawn()
        .unwrap();
    ChildGuard(child)
}

fn log(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| format!("log unavailable: {error}"))
}

fn readiness(port: u16) -> Option<Vec<u8>> {
    let stream = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(250),
    )
    .ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut stream = std::io::BufReader::new(stream);
    stream
        .get_mut()
        .write_all(
            format!("GET /readyz HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .ok()?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response).ok()?;
    response.starts_with(b"HTTP/1.1 200").then_some(response)
}

fn ports() -> (u16, u16, std::net::SocketAddr) {
    let database = TcpListener::bind("127.0.0.1:0").unwrap();
    let web = TcpListener::bind("127.0.0.1:0").unwrap();
    // Leave the host installation and its TLS listener alone.
    let agents = (3..20)
        .find_map(|suffix| TcpListener::bind((std::net::Ipv4Addr::new(127, 0, 0, suffix), 443)).ok())
        .expect("no available agent loopback endpoint");
    let result = (
        database.local_addr().unwrap().port(),
        web.local_addr().unwrap().port(),
        agents.local_addr().unwrap(),
    );
    drop((database, web, agents));
    result
}

#[test]
#[ignore = "requires AUDITLEDGER_QA_PG_BIN, AUDITLEDGER_QA_AGE_DIR and the release audit-worker"]
fn native_postgres_clean_installation_boots_and_checks_readiness() {
    let directory = tempfile::Builder::new()
        .prefix("auditledger-native-postgres-")
        .tempdir()
        .unwrap();
    let root = directory.path();
    let install = root.join("install");
    let data = root.join("data");
    let binary = Path::new(env!("CARGO_BIN_EXE_auditledger-server"));
    fs::create_dir_all(install.join("age")).unwrap();
    fs::copy(binary, install.join("auditledger-server.exe")).unwrap();
    let worker = binary.with_file_name("audit-worker.exe");
    assert!(
        worker.is_file(),
        "build audit-worker before this acceptance test"
    );
    fs::copy(&worker, install.join("audit-worker.exe")).unwrap();
    let library = binary.with_file_name("audit_worker.dll");
    if library.is_file() {
        fs::copy(library, install.join("audit_worker.dll")).unwrap();
    }
    let age = PathBuf::from(
        std::env::var_os("AUDITLEDGER_QA_AGE_DIR").expect("set AUDITLEDGER_QA_AGE_DIR"),
    );
    fs::copy(age.join("age.exe"), install.join("age/age.exe")).unwrap();
    fs::copy(
        age.join("age-keygen.exe"),
        install.join("age/age-keygen.exe"),
    )
    .unwrap();
    let pg = PathBuf::from(
        std::env::var_os("AUDITLEDGER_QA_PG_BIN").expect("set AUDITLEDGER_QA_PG_BIN"),
    );
    let pg_root = pg.parent().unwrap();
    for name in ["bin", "lib", "share"] {
        copy_tree(&pg_root.join(name), &install.join("postgres").join(name));
    }
    seed_catalogs(&install);
    let (db_port, web_port, agent) = ports();
    // Сетевые настройки являются локальными входными данными процесса; вывод команд никогда не содержит учётных данных.
    let prepared = Command::new(install.join("auditledger-server.exe"))
        .arg("install-prepare")
        .arg(&data)
        .args([
            "--db-port",
            &db_port.to_string(),
            "--web-port",
            &web_port.to_string(),
        ])
        .env("AUDIT_INSTALL_AGENT_ADDRESS", agent.ip().to_string())
        .env("AUDIT_INSTALL_AGENT_FALLBACK_PORT", "0")
        .output()
        .unwrap();
    assert!(
        prepared.status.success(),
        "{}",
        String::from_utf8_lossy(&prepared.stderr)
    );

    let mut children = Vec::new();
    children.push(service(
        &install,
        &data,
        "database",
        &root.join("database.log"),
    ));
    let initialized = run(&install, &["install-initialize", data.to_str().unwrap()]);
    assert!(
        initialized.status.success(),
        "database: {}\ninitialize: {}\n{}",
        log(&root.join("database.log")),
        String::from_utf8_lossy(&initialized.stdout),
        String::from_utf8_lossy(&initialized.stderr)
    );
    let owner: Value =
        serde_json::from_slice(&fs::read(data.join("admin/owner.json")).unwrap()).unwrap();
    for secret in [
        owner["owner_password"].as_str().unwrap(),
        owner["runtime_password"].as_str().unwrap(),
    ] {
        assert!(!String::from_utf8_lossy(&initialized.stdout).contains(secret));
        assert!(!String::from_utf8_lossy(&initialized.stderr).contains(secret));
    }
    let dsn = format!(
        "host=127.0.0.1 port={} dbname=audit_ledger user=audit_owner password={} connect_timeout=4",
        db_port,
        owner["owner_password"].as_str().unwrap()
    );
    let mut database = postgres::Client::connect(&dsn, postgres::NoTls).unwrap();
    let migrations: i64 = database
        .query_one("SELECT count(*) FROM schema_migrations", &[])
        .unwrap()
        .get(0);
    assert!(migrations >= 49);
    for source in ["bdu", "bda", "cve"] {
        let count: i32 = database.query_one("SELECT r.record_count FROM catalog_sources s JOIN catalog_revisions r ON r.id=s.active_revision WHERE s.name=$1", &[&source]).unwrap().get(0);
        assert_eq!(
            count, 1,
            "synthetic {source} import must contain exactly one record"
        );
    }
    let runtime: Value =
        serde_json::from_slice(&fs::read(data.join("app/runtime.json")).unwrap()).unwrap();
    let mut application = postgres::Client::connect(
        runtime["AUDIT_DATABASE_URL"].as_str().unwrap(),
        postgres::NoTls,
    )
    .unwrap();
    assert!(
        !application
            .query_one(
                "SELECT has_table_privilege('schema_migrations', 'DELETE')",
                &[]
            )
            .unwrap()
            .get::<_, bool>(0)
    );
    drop(application);
    let help = run(&install, &["install-cli", data.to_str().unwrap(), "--help"]);
    assert!(
        help.status.success(),
        "{}",
        String::from_utf8_lossy(&help.stderr)
    );
    assert!(String::from_utf8_lossy(&help.stdout).contains("install-prepare"));

    children.push(service(&install, &data, "serve", &root.join("serve.log")));
    let deadline = Instant::now() + Duration::from_secs(60);
    let response = loop {
        if let Some(response) = readiness(web_port) {
            break response;
        }
        if let Some(status) = children.last_mut().unwrap().0.try_wait().unwrap() {
            panic!(
                "web service exited with {status}: {}",
                log(&root.join("serve.log"))
            );
        }
        assert!(
            Instant::now() < deadline,
            "readiness timed out: {}",
            log(&root.join("serve.log"))
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(String::from_utf8_lossy(&response).contains("\"status\":\"ready\""));
    let ca =
        native_tls::Certificate::from_pem(&fs::read(data.join("app/agent-tls/ca.pem")).unwrap())
            .unwrap();
    let tls = native_tls::TlsConnector::builder()
        .add_root_certificate(ca)
        .build()
        .unwrap();
    let stream = TcpStream::connect_timeout(&agent, Duration::from_secs(3)).unwrap();
    let channel = tls.connect(&agent.ip().to_string(), stream).unwrap();
    drop(channel);
    children.push(service(
        &install,
        &data,
        "scheduler",
        &root.join("scheduler.log"),
    ));
    children.push(service(&install, &data, "worker", &root.join("worker.log")));
    let client: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .into();
    let body = serde_json::to_vec(&json!({"protocol":audit_worker::PROTOCOL,"engine_version":audit_worker::ENGINE,"worker":"native-installer-acceptance"})).unwrap();
    let lease = loop {
        let result = client
            .post(format!("http://127.0.0.1:{web_port}/internal/v1/lease"))
            .header(
                "Authorization",
                &format!("Bearer {}", runtime["AUDIT_WORKER_TOKEN"].as_str().unwrap()),
            )
            .header("Content-Type", "application/json")
            .send(body.as_slice());
        if let Ok(response) = result {
            break response;
        }
        assert!(
            Instant::now() < deadline,
            "worker API did not become ready: {}",
            log(&root.join("serve.log"))
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(lease.status().is_success());
    for child in &mut children {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "a native service exited unexpectedly"
        );
    }
    drop(database);
    while children.len() > 1 {
        drop(children.pop());
    }
    let stopped = Command::new(install.join("postgres/bin/pg_ctl.exe"))
        .arg("-D")
        .arg(data.join("database/cluster"))
        .args(["-m", "fast", "-w", "-t", "30", "stop"])
        .status()
        .unwrap();
    assert!(stopped.success());
    drop(children);
    directory.close().unwrap();
    eprintln!("Native installer acceptance passed. Temporary database and services removed.");
}
