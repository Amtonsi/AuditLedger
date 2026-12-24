"""Настраивает изолированную установку Windows и запускает входящие в комплект службы."""

import argparse
import hashlib
import json
import logging
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from psycopg.conninfo import make_conninfo

from auditledger import catalog, cve_baseline, oval_fstec, oval_profiles, snapshot_storage
from auditledger.db import migrate, provision_runtime
from auditledger.sources import cve


INSTALL = Path(__file__).resolve().parent
POSTGRES = INSTALL / "postgres" / "bin"
SEED = INSTALL / "catalogs"
WEB_PORT = 8080
DB_PORT = 55436


def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def checked(path, expected):
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != expected:
        raise ValueError(f"Integrity check failed for {path.name}.")


def connection(config, user):
    prefix = "owner" if user == "audit_owner" else "runtime"
    return make_conninfo(host="127.0.0.1", port=config["db_port"], dbname="audit_ledger",
                         user=user, password=config[f"{prefix}_password"], connect_timeout=4)


def age_recipient(label, data):
    keygen = INSTALL / "age" / "age-keygen.exe"
    identity = data / "admin" / f"{label}.agekey"
    subprocess.run([keygen, "-o", identity], check=True, capture_output=True)
    recipient = subprocess.check_output([keygen, "-y", identity]).decode("ascii")
    path = data / "app" / f"{label}.recipients"
    path.write_text(recipient, encoding="ascii")
    return str(path)


def prepare(data, db_port, web_port, online=False):
    from auditledger import server_certificates
    from ipaddress import ip_address

    fallback = os.getenv("AUDIT_INSTALL_AGENT_FALLBACK_PORT", "8443")
    if (not 1 <= len(fallback) <= 5 or not fallback.isascii() or not fallback.isdecimal() or not 0 <= int(fallback) <= 65535
            or int(fallback) in (443, web_port)):
        raise ValueError("AUDIT_INSTALL_AGENT_FALLBACK_PORT требует отдельный порт или 0 для отключения.")
    for branch in ("admin", "database", "app"):
        (data / branch).mkdir(exist_ok=True)
    reports = data / "app" / "reports"
    (reports / "scheduled").mkdir(parents=True, exist_ok=True)
    node_sources = data / "app" / "node-sources.json"
    if not node_sources.exists():
        write_json(node_sources, {"collections": [], "sources": []})
    config = {"db_port": db_port, "web_port": web_port, "owner_password": secrets.token_urlsafe(40),
              "runtime_password": secrets.token_urlsafe(40)}
    (data / "database" / "init-password.txt").write_text(config["owner_password"] + "\n", encoding="ascii")
    write_json(data / "database" / "postgres.json", {"port": db_port})
    write_json(data / "admin" / "owner.json", config)

    for name in ("snapshots.key", "mfa.key"):
        snapshot_storage.create_key(data / "app" / name)
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    public = key.public_key()
    trust = data / "app" / "oval-trust"
    trust.mkdir()
    (data / "admin" / "oval-signing.pem").write_bytes(private)
    fingerprint = hashlib.sha256(public.public_bytes_raw()).hexdigest()
    (trust / f"{fingerprint}.pem").write_bytes(
        public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    agent_ip = ip_address(os.getenv("AUDIT_INSTALL_AGENT_ADDRESS", "127.0.0.1"))
    if agent_ip.version != 4 or not (agent_ip.is_private or agent_ip.is_loopback) or agent_ip.is_unspecified:
        raise ValueError("Укажите частный IPv4 для канала агентов в AUDIT_INSTALL_AGENT_ADDRESS.")
    agent_tls = data / "app" / "agent-tls"
    if not agent_tls.exists():
        server_certificates.initialize(agent_tls, str(agent_ip))
    elif (agent_tls / "address").read_text(encoding="ascii").strip() != str(agent_ip):
        raise ValueError("Адрес канала агентов отличается от установленного сертификата.")
    env = {
        "AUDIT_DATABASE_URL": connection(config, "audit_runtime"),
        "AUDIT_HTTP_ADDR": f"127.0.0.1:{web_port}",
        "AUDIT_AGENT_HTTPS_ADDR": f"{agent_ip}:443",
        "AUDIT_MANAGED_TLS_DIR": str(agent_tls),
        "AUDIT_WORKER_TOKEN": secrets.token_urlsafe(32),
        "AUDIT_INVENTORY_ENCRYPTION_KEY_FILE": str(data / "app" / "snapshots.key"),
        "AUDIT_INVENTORY_ENCRYPTION_REQUIRED": "1",
        "AUDIT_MFA_KEY_FILE": str(data / "app" / "mfa.key"),
        "AUDIT_ADMIN_MFA_REQUIRED": "0",
        "AUDIT_AGE_BINARY": str(INSTALL / "age" / "age.exe"),
        "AUDIT_EXPORT_ENCRYPTION_REQUIRED": "1",
        "AUDIT_EXPORT_RECIPIENTS_FILE": age_recipient("reports", data),
        "AUDIT_REPORT_EXPORT_ROOT": str(reports),
        "AUDIT_NODE_SOURCES_FILE": str(node_sources),
        "AUDIT_BACKUP_RECIPIENTS_FILE": age_recipient("backups", data),
        "AUDIT_UPDATE_INBOX": str(data / "app" / "updates"),
        "AUDIT_UPDATE_ROOT": str(data / "app" / "state"),
        "AUDIT_SHARED_PROJECTS": "1",
        "AUDIT_CVE_CACHE_DIR": str(data / "app" / "updates" / "cve"),
        "AUDIT_OVAL_TRUST_DIR": str(trust),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
    }
    if int(fallback):
        env["AUDIT_AGENT_FALLBACK_PORT"] = str(int(fallback))
    if online:
        env["AUDIT_INITIAL_CATALOG_REFRESH"] = "1"
    for name in ("bdu", "bda", "cve", "nvd-cve", "nvd-cpe", "nvd-match", "oval", "software"):
        (data / "app" / "updates" / name).mkdir(parents=True)
    write_json(data / "app" / "runtime.json", env)


def init_database(data):
    database = data / "database"
    cluster = database / "cluster"
    config = read_json(database / "postgres.json")
    if not (cluster / "PG_VERSION").is_file():
        password_file = database / "init-password.txt"
        subprocess.run([POSTGRES / "initdb.exe", "-D", cluster, "-U", "audit_owner",
                        "-A", "scram-sha-256", "--encoding=UTF8", "--no-locale",
                        f"--pwfile={password_file}"], check=True)
        with (cluster / "postgresql.conf").open("a", encoding="ascii") as stream:
            stream.write(f"\nlisten_addresses='127.0.0.1'\nport={config['port']}\npassword_encryption='scram-sha-256'\n")
        password_file.unlink()
    return subprocess.call([POSTGRES / "postgres.exe", "-D", cluster])


def open_database(config):
    dsn = make_conninfo(connection(config, "audit_owner"), dbname="postgres", connect_timeout=2)
    for _ in range(90):
        try:
            return psycopg.connect(dsn, autocommit=True)
        except psycopg.OperationalError:
            time.sleep(1)
    raise RuntimeError("PostgreSQL did not start. Review the database log.")


def import_catalogs(data, online):
    env = read_json(data / "app" / "runtime.json")
    os.environ.update(env)
    os.environ["AUDIT_OVAL_SIGNING_KEY"] = str(data / "admin" / "oval-signing.pem")
    stage = data / "app" / "updates"
    manifest = read_json(SEED / "manifest.json")
    for name, entry in manifest["files"].items():
        checked(SEED / name, entry["sha256"])
    result = {}
    for source in ("bdu", "bda", "cve"):
        print(f"Importing bundled {source.upper()} catalog…", flush=True)
        if source == "cve":
            asset = cve.verified_metadata(read_json(SEED / "cve-baseline.json"))
            result[source] = cve_baseline.update(stage / source, mirrored=(SEED / "cve-baseline.zip", asset))
        else:
            result[source] = catalog.update(source, SEED / f"{source}.zip")
        print(f"{source.upper()}: {result[source]['records']} records committed.", flush=True)
    result["oval"] = {}
    for profile, item in manifest["oval"].items():
        print(f"Installing OVAL profile {profile}…", flush=True)
        destination = stage / "oval" / f"{profile}.zip"
        if online and profile in oval_profiles.PRESETS:
            try:
                subprocess.run([sys.executable, "-m", "auditledger", "oval-fetch", profile, destination],
                               timeout=75, check=True)
            except (OSError, subprocess.SubprocessError) as exc:
                print(f"OVAL {profile}: online refresh unavailable ({type(exc).__name__}).", flush=True)
        if not destination.is_file():
            oval_profiles.pack(profile, item["platform"], (SEED / item["file"]).read_bytes(), destination,
                               origin=item["origin"])
        result["oval"][profile] = oval_profiles.install(destination, data / "app" / "state")
    if item := manifest.get("fstec_oval"):
        destination = data / "app" / "state"
        result["fstec_oval"] = oval_fstec.import_archive(SEED / item["file"], destination,
                                                        expected_sha256=item["sha256"])
    write_json(data / "admin" / "catalog-results.json", result)


def initialize(data, online):
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(message)s")
    logging.getLogger(cve_baseline.__name__).setLevel(logging.INFO)
    config = read_json(data / "admin" / "owner.json")
    with open_database(config) as db:
        present = db.execute("SELECT 1 FROM pg_database WHERE datname = 'audit_ledger'").fetchone()
        if not present:
            db.execute("CREATE DATABASE audit_ledger")
    os.environ["AUDIT_DATABASE_URL"] = connection(config, "audit_owner")
    migrate()
    with psycopg.connect(os.environ["AUDIT_DATABASE_URL"], row_factory=psycopg.rows.dict_row) as db:
        provision_runtime(db, config["runtime_password"])
    import_catalogs(data, online)


def service(data, component):
    env = {**os.environ, **read_json(data / "app" / "runtime.json")}
    env.setdefault("AUDIT_NATIVE_WINDOWS_RANGES", str(INSTALL / "audit_worker.dll"))
    command = [sys.executable, "-m", "auditledger", component]
    if component == "worker":
        command = [INSTALL / "audit-worker.exe", "serve"]
    for _ in range(90):
        try:
            with psycopg.connect(env["AUDIT_DATABASE_URL"]) as db:
                db.execute("SELECT 1 FROM schema_migrations LIMIT 1")
            return subprocess.call(command, env=env, cwd=INSTALL / "app")
        except psycopg.OperationalError:
            time.sleep(1)
    raise RuntimeError("Application start timed out while waiting for PostgreSQL.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "database", "initialize", "serve", "scheduler", "worker", "cli"))
    parser.add_argument("data", type=Path)
    parser.add_argument("--db-port", type=int, default=DB_PORT)
    parser.add_argument("--web-port", type=int, default=WEB_PORT)
    parser.add_argument("--online", action="store_true")
    args, command = parser.parse_known_args()
    if args.action != "cli" and command:
        parser.error("unexpected arguments")
    if args.action == "prepare":
        prepare(args.data, args.db_port, args.web_port, args.online)
    elif args.action == "database":
        return init_database(args.data)
    elif args.action == "initialize":
        initialize(args.data, args.online)
    elif args.action == "cli":
        env = {**os.environ, **read_json(args.data / "app" / "runtime.json")}
        if command and command[0] == "backup-encrypted":
            # pg_dump должен читать не только данные таблиц, но и последовательности. Служебной
            # роли намеренно предоставлено только право USAGE на последовательности приложения.
            owner = read_json(args.data / "admin" / "owner.json")
            env["AUDIT_DATABASE_URL"] = connection(owner, "audit_owner")
        env["AUDIT_OVAL_SIGNING_KEY"] = str(args.data / "admin" / "oval-signing.pem")
        env["PATH"] = str(POSTGRES) + os.pathsep + env.get("PATH", "")
        return subprocess.call([sys.executable, "-m", "auditledger", *command], env=env, cwd=INSTALL / "app")
    else:
        return service(args.data, args.action)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
