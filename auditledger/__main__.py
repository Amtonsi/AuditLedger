import argparse
import getpass
import json
import os
import re
import secrets
import socket
import ssl
import sys
from contextlib import ExitStack
from pathlib import Path
from threading import Thread
from uuid import UUID

import psycopg

from . import auth, catalog, collect, http_settings, queue, server_jobs, training
from .db import ROOT, connect, migrate, provision_runtime, web_pool


def setup_user(username):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{2,64}", username):
        raise ValueError("Username must be 2–64 ASCII letters, numbers, dots, underscores or dashes")
    password = getpass.getpass("Password: ")
    auth.validate_new_password(username, password, getpass.getpass("Repeat password: "))
    with connect() as db:
        db.execute("INSERT INTO users(username, password_hash) VALUES (%s, %s)",
                   (username, auth.make_password(password)))


def add_project(name, administrator, *, simulated=False):
    with connect() as db:
        user = db.execute("SELECT id FROM users WHERE username = %s", (administrator,)).fetchone()
        if not user:
            raise ValueError("Administrator account does not exist")
        return auth.create_project(db, name, user["id"], training=simulated)


def grant_role(project, username, role):
    with connect() as db:
        user = db.execute("SELECT id FROM users WHERE username = %s", (username,)).fetchone()
        if not user:
            raise ValueError("Account does not exist")
        db.execute("""
            INSERT INTO memberships VALUES (%s, %s, %s) ON CONFLICT (project_id, user_id)
            DO UPDATE SET role = EXCLUDED.role
        """, (project, user["id"], role))
        db.execute("""
            INSERT INTO audit_events(project_id, event, object_id) VALUES (%s, %s, %s)
        """, (project, "role_assigned:" + role, user["id"]))


def save_snapshot(snapshot, path):
    path.write_text(snapshot.model_dump_json(indent=2) + "\n", encoding="utf-8", newline="\n")


def export_contracts():
    from .app import app
    from .model import Snapshot

    target = ROOT / "contracts"
    for name, spec in (("openapi.json", app.openapi()), ("snapshot-v1.schema.json", Snapshot.model_json_schema())):
        (target / name).write_text(
            json.dumps(spec, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n",
        )


def serve(address):
    import uvicorn
    from . import endpoint_channel, server_certificates

    ip, port = http_settings.listener(address)
    cert, key = http_settings.certificate_files()
    if not ip.is_loopback and not cert:
        raise ValueError("Для сетевого адреса AuditLedger требуется сертификат TLS.")
    if cert and not all(Path(file).is_file() for file in (cert, key)):
        raise ValueError("Сертификат TLS или файл ключа не найден.")
    agent_address = os.getenv("AUDIT_AGENT_HTTPS_ADDR")
    fallback_port = http_settings.agent_fallback_port()
    if agent_address:
        root = server_certificates.directory()
        if root is None:
            raise ValueError("Для канала агентов настройте AUDIT_MANAGED_TLS_DIR.")
        agent_ip, agent_port = http_settings.listener(agent_address)
        if (agent_ip, agent_port) == (ip, port):
            raise ValueError("Интерфейс и канал агентов должны слушать разные порты или адреса.")
        if cert and (agent_ip, agent_port) == http_settings.worker_listener():
            raise ValueError("Канал агентов и локальный API исполнителя должны слушать разные порты или адреса.")
        if str(agent_ip) != server_certificates.status()["address"]:
            raise ValueError("Адрес канала агентов должен совпадать с адресом сертификата.")
        if fallback_port and ((agent_ip, fallback_port) in ((ip, port), (agent_ip, agent_port)) or
                              (cert and (agent_ip, fallback_port) == http_settings.worker_listener())):
            raise ValueError("Резервный канал агентов требует отдельный порт.")
        agent_cert, agent_key = server_certificates.certificate_files(root)
        config = uvicorn.Config("auditledger.app:agent_application", lifespan="off", proxy_headers=False,
                                http=http_settings.ConnectionCleanupProtocol,
                                ssl_certfile=agent_cert, ssl_keyfile=agent_key, server_header=False)
        config.load()
        config.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
        config.ssl.set_servername_callback(server_certificates.use_current_context)
        with ExitStack() as stack:
            connection = stack.enter_context(socket.socket(socket.AF_INET6 if agent_ip.version == 6 else socket.AF_INET))
            connection.bind((str(agent_ip), agent_port))
            if fallback_port:
                endpoint_channel.serve_in_thread(stack, agent_ip, fallback_port, agent_cert, agent_key)
            agent_server = uvicorn.Server(config)
            agent_thread = Thread(target=agent_server.run, kwargs={"sockets": [connection]}, daemon=True)
            agent_thread.start()
            try:
                serve_web(ip, port, cert, key, managed_tls=False)
            finally:
                agent_server.should_exit = True
                agent_thread.join(timeout=5)
        return
    serve_web(ip, port, cert, key, managed_tls=server_certificates.directory() is not None)


def serve_web(ip, port, cert, key, *, managed_tls):
    import uvicorn
    from . import server_certificates

    if not cert:
        uvicorn.run("auditledger.app:application", host=str(ip), port=port, proxy_headers=False,
                    http=http_settings.ConnectionCleanupProtocol, server_header=False)
        return
    worker_ip, worker_port = http_settings.worker_listener()
    if (ip, port) == (worker_ip, worker_port):
        raise ValueError("Выберите разные порты HTTPS и локального API исполнителя.")
    with socket.socket(socket.AF_INET6 if worker_ip.version == 6 else socket.AF_INET) as worker_socket:
        worker_socket.bind((str(worker_ip), worker_port))
        worker = uvicorn.Server(uvicorn.Config("auditledger.app:worker_application", proxy_headers=False,
                                               http=http_settings.ConnectionCleanupProtocol,
                                               lifespan="off", access_log=False, server_header=False))
        worker_thread = Thread(target=worker.run, kwargs={"sockets": [worker_socket]}, daemon=True)
        worker_thread.start()
        try:
            tls_config = uvicorn.Config("auditledger.app:application", host=str(ip), port=port, proxy_headers=False,
                                        http=http_settings.ConnectionCleanupProtocol,
                                        ssl_certfile=cert, ssl_keyfile=key, server_header=False)
            tls_config.load()
            if managed_tls:
                tls_config.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
                tls_config.ssl.set_servername_callback(server_certificates.use_current_context)
            uvicorn.Server(tls_config).run()
        finally:
            worker.should_exit = True
            worker_thread.join(timeout=5)


def main():
    from . import mfa, oval_profiles, protected_files, snapshot_storage, update_mirror

    parser = argparse.ArgumentParser(prog="auditledger")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("scheduler", "serve", "worker-token", "export-contracts"):
        commands.add_parser(name)
    tls_init = commands.add_parser("init-managed-tls", help="Create an internal CA and HTTPS certificate")
    tls_init.add_argument("directory", type=Path)
    tls_init.add_argument("address")
    migration = commands.add_parser("migrate")
    migration.add_argument("--provision-runtime", action="store_true")
    storage_key = commands.add_parser("inventory-storage-key", help="Create a key for managed snapshot encryption")
    storage_key.add_argument("output", type=Path)
    commands.add_parser("inventory-protect", help="Encrypt existing managed inventory snapshots")
    mfa_key = commands.add_parser("mfa-key", help="Create a separate AES-256 key for MFA seeds")
    mfa_key.add_argument("output", type=Path)
    mfa_prepare = commands.add_parser("mfa-prepare", help="Prepare enrollment in an operator-only file")
    mfa_prepare.add_argument("username")
    mfa_prepare.add_argument("output", type=Path)
    mfa_prepare.add_argument("--replace", action="store_true")
    backup = commands.add_parser("backup-encrypted", help="Stream PostgreSQL to a new age-encrypted backup")
    backup.add_argument("output", type=Path)
    backup.add_argument("--pg-bin", type=Path)
    restore = commands.add_parser("restore-encrypted", help="Restore an authenticated age backup to an empty database")
    restore.add_argument("backup", type=Path)
    restore.add_argument("--identity", required=True, type=Path)
    restore.add_argument("--pg-bin", type=Path)
    user = commands.add_parser("user-add")
    user.add_argument("username")
    server_admin = commands.add_parser("server-admin")
    server_admin.add_argument("username")
    server_admin.add_argument("--revoke", action="store_true")
    for name in ("user-disable", "user-enable"):
        account = commands.add_parser(name)
        account.add_argument("username")
    event_log = commands.add_parser("security-events")
    event_log.add_argument("--limit", type=int, default=50)
    project = commands.add_parser("project-add")
    project.add_argument("name")
    project.add_argument("administrator")
    project.add_argument("--training", action="store_true")
    grant = commands.add_parser("grant")
    grant.add_argument("project", type=UUID)
    grant.add_argument("username")
    grant.add_argument("role", choices=auth.ROLES)
    snapshot = commands.add_parser("capture")
    snapshot.add_argument("output", type=Path)
    local_windows = commands.add_parser("local-windows-audit", help="Audit this Windows host without remote access")
    local_windows.add_argument("output", type=Path)
    local_windows.add_argument("--format", choices=("html", "pdf", "json"), default="pdf")
    legacy = commands.add_parser("legacy-windows-inventory", help="Validate a Windows Script Host inventory")
    legacy.add_argument("input", type=Path)
    legacy.add_argument("output", type=Path)
    legacy.add_argument("--assess-applications", action="store_true")
    legacy.add_argument("--oval-definitions", type=Path)
    legacy.add_argument("--oval-system-characteristics", type=Path)
    publisher = commands.add_parser("publish-node-report")
    publisher.add_argument("file", type=Path)
    publisher.add_argument("directory", type=Path)
    publisher.add_argument("--platform", required=True, choices=("windows", "linux"))
    publisher.add_argument("--format", required=True, choices=("inventory", "oval-results", "oval-syschar",
                                                              "windows-snapshot"))
    publisher.add_argument("--scope")
    publisher.add_argument("--address")
    publisher.add_argument("--signing-key", type=Path)
    publisher.add_argument("--project", type=UUID)
    publisher.add_argument("--source-id")
    publisher.add_argument("--expected-hostname", help="Verify a recent Windows snapshot against the bound host")
    publisher.add_argument("--gzip", action="store_true", help="Publish a compressed, signed Windows snapshot")
    key = commands.add_parser("node-signing-key", help="Create a local Ed25519 key for report publication")
    key.add_argument("private_key", type=Path)
    key.add_argument("--name", required=True)
    scanoval = commands.add_parser("scanoval-import", help="Extract and verify the Astra Linux SE 1.8 OVAL rules")
    scanoval.add_argument("archive", type=Path)
    scanoval.add_argument("directory", type=Path)
    scanoval.add_argument("--spki-sha256", required=True)
    simulated = commands.add_parser("simulate")
    simulated.add_argument("scenario", choices=("baseline", "public-firewall-disabled", "public-firewall-unreadable"))
    simulated.add_argument("output", type=Path)
    for name in ("catalog-fetch", "catalog-import", "catalog-refresh"):
        source = commands.add_parser(name)
        source.add_argument("source", choices=catalog.SOURCES)
        source.add_argument("package", type=Path)
        if name != "catalog-import":
            source.add_argument("--nvd-pages", type=int, default=1)
            source.add_argument("--nvd-page-size", type=int, default=1)
    public_bases = commands.add_parser("catalog-fetch-bases", help="Download the official BDU, BDA and CVE data")
    public_bases.add_argument("directory", type=Path)
    public_bases.add_argument("--source", action="append", choices=catalog.PUBLIC_BASES)
    baseline = commands.add_parser("catalog-import-baseline", help="Publish a verified daily CVE archive")
    baseline.add_argument("archive", type=Path)
    baseline.add_argument("metadata", type=Path)
    mirror = commands.add_parser("mirror-refresh", help="Refresh signed packages in the local update mirror")
    mirror.add_argument("directory", type=Path)
    mirror.add_argument("source", choices=catalog.PUBLIC_BASES)
    mirror_pack = commands.add_parser("mirror-add", help="Publish a local OVAL or AuditLedger release in the mirror")
    mirror_pack.add_argument("directory", type=Path)
    mirror_pack.add_argument("kind", choices=("oval", "software"))
    mirror_pack.add_argument("package", type=Path)
    oval_pack = commands.add_parser("oval-pack", help="Sign a local OVAL Definitions profile")
    oval_pack.add_argument("profile")
    oval_pack.add_argument("platform", choices=("windows", "linux"))
    oval_pack.add_argument("definitions", type=Path)
    oval_pack.add_argument("output", type=Path)
    oval_fetch = commands.add_parser("oval-fetch", help="Fetch and sign a vendor OVAL profile")
    oval_fetch.add_argument("profile", choices=oval_profiles.PRESETS)
    oval_fetch.add_argument("output", type=Path)
    fstec = commands.add_parser("oval-fstec-import", help="Import the pinned multipart FSTEC Windows OVAL ZIP")
    fstec.add_argument("archive", type=Path)
    fstec.add_argument("--sha256", required=True)
    commands.add_parser("oval-fstec-update", help="Fetch and import Windows OVAL from BDU FSTEC")
    package = commands.add_parser("catalog-pack")
    package.add_argument("source", choices=catalog.SOURCES)
    package.add_argument("package", type=Path)
    package.add_argument("--document", nargs=2, action="append", required=True, metavar=("URL", "FILE"))
    revert = commands.add_parser("catalog-rollback")
    revert.add_argument("source", choices=catalog.SOURCES)
    revert.add_argument("revision", type=UUID)
    release = commands.add_parser("software-pack", help="Create a signed server release from the checkout")
    release.add_argument("output", type=Path)
    select = commands.add_parser("software-activate", help="Select a prepared signed server release")
    select.add_argument("version")
    runner = commands.add_parser("software-run", help="Start a command from the selected signed release")
    runner.add_argument("action", choices=("migrate", "scheduler", "serve"))
    args = parser.parse_args()
    try:
        match args.command:
            case "migrate":
                migrate()
                if args.provision_runtime:
                    with connect() as db:
                        provision_runtime(db, os.getenv("AUDIT_DB_APP_PASSWORD", ""))
            case "user-add":
                setup_user(args.username)
            case "mfa-key":
                snapshot_storage.create_key(args.output)
            case "mfa-prepare":
                mfa.prepare(args.username, args.output, replace=args.replace)
                print("Материалы MFA сохранены в указанном файле. Срок активации — 30 минут.")
            case "backup-encrypted":
                protected_files.backup(args.output, pg_bin=args.pg_bin)
                print("Зашифрованная резервная копия создана.")
            case "restore-encrypted":
                protected_files.restore(args.backup, args.identity, pg_bin=args.pg_bin)
                print("Зашифрованная резервная копия восстановлена в указанную БД.")
            case "server-admin":
                auth.set_server_admin(args.username, not args.revoke)
            case "user-disable" | "user-enable":
                auth.set_account_disabled(args.username, args.command == "user-disable")
            case "security-events":
                print(json.dumps(auth.security_events(args.limit), ensure_ascii=False, default=str))
            case "project-add":
                print(add_project(args.name, args.administrator, simulated=args.training))
            case "grant":
                grant_role(args.project, args.username, args.role)
            case "capture":
                save_snapshot(collect.capture(), args.output)
            case "local-windows-audit":
                from . import windows_local

                print(json.dumps(windows_local.export(args.output, args.format), ensure_ascii=False, default=str))
            case "legacy-windows-inventory":
                from .windows_legacy import import_capture

                report = import_capture(args.input, assess_applications=args.assess_applications,
                                        oval_definitions=args.oval_definitions, oval_facts=args.oval_system_characteristics)
                with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                    json.dump(report, stream, ensure_ascii=False, indent=2, default=str)
                    stream.write("\n")
            case "publish-node-report":
                from . import fleet_publish

                files = fleet_publish.publish(args.file, args.directory, args.platform, args.format,
                                              args.scope, args.address, signing_key=args.signing_key,
                                              project=args.project, source_id=args.source_id,
                                              expected_hostname=args.expected_hostname, gzip_output=args.gzip)
                for file in files:
                    print(file.name)
            case "node-signing-key":
                from . import export_signature

                print(export_signature.create_key(args.private_key, args.name).model_dump_json(indent=2))
            case "inventory-storage-key":
                from . import snapshot_storage

                snapshot_storage.create_key(args.output)
            case "inventory-protect":
                from . import snapshot_storage

                print(json.dumps({"protected": snapshot_storage.protect_existing()}))
            case "scanoval-import":
                from . import scanoval_archive

                imported = scanoval_archive.import_astra18(args.archive, args.directory, args.spki_sha256)
                print(json.dumps(imported, ensure_ascii=False, indent=2))
            case "simulate":
                save_snapshot(training.snapshot(args.scenario), args.output)
            case "scheduler":
                from . import retention

                for slot in server_jobs.PROJECT_SLOTS:
                    Thread(target=server_jobs.serve, name=f"server-operations-{slot}", daemon=True).start()
                Thread(target=server_jobs.serve, kwargs={"maintenance": True},
                       name="maintenance-operations", daemon=True).start()
                Thread(target=retention.serve, name="data-retention", daemon=True).start()
                queue.schedule()
            case "serve":
                with web_pool():
                    serve(os.getenv("AUDIT_HTTP_ADDR", http_settings.DEFAULT_ADDRESS))
            case "worker-token":
                print(secrets.token_urlsafe(32))
            case "export-contracts":
                export_contracts()
            case "init-managed-tls":
                from . import server_certificates

                server_certificates.initialize(args.directory, args.address)
            case "catalog-fetch":
                catalog.download(args.source, args.package, pages=args.nvd_pages, page_size=args.nvd_page_size)
            case "catalog-fetch-bases":
                failed = False
                for source in dict.fromkeys(args.source or catalog.PUBLIC_BASES):
                    print(f"Загрузка {source.upper()}…", file=sys.stderr, flush=True)
                    try:
                        result = catalog.download_base(source, args.directory)
                    except (ValueError, OSError) as exc:
                        print(f"{source.upper()}: {exc}", file=sys.stderr, flush=True)
                        failed = True
                    else:
                        print(json.dumps(result, ensure_ascii=False), flush=True)
                return int(failed)
            case "catalog-import":
                print(json.dumps(catalog.update(args.source, args.package)))
            case "catalog-import-baseline":
                from . import cve_baseline
                from .sources import cve
                from .sources.base import json_document

                asset = cve.verified_metadata(json_document(args.metadata.read_bytes()))
                print(json.dumps(cve_baseline.update(args.archive.parent, mirrored=(args.archive, asset))))
            case "mirror-refresh":
                print(json.dumps(update_mirror.refresh(args.directory, args.source)))
            case "mirror-add":
                extra = None
                if args.kind == "oval":
                    info, _, _ = oval_profiles.verified(args.package)
                    extra = {"profile": info["profile"]}
                else:
                    from . import software_release

                    software_release.inspect(args.package)
                print(json.dumps(update_mirror.publish(args.directory, args.kind, args.package, extra)))
            case "oval-pack":
                from . import oval

                with args.definitions.open("rb") as stream:
                    raw = stream.read(oval.MAX_DEFINITIONS_FILE + 1)
                print(json.dumps(oval_profiles.pack(args.profile, args.platform, raw, args.output)))
            case "oval-fetch":
                print(json.dumps(oval_profiles.fetch(args.profile, args.output)))
            case "oval-fstec-import" | "oval-fstec-update":
                from . import maintenance, oval_fstec

                rules_root = maintenance.root()
                info = (oval_fstec.fetch(rules_root) if args.command == "oval-fstec-update"
                        else oval_fstec.import_archive(args.archive, rules_root, expected_sha256=args.sha256.lower()))
                print(json.dumps(info))
            case "catalog-refresh":
                print(json.dumps(catalog.update(args.source, args.package, online=True,
                                                pages=args.nvd_pages, page_size=args.nvd_page_size)))
            case "catalog-pack":
                docs = ((Path(f).name, url, read_source(Path(f))) for url, f in args.document)
                catalog.write_package(args.package, args.source, "selection", docs)
            case "catalog-rollback":
                catalog.rollback(args.source, args.revision)
            case "software-pack":
                from . import software_release

                print(software_release.build(args.output))
            case "software-activate" | "software-run":
                from . import maintenance, software_release

                directory = maintenance.root() / "software"
                if args.command == "software-run":
                    return software_release.run(directory, args.action)
                print(json.dumps(software_release.activate(directory, args.version)))
    except (ValueError, OSError, psycopg.Error, KeyError, RuntimeError) as exc:
        print(f"Operation failed: {exc if isinstance(exc, (ValueError, RuntimeError)) else type(exc).__name__}",
              file=sys.stderr)
        return 1
    return 0


def read_source(path):
    with path.open("rb") as handle:
        data = handle.read(catalog.MAX_ARCHIVE + 1)
    if len(data) > catalog.MAX_ARCHIVE:
        raise ValueError("Source document exceeds size limit")
    return data


if __name__ == "__main__":
    raise SystemExit(main())
