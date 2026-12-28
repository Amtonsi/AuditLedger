"""Запрашивает строго определённый сбор данных только для чтения у вручную зарегистрированных агентов конечных узлов."""

import base64
import io
import logging
import re
import secrets
import time
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from types import SimpleNamespace
from uuid import UUID
from zipfile import ZIP_DEFLATED, ZipFile

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from fastapi import HTTPException, Request
from psycopg.errors import LockNotAvailable, QueryCanceled
from psycopg.types.json import Jsonb

from . import file_inventory, folder_snapshots, http_settings, managed_collectors, managed_inventory, node_identity, node_sources, server_certificates, snapshot_storage
from .db import ROOT, DatabaseUnavailable, connect
from .model import canonical, sha256
from .sources.base import CatalogError, json_document


POLL_PATH = "/api/v1/endpoint-agent/poll"
RESULT_PREFIX = "/api/v1/endpoint-agent/result/"
WAIT_SECONDS = 600
WINDOWS_WAIT_SECONDS = 2 * 60 * 60
DATABASE_POLL_GRACE_SECONDS = 45
RETRYABLE_DATABASE_ERRORS = (DatabaseUnavailable, LockNotAvailable, QueryCanceled)
LOG = logging.getLogger(__name__)
TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")
STATES = {
    "absent": "Агент не зарегистрирован. Выполнена попытка сбора по настроенным протоколам.",
    "offline": "Агент недоступен. Выполнена попытка сбора по настроенным протоколам.",
    "timeout": "Агент не передал снимок вовремя. Выполнена попытка сбора по настроенным протоколам.",
    "partial_timeout": "Срок сбора истёк. Сохранены данные, полученные от агента до истечения срока.",
    "received": "Снимок получен от агента по HTTPS.",
    "received_tls": "Снимок получен от агента по резервному TLS-каналу.",
    "file_scope": "Для выбранной области файлов применены настроенные протоколы.",
}


def enroll(db, project, asset, hostname, platform):
    try:
        node = ip_address(asset.strip())
    except ValueError as exc:
        raise CatalogError("Укажите частный IPv4-адрес узла.") from exc
    name = hostname.strip().rstrip(".")
    valid_name = node_identity.netbios_name(name) if platform == "windows" else node_identity.dns_name(name)
    if not valid_name or (platform == "windows" and "." in name):
        raise CatalogError("Укажите имя зарегистрированного узла.")
    if node.version != 4 or not any(node in network for network in managed_inventory.WEB_NETWORKS):
        raise CatalogError("Укажите частный IPv4-адрес узла.")
    credential = secrets.token_urlsafe(32)
    row = db.execute("""
        INSERT INTO endpoint_collectors (project_id, asset, hostname, platform, credential_sha256)
        VALUES (%s, %s, %s, %s, %s)
        ON CONFLICT (project_id, asset) DO UPDATE
        SET hostname = EXCLUDED.hostname, platform = EXCLUDED.platform, windows_version = NULL, detected_os = NULL,
            credential_sha256 = EXCLUDED.credential_sha256, last_seen = NULL, enabled = true
        RETURNING id
    """, (project, node, name, platform, sha256(credential.encode("ascii")))).fetchone()
    db.execute("""
        UPDATE endpoint_collection_requests SET status = 'expired', snapshot = NULL, snapshot_sha256 = NULL
        WHERE collector_id = %s AND status IN ('pending', 'leased', 'ready')
    """, (row["id"],))
    return row["id"], credential


def write_agent_files(archive, platform):
    files = ("collect_windows_snapshot.ps1", "windows_inventory.ps1", "windows_host_audit.ps1",
             "windows_system_files.ps1", "windows_local_accounts.ps1", "install_endpoint_agent.ps1")
    if platform == "windows":
        for filename in files:
            raw = (ROOT / "auditledger" / filename).read_bytes()
            archive.writestr(filename, raw if raw.startswith(b"\xef\xbb\xbf") else b"\xef\xbb\xbf" + raw)
        archive.writestr("auditledger-agent.exe",
                         (ROOT / "windows-agent" / "target" / "release" / "auditledger-agent.exe").read_bytes())
    elif platform == "linux":
        archive.writestr("auditledger-linux-agent", (
            ROOT / "linux-agent" / "target" / "x86_64-unknown-linux-gnu" / "release" / "auditledger-linux-agent"
        ).read_bytes())
        archive.writestr("linux_inventory.sh", managed_collectors.LINUX)
        archive.writestr("install_endpoint_agent_linux.sh",
                         (ROOT / "auditledger" / "install_endpoint_agent_linux.sh").read_bytes().replace(b"\r\n", b"\n"))
    else:
        raise ValueError("Unsupported agent platform.")


def bundle(agent_id, credential, hostname, platform):
    config = {"id": str(agent_id), "credential": credential, "hostname": hostname, "platform": platform}
    if fallback := http_settings.agent_fallback_port():
        config["fallback_port"] = fallback
    output = io.BytesIO()
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        write_agent_files(archive, platform)
        if platform == "windows":
            command = ("powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned "
                       "-File .\\install_endpoint_agent.ps1 -ServerAddress 192.168.152.1")
        else:
            command = "sudo sh install_endpoint_agent_linux.sh 192.168.152.1"
        if (managed := server_certificates.directory()) is not None:
            root = x509.load_pem_x509_certificate((managed / "ca.pem").read_bytes())
            config["server_ca"] = base64.b64encode(root.public_bytes(Encoding.DER)).decode("ascii")
        archive.writestr("agent.json", canonical(config))
        archive.writestr("README.txt", (
            f"Extract the private package on the approved computer and run:\n{command}\n"
            "Replace the example with the AuditLedger server IP address. The agent uses HTTPS on port 443. "
            "If enabled on the server, it also uses a separate TLS port from the enrollment profile. "
            "The address must match the server certificate SAN. The agent uses no client certificate. "
            "The agent checks the server with the public CA in its enrollment profile or with system trust. "
            "Keep the package private.\n"
        ))
    return output.getvalue()


def connection_histogram(db):
    rows = db.execute("""
        SELECT platform, count(*) AS total,
               count(*) FILTER (WHERE last_seen >= clock_timestamp() - interval '40 seconds') AS connected
        FROM endpoint_collectors WHERE enabled GROUP BY platform
    """).fetchall()
    grouped = {row["platform"]: row for row in rows}
    return [{**grouped.get(platform, {"total": 0, "connected": 0}), "label": label}
            for platform, label in (("windows", "Windows"), ("linux", "Linux"))]


def https_authorization(request: Request):
    if request.url.scheme != "https":
        raise HTTPException(400, "Для агента требуется HTTPS.")
    return request.headers.get("authorization", "")


def authenticate(request: Request):
    authorization = https_authorization(request)
    if getattr(request.state, "endpoint_collector", None) is not None:
        return request.state.endpoint_collector
    agent = authenticate_header(authorization)
    request.state.endpoint_collector = agent
    return agent


def credentials(value):
    prefix, _, presented = value.partition(" ")
    agent_text, _, credential = presented.partition(".")
    try:
        if prefix != "Bearer" or len(agent_text) != 36 or not TOKEN_PATTERN.fullmatch(credential):
            raise ValueError
        identifier = UUID(agent_text)
    except ValueError:
        raise HTTPException(401, "Учётные данные агента требуются.") from None
    return identifier, sha256(credential.encode("ascii"))


def authenticate_header(value):
    credential = credentials(value)
    with connect() as db:
        return authenticate_collector(db, credential)


def authenticate_collector(db, credential):
    agent = db.execute("""
        SELECT id, project_id, host(asset) AS asset, hostname, platform, windows_version, credential_sha256
        FROM endpoint_collectors
        WHERE id = %s AND credential_sha256 = %s AND enabled
    """, credential).fetchone()
    if agent is None:
        raise HTTPException(401, "Учётные данные агента не приняты.")
    return agent


def poll(request):
    credential = credentials(https_authorization(request))
    with connect() as db:
        agent = authenticate_collector(db, credential)
        return lease(agent, file_walk=request.headers.get("X-AuditLedger-File-Walk") == "1", connection=db)


def lease(agent, *, file_walk=False, connection=None):
    with (connect() if connection is None else nullcontext(connection)) as db:
        if not db.execute("""
            UPDATE endpoint_collectors SET last_seen = clock_timestamp()
            WHERE id = %s AND credential_sha256 = %s AND enabled RETURNING id
        """, (agent["id"], agent["credential_sha256"])).fetchone():
            raise HTTPException(401, "Учётные данные агента не приняты.")
        db.execute("""
            UPDATE endpoint_collection_requests SET status = 'expired', snapshot = NULL, snapshot_sha256 = NULL
            WHERE collector_id = %s AND status IN ('pending', 'leased', 'ready') AND expires_at <= clock_timestamp()
              AND (snapshot IS NULL OR NOT EXISTS (
                SELECT 1 FROM server_operations o WHERE o.id = endpoint_collection_requests.operation_id
                  AND o.status = 'running'
              ))
        """, (agent["id"],))
        pending = db.execute("""
            UPDATE endpoint_collection_requests SET status = 'leased'
            WHERE id = (
                SELECT r.id FROM endpoint_collection_requests r
                JOIN server_operations o ON o.id = r.operation_id AND o.project_id = r.project_id
                -- The agent polls serially. A repeat poll can recover an interrupted collection.
                WHERE r.collector_id = %s AND r.status IN ('pending', 'leased') AND r.expires_at > clock_timestamp()
                  AND o.status = 'running'
                ORDER BY r.created_at, r.id LIMIT 1 FOR UPDATE OF r SKIP LOCKED
            )
            RETURNING id, project_id, operation_id, snapshot AS report, snapshot_sha256 AS sha256
        """, (agent["id"],)).fetchone()
    result = {"request": str(pending["id"]) if pending else None}
    if pending and agent["platform"] == "windows" and file_walk:
        previous = snapshot_storage.open_snapshot({**pending, "asset": agent["asset"]})["report"] if pending["report"] else {}
        result["file_walk"] = file_inventory.validated_cursor(previous.get("file_walk", {}).get("cursor")) or {}
    return result


def _registered_windows_matches(report, registered):
    if not registered:
        return True
    if registered not in ("7", "XP", "10", "11") or report.get("role") != "workstation":
        return False
    release = report.get("release")
    if not isinstance(release, str):
        return False
    try:
        build = int(report["build"])
    except (KeyError, TypeError, ValueError, OverflowError):
        return False
    if registered == "7":
        return release == "6.1.7601" and build == 7601
    if registered == "XP":
        return release == "5.1.2600" and build == 2600
    if not release.startswith("10.0."):
        return False
    return build >= 22000 if registered == "11" else build < 22000


def accept(agent, request_id, data, *, channel="https"):
    with connect() as db:
        if not db.execute("""
            SELECT id FROM endpoint_collectors WHERE id = %s AND credential_sha256 = %s AND enabled FOR UPDATE
        """, (agent["id"], agent["credential_sha256"])).fetchone():
            raise HTTPException(401, "Учётные данные агента не приняты.")
        pending = db.execute("""
            SELECT r.id, r.project_id, r.operation_id, r.created_at, r.status,
                   r.snapshot AS report, r.snapshot_sha256 AS sha256
            FROM endpoint_collection_requests r JOIN server_operations o
              ON o.id = r.operation_id AND o.project_id = r.project_id
            WHERE r.id = %s AND r.collector_id = %s
              AND r.expires_at > clock_timestamp()
              AND (r.status = 'consumed' OR o.status = 'running')
            FOR UPDATE OF r
        """, (request_id, agent["id"])).fetchone()
        if not pending or pending["status"] not in ("leased", "ready", "consumed"):
            raise HTTPException(409, "Запрос сбора закрыт или не назначен этому агенту.")
        if pending["status"] in ("ready", "consumed"):
            return {"saved": True}
        try:
            raw = node_sources.unpack_snapshot(data, folder_snapshots.MAX_BYTES)
            continuation = False
            if agent["platform"] == "windows":
                previous = (snapshot_storage.open_snapshot({**pending, "asset": agent["asset"]})["report"]
                            if pending["report"] else {})
                report = folder_snapshots.parse(raw, agent["asset"], agent["hostname"],
                                                file_walk_scope=str(pending["operation_id"]),
                                                file_walk_previous=previous)
                cursor = report.get("file_walk", {}).get("cursor")
                continuation = bool(cursor and cursor != previous.get("file_walk", {}).get("cursor"))
                if not _registered_windows_matches(report, agent["windows_version"]):
                    raise CatalogError("Снимок не соответствует регистрации агента.")
            else:
                document = json_document(raw)
                if document["format"] != "auditledger-linux-agent/1":
                    raise CatalogError("Ожидается снимок Linux.")
                report = managed_inventory.linux_report(document["inventory"].encode("utf-8"))
                if not names_match("linux", agent["hostname"], report["host"]):
                    raise CatalogError("Имя в снимке Linux не соответствует регистрации.")
                report["facts_captured_at"] = document["captured_at"]
            captured = report.get("facts_captured_at")
            if not captured or not pending["created_at"] - timedelta(minutes=2) <= datetime.fromisoformat(captured) <= (
                datetime.now(timezone.utc) + timedelta(minutes=2)
            ):
                raise CatalogError("Время сбора не согласуется с запросом агента.")
            snapshot_storage.validate_report(report)
            report["agent_channel"] = channel
            digest = sha256(canonical(report))
            key = snapshot_storage.load_key()
            record = {"project_id": agent["project_id"], "operation_id": pending["operation_id"],
                      "asset": agent["asset"], "report": report, "sha256": digest}
            stored = snapshot_storage.seal(record, key) if key else report
        except (AttributeError, CatalogError, KeyError, TypeError, ValueError, OverflowError) as exc:
            raise HTTPException(422, "Получен недействительный снимок агента.") from exc
        # Каждый принятый проход погашает свой ID квитанции. Повторная загрузка не может дважды продвинуть курсор.
        db.execute("""
            UPDATE endpoint_collection_requests SET status = %s, snapshot = %s, snapshot_sha256 = %s,
                id = CASE WHEN %s THEN gen_random_uuid() ELSE id END
            WHERE id = %s
        """, ("pending" if continuation else "ready", Jsonb(stored), digest, continuation, request_id))
        detected = report.get("distribution") or report["os"]
        db.execute("UPDATE endpoint_collectors SET detected_os = %s WHERE id = %s", (detected, agent["id"]))
    return {"saved": True, "continuation": True} if continuation else {"saved": True}


def names_match(platform, expected, observed):
    if platform == "windows":
        return node_identity.netbios_name(expected) == node_identity.netbios_name(observed.split(".", 1)[0])
    expected, observed = node_identity.dns_name(expected), node_identity.dns_name(observed)
    return bool(expected and observed and (observed == expected or (
        "." not in expected and observed.split(".", 1)[0] == expected
    ) or ("." not in observed and expected.split(".", 1)[0] == observed)))


def collect(operation, candidate, platforms):
    project, operation_id = operation["project_id"], operation["id"]
    with connect() as db:
        row = db.execute("""
            SELECT id, hostname, platform, last_seen >= clock_timestamp() - interval '40 seconds' AS online
            FROM endpoint_collectors WHERE project_id = %s AND asset = %s AND enabled
                AND platform = ANY(%s)
        """, (project, candidate["asset"], list(platforms))).fetchone()
        if not row:
            return "absent", None
        name = candidate.get("computer") or candidate["hostname"]
        if not row["online"] or (name != candidate["asset"] and
                not names_match(row["platform"], row["hostname"], name)):
            return "offline", None
        wait_seconds = WINDOWS_WAIT_SECONDS if row["platform"] == "windows" else WAIT_SECONDS
        pending = db.execute("""
            INSERT INTO endpoint_collection_requests (project_id, operation_id, collector_id, expires_at)
            VALUES (%s, %s, %s, clock_timestamp() + make_interval(secs => %s))
            ON CONFLICT (operation_id, collector_id) DO NOTHING RETURNING id
        """, (project, operation_id, row["id"], wait_seconds)).fetchone()
    if not pending:
        return "timeout", None
    receipt_query = """
        SELECT r.id, r.project_id, r.operation_id, host(a.asset) AS asset,
               CASE WHEN r.status = 'ready' OR r.expires_at <= statement_timestamp()
                    THEN r.snapshot END AS report,
               r.snapshot_sha256 AS sha256, r.status, r.expires_at <= statement_timestamp() AS overdue
        FROM endpoint_collection_requests r JOIN endpoint_collectors a ON a.id = r.collector_id
        JOIN server_operations o ON o.id = r.operation_id AND o.project_id = r.project_id
        WHERE r.operation_id = %s AND r.collector_id = %s AND a.enabled AND o.status = 'running'
    """
    receipt_params = (operation_id, row["id"])
    unavailable_since = None
    while True:
        try:
            with connect() as db:
                received = db.execute(receipt_query, receipt_params).fetchone()
                if received and received["overdue"] and received["status"] not in ("ready", "expired"):
                    # Ожидать любую загрузку, получившую квитанцию до истечения срока.
                    received = db.execute(receipt_query + " FOR UPDATE OF r", receipt_params).fetchone()
                if not received or received["status"] == "expired":
                    break
                if received["report"] is not None:
                    report = snapshot_storage.open_snapshot(received)["report"]
                    agent_status = "received_tls" if report.get("agent_channel") == "tls" else "received"
                    if received["status"] != "ready":
                        db.execute("UPDATE endpoint_collection_requests SET status = 'ready' WHERE id = %s",
                                   (received["id"],))
                        agent_status = "partial_timeout"
                    outcome = {"asset": candidate["asset"], "hostname": report["host"], "platform": row["platform"],
                               "transport": "agent", "agent_status": agent_status,
                               "status": "partial" if report["warnings"] else "complete"}
                    report["collection"] = managed_inventory.inventory_receipt(report, "agent")
                    identity = SimpleNamespace(username=f"AuditLedger Agent {row['id']}", agent_request=received["id"])
                    return agent_status, (outcome, report, identity)
                if received["overdue"]:
                    break
        except RETRYABLE_DATABASE_ERRORS:
            now = time.monotonic()
            if unavailable_since is None:
                unavailable_since = now
                LOG.warning("Agent collection %s is waiting for PostgreSQL", operation_id)
            elif now - unavailable_since >= DATABASE_POLL_GRACE_SECONDS:
                raise
        else:
            unavailable_since = None
        time.sleep(2)
    with connect() as db:
        db.execute("""
            UPDATE endpoint_collection_requests SET status = 'expired', snapshot = NULL, snapshot_sha256 = NULL
            WHERE operation_id = %s AND collector_id = %s AND status IN ('pending', 'leased')
        """, (operation_id, row["id"]))
    return "timeout", None
