import asyncio
import base64
import json
import os
import socket
import ssl
import subprocess
from contextlib import ExitStack, nullcontext
from io import BytesIO
from ipaddress import ip_address
from pathlib import Path
from unittest.mock import Mock, patch
from uuid import uuid4
from zipfile import ZipFile

import psycopg
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from fastapi.testclient import TestClient

from auditledger import db, endpoint_agent_linux, endpoint_agents, endpoint_channel, managed_collectors
from auditledger import protected_files, server_certificates
from auditledger.__main__ import serve, serve_web
from auditledger.app import RequestGuard, application
from auditledger.db import DatabaseUnavailable


def test_direct_connection_recovers_from_one_startup_timeout():
    opened = object()
    with patch.dict(os.environ, AUDIT_DATABASE_URL="postgresql://example.invalid"), \
         patch.object(db.psycopg, "connect", side_effect=[psycopg.errors.ConnectionTimeout(), opened]) as connect:
        assert db.connect(autocommit=True) is opened
    assert connect.call_count == 2
    assert connect.call_args_list[0] == connect.call_args_list[1]
    assert connect.call_args.kwargs["autocommit"] is True


@pytest.mark.parametrize(("failure", "attempts"), [
    (psycopg.errors.ConnectionTimeout, 2),
    (psycopg.errors.InvalidPassword, 1),
    (psycopg.OperationalError, 1),
])
def test_direct_connection_limits_retries_and_redacts_errors(failure, attempts):
    with patch.dict(os.environ, AUDIT_DATABASE_URL="postgresql://example.invalid"), \
         patch.object(db.psycopg, "connect", side_effect=failure("private endpoint")) as connect:
        with pytest.raises(DatabaseUnavailable) as caught:
            db.connect()
    assert connect.call_count == attempts
    assert "private endpoint" not in str(caught.value)
    assert type(caught.value.__cause__) is failure


def test_migration_rejects_a_package_without_migrations_before_connecting(tmp_path):
    with patch.object(db, "ROOT", tmp_path), patch.object(db, "connect") as connect:
        with pytest.raises(RuntimeError, match="migration"):
            db.migrate()
    connect.assert_not_called()


def test_report_download_obeys_mandatory_encryption_policy(monkeypatch):
    from starlette.requests import Request

    monkeypatch.setenv("AUDIT_EXPORT_ENCRYPTION_REQUIRED", "1")
    request = Request({"type": "http", "scheme": "https", "headers": [],
                       "server": ("localhost", 443), "path": "/test"})
    ciphertext = b"age-encryption.org/v1\nfixture"
    with (
        patch.object(protected_files, "encryption_command", return_value=["test-age"]),
        patch.object(protected_files.subprocess, "run", return_value=Mock(stdout=ciphertext)),
    ):
        response = protected_files.download_report(request, b"%PDF-fixture", "application/pdf", "report.pdf")
    assert response.body == ciphertext
    assert response.headers["Content-Disposition"].endswith('report.pdf.age"')


@pytest.mark.parametrize("failure", [psycopg.errors.LockNotAvailable, psycopg.errors.QueryCanceled])
def test_endpoint_poll_returns_retryable_response_on_database_contention(failure):
    with patch.object(endpoint_agents, "poll", side_effect=failure), \
         TestClient(application, base_url="https://localhost", raise_server_exceptions=False) as client:
        response = client.post(endpoint_agents.POLL_PATH)
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "3"


def test_agent_upload_returns_retryable_response_on_database_contention():
    with patch.object(endpoint_agents, "authenticate", side_effect=psycopg.errors.LockNotAvailable), \
         TestClient(application, base_url="https://localhost", raise_server_exceptions=False) as client:
        response = client.post(endpoint_agents.RESULT_PREFIX + str(uuid4()), content=b"fixture")
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "3"


def test_fallback_tls_returns_retryable_status_on_database_contention(tmp_path, monkeypatch):
    monkeypatch.setattr(server_certificates, "_active_context", None)
    root = tmp_path / "tls"
    server_certificates.initialize(root, "127.0.0.1")
    trusted = ssl.create_default_context(cafile=str(root / "ca.pem"))
    with ExitStack() as resources:
        # Read the real poll frame before simulating contention. Closing TLS with
        # unread client data can reset the connection before the reply arrives.
        authenticate = resources.enter_context(patch.object(
            endpoint_agents, "authenticate_header", side_effect=psycopg.errors.QueryCanceled,
        ))
        codec = resources.enter_context(patch.object(endpoint_agent_linux, "json", wraps=json))
        port = endpoint_channel.serve_in_thread(resources, ip_address("127.0.0.1"), 0,
                                                *server_certificates.certificate_files(root))
        with pytest.raises(endpoint_agent_linux.ChannelUnavailable):
            endpoint_agent_linux.tls_request("127.0.0.1", port, trusted,
                                             {"Authorization": "Fixture"}, "poll", None)
        authenticate.assert_called_once_with("Fixture")
        codec.loads.assert_called_once()
        assert json.loads(codec.loads.call_args.args[0]) == {"status": 503}


@pytest.mark.skipif(os.name != "nt" or not socket.has_ipv6, reason="Windows with IPv6 is required")
def test_windows_agent_fallback_connects_to_ipv6_loopback(tmp_path, monkeypatch):
    monkeypatch.setattr(server_certificates, "_active_context", None)
    root = tmp_path / "tls"
    server_certificates.initialize(root, "::1")
    ca = root / "ca.cer"
    ca.write_bytes(x509.load_pem_x509_certificate((root / "ca.pem").read_bytes()).public_bytes(Encoding.DER))
    trust = Path(endpoint_agents.__file__).with_name("WindowsAgentTrust.cs")
    fixture = """
$ErrorActionPreference = 'Stop'
Add-Type -Path $env:AUDIT_TEST_AGENT_TRUST
[WindowsAgentTrust]::Configure($env:AUDIT_TEST_AGENT_CA)
$frame = @{protocol='auditledger-agent/1'; authorization='Fixture'; operation='poll'; size=0}
[WindowsAgentTrust]::Exchange('::1', [int]$env:AUDIT_TEST_AGENT_PORT, ($frame | ConvertTo-Json -Compress), $null)
"""
    with ExitStack() as resources:
        resources.enter_context(patch.object(endpoint_agents, "authenticate_header", return_value={"id": uuid4()}))
        resources.enter_context(patch.object(endpoint_agents, "lease", return_value={"request": None}))
        port = endpoint_channel.serve_in_thread(resources, ip_address("::1"), 0,
                                               *server_certificates.certificate_files(root))
        result = subprocess.run(
            [managed_collectors.powershell(), "-NoProfile", "-NonInteractive", "-EncodedCommand",
             managed_collectors.encoded(fixture)], timeout=25, capture_output=True, text=True, env={
                 **os.environ, "AUDIT_TEST_AGENT_TRUST": str(trust),
                 "AUDIT_TEST_AGENT_CA": str(ca), "AUDIT_TEST_AGENT_PORT": str(port),
             },
        )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"status": 200, "reply": {"request": None}}


def test_agent_burst_waits_for_an_upload_slot():
    async def exercise():
        guard = RequestGuard(application)
        assert await guard.claim_package_slot(True)
        assert await guard.claim_package_slot(True)
        waiting = asyncio.create_task(guard.claim_package_slot(True))
        await asyncio.sleep(0)
        assert not waiting.done()
        assert not await guard.claim_package_slot(False)
        guard.package_slots.release()
        assert await asyncio.wait_for(waiting, timeout=1)
        guard.package_slots.release()
        guard.package_slots.release()

    asyncio.run(exercise())


def test_agent_collection_waits_across_a_temporary_database_outage():
    operation = {"id": uuid4(), "project_id": uuid4()}
    target = {"asset": "192.168.152.50", "hostname": "TEST-10"}
    registration = {"id": uuid4(), "hostname": target["hostname"], "platform": "windows", "online": True}
    request = {"id": uuid4(), "status": "ready", "overdue": False,
               "report": {"host": target["hostname"], "warnings": []}}
    initial_db = Mock()
    initial_db.execute.return_value.fetchone.side_effect = [registration, {"id": request["id"]}]
    recovered_db = Mock()
    recovered_db.execute.return_value.fetchone.return_value = request

    with (
        patch.object(endpoint_agents, "connect", side_effect=[
            nullcontext(initial_db), DatabaseUnavailable(), nullcontext(recovered_db),
        ]) as connect,
        patch.object(endpoint_agents.time, "sleep") as sleep,
        patch.object(endpoint_agents.snapshot_storage, "open_snapshot", return_value=request),
        patch.object(endpoint_agents.managed_inventory, "inventory_receipt", return_value={}),
    ):
        status, (outcome, _, identity) = endpoint_agents.collect(operation, target, ["windows"])

    assert status == "received"
    assert outcome["status"] == "complete"
    assert identity.agent_request == request["id"]
    assert connect.call_count == 3
    sleep.assert_called_once_with(2)


def test_agent_waiters_are_bounded_and_cancellation_releases_their_slots():
    async def exercise():
        guard = RequestGuard(application)
        assert await guard.claim_package_slot(True)
        assert await guard.claim_package_slot(True)
        waiters = [asyncio.create_task(guard.claim_package_slot(True)) for _ in range(24)]
        await asyncio.sleep(0)
        assert not await guard.claim_package_slot(True)
        for waiter in waiters:
            waiter.cancel()
        await asyncio.gather(*waiters, return_exceptions=True)
        resumed = asyncio.create_task(guard.claim_package_slot(True))
        await asyncio.sleep(0)
        assert not resumed.done()
        guard.package_slots.release()
        assert await asyncio.wait_for(resumed, timeout=1)
        guard.package_slots.release()
        guard.package_slots.release()

    asyncio.run(exercise())


def test_agent_listener_does_not_allow_plain_http_for_a_remote_web_interface(monkeypatch):
    monkeypatch.setenv("AUDIT_AGENT_HTTPS_ADDR", "192.168.10.1:443")
    monkeypatch.delenv("AUDIT_TLS_CERT_FILE", raising=False)
    monkeypatch.delenv("AUDIT_TLS_KEY_FILE", raising=False)
    with pytest.raises(ValueError, match="Для сетевого адреса AuditLedger требуется сертификат TLS"):
        serve("192.168.10.1:8080")


def test_connection_reset_releases_http_keepalive_callback_and_traceback():
    with patch.object(uvicorn, "run") as run:
        serve_web(ip_address("127.0.0.1"), 8080, None, None, managed_tls=False)
    config = uvicorn.Config(*run.call_args.args, **run.call_args.kwargs)
    config.load()

    async def exercise():
        protocol = config.http_protocol_class(config, uvicorn.server.ServerState(), {})
        timer = asyncio.get_running_loop().call_later(60, protocol.timeout_keep_alive_handler)
        protocol.timeout_keep_alive_task = timer
        try:
            try:
                raise ConnectionResetError("Peer closed the connection")
            except ConnectionResetError as exc:
                protocol.connection_lost(exc)
                assert protocol.timeout_keep_alive_task is None
                assert timer.cancelled()
                assert exc.__traceback__ is None
        finally:
            timer.cancel()

    asyncio.run(exercise())


def test_agent_packages_use_enrollment_trust_without_certificate_files(tmp_path, monkeypatch):
    tls = tmp_path / "agent-tls"
    monkeypatch.setenv("AUDIT_MANAGED_TLS_DIR", str(tls))
    monkeypatch.setattr(server_certificates, "_active_context", None)
    server_certificates.initialize(tls, "192.168.10.1")
    root = x509.load_pem_x509_certificate((tls / "ca.pem").read_bytes())
    original = server_certificates.status()["serial"]
    for platform in ("windows", "linux"):
        bundle = endpoint_agents.bundle(uuid4(), "test-credential", "test-host", platform)
        with ZipFile(BytesIO(bundle)) as archive:
            assert not any(name.endswith((".cer", ".pem", ".key")) for name in archive.namelist())
            config = json.loads(archive.read("agent.json"))
            trust = base64.b64decode(config["server_ca"], validate=True)
            bundled_root = x509.load_der_x509_certificate(trust)
            assert bundled_root.fingerprint(hashes.SHA256()) == root.fingerprint(hashes.SHA256())
            assert ssl.create_default_context(cadata=trust).check_hostname
    renewed = server_certificates.rotate(tls)
    assert server_certificates.status()["serial"] != original
    renewed.verify_directly_issued_by(root)


def test_worker_can_retry_a_postgresql_connection_timeout():
    token = "a" * 32
    settings = {"AUDIT_WORKER_TOKEN": token, "AUDIT_DATABASE_URL": "host=127.0.0.1 port=1 dbname=test"}
    with patch.dict("os.environ", settings), \
         patch("auditledger.db.psycopg.connect", side_effect=psycopg.errors.ConnectionTimeout("private endpoint")), \
         TestClient(application, base_url="http://127.0.0.1", client=("127.0.0.1", 5100),
                    raise_server_exceptions=False) as client:
        request = {"protocol": 1, "engine_version": "0.1.0", "worker": "test-worker"}
        assert client.post("/internal/v1/lease", json=request).status_code == 401
        response = client.post("/internal/v1/lease", json=request, headers={"Authorization": f"Bearer {token}"})
        readiness = client.get("/readyz")
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "3"
    assert "private endpoint" not in response.text
    assert readiness.status_code == 503


def test_browser_favicon_resolves_to_the_auditledger_shield():
    with TestClient(application, base_url="http://127.0.0.1") as client:
        response = client.get("/favicon.ico")
    assert response.status_code == 200
    assert response.headers["Content-Type"].startswith("image/svg+xml")
    assert response.url.path == "/static/icons/shield-check.svg"
