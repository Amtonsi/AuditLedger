"""Измеряет приём данных агентами и задержку аутентифицированных страниц на одноразовом loopback-сервере."""

import argparse
import gzip
import os
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from secrets import token_urlsafe
import socket
import ssl
import statistics
import subprocess
import sys
import time

import httpx
from psycopg.conninfo import make_conninfo

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from auditledger import auth, endpoint_agents, server_certificates, snapshot_storage
from auditledger.__main__ import add_project
from auditledger.db import connect, migrate
from auditledger.model import canonical


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def prepare_wave(project, user, size):
    agents = []
    with connect() as db:
        operation = db.execute("""
            INSERT INTO server_operations(kind, project_id, requested_by, status, started_at)
            VALUES ('snapshot-folder', %s, %s, 'running', now()) RETURNING id
        """, (project, user)).fetchone()["id"]
        for index in range(1, size + 1):
            host = f"LOAD-{index}"
            identity, token = endpoint_agents.enroll(db, project, f"192.168.152.{index}", host, "windows")
            db.execute("""
                INSERT INTO endpoint_collection_requests(project_id, operation_id, collector_id, expires_at)
                VALUES (%s, %s, %s, clock_timestamp() + interval '10 minutes')
            """, (project, operation, identity))
            agents.append((host, f"Bearer {identity}.{token}"))
    return operation, agents


def snapshot(host):
    programs = [{"name": f"Fixture package {index}", "version": "1.0", "source": "registry",
                 "reference": fr"SOFTWARE\Fixture\{index}"} for index in range(1000)]
    return gzip.compress(canonical({
        "format": "auditledger-windows-offline/1", "platform": "windows", "sections": {},
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "inventory": {"platform": "windows", "host": host, "os": "Microsoft Windows 10 Pro",
                      "release": "10.0.19045", "build": "19045", "architecture": "64-bit",
                      "revision": 4000, "role": "workstation", "product_type": 1,
                      "software": programs, "software_coverage": {
                          "registry": {"status": "complete", "records": len(programs)}}},
    }))


def summarize(times):
    values = sorted(times)
    return {"p50_ms": round(statistics.median(values) * 1000),
            "p95_ms": round(values[(95 * len(values) + 99) // 100 - 1] * 1000),
            "max_ms": round(values[-1] * 1000)}


def run_wave(project, user, size, agent_url, trust, web, page):
    operation, agents = prepare_wave(project, user, size)

    def upload(entry):
        host, credential = entry
        data = snapshot(host)
        headers = {"Authorization": credential}
        with httpx.Client(base_url=agent_url, verify=trust, trust_env=False, timeout=20) as client:
            started = time.perf_counter()
            poll = client.post(endpoint_agents.POLL_PATH, headers=headers)
            poll.raise_for_status()
            receipt = poll.json()["request"]
            statuses = Counter()
            for _ in range(6):
                response = client.post(endpoint_agents.RESULT_PREFIX + receipt, headers=headers, content=data)
                statuses[response.status_code] += 1
                if response.status_code == 200:
                    if response.json().get("saved") is not True:
                        raise RuntimeError("Unexpected intake response.")
                    break
                if response.status_code != 503:
                    break
                time.sleep(int(response.headers.get("Retry-After", "5")))
        return time.perf_counter() - started, statuses, len(data)

    def browse():
        started = time.perf_counter()
        response = web.get(page)
        response.raise_for_status()
        return time.perf_counter() - started

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=size + 4) as pool:
        uploads = [pool.submit(upload, entry) for entry in agents]
        views = [pool.submit(browse) for _ in range(4)]
        results = [future.result() for future in uploads]
        pages = [future.result() for future in views]
    duration = time.perf_counter() - started
    with connect() as db:
        saved = db.execute("""
            SELECT count(*) AS total, count(snapshot->>'_at_rest') AS sealed
            FROM endpoint_collection_requests WHERE operation_id = %s AND status = 'ready'
        """, (operation,)).fetchone()
        db.execute("UPDATE server_operations SET status = 'completed', finished_at = now() WHERE id = %s",
                   (operation,))
    counts = sum((item[1] for item in results), Counter())
    finding = {"agents": size, "seconds": round(duration, 2), "gzip_bytes": results[0][2],
               "upload_statuses": dict(counts), "saved": saved["total"], "sealed": saved["sealed"],
               "agent": summarize([item[0] for item in results]), "page": summarize(pages)}
    print(canonical(finding).decode(), flush=True)
    if saved != {"total": size, "sealed": size} or counts[200] != size:
        raise RuntimeError("Some agent uploads did not reach a durable receipt.")
    return agents


def run_soak(agents, agent_url, trust, web, page, seconds):
    deadline = time.perf_counter() + seconds

    def repeat(request, interval):
        timings = []
        while time.perf_counter() < deadline:
            started = time.perf_counter()
            request().raise_for_status()
            timings.append(time.perf_counter() - started)
            time.sleep(min(interval, max(0, deadline - time.perf_counter())))
        return timings

    def poll(credential):
        with httpx.Client(base_url=agent_url, verify=trust, trust_env=False, timeout=20) as client:
            return repeat(lambda: client.post(endpoint_agents.POLL_PATH, headers={"Authorization": credential}), 12)

    with ThreadPoolExecutor(max_workers=len(agents) + 4) as pool:
        polls = [pool.submit(poll, credential) for _, credential in agents]
        pages = [pool.submit(repeat, lambda: web.get(page), 1) for _ in range(4)]
        poll_times = [elapsed for worker in polls for elapsed in worker.result()]
        page_times = [elapsed for worker in pages for elapsed in worker.result()]
    web.get("/readyz").raise_for_status()
    result = {"soak_seconds": seconds, "agents": len(agents), "polls": len(poll_times), "page_reads": len(page_times),
              "agent": summarize(poll_times), "page": summarize(page_times)}
    print(canonical(result).decode(), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("postgres_bin", type=Path)
    parser.add_argument("output", type=Path, help="New directory for the isolated database and logs")
    parser.add_argument("--soak-seconds", type=int, default=90, metavar="0..1200")
    args = parser.parse_args()
    if not 0 <= args.soak_seconds <= 1200:
        parser.error("--soak-seconds must be between 0 and 1200")
    output = args.output.absolute()
    output.mkdir()
    cluster = output / "pg"
    db_port, web_port, agent_port = (free_port() for _ in range(3))
    while len({db_port, web_port, agent_port}) != 3:
        db_port, web_port, agent_port = (free_port() for _ in range(3))
    password_file = output / "init-password"
    password = token_urlsafe(36)
    password_file.write_text(password, encoding="ascii")
    with (output / "postgres-lifecycle.log").open("wb") as lifecycle:
        def pg(program, *options):
            subprocess.run([args.postgres_bin.resolve() / (program + ".exe"), *options], check=True,
                           stdout=lifecycle, stderr=subprocess.STDOUT)

        try:
            pg("initdb", "-D", cluster, "-A", "scram-sha-256", "-U", "load_test",
               "--encoding=UTF8", "--locale=C", f"--pwfile={password_file}")
        finally:
            password_file.unlink(missing_ok=True)
        pg("pg_ctl", "-D", cluster, "-o", f"-h 127.0.0.1 -p {db_port}", "-l", output / "postgres.log", "-w", "start")
        try:
            run(output, db_port, password, web_port, agent_port, args.soak_seconds)
        finally:
            pg("pg_ctl", "-D", cluster, "-m", "fast", "-w", "stop")


def run(output, db_port, password, web_port, agent_port, soak_seconds):
    tls = output / "tls"
    server_certificates.initialize(tls, "127.0.0.1")
    key = output / "snapshots.key"
    snapshot_storage.create_key(key)
    web_address = f"127.0.0.1:{web_port}"
    agent_address = f"127.0.0.1:{agent_port}"
    os.environ.update(AUDIT_DATABASE_URL=make_conninfo(host="127.0.0.1", port=db_port, dbname="postgres",
                      user="load_test", password=password), AUDIT_HTTP_ADDR=web_address,
                      AUDIT_AGENT_HTTPS_ADDR=agent_address, AUDIT_MANAGED_TLS_DIR=str(tls),
                      AUDIT_INVENTORY_ENCRYPTION_KEY_FILE=str(key), AUDIT_INVENTORY_ENCRYPTION_REQUIRED="1",
                      AUDIT_AGENT_FALLBACK_PORT="")
    migrate()
    username, password = "loadqa", token_urlsafe(32)
    with connect() as db:
        user = db.execute("INSERT INTO users(username, password_hash) VALUES (%s, %s) RETURNING id",
                          (username, auth.make_password(password))).fetchone()["id"]
    project = add_project("Intake load test", username)
    trust = ssl.create_default_context(cafile=str(tls / "ca.pem"))
    with (output / "server.log").open("wb") as log:
        server = subprocess.Popen([sys.executable, "-m", "auditledger", "serve"],
                                  stdout=log, stderr=subprocess.STDOUT)
        try:
            with httpx.Client(base_url=f"http://{web_address}", trust_env=False, timeout=20) as web:
                for _ in range(60):
                    if server.poll() is not None:
                        raise RuntimeError("AuditLedger failed to start.")
                    try:
                        if web.get("/readyz").status_code == 200:
                            break
                    except httpx.TransportError:
                        pass
                    time.sleep(0.25)
                else:
                    raise RuntimeError("AuditLedger readiness timed out.")
                web.post("/login", data={"username": username, "password": password},
                         headers={"Accept": "application/json"}).raise_for_status()
                page = f"/projects/{project}/tasks"
                agent_url = f"https://{agent_address}"
                for size in (1, 4, 12, 24):
                    agents = run_wave(project, user, size, agent_url, trust, web, page)
                if soak_seconds:
                    run_soak(agents, agent_url, trust, web, page, soak_seconds)
        finally:
            server.terminate()
            server.wait(timeout=15)


if __name__ == "__main__":
    main()
