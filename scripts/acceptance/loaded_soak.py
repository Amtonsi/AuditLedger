"""Exercise the Windows server with two real project workers in a disposable loopback stack.

Requires psycopg, cryptography and psutil. No connection to an existing database is accepted.
The only inputs are signed synthetic inventory reports on the test machine.
"""
from __future__ import annotations

import argparse
from collections import Counter
import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import statistics
import subprocess
import tempfile
import time
import urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

DURATION = 1800
INTERVAL = 10
WARMUP = 300
MIB = 1024 * 1024
QUEUE_DEPTH = 8
SOURCES = 64
CHECKS = 24
MAX_CHECKS = 48  # server/src/applicability.rs, Inventory::validate
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def save_summary(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def failure_diagnostics(root):
    """Retain only event counts from the disposable stack, never SQL or messages."""
    def tail(name):
        try:
            with (root / name).open("rb") as stream:
                stream.seek(max(0, stream.seek(0, os.SEEK_END) - 1024 * 1024))
                return stream.read()
        except OSError:
            return b""

    # Match the controlled prefix as well as the verbose SQLSTATE. A code-like
    # substring inside a quoted statement or a detail line is not an event.
    codes = Counter()
    pattern = rb"(?m)^ALSOAK/([0-9A-Z]{5})/[^:\r\n]{1,80}:  \1:"
    for code in re.findall(pattern, tail("database.log")):
        key = code.decode("ascii")
        try:
            psycopg.errors.lookup(key)
        except KeyError:
            continue
        if not key.startswith(("00", "01", "02")):
            codes[key] += 1
    services = tail("services.log")
    events = {"database_error": services.count(b"Database error:"),
              "panic": services.count(b" panicked at ")}
    return {"sqlstate": dict(codes), "events": {k: v for k, v in events.items() if v}}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def fixtures(root, project, checks_per_source=CHECKS):
    if type(checks_per_source) is not int or not CHECKS <= checks_per_source <= MAX_CHECKS:
        raise ValueError("Use 24 to 48 checks per source")
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw().hex()
    now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    sources = []
    # Two disjoint sets of TEST-NET addresses, used only as labels on local files.
    for network in ("192.0.2", "198.51.100"):
        for index in range(1, SOURCES + 1):
            asset = f"{network}.{index}"
            source = "qa-" + asset.replace(".", "-")
            file = root / (source + ".json")
            checks = [
                {
                    "reference": f"CVE-2099-{n:04d}",
                    "product": {"vendor": "Example", "product": f"Fixture{n}",
                                "platform": "linux", "origin": "upstream", "version": "1.0.0"},
                    "rule": {"vendor": "Example", "product": f"Fixture{n}",
                             "platform": "linux", "origin": "upstream", "advisory": f"QA-{n}",
                             "version": "1.0.0", "less_than_or_equal": "1.0.1",
                             "version_type": "semver", "status": "affected"},
                }
                for n in range(1, checks_per_source + 1)
            ]
            body = canonical({"schema_version": 1, "asset": asset, "captured_at": now,
                              "method": "authenticated_export", "completeness": "complete",
                              "checks": checks})
            file.write_bytes(body)
            metadata = {"version": "auditledger-export-v1", "project": project, "source": source,
                        "asset": asset, "platform": "linux", "format": "inventory",
                        "digest": hashlib.sha256(body).hexdigest(), "signed_at": now}
            signature = key.sign(canonical(metadata)).hex()
            file.with_suffix(".json.sig.json").write_bytes(canonical(
                {"metadata": metadata, "public_key": public, "signature": signature}
            ))
            sources.append({"id": source, "project_id": project, "name": source, "asset": asset,
                            "platform": "linux", "format": "inventory", "path": str(file),
                            "collector_keys": [{"name": "QA", "public_key": public}]})
    config = canonical({"sources": sources})
    if len(config) > 65536:
        raise ValueError("Test path is too long for the source manifest")
    (root / "sources.json").write_bytes(config)


def health(base, route, expected):
    started = time.perf_counter()
    with HTTP.open(base + route, timeout=4) as response:
        if response.status != 200 or json.load(response).get("status") != expected:
            raise RuntimeError(f"Unexpected {route} status")
    return round(1000 * (time.perf_counter() - started), 3)


def await_ready(base, process):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("Isolated HTTP process exited")
        try:
            health(base, "/readyz", "ready")
            return
        except OSError:
            time.sleep(0.25)
    raise TimeoutError("Isolated server did not become ready")


@contextlib.contextmanager
def stack(payload, root, checks_per_source=CHECKS):
    import psutil

    # Keep a private binary copy so a new build cannot replace the tested executable.
    for name in ("auditledger-server.exe", "audit-worker.exe", "audit_worker.dll"):
        shutil.copyfile(payload / name, root / name)
    server = root / "auditledger-server.exe"
    pg = payload / "postgres" / "bin"
    cluster = root / "db"
    password = secrets.token_urlsafe(32)
    password_file = root / "password"
    password_file.write_text(password, encoding="ascii")
    db_port, http_port = free_port(), free_port()
    while db_port == http_port:
        http_port = free_port()
    address = f"127.0.0.1:{http_port}"
    base = "http://" + address
    dsn = f"postgresql://qa:{password}@127.0.0.1:{db_port}/postgres"
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith(("AUDIT_", "PG", "AUDITLEDGER_"))}
    env["PATH"] = str(pg) + os.pathsep + env.get("PATH", "")
    with contextlib.ExitStack() as resources:
        log = resources.enter_context((root / "services.log").open("wb"))
        options = dict(cwd=root, creationflags=NO_WINDOW, stdin=subprocess.DEVNULL,
                       stderr=log, stdout=log, env=env)

        def run(*argv):
            subprocess.run(argv, check=True, timeout=120, **options)

        run(pg / "initdb.exe", "-D", cluster, "-U", "qa", "--auth=scram-sha-256",
            "--pwfile", password_file, "--encoding=UTF8", "--no-locale")
        password_file.unlink()
        ctl = pg / "pg_ctl.exe"
        database_options = (f"-h 127.0.0.1 -p {db_port} -c log_error_verbosity=verbose "
                            "-c log_line_prefix=ALSOAK/%e/")
        run(ctl, "start", "-D", cluster, "-o", database_options, "-l", root / "database.log", "-w")
        resources.callback(run, ctl, "stop", "-D", cluster, "-m", "fast", "-w")
        for name in ("mfa.key", "snapshot.key"):
            (root / name).write_bytes(secrets.token_bytes(32))
        env.update(AUDIT_DATABASE_URL=dsn, AUDIT_HTTP_ADDR=address,
                   AUDIT_WORKER_TOKEN=secrets.token_urlsafe(32),
                   AUDIT_MFA_KEY_FILE=str(root / "mfa.key"), AUDIT_ADMIN_MFA_REQUIRED="0",
                   AUDIT_INVENTORY_ENCRYPTION_KEY_FILE=str(root / "snapshot.key"),
                   AUDIT_INVENTORY_ENCRYPTION_REQUIRED="1",
                   AUDIT_NODE_SOURCES_FILE=str(root / "sources.json"),
                   AUDIT_EXPORT_ENCRYPTION_REQUIRED="0", AUDIT_AGE_BINARY=str(payload / "age" / "age.exe"))
        run(server, "migrate")
        db = resources.enter_context(psycopg.connect(dsn, autocommit=True, connect_timeout=5))
        db.execute("SET statement_timeout='15s'")
        salt = secrets.token_bytes(16)
        hashed = hashlib.scrypt(secrets.token_bytes(32), salt=salt, n=32768, r=8, p=3,
                                dklen=64, maxmem=128 * MIB)
        db.execute("INSERT INTO users(username,password_hash,server_admin,must_change_password) "
                   "VALUES ('qa_series',%s,true,false)", (salt.hex() + ":" + hashed.hex(),))
        run(server, "project-add", "Synthetic reports", "qa_series")
        project, user = db.execute("SELECT p.id,u.id FROM projects p CROSS JOIN users u "
                                   "WHERE p.name='Synthetic reports' AND u.username='qa_series'").fetchone()
        fixtures(root, str(project), checks_per_source)
        for i in range(QUEUE_DEPTH):
            db.execute("INSERT INTO project_tasks(project_id,created_by,scheduled_by,name,mode,scope,platform,"
                       "interval_minutes,parallelism) VALUES (%s,%s,%s,%s,'pipeline',%s,'linux',0,1)",
                       (project, user, user, f"Batch {i}", ("192.0.2.0/24", "198.51.100.0/24")[i % 2]))
        processes = {}

        def launch(role, *argv):
            process = subprocess.Popen(argv, **options)
            resources.callback(stop, process)
            processes[role] = psutil.Process(process.pid)
            return process

        await_ready(base, launch("web", server, "serve", address))
        launch("worker", root / "audit-worker.exe", "serve")
        enqueue(db)
        launch("scheduler", server, "schedule")
        pg_pid = int((cluster / "postmaster.pid").read_text(encoding="utf-8").splitlines()[0])
        processes["postgres"] = psutil.Process(pg_pid)
        yield db, base, processes


@contextlib.contextmanager
def observed_stack(payload, root, checks_per_source, summary):
    """Keep the live measurement distinct from connection errors during teardown."""
    phase = "startup"
    try:
        with stack(payload, root, checks_per_source) as services:
            phase = "measurement"
            try:
                yield services
            finally:
                summary["diagnostics_before_stop"] = failure_diagnostics(root)
            phase = "shutdown"
    except Exception:
        summary["failure_phase"] = phase
        raise
    finally:
        # This is a second snapshot of the log tail, not a count of shutdown-only events.
        summary["diagnostics_after_exit"] = failure_diagnostics(root)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=12)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)


def enqueue(db):
    # Only enqueue. Task ownership, execution, reports and status transitions belong to the scheduler.
    db.execute("""
        INSERT INTO server_operations(kind,project_id,task_id,requested_by,payload)
        SELECT 'task',t.project_id,t.id,t.created_by,
               jsonb_build_object('name',t.name,'scope',t.scope,'mode',t.mode,
                                  'parallelism',t.parallelism,'platform',t.platform)
        FROM project_tasks t WHERE NOT EXISTS (
            SELECT 1 FROM server_operations o WHERE o.task_id=t.id
            AND o.status IN ('queued','running','cancelling'))
        ORDER BY t.name
    """)


def activity(db):
    return db.execute("""
        SELECT count(*) FILTER (WHERE status='running'),count(*) FILTER (WHERE status='queued'),
               count(*) FILTER (WHERE status='completed'),count(*) FILTER (WHERE status='failed')
        FROM server_operations WHERE kind='task'
    """).fetchone()


def progress(db):
    running, queued, completed, failed = activity(db)
    if failed:
        raise RuntimeError("Project operation failed: " + str(db.execute(
            "SELECT left(error,180) FROM server_operations WHERE status='failed' LIMIT 1").fetchone()))
    if queued + running < QUEUE_DEPTH:
        enqueue(db)
    return running, queued, completed


def overlap(intervals, start, seconds):
    """Measure actual simultaneous execution from timestamps, excluding queued time."""
    events = []
    for a, b in intervals:
        a, b = max(a - start, 0.0), min(b - start, seconds)
        if a < b:
            events.extend(((a, 1), (b, -1)))
    windows = [0.0] * seconds
    previous, active, idle = 0.0, 0, 0.0
    maximum, minimum = 0, None
    longest_gap = 0.0
    for when, change in sorted(events + [(float(seconds), 0)]):
        if when > previous:
            minimum = active if minimum is None else min(minimum, active)
            maximum = max(maximum, active)
        if active == 0:
            longest_gap = max(longest_gap, when - previous)
            idle += when - previous
        if active >= 2:
            while previous < when:
                index = int(previous)
                end = min(when, index + 1)
                windows[index] += end - previous
                previous = end
        previous, active = when, active + change
    return {
        "seconds_with_overlap": sum(x > 0 for x in windows),
        "dual_busy_seconds": round(sum(windows), 4),
        "idle_seconds": round(idle, 6),
        "longest_idle_seconds": round(longest_gap, 6),
        "min_simultaneous": minimum,
        "max_simultaneous": maximum,
        "min_dual_busy_per_10s": round(min(sum(windows[i:i + 10]) for i in range(0, seconds, 10)), 4),
    }


def memory(process):
    with process.oneshot():
        info = process.memory_info()
        return {"rss": info.rss, "private": info.private, "handles": process.num_handles(),
                "threads": process.num_threads(), "cpu_s": sum(process.cpu_times()[:2])}


def database_tree(process, parent, *, members=None):
    """Include private bytes of the disposable cluster's children only.

    RSS can include pages shared across backends. Do not add it across processes.
    Read failures other than a child exiting during enumeration fail the run.
    """
    import psutil

    total = {"private": parent["private"], "handles": parent["handles"], "processes": 1, "exited": 0}
    if members is not None:
        members[process.pid, process.create_time()] = parent["handles"]
    for child in process.children(recursive=True):
        try:
            private = child.memory_info().private
            handles = child.num_handles()
            if members is not None:
                members[child.pid, child.create_time()] = handles
        except psutil.NoSuchProcess:
            total["exited"] += 1
            continue
        total["processes"] += 1
        total["private"] += private
        total["handles"] += handles
    return total


def handle_changes(first, last):
    """Partition the raw difference without changing the acceptance thresholds.

    Match PID and creation time in memory only. The public report contains no
    process identifiers. An endpoint can miss a short-lived backend, so these
    groups describe what was observed, not why a process started or exited.
    """
    common = first.keys() & last.keys()
    removed = first.keys() - last.keys()
    added = last.keys() - first.keys()
    return {
        "present_at_both": len(common),
        "common_delta": sum(last[k] - first[k] for k in common),
        "first_only": len(removed), "first_only_handles": sum(first[k] for k in removed),
        "last_only": len(added), "last_only_handles": sum(last[k] for k in added),
        "total_delta": sum(last.values()) - sum(first.values()),
    }


def metric_trend(x, y, field):
    max_delta, max_slope = (256, 1) if field == "handles" else (256 * MIB, 65536)
    slope, _ = statistics.linear_regression(x, y)
    delta = y[-1] - y[0]
    return {"first": y[0], "last": y[-1], "peak": max(y), "delta": delta,
            "slope_per_second": round(slope, 3), "growth": delta > max_delta or slope > max_slope}


def tree_trends(samples):
    if not samples:
        return {}
    counts = [s["postgres_tree"]["processes"] for s in samples]
    result = {"samples": len(counts), "min_processes": min(counts), "max_processes": max(counts),
              "exited": sum(s["postgres_tree"]["exited"] for s in samples)}
    after = [sample for sample in samples if sample["seconds"] >= WARMUP]
    if len(after) < 3:
        return result  # The 30-second pilot checks enumeration, without reporting a memory trend.
    x = [s["seconds"] for s in after]
    for field in ("private", "handles"):
        result[field] = metric_trend(x, [s["postgres_tree"][field] for s in after], field)
    return result


def trends(samples):
    after = [sample for sample in samples if sample["seconds"] >= WARMUP]
    if len(after) < 3:
        return {}
    x = [s["seconds"] for s in after]
    results = {}
    # Same limits as the UI soak. Exclude the five-minute warm-up.
    for role in after[0]["processes"]:
        results[role] = {}
        for field in ("private", "rss", "handles"):
            y = [s["processes"][role][field] for s in after]
            results[role][field] = metric_trend(x, y, field)
    return results


def gates(data, *, require_uninterrupted_execution=True):
    issues = []
    if not data.get("elapsed_seconds", 0) >= DURATION or data.get("samples", 0) != DURATION // INTERVAL + 1:
        issues.append("duration")
    if not 0 < data.get("max_sample_gap", 0) <= INTERVAL + 2:
        issues.append("sampling_gap")
    if data.get("initial_running") != 2 or data.get("seconds_with_overlap") != DURATION:
        issues.append("concurrency")
    if data.get("min_active", 0) < 2 or data.get("active_queue", {}).get("min_simultaneous", 0) < 2:
        issues.append("active_queue")
    if data.get("max_simultaneous") != 2:
        issues.append("worker_slots")
    if require_uninterrupted_execution and data.get("idle_seconds") != 0:
        issues.append("load_interrupted")
    if data.get("healthy_samples") != DURATION // INTERVAL + 1:
        issues.append("readiness")
    if (type(data.get("checks_per_source")) is not int
            or not CHECKS <= data["checks_per_source"] <= MAX_CHECKS
            or not data.get("first_result_checked")):
        issues.append("workload")
    if not data.get("completed") or data.get("bad_operations") != 0:
        issues.append("operations")
    if data.get("verified_reports", 0) <= 0 or data["verified_reports"] != data.get("completed", 0) * SOURCES:
        issues.append("reports")
    if not data.get("same_binary"):
        issues.append("binary")
    if not data.get("cleaned"):
        issues.append("cleanup")
    growth = data.get("memory", {})
    if set(growth) != {"web", "worker", "scheduler", "postgres"} or any(
        set(role) != {"private", "rss", "handles"} or any(
            metric.get("growth", True) for metric in role.values()
        ) for role in growth.values()
    ):
        issues.append("memory")
    if data.get("track_postgres_tree"):
        tree = data.get("postgres_tree", {})
        if (tree.get("samples") != data.get("samples") or tree.get("min_processes", 0) < 2
                or any(tree.get(field, {}).get("growth") is not False for field in ("private", "handles"))):
            issues.append("postgres_tree")
    return issues


def check_first_result(db):
    result = db.execute("""
        SELECT result FROM server_operations
        WHERE kind='task' AND status='completed'
        ORDER BY finished_at, id LIMIT 1
    """).fetchone()
    if not result or not isinstance(result[0], dict):
        raise RuntimeError("No completed project result")
    payload = result[0]
    stages = payload.get("stages") or {}
    if (payload.get("received") != SOURCES or stages.get("evaluated") != SOURCES
            or stages.get("failed") != 0):
        raise RuntimeError("The first completed operation did not evaluate all signed reports")


def measure(db, base, processes, seconds, output, summary):
    gate = time.monotonic() + 90
    while progress(db)[0] != 2:
        if time.monotonic() > gate:
            raise TimeoutError("Two running operations required")
        time.sleep(0.05)
    start, initial = db.execute("SELECT extract(epoch from clock_timestamp())::float8,"
                                "count(*) FROM server_operations WHERE status='running'").fetchone()
    if initial != 2:
        raise RuntimeError("Workload changed before measurement")
    summary.update(initial_running=initial, healthy_samples=0)
    origin = time.monotonic()
    samples = []
    baseline_at = WARMUP if seconds > WARMUP else 0
    baseline, final = {}, {}
    with (output / "samples.jsonl").open("x", encoding="utf-8") as stream:
        for target in range(0, seconds + 1, INTERVAL):
            deadline = origin + target
            while time.monotonic() < deadline:
                progress(db)
                time.sleep(max(0.0, min(0.25, deadline - time.monotonic())))
            elapsed = time.monotonic() - origin
            running, queued, completed, failed = activity(db)
            if failed or not all(proc.is_running() for proc in processes.values()):
                raise RuntimeError("Failed operation or exited service")
            if completed and not summary.get("first_result_checked"):
                check_first_result(db)
                summary["first_result_checked"] = True
            timings = {}
            for route, expected in (("/readyz", "ready"), ("/healthz", "ok")):
                started = time.perf_counter()
                try:
                    timings[route] = health(base, route, expected)
                except Exception as error:
                    summary["failed_probe"] = {
                        "route": route, "at_second": target, "status": getattr(error, "code", None),
                        "duration_ms": round((time.perf_counter() - started) * 1000, 3),
                    }
                    raise
            summary["healthy_samples"] += 1
            if shutil.disk_usage(output).free < 3 * 1024 * MIB:
                raise RuntimeError("Low free disk space")
            data = {"seconds": round(elapsed, 4), "running": running, "queued": queued,
                    "latency_ms": timings,
                    "completed": completed, "processes": {k: memory(p) for k, p in processes.items()}}
            if summary.get("track_postgres_tree"):
                members = {baseline_at: baseline, seconds: final}.get(target)
                data["postgres_tree"] = database_tree(
                    processes["postgres"], data["processes"]["postgres"], members=members
                )
            stream.write(json.dumps(data) + "\n")
            stream.flush()
            samples.append(data)
            summary.update(elapsed_seconds=elapsed, samples=len(samples), completed=completed,
                           min_active=min(s["running"] + s["queued"] for s in samples),
                           both_at_sample=sum(s["running"] == 2 for s in samples))
            save_summary(output / "status.json", summary)
            if target % 60 == 0:
                print(target, "s, completed", completed, "running", running, "queued", queued, flush=True)
    summary["max_sample_gap"] = max(b["seconds"] - a["seconds"] for a, b in zip(samples, samples[1:]))
    summary["memory"] = trends(samples)
    if summary.get("track_postgres_tree"):
        summary["postgres_tree"] = tree_trends(samples)
    summary["latency_ms"] = {}
    for route in ("/readyz", "/healthz"):
        values = [s["latency_ms"][route] for s in samples]
        summary["latency_ms"][route] = {"median": statistics.median(values), "max": max(values)}
    drain = time.monotonic() + 150
    while any(activity(db)[:2]):
        if time.monotonic() > drain:
            raise TimeoutError("Queue did not drain")
        time.sleep(0.25)
    if not summary.get("first_result_checked"):
        check_first_result(db)
        summary["first_result_checked"] = True
    spans = db.execute("""
        SELECT extract(epoch FROM created_at)::float8, extract(epoch FROM started_at)::float8,
               extract(epoch FROM finished_at)::float8
        FROM server_operations WHERE kind='task' AND status='completed'
    """).fetchall()
    if not spans or any(not created <= started <= finished for created, started, finished in spans):
        raise RuntimeError("Inconsistent job timestamps")
    # The original loaded memory test counts queued and running jobs. Record
    # that population separately from actual work in the two scheduler slots.
    summary["active_queue"] = overlap(((a, c) for a, _, c in spans), start, seconds)
    summary.update(overlap(((b, c) for _, b, c in spans), start, seconds))
    timeline = [[round(t - start, 6) for t in row] for row in sorted(spans)]
    save_summary(output / "intervals.json", {"created_started_finished_seconds": timeline})
    summary["completed"] = len(spans)
    summary["bad_operations"] = db.execute("""
        SELECT count(*) FROM server_operations WHERE kind='task' AND
            (status <> 'completed' OR worker_slot IS NOT NULL OR
             (result->>'received')::int IS DISTINCT FROM %s OR
             (result->'stages'->>'evaluated')::int IS DISTINCT FROM %s OR
             (result->'stages'->>'failed')::int IS DISTINCT FROM 0)
    """, (SOURCES, SOURCES)).fetchone()[0]
    summary["verified_reports"] = db.execute(
        "SELECT count(*) FROM applicability_reports WHERE collector_evidence IS NOT NULL"
    ).fetchone()[0]
    if summary.get("track_postgres_tree"):
        # Keep this observation outside the measured series and both verdicts.
        drained = {}
        postgres = processes["postgres"]
        after = database_tree(postgres, memory(postgres), members=drained)
        summary["postgres_handle_changes"] = {
            "baseline_second": baseline_at, "final_second": seconds,
            "at_final": handle_changes(baseline, final),
            "after_drain": handle_changes(baseline, drained),
            "drained_tree": after,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--postgres-tree", action="store_true",
                        help="Also check total private memory and handle counts for the database and its children")
    parser.add_argument("--smoke", action="store_true", help="30-second pilot only")
    parser.add_argument("--checks-per-source", default=CHECKS, type=int,
                        help="Use larger signed reports for sustained load (24 to 48 checks)")
    args = parser.parse_args()
    if not CHECKS <= args.checks_per_source <= MAX_CHECKS:
        parser.error("Expected 24 to 48 checks per source")
    payload, output = args.payload.resolve(), args.output.resolve()
    server = payload / "auditledger-server.exe"
    expected = args.expected_sha256.lower()
    if digest(server) != expected:
        parser.error("Unexpected server hash")
    output.mkdir(parents=True, exist_ok=False)
    summary = {"verdict": "INCOMPLETE", "sha256": expected, "cleaned": False,
               "sources_per_operation": SOURCES, "checks_per_source": args.checks_per_source,
               "queue_depth": QUEUE_DEPTH, "track_postgres_tree": args.postgres_tree}
    save_summary(output / "status.json", summary)
    root, processes = None, {}
    try:
        with tempfile.TemporaryDirectory(prefix="al-soak-") as folder:
            root = Path(folder)
            with observed_stack(payload, root, args.checks_per_source, summary) as (db, base, processes):
                copy = root / "auditledger-server.exe"
                if digest(copy) != expected:
                    raise RuntimeError("Unexpected copy")
                measure(db, base, processes, 30 if args.smoke else DURATION, output, summary)
                summary["same_binary"] = digest(copy) == digest(server) == expected
    except Exception as error:
        summary.update(verdict="NOT_PASS", failure=type(error).__name__)
        raise
    finally:
        summary["cleaned"] = (root is not None and not root.exists()
                              and not any(p.is_running() for p in processes.values()))
        save_summary(output / "status.json", summary)
    summary["issues"] = gates(summary)
    summary["queue_issues"] = gates(summary, require_uninterrupted_execution=False)
    summary["queue_verdict"] = "NOT_PASS" if summary["queue_issues"] else "PASS"
    summary["verdict"] = "PASS" if not summary["issues"] else "NOT_PASS"
    if args.smoke:
        summary["verdict"] = summary["queue_verdict"] = "SMOKE"
    save_summary(output / "status.json", summary)
    print(summary["verdict"], summary["issues"], flush=True)
    if args.smoke:
        return int(bool(set(summary["issues"]) - {"duration", "memory", "postgres_tree", "readiness", "concurrency"})
                   or (args.postgres_tree and summary["postgres_tree"]["min_processes"] < 2)
                   or summary["seconds_with_overlap"] != 30 or summary["healthy_samples"] != 4)
    return int(bool(summary["issues"]))


if __name__ == "__main__":
    raise SystemExit(main())
