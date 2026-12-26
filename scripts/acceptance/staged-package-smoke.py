"""Проверяет нативную поставку Windows в одноразовом каталоге под LOCALAPPDATA."""

import argparse
import bz2
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from zipfile import ZipFile

from defusedxml.ElementTree import iterparse
import httpx
import psutil


def available_port():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        return server.getsockname()[1]


def seed_layout(directory, manifest):
    files = {}
    for path in directory.iterdir():
        if path.is_symlink() or not path.is_file():
            raise RuntimeError("Unexpected catalog entry")
        stat = path.stat()
        files[path.name] = (stat.st_size, stat.st_mtime_ns)
    if set(files) != {"manifest.json", *manifest["files"]}:
        raise RuntimeError("The staged catalog file list has changed")
    return files


def count_definitions(source):
    total = 0
    for _, node in iterparse(source, events=("end",), forbid_dtd=True):
        if node.tag == "{http://oval.mitre.org/XMLSchema/oval-definitions-5}definition":
            total += 1
        node.clear()
    return total


def check_fstec_parts(seed, bundled, selected):
    parts = selected.get("parts")
    if (not isinstance(parts, list) or len(parts) < 2
            or bundled["file"] != "fstec-scanoval.zip"):
        raise RuntimeError("Incomplete FSTEC archive")
    path = seed / "fstec-scanoval.zip"
    with path.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != bundled["sha256"]:
            raise RuntimeError("FSTEC archive checksum mismatch")
    with ZipFile(path) as archive:
        members = set(archive.namelist())
        if len(members) != len(parts) or len(members) != len(archive.infolist()):
            raise RuntimeError("Unexpected number of FSTEC parts")
        for index, part in enumerate(parts, start=1):
            if (not isinstance(part, dict) or type(part.get("part")) is not int
                    or part["part"] != index or part.get("filename") not in members
                    or part.get("published_date") != bundled["published_date"]
                    or type(part.get("records")) is not int or part["records"] <= 0):
                raise RuntimeError("Missing or inconsistent FSTEC part")
            members.remove(part["filename"])
            with archive.open(part["filename"]) as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != part.get("sha256"):
                    raise RuntimeError("FSTEC part checksum mismatch")
            with archive.open(part["filename"]) as source:
                if count_definitions(source) != part["records"]:
                    raise RuntimeError("Wrong definition count in FSTEC part")
        if sum(item["records"] for item in parts) != bundled["records"]:
            raise RuntimeError("FSTEC part counts do not add up")


def check_catalogs(manifest, catalogs, seed):
    counts = {}
    for source in ("bdu", "bda", "cve"):
        actual = catalogs[source]["records"]
        if type(actual) is not int or actual <= 0 or actual != manifest["catalogs"][source]["records"]:
            raise RuntimeError(f"Unexpected {source} record count")
        counts[source] = actual
    if set(catalogs["oval"]) != set(manifest["oval"]):
        raise RuntimeError("Installed OVAL profiles differ from the manifest")
    for name, expected in manifest["oval"].items():
        actual = catalogs["oval"][name]
        filename = expected["file"]
        if Path(filename).name != filename:
            raise RuntimeError("Invalid OVAL seed filename")
        reader = bz2.open if filename.endswith(".bz2") else open
        with reader(seed / filename, "rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        if (actual.get("profile") != name or actual.get("platform") != expected["platform"]
                or actual.get("records") != expected["rules"] or actual.get("sha256") != digest):
            raise RuntimeError("Installed OVAL profile does not match its seed")
    result = {"catalogs": counts, "oval_profiles": sorted(catalogs["oval"])}
    if bundled := manifest.get("fstec_oval"):
        selected = catalogs.get("fstec_oval", {})
        keys = ("sha256", "published_date", "records")
        if any(selected.get(key) != bundled[key] for key in keys) or not selected.get("parts"):
            raise RuntimeError("Bundled FSTEC Windows OVAL was not imported correctly")
        check_fstec_parts(seed, bundled, selected)
        result["fstec_oval"] = {key: selected[key] for key in keys}
        result["fstec_oval"]["parts"] = len(selected["parts"])
    return result


def check_first_login(client, saved_password=None):
    # Only called for the new test cluster. There is no argument for an existing instance.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from auditledger.auth import FIRST_ACCOUNT, FIRST_PASSWORD

    def login(password, destination):
        response = client.post("/login", data={"username": FIRST_ACCOUNT, "password": password})
        if response.status_code != 303 or response.headers.get("location") != destination:
            raise RuntimeError(f"Unexpected local sign-in response ({response.status_code})")

    if saved_password is not None:
        login(saved_password, "/welcome")
        if client.get("/api/v1/session").status_code != 200:
            raise RuntimeError("Changed password did not survive restart")
        return saved_password

    login(FIRST_PASSWORD, "/account")
    if client.get("/api/v1/session").status_code != 403:
        raise RuntimeError("First sign-in was not restricted")
    page = client.get("/account")
    csrf = re.search(r'name="csrf"\s+value="([A-Za-z0-9_-]{43})"', page.text)
    if page.status_code != 200 or not csrf:
        raise RuntimeError("Missing password change form")
    new = "Local-test-5!" + secrets.token_urlsafe(28)
    response = client.post("/account/password", data={
        "csrf": csrf[1], "current": FIRST_PASSWORD, "new": new, "confirmation": new,
    })
    if response.status_code != 303 or client.get("/api/v1/session").status_code != 401:
        raise RuntimeError("Password change did not end the first session")
    login(new, "/welcome")
    if client.get("/api/v1/session").status_code != 200 or client.get("/").status_code != 200:
        raise RuntimeError("The new local account cannot open a session")
    return new


def stop_tree(process):
    if process.poll() is not None:
        return
    try:
        parent = psutil.Process(process.pid)
        owned = parent.children(recursive=True) + [parent]
    except psutil.NoSuchProcess:
        return
    for child in owned:
        try:
            child.terminate()
        except psutil.NoSuchProcess:
            pass
    _, alive = psutil.wait_procs(owned, timeout=15)
    if alive:
        raise RuntimeError("A test process did not exit")
    process.wait(timeout=10)


def check_migrations(payload, data, env, port):
    root = Path(__file__).resolve().parents[2] / "migrations"
    expected = {
        path.name: hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        for path in root.glob("*.sql")
    }
    if not expected:
        raise RuntimeError("Missing reference migration scripts")
    owner = json.loads((data / "admin/owner.json").read_bytes())
    output = subprocess.run(
        [payload / "postgres/bin/psql.exe", "-X", "-w", "-A", "-t", "-h", "127.0.0.1",
         "-p", str(port), "-U", "audit_owner", "-d", "audit_ledger", "-v", "ON_ERROR_STOP=1",
         "-c", "SELECT name, sha256 FROM schema_migrations ORDER BY name"],
        stdin=subprocess.DEVNULL, capture_output=True, cwd=payload, check=True, timeout=30,
        creationflags=subprocess.CREATE_NO_WINDOW, env={**env, "PGPASSWORD": owner["owner_password"]},
    )
    rows = output.stdout.decode("ascii").splitlines()
    if len(rows) != len(expected) or dict(row.split("|", 1) for row in rows) != expected:
        raise RuntimeError("Migration names or checksums differ from the current checkout")
    return len(rows)


def owns_listener(supervisor, address):
    for child in psutil.Process(supervisor.pid).children():
        try:
            if any(c.status == psutil.CONN_LISTEN and c.laddr == address for c in child.net_connections(kind="tcp")):
                return True
        except psutil.NoSuchProcess:
            continue
    return False


def start_services(payload, data, evidence, state, db_port, web_port, agent_host, saved_password=None):
    server = payload / "auditledger-server.exe"
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("AUDIT_", "AUDITLEDGER_", "PG"))}
    env.update(AUDIT_INSTALL_AGENT_ADDRESS=agent_host, AUDIT_INSTALL_AGENT_FALLBACK_PORT="0")
    processes = {}

    seed = payload / "catalogs"
    manifest = json.loads((seed / "manifest.json").read_bytes())
    pristine = seed_layout(seed, manifest)

    def launch(step, action, *arguments):
        with (evidence / f"{step}.log").open("xb") as output:
            return subprocess.Popen([server, action, data, *arguments], cwd=payload, env=env,
                                    stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW)

    def finish(step, timeout, *arguments):
        process = launch(step, "install-" + step, *arguments)
        try:
            if step == "initialize":
                deadline = time.monotonic() + timeout
                while process.poll() is None:
                    if seed_layout(seed, manifest) != pristine:
                        raise RuntimeError("Catalog source changed during import")
                    if time.monotonic() > deadline:
                        raise subprocess.TimeoutExpired(step, timeout)
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        continue
            state["steps"][step] = process.wait(timeout=timeout)
        finally:
            stop_tree(process)
        if process.returncode:
            raise RuntimeError(f"{step} failed. See {step}.log")

    try:
        if saved_password is None:
            finish("prepare", 120, "--db-port", str(db_port), "--web-port", str(web_port))
        runtime = json.loads((data / "app/runtime.json").read_bytes())
        if (runtime["AUDIT_HTTP_ADDR"] != f"127.0.0.1:{web_port}"
                or runtime["AUDIT_AGENT_HTTPS_ADDR"] != f"{agent_host}:443"
                or "AUDIT_AGENT_FALLBACK_PORT" in runtime
                or runtime.get("AUDIT_INITIAL_CATALOG_REFRESH") == "1"):
            raise RuntimeError("Expected an offline loopback installation")
        processes["database"] = launch("database", "install-service", "database")
        if saved_password is None:
            finish("initialize", 2400)
            installed = json.loads((data / "admin/catalog-results.json").read_bytes())
            state.update(check_catalogs(manifest, installed, payload / "catalogs"))
        for component in ("serve", "scheduler", "worker"):
            processes[component] = launch(component, "install-service", component)
        base = f"http://127.0.0.1:{web_port}"
        with httpx.Client(base_url=base, trust_env=False, follow_redirects=False, timeout=20,
                          headers={"Origin": base, "Referer": base + "/"}) as client:
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                if any(p.poll() is not None for p in processes.values()):
                    raise RuntimeError("One of the four test services exited")
                try:
                    ready = client.get("/readyz", timeout=3)
                    if ready.status_code == 200 and ready.json().get("status") == "ready":
                        break
                except (httpx.TransportError, ValueError):
                    pass
                time.sleep(0.5)
            else:
                raise RuntimeError("Timed out waiting for readiness")
            state["ready"] = True
            # The HTTP and TLS listeners may come up at different times.
            deadline = time.monotonic() + 25
            for component, address in (("database", ("127.0.0.1", db_port)),
                                       ("serve", ("127.0.0.1", web_port)), ("serve", (agent_host, 443))):
                while not owns_listener(processes[component], address):
                    if time.monotonic() > deadline or processes[component].poll() is not None:
                        raise RuntimeError(f"Missing listener owned by the disposable {component} process")
                    time.sleep(0.2)
            state["listeners"] = True
            state["migrations"] = check_migrations(payload, data, env, db_port)
            lease = client.post("/internal/v1/lease", headers={"Authorization": "Bearer " + runtime["AUDIT_WORKER_TOKEN"]},
                                json={"protocol": 1, "engine_version": "0.1.0", "worker": "release-clean-check"})
            if lease.status_code != 200 or lease.json().get("job", False) is not None:
                raise RuntimeError("A fresh database did not return an empty worker lease")
            state["empty_lease"] = True
            health = client.get("/healthz")
            if health.status_code != 200 or health.json().get("status") != "ok":
                raise RuntimeError("Unexpected health response")
            password = check_first_login(client, saved_password)
            state["first_login_and_password_change" if saved_password is None else "account_preserved"] = True
            if any(p.poll() is not None for p in processes.values()):
                raise RuntimeError("Not all services survived sign-in")
            if seed_layout(seed, manifest) != pristine:
                raise RuntimeError("A service changed the installation media")
            state["catalog_files_unchanged"] = True
            return password
    finally:
        failed = []
        for component in ("worker", "scheduler", "serve"):
            if (process := processes.get(component)) is not None:
                try:
                    stop_tree(process)
                except (OSError, RuntimeError, psutil.Error, subprocess.TimeoutExpired):
                    failed.append(component)
        if (database := processes.get("database")) is not None and database.poll() is None:
            try:
                with (evidence / "shutdown.log").open("xb") as output:
                    stopped = subprocess.run([payload / "postgres/bin/pg_ctl.exe", "-D",
                                              data / "database/cluster", "-m", "fast", "-w", "stop"],
                                             env=env, cwd=payload, timeout=90, stdout=output,
                                             stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
                    state["steps"]["shutdown"] = stopped.returncode
                if stopped.returncode:
                    failed.append("postgres")
                else:
                    database.wait(timeout=30)
            finally:
                stop_tree(database)
        if failed:
            raise RuntimeError(f"Service cleanup failed for {failed}")


def verify_native_payload(payload, expected_sha256):
    required = ("auditledger-server.exe", "audit-worker.exe", "audit_worker.dll", "postgres/bin/pg_ctl.exe",
                "postgres/bin/postgres.exe", "postgres/bin/psql.exe", "catalogs/manifest.json", "age/age.exe",
                "auditledger/windows_rpc.ps1")
    if any(not (payload / name).is_file() for name in required):
        raise ValueError("Use the complete native Windows payload.")
    with (payload / required[0]).open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if expected_sha256 and digest != expected_sha256.lower():
        raise ValueError("Unexpected server checksum.")
    subprocess.run([payload / required[0], "native-payload-smoke"], check=True, timeout=60)
    return digest


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--payload", required=True, type=Path)
    cli.add_argument("--data", required=True, type=Path)
    cli.add_argument("--evidence", required=True, type=Path)
    cli.add_argument("--expected-sha256", help="Optional SHA-256 of the expected native server")
    args = cli.parse_args()
    if sys.platform != "win32":
        cli.error("This test requires Windows.")
    payload, data, evidence = (path.resolve() for path in (args.payload, args.data, args.evidence))
    if not data.is_relative_to(Path(os.environ["LOCALAPPDATA"]).resolve()):
        cli.error("Create a new disposable data directory under LOCALAPPDATA.")
    for first, second in ((payload, data), (data, evidence), (payload, evidence)):
        if first.is_relative_to(second) or second.is_relative_to(first):
            cli.error("The payload, data and evidence paths must not overlap.")
    try:
        digest = verify_native_payload(payload, args.expected_sha256)
    except (ValueError, subprocess.SubprocessError, OSError) as error:
        cli.error(str(error))
    if data.exists() or evidence.exists():
        cli.error("Both output directories must be new.")
    db_port, web_port = available_port(), available_port()
    while web_port == db_port:
        web_port = available_port()
    for suffix in range(3, 20):
        agent_host = f"127.0.0.{suffix}"
        try:
            with socket.socket() as listener:
                listener.bind((agent_host, 443))
            break
        except OSError:
            pass
    else:
        cli.error("No available agent loopback endpoint.")
    evidence.mkdir(parents=True, exist_ok=False)
    data.mkdir(exist_ok=False)
    state = {"sha256": digest, "steps": {}, "ready": False, "passed": False, "cleaned": False}
    began = time.monotonic()
    try:
        # Keep credentials and the database out of persistent evidence, even after a failed run.
        with tempfile.TemporaryDirectory(prefix="native-", dir=data) as directory:
            password = start_services(payload, Path(directory), evidence, state, db_port, web_port, agent_host)
            restart = {"steps": {}, "ready": False}
            state["restart"] = restart
            (evidence / "restart").mkdir()
            start_services(payload, Path(directory), evidence / "restart", restart,
                           db_port, web_port, agent_host, password)
        state["passed"] = (state["steps"].get("shutdown") == restart["steps"].get("shutdown") == 0
                           and restart.get("account_preserved") is True)
    finally:
        state["elapsed_seconds"] = round(time.monotonic() - began, 2)
        try:
            data.rmdir()
            state["cleaned"] = True
        finally:
            state["passed"] = state["passed"] and state["cleaned"]
            (evidence / "result.json").write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(state), flush=True)
    return int(not state["passed"])


if __name__ == "__main__":
    raise SystemExit(main())
