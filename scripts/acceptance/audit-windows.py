"""Выполняет обычный аутентифицированный аудит одной авторизованной виртуальной машины Windows."""

import argparse
import json
import os
import secrets
import subprocess
import sys
import time
from hashlib import sha256
from ipaddress import ip_address, ip_network
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from xml.etree import ElementTree

import httpx
import psycopg
from psycopg.rows import dict_row


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from auditledger import auth, managed_collectors, managed_inventory, snapshot_storage
from auditledger.__main__ import add_project


def until(check, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = check()
        if result is not None:
            return result
        time.sleep(1)
    raise RuntimeError("Acceptance scenario timed out.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--group-file", type=Path, required=True)
    parser.add_argument("--group", required=True)
    parser.add_argument("--address", type=ip_address, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--legacy-snapshot", type=Path, action="append", default=[])
    parser.add_argument("--workspace", action="store_true", help="Evaluate the current checkout with the isolated installed catalogs")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    if not (args.data.parent / "installer-runtime-verified.json").is_file():
        raise SystemExit("Use the isolated database created by the unpacked installer test.")
    config = json.loads((args.data / "app" / "runtime.json").read_bytes())
    os.environ.update(config)
    dsn = config["AUDIT_DATABASE_URL"]
    source = json.loads(args.group_file.read_bytes())
    raw_group = next(group for group in source["groups"] if group["id"] == args.group)
    group = managed_inventory.Group.model_validate(raw_group)
    if not any(args.address in ip_network(net) for net in group.networks):
        raise SystemExit("The designated VM is outside the operator's approved inventory group.")
    if not group.windows or group.windows.transport != "ssh" or not group.vmware_leases:
        raise SystemExit("The scenario requires the approved VMware lease file and a Windows SSH profile.")
    discovery = managed_inventory.discover_vmware(group.vmware_leases, args.address, args.address, group.windows)
    if len(discovery["hosts"]) != 1:
        raise SystemExit("Expected one authorized VM in the configured VMware lease file.")
    independent_probe = (
        "$os = Get-CimInstance Win32_OperatingSystem; "
        "ConvertTo-Json -Compress -InputObject @{caption=$os.Caption; build=$os.BuildNumber; "
        "version=$os.Version; architecture=$os.OSArchitecture}"
    )
    status, output = managed_collectors.read_ssh(group.windows, discovery["hosts"][0], "windows",
                                                script=independent_probe)
    if status != "collected":
        raise SystemExit(f"Independent OS facts unavailable: {status}")
    expected = json.loads(output)
    if isinstance(expected, str):
        expected = json.loads(expected)
    exe = args.payload / "python" / "python.exe"
    runtime = args.payload / "runtime.py"
    processes = {}
    monitor_errors = 0

    def start(component):
        command = ([sys.executable, "-m", "auditledger", component] if args.workspace and component in ("serve", "scheduler")
                   else [exe, runtime, component, args.data])
        with (args.output / f"{component}.log").open("wb") as log:
            return subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW)

    def connect():
        return psycopg.connect(dsn, row_factory=dict_row)

    def database_online():
        try:
            with connect() as db:
                return db.execute("SELECT current_database() AS db").fetchone()
        except psycopg.OperationalError:
            return None

    try:
        processes["database"] = start("database")
        until(database_online)
        if args.workspace:
            owner = json.loads((args.data / "admin" / "owner.json").read_bytes())
            owner_dsn = psycopg.conninfo.make_conninfo(dsn, user="audit_owner", password=owner["owner_password"])
            with (args.output / "migrations.log").open("wb") as log:
                subprocess.run([sys.executable, "-m", "auditledger", "migrate", "--provision-runtime"], cwd=ROOT,
                               env={**os.environ, "AUDIT_DATABASE_URL": owner_dsn,
                                    "AUDIT_DB_APP_PASSWORD": owner["runtime_password"]}, check=True, timeout=120,
                               stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
        if args.legacy_snapshot:
            directory = args.output / "legacy"
            directory.mkdir()
            legacy = []
            with (directory / "assessment.log").open("xb") as log:
                for item in args.legacy_snapshot:
                    output = directory / item.name
                    if item.suffix != ".json" or output.exists():
                        raise RuntimeError("Provide unique names for legacy inventory snapshots.")
                    start_time = time.monotonic()
                    checked = subprocess.run([exe, runtime, "cli", args.data, "legacy-windows-inventory", item, output,
                                              "--assess-applications"], stdout=log, stderr=subprocess.STDOUT, timeout=180)
                    case = {"capture": str(item), "exit_code": checked.returncode,
                            "seconds": round(time.monotonic() - start_time, 3)}
                    if checked.returncode == 0:
                        checked_report = json.loads(output.read_bytes())
                        assessment = checked_report["assessment"]
                        findings = assessment["findings"]
                        case.update(product=checked_report["product"], system_status=assessment["os"],
                                    systems=sum(row.get("scope") == "os" for row in findings),
                                    applications=sum(row.get("scope") == "application" for row in findings),
                                    oval=[row["id"] for row in findings if row.get("oval_id")])
                    legacy.append(case)
            (directory / "result.json").write_text(json.dumps(legacy, ensure_ascii=False, indent=2), encoding="utf-8")
            if any(case["exit_code"] for case in legacy):
                raise RuntimeError("A legacy assessment failed. See legacy/assessment.log.")
        name = "qa-" + secrets.token_hex(8)
        password = secrets.token_urlsafe(30)
        with connect() as db:
            db.execute("INSERT INTO users(username, password_hash, server_admin) VALUES (%s,%s,true)",
                       (name, auth.make_password(password)))
        project = add_project("Приёмочный аудит", name)
        raw_group["project_id"] = str(project)
        raw_group["networks"] = [f"{args.address}/{args.address.max_prefixlen}"]
        manifest = args.data / "app" / f"{name}.json"
        manifest.write_text(json.dumps({"groups": [raw_group]}), encoding="utf-8")
        os.environ["AUDIT_MANAGED_INVENTORY_FILE"] = str(manifest)
        for component in ("serve", "scheduler", "worker"):
            processes[component] = start(component)
        with httpx.Client(base_url="http://" + config["AUDIT_HTTP_ADDR"], trust_env=False, timeout=15) as client:
            def ready():
                try:
                    return True if client.get("/readyz").status_code == 200 else None
                except httpx.TransportError:
                    return None

            until(ready)
            login = client.post("/login", data={"username": name, "password": password})
            assert login.status_code == 303
            csrf = client.get("/api/v1/session").json()["csrf"]
            settings = client.get("/settings")
            assert settings.status_code == 200
            fstec = "Обновить Windows OVAL из БДУ ФСТЭК" in settings.text
            if fstec and not args.workspace:
                assert client.post("/settings/update/bdu", data={"csrf": csrf, "via": "fstec"}).status_code == 422
                results = args.data / "app" / "state" / "oval-fstec" / "active.json"
                active_before = json.loads(results.read_bytes())["sha256"]
                assert client.post("/settings/update/oval", data={"csrf": csrf, "via": "fstec"}).status_code == 303
                with connect() as db:
                    update = db.execute("SELECT id FROM server_operations WHERE kind = 'oval'").fetchone()["id"]
            path = f"/projects/{project}/tasks"
            form = {"csrf": csrf, "name": "Контрольная инвентаризация", "mode": "managed_inventory",
                    "platform": "windows", "scope": str(args.address), "parallelism": 1, "inventory_group": group.id}
            outside = client.post(path, data={**form, "scope": "192.0.2.250"})
            assert outside.status_code == 422, outside.status_code
            assert client.post(path, data=form).status_code == 303
            with connect() as db:
                task = db.execute("SELECT id FROM project_tasks WHERE project_id = %s", (project,)).fetchone()["id"]
            response = client.post(f"{path}/{task}/start", data={"csrf": csrf})
            assert response.status_code == 303, response.status_code
            operation = parse_qs(urlsplit(response.headers["location"]).query)["operation"][0]

            def completed():
                nonlocal monitor_errors
                try:
                    with connect() as db:
                        row = db.execute("SELECT status, result FROM server_operations WHERE id = %s", (operation,)).fetchone()
                except psycopg.OperationalError as exc:
                    monitor_errors += 1
                    print(f"Operation {operation}: monitoring database error {type(exc).__name__}", flush=True)
                    return None
                return row if row["status"] in ("completed", "failed", "cancelled") else None

            row = until(completed, 900)
            assert row["status"] == "completed", row["status"]
            summary = row["result"]["managed_inventory"]
            assert summary["discovered"] == 1 and summary["received"] == 1, (summary["discovered"], summary["received"])
            with connect() as db:
                row = db.execute("""SELECT id, project_id, operation_id, host(asset) AS asset, report, sha256
                    FROM managed_inventory_snapshots WHERE project_id = %s AND operation_id = %s""",
                                 (project, operation)).fetchone()
            report = snapshot_storage.open_snapshot(row)["report"]
            audit = report.get("audit", {})
            observed_os = {field: report[field] for field in ("os", "build", "architecture")}
            assert observed_os == {"os": expected["caption"], "build": expected["build"],
                                   "architecture": expected["architecture"]}, observed_os
            exports = {}
            for kind in ("html", "xml", "pdf"):
                exported = client.get(f"{path}/reports/{operation}", params={"format": kind})
                assert exported.status_code == 200 and exported.content.startswith(b"age-encryption.org/v1")
                (args.output / f"report.{kind}.age").write_bytes(exported.content)
                plaintext = subprocess.check_output([args.payload / "age" / "age.exe", "--decrypt", "-i",
                                                     args.data / "admin" / "reports.agekey",
                                                     args.output / f"report.{kind}.age"],
                                                    creationflags=subprocess.CREATE_NO_WINDOW)
                if kind == "xml":
                    ElementTree.fromstring(plaintext)
                else:
                    assert plaintext.lower().lstrip().startswith(b"%pdf-" if kind == "pdf" else b"<!doctype html")
                exports[kind] = {"bytes": len(plaintext), "sha256": sha256(plaintext).hexdigest()}
            result = {
                "target": str(args.address), "project": str(project), "operation": operation,
                "independent_os_facts": expected, "collected_host": report["host"],
                "collected_os_facts": observed_os, "exports": exports,
                "discovered": summary["discovered"], "received": summary["received"],
                "software_count": len(report["software"]), "coverage": report.get("software_coverage"),
                "warnings": report["warnings"], "sections": {key: value["status"] for key, value in audit.get("sections", {}).items()},
                "catalog_status": audit.get("catalog_status"), "catalogs": summary.get("catalogs", {}),
                "catalog_findings": {key: audit.get(key, []) for key in ("vulnerability_matches", "bdu_only")},
                "outside_scope_rejected": True,
                "monitor_database_errors": monitor_errors,
            }
            if fstec and not args.workspace:
                def update_finished():
                    with connect() as db:
                        pending = db.execute("SELECT status, error FROM server_operations WHERE id = %s", (update,)).fetchone()
                    return pending if pending["status"] in ("completed", "failed", "cancelled") else None

                try:
                    result["fstec_update"] = until(update_finished, 180)
                except RuntimeError:
                    result["fstec_update"] = {"status": "timed_out"}
                result["fstec_update"].update(active_before=active_before,
                                               active_after=json.loads(results.read_bytes())["sha256"])
            (args.output / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
            print(f"Audit {operation}: {result['software_count']} inventory rows")
    finally:
        for name in ("worker", "scheduler", "serve"):
            proc = processes.get(name)
            if proc and proc.poll() is None:
                subprocess.run(["taskkill.exe", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
        cluster = args.data / "database" / "cluster"
        if (cluster / "postmaster.pid").is_file():
            subprocess.run([args.payload / "postgres" / "bin" / "pg_ctl.exe", "-D", cluster, "-m", "fast", "-w", "stop"],
                           check=True, capture_output=True)


if __name__ == "__main__":
    main()
