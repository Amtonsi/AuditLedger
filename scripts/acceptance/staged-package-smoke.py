"""Exercise an extracted Windows package using a fresh, disposable loopback instance."""

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.request import urlopen


def available_port():
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        return server.getsockname()[1]


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--payload", required=True, type=Path)
    cli.add_argument("--data", required=True, type=Path)
    cli.add_argument("--evidence", required=True, type=Path)
    args = cli.parse_args()
    if sys.platform != "win32":
        cli.error("This test requires Windows.")
    payload, data, evidence = (path.resolve() for path in (args.payload, args.data, args.evidence))
    if not data.is_relative_to(Path(os.environ["LOCALAPPDATA"]).resolve()):
        cli.error("Create the disposable data directory under LOCALAPPDATA.")
    args.evidence.mkdir(parents=True, exist_ok=False)
    data.mkdir(exist_ok=False)
    python = payload / "python" / "python.exe"
    runtime = payload / "runtime.py"
    if not (python.is_file() and runtime.is_file()):
        cli.error("Use the complete staged Windows payload.")
    db_port, web_port = available_port(), available_port()
    while web_port == db_port:
        web_port = available_port()
    processes = {}
    state = {"database_port": db_port, "http_port": web_port, "steps": {}, "ready": False}
    began = time.monotonic()

    def command(*arguments):
        return [python, runtime, *arguments]

    def launch(step, *arguments):
        with (evidence / f"{step}.log").open("xb") as output:
            return subprocess.Popen(command(*arguments), stdout=output, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW)

    def stop_process_tree(process):
        if process.poll() is not None:
            return
        taskkill = Path(os.environ["SystemRoot"]) / "System32" / "taskkill.exe"
        subprocess.run([taskkill, "/pid", str(process.pid), "/t", "/f"], check=False, timeout=15,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        process.wait(timeout=15)

    try:
        prepared = launch("prepare", "prepare", data, "--db-port", str(db_port), "--web-port", str(web_port))
        try:
            state["steps"]["prepare"] = prepared.wait(timeout=100)
        finally:
            stop_process_tree(prepared)
        if prepared.returncode:
            raise RuntimeError("Preparation failed. See prepare.log.")
        processes["database"] = launch("database", "database", data)
        initializer = launch("initialize", "initialize", data)
        try:
            state["steps"]["initialize"] = initializer.wait(timeout=2200)
        finally:
            stop_process_tree(initializer)
        if initializer.returncode:
            raise RuntimeError("Initialization failed. See initialize.log.")
        for component in ("serve", "scheduler", "worker"):
            processes[component] = launch(component, component, data)
        for _ in range(60):
            try:
                with urlopen(f"http://127.0.0.1:{web_port}/readyz", timeout=2) as reply:
                    state["ready"] = json.load(reply).get("status") == "ready"
                if state["ready"]:
                    break
            except (OSError, ValueError):
                time.sleep(1)
        if not state["ready"] or any(process.poll() is not None for process in processes.values()):
            raise RuntimeError("The four components did not become ready.")
        catalogs = json.loads((data / "admin" / "catalog-results.json").read_bytes())
        state["catalogs"] = {source: catalogs[source]["records"] for source in ("bdu", "bda", "cve")}
        state["oval_profiles"] = list(catalogs["oval"])
        manifest = json.loads((payload / "catalogs" / "manifest.json").read_bytes())
        if bundled := manifest.get("fstec_oval"):
            selected = catalogs.get("fstec_oval", {})
            if any(selected.get(key) != bundled[key] for key in ("sha256", "published_date", "records")):
                raise RuntimeError("Bundled FSTEC Windows OVAL was not imported correctly.")
            state["fstec_oval"] = {key: selected[key] for key in ("sha256", "published_date", "records")}
            state["fstec_oval"]["parts"] = len(selected["parts"])
    finally:
        state["elapsed_seconds"] = round(time.monotonic() - began, 2)
        for component in ("worker", "scheduler", "serve"):
            if (process := processes.get(component)) is not None:
                stop_process_tree(process)
        if (database := processes.get("database")) is not None and database.poll() is None:
            with (evidence / "shutdown.log").open("xb") as output:
                stopped = subprocess.run([payload / "postgres" / "bin" / "pg_ctl.exe", "-D",
                                          data / "database" / "cluster", "-m", "fast", "-w", "stop"],
                                         timeout=30, stdout=output, stderr=subprocess.STDOUT, check=False)
                state["steps"]["shutdown"] = stopped.returncode
            if database.poll() is None and stopped.returncode:
                stop_process_tree(database)
            database.wait(timeout=15)
        (evidence / "result.json").write_text(json.dumps(state, indent=2), encoding="utf-8")
    print(json.dumps(state), flush=True)


if __name__ == "__main__":
    main()
