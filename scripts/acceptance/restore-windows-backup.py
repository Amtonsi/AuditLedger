"""Restore a laptop backup into a new disposable loopback PostgreSQL cluster."""

import argparse
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from psycopg import Error, connect
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row


def counts(dsn):
    with connect(dsn, row_factory=dict_row, connect_timeout=5) as db:
        return db.execute("""SELECT (SELECT count(*) FROM schema_migrations) AS migrations,
            (SELECT count(*) FROM projects) AS projects, (SELECT count(*) FROM users) AS users,
            (SELECT count(*) FROM catalog_records) AS catalog_records,
            (SELECT count(*) FROM managed_inventory_snapshots) AS snapshots""").fetchone()


def restore(args, control, pg_bin):
    from auditledger import protected_files

    destination = json.loads(control.read_bytes())
    if not 1024 < destination["port"] <= 65535 or destination["port"] == 55436:
        raise RuntimeError("Unexpected port for the disposable cluster.")
    dsn = make_conninfo(host="127.0.0.1", port=destination["port"], user="audit_fixture",
                        password=destination["password"], dbname="postgres")
    runtime = json.loads((args.data / "app" / "runtime.json").read_bytes())
    baseline = counts(runtime["AUDIT_DATABASE_URL"])
    os.environ.update(AUDIT_DATABASE_URL=dsn, AUDIT_AGE_BINARY=runtime["AUDIT_AGE_BINARY"])
    ticks = time.monotonic()
    protected_files.restore(args.backup.resolve(strict=True), (args.data / "admin" / "backups.agekey").resolve(),
                            pg_bin=pg_bin)
    restored = counts(dsn)
    if restored != baseline:
        raise RuntimeError("Restored row counts differ from the live read-only baseline.")
    receipt = {"status": "restored", "source": args.backup.name, "counts": restored,
               "elapsed_seconds": round(time.monotonic() - ticks, 3), "isolated_database": True}
    (args.evidence / "restore-proof.json").write_text(json.dumps(receipt, indent=2), encoding="utf-8")


def run_restore_as_administrator(args, control):
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    arguments = ["-B", str(Path(__file__).resolve()), "--payload", str(args.payload.resolve()),
                 "--data", str(args.data.resolve()), "--backup", str(args.backup.resolve()),
                 "--evidence", str(args.evidence.resolve()), "--scratch", str(args.scratch.resolve()),
                 "--restore-control", str(control)]
    command_line = subprocess.list2cmdline(arguments)
    quoted = lambda value: "'" + value.replace("'", "''") + "'"
    command = (
        f"$child = Start-Process -FilePath {quoted(sys.executable)} -ArgumentList {quoted(command_line)} "
        "-Verb RunAs -PassThru -Wait -WindowStyle Hidden -ErrorAction Stop; exit $child.ExitCode"
    )
    subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", command], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("payload", "data", "backup", "evidence", "scratch"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--restore-control", type=Path)
    args = parser.parse_args()
    pg_bin = args.payload.resolve() / "postgres" / "bin"
    if args.restore_control:
        try:
            restore(args, args.restore_control, pg_bin)
        except (Error, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            failure = {"status": "restore_failed", "exception": type(exc).__name__}
            if isinstance(exc, Error) and exc.sqlstate:
                failure["sqlstate"] = exc.sqlstate
            (args.evidence / "restore-failure.json").write_text(json.dumps(failure, indent=2), encoding="utf-8")
            raise
        return
    evidence, scratch = args.evidence.resolve(), args.scratch.resolve()
    evidence.mkdir(parents=True, exist_ok=False)
    scratch.mkdir(parents=True, exist_ok=True)
    if scratch.is_relative_to(args.data.resolve()) or scratch.is_relative_to(args.payload.resolve()):
        parser.error("Select a scratch directory outside of the installation and the live database.")
    with tempfile.TemporaryDirectory(prefix="pg-restore-", dir=scratch) as directory:
        temp = Path(directory).resolve()
        if temp.parent != scratch:
            raise RuntimeError("The generated restore directory did not resolve inside the scratch directory.")
        cluster = temp / "pg"
        username = "audit_fixture"
        password = secrets.token_urlsafe(32)
        password_file = temp / "init-secret.txt"
        password_file.write_text(password + "\n", encoding="ascii")
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            port = server.getsockname()[1]
        with (evidence / "postgres-lifecycle.log").open("wb") as log:
            try:
                subprocess.run([pg_bin / "initdb.exe", "-D", cluster, "-U", username, "--auth=scram-sha-256",
                                "--pwfile", password_file, "--encoding=UTF8", "--no-locale"],
                               stdout=log, stderr=subprocess.STDOUT, check=True)
            finally:
                password_file.unlink(missing_ok=True)
            ctl = pg_bin / "pg_ctl.exe"
            subprocess.run([ctl, "start", "-D", cluster, "-l", evidence / "postgres.log",
                            "-o", f"-h 127.0.0.1 -p {port}", "-w"],
                           stdout=log, stderr=subprocess.STDOUT, check=True)
            try:
                control = temp / "restore-control.json"
                control.write_text(json.dumps({"port": port, "password": password}), encoding="utf-8")
                print("The new loopback database is ready. Requesting access to the backup key.", flush=True)
                run_restore_as_administrator(args, control)
            finally:
                subprocess.run([ctl, "stop", "-D", cluster, "-m", "fast", "-w"],
                               stdout=log, stderr=subprocess.STDOUT, check=True)
    print((evidence / "restore-proof.json").read_text(encoding="utf-8"), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (Error, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"Restore trial failed: {type(exc).__name__}", file=sys.stderr)
        raise SystemExit(1) from None
