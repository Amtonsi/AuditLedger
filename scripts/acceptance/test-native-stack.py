"""Выполняет приёмочные тесты на узле Windows с изолированным PostgreSQL и упакованным рабочим процессом Rust."""

import argparse
import os
import secrets
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from psycopg.conninfo import make_conninfo


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", required=True, type=Path)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--pattern", default="test*.py", help="test module filename pattern")
    parser.add_argument("--pytest", action="store_true",
                        help="Also collect function tests such as HTTP availability (requires the qa group)")
    args = parser.parse_args()
    payload, evidence = args.payload.resolve(), args.evidence.resolve()
    if os.name != "nt":
        parser.error("use this scenario from a Windows host")
    evidence.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="auditledger-stack-") as directory:
        return run_suite(payload, evidence, Path(directory) / "pg", args.pattern, args.pytest)


def run_suite(payload, evidence, cluster, pattern, use_pytest):
    postgres = payload / "postgres" / "bin"
    secret = cluster.parent / "init-secret.txt"
    password = secrets.token_urlsafe(32)
    with socket.socket() as listen:
        listen.bind(("127.0.0.1", 0))
        port = listen.getsockname()[1]
    secret.write_text(password + "\n", encoding="ascii")
    with (evidence / "postgres-init.log").open("wb") as log:
        try:
            subprocess.run(
                [postgres / "initdb.exe", "-D", cluster, "-U", "audit_fixture", "--auth=scram-sha-256",
                 "--pwfile", secret, "--encoding=UTF8", "--no-locale"],
                stdout=log, stderr=subprocess.STDOUT, check=True,
            )
        finally:
            secret.unlink(missing_ok=True)
    ctl = postgres / "pg_ctl.exe"
    with (evidence / "postgres-lifecycle.log").open("wb") as log:
        subprocess.run(
            [ctl, "start", "-D", cluster, "-l", evidence / "postgres.log", "-o", f"-h 127.0.0.1 -p {port}", "-w"],
            stdout=log, stderr=subprocess.STDOUT, check=True,
        )
        try:
            env = {
                **os.environ, "PYTHONUTF8": "1", "AUDIT_TEST_WORKER": str(payload / "audit-worker.exe"),
                "AUDIT_TEST_DATABASE_URL": make_conninfo(
                    host="127.0.0.1", port=port, user="audit_fixture", password=password, dbname="postgres"),
            }
            env.pop("AUDIT_DATABASE_URL", None)
            library = payload / "audit_worker.dll"
            if library.is_file():
                env["AUDIT_TEST_WINDOWS_RANGES"] = str(library)
            if use_pytest:
                env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
                runner = ["pytest", "-p", "no:cacheprovider", "-o", f"python_files={pattern}",
                          "-o", "faulthandler_timeout=300", "--tb=short", "-v", "tests"]
            else:
                runner = ["unittest", "discover", "-s", "tests", "-p", pattern, "-v"]
            with (evidence / "tests.log").open("wb") as test_log:
                result = subprocess.run(
                    [sys.executable, "-m", *runner],
                    cwd=Path(__file__).resolve().parents[2], env=env, stdout=test_log, stderr=subprocess.STDOUT,
                )
            return result.returncode
        finally:
            subprocess.run([ctl, "stop", "-D", cluster, "-m", "fast", "-w"],
                           stdout=log, stderr=subprocess.STDOUT, check=True)


if __name__ == "__main__":
    raise SystemExit(main())
