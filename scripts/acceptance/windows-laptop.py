"""Проверяет кандидата с каталогами установленного ноутбука и входящими в комплект инструментами."""

import json
import os
import re
import runpy
import subprocess
import sys
import traceback
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path


def backup(runtime, program, data, evidence):
    from auditledger import protected_files

    pg_bin = program / "postgres" / "bin"
    runtime["main"].__globals__.update(INSTALL=program, POSTGRES=pg_bin)
    probe = subprocess.run([pg_bin / "pg_dump.exe", "--format=custom", "--no-password", "--lock-wait-timeout=10s"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           env=protected_files.postgres_environment(), timeout=120)
    sequence_denied = re.search(rb"permission denied for sequence [A-Za-z0-9_]+", probe.stderr)
    (evidence / "original-backup-probe.json").write_text(json.dumps({
        "exit_code": probe.returncode,
        "diagnostic": sequence_denied.group().decode("ascii") if sequence_denied else "unclassified",
    }), encoding="utf-8")
    sys.argv = ["runtime.py", "cli", str(data), "backup-encrypted", str(evidence / "laptop-database.age"),
                "--pg-bin", str(pg_bin)]
    return runtime["main"]()


def audit(evidence, kind):
    report = evidence / f"laptop-audit.{kind}.age"
    with ((evidence / "laptop-local-audit-retry.json").open("x", encoding="utf-8") as out,
          (evidence / "laptop-local-audit-retry.log").open("x", encoding="utf-8") as log):
        with redirect_stdout(out), redirect_stderr(log):
            sys.argv = ["auditledger", "local-windows-audit", str(report), "--format", kind]
            try:
                runpy.run_module("auditledger", run_name="__main__")
            except SystemExit as exc:
                return exc.code or 0
            except Exception as exc:
                # Кадры стека определяют этап сбоя, не раскрывая конфигурацию и аргументы команд.
                print(type(exc).__name__, file=log)
                for frame in traceback.extract_tb(exc.__traceback__):
                    print(f"{Path(frame.filename).name}:{frame.lineno} {frame.name}", file=log)
                return 1
    return 0


def main():
    action, source, program, data, evidence, *options = sys.argv[1:]
    source, program, data, evidence = map(Path, (source, program, data, evidence))
    sys.path.insert(0, str(source))
    runtime = runpy.run_path(str(source / "installer" / "windows" / "runtime.py"))
    os.environ.update(runtime["read_json"](data / "app" / "runtime.json"))
    return backup(runtime, program, data, evidence) if action == "backup" else audit(evidence, options[0])


if __name__ == "__main__":
    raise SystemExit(main())
