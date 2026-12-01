"""Operator-triggered Nmap diagnostics for the local AuditLedger installation."""

import os
import subprocess
from pathlib import Path
from threading import BoundedSemaphore

from .network import ReportError


EXAMPLES = (
    ("nmap --version", "Показывает версию Nmap, установленного на сервере."),
    ("nmap --help", "Показывает команды, доступные в этом окне."),
    ("nmap -sT -p 8080 127.0.0.1", "Проверяет TCP-порт веб-сервера AuditLedger на этом компьютере."),
    ("nmap -sT -p 55436 127.0.0.1", "Проверяет TCP-порт PostgreSQL из штатной Windows-установки."),
)
ARGS = {
    "nmap --version": ("--version",),
    **{command: ("-n", "-Pn", "-sT", "-p", command.split()[3], "--host-timeout", "5s", "127.0.0.1")
       for command, _ in EXAMPLES[2:]},
}
_slot = BoundedSemaphore(1)


def executable():
    if os.name != "nt":
        path = Path("/usr/bin/nmap")
        return path if path.is_file() else None
    base = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    x86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
    candidates = (base / "AuditLedger/tools/Nmap/nmap.exe", base / "Nmap/nmap.exe", x86 / "Nmap/nmap.exe")
    return next((path for path in candidates if path.is_file()), None)


def run(value):
    command = " ".join(value.split())
    if command == "nmap --help":
        return "\n\n".join(f"{example}\n  {meaning}" for example, meaning in EXAMPLES)
    args = ARGS.get(command)
    if args is None:
        raise ReportError("Выберите одну из команд в примерах.")
    nmap = executable()
    if nmap is None:
        raise ReportError("Nmap не найден в системном каталоге сервера.")
    if not _slot.acquire(blocking=False):
        raise ReportError("Сервер уже выполняет диагностику Nmap. Повторите попытку.")
    try:
        completed = subprocess.run([nmap, *args], cwd=nmap.parent, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, timeout=12, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ReportError("Не удалось получить результат Nmap.") from exc
    finally:
        _slot.release()
    output = completed.stdout.decode("utf-8", errors="replace").strip()
    return f"{output}\n\nКод завершения: {completed.returncode}".lstrip()
