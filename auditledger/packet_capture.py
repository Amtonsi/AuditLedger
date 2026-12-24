"""Создаёт сводку ручного захвата Wireshark без сохранения данных пакетов."""

import os
import re
import signal
import struct
import subprocess
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from threading import Event, Lock, Thread
from uuid import uuid4

from .network import ReportError


SNAPLEN = 96
PCAP_BYTE_ORDER = {
    b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">",
}
CAPTURE_ERROR = "Wireshark не начал захват. Проверьте доступ службы к интерфейсу и драйверу."
_lock = Lock()
_current = None


def configuration():
    if os.name == "nt":
        root = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Wireshark"
        default = r"\Device\NPF_Loopback"
        interface = os.getenv("AUDIT_WIRESHARK_INTERFACE", default)
        valid = interface == default or re.fullmatch(r"\\Device\\NPF_\{[A-Fa-f0-9-]{36}\}", interface)
        dumpcap = root / "dumpcap.exe"
    else:
        default = "lo"
        interface = os.getenv("AUDIT_WIRESHARK_INTERFACE", default)
        valid = re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}", interface) and interface != "any"
        dumpcap = Path("/usr/bin/dumpcap")
    if valid and dumpcap.is_file():
        return dumpcap, interface, interface == default
    return None


def summarize(stream):
    header = stream.read(24)
    order = PCAP_BYTE_ORDER.get(header[:4])
    if len(header) != 24 or order is None:
        raise ReportError(CAPTURE_ERROR)
    limit = struct.unpack_from(order + "I", header, 16)[0]
    if not 0 < limit <= SNAPLEN:
        raise ReportError(CAPTURE_ERROR)
    digest = sha256(header)
    size, packets = len(header), 0
    yield packets, size, digest
    while record := stream.read(16):
        if len(record) != 16:
            raise ReportError("Последняя запись захвата неполная.")
        captured, original = struct.unpack_from(order + "II", record, 8)
        if captured > limit or captured > original:
            raise ReportError("Получена некорректная запись захвата.")
        packet = stream.read(captured)
        if len(packet) != captured:
            raise ReportError("Последняя запись захвата неполная.")
        digest.update(record)
        digest.update(packet)
        packets += 1
        size += len(record) + len(packet)
        yield packets, size, digest


class Capture:
    def __init__(self, config, project, owner):
        dumpcap, interface, self.loopback = config
        self.id, self.project, self.owner = uuid4(), project, owner
        self.progress = (0, 0)
        self.digest = None
        self.partial = False
        self.finished, self.stopping = Event(), Event()
        self.process = subprocess.Popen(
            [dumpcap, "-i", interface, "-p", "-s", str(SNAPLEN), "-q", "-P", "-w", "-"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        Thread(target=self.read, name="wireshark-capture", daemon=True).start()

    def read(self):
        try:
            with self.process.stdout as stream:
                for packets, size, self.digest in summarize(stream):
                    self.progress = (packets, size)
            if self.process.wait() != 0 or not self.stopping.is_set():
                self.partial = True
        except (OSError, ReportError):
            self.partial = True
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait()
        finally:
            self.finished.set()

    def stop(self):
        if self.finished.is_set():
            return
        self.stopping.set()
        if self.process.poll() is None:
            try:
                self.process.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
            except OSError:
                self.partial = True
                self.process.terminate()
        if not self.finished.wait(4):
            self.partial = True
            self.process.kill()
            if not self.finished.wait(2):
                raise ReportError("Процесс захвата ещё завершается. Повторите попытку.")

    def result(self):
        if self.digest is None:
            raise ReportError(CAPTURE_ERROR)
        packets, size = self.progress
        return {"packets": packets, "capture_bytes": size,
                "capture_status": "partial" if self.partial else "stopped"}, self.digest.hexdigest()


def start(project, owner):
    global _current
    config = configuration()
    if config is None:
        raise ReportError("Захват недоступен. Проверьте установку Wireshark и настройку интерфейса сервера.")
    with _lock:
        if _current is not None:
            if not _current.finished.is_set() or _current.digest is not None:
                raise ReportError("Сначала завершите текущий захват и сохраните сводку.")
        try:
            _current = Capture(config, project, owner)
        except OSError as exc:
            raise ReportError(CAPTURE_ERROR) from exc


def status(project):
    with _lock:
        capture = _current
        if capture is None or capture.project != project:
            return None
        packets, size = capture.progress
        return {"id": capture.id, "owner": capture.owner, "loopback": capture.loopback,
                "finished": capture.finished.is_set(), "packets": packets, "size": size}


@contextmanager
def finish(project, capture_id, actor, *, administrator=False):
    global _current
    with _lock:
        capture = _current
        if capture is None or capture.project != project or capture.id != capture_id:
            raise ReportError("Этот захват уже завершён или недоступен.")
        if capture.owner != actor and not administrator:
            raise ReportError("Завершить захват может его автор или администратор проекта.")
        capture.stop()
        if capture.digest is None:
            _current = None
            raise ReportError(CAPTURE_ERROR)
        yield capture.result()
        _current = None


def shutdown():
    global _current
    with _lock:
        if _current is not None:
            _current.stop()
            _current = None
