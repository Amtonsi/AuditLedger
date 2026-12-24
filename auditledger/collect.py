import ctypes
import json
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def linux_fact(path):
    try:
        return {"state": "observed", "value": int(path.read_text(encoding="ascii").strip())}
    except PermissionError:
        return {"state": "denied"}
    except FileNotFoundError:
        return {"state": "unavailable"}
    except (OSError, ValueError):
        return {"state": "error"}


def _windows_system_directory():
    # Определять каталог исполняемого файла через Windows независимо от окружения вызывающего процесса.
    get_directory = ctypes.WinDLL("kernel32", use_last_error=True).GetSystemDirectoryW
    get_directory.argtypes = (ctypes.c_wchar_p, ctypes.c_uint)
    get_directory.restype = ctypes.c_uint
    directory = ctypes.create_unicode_buffer(32768)
    size = get_directory(directory, len(directory))
    if not size:
        raise ctypes.WinError(ctypes.get_last_error())
    if size >= len(directory):
        raise OSError("Windows system directory exceeds the supported path length")
    return Path(directory.value)


def firewall():
    names = ("domain", "private", "public")
    command = (
        "$ErrorActionPreference='Stop'; "
        "$p=Get-NetFirewallProfile -PolicyStore ActiveStore; "
        "$p | ForEach-Object { [pscustomobject]@{name=$_.Name; enabled=$_.Enabled.ToString()} } | "
        "ConvertTo-Json -Compress"
    )
    state = "error"
    profiles = {}
    try:
        executable = _windows_system_directory() / "WindowsPowerShell/v1.0/powershell.exe"
        result = subprocess.run(
            [str(executable), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
            timeout=15, capture_output=True, check=False,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0 and len(result.stdout) < 4096:
            rows = json.loads(result.stdout)
            for row in rows if isinstance(rows, list) else [rows]:
                name, value = row["name"].lower(), row["enabled"]
                if value in {"True", "False"}:
                    profiles[name] = {"state": "observed", "value": value == "True"}
            state = "unavailable"
        elif b"80041003" in result.stderr or b"PermissionDenied" in result.stderr:
            state = "denied"
    except PermissionError:
        state = "denied"
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, AttributeError):
        state = "error"
    return {f"windows.firewall.{name}": profiles.get(name, {"state": state}) for name in names}


def observe():
    family = platform.system().lower()
    if family == "windows":
        facts = firewall()
        release = platform.version()
    elif family == "linux":
        facts = {
            "linux.aslr": linux_fact(Path("/proc/sys/kernel/randomize_va_space")),
            "linux.ipv4_forwarding": linux_fact(Path("/proc/sys/net/ipv4/ip_forward")),
        }
        try:
            distro = platform.freedesktop_os_release()
        except (AttributeError, OSError):
            distro = {}
        release = " ".join(filter(None, (distro.get("ID"), distro.get("VERSION_ID")))) or platform.release()
    else:
        raise ValueError("Local collector supports Windows and Linux")
    return {
        "schema_version": 1, "platform": family, "collector": "auditledger-local/1",
        "captured_at": datetime.now(timezone.utc), "os_release": release,
        "architecture": platform.machine(), "facts": facts,
    }


def capture():
    from .model import Snapshot

    return Snapshot.model_validate(observe())
