"""Фиксированные инвентаризационные запросы только для чтения в аутентифицированных сеансах управления."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
import base64
import binascii
from collections import Counter
import gzip
import io
import json
import ntpath
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import zlib

from . import audit_accounts, file_inventory
from .sources.base import CatalogError, json_document


MAX_OUTPUT = 6 * 1024 * 1024
COLLECTION_TIMEOUT = 35
FULL_DISK_TIMEOUT = 480
INVENTORY_PROTOCOL = "auditledger-inventory/1"
RPC_SYSTEM_FILES = (
    r"System32\netapi32.dll", r"System32\drivers\mrxsmb.sys", r"System32\wintrust.dll",
    r"System32\crypt32.dll", r"System32\ntoskrnl.exe", r"System32\ntdll.dll",
)

WINDOWS = Path(__file__).with_name("windows_inventory.ps1").read_text(encoding="utf-8")
WINDOWS_AUDIT = Path(__file__).with_name("windows_host_audit.ps1").read_text(encoding="utf-8")
WINDOWS_SYSTEM = Path(__file__).with_name("windows_system_files.ps1").read_text(encoding="utf-8")
WINDOWS_ACCOUNTS = Path(__file__).with_name("windows_local_accounts.ps1").read_text(encoding="utf-8")
WINDOWS_SSH_HOST_KEY = r"""
$path = Join-Path $env:ProgramData 'ssh\ssh_host_ed25519_key.pub'
$key = $null
if ([IO.File]::Exists($path)) {
    $file = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if (-not ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        $stream = [IO.File]::OpenRead($path)
        try {
            if ($stream.Length -le 512) {
                $reader = [IO.StreamReader]::new($stream)
                try {
                    $buffer = New-Object char[] 513
                    $count = $reader.ReadBlock($buffer, 0, $buffer.Length)
                    $line = -join $buffer[0..([Math]::Max($count - 1, 0))]
                    if ($line -cmatch '\Assh-ed25519[ \t]+([A-Za-z0-9+/]{68})(?:[ \t]+[^\r\n]*)?\r?\n?\z') {
                        $key = $Matches[1]
                    }
                } finally { $reader.Dispose() }
            }
        } finally { $stream.Dispose() }
    }
}
[pscustomobject]@{computer = $env:COMPUTERNAME; key = $key}
"""

WINDOWS_SSH = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$stream = [IO.MemoryStream]::new([Convert]::FromBase64String([Console]::ReadLine()))
$reader = [IO.StreamReader]::new([IO.Compression.GZipStream]::new($stream, [IO.Compression.CompressionMode]::Decompress))
try { $inputData = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
$probe = [scriptblock]::Create($inputData.probe)
$result = & $probe $inputData.file_roots_json | ConvertTo-Json -Depth 6 -Compress
$bytes = [Text.Encoding]::UTF8.GetBytes($result)
$output = [Console]::OpenStandardOutput()
$gzip = [IO.Compression.GZipStream]::new($output, [IO.Compression.CompressionMode]::Compress, $true)
try { $gzip.Write($bytes, 0, $bytes.Length) } finally { $gzip.Dispose() }
$output.Flush()
"""

WINRM = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$inputData = [Console]::In.ReadToEnd() | ConvertFrom-Json
$secure = [Security.SecureString]::new()
foreach ($character in $inputData.secret.ToCharArray()) { $secure.AppendChar($character) }
$secure.MakeReadOnly()
$credential = [System.Management.Automation.PSCredential]::new($inputData.username, $secure)
$remote = [scriptblock]::Create($inputData.probe)
try {
    $addresses = @([Net.Dns]::GetHostAddresses($inputData.hostname) | ForEach-Object {$_.ToString()})
    if ($inputData.address -notin $addresses -or ($addresses | Where-Object {$_ -notin $inputData.addresses})) {
        [Console]::WriteLine('AUDIT_DNS_CHANGED')
        exit 3
    }
    $options = New-PSSessionOption -OpenTimeout 7000 -OperationTimeout 20000
    $session = New-PSSession -ComputerName $inputData.hostname -UseSSL:([bool]$inputData.use_ssl) -Authentication $inputData.authentication -Credential $credential -SessionOption $options
    try {
        $result = Invoke-Command -Session $session -ScriptBlock $remote -ArgumentList $inputData.file_roots_json
        $result | ConvertTo-Json -Depth 6 -Compress
    } finally {
        Remove-PSSession -Session $session
    }
} catch {
    if ($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -match 'AccessDenied') {
        [Console]::WriteLine('AUDIT_ACCESS_DENIED')
    } else {
        [Console]::WriteLine('AUDIT_SESSION_FAILED')
    }
    exit 2
}
"""

WINDOWS_RPC = Path(__file__).with_name("windows_rpc.ps1")


LINUX = r"""
export LC_ALL=C
printf 'host\t%s\n' "$(hostname)"
printf 'os\t%s\n' "$(uname -s)"
printf 'release\t%s\n' "$(uname -r)"
printf 'architecture\t%s\n' "$(uname -m)"
if [ -r /etc/os-release ]; then
    awk -F= '/^(ID|NAME|PRETTY_NAME|VERSION_ID|CPE_NAME)=/{key=$1; sub(/^[^=]*=/, ""); print key "\t" $0}' /etc/os-release
fi
for file in /etc/astra_version /etc/astra/build_version /etc/astra/hotfix_version /etc/astra_license; do
    if [ -r "$file" ]; then
        awk -v path="$file" 'NR <= 20 && length($0) <= 512 &&
          (path != "/etc/astra_license" || /^DESCRIPTION=/) {print "release_fact\t" path "\t" $0}' "$file"
    fi
done
if command -v dpkg-query >/dev/null 2>&1; then
    printf 'manager\tdpkg\n'
    result=$(dpkg-query -W -f='${db:Status-Abbrev}\t${binary:Package}\t${Version}\t${Architecture}\n') &&
        printf '%s\n' "$result" | awk -F '\t' '$1 ~ /^ii/ { print "pkg\t" $2 "\t" $3 "\t" $4 }'
elif command -v rpm >/dev/null 2>&1; then
    printf 'manager\trpm\n'
    rpm -qa --qf 'pkg\t%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n'
elif command -v apk >/dev/null 2>&1; then
    printf 'manager\tapk\n'
    awk '/^P:/{name=substr($0,3)} /^V:/{version=substr($0,3)} /^A:/{arch=substr($0,3)}
         /^$/{if (name && version) print "pkg\t" name "\t" version "\t" arch; name=version=arch=""}
         END{if (name && version) print "pkg\t" name "\t" version "\t" arch}' /lib/apk/db/installed
else
    printf 'warning\tsoftware_unavailable\n'
    exit 0
fi || printf 'warning\tsoftware_unavailable\n'
"""


def bounded_command(command, data=None, *, timeout=COLLECTION_TIMEOUT, extra_env=None, keep_timeout_output=False):
    def read_pipe(stream, limit, process):
        result = bytearray()
        while buffer := stream.read1(65536):
            result.extend(buffer)
            if len(result) > limit:
                process.kill()
                raise CatalogError("Ответ службы инвентаризации превысил лимит.")
        return bytes(result)

    def send_input(stream):
        with stream:
            try:
                stream.write(data)
            except BrokenPipeError:
                pass

    with subprocess.Popen(
        command, stdin=subprocess.PIPE if data else subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, env={**os.environ, "LC_ALL": "C", **(extra_env or {})},
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ) as process, ThreadPoolExecutor(max_workers=3) as pool:
        stdout = pool.submit(read_pipe, process.stdout, MAX_OUTPUT, process)
        stderr = pool.submit(read_pipe, process.stderr, 32 * 1024, process)
        stdin = pool.submit(send_input, process.stdin) if data else None
        try:
            status = process.wait(timeout=timeout)
            if stdin is not None:
                stdin.result()
            return status, stdout.result(), stderr.result()
        except subprocess.TimeoutExpired:
            process.kill()
            output = stdout.result() if keep_timeout_output else None
            raise subprocess.TimeoutExpired("inventory transport", timeout, output=output) from None
        except BaseException:
            process.kill()
            raise


def powershell():
    if os.name != "nt":
        return None
    path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return str(path) if path.is_file() else None


def encoded(script):
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


def windows_probe(profile, script=None, *, file_walk=None):
    options = {"paths": profile.file_roots if script is None else [],
               "all_local_disks": script is None and not profile.file_roots}
    if options["all_local_disks"] and file_walk is not None:
        options["file_walk"] = file_walk
    return {"probe": WINDOWS if script is None else script,
            "file_roots_json": json.dumps(options, ensure_ascii=False)}


def read_local_windows(file_roots=(), *, script=None):
    executable = powershell()
    if not executable:
        raise CatalogError("Для локального аудита нужна Windows PowerShell.")
    probe = WINDOWS if script is None else script
    options = json.dumps({"paths": file_roots, "all_local_disks": not file_roots}, ensure_ascii=False)
    payload = json.dumps({"probe": probe, "options": options}, ensure_ascii=False).encode("utf-8")
    launcher = r"""
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$data = [Console]::In.ReadToEnd() | ConvertFrom-Json
$probe = [ScriptBlock]::Create($data.probe)
& $probe $data.options | ConvertTo-Json -Depth 7 -Compress
"""
    timeout = 150 if script == WINDOWS_AUDIT else FULL_DISK_TIMEOUT if script is None and not file_roots else COLLECTION_TIMEOUT
    status, raw, _ = bounded_command(
        [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded(launcher)],
        payload, timeout=timeout,
    )
    return ("collected", raw) if status == 0 and raw else ("failed", None)


def windows_ssh_command(profile, script=None, *, file_walk=None):
    import base64

    # Использовать локальный канал в Windows, чтобы не зависеть от передачи stdin по SSH.
    payload = json.dumps(windows_probe(profile, script, file_walk=file_walk), ensure_ascii=False).encode("utf-8")
    argument = base64.b64encode(gzip.compress(payload, mtime=0)).decode("ascii")
    launcher = "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand " + encoded(WINDOWS_SSH)
    command = f'cmd.exe /d /s /c "echo {argument} | {launcher}"'
    if len(command) <= 8000:
        return command, None
    # cmd.exe не может вместить полный сценарий проверки из-за ограничения длины командной строки.
    # Тот же приёмник вместо этого принимает сжатый запрос через stdin по SSH.
    return launcher, (argument + "\n").encode("ascii")


def read_ssh(profile, candidate, platform, *, script=None):
    executable = shutil.which("ssh")
    if not executable:
        raise CatalogError("На сервере инвентаризации требуется клиент OpenSSH.")
    if not Path(profile.identity_file).is_file() or not Path(profile.known_hosts).is_file():
        raise CatalogError("Проверьте файлы закрытого ключа и доверенных SSH-узлов на сервере.")
    host_keys = Path(profile.known_hosts).as_posix()
    options = [
        "BatchMode=yes", "StrictHostKeyChecking=yes", "GlobalKnownHostsFile=none",
        f'UserKnownHostsFile="{host_keys}"', f"HostKeyAlias={candidate['hostname']}",
        "CheckHostIP=no", "UpdateHostKeys=no", "IdentityAgent=none", "IdentitiesOnly=yes",
        "PreferredAuthentications=publickey", "PasswordAuthentication=no", "KbdInteractiveAuthentication=no",
        "ClearAllForwardings=yes", "ConnectTimeout=5", "ConnectionAttempts=1",
    ]
    if platform == "windows":
        remote, request = windows_ssh_command(profile, script, file_walk=candidate.get("file_walk_cursor"))
    else:
        remote, request = "sh -s", LINUX.encode("ascii")
    arguments = [flag for option in options for flag in ("-o", option)]
    status, output, errors = bounded_command(
        [executable, "-F", "none", "-T", *arguments, "-i", profile.identity_file, "-l", profile.username, "--",
         candidate["asset"], remote],
        request,
        timeout=FULL_DISK_TIMEOUT if platform == "windows" and script is None and not profile.file_roots else COLLECTION_TIMEOUT,
    )
    if status:
        error = errors.lower()
        if any(text in error for text in (b"connection refused", b"connect to host", b"network is unreachable")):
            return "unavailable", None
        if any(text in error for text in (b"host key verification failed", b"remote host identification has changed",
                                          b"certificate invalid", b"no matching host key")):
            return "untrusted", None
        return ("denied" if b"permission denied" in error else "failed"), None
    if platform == "windows":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(output)) as stream:
                output = stream.read(MAX_OUTPUT + 1)
        except (OSError, EOFError, zlib.error) as exc:
            raise CatalogError("Неполный ответ сборщика Windows по SSH.") from exc
        if len(output) > MAX_OUTPUT:
            raise CatalogError("Ответ службы инвентаризации превысил лимит.")
    return "collected", output


def read_winrm(profile, candidate, *, script=None, workgroup=False, use_http=False):
    hostname = candidate["hostname"]
    username = profile.username
    if use_http and (workgroup or not profile.allow_winrm_http or not profile.covers(hostname)):
        return "untrusted", None
    if workgroup:
        computer = profile._rpc_targets.get(candidate["asset"])
        if not computer or computer != candidate.get("computer") or not profile._audit_account:
            return "untrusted", None
        hostname = candidate["asset"]
        username = f"{computer}\\{username}"
    try:
        with socket.create_connection((candidate["asset"], 5985 if use_http else 5986), timeout=4) as connection:
            if not use_http:
                with ssl.create_default_context().wrap_socket(connection, server_hostname=hostname):
                    pass
    except ssl.SSLError:
        return "untrusted", None
    except OSError:
        return "unavailable", None
    executable = powershell()
    if not executable:
        raise CatalogError("Для WinRM нужен планировщик на Windows с Windows PowerShell.")
    if account := getattr(profile, "_audit_account", None):
        secret = audit_accounts.password(*account)
    else:
        if not profile.password_file:
            raise CatalogError("Для профиля WinRM не задана учётная запись.")
        try:
            with Path(profile.password_file).open("rb") as stream:
                password = stream.read(4097)
        except OSError as exc:
            raise CatalogError("Служба планировщика не может прочитать файл секрета WinRM.") from exc
        if not 0 < len(password) <= 4096 or not (secret := password.decode("utf-8-sig").rstrip("\r\n")):
            raise CatalogError("Файл секрета WinRM пуст или превышает допустимый размер.")
    data = json.dumps({
        "hostname": hostname, "address": candidate["asset"], "addresses": candidate["addresses"],
        "username": username, "secret": secret, "authentication": "Negotiate" if workgroup else "Kerberos",
        "use_ssl": not use_http,
        **windows_probe(profile, script, file_walk=candidate.get("file_walk_cursor")),
    }).encode("ascii")
    status, output, _ = bounded_command(
        [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded(WINRM)],
        data,
        timeout=FULL_DISK_TIMEOUT if script is None and not profile.file_roots else COLLECTION_TIMEOUT,
    )
    if status:
        marker = output.strip()
        if marker == b"AUDIT_DNS_CHANGED":
            return "untrusted", None
        if marker == b"AUDIT_ACCESS_DENIED":
            return "denied", None
        return "failed", None
    return "collected", output


def _ed25519_key(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9+/]{68}", value):
        return False
    try:
        wire = base64.b64decode(value, validate=True)
    except binascii.Error:
        return False
    return len(wire) == 51 and wire.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20")


@contextmanager
def _ssh_pin_lock(path):
    # Независимые процессы планировщика не должны одновременно выполнять ротацию одного и того же файла.
    lock = path.with_name(f".{path.name}.lock")
    with lock.open("a+b") as stream:
        try:
            if os.name == "nt":
                import msvcrt

                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise CatalogError("Подключение SSH к этому узлу уже выполняется другим заданием.") from exc
        yield


def read_enrolled_ssh(winrm_profile, ssh_profile, candidate, ssh_target):
    path = Path(ssh_profile.known_hosts)
    hostname = ssh_target["hostname"]
    prefix = f"{hostname} ssh-ed25519 "
    with _ssh_pin_lock(path):
        if path.is_symlink():
            raise CatalogError("Файл подтверждённого ключа SSH должен быть обычным файлом.")
        try:
            with path.open("rb") as stream:
                pin = stream.read(512).decode("ascii")
        except FileNotFoundError:
            pin = None
        except UnicodeError as exc:
            raise CatalogError("Файл подтверждённого ключа SSH повреждён.") from exc

        if pin is not None:
            if not pin.startswith(prefix) or not _ed25519_key(pin[len(prefix):].removesuffix("\n")):
                raise CatalogError("Файл подтверждённого ключа SSH не соответствует имени узла или повреждён.")
            status, raw = read_ssh(ssh_profile, ssh_target, "windows")
            if status != "untrusted":
                return status, raw, None

        status, raw = read_winrm(winrm_profile, candidate, script=WINDOWS_SSH_HOST_KEY, workgroup=True)
        if status != "collected":
            return ("untrusted" if pin is not None else status), None, (
                "WinRM HTTPS недоступен для подтверждения ключа SSH." if status == "unavailable"
                else "WinRM HTTPS не подтвердил ключ SSH."
            )
        try:
            if raw is None or len(raw) > 1024:
                raise ValueError("Unexpected key response size")
            response = json_document(raw.decode("utf-8-sig"))
            if not isinstance(response, dict) or set(response) != {"computer", "key"}:
                raise ValueError("Unexpected key response")
            computer = response["computer"]
            if not isinstance(computer, str) or computer.casefold() != candidate["computer"]:
                return "untrusted", None, "Имя компьютера в ответе WinRM HTTPS не совпало с реестром."
            key = response["key"]
        except (CatalogError, UnicodeError, ValueError):
            return "untrusted", None, "Получен некорректный ответ WinRM HTTPS при чтении ключа SSH."
        if key is None:
            return ("untrusted" if pin is not None else "unavailable"), None, (
                "На узле недоступен стандартный публичный ключ OpenSSH Ed25519."
            )
        if not _ed25519_key(key):
            return "untrusted", None, "WinRM HTTPS вернул некорректный публичный ключ OpenSSH."
        updated = prefix + key + "\n"
        if pin is not None and pin.rstrip("\n") == updated.rstrip("\n"):
            return "untrusted", None, "Ключ, предъявленный OpenSSH, не совпал с ключом из WinRM HTTPS."

        with tempfile.TemporaryDirectory(prefix=".ssh-trust-", dir=path.parent) as staging:
            temporary = Path(staging) / "known_hosts"
            temporary.write_bytes(updated.encode("ascii"))
            trial = ssh_profile.model_copy(update={"known_hosts": str(temporary)})
            status, raw = read_ssh(trial, ssh_target, "windows")
            if status == "collected":
                os.replace(temporary, path)
                return status, raw, ("Ключ OpenSSH обновлён через WinRM HTTPS." if pin is not None
                                     else "Ключ OpenSSH получен через WinRM HTTPS.")
        if status == "untrusted":
            return status, None, "Ключ, предъявленный OpenSSH, не совпал с ключом из WinRM HTTPS."
        return status, raw, None


def read_smb_file_search(profile, asset, computer, folders):
    if not folders or not profile._audit_account:
        return {"status": "unavailable", "folders": []}
    try:
        with socket.create_connection((asset, 445), timeout=3):
            pass
    except OSError:
        return {"status": "unavailable", "folders": []}
    username = profile.username if "\\" in profile.username else f"{computer}\\{profile.username}"
    payload = json.dumps({"asset": asset, "username": username, "secret": audit_accounts.password(*profile._audit_account),
                          "folders": [folder.model_dump() for folder in folders]}).encode("ascii")
    try:
        code, output, _ = bounded_command([sys.executable, "-m", "auditledger.smb_file_search"], payload, timeout=35)
        if not code:
            result = json_document(output)
            if isinstance(result, dict) and result.get("status") in ("complete", "partial", "unavailable"):
                return result
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "folders": []}
    except (OSError, CatalogError):
        pass
    return {"status": "failed", "folders": []}


def merge_rpc_directory_files(response, frame):
    windows_directory = response.get("windows_directory")
    software, coverage = response.get("software"), response.get("software_coverage")
    if (not file_inventory.local_path(windows_directory) or not isinstance(frame, dict)
            or not isinstance(software, list) or not isinstance(coverage, dict)):
        raise CatalogError("Некорректный ответ инвентаризации системных каталогов WMI.")
    directories, rows = frame.get("directories"), frame.get("software")
    if not isinstance(directories, list) or not isinstance(rows, list) or len(directories) != 2:
        raise CatalogError("Некорректный перечень системных каталогов WMI.")
    remaining = {ntpath.join(windows_directory, relative).casefold() for relative in (r"System32\drivers", "System32")}
    readable = set()
    for item in directories:
        path = item.get("path") if isinstance(item, dict) else None
        if (not file_inventory.local_path(path) or path.casefold() not in remaining
                or item.get("status") not in ("collected", "partial", "unavailable", "skipped")):
            raise CatalogError("Ответ WMI содержит каталог за пределами заданного обследования.")
        remaining.remove(path.casefold())
        if item["status"] in ("collected", "partial"):
            readable.add(path.casefold())
    counts = Counter()
    for row in rows:
        path = row.get("reference") if isinstance(row, dict) else None
        if (not file_inventory.local_path(path) or row.get("source") != "files"
                or ntpath.dirname(path).casefold() not in readable or row.get("name") != ntpath.basename(path)):
            raise CatalogError("Ответ WMI содержит файл за пределами проверенных системных каталогов.")
        counts[ntpath.dirname(path).casefold()] += 1
    software.extend(rows)
    files = coverage.setdefault("files", {"roots": [], "records": 0})
    files.update(status="partial" if (readable or files["roots"]) else "unavailable", scope="wmi_directories",
                 records=files["records"] + len(rows), directories=[
                     {"path": item["path"], "status": item["status"], "records": counts[item["path"].casefold()]}
                     for item in directories
                 ])


def read_rpc(profile, candidate, *, registry_only=False):
    executable = powershell()
    if not executable:
        raise CatalogError("Для RPC нужен планировщик на Windows с Windows PowerShell.")
    if not (account := profile._audit_account):
        raise CatalogError("Для RPC нужна локальная учётная запись Windows.")
    if registry_only and (not candidate.get("computer") or
                          profile._rpc_targets.get(candidate["asset"]) != candidate["computer"]):
        return "untrusted", None
    try:
        with socket.create_connection((candidate["asset"], 135), timeout=4):
            pass
    except OSError:
        return "unavailable", None
    request_id = secrets.token_hex(16)
    request = {"protocol": INVENTORY_PROTOCOL, "request_id": request_id,
               "address": candidate["asset"], "computer": candidate.get("computer", ""),
               "username": profile.username, "secret": audit_accounts.password(*account)}
    request.update({"registry_only": True} if registry_only else {"system_file_plan": RPC_SYSTEM_FILES})
    payload = json.dumps(request).encode("ascii")
    checkpoint_prefix = b"AUDIT_RPC_CHECKPOINT "
    defender_prefix = b"AUDIT_RPC_DEFENDER "
    software_prefix = b"AUDIT_RPC_SOFTWARE "
    root_files_prefix = b"AUDIT_RPC_ROOT_FILES "
    directory_files_prefix = b"AUDIT_RPC_DIRECTORY_FILES "
    services_prefix = b"AUDIT_RPC_SERVICES "
    timed_out = False
    try:
        status, output, _ = bounded_command(
            [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(WINDOWS_RPC)],
            payload, timeout=30 if registry_only else 100, keep_timeout_output=True,
        )
    except subprocess.TimeoutExpired as exc:
        output = exc.output or b""
        if not output.startswith(checkpoint_prefix) or b"\n" not in output:
            raise
        status, timed_out = 0, True
    if status or not output:
        marker = output.strip()
        detail = {
            b"AUDIT_RPC_SESSION_FAILED": "WMI/DCOM не смог открыть служебный сеанс.",
            b"AUDIT_RPC_OS_FAILED": "Сеанс открыт, но WMI не вернул сведения об ОС.",
            b"AUDIT_RPC_INVENTORY_FAILED": "Сеанс открыт, но сбор инвентаризации прервался.",
        }.get(marker)
        if detail:
            raise CatalogError(detail)
        return {b"AUDIT_ACCESS_DENIED": "denied", b"AUDIT_WRONG_HOST": "untrusted",
                b"AUDIT_RPC_UNAVAILABLE": "unavailable"}.get(marker, "failed"), None
    first, _, rest = output.partition(b"\n")
    checkpoint = first.startswith(checkpoint_prefix)
    response = json_document(first[len(checkpoint_prefix):] if checkpoint else output)
    if (not isinstance(response, dict) or response.get("protocol") != INVENTORY_PROTOCOL or
            response.get("request_id") != request_id or response.get("address") != candidate["asset"]):
        raise CatalogError("Ответ сборщика WMI не соответствует текущему запросу AuditLedger.")
    if registry_only and (checkpoint or response.get("registry_only") is not True):
        raise CatalogError("WMI не вернул результат чтения реестра.")
    if checkpoint:
        sections = response.get("rpc_sections")
        if not isinstance(sections, dict):
            raise CatalogError("Контрольная запись WMI не содержит разделы инвентаризации.")
        frames = {}
        for line in rest.splitlines(keepends=True):
            if timed_out and not line.endswith(b"\n"):
                break
            marker, separator, raw = line.partition(b" ")
            prefix = marker + separator
            if prefix not in (defender_prefix, software_prefix, root_files_prefix, directory_files_prefix,
                              services_prefix) or prefix in frames:
                raise CatalogError("Неверный раздел дополнительной инвентаризации WMI.")
            frames[prefix] = json_document(raw)
        if defender_prefix in frames:
            sections["defender"] = frames[defender_prefix]
        elif not timed_out and "defender" in sections:
            raise CatalogError("Ответ сборщика WMI не содержит состояние Microsoft Defender.")
        if services_prefix in frames:
            fallback = frames[services_prefix]
            service_status = sections.get("services")
            value = fallback.get("value") if isinstance(fallback, dict) else None
            if (not isinstance(service_status, dict) or service_status.get("status") != "unavailable"
                    or not isinstance(value, dict) or value.get("scope") != "registry_configuration"
                    or not isinstance(value.get("entries"), list)):
                raise CatalogError("Неверный ответ при чтении конфигурации служб через WMI.")
            sections["services"] = {**service_status, "status": "partial", "value": value}
        if software_prefix in frames:
            extra = frames[software_prefix]
            sources = {"msi", "user_registry"}
            if (not isinstance(extra, dict) or not isinstance(extra.get("software"), list)
                    or not isinstance(extra.get("coverage"), dict) or extra["coverage"].keys() != sources
                    or not isinstance(response.get("software"), list)
                    or not isinstance(response.get("software_coverage"), dict)):
                raise CatalogError("Неверный ответ при чтении дополнительных источников ПО через WMI.")
            if any(not isinstance(row, dict) or row.get("source") not in sources for row in extra["software"]):
                raise CatalogError("Ответ сборщика WMI содержит неизвестный источник ПО.")
            response["software"].extend(extra["software"])
            response["software_coverage"].update(extra["coverage"])
        if root_files_prefix in frames:
            extra = frames[root_files_prefix]
            coverage = extra.get("coverage") if isinstance(extra, dict) else None
            rows = extra.get("software") if isinstance(extra, dict) else None
            roots = coverage.get("roots") if isinstance(coverage, dict) else None
            if (not isinstance(rows, list) or not isinstance(roots, list)
                    or any(not isinstance(root, str) or not re.fullmatch(r"[A-Za-z]:\\", root) for root in roots)
                    or not isinstance(response.get("software"), list)
                    or not isinstance(response.get("software_coverage"), dict)):
                raise CatalogError("Неверная выборка файлов в корне диска через WMI.")
            normalized_roots = {root.casefold() for root in roots}
            for row in rows:
                path = row.get("reference") if isinstance(row, dict) else None
                if (not file_inventory.local_path(path) or row.get("source") != "files"
                        or ntpath.dirname(path).casefold() not in normalized_roots):
                    raise CatalogError("Ответ WMI содержит файл вне проверенного корня диска.")
            response["software"].extend(rows)
            response["software_coverage"]["files"] = {
                "status": "partial" if roots else "unavailable", "roots": roots,
                "records": len(rows), "errors": coverage.get("errors"), "scope": "drive_roots",
            }
        if directory_files_prefix in frames:
            merge_rpc_directory_files(response, frames[directory_files_prefix])
        output = json.dumps(response, ensure_ascii=False).encode("utf-8")
    return "collected", output
