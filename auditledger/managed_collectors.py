"""Fixed read-only inventory probes for authenticated management sessions."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import gzip
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import zlib

from .sources.base import CatalogError


MAX_OUTPUT = 6 * 1024 * 1024
COLLECTION_TIMEOUT = 35
FULL_DISK_TIMEOUT = 480

WINDOWS = Path(__file__).with_name("windows_inventory.ps1").read_text(encoding="utf-8")
WINDOWS_AUDIT = Path(__file__).with_name("windows_host_audit.ps1").read_text(encoding="utf-8")
WINDOWS_SYSTEM = Path(__file__).with_name("windows_system_files.ps1").read_text(encoding="utf-8")
WINDOWS_ACCOUNTS = Path(__file__).with_name("windows_local_accounts.ps1").read_text(encoding="utf-8")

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
$secure = ConvertTo-SecureString -String $inputData.secret -AsPlainText -Force
$credential = New-Object System.Management.Automation.PSCredential($inputData.username, $secure)
$remote = [scriptblock]::Create($inputData.probe)
try {
    $addresses = @([Net.Dns]::GetHostAddresses($inputData.hostname) | ForEach-Object {$_.ToString()})
    if ($inputData.address -notin $addresses -or ($addresses | Where-Object {$_ -notin $inputData.addresses})) {
        [Console]::WriteLine('AUDIT_DNS_CHANGED')
        exit 3
    }
    $options = New-PSSessionOption -OpenTimeout 7000 -OperationTimeout 20000
    $session = New-PSSession -ComputerName $inputData.hostname -UseSSL -Authentication Kerberos -Credential $credential -SessionOption $options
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


def bounded_command(command, data=None, *, timeout=COLLECTION_TIMEOUT):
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
        stderr=subprocess.PIPE, env={**os.environ, "LC_ALL": "C"},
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
            raise subprocess.TimeoutExpired("inventory transport", timeout) from None
        except BaseException:
            process.kill()
            raise


def powershell():
    if os.name != "nt":
        return None
    path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return str(path) if path.is_file() else None


def encoded(script):
    import base64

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

    # Use a local pipe on Windows to avoid depending on delivery of SSH stdin.
    payload = json.dumps(windows_probe(profile, script, file_walk=file_walk), ensure_ascii=False).encode("utf-8")
    argument = base64.b64encode(gzip.compress(payload, mtime=0)).decode("ascii")
    launcher = "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand " + encoded(WINDOWS_SSH)
    command = f'cmd.exe /d /s /c "echo {argument} | {launcher}"'
    if len(command) <= 8000:
        return command, None
    # cmd.exe cannot carry a complete probe beyond its command-line limit.
    # The same receiver accepts its compressed request on SSH stdin instead.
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


def read_winrm(profile, candidate, *, script=None):
    try:
        with socket.create_connection((candidate["asset"], 5986), timeout=4) as connection:
            with ssl.create_default_context().wrap_socket(connection, server_hostname=candidate["hostname"]):
                pass
    except ssl.SSLError:
        return "untrusted", None
    except OSError:
        return "unavailable", None
    executable = powershell()
    if not executable:
        raise CatalogError("Для WinRM нужен планировщик на Windows с Windows PowerShell.")
    try:
        with Path(profile.password_file).open("rb") as stream:
            password = stream.read(4097)
    except OSError as exc:
        raise CatalogError("Служба планировщика не может прочитать файл секрета WinRM.") from exc
    if not 0 < len(password) <= 4096 or not (secret := password.decode("utf-8-sig").rstrip("\r\n")):
        raise CatalogError("Файл секрета WinRM пуст или превышает допустимый размер.")
    data = json.dumps({
        "hostname": candidate["hostname"], "address": candidate["asset"], "addresses": candidate["addresses"],
        "username": profile.username, "secret": secret,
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
