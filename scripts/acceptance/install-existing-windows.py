"""Выполняет приёмку на одобренной оператором ВМ Windows после именованного снимка."""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
from pathlib import Path
from threading import Thread


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from auditledger import managed_collectors, managed_inventory


def guest(profile, candidate, script):
    status, data = managed_collectors.read_ssh(profile, candidate, "windows", script=script)
    if status != "collected":
        raise RuntimeError(f"Expected an authenticated SSH response, received {status}.")
    valid = json.loads(data)
    return json.loads(valid) if isinstance(valid, str) else valid


def deliver(profile, target, installer, bind_address, stage):
    token = secrets.token_urlsafe(32)
    harness = (Path(__file__).parent / "verify-windows-install.ps1").read_text(encoding="utf-8").encode("utf-8-sig")

    class Transfer(BaseHTTPRequestHandler):
        def do_GET(self):
            if (self.client_address[0] != target["asset"] or
                    not hmac.compare_digest(self.headers.get("Authorization", ""), f"Bearer {token}")):
                self.send_error(403)
                return
            if self.path not in ("/installer", "/qa"):
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(installer.stat().st_size if self.path == "/installer" else len(harness)))
            self.end_headers()
            if self.path == "/installer":
                with installer.open("rb") as stream:
                    shutil.copyfileobj(stream, self.wfile, 1024 * 1024)
            else:
                self.wfile.write(harness)

        def log_message(self, format, *args):
            pass

    with ThreadingHTTPServer((str(bind_address), 0), Transfer) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        origin = f"http://{bind_address}:{server.server_port}"
        try:
            fetched = guest(profile, target, rf"""
$ErrorActionPreference = 'Stop'
$web = New-Object Net.WebClient
$web.Proxy = $null
$web.Headers['Authorization'] = 'Bearer {token}'
try {{
    $web.DownloadFile('{origin}/qa', '{stage}\Verify-QA.ps1')
    $web.DownloadFile('{origin}/installer', '{stage}\{installer.name}')
}} finally {{ $web.Dispose() }}
ConvertTo-Json -Compress -InputObject @{{downloaded=$true}}
""")
            if not fetched["downloaded"]:
                raise RuntimeError("The isolated guest did not receive the setup files.")
        except subprocess.TimeoutExpired:
            raise RuntimeError("Timed out while transferring the package to the authorized guest.") from None
        finally:
            server.shutdown()
            worker.join()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vmx", type=Path, required=True)
    parser.add_argument("--snapshot", required=True)
    parser.add_argument("--installer", type=Path, required=True)
    parser.add_argument("--group-file", type=Path, required=True)
    parser.add_argument("--group", required=True)
    parser.add_argument("--address", type=ip_address, required=True)
    parser.add_argument("--host-address", type=ip_address, required=True)
    parser.add_argument("--console-user", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--install-only", action="store_true", help="Run only the positive wizard path on a retry.")
    args = parser.parse_args()
    if not re.fullmatch(r"AuditLedger-[0-9]+\.[0-9]+\.[0-9]+-Windows-x64-Setup\.exe", args.installer.name):
        parser.error("Use a versioned AuditLedger Windows installer file.")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{2,64}", args.console_user):
        parser.error("Pass the available local administrator's account name.")
    if args.host_address.version != 4 or not args.host_address.is_private or args.host_address.is_loopback:
        parser.error("Bind to the private host-side VMware adapter address.")
    args.output.mkdir(parents=True, exist_ok=False)
    vmrun = Path(os.environ["ProgramFiles"]) / "VMware/VMware Workstation/vmrun.exe"
    current = subprocess.check_output([vmrun, "-T", "ws", "listSnapshots", args.vmx.resolve(strict=True)], text=True)
    if args.snapshot not in {line.strip() for line in current.splitlines()}:
        raise SystemExit("The approved rollback snapshot is missing.")
    manifest = json.loads(args.group_file.read_bytes())
    group = managed_inventory.Group.model_validate(next(row for row in manifest["groups"] if row["id"] == args.group))
    if not any(args.address in ip_network(net) for net in group.networks):
        raise SystemExit("The VM is outside the approved scope.")
    profile = group.windows
    if not profile or profile.transport != "ssh" or not group.vmware_leases:
        raise SystemExit("This scenario requires the approved VMware and SSH profiles.")
    options = managed_inventory.discover_vmware(group.vmware_leases, args.address, args.address, profile)["hosts"]
    if len(options) != 1:
        raise SystemExit("Expected one VM at the permitted address.")
    target = options[0]
    with args.installer.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    expected = args.installer.with_suffix(".exe.sha256").read_text(encoding="ascii").split()[0]
    if checksum != expected:
        raise SystemExit("The installer checksum differs from the supplied manifest.")

    run_id = secrets.token_hex(4)
    stage = r"C:\AuditLedger-QA-Setup-" + run_id
    task = f"AuditLedger Acceptance Setup {run_id}"
    install_only = " -InstallOnly" if args.install_only else ""
    preflight = guest(profile, target, rf"""
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = [Security.Principal.WindowsPrincipal]::new($id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$consoleUser = "$env:COMPUTERNAME\{args.console_user}"
$session = @(Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue | Where-Object UserName -eq $consoleUser).Count -gt 0
$admins = @(Get-LocalGroupMember -Group (Get-LocalGroup -SID 'S-1-5-32-544') | Select-Object -ExpandProperty Name)
$present = (Test-Path $env:ProgramFiles\AuditLedger) -or (Test-Path $env:ProgramData\AuditLedger) -or (Test-Path '{stage}') -or (Test-Path 'C:\AuditQA')
$busy = @(Get-NetTCPConnection -State Listen -LocalPort 8080,55436 -ErrorAction SilentlyContinue).Count
ConvertTo-Json -Compress -InputObject @{{administrator=($admin -and $consoleUser -in $admins); interactive=$session; setup_exists=$present; ports_in_use=$busy}}
""")
    (args.output / "preflight.json").write_text(json.dumps(preflight, indent=2), encoding="utf-8")
    if not preflight["administrator"] or not preflight["interactive"] or preflight["setup_exists"] or preflight["ports_in_use"]:
        raise SystemExit("Guest preflight blocked setup. See preflight.json for the exact condition.")

    assert guest(profile, target, rf"""
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path '{stage}' | Out-Null
ConvertTo-Json -Compress -InputObject @{{created=$true}}
""")["created"]
    deliver(profile, target, args.installer, args.host_address, stage)
    started = guest(profile, target, rf"""
$ErrorActionPreference = 'Stop'
$digest = (Get-FileHash -Algorithm SHA256 -LiteralPath '{stage}\{args.installer.name}').Hash.ToLowerInvariant()
if ($digest -ne '{checksum}') {{ throw 'Copied installer checksum differs.' }}
$consoleUser = "$env:COMPUTERNAME\{args.console_user}"
$application = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$action = New-ScheduledTaskAction -Execute $application -Argument '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File {stage}\Verify-QA.ps1{install_only}'
$principal = New-ScheduledTaskPrincipal -UserId $consoleUser -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 1)
Register-ScheduledTask -TaskName '{task}' -Action $action -Principal $principal -Settings $settings | Out-Null
Start-ScheduledTask -TaskName '{task}'
ConvertTo-Json -Compress -InputObject @{{scheduled=$true; sha256=$digest; stage='{stage}'; task='{task}'}}
""")
    (args.output / "started.json").write_text(json.dumps(started, indent=2), encoding="utf-8")
    print("Verified installer copied and acceptance started on the Windows test VM.", flush=True)
    deadline = time.monotonic() + 3300
    failures = 0
    while time.monotonic() < deadline:
        try:
            state = guest(profile, target, rf"""
$dir = 'C:\AuditQA'
$item = Get-ScheduledTask -TaskName '{task}' -ErrorAction SilentlyContinue
$info = Get-ScheduledTaskInfo -TaskName '{task}' -ErrorAction SilentlyContinue
$steps = if (Test-Path "$dir\steps.log") {{ @(Get-Content -Encoding UTF8 "$dir\steps.log" -Tail 10) }} else {{ @() }}
$status = if (Test-Path "$dir\result.json") {{ Get-Content "$dir\result.json" -Raw -Encoding UTF8 | ConvertFrom-Json }} else {{ $null }}
ConvertTo-Json -Compress -Depth 12 -InputObject @{{steps=$steps; result=$status; task=$item.State.ToString(); exitCode=$info.LastTaskResult}}
""")
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            failures += 1
            print(f"Observation interrupted ({type(exc).__name__}); the guest task is still scheduled.", flush=True)
            time.sleep(15)
            continue
        state["observation_failures"] = failures
        (args.output / "state.json").write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        if state["result"]:
            print("The Windows setup acceptance completed.", flush=True)
            return
        if state["task"] != "Running" and (state["exitCode"] or state["steps"]):
            raise SystemExit("Windows setup acceptance did not complete. See state.json.")
        time.sleep(20)
    raise SystemExit("Windows setup acceptance reached its time budget. See state.json.")


if __name__ == "__main__":
    main()
