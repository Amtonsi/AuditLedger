import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from auditledger import managed_collectors, windows_audit


@unittest.skipUnless(os.name == "nt", "Windows PowerShell fixture")
class WindowsLegacyEndpointTests(unittest.TestCase):
    def test_agent_tls_stops_reading_after_the_shared_reply_deadline(self):
        fixture = r"""
$ErrorActionPreference = 'Stop'
Add-Type -Path $env:AUDIT_TEST_TRUST
Add-Type -TypeDefinition @'
using System.IO;
using System.Threading;
using System.Diagnostics;
using System.Reflection;
public sealed class DelayedReply : MemoryStream {
    public int Reads;
    public DelayedReply() : base(new byte[] {1, 2, 3}) {}
    public override bool CanTimeout { get { return true; } }
    public override int ReadTimeout { get; set; }
    public override int Read(byte[] buffer, int offset, int count) {
        Reads++;
        Thread.Sleep(250);
        return base.Read(buffer, offset, System.Math.Min(count, 1));
    }
    public static string Probe(System.Type trust) {
        var reply = new DelayedReply();
        var read = trust.GetMethod("ReadExact", BindingFlags.Static | BindingFlags.NonPublic);
        var args = read.GetParameters().Length == 2
            ? new object[] { reply, 3 }
            : new object[] { reply, 3, Stopwatch.StartNew(), 200 };
        try {
            read.Invoke(null, args);
            return "read-all:" + reply.Reads;
        } catch (TargetInvocationException failure) {
            if (!(failure.InnerException is System.TimeoutException)) throw;
            return "deadline:" + reply.Reads;
        }
    }
}
'@
[DelayedReply]::Probe([WindowsAgentTrust])
"""
        trust = Path(managed_collectors.__file__).with_name("WindowsAgentTrust.cs")
        result = subprocess.run(
            [managed_collectors.powershell(), "-NoProfile", "-NonInteractive", "-EncodedCommand",
             managed_collectors.encoded(fixture)],
            env={**os.environ, "AUDIT_TEST_TRUST": str(trust)}, capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(result.stdout.decode().strip(), "deadline:1")

    def test_agent_retries_without_recollecting_when_snapshot_acknowledgment_is_missing(self):
        fixture = r"""
Add-Type -TypeDefinition @'
using System.Net;
public sealed class BusyReply : WebResponse {
    private readonly WebHeaderCollection headers = new WebHeaderCollection();
    public BusyReply() { headers["Retry-After"] = "5"; }
    public override WebHeaderCollection Headers { get { return headers; } }
    public HttpStatusCode StatusCode { get { return HttpStatusCode.ServiceUnavailable; } }
}
'@
function Get-WmiObject { @{Version='10.0.19045'} }
function Invoke-RestMethod {
    param([switch]$UseBasicParsing, $Method, $Headers, $MaximumRedirection, $Uri, $ContentType, $Body, $TimeoutSec)
    if ($Uri.EndsWith('/poll')) {
        return [pscustomobject]@{ request='00000000-0000-0000-0000-000000000001' }
    }
    $global:Uploads += [Convert]::ToBase64String($Body)
    if ($global:Uploads.Count -eq 1) {
        throw [Net.WebException]::new('fixture-busy', $null, [Net.WebExceptionStatus]::ProtocolError, (New-Object BusyReply))
    }
    return [pscustomobject]@{ saved=($global:Uploads.Count -gt 2) }
}
function Start-Sleep {
    param($Seconds)
    if ($Seconds -lt 12) { $global:Waits += [int]$Seconds; return }
    throw 'fixture-finished'
}
$global:Uploads = @()
$global:Waits = @()
$global:Collections = 0
try {
    & (Join-Path $env:AUDIT_TEST_AGENT 'endpoint_agent.ps1') -State $env:AUDIT_TEST_AGENT
} catch {
    if ($_.Exception.Message -ne 'fixture-finished') { throw }
}
[pscustomobject]@{ uploads=$global:Uploads; collections=$global:Collections; waits=$global:Waits } | ConvertTo-Json -Compress
"""
        source = Path(managed_collectors.__file__).with_name("endpoint_agent.ps1")
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / source.name).write_bytes(source.read_bytes())
            (state / "agent.json").write_text(json.dumps({
                "server": "https://127.0.0.1", "id": "fixture", "credential": "fixture",
            }), encoding="utf-8")
            (state / "collect_windows_snapshot.ps1").write_text(
                "param([switch]$InMemory, [switch]$DeepLocalInventory)\n$global:Collections++\n[byte[]](1,2,3)\n",
                encoding="ascii",
            )
            result = subprocess.run(
                [managed_collectors.powershell(), "-NoProfile", "-NonInteractive", "-EncodedCommand",
                 managed_collectors.encoded(fixture)],
                env={**os.environ, "AUDIT_TEST_AGENT": directory}, capture_output=True, check=True, timeout=15,
            )
        self.assertEqual(json.loads(result.stdout), {"uploads": ["AQID", "AQID", "AQID"], "collections": 1, "waits": [5, 2]})

    def test_agent_retries_trust_failure_over_fallback_https_port(self):
        fixture = r"""
$ErrorActionPreference = 'Stop'
function Get-WmiObject { @{Version='10.0.26300'} }
function Invoke-RestMethod {
    param([switch]$UseBasicParsing, $Method, $Headers, $MaximumRedirection, $Uri, $ContentType, $Body, $TimeoutSec)
    $global:Uris += $Uri
    if ($global:Uris.Count -eq 1) {
        throw [Net.WebException]::new('fixture-trust', $null, [Net.WebExceptionStatus]::TrustFailure, $null)
    }
    return [pscustomobject]@{ request=$null }
}
function Start-Sleep { throw 'fixture-finished' }
$global:Uris = @()
try {
    & (Join-Path $env:AUDIT_TEST_AGENT 'endpoint_agent.ps1') -State $env:AUDIT_TEST_AGENT
} catch {
    if ($_.Exception.Message -ne 'fixture-finished') { throw }
}
[pscustomobject]@{ uris=$global:Uris } | ConvertTo-Json -Compress
"""
        source = Path(managed_collectors.__file__).with_name("endpoint_agent.ps1")
        trust = Path(managed_collectors.__file__).with_name("WindowsAgentTrust.cs")
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            (state / source.name).write_bytes(source.read_bytes())
            (state / trust.name).write_bytes(trust.read_bytes())
            (state / "agent.json").write_text(json.dumps({
                "server": "https://127.0.0.1", "fallback_port": 8443,
                "id": "fixture", "credential": "fixture",
            }), encoding="utf-8")
            result = subprocess.run(
                [managed_collectors.powershell(), "-NoProfile", "-NonInteractive", "-EncodedCommand",
                 managed_collectors.encoded(fixture)],
                env={**os.environ, "AUDIT_TEST_AGENT": directory}, capture_output=True, check=True, timeout=15,
            )
        self.assertEqual(json.loads(result.stdout)["uris"], [
            "https://127.0.0.1/api/v1/endpoint-agent/poll",
            "https://127.0.0.1:8443/api/v1/endpoint-agent/poll",
        ])

    def test_netstat_distinguishes_listeners_and_preserves_ipv6_owner(self):
        fixture = r"""
$ErrorActionPreference = 'Stop'
$source = [IO.File]::ReadAllText($env:AUDIT_TEST_COLLECTOR)
$functions = [regex]::Match($source, '(?ms)^function Port-Record.*?(?=^if \(\$legacyNetwork\))')
if (!$functions.Success) { throw 'Native endpoint parser not found.' }
. ([scriptblock]::Create($functions.Value))
$processes = @{'123'='web'; '456'='dns'}
$byProcess = @{'456'=@('Dnscache')}
$legacySocketStatus = 0
$legacySockets = @(
    'TCP    [::]:443            [::]:0                LISTENING       123',
    'TCP    127.0.0.1:443       127.0.0.1:4000        ESTABLISHED     123',
    'UDP    [fe80::1%3]:5353    *:*                                  456'
)
@{ tcp=@(Read-LegacyEndpoints TCP); udp=@(Read-LegacyEndpoints UDP) } | ConvertTo-Json -Compress -Depth 5
"""
        collector = Path(managed_collectors.__file__).with_name("windows_host_audit.ps1")
        completed = subprocess.run(
            [managed_collectors.powershell(), "-NoProfile", "-NonInteractive", "-EncodedCommand",
             managed_collectors.encoded(fixture)],
            env={**os.environ, "AUDIT_TEST_COLLECTOR": str(collector)},
            check=True, capture_output=True, timeout=20,
        )
        results = json.loads(completed.stdout)
        self.assertEqual([(entry["ip"], entry["port"], entry["pid"]) for entry in results["tcp"]],
                         [("::", 443, 123)])
        self.assertEqual([(entry["ip"], entry["port"], entry["services"]) for entry in results["udp"]],
                         [("fe80::1%3", 5353, ["Dnscache"])])


@unittest.skipUnless(os.name == "nt", "Windows PowerShell fixture")
class WindowsOfflineRegistryTests(unittest.TestCase):
    def test_offline_registry_bindings_compile_in_windows_powershell(self):
        fixture = r"""
$ErrorActionPreference = 'Stop'
$source = Get-Content -Raw -LiteralPath $env:AUDIT_TEST_COLLECTOR
$bindings = [regex]::Match($source, "(?ms)Add-Type -TypeDefinition @'\r?\n(?<native>.*?)^'@")
if (!$bindings.Success) { throw 'Native collector bindings not found.' }
Add-Type -TypeDefinition $bindings.Groups['native'].Value
if ($null -eq ('AuditLedger.RegistryHive' -as [type])) { throw 'Native bindings failed to load.' }
"""
        collector = Path(managed_collectors.__file__).with_name("windows_inventory.ps1")
        subprocess.run(
            [managed_collectors.powershell(), "-NoProfile", "-NonInteractive", "-EncodedCommand",
             managed_collectors.encoded(fixture)],
            env={**os.environ, "AUDIT_TEST_COLLECTOR": str(collector)},
            check=True, capture_output=True, timeout=20,
        )


@unittest.skipUnless(os.getenv("AUDIT_TEST_WINDOWS_RANGES"), "requires the built Rust library")
class WindowsNativeTests(unittest.TestCase):
    def test_native_ranges_match_python(self):
        installed = (10, 0, 19045, 4000)
        affected = {
            "product": windows_audit.WINDOWS_PRODUCT + " for x64-based Systems",
            "vendor": "Microsoft", "platforms": ["x64"],
        }
        base = {"version": "10.0.19045.0", "status": "affected"}
        groups = [
            [{**base, "lessThan": "10.0.19045.4000"}],
            [{**base, "lessThanOrEqual": "10.0.19045.4000"}],
            [{**base, "lessThan": "10.0.19046.4001"}],
            [{**base, "version": "10.0.19045.4000", "status": "unaffected"}],
            [{**base, "lessThan": "10.0.19045.5000", "changes": [
                {"at": "10.0.19045.4000", "status": "unaffected"},
                {"at": "10.0.19045.4700", "status": "affected"},
            ]}],
            [{**base, "lessThan": "10.0.19045.5000", "changes": [
                {"at": "10.0.19045.4000", "status": "unaffected"},
                {"at": "10.0.19045.4000", "status": "affected"},
            ]}],
            [{**base, "lessThan": "10.0.19045.5000", "changes": {}}],
            [{**base, "version": "10.00.19045.4000", "lessThanOrEqual": "10.0.19045.5000"}],
            [{**base, "version": "10.0.19045.4000\n"}],
            [{**base, "lessThanOrEqual": "10.0.19045.4000", "unused": "same range"}],
            [{**base, "lessThan": "10.0.19045.4000", "lessThanOrEqual": None}],
        ]
        expected = [list(windows_audit.windows_rules({**affected, "versions": rows}, installed, None))
                    for rows in groups]
        result = windows_audit.native_windows_rules(os.environ["AUDIT_TEST_WINDOWS_RANGES"], installed,
                                                    dict(enumerate(groups)))
        self.assertIsNotNone(result)
        self.assertEqual(list(result.values()), json.loads(json.dumps(expected)))
