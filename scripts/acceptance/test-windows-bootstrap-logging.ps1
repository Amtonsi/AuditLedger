param(
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -ne 5) { throw 'Run this regression with Windows PowerShell 5.1.' }
$env:PYTHONIOENCODING = 'utf-8'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$cyrillic = -join (0x0411,0x0410,0x0417,0x0410 | ForEach-Object { [char]$_ })
New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
$fixture = Join-Path $OutputDirectory 'emit.py'
@'
import sys

print("first stderr line", file=sys.stderr, flush=True)
print("second stderr line", file=sys.stderr, flush=True)
print("stdout line", flush=True)
print("\u0411\u0410\u0417\u0410", flush=True)
raise SystemExit(int(sys.argv[1]))
'@ | Set-Content -LiteralPath $fixture -Encoding ASCII

$script = Join-Path $PSScriptRoot '../../installer/windows/bootstrap.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($script, [ref]$tokens, [ref]$errors)
if ($errors) { throw 'Windows bootstrap script does not parse.' }
$definitions = @($ast.FindAll({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -in @('Invoke-AuditRuntime','Invoke-AuditCatalogRuntime','Confirm-AuditSetupRunning','Write-AuditProgress')
}, $false))
if ($definitions.Count -ne 4) { throw 'Cannot find the runtime launch and display functions.' }
. ([scriptblock]::Create(($definitions.Extent.Text -join [Environment]::NewLine)))
# Use the interpreter as a fixture for the native server process.
$Server = (Resolve-Path -LiteralPath $Python -ErrorAction Stop).Path
$Wizard = $true
$wizardOutput = [IO.MemoryStream]::new()
$cancelSignal = Join-Path $OutputDirectory 'cancel-requested'

foreach ($code in @(0, 23)) {
    $log = Join-Path $OutputDirectory "process-$code.log"
    $failed = $false
    try {
        Invoke-AuditRuntime -Arguments @($fixture, [string]$code) -Log $log -ShowProgress
    } catch {
        if ($_.Exception.Message -notmatch "exit code '$code'") { throw }
        $failed = $true
    }
    if ($failed -ne ($code -ne 0)) { throw "Incorrect status for native exit $code." }
    $lines = @(Get-Content -LiteralPath $log -Encoding UTF8)
    if ($lines.Count -ne 4 -or 'second stderr line' -notin $lines -or 'stdout line' -notin $lines -or $cyrillic -notin $lines) {
        throw "Native output is incomplete for exit $code."
    }
}
$screen = [Text.Encoding]::Unicode.GetString($wizardOutput.ToArray())
if (!$screen.Contains($cyrillic)) { throw 'The wizard now receives incorrect Cyrillic text.' }

# Отменяем инициализатор, который вывел строку в журнал и теперь заблокирован.
$waiting = Join-Path $OutputDirectory 'wait-for-cancel.py'
@'
from pathlib import Path
import sys
import time

print("catalog initializer started", flush=True)
time.sleep(1)
Path(sys.argv[1]).touch()
time.sleep(30)
'@ | Set-Content -LiteralPath $waiting -Encoding ASCII
$cancelLog = Join-Path $OutputDirectory 'cancel.log'
$timer = [Diagnostics.Stopwatch]::StartNew()
$cancelled = $false
try {
    Invoke-AuditRuntime -Arguments @($waiting, $cancelSignal) -Log $cancelLog -ShowProgress
} catch [OperationCanceledException] {
    $cancelled = $true
}
if (!$cancelled -or $timer.Elapsed.TotalSeconds -ge 15) { throw 'The running initializer did not respond promptly to cancellation.' }
if (!(Select-String -LiteralPath $cancelLog -SimpleMatch 'catalog initializer started' -Quiet)) {
    throw 'Initialization progress was missing before cancellation.'
}

Write-Output 'PASS. Native stderr, exit codes, UTF-8 log, UTF-16 wizard output, and cancellation are preserved.'
