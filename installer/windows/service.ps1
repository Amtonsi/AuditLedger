param(
    [Parameter(Mandatory)][ValidateSet('database', 'serve', 'scheduler', 'worker')][string]$Component,
    [Parameter(Mandatory)][string]$Data
)

$branch = if ($Component -eq 'database') { 'database' } else { 'app' }
$log = Join-Path (Join-Path $Data $branch) "$Component.log"
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Continue'
$global:LASTEXITCODE = $null
& (Join-Path $PSScriptRoot 'python\python.exe') (Join-Path $PSScriptRoot 'runtime.py') $Component $Data 2>&1 |
    ForEach-Object { Add-Content -LiteralPath $log -Value ([string]$_) -Encoding UTF8 -ErrorAction Stop }
if ($null -eq $global:LASTEXITCODE) { exit 1 }
exit $global:LASTEXITCODE
