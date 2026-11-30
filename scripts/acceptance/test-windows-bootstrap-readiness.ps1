$ErrorActionPreference = 'Stop'
$tokens = $null
$parseErrors = $null
$bootstrap = Join-Path $PSScriptRoot '../../installer/windows/bootstrap.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($bootstrap, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors) { throw 'Bootstrap did not parse.' }
$definition = $ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Wait-AuditReadiness'
}, $false)
if (!$definition) { throw 'Readiness function not found.' }
. ([scriptblock]::Create($definition.Extent.Text))

$Attempt = 'C:AuditLedger-Testattempt-marker'
$script:checks = 0
$script:neverReady = $false
function Start-Sleep([int]$Seconds) {}
function Invoke-RestMethod([string]$Uri, [int]$TimeoutSec) {
    if ($Uri -ne 'http://127.0.0.1:8080/readyz') { throw 'Unexpected readiness URI.' }
    $script:checks++
    if ($script:checks -eq 1) { throw 'Simulated startup delay.' }
    if ($script:neverReady -or $script:checks -eq 2) { return @{status='starting'} }
    return @{status='ready'}
}

Wait-AuditReadiness
if ($script:checks -ne 3 -or $Attempt -ne 'C:AuditLedger-Testattempt-marker') {
    throw 'Readiness did not retry or modified the installation marker.'
}
$script:checks = 0
$script:neverReady = $true
try {
    Wait-AuditReadiness
    throw 'Readiness succeeded without a healthy response.'
} catch {
    if ($_.Exception.Message -ne 'The application readiness check did not succeed.') { throw }
}
if ($script:checks -ne 60) { throw 'Unexpected readiness retry count.' }
Write-Output 'PASS. Readiness retries and times out correctly with a string installation marker.'
