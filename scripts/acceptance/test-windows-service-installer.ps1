$ErrorActionPreference = 'Stop'
$project = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$installer = Join-Path $project 'auditledger\install_endpoint_agent.ps1'
$tempRoot = (Resolve-Path -LiteralPath $env:TEMP).Path
$workspace = Join-Path $tempRoot ('auditledger-service-installer-' + [Guid]::NewGuid().ToString('N'))
$program = Join-Path $workspace 'program'
$state = Join-Path $workspace 'state'
$payload = Join-Path $workspace 'payload'
$profile = Join-Path $workspace 'agent.json'
$existingProfile = Join-Path $state 'agent.json'
$native = Join-Path $payload 'auditledger-agent.exe'
$results = [ordered]@{}
$global:serviceExists = $false
$global:failStart = $false
$global:startCalls = 0
$global:newServiceCalls = 0
$global:scCalls = @()
$global:changePaths = @()
$legacyImage = '"C:\Program Files\AuditLedgerAgent\WindowsAgentService.exe"'
function Get-Service { if ($global:serviceExists) { return [pscustomobject]@{Name='AuditLedgerAgent'; Status='Running'} } }
function New-Service { $global:newServiceCalls++ }
function Start-Service { $global:startCalls++; if ($global:failStart -and $global:startCalls -eq 1) { throw 'synthetic start failure' } }
function Stop-Service {}
function sc.exe { $global:scCalls += ($args -join ' ') }
function Get-WmiObject {
    param([string]$Class, [string]$Filter)
    if ($Class -eq 'Win32_Service') { return [pscustomobject]@{PathName=$legacyImage} }
    return [pscustomobject]@{Version='6.1.7601';CSName='QA-HOST'}
}
function Invoke-WmiMethod {
    param([object]$InputObject, [string]$Name, [object[]]$ArgumentList)
    $global:changePaths += [string]$ArgumentList[1]
    return [pscustomobject]@{ReturnValue=0}
}
function Test-Administrator { return $true }
function Set-PrivateAcl([string]$Path) {}
function New-Profile([string]$credential, [string]$server, [string]$ca) {
    return @{id=[Guid]::NewGuid().ToString(); credential=$credential; hostname='QA-HOST'; platform='windows'; server=$server; server_ca=$ca}
}
function Assert-True([bool]$Condition, [string]$Name) {
    if (-not $Condition) { throw "assertion failed: $Name" }
}
try {
    [IO.Directory]::CreateDirectory($payload) | Out-Null
    [IO.File]::WriteAllBytes($native, [Text.Encoding]::ASCII.GetBytes('MZ-NATIVE'))
    foreach ($name in 'endpoint_agent.ps1','collect_windows_snapshot.ps1','windows_inventory.ps1','windows_host_audit.ps1','windows_system_files.ps1','windows_local_accounts.ps1','WindowsAgentTrust.cs','WindowsAgentService.cs') {
        [IO.File]::WriteAllText((Join-Path $payload $name), '# QA fixture')
    }
    $freshSource = New-Profile ('z' * 43) 'https://192.0.2.10' 'new-ca'
    $freshSource.Remove('server')
    [IO.File]::WriteAllText($profile, ($freshSource | ConvertTo-Json -Compress))
    & $installer -ServerAddress '192.0.2.10' -ProfilePath $profile -PayloadPath $payload -ProgramPath $program -StatePath $state
    $freshExeExists = Test-Path (Join-Path $program 'auditledger-agent.exe')
    $freshNewCalls = $global:newServiceCalls
    $freshStartCalls = $global:startCalls
    $freshScCalls = $global:scCalls.Count
    $results.fresh_native_service = $freshExeExists -and $freshNewCalls -eq 1
    $results.fresh_service_arguments = $freshScCalls -eq 0 -and $freshStartCalls -eq 1
    $freshInstalled = [IO.File]::ReadAllText($existingProfile) | ConvertFrom-Json
    $freshOriginal = [IO.File]::ReadAllText($profile) | ConvertFrom-Json
    $results.fresh_server_added = ($freshInstalled.server -ceq 'https://192.0.2.10')
    $results.fresh_source_unchanged = ($null -eq $freshOriginal.PSObject.Properties['server'])
    $results.fresh_enrollment_fields_preserved = (
        $freshInstalled.id -ceq $freshOriginal.id -and
        $freshInstalled.credential -ceq $freshOriginal.credential -and
        $freshInstalled.hostname -ceq $freshOriginal.hostname -and
        $freshInstalled.platform -ceq $freshOriginal.platform -and
        $freshInstalled.server_ca -ceq $freshOriginal.server_ca
    )

    $global:serviceExists = $true
    $global:startCalls = 0
    $global:failStart = $true
    $global:scCalls = @()
    $global:changePaths = @()
    [IO.File]::WriteAllBytes((Join-Path $program 'auditledger-agent.exe'), [Text.Encoding]::ASCII.GetBytes('OLD-EXE'))
    $oldConfig = New-Profile ('y' * 43) 'https://192.0.2.20' 'pinned-ca'
    [IO.File]::WriteAllText($existingProfile, ($oldConfig | ConvertTo-Json -Compress))
    $before = [IO.File]::ReadAllText($existingProfile)
    $rollback = $false
    $rollbackError = ''
    try { & $installer -ServerAddress '192.0.2.10' -ProfilePath $profile -PayloadPath $payload -ProgramPath $program -StatePath $state } catch { $rollback = $true; $rollbackError = $_.Exception.Message }
    $results.rollback_triggered = $rollback
    $results.profile_preserved = [IO.File]::ReadAllText($existingProfile) -eq $before
    $results.executable_rolled_back = [IO.File]::ReadAllText((Join-Path $program 'auditledger-agent.exe')) -eq 'OLD-EXE'
    $results.no_second_service = $global:newServiceCalls -eq 1
    $results.rollback_restarted = $global:startCalls -ge 2
    $expectedImage = '"{0}" service --profile "{1}"' -f (Join-Path $program 'auditledger-agent.exe'), $existingProfile
    $changePaths = @($global:changePaths)
    $results.native_image_updated = $changePaths.Count -eq 2 -and $changePaths[0] -ceq $expectedImage
    $results.legacy_image_restored = $changePaths.Count -eq 2 -and $changePaths[1] -ceq $legacyImage
    $results.no_sc_config = @($global:scCalls | Where-Object { $_ -match '^config\b' }).Count -eq 0
    $results.no_powershell_runtime = -not (Test-Path (Join-Path $program 'endpoint_agent.ps1')) -and -not (Test-Path (Join-Path $program 'WindowsAgentService.exe'))
    $results.all = -not ($results.Values -contains $false)
    $results.debug_new_service_calls = $global:newServiceCalls
    $results.debug_start_calls = $global:startCalls
    $results.debug_sc_calls = $global:scCalls.Count
    $results.debug_fresh_exe = $freshExeExists
    $results.debug_fresh_new = $freshNewCalls
    $results.debug_fresh_start = $freshStartCalls
    $results.debug_fresh_sc = $freshScCalls
    $results.debug_rollback_error = $rollbackError
    $results | ConvertTo-Json -Compress
    if (-not $results.all) { exit 1 }
} finally {
    if ([IO.Directory]::Exists($workspace)) {
        $actual = Get-Item -LiteralPath $workspace
        if ($actual.Parent.FullName -ne $tempRoot -or $actual.FullName -ne $workspace -or
            $actual.Name -notmatch '^auditledger-service-installer-[0-9a-f]{32}$' -or
            ($actual.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected temporary installer test directory'
        }
        & icacls.exe $workspace /reset /t /c | Out-Null
        Remove-Item -LiteralPath $workspace -Recurse -Force
    }
}
