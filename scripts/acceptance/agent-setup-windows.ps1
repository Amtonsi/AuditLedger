[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$SetupDirectory)

# Запускать только в одноразовой, отключённой от сети виртуальной машине Windows без установленного агента.
$ErrorActionPreference = 'Stop'
$exe = Join-Path $SetupDirectory 'agent-setup.exe'
$profile = Join-Path $SetupDirectory 'agent.json'
$results = [ordered]@{}
$started = Get-Date

function Check-Setup([string]$Name, [int]$Expected, [string[]]$Options) {
    $process = Start-Process -FilePath $exe -ArgumentList $Options -PassThru -Wait -WindowStyle Hidden
    $results[$Name] = $process.ExitCode
    if ($process.ExitCode -ne $Expected) {
        throw "Unexpected exit status for $Name (expected $Expected, got $($process.ExitCode))."
    }
}

try {
    if ((Get-Service -Name AuditLedgerAgent -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $profile)) {
        throw 'Expected a clean VM and test directory.'
    }
    Check-Setup 'LicenseRefused' 2 @('/S', '/SERVER=127.0.0.1')
    Check-Setup 'BadAddress' 2 @('/S', '/SERVER=https://127.0.0.1', '/ACCEPTMIT=1')
    Check-Setup 'MissingProfile' 2 @('/S', '/SERVER=127.0.0.1', '/ACCEPTMIT=1')
    $record = [ordered]@{
        hostname = $env:COMPUTERNAME
        id = [guid]::NewGuid().ToString()
        credential = 'a' * 43
        platform = 'linux'
    }
    [IO.File]::WriteAllText($profile, ($record | ConvertTo-Json -Compress))
    Check-Setup 'WrongPlatform' 1 @('/S', '/SERVER=127.0.0.1', '/ACCEPTMIT=1')
    if (Get-Service -Name AuditLedgerAgent -ErrorAction SilentlyContinue) {
        throw 'Invalid input created a service.'
    }
    $record.platform = 'windows'
    [IO.File]::WriteAllText($profile, ($record | ConvertTo-Json -Compress))
    Check-Setup 'Install' 0 @('/S', '/SERVER=127.0.0.1', '/ACCEPTMIT=1')
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='AuditLedgerAgent'"
    if ($service.State -ne 'Running' -or $service.StartMode -ne 'Auto') {
        throw 'The service is not running with automatic startup.'
    }
    $results['ServiceState'] = $service.State
    $results['ServiceStartMode'] = $service.StartMode
    $state = Join-Path $env:ProgramData 'AuditLedgerAgent\agent.json'
    $hash = (Get-FileHash -LiteralPath $state).Hash
    Check-Setup 'DuplicateRejected' 1 @('/S', '/SERVER=127.0.0.1', '/ACCEPTMIT=1')
    if ((Get-FileHash -LiteralPath $state).Hash -ne $hash) {
        throw 'Duplicate installation modified the active enrollment profile.'
    }
    $results['ExistingProfilePreserved'] = $true
} catch {
    $results['Error'] = $_.Exception.Message
    $results['SetupLogs'] = @(Get-ChildItem -LiteralPath $env:TEMP -Filter '*.tmp' -File |
        Where-Object { $_.LastWriteTime -ge $started -and $_.Length -lt 8192 } |
        ForEach-Object { [IO.File]::ReadAllText($_.FullName) } |
        Where-Object { $_.StartsWith('AuditLedger Agent (PowerShell:') })
    throw
} finally {
    $results | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $SetupDirectory 'result.json') -Encoding Ascii
}
