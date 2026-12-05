[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ServerAddress,
    [string]$ProfilePath = (Join-Path $PSScriptRoot 'agent.json'),
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'
$address = $null
if ($ServerAddress -notmatch '\A[0-9a-fA-F:.]+\z' -or
    -not [Net.IPAddress]::TryParse($ServerAddress, [ref]$address) -or
    ($address.AddressFamily -eq 'InterNetwork' -and $address.ToString() -cne $ServerAddress)) {
    throw 'ServerAddress must be a literal IP address without a URL or port.'
}
$authority = if ($address.AddressFamily -eq 'InterNetworkV6') { '[' + $address.ToString() + ']' }
             else { $address.ToString() }
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this installer in Windows PowerShell as an administrator.'
}
if (!(Test-Path -LiteralPath $ProfilePath -PathType Leaf)) {
    throw 'Copy agent.json from this computer''s private AuditLedger Windows enrollment package.'
}
try {
    $config = [IO.File]::ReadAllText($ProfilePath) | ConvertFrom-Json
} catch {
    throw 'The AuditLedger enrollment profile could not be read as JSON.'
}
if ($config -isnot [PSCustomObject] -or $config.platform -cne 'windows' -or
    $config.id -isnot [string] -or $config.id -notmatch '\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z' -or
    $config.credential -isnot [string] -or $config.credential -cnotmatch '\A[A-Za-z0-9_-]{43}\z' -or
    $config.hostname -isnot [string]) {
    throw 'This file is not a valid Windows agent enrollment profile.'
}
$config | Add-Member -NotePropertyName server -NotePropertyValue ('https://' + $authority) -Force
if ($PSVersionTable.PSVersion -lt [Version]'5.1') {
    throw 'This collector requires Windows PowerShell 5.1.'
}
$os = Get-WmiObject -Class Win32_OperatingSystem
if ([Version]$os.Version -lt [Version]'6.1' -or $env:COMPUTERNAME -ne $config.hostname) {
    throw 'This Windows version or computer does not match the agent prerequisites.'
}
$program = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'AuditLedgerAgent'
$state = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'AuditLedgerAgent'
$service = 'AuditLedgerAgent'
if ((Test-Path -LiteralPath $program) -or (Test-Path -LiteralPath $state) -or
    (Get-Service -Name $service -ErrorAction SilentlyContinue)) {
    throw 'An AuditLedger agent already exists on this computer.'
}
if ($CheckOnly) {
    Write-Output 'AuditLedger agent prerequisites verified.'
    return
}
$files = @('endpoint_agent.ps1', 'collect_windows_snapshot.ps1', 'windows_inventory.ps1',
           'windows_host_audit.ps1', 'windows_system_files.ps1', 'windows_local_accounts.ps1',
           'WindowsAgentTrust.cs')
function Set-PrivateAcl([string]$Path) {
    & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' | Out-Null
    if ($LASTEXITCODE) { throw 'Unable to restrict the agent directory.' }
}
$programCreated = $false
$stateCreated = $false
$serviceCreated = $false
$executable = Join-Path $program 'WindowsAgentService.exe'
try {
    New-Item -ItemType Directory -Path $program | Out-Null
    $programCreated = $true
    Set-PrivateAcl $program
    New-Item -ItemType Directory -Path $state | Out-Null
    $stateCreated = $true
    Set-PrivateAcl $state
    foreach ($file in $files) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $program }
    [IO.File]::WriteAllText((Join-Path $state 'agent.json'), ($config | ConvertTo-Json -Compress))
    $ca = Join-Path $PSScriptRoot 'ca.cer'
    if (Test-Path -LiteralPath $ca) { Copy-Item -LiteralPath $ca -Destination $state }
    $framework = [Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()
    $references = @((Join-Path $framework 'System.dll'), (Join-Path $framework 'System.ServiceProcess.dll'))
    Add-Type -Path (Join-Path $PSScriptRoot 'WindowsAgentService.cs') -ReferencedAssemblies $references `
        -OutputAssembly $executable -OutputType ConsoleApplication
    New-Service -Name $service -DisplayName 'AuditLedger Inventory Agent' -StartupType Automatic `
        -BinaryPathName ('"{0}"' -f $executable) | Out-Null
    $serviceCreated = $true
    Start-Service -Name $service
} catch {
    if ($serviceCreated) {
        Stop-Service -Name $service -ErrorAction SilentlyContinue
        & sc.exe delete $service | Out-Null
    }
    if ($stateCreated) {
        [IO.File]::Delete((Join-Path $state 'agent.json'))
        [IO.File]::Delete((Join-Path $state 'ca.cer'))
        if (-not [IO.Directory]::GetFileSystemEntries($state).Length) { [IO.Directory]::Delete($state) }
    }
    if ($programCreated) {
        foreach ($file in $files) { [IO.File]::Delete((Join-Path $program $file)) }
        [IO.File]::Delete($executable)
        if (-not [IO.Directory]::GetFileSystemEntries($program).Length) { [IO.Directory]::Delete($program) }
    }
    throw
}
Write-Output 'AuditLedger service installed. Check its first connection on the project agent page.'
