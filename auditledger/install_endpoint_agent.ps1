[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ServerAddress,
    [string]$ProfilePath = (Join-Path $PSScriptRoot 'agent.json'),
    [switch]$CheckOnly,
    [string]$PayloadPath = '',
    [string]$ProgramPath = (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'AuditLedgerAgent'),
    [string]$StatePath = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'AuditLedgerAgent')
)

$ErrorActionPreference = 'Stop'
$operationStage = 'initialize'
trap {
    Write-Output ('AuditLedger installer stage: ' + $operationStage)
    Write-Error $_ -ErrorAction Continue
    if ($MyInvocation.InvocationName -eq '&') { throw $_ }
    exit 1
}
if ([string]::IsNullOrEmpty($PayloadPath)) {
    $PayloadPath = $PSScriptRoot
    if ([string]::IsNullOrEmpty($PayloadPath)) {
        $PayloadPath = Split-Path -Parent $MyInvocation.MyCommand.Path
    }
}
$address = $null
if ($ServerAddress -notmatch '\A[0-9a-fA-F:.]+\z' -or
    -not [Net.IPAddress]::TryParse($ServerAddress, [ref]$address) -or
    ($address.AddressFamily -eq 'InterNetwork' -and $address.ToString() -cne $ServerAddress)) {
    throw 'ServerAddress must be a literal IP address without a URL or port.'
}
$authority = if ($address.AddressFamily -eq 'InterNetworkV6') { '[' + $address.ToString() + ']' }
             else { $address.ToString() }
if (-not (Get-Command Test-Administrator -ErrorAction SilentlyContinue)) {
    function Test-Administrator {
        $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
}
if (-not (Test-Administrator)) {
    throw 'Run this installer in Windows PowerShell as an administrator.'
}
$service = 'AuditLedgerAgent'
$existingService = Get-Service -Name $service -ErrorAction SilentlyContinue
$installedProfile = Join-Path $StatePath 'agent.json'
$sourceProfile = if (Test-Path -LiteralPath $installedProfile -PathType Leaf) { $installedProfile } else { $ProfilePath }
if (!(Test-Path -LiteralPath $sourceProfile -PathType Leaf)) {
    throw 'Copy agent.json from this computer''s private AuditLedger Windows enrollment package.'
}
function Get-JsonField($Object, [string]$Name) {
    if ($Object -isnot [Collections.IDictionary] -or -not $Object.ContainsKey($Name)) { return $null }
    return $Object[$Name]
}
$operationStage = 'profile_json'
try {
    # System.Web.Extensions входит в штатную среду .NET Windows 7, используемую PowerShell 2.0.
    Add-Type -AssemblyName System.Web.Extensions
    $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $serializer.MaxJsonLength = 1048576
    $serializer.RecursionLimit = 16
    $config = $serializer.DeserializeObject([IO.File]::ReadAllText($sourceProfile))
} catch {
    throw 'The AuditLedger enrollment profile could not be read as JSON.'
}
$platform = Get-JsonField $config 'platform'
$id = Get-JsonField $config 'id'
$credential = Get-JsonField $config 'credential'
$hostname = Get-JsonField $config 'hostname'
if ($config -isnot [Collections.IDictionary] -or $platform -cne 'windows' -or
    $id -isnot [string] -or $id -notmatch '\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z' -or
    $credential -isnot [string] -or $credential -cnotmatch '\A[A-Za-z0-9_-]{43}\z' -or
    $hostname -isnot [string]) {
    throw 'This file is not a valid Windows agent enrollment profile.'
}
$serverAdded = $false
if (-not $config.ContainsKey('server')) {
    $config['server'] = 'https://' + $authority
    $serverAdded = $true
}
if ($PSVersionTable.PSVersion -lt [Version]'2.0') {
    throw 'This collector requires Windows PowerShell 2.0 or later.'
}
$operationStage = 'os_prerequisites'
$os = Get-WmiObject -Class Win32_OperatingSystem
if ([Version]$os.Version -lt [Version]'6.1' -or $os.CSName -ine $hostname) {
    throw 'This Windows version or computer does not match the agent prerequisites.'
}
$operationStage = 'check_only'
if ($CheckOnly) {
    Write-Output 'AuditLedger agent prerequisites verified.'
    return
}
$files = @('collect_windows_snapshot.ps1', 'windows_inventory.ps1', 'windows_host_audit.ps1',
           'windows_system_files.ps1', 'windows_local_accounts.ps1', 'auditledger-agent.exe')
$legacyRuntime = @('endpoint_agent.ps1', 'WindowsAgentService.cs', 'WindowsAgentService.exe', 'WindowsAgentTrust.cs')
if (-not (Get-Command Set-PrivateAcl -ErrorAction SilentlyContinue)) {
    function Set-PrivateAcl([string]$Path) {
        & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' | Out-Null
        if ($LASTEXITCODE) { throw 'Unable to restrict the agent directory.' }
    }
}
function Register-AtomicDestination([string]$Destination) {
    if (-not [IO.File]::Exists($Destination) -and -not $addedFiles.Contains($Destination)) {
        $addedFiles.Add($Destination)
    }
}
function Complete-AtomicFile([string]$Temporary, [string]$Destination) {
    if ([IO.File]::Exists($Destination)) {
        $previous = $Destination + '.previous'
        if ([IO.File]::Exists($previous)) { [IO.File]::Delete($previous) }
        [IO.File]::Replace($Temporary, $Destination, $previous)
        [IO.File]::Delete($previous)
    } else {
        [IO.File]::Move($Temporary, $Destination)
    }
}
function Install-AtomicFile([string]$Source, [string]$Destination) {
    Register-AtomicDestination $Destination
    $temporary = $Destination + '.new'
    if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    Copy-Item -LiteralPath $Source -Destination $temporary
    Complete-AtomicFile $temporary $Destination
}
function Install-AtomicProfile([string]$Destination) {
    Register-AtomicDestination $Destination
    $temporary = $Destination + '.new'
    if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    [IO.File]::WriteAllText($temporary, $serializer.Serialize($config))
    Complete-AtomicFile $temporary $Destination
}
$programCreated = $false
$stateCreated = $false
$serviceCreated = $false
$serviceStopped = $false
$backup = $null
$previousImagePath = $null
$executable = Join-Path $ProgramPath 'auditledger-agent.exe'
$image = '"{0}" service --profile "{1}"' -f $executable, $installedProfile
$addedFiles = New-Object 'Collections.Generic.List[string]'
$rollbackErrors = New-Object 'Collections.Generic.List[string]'
$initialServiceStatus = if ($existingService -and $existingService.PSObject.Properties['Status']) { $existingService.Status } elseif ($existingService) { 'Running' } else { $null }
function Set-ServiceImagePath([string]$PathName, [string]$Operation) {
    $instance = Get-WmiObject -Class Win32_Service -Filter "Name='AuditLedgerAgent'"
    $result = Invoke-WmiMethod -InputObject $instance -Name Change -ArgumentList @($null, $PathName, $null, $null, $null, $null, $null, $null, $null, $null, $null)
    if ($null -eq $result -or $null -eq $result.ReturnValue) {
        throw ($Operation + '. Win32_Service.Change returned no result.')
    }
    if ($result.ReturnValue -ne 0) {
        throw ($Operation + '. Win32_Service.Change returned ' + $result.ReturnValue + '.')
    }
}
function Remove-AddedFiles {
    foreach ($path in $addedFiles) {
        foreach ($candidate in @($path, $path + '.new', $path + '.previous')) {
            if ([IO.File]::Exists($candidate)) {
                try { [IO.File]::Delete($candidate) } catch { $rollbackErrors.Add('Unable to remove an added file') }
            }
        }
    }
}
$operationStage = 'prepare'
try {
    $operationStage = 'program_directory'
    if (-not [IO.Directory]::Exists($ProgramPath)) {
        New-Item -ItemType Directory -Path $ProgramPath | Out-Null
        $programCreated = $true
    }
    Set-PrivateAcl $ProgramPath
    $operationStage = 'state_directory'
    if (-not [IO.Directory]::Exists($StatePath)) {
        New-Item -ItemType Directory -Path $StatePath | Out-Null
        $stateCreated = $true
    }
    Set-PrivateAcl $StatePath
    $operationStage = 'service_backup'
    if ($existingService) {
        $previousImagePath = (Get-WmiObject -Class Win32_Service -Filter "Name='AuditLedgerAgent'").PathName
        $backup = Join-Path $ProgramPath ('.backup-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $backup | Out-Null
        foreach ($file in @($files + $legacyRuntime)) {
            $current = Join-Path $ProgramPath $file
            if ([IO.File]::Exists($current)) { Copy-Item -LiteralPath $current -Destination $backup }
        }
        Stop-Service -Name $service
        $serviceStopped = $true
    }
    $operationStage = 'payload_install'
    foreach ($file in $files) {
        Install-AtomicFile (Join-Path $PayloadPath $file) (Join-Path $ProgramPath $file)
    }
    if (-not (Test-Path -LiteralPath $installedProfile)) {
        if ($serverAdded) {
            Install-AtomicProfile $installedProfile
        } else {
            Install-AtomicFile $sourceProfile $installedProfile
        }
    }
    $ca = Join-Path $PayloadPath 'ca.cer'
    $installedCa = Join-Path $StatePath 'ca.cer'
    if ((Test-Path -LiteralPath $ca) -and -not (Test-Path -LiteralPath $installedCa)) {
        Install-AtomicFile $ca $installedCa
    }
    $operationStage = 'service_registration'
    if ($existingService) {
        Set-ServiceImagePath $image 'Unable to update the native service path'
    } else {
        New-Service -Name $service -DisplayName 'AuditLedger Inventory Agent' -StartupType Automatic -BinaryPathName $image | Out-Null
        $serviceCreated = $true
    }
    $operationStage = 'service_start'
    Start-Service -Name $service
    foreach ($file in $legacyRuntime) {
        $legacy = Join-Path $ProgramPath $file
        if ([IO.File]::Exists($legacy)) { [IO.File]::Delete($legacy) }
    }
    if ($backup -and [IO.Directory]::Exists($backup)) { [IO.Directory]::Delete($backup, $true) }
} catch {
    $originalError = $_
    $nativeAttempt = Join-Path $StatePath 'last-attempt.json'
    if (Test-Path -LiteralPath $nativeAttempt -PathType Leaf) {
        Write-Output ('NATIVE_LAST_ATTEMPT=' + [IO.File]::ReadAllText($nativeAttempt))
    }
    if (Get-Service -Name $service -ErrorAction SilentlyContinue) {
        & sc.exe queryex $service | ForEach-Object { Write-Output ('SC_QUERYEX=' + $_) }
    }
    Write-Output ('AuditLedger installer stage: ' + $operationStage)
    if ($serviceCreated) {
        Stop-Service -Name $service -ErrorAction SilentlyContinue
        & sc.exe delete $service | Out-Null
        if ($LASTEXITCODE) { $rollbackErrors.Add('Service deletion failed during rollback') }
    } elseif ($existingService) {
        Stop-Service -Name $service -ErrorAction SilentlyContinue
        if ($backup -and [IO.Directory]::Exists($backup)) {
            foreach ($file in @($files + $legacyRuntime)) {
                $saved = Join-Path $backup $file
                if ([IO.File]::Exists($saved)) {
                    try { Install-AtomicFile $saved (Join-Path $ProgramPath $file) }
                    catch { $rollbackErrors.Add('Unable to restore a payload file') }
                }
            }
        }
        if ($previousImagePath) {
            try {
                Set-ServiceImagePath $previousImagePath 'Unable to restore the service image path'
            } catch {
                $rollbackErrors.Add($_.Exception.Message)
            }
        }
        if ($initialServiceStatus -eq 'Running') {
            try { Start-Service -Name $service -ErrorAction Stop }
            catch { $rollbackErrors.Add('Unable to restart the previous service') }
        }
    }
    Remove-AddedFiles
    if ($stateCreated -and [IO.Directory]::Exists($StatePath)) {
        if (-not [IO.Directory]::GetFileSystemEntries($StatePath).Length) { [IO.Directory]::Delete($StatePath) }
    }
    if ($programCreated -and [IO.Directory]::Exists($ProgramPath)) {
        if (-not [IO.Directory]::GetFileSystemEntries($ProgramPath).Length) { [IO.Directory]::Delete($ProgramPath) }
    }
    if ($backup -and [IO.Directory]::Exists($backup)) { [IO.Directory]::Delete($backup, $true) }
    if ($rollbackErrors.Count) {
        throw ('Rollback/restore failed: ' + ($rollbackErrors -join '; '))
    }
    throw $originalError
}
Write-Output 'AuditLedger native service installed. Check its first connection on the project agent page.'
