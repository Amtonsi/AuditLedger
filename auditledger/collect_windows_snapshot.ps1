param(
    [Parameter(Mandatory=$true)][string]$Output,
    [string[]]$FileRoots = @()
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$destination = [IO.Path]::GetFullPath($Output)
$temporary = $destination + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
$fileScope = @{paths=@($FileRoots); all_local_disks=($FileRoots.Count -eq 0)} | ConvertTo-Json -Compress
function Read-Collector([string]$Name) {
    # Windows PowerShell 5.1 treats source without a BOM as ANSI when opened with -File.
    [scriptblock]::Create([IO.File]::ReadAllText((Join-Path $root $Name), [Text.Encoding]::UTF8))
}

$inventory = & (Read-Collector 'windows_inventory.ps1') -FileRootsJson $fileScope
if (-not $inventory.host) { throw 'The collector did not return a Windows host identity.' }
$sections = @{}
foreach ($name in 'windows_host_audit.ps1', 'windows_system_files.ps1', 'windows_local_accounts.ps1') {
    try {
        $result = & (Read-Collector $name)
        if ($result.host -ne $inventory.host) { throw 'Unexpected host identity.' }
        foreach ($key in $result.Keys) {
            if ($key -ne 'host') { $sections[$key] = $result[$key] }
        }
    } catch {
        Write-Warning ('Collector could not complete ' + $name + ' (' + $_.FullyQualifiedErrorId + ')')
    }
}
$snapshot = @{
    format='auditledger-windows-offline/1'; platform='windows'; inventory=$inventory;
    sections=$sections; captured_at=[DateTimeOffset]::UtcNow.ToString('o'); netbios_name=$env:COMPUTERNAME
}
try {
    $dns = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    if ($dns.HostName) {
        $snapshot.dns_name = if ($dns.DomainName -and $dns.HostName -notmatch '\.') {
            $dns.HostName + '.' + $dns.DomainName
        } else { $dns.HostName }
    }
} catch { Write-Warning 'The collector could not read the local DNS name.' }
try {
    $json = $snapshot | ConvertTo-Json -Depth 20 -Compress
    [IO.File]::WriteAllText($temporary, $json, (New-Object System.Text.UTF8Encoding($false)))
    # Publish the finished file atomically in the destination directory.
    [IO.File]::Move($temporary, $destination)
    Write-Output $destination
} finally {
    if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
}
