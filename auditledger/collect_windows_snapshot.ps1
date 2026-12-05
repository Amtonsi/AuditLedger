[CmdletBinding(DefaultParameterSetName='File')]
param(
    [Parameter(Mandatory=$true, ParameterSetName='File')][string]$Output,
    [Parameter(Mandatory=$true, ParameterSetName='Memory')][switch]$InMemory,
    [Parameter(ParameterSetName='Memory')][switch]$DeepLocalInventory,
    [Parameter(ParameterSetName='Memory')][object]$FileWalk,
    [string[]]$FileRoots = @(),
    [Parameter(ParameterSetName='File')][switch]$Gzip
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$fileScope = @{paths=@($FileRoots); all_local_disks=($FileRoots.Count -eq 0)}
if ($PSBoundParameters.ContainsKey('FileWalk')) { $fileScope.file_walk = $FileWalk }
function Read-Collector([string]$Name) {
    # Windows PowerShell 5.1 treats source without a BOM as ANSI when opened with -File.
    [scriptblock]::Create([IO.File]::ReadAllText((Join-Path $root $Name), [Text.Encoding]::UTF8))
}

$inventoryCollector = Read-Collector 'windows_inventory.ps1'
$continuing = $null -ne $FileWalk -and $FileWalk.version -eq 1
$scopeJson = $fileScope | ConvertTo-Json -Compress -Depth 8
$inventory = & $inventoryCollector -FileRootsJson $scopeJson -DeepLocalInventory:$DeepLocalInventory -FileWalkOnly:$continuing
if ($continuing -and !$inventory.file_walk_progress.resumed) {
    $continuing = $false
    $fileScope.file_walk = @{}
    $scopeJson = $fileScope | ConvertTo-Json -Compress -Depth 8
    $inventory = & $inventoryCollector -FileRootsJson $scopeJson -DeepLocalInventory:$DeepLocalInventory
}
if (-not $inventory.host) { throw 'The collector did not return a Windows host identity.' }
$sections = @{}
if (!$continuing) {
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
}
$snapshot = @{
    format='auditledger-windows-offline/1'; platform='windows'; inventory=$inventory;
    sections=$sections; file_walk_only=$continuing;
    captured_at=[DateTimeOffset]::UtcNow.ToString('o'); netbios_name=$env:COMPUTERNAME
}
try {
    $dns = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    if ($dns.HostName) {
        $snapshot.dns_name = if ($dns.DomainName -and $dns.HostName -notmatch '\.') {
            $dns.HostName + '.' + $dns.DomainName
        } else { $dns.HostName }
    }
} catch { Write-Warning 'The collector could not read the local DNS name.' }
$json = $snapshot | ConvertTo-Json -Depth 20 -Compress
function Write-CompressedSnapshot([IO.Stream]$Stream) {
    $gzipStream = [IO.Compression.GZipStream]::new($Stream, [IO.Compression.CompressionMode]::Compress, $true)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $gzipStream.Write($bytes, 0, $bytes.Length)
    } finally { $gzipStream.Dispose() }
}
if ($InMemory) {
    $buffer = New-Object IO.MemoryStream
    try {
        Write-CompressedSnapshot $buffer
        return ,$buffer.ToArray()
    } finally { $buffer.Dispose() }
}

$destination = [IO.Path]::GetFullPath($Output)
$temporary = $destination + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
try {
    if ($Gzip) {
        $stream = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew)
        try { Write-CompressedSnapshot $stream } finally { $stream.Dispose() }
    } else {
        [IO.File]::WriteAllText($temporary, $json, (New-Object System.Text.UTF8Encoding($false)))
    }
    # Publish the finished file atomically in the destination directory.
    [IO.File]::Move($temporary, $destination)
    Write-Output $destination
} finally {
    if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
}
