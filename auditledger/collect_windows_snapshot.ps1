[CmdletBinding(DefaultParameterSetName='File')]
param(
    [Parameter(Mandatory=$true, ParameterSetName='File')][string]$Output,
    [Parameter(Mandatory=$true, ParameterSetName='Memory')][switch]$InMemory,
    [Parameter(ParameterSetName='Memory')][switch]$DeepLocalInventory,
    [Parameter(ParameterSetName='Memory')][object]$FileWalk,
    [Parameter(ParameterSetName='Memory')][switch]$SkipFileWalk,
    [Parameter(ParameterSetName='Memory')][switch]$RawGzip,
    [string[]]$FileRoots = @(),
    [Parameter(ParameterSetName='File')][switch]$Gzip
)

$ErrorActionPreference = 'Stop'
if ($SkipFileWalk -and ($PSBoundParameters.ContainsKey('FileWalk') -or $FileRoots.Count)) {
    throw 'SkipFileWalk cannot be combined with file roots or a continuation cursor.'
}
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$fileScope = @{paths=@($FileRoots); all_local_disks=(!$SkipFileWalk -and $FileRoots.Count -eq 0)}
if ($PSBoundParameters.ContainsKey('FileWalk')) { $fileScope.file_walk = $FileWalk }
function Read-Collector([string]$Name) {
    # Windows PowerShell 5.1 при открытии через -File интерпретирует исходный файл без BOM как ANSI.
    [scriptblock]::Create([IO.File]::ReadAllText((Join-Path $root $Name), [Text.Encoding]::UTF8))
}
function Write-CollectorWarning([string]$Message) {
    if ($RawGzip) { [Console]::Error.WriteLine($Message) } else { Write-Warning $Message }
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
            Write-CollectorWarning ('Collector could not complete ' + $name + ' (' + $_.FullyQualifiedErrorId + ')')
        }
    }
}
$snapshot = @{
    format='auditledger-windows-offline/1'; platform='windows'; inventory=$inventory;
    sections=$sections; file_walk_only=$continuing;
    captured_at=[DateTimeOffset]::UtcNow.ToString('o'); netbios_name=$inventory.host
}
try {
    $dns = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    if ($dns.HostName) {
        $snapshot.dns_name = if ($dns.DomainName -and $dns.HostName -notmatch '\.') {
            $dns.HostName + '.' + $dns.DomainName
        } else { $dns.HostName }
    }
} catch { Write-CollectorWarning 'The collector could not read the local DNS name.' }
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
        $bytes = $buffer.ToArray()
        if ($RawGzip) {
            $stdout = [Console]::OpenStandardOutput()
            try {
                $stdout.Write($bytes, 0, $bytes.Length)
                $stdout.Flush()
            } finally { $stdout.Dispose() }
            return
        }
        return ,$bytes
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
    # Атомарно публиковать готовый файл в целевом каталоге.
    [IO.File]::Move($temporary, $destination)
    Write-Output $destination
} finally {
    if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
}
