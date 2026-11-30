param(
    [Parameter(Mandatory)][ValidateSet('Windows', 'Linux')][string]$Platform,
    [Parameter(Mandatory)][string]$Iso,
    [Parameter(Mandatory)][string]$Directory,
    [ValidateRange(2, 8)][int]$Cpus = 4,
    [ValidateRange(4096, 16384)][int]$MemoryMiB = 8192,
    [ValidateRange(60, 160)][int]$DiskGiB = 64,
    [switch]$Start
)

$ErrorActionPreference = 'Stop'
$isoPath = (Get-Item -LiteralPath $Iso).FullName
$target = [IO.Path]::GetFullPath($Directory)
$name = Split-Path -Leaf $target
if ([IO.Path]::GetExtension($isoPath) -ne '.iso' -or
    $name -notmatch '^AuditLedger-QA-[A-Za-z0-9-]+$' -or
    (Test-Path -LiteralPath $target)) {
    throw 'Pass an ISO and a new directory called AuditLedger-QA-<name>.'
}
if ($isoPath -match '["\r\n]' -or $target -match '["\r\n]') {
    throw 'VMware configuration paths cannot contain quotes or newlines.'
}

$product = Join-Path $env:ProgramFiles 'VMware\VMware Workstation'
$vdisk = Join-Path $product 'vmware-vdiskmanager.exe'
$vmrun = Join-Path $product 'vmrun.exe'
Get-Item -LiteralPath $vdisk, $vmrun | Out-Null
New-Item -ItemType Directory -Path $target | Out-Null
$disk = Join-Path $target 'lab.vmdk'
$configuration = Join-Path $target "$name.vmx"
$guest = if ($Platform -eq 'Windows') { 'windows9-64' } else { 'rhel9-64' }
& $vdisk -c -s "$($DiskGiB)GB" -a lsilogic -t 0 $disk
if ($LASTEXITCODE -ne 0) { throw 'Could not create the VMware laboratory disk.' }

$storage = if ($Platform -eq 'Windows') {
@'
firmware = "efi"
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.fileName = "lab.vmdk"
'@
} else {
@'
firmware = "bios"
scsi0.present = "TRUE"
scsi0.virtualDev = "lsilogic"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "lab.vmdk"
'@
}
$vmx = @"
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "22"
displayName = "$name"
guestOS = "$guest"
memsize = "$MemoryMiB"
numvcpus = "$Cpus"
$storage
ide1:0.present = "TRUE"
ide1:0.deviceType = "cdrom-image"
ide1:0.fileName = "$isoPath"
ide1:0.startConnected = "TRUE"
ethernet0.present = "FALSE"
sound.present = "FALSE"
usb.present = "FALSE"
floppy0.present = "FALSE"
svga.present = "TRUE"
isolation.tools.copy.disable = "TRUE"
isolation.tools.paste.disable = "TRUE"
isolation.tools.hgfs.disable = "TRUE"
"@
[IO.File]::WriteAllText($configuration,$vmx + [Environment]::NewLine,[Text.UTF8Encoding]::new($false))
[ordered]@{
    name = $name
    platform = $Platform
    iso = $isoPath
    vcpus = $Cpus
    memory_mib = $MemoryMiB
    disk_gib = $DiskGiB
    network = 'disabled'
    created_at = [DateTimeOffset]::Now.ToString('o')
    vmx = $configuration
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $target 'lab.json') -Encoding UTF8
if ($Start) {
    & $vmrun -T ws start $configuration nogui
    if ($LASTEXITCODE -ne 0) { throw 'Could not start the isolated VMware machine.' }
}
Write-Output $configuration
