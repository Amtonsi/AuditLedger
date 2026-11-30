param(
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory)][string]$Python,
    [ValidateRange(1, 50)][int]$ImageIndex = 3
)

$ErrorActionPreference = 'Stop'
$root = (Get-Item -LiteralPath $Directory).FullName
$lab = Get-Content -LiteralPath (Join-Path $root 'lab.json') -Raw | ConvertFrom-Json
$configuration = Join-Path $root ((Split-Path -Leaf $root) + '.vmx')
if ($lab.vmx -ne $configuration -or $lab.network -ne 'disabled' -or
    $lab.platform -ne 'Windows' -or $lab.name -notmatch '^AuditLedger-QA-') {
    throw 'Use a clean Windows VM created by new-vmware-lab.ps1.'
}
$current = Get-Content -LiteralPath $configuration -Raw
if ($current -notmatch '(?m)^sata0:0\.fileName\s*=\s*"lab\.vmdk"\s*$' -or
    $current -notmatch '(?m)^firmware\s*=\s*"efi"\s*$' -or
    $current -match '(?m)^serial0\.present' -or
    (Get-Item -LiteralPath (Join-Path $root 'lab.vmdk')).Length -gt 128MB) {
    throw 'The VM is already provisioned or its disk configuration differs.'
}

& $Python (Join-Path $PSScriptRoot 'make-windows-media.py') --image-index $ImageIndex --installer $Installer --directory $root
if ($LASTEXITCODE -ne 0) { throw 'Could not generate the offline QA media.' }

$vmrun = Join-Path $env:ProgramFiles 'VMware\VMware Workstation\vmrun.exe'
$running = @(& $vmrun -T ws list)
if ($LASTEXITCODE -ne 0) { throw 'Could not read the VMware machine list.' }
if ($configuration -in $running) {
    & $vmrun -T ws stop $configuration hard
    if ($LASTEXITCODE -ne 0) { throw 'Could not stop the blank QA VM to attach media.' }
}
$extra = @(
    'ide1:1.present = "TRUE"'
    'ide1:1.deviceType = "cdrom-image"'
    'ide1:1.fileName = "audit-acceptance.iso"'
    'ide1:1.startConnected = "TRUE"'
    'serial0.present = "TRUE"'
    'serial0.fileType = "file"'
    'serial0.fileName = "acceptance-serial.log"'
    'serial0.startConnected = "TRUE"'
    'serial0.yieldOnMsrRead = "TRUE"'
)
[IO.File]::WriteAllText($configuration, (Get-Content -LiteralPath $configuration -Raw).TrimEnd() +
    [Environment]::NewLine + ($extra -join [Environment]::NewLine) + [Environment]::NewLine,
    [Text.UTF8Encoding]::new($false))
& $vmrun -T ws start $configuration nogui
if ($LASTEXITCODE -ne 0) { throw 'Unable to boot the acceptance VM.' }
Write-Output $configuration
