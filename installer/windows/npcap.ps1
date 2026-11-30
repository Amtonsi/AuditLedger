$ErrorActionPreference = 'Stop'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'AuditLedger'
$log = Join-Path $data 'npcap-install.log'

function Write-NpcapStatus([string]$Message) {
    ((Get-Date -Format o) + ' ' + $Message) | Add-Content -LiteralPath $log -Encoding UTF8
    Write-Output $Message
}

try {
    $existing = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
    if ($existing -or (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Npcap'))) {
        Write-NpcapStatus 'Existing Npcap files or service detected. No driver changes made.'
        exit 0
    }
    $installer = Join-Path $PSScriptRoot 'npcap-oem.exe'
    $expected = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'sha256.txt')).Trim()
    if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash -ne $expected) {
        throw 'Bundled Npcap has an unexpected SHA-256.'
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $installer
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?i)\b(?:Nmap Software LLC|Insecure\.Com LLC)\b') {
        throw 'Bundled Npcap signature could not be verified.'
    }
    $options = '/S /admin_only=yes /winpcap_mode=no /dot11_support=no /loopback_support=no'
    $process = Start-Process -FilePath $installer -ArgumentList $options -Wait -PassThru
    if ($process.ExitCode -eq 3010) {
        Write-NpcapStatus 'Npcap setup requires a Windows restart.'
        exit 10
    }
    $driver = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
    if ($process.ExitCode -ne 0 -or !$driver) {
        throw "Npcap provisioning failed (vendor code $($process.ExitCode))."
    }
    Write-NpcapStatus "Npcap driver service registered. Current status: $($driver.Status)."
    exit 0
} catch {
    Write-NpcapStatus $_.Exception.Message
    exit 1
}
