param(
    [Parameter(Mandatory)][ValidateSet('Reserve', 'Rollback')][string]$Mode,
    [Parameter(Mandatory)][string]$Attempt
)

$ErrorActionPreference = 'Stop'
$program = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'AuditLedger'
$shared = [Environment]::GetFolderPath('CommonApplicationData')
$data = Join-Path $shared 'AuditLedger'
$marker = '.auditledger-install-attempt'
$registration = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AuditLedger'

function Assert-SafeDirectory([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (!$item.PSIsContainer -or $item.FullName -ne [IO.Path]::GetFullPath($Path) -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unexpected installation path: $Path"
    }
}

function Assert-OwnedTree([string]$Path) {
    Assert-SafeDirectory $Path
    $claim = Get-Item -LiteralPath (Join-Path $Path $marker) -Force
    if ($claim.PSIsContainer -or ($claim.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $claim.Length -gt 2048 -or [IO.File]::ReadAllText($claim.FullName) -cne $Attempt) {
        throw "This attempt does not own $Path"
    }
    $dirs = [Collections.Generic.Stack[string]]::new()
    $dirs.Push($Path)
    while ($dirs.Count) {
        foreach ($child in (Get-ChildItem -LiteralPath $dirs.Pop() -Force)) {
            if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Unexpected reparse point: $($child.FullName)"
            }
            if ($child.PSIsContainer) { $dirs.Push($child.FullName) }
        }
    }
}

if (![IO.Path]::IsPathRooted($Attempt) -or $Attempt.Length -gt 1024) { throw 'Missing installer attempt.' }
if (Test-Path -LiteralPath $registration) { throw 'A registered installation must be managed separately.' }

if ($Mode -eq 'Reserve') {
    if ((Test-Path -LiteralPath $program) -or (Test-Path -LiteralPath $data)) { throw 'An installation folder already exists.' }
    New-Item -ItemType Directory -Path $program | Out-Null
    try {
        [IO.File]::WriteAllText((Join-Path $program $marker), $Attempt)
    } catch {
        $claim = Join-Path $program $marker
        if (Test-Path -LiteralPath $claim) { Remove-Item -LiteralPath $claim -Force }
        Remove-Item -LiteralPath $program
        throw
    }
    exit 0
}

Assert-OwnedTree $program
$hasData = Test-Path -LiteralPath $data
if ($hasData) {
    Assert-OwnedTree $data
    $installedBootstrap = Join-Path $program 'bootstrap.ps1'
    $powershell = Join-Path $PSHOME 'powershell.exe'
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "{0}" -RemoveServices' -f $installedBootstrap
    $shutdownLog = Join-Path $data 'rollback-stop.log'
    $shutdown = Start-Process -FilePath $powershell -ArgumentList $arguments -WindowStyle Hidden -PassThru -Wait -RedirectStandardError $shutdownLog
    if ($shutdown.ExitCode -ne 0) { throw "Could not stop the components created by this attempt (code $($shutdown.ExitCode)). See $shutdownLog." }
    $ownedExecutables = (Join-Path $program 'auditledger-server.exe'), (Join-Path $program 'audit-worker.exe'), (Join-Path $program 'postgres\bin\postgres.exe')
    Get-CimInstance Win32_Process -Filter "Name='auditledger-server.exe' OR Name='audit-worker.exe' OR Name='postgres.exe'" |
        Where-Object ExecutablePath -In $ownedExecutables |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

    $history = Join-Path $shared 'AuditLedger-Setup-Logs'
    if (!(Test-Path -LiteralPath $history)) { New-Item -ItemType Directory -Path $history | Out-Null }
    Assert-SafeDirectory $history
    $logDir = Join-Path $history ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $logDir | Out-Null
    & "$env:SystemRoot\System32\icacls.exe" $logDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not protect the setup diagnostics.' }
    foreach ($relative in @('setup.log','catalog-import.log','rollback-stop.log','database\database.log','app\serve.log','app\scheduler.log','app\worker.log')) {
        $log = Join-Path $data $relative
        if (Test-Path -LiteralPath $log -PathType Leaf) { Copy-Item -LiteralPath $log -Destination $logDir }
    }
    Assert-OwnedTree $data
    Remove-Item -LiteralPath $data -Recurse -Force
    Write-Output "Setup logs: $logDir"
}
Assert-OwnedTree $program
Remove-Item -LiteralPath $program -Recurse -Force
exit 0
