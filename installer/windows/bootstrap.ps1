param([switch]$Online, [switch]$RemoveServices, [switch]$CheckOnly, [switch]$Wizard, [string]$Attempt)

$ErrorActionPreference = 'Stop'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$wizardOutput = if ($Wizard) { [Console]::OpenStandardOutput() }
$cancelSignal = if ($Wizard -and $Attempt) { Join-Path $Attempt 'cancel-requested' }
$Data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'AuditLedger'
$Python = Join-Path $PSScriptRoot 'python\python.exe'
$Runtime = Join-Path $PSScriptRoot 'runtime.py'
$TaskNames = [ordered]@{
    database = 'AuditLedger PostgreSQL'
    serve = 'AuditLedger Web'
    scheduler = 'AuditLedger Scheduler'
    worker = 'AuditLedger Worker'
}

function Remove-AuditTask([string]$TaskName) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
}

function Stop-AuditDatabase {
    $cluster = Join-Path $Data 'database\cluster'
    if (!(Test-Path -LiteralPath (Join-Path $cluster 'postmaster.pid'))) { return }
    $pgControl = Join-Path $PSScriptRoot 'postgres\bin\pg_ctl.exe'
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $pgControl -D $cluster status 2>&1 | Out-Null
        $status = $global:LASTEXITCODE
        if ($status -eq 3) { return }
        if ($status -ne 0) { throw "Could not determine the database state (code $status)." }
        $serverPid = 0
        $pidLine = Get-Content -LiteralPath (Join-Path $cluster 'postmaster.pid') -TotalCount 1
        if (![int]::TryParse($pidLine, [ref]$serverPid) -or $serverPid -le 0) { throw 'Invalid database PID.' }
        $server = Get-CimInstance Win32_Process -Filter "ProcessId = $serverPid"
        if (!$server) { return }
        if (!$server.ExecutablePath) { throw 'Could not identify the database process.' }
        if ($server.ExecutablePath -ne (Join-Path $PSScriptRoot 'postgres\bin\postgres.exe')) { return }
        & $pgControl -D $cluster -m fast -w -t 30 stop 2>&1 | Out-Null
        if ($global:LASTEXITCODE -ne 0) { throw 'Unable to stop the AuditLedger database.' }
    } finally {
        $ErrorActionPreference = $previousPreference
    }
}

if ($RemoveServices) {
    foreach ($component in @('worker', 'scheduler', 'serve')) {
        Remove-AuditTask $TaskNames[$component]
    }
    Stop-AuditDatabase
    Remove-AuditTask $TaskNames['database']
    exit 0
}

if (Test-Path -LiteralPath $Data) { throw 'The AuditLedger data directory already exists.' }
foreach ($name in $TaskNames.Values) {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
        throw "Task already exists: $name"
    }
}
foreach ($port in @(8080, 55436)) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
        throw "Required loopback port is already in use: $port"
    }
}
if ($CheckOnly) { exit 0 }
if ($Wizard -and (!$Attempt -or [IO.File]::ReadAllText((Join-Path $PSScriptRoot '.auditledger-install-attempt')) -cne $Attempt)) {
    throw 'The setup attempt does not own the installation directory.'
}

function Protect-AuditDirectory([string]$Path, [string[]]$ServicePermissions = @()) {
    New-Item -ItemType Directory -Path $Path | Out-Null
    & "$env:SystemRoot\System32\icacls.exe" $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' @ServicePermissions | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not protect $Path" }
}

function Set-AuditAgentCertificatePermissions {
    $tls = Join-Path $Data 'app\agent-tls'
    $root = Get-Item -LiteralPath $tls -Force
    if (!$root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected agent certificate directory.'
    }
    if (Get-ChildItem -LiteralPath $tls -Force -Recurse | Where-Object {
        $_.Attributes -band [IO.FileAttributes]::ReparsePoint
    }) {
        throw 'Unexpected link in the agent certificate directory.'
    }
    # Python creates mode 0700 directories with explicit Windows ACLs.
    # Inherit the protected app ACL so Local Service can read and renew the certificates.
    & "$env:SystemRoot\System32\icacls.exe" $tls /reset /T /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not set agent certificate permissions.' }
}

function Register-AuditTask([string]$Component, [string]$Sid) {
    $script = Join-Path $PSScriptRoot 'service.ps1'
    $arguments = '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" -Component {1} -Data "{2}"' -f $script,$Component,$Data
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments -WorkingDirectory $PSScriptRoot
    $account = ([Security.Principal.SecurityIdentifier]$Sid).Translate([Security.Principal.NTAccount]).Value
    $principal = New-ScheduledTaskPrincipal -UserId $account -LogonType ServiceAccount -RunLevel Limited
    $settings = @{
        ExecutionTimeLimit = [TimeSpan]::Zero
        MultipleInstances = 'IgnoreNew'
        AllowStartIfOnBatteries = $true
        DontStopIfGoingOnBatteries = $true
        StartWhenAvailable = $true
        RestartCount = 3
        RestartInterval = New-TimeSpan -Minutes 1
    }
    Register-ScheduledTask -TaskName $TaskNames[$Component] -Action $action -Principal $principal -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings (New-ScheduledTaskSettingsSet @settings) | Out-Null
}

function Write-AuditProgress([string]$Message) {
    if ($Wizard) {
        $bytes = [Text.Encoding]::Unicode.GetBytes($Message + [Environment]::NewLine)
        $wizardOutput.Write($bytes, 0, $bytes.Length)
        $wizardOutput.Flush()
    } else {
        Write-Output $Message
    }
}

function Confirm-AuditSetupRunning {
    if ($cancelSignal -and (Test-Path -LiteralPath $cancelSignal -PathType Leaf)) {
        throw [OperationCanceledException]::new('The operator cancelled this setup attempt.')
    }
}

function Invoke-AuditCatalogRuntime([string[]]$Arguments, [string]$Log) {
    Confirm-AuditSetupRunning
    $start = [Diagnostics.ProcessStartInfo]::new($Python)
    # These arguments are installer-owned paths and fixed option names.
    $start.Arguments = ($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    $process = [Diagnostics.Process]::Start($start)
    try {
        $streams = @($process.StandardOutput, $process.StandardError)
        $reads = @($streams[0].ReadLineAsync(), $streams[1].ReadLineAsync())
        while ($reads[0] -or $reads[1]) {
            Confirm-AuditSetupRunning
            for ($index = 0; $index -lt $reads.Count; $index++) {
                if ($reads[$index] -and $reads[$index].IsCompleted) {
                    $line = $reads[$index].GetAwaiter().GetResult()
                    if ($null -eq $line) {
                        $reads[$index] = $null
                    } else {
                        Add-Content -LiteralPath $Log -Value $line -Encoding UTF8
                        Write-AuditProgress $line
                        $reads[$index] = $streams[$index].ReadLineAsync()
                    }
                }
            }
            if (!$reads[0].IsCompleted -and !$reads[1].IsCompleted) { Start-Sleep -Milliseconds 100 }
        }
        while (!$process.WaitForExit(200)) { Confirm-AuditSetupRunning }
        Confirm-AuditSetupRunning
        if ($process.ExitCode -ne 0) {
            throw "Runtime step '$($Arguments[1])' failed with exit code '$($process.ExitCode)'. See $Log."
        }
    } finally {
        if (!$process.HasExited) {
            try { $process.Kill() } catch { if (!$process.HasExited) { throw } }
            $process.WaitForExit()
        }
        $process.Dispose()
    }
}

function Invoke-AuditRuntime([string[]]$Arguments, [string]$Log, [switch]$ShowProgress) {
    if ($ShowProgress -and $cancelSignal) {
        Invoke-AuditCatalogRuntime -Arguments $Arguments -Log $Log
        return
    }
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = $null
    try {
        & $Python @Arguments 2>&1 | ForEach-Object {
            $line = [string]$_
            Add-Content -LiteralPath $Log -Value $line -Encoding UTF8 -ErrorAction Stop
            if ($ShowProgress) { Write-AuditProgress $line }
        }
        $code = $global:LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousPreference
    }
    if ($null -eq $code -or $code -ne 0) {
        throw "Runtime step '$($Arguments[1])' failed with exit code '$code'. See $Log."
    }
}

function Wait-AuditReadiness {
    for ($probeNumber = 0; $probeNumber -lt 60; $probeNumber++) {
        Confirm-AuditSetupRunning
        try {
            $response = Invoke-RestMethod -Uri 'http://127.0.0.1:8080/readyz' -TimeoutSec 2
            if ($response.status -eq 'ready') { return }
        } catch {
            # The web task can take a moment to bind its port.
        }
        Start-Sleep -Seconds 1
    }
    throw 'The application readiness check did not succeed.'
}

Protect-AuditDirectory $Data @('*S-1-5-19:RX', '*S-1-5-20:RX')
if ($Wizard) { [IO.File]::WriteAllText((Join-Path $Data '.auditledger-install-attempt'), $Attempt) }
Protect-AuditDirectory (Join-Path $Data 'admin')
Protect-AuditDirectory (Join-Path $Data 'database') @('*S-1-5-20:(OI)(CI)M')
Protect-AuditDirectory (Join-Path $Data 'app') @('*S-1-5-19:(OI)(CI)M')
$log = Join-Path $Data 'setup.log'
$registered = [Collections.Generic.List[string]]::new()
try {
    Write-AuditProgress 'Preparing configuration and encryption keys.'
    $prepareArguments = @($Runtime, 'prepare', $Data)
    if ($Online) { $prepareArguments += '--online' }
    Invoke-AuditRuntime -Arguments $prepareArguments -Log $log
    Set-AuditAgentCertificatePermissions
    Register-AuditTask database 'S-1-5-20'
    $registered.Add($TaskNames['database'])
    Start-ScheduledTask -TaskName $TaskNames['database']
    $initializeArguments = @($Runtime, 'initialize', $Data)
    if ($Online) { $initializeArguments += '--online' }
    Write-AuditProgress 'Applying migrations and importing catalogs. Progress is saved in catalog-import.log.'
    $progress = Join-Path $Data 'catalog-import.log'
    Invoke-AuditRuntime -Arguments $initializeArguments -Log $progress -ShowProgress
    foreach ($component in @('serve', 'scheduler', 'worker')) {
        Confirm-AuditSetupRunning
        Register-AuditTask $component 'S-1-5-19'
        $registered.Add($TaskNames[$component])
        Start-ScheduledTask -TaskName $TaskNames[$component]
    }
    Write-AuditProgress 'Waiting for the server readiness check.'
    Wait-AuditReadiness
    exit 0
} catch {
    $_.Exception.Message | Add-Content -LiteralPath $log -Encoding UTF8
    Write-AuditProgress ("Setup failed. See " + $log)
    try {
        if ($registered.Contains($TaskNames['database'])) { Stop-AuditDatabase }
    } catch {
        $_.Exception.Message | Add-Content -LiteralPath $log -Encoding UTF8
    } finally {
        foreach ($name in $registered) { Remove-AuditTask $name }
    }
    exit 1
}
