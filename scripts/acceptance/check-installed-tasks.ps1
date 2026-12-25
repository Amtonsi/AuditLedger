#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Reads startup settings and the import counters of an AuditLedger Windows installation.
No service control, database credentials or raw log output are used.
#>
[CmdletBinding()]
param([string] $Report)

$ErrorActionPreference = 'Stop'
$program = Join-Path $env:ProgramFiles 'AuditLedger'
$data = Join-Path $env:ProgramData 'AuditLedger'
$serviceScript = Join-Path $program 'service.ps1'
$taskMap = [ordered]@{
    'AuditLedger PostgreSQL' = 'database'
    'AuditLedger Web' = 'serve'
    'AuditLedger Scheduler' = 'scheduler'
    'AuditLedger Worker' = 'worker'
}
$results = foreach ($name in $taskMap.Keys) {
    $task = Get-ScheduledTask -TaskPath '\' -TaskName $name
    $info = Get-ScheduledTaskInfo -InputObject $task
    $component = $taskMap[$name]
    $expectedSid = if ($component -eq 'database') { 'S-1-5-20' } else { 'S-1-5-19' }
    $account = [string]$task.Principal.UserId
    if ($account -notmatch '^S-\d-') {
        $account = ([Security.Principal.NTAccount]$account).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    $action = @($task.Actions)[0]
    $boot = @($task.Triggers | Where-Object {
        $_.CimClass.CimClassName -eq 'MSFT_TaskBootTrigger' -and $_.Enabled
    })
    $checks = [ordered]@{
        boot = $boot.Count -eq 1 -and $task.Settings.Enabled
        running = [string]$task.State -eq 'Running'
        identity = $account -eq $expectedSid
        limited = [string]$task.Principal.RunLevel -eq 'Limited'
        action = @($task.Actions).Count -eq 1 -and $action.WorkingDirectory -eq $program -and
            $action.Execute -eq "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -and
            $action.Arguments.EndsWith(('-File "{0}" -Component {1} -Data "{2}"' -f $serviceScript,$component,$data))
        retry = $task.Settings.RestartCount -ge 1
        unlimited = $task.Settings.ExecutionTimeLimit -eq 'PT0S'
        battery = -not $task.Settings.DisallowStartIfOnBatteries -and -not $task.Settings.StopIfGoingOnBatteries
    }
    [pscustomobject]@{
        component = $component
        last_start = $info.LastRunTime.ToString('o')
        checks = $checks
        passed = $checks.Values -notcontains $false
    }
}
$counts = [ordered]@{}
$log = Join-Path $data 'catalog-import.log'
foreach ($line in [IO.File]::ReadLines($log, [Text.Encoding]::UTF8)) {
    if ($line -match '^(BDU|BDA|CVE):\s+(\d+)\s') {
        $counts[$Matches[1]] = [int64]$Matches[2]
    }
}
$valid = @($results | Where-Object { -not $_.passed }).Count -eq 0 -and
    $results.Count -eq 4 -and $counts.Count -eq 3 -and $counts.BDU -gt 0 -and $counts.BDA -gt 0 -and $counts.CVE -gt 0
$output = [ordered]@{
    server_sha256 = (Get-FileHash (Join-Path $program 'auditledger-server.exe') -Algorithm SHA256).Hash
    boot_time = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')
    tasks = $results
    initial_records = $counts
    passed = $valid
} | ConvertTo-Json -Depth 6
if ($Report) {
    $stream = [IO.File]::Open([IO.Path]::GetFullPath($Report), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($output)
        $stream.Write($bytes, 0, $bytes.Length)
    } finally {
        $stream.Dispose()
    }
} else {
    Write-Output $output
}
if (-not $valid) { exit 1 }
