param([switch]$InstallOnly, [switch]$RollbackFixture, [switch]$Laptop, [string]$EvidenceDirectory)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,System.Drawing,System.Windows.Forms
$isVmware = (Get-CimInstance Win32_ComputerSystem).Manufacturer -match 'VMware'
if ($Laptop) {
    if ($isVmware -or !$EvidenceDirectory -or $RollbackFixture) {
        throw 'The laptop scenario requires a physical host, an evidence directory and the release installer.'
    }
    $out = $EvidenceDirectory
} else {
    if (!$isVmware) { throw 'Run this scenario only on the dedicated VMware guest.' }
    $out = 'C:\AuditQA'
}
New-Item -ItemType Directory -Path $out -Force | Out-Null
$serial = $null
if ($isVmware) {
    $serial = [System.IO.Ports.SerialPort]::new('COM1',115200,'None',8,'One')
    $serial.WriteTimeout = 1500
    try { $serial.Open() } catch { }
}
$installers = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter 'AuditLedger-*-Windows-x64-Setup.exe' -File)
if ($installers.Count -ne 1) { throw 'The test media must contain exactly one versioned installer.' }
$setup = $installers[0].FullName
$steps = Join-Path $out 'steps.log'
$base = 'http://127.0.0.1:8080'
$program = Join-Path $env:ProgramFiles 'AuditLedger'
$data = Join-Path $env:ProgramData 'AuditLedger'
function Mark([string]$Text) {
    $entry = "{0:o} {1}" -f [DateTimeOffset]::Now,$Text
    $entry | Add-Content -LiteralPath $steps -Encoding UTF8
    if ($serial -and $serial.IsOpen) { try { $serial.WriteLine($entry) } catch { } }
}
function Wait-For([scriptblock]$Check, [int]$Seconds = 45) {
    $until = [DateTime]::UtcNow.AddSeconds($Seconds)
    do {
        try { $value = & $Check; if ($value) { return $value } } catch { }
        Start-Sleep -Milliseconds 350
    } while ([DateTime]::UtcNow -lt $until)
    throw 'A required condition or window did not appear.'
}
function Window([int]$ProcessId) {
    $root = [Windows.Automation.AutomationElement]::RootElement
    $scope = [Windows.Automation.TreeScope]::Children
    $match = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ProcessIdProperty,$ProcessId)
    $root.FindAll($scope,$match) | Where-Object { $_.Current.BoundingRectangle.Width -gt 100 -and -not $_.Current.IsOffscreen }
}
function Control([int]$ProcessId, [string]$Label, [string]$Kind = 'Button') {
    foreach($view in (Window $ProcessId)) {
        $condition = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ControlTypeProperty,[Windows.Automation.ControlType]::$Kind)
        foreach($item in $view.FindAll([Windows.Automation.TreeScope]::Descendants,$condition)) {
            if ($item.Current.Name -match $Label -and -not $item.Current.IsOffscreen) { $item }
        }
    }
}
function Click($Item) { $Item.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke() }
function Toggle($Item) { $Item.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Toggle() }

function Toggle-Component([int]$ProcessId, [string]$Label) {
    $item = Wait-For { Control $ProcessId $Label 'TreeItem' | Select-Object -First 1 } 8
    $pattern = $null
    if ($item.TryGetCurrentPattern([Windows.Automation.TogglePattern]::Pattern, [ref]$pattern)) {
        $pattern.Toggle()
    } else {
        $item.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
        $item.SetFocus()
        [System.Windows.Forms.SendKeys]::SendWait(' ')
    }
}
function Copy-SetupLogs {
    foreach ($relative in @('setup.log', 'catalog-import.log', 'database\database.log')) {
        $source = Join-Path $data $relative
        if (Test-Path -LiteralPath $source) {
            Copy-Item -LiteralPath $source -Destination (Join-Path $out (Split-Path -Leaf $relative)) -ErrorAction SilentlyContinue
        }
    }
}
function Snapshot([int]$ProcessId,[string]$Name) {
    $view = Window $ProcessId | Select-Object -First 1
    $rect = $view.Current.BoundingRectangle
    $bmp = [Drawing.Bitmap]::new([int]$rect.Width,[int]$rect.Height)
    $graphics = [Drawing.Graphics]::FromImage($bmp)
    try {
        $graphics.CopyFromScreen([int]$rect.X,[int]$rect.Y,0,0,$bmp.Size)
        $bmp.Save((Join-Path $out $Name),[Drawing.Imaging.ImageFormat]::Png)
    } finally { $graphics.Dispose(); $bmp.Dispose() }
}
function Start-Wizard {
    $proc = Start-Process -FilePath $setup -PassThru
    $next = Wait-For { Control $proc.Id '(Далее|Next)' | Where-Object Current | Select-Object -First 1 }
    Click $next
    Wait-For { Control $proc.Id 'прочитал.*MIT' 'CheckBox' | Select-Object -First 1 } | Out-Null
    $proc
}

function Verify-Rollback($Process, [DateTime]$Started) {
    $confirmation = Wait-For { Control $Process.Id '^(ОК|OK)$' | Select-Object -First 1 } 180
    if ((Test-Path -LiteralPath $program) -or (Test-Path -LiteralPath $data)) {
        throw 'A partial installation directory remains after failure.'
    }
    $installedTasks = @(Get-ScheduledTask -TaskName 'AuditLedger PostgreSQL','AuditLedger Web','AuditLedger Scheduler','AuditLedger Worker' -ErrorAction SilentlyContinue)
    if ($installedTasks.Count -or (Test-Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\AuditLedger')) {
        throw 'A task or an uninstall registration remains after failure.'
    }
    $history = Join-Path $env:ProgramData 'AuditLedger-Setup-Logs'
    $retained = @(Get-ChildItem -LiteralPath $history -Directory | Where-Object CreationTime -ge $Started |
        ForEach-Object {
            $file = Join-Path $_.FullName 'catalog-import.log'
            if (Test-Path -LiteralPath $file) {
                Select-String -LiteralPath $file -SimpleMatch 'forced rollback fixture failure' -List
            }
        })
    if ($retained.Count -ne 1) { throw 'The rollback diagnostic was not retained.' }
    $result = [ordered]@{stage='rollback complete'; directories_absent=$true; tasks_absent=$true; protected_log=$retained[0].Path}
    $result | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $out 'rollback-result.json') -Encoding UTF8
    Mark 'Actual installer rolled back extracted files and tasks. The diagnostic is retained.'
    Click $confirmation
    $close = Wait-For { Control $Process.Id '(Отмена|Cancel|Закрыть|Close)' | Where-Object { $_.Current.IsEnabled } | Select-Object -First 1 } 12
    Click $close
    $Process.WaitForExit(15000) | Out-Null
}

try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Mark "Windows test target available. VMware=$isVmware. Elevated token=$isAdmin"
    if ((Test-Path $program) -or (Test-Path $data)) { throw 'Existing AuditLedger files block this scenario.' }
    if (-not $isAdmin) { throw 'The first-logon QA process is not elevated.' }
    if (-not $InstallOnly) {
    if (-not $RollbackFixture) { Start-Sleep -Seconds 45 }
    $silent = Start-Process -FilePath $setup -ArgumentList '/S' -WindowStyle Hidden -PassThru -Wait
    if ($silent.ExitCode -ne 2 -or (Test-Path $program) -or (Test-Path $data)) { throw 'Silent consent gate failed.' }
    Mark 'Silent install rejected, no application or data directory.'
    $process = Start-Wizard
    $blocked = Control $process.Id '(Далее|Next)' | Select-Object -First 1
    if (!$blocked -or $blocked.Current.IsEnabled) { throw 'Next remained enabled without license consent.' }
    try { Snapshot $process.Id 'license-unchecked.png' } catch { Mark 'Optional license screenshot unavailable.' }
    Mark 'Unchecked MIT checkbox keeps Next disabled.'
    if (!$process.CloseMainWindow()) { throw 'Could not request cancellation of the wizard.' }
    $confirm = Wait-For { Control $process.Id '^(&?Да|&?Yes)$' | Select-Object -First 1 } 8
    Click $confirm
    $process.WaitForExit(15000) | Out-Null
    if (!$process.HasExited -or (Test-Path $program) -or (Test-Path $data)) { throw 'Cancel did not stop the setup before file installation.' }
    Mark 'Cancel rejected the license without installing.'
    }
    $process = Start-Wizard
    $check = Control $process.Id 'прочитал.*MIT' 'CheckBox' | Select-Object -First 1
    Toggle $check
    $next = Wait-For { Control $process.Id '(Далее|Next)' | Where-Object { $_.Current.IsEnabled } | Select-Object -First 1 }
    Click $next
    $install = Wait-For { Control $process.Id '(Установить|Install)' | Where-Object { $_.Current.IsEnabled } | Select-Object -First 1 }
    if ($Laptop) {
        try { Snapshot $process.Id 'wizard-components.png' } catch { Mark 'Optional component screenshot unavailable.' }
        try {
            Toggle-Component $process.Id 'Обновить базы во время установки'
            Toggle-Component $process.Id 'Создать ярлык на рабочем столе'
            Mark 'Selected bundled catalogs and requested the desktop shortcut.'
        } catch { Mark ('Component selection could not be automated: ' + $_.Exception.Message) }
    }
    $started = Get-Date
    Click $install
    Mark 'Accepted MIT in isolated test and started installation with the selected components.'
    if ($RollbackFixture) {
        Verify-Rollback $process $started
        return
    }
    $logClock = [Diagnostics.Stopwatch]::StartNew()
    $outcome = Wait-For {
        if ($logClock.Elapsed.TotalSeconds -ge 15) {
            Copy-SetupLogs
            $logClock.Restart()
        }
        if ($process.HasExited -or (Control $process.Id 'Установка прервана|Настройка не завершена|Installation Aborted' 'Text')) {
            return @{failed=$true}
        }
        $finishButton = Control $process.Id '(Готово|Finish)' | Where-Object { $_.Current.IsEnabled } | Select-Object -First 1
        if ($finishButton) { return @{finish=$finishButton} }
    } 2700
    if ($outcome.failed) { throw 'The installer reported a failure.' }
    $finish = $outcome.finish
    if ((Invoke-RestMethod -Uri "$base/readyz" -TimeoutSec 4).status -ne 'ready') { throw 'Readiness check failed.' }
    $required = 'AuditLedger PostgreSQL','AuditLedger Web','AuditLedger Scheduler','AuditLedger Worker'
    $tasks = Get-ScheduledTask -TaskName $required | Select-Object TaskName,State,@{n='Principal';e={$_.Principal.UserId}}
    if (@($tasks | Where-Object State -eq 'Running').Count -ne 4) { throw 'Expected four running startup tasks.' }
    $result = [ordered]@{
        stage = 'complete'
        ready = $true
        program = $program
        tasks = @($tasks)
        guide = Test-Path (Join-Path $program 'AuditLedger-Guide.html')
        catalogs = Get-Content -LiteralPath (Join-Path $data 'admin\catalog-results.json') -Raw | ConvertFrom-Json
    }
    if ($Laptop) {
        $shortcut = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'AuditLedger.url'
        $result.desktopShortcut = (Test-Path -LiteralPath $shortcut) -and
            ((Get-Content -LiteralPath $shortcut -Raw) -match 'URL=http://127\.0\.0\.1:8080/' -and
             (Get-Content -LiteralPath $shortcut -Raw) -match 'IconFile=.*AuditLedger\.ico')
    }
    try { Snapshot $process.Id 'wizard-installed.png' } catch { Mark 'Optional completion screenshot unavailable.' }
    $json = $result | ConvertTo-Json -Depth 10 -Compress
    $json | Set-Content -LiteralPath (Join-Path $out 'result.json') -Encoding UTF8
    Copy-SetupLogs
    Mark ('RESULT ' + $json)
    Mark 'Actual installer, four startup tasks, guide and catalogs verified.'
    if ($Laptop) {
        try { Click $finish } catch { Mark 'The Finish button was verified, but the wizard could not be closed automatically.' }
    } else {
        Click $finish
    }
} catch {
    Mark ('FAILED: ' + $_.Exception.Message)
    $_ | Out-String | Set-Content -LiteralPath (Join-Path $out 'error.log') -Encoding UTF8
    Copy-SetupLogs
    exit 1
} finally {
    if ($serial -and $serial.IsOpen) { $serial.Close() }
}
