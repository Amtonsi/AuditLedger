$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
[Console]::InputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$data = [Console]::In.ReadToEnd() | ConvertFrom-Json
if ($data.protocol -cne 'auditledger-inventory/1' -or $data.request_id -cnotmatch '\A[0-9a-f]{32}\z') {
    exit 4
}
$secret = ConvertTo-SecureString -String $data.secret -AsPlainText -Force
$login = $data.username
if ($data.computer -and $login -notmatch '\\') { $login = $data.computer.ToUpperInvariant() + '\' + $login }
$null = [Reflection.Assembly]::LoadWithPartialName('System.Management')
$connection = [System.Management.ConnectionOptions]::new()
$connection.Username = $login
$connection.SecurePassword = $secret
$connection.Authentication = [System.Management.AuthenticationLevel]::PacketPrivacy
$connection.Impersonation = [System.Management.ImpersonationLevel]::Impersonate
$connection.Timeout = [TimeSpan]::FromSeconds(8)
$scopes = @{}
$providers = @{}
$sections = @{}
function Get-AuditScope($Namespace) {
    if (-not $scopes.ContainsKey($Namespace)) {
        $scope = [System.Management.ManagementScope]::new(('\\' + $data.address + '\' + $Namespace), $connection)
        $scope.Connect()
        $scopes[$Namespace] = $scope
    }
    return $scopes[$Namespace]
}
function Read-WmiFact($ClassName, $Property, $Filter, $Namespace='root\cimv2') {
    $fields = if ($Property) { $Property -join ',' } else { '*' }
    $query = "SELECT $fields FROM $ClassName"
    if ($Filter) { $query += " WHERE $Filter" }
    $scope = Get-AuditScope $Namespace
    $options = [System.Management.EnumerationOptions]::new()
    $options.Timeout = [TimeSpan]::FromSeconds(4)
    $searcher = [System.Management.ManagementObjectSearcher]::new($scope, [System.Management.ObjectQuery]::new($query), $options)
    try {
        $records = $searcher.Get()
        try {
            foreach ($record in $records) {
                try {
                    $values = @{}
                    foreach ($field in $record.Properties) { $values[$field.Name] = $field.Value }
                    [pscustomobject]$values
                } finally { $record.Dispose() }
            }
        } finally { $records.Dispose() }
    } finally { $searcher.Dispose() }
}
function Probe-Failure($Failure) {
    for ($item = $Failure.Exception; $item; $item = $item.InnerException) {
        if ($item -is [UnauthorizedAccessException]) { return 'access_denied' }
        if ($item -is [TimeoutException]) { return 'timeout' }
        if ($item -is [System.Management.ManagementException]) {
            switch ([string]$item.ErrorCode) {
                'AccessDenied' { return 'access_denied' }
                'InvalidNamespace' { return 'provider_unavailable' }
                'InvalidClass' { return 'provider_unavailable' }
                'Timedout' { return 'timeout' }
            }
        }
    }
    return 'read_error'
}
function Read-AuditSection($Name, $Coverage, [scriptblock]$Read) {
    try { $sections[$Name] = @{status=$Coverage; value=(& $Read)} }
    catch { $sections[$Name] = @{status='unavailable'; reason=(Probe-Failure $_)} }
}
function Read-SystemFileMetadata($Path) {
    $key = $Path.Replace('\','\\')
    try {
        $record = Read-WmiFact 'CIM_DataFile' ('Version','FileSize') "Name='$key'"
        if ($null -ne $record) { return $record }
    } catch {}

    $scope = Get-AuditScope 'root\cimv2'
    $objectPath = [System.Management.ManagementPath]::new('CIM_DataFile.Name="' + $key + '"')
    $options = [System.Management.ObjectGetOptions]::new()
    $options.Timeout = [TimeSpan]::FromSeconds(4)
    $instance = [System.Management.ManagementObject]::new($scope, $objectPath, $options)
    try {
        $instance.Get()
        return @{Version=$instance['Version']; FileSize=$instance['FileSize']}
    } catch {
        for ($errorItem = $_.Exception; $errorItem; $errorItem = $errorItem.InnerException) {
            if ($errorItem -is [System.Management.ManagementException] -and
                $errorItem.ErrorCode -eq [System.Management.ManagementStatus]::NotFound) { return $null }
        }
        throw
    } finally { $instance.Dispose() }
}
function Write-RpcRootFileEvidence {
    $roots = [Collections.Generic.List[string]]::new()
    $files = [Collections.Generic.List[object]]::new()
    $read = 0
    $errors = 0
    $budget = [Diagnostics.Stopwatch]::StartNew()
    try {
        $disks = @(Read-WmiFact 'Win32_LogicalDisk' 'DeviceID' 'DriveType=3')
        foreach ($disk in $disks) {
            $drive = $disk.DeviceID
            if ($drive -notmatch '\A[A-Za-z]:\z' -or $budget.Elapsed.TotalSeconds -ge 6) { continue }
            try {
                # Ограничивать поставщика корнем локального фиксированного диска.
                foreach ($file in (Read-WmiFact 'CIM_DataFile' ('Name','Version','Extension') "Drive='$drive' AND Path='\\'")) {
                    if (-not $file.Name -or [IO.Path]::GetDirectoryName([string]$file.Name) -ne "$drive\") { continue }
                    if ($file.Version -and $file.Extension -in 'exe','dll','sys','ocx','cpl','scr','com') {
                        $files.Add(@{name=[IO.Path]::GetFileName([string]$file.Name); version=[string]$file.Version;
                            source='files'; reference=[string]$file.Name; scope='WMI:CIM_DataFile (drive root)'})
                    }
                }
                $roots.Add("$drive\")
                $read++
            } catch { $errors++ }
        }
    } catch { $errors++ }
    $result = @{software=$files.ToArray(); coverage=@{
        status=$(if ($read) {'partial'} else {'unavailable'}); records=$files.Count;
        errors=$errors; roots=$roots.ToArray(); limited=$true
    }}
    [Console]::WriteLine('AUDIT_RPC_ROOT_FILES ' + ($result | ConvertTo-Json -Depth 5 -Compress))
    [Console]::Out.Flush()
}
function Write-RpcDirectoryFileEvidence([string]$WindowsDirectory) {
    if ($WindowsDirectory -notmatch '\A[A-Za-z]:\\[\p{L}\p{N}_. -]+(?:\\[\p{L}\p{N}_. -]+)*\z' -or
        $WindowsDirectory -match '[. ](?:\\|\z)') { return }
    $drive = $WindowsDirectory.Substring(0,2)
    $files = [Collections.Generic.List[object]]::new()
    $directories = [Collections.Generic.List[object]]::new()
    $budget = [Diagnostics.Stopwatch]::StartNew()
    foreach ($relative in 'System32\drivers','System32') {
        $directory = $WindowsDirectory + '\' + $relative
        $entry = @{path=$directory; status='skipped'; records=0}
        if ($budget.Elapsed.TotalSeconds -lt 12) {
            $wqlPath = ($directory.Substring(2) + '\').Replace('\','\\')
            try {
                # Запрашивать только непосредственных потомков в известном локальном системном каталоге.
                Read-WmiFact 'CIM_DataFile' ('Name','Version','Extension') "Drive='$drive' AND Path='$wqlPath'" |
                    ForEach-Object {
                        if ($budget.Elapsed.TotalSeconds -ge 12) { throw [TimeoutException]::new() }
                        if ($_.Name -and [IO.Path]::GetDirectoryName([string]$_.Name) -eq $directory -and
                            $_.Version -and $_.Extension -in 'exe','dll','sys','ocx','cpl','scr','com') {
                            $files.Add(@{name=[IO.Path]::GetFileName([string]$_.Name); version=[string]$_.Version;
                                source='files'; reference=[string]$_.Name; scope='WMI:CIM_DataFile (system directory)'})
                            $entry.records++
                        }
                    }
                $entry.status = 'collected'
            } catch {
                $entry.status = if ($entry.records) {'partial'} else {'unavailable'}
                $entry.reason = Probe-Failure $_
            }
        }
        $directories.Add($entry)
    }
    $result = @{software=$files.ToArray(); directories=$directories.ToArray()}
    [Console]::WriteLine('AUDIT_RPC_DIRECTORY_FILES ' + ($result | ConvertTo-Json -Depth 5 -Compress))
    [Console]::Out.Flush()
}
function Read-Registry($Method, $Path, $Name, [uint32]$Hive=2147483650) {
    $provider = $providers['registry']
    if (-not $provider) {
        $scope = Get-AuditScope 'root\default'
        $provider = [System.Management.ManagementClass]::new($scope, [System.Management.ManagementPath]::new('StdRegProv'), $null)
        $providers['registry'] = $provider
    }
    $arguments = $provider.GetMethodParameters($Method)
    try {
        $arguments['hDefKey'] = $Hive
        $arguments['sSubKeyName'] = $Path
        if ($Name) { $arguments['sValueName'] = $Name }
        $entry = $provider.InvokeMethod($Method, $arguments, $null)
        try {
            $result = $entry.Properties['ReturnValue'].Value
            if ($null -eq $result -or $result -notin 0,2) { throw 'Registry data unavailable' }
            $values = @{}
            foreach ($field in $entry.Properties) { $values[$field.Name] = $field.Value }
            [pscustomobject]$values
        } finally { $entry.Dispose() }
    } finally { $arguments.Dispose() }
}
function Read-RegistryValueTypes($Path, [uint32]$Hive=2147483650) {
    $description = Read-Registry 'EnumValues' $Path '' $Hive
    $types = @{}
    if ($null -eq $description.sNames -and $null -eq $description.Types) { return $types }
    if ($description.sNames.Count -ne $description.Types.Count) { throw 'Incomplete registry value metadata' }
    for ($index = 0; $index -lt $description.sNames.Count; $index++) {
        $types[[string]$description.sNames[$index]] = [int]$description.Types[$index]
    }
    return $types
}
function Read-RegistryText($Path, $Name, $Types, [uint32]$Hive=2147483650) {
    if (-not $Types.ContainsKey($Name)) { return $null }
    $method = switch ($Types[$Name]) {
        1 { 'GetStringValue' }
        2 { 'GetExpandedStringValue' }
        default { throw 'Unexpected registry value type' }
    }
    return (Read-Registry $method $Path $Name $Hive).sValue
}

function Read-RpcProgramEntries($Paths, [uint32]$Hive, $Source, $Coverage) {
    $duration = [Diagnostics.Stopwatch]::StartNew()
    $entries = [Collections.Generic.List[object]]::new()
    :Roots foreach ($base in $Paths) {
        if ($duration.Elapsed.TotalSeconds -ge 8) { $Coverage.limited=$true; break }
        try {
            $keys=(Read-Registry 'EnumKey' $base '' $Hive).sNames
            $Coverage.enumerated=$true
        } catch { $Coverage.errors++; continue }
        foreach ($key in $keys) {
            if ($duration.Elapsed.TotalSeconds -ge 8 -or $entries.Count -ge 4096) {
                $Coverage.limited=$true
                break Roots
            }
            if ($Source -eq 'msi' -and $key -notmatch '\A[0-9A-Fa-f]{32}\z') { continue }
            $path="$base\$key"
            if ($Source -eq 'msi') { $path+='\InstallProperties' }
            try {
                $types=Read-RegistryValueTypes $path $Hive
                $name=Read-RegistryText $path 'DisplayName' $types $Hive
                if (-not $name) { continue }
                $entries.Add(@{name=$name; source=$Source; reference=$path; version=(
                    Read-RegistryText $path 'DisplayVersion' $types $Hive); vendor=(
                    Read-RegistryText $path 'Publisher' $types $Hive)})
            } catch { $Coverage.errors++ }
        }
    }
    $Coverage.records=$entries.Count
    $entries.ToArray()
}

function Write-RpcSoftwareEvidence {
    $userCoverage=@{status='unavailable'; records=0; errors=0; profiles=0; profiles_unloaded=0}
    $userEntries=@()
    $sidPattern='\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z'
    try {
        $hku=[uint32]2147483651
        $loaded=@((Read-Registry 'EnumKey' '' '' $hku).sNames | Where-Object { $_ -match $sidPattern })
        $known=@((Read-Registry 'EnumKey' 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' '').sNames |
            Where-Object { $_ -match $sidPattern })
        $userCoverage.profiles=@($known + $loaded | Sort-Object -Unique).Count
        $userCoverage.profiles_unloaded=@($known | Where-Object { $_ -notin $loaded }).Count
        $userPaths=@($loaded | ForEach-Object { "$_\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" })
        $userEntries=@(Read-RpcProgramEntries $userPaths $hku 'user_registry' $userCoverage)
        if ($userCoverage.enumerated -or -not $userPaths.Count) {
            $userCoverage.status=if ($userCoverage.errors -or $userCoverage.limited -or
                $userCoverage.profiles_unloaded) { 'partial' } else { 'complete' }
        }
    } catch { $userCoverage.errors++ }
    $msi=@{status='unavailable'; records=0; errors=0}
    $machineProducts='SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products'
    $msiEntries=@(Read-RpcProgramEntries @($machineProducts) ([uint32]2147483650) 'msi' $msi)
    # Свидетельства реестра охватывают только регистрации компьютера.
    if ($msi.enumerated) { $msi.status='partial' }
    $evidence=@{software=@($userEntries+$msiEntries); coverage=@{user_registry=$userCoverage; msi=$msi}}
    [Console]::WriteLine('AUDIT_RPC_SOFTWARE ' + ($evidence | ConvertTo-Json -Depth 5 -Compress))
    [Console]::Out.Flush()
}
function Read-SecuritySettings($Section, $Path, $Names, $Existing=@{}) {
    foreach ($field in $Names.Keys) {
        try {
            $value=(Read-Registry 'GetDWORDValue' $Path $Names[$field]).uValue
            if ($null -ne $value) { $Existing[$field]=[long]$value }
        } catch {}
    }
    if ($Existing.Count) {
        $sections[$Section]=@{status='partial'; value=$Existing}
    }
    return $Existing
}
function Read-MachineRegistryEvidence($Architecture) {
    $records=[Collections.Generic.List[object]]::new()
    $errors=0
    $enumerated=$false
    $limited=$false
    $budget=[Diagnostics.Stopwatch]::StartNew()
    $uninstall='Microsoft\Windows\CurrentVersion\Uninstall'
    $roots=@("SOFTWARE\$uninstall")
    if ($Architecture -match '64') { $roots+= "SOFTWARE\Wow6432Node\$uninstall" }
    :RegistryViews foreach ($root in $roots) {
        try {
            $keys=(Read-Registry 'EnumKey' $root '').sNames
            $enumerated=$true
        } catch { $errors++; continue }
        foreach ($key in $keys) {
            if ($budget.Elapsed.TotalSeconds -ge 16 -or $records.Count -ge 4096) {
                $limited=$true
                break RegistryViews
            }
            try {
                $path="$root\$key"
                $types=Read-RegistryValueTypes $path
                $name=Read-RegistryText $path 'DisplayName' $types
                if (-not $name) { continue }
            } catch { $errors++; continue }
            try { $version=Read-RegistryText $path 'DisplayVersion' $types }
            catch { $errors++; $version=$null }
            try { $vendor=Read-RegistryText $path 'Publisher' $types }
            catch { $errors++; $vendor=$null }
            $records.Add(@{name=$name; version=$version; vendor=$vendor; source='registry'; reference="HKLM\$path"})
        }
    }
    $status=if (-not $enumerated) { 'unavailable' } elseif ($errors -or $limited) { 'partial' } else { 'complete' }
    @{software=$records.ToArray(); coverage=@{status=$status; records=$records.Count; errors=$errors; limited=$limited}}
}
$stage = 'AUDIT_RPC_SESSION_FAILED'
try {
    $null = Get-AuditScope 'root\cimv2'
    $stage = 'AUDIT_RPC_OS_FAILED'
    # Старые поставщики Windows не имеют OSArchitecture, поэтому не запрашивать его в проекции.
    $os = Read-WmiFact 'Win32_OperatingSystem'
    if (-not $os.CSName -or ($data.computer -and $os.CSName -ne $data.computer)) {
        [Console]::WriteLine('AUDIT_WRONG_HOST')
        exit 3
    }
    $stage = 'AUDIT_RPC_INVENTORY_FAILED'
    $architecture = $os.OSArchitecture
    if (-not $architecture) {
        try {
            $processor = Read-WmiFact 'Win32_Processor' 'AddressWidth' |
                Select-Object -First 1
            $architecture = @{32='x86'; 64='x64'}[[int]$processor.AddressWidth]
        } catch {}
    }
    $versionKey = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    try { $revision=(Read-Registry 'GetDWORDValue' $versionKey 'UBR').uValue } catch { $revision=$null }
    if ($data.registry_only -eq $true) {
        $configured = Read-MachineRegistryEvidence $architecture
        $registryEvidence = @{
            protocol=$data.protocol; request_id=$data.request_id; address=$data.address; registry_only=$true;
            platform='windows'; host=$os.CSName; os=$os.Caption; os_source='wmi'; release=$os.Version;
            build=$os.BuildNumber; architecture=$architecture; revision=$revision;
            product_type=[int]$os.ProductType; service_pack=[int]$os.ServicePackMajorVersion;
            role=$(if ($os.ProductType -eq 1) {'workstation'} else {'server'});
            software=$configured.software; software_coverage=@{registry=$configured.coverage}
        }
        [Console]::WriteLine(($registryEvidence | ConvertTo-Json -Depth 7 -Compress))
        exit 0
    }
    $warnings = @()
    $updates = @()
    try {
        $updates = @(Read-WmiFact 'Win32_QuickFixEngineering' 'HotFixID' | ForEach-Object { $_.HotFixID })
    } catch { $warnings += 'updates_unavailable' }
    $build = @{build=$os.BuildNumber; version=$os.Version}
    if ($null -ne $revision) { $build.revision=[long]$revision }
    $sections.build = @{status='partial'; value=$build}
    $terminalServer='SYSTEM\CurrentControlSet\Control\Terminal Server'
    $rdp=Read-SecuritySettings 'remote_desktop' $terminalServer @{enabled='fDenyTSConnections'}
    $rdp=Read-SecuritySettings 'remote_desktop' "$terminalServer\WinStations\RDP-Tcp" @{nla='UserAuthentication'} $rdp
    if ($rdp.ContainsKey('enabled')) { $rdp.enabled = ($rdp.enabled -eq 0) }
    if ($rdp.ContainsKey('nla')) { $rdp.nla = ($rdp.nla -eq 1) }
    if ([version]$os.Version -ge [version]'6.0') {
        $uac=Read-SecuritySettings 'uac' 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' @{
            enabled='EnableLUA'; secure_desktop='PromptOnSecureDesktop'; prompt='ConsentPromptBehaviorAdmin'
        }
        foreach ($field in 'enabled','secure_desktop') {
            if ($uac.ContainsKey($field)) { $uac[$field]=($uac[$field] -eq 1) }
        }
    }
    $smb=Read-SecuritySettings 'smb' 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' @{
        server_sign='RequireSecuritySignature'; smb1='SMB1'
    }
    $smb=Read-SecuritySettings 'smb' 'SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' @{
        client_sign='RequireSecuritySignature'
    } $smb
    foreach ($field in 'server_sign','client_sign','smb1') {
        if ($smb.ContainsKey($field)) { $smb[$field]=($smb[$field] -eq 1) }
    }
    foreach ($settings in $rdp,$uac,$smb) {
        if ($settings -and $settings.Count) { $settings.source='StdRegProv (HKLM)' }
    }
    Read-AuditSection 'services' 'collected' {
        @{entries=@(Read-WmiFact 'Win32_Service' ('Name','DisplayName','State','StartMode','StartName','PathName') |
            ForEach-Object {
                $command=[string]$_.PathName
                $binary=if ($command -match '^\s*"?([^"]+?\.exe)(?:"|\s|$)') { $Matches[1] }
                @{name=$_.Name; display=$_.DisplayName; state=$_.State; startup=$_.StartMode; identity=$_.StartName;
                  binary=$binary; unquoted_path=([bool]$binary -and $binary.Contains(' ') -and -not $command.TrimStart().StartsWith('"'))}
            })}
    }
    if ($os.ProductType -ne 2) {
        Read-AuditSection 'local_accounts' 'partial' {
            @{accounts=@(Read-WmiFact 'Win32_UserAccount' $null 'LocalAccount=True' |
                ForEach-Object {
                    @{name=$_.Name; sid=$_.SID; full_name=$_.FullName; description=$_.Description; source='Local';
                      enabled=(-not $_.Disabled); locked=$_.Lockout; password_required=$_.PasswordRequired;
                      password_changeable=$_.PasswordChangeable; password_expires_flag=$_.PasswordExpires;
                      account_type=$_.AccountType; status=$_.Status;
                      builtin_rid=$(if ($_.SID -match '-(500|501|503|504)$') {[int]$Matches[1]})}
                }); groups=@(); missing=@('groups','rights','timestamps')}
        }
    }
    Read-AuditSection 'processes' 'partial' {
        $processes=@(Read-WmiFact 'Win32_Process' ('Name','ProcessId','ParentProcessId','ExecutablePath') |
            Select-Object -First 4096)
        @{total=$processes.Count; entries=@($processes | ForEach-Object {
            @{name=$_.Name; pid=[int]$_.ProcessId; parent=[int]$_.ParentProcessId; path=$_.ExecutablePath}
        })}
    }
    Read-AuditSection 'hardware' 'partial' {
        $system=Read-WmiFact 'Win32_ComputerSystem' ('Manufacturer','Model','TotalPhysicalMemory')
        $record=@{manufacturer=$system.Manufacturer; model=$system.Model; memory=$system.TotalPhysicalMemory}
        try {
            $record.interfaces=@(Read-WmiFact 'Win32_NetworkAdapterConfiguration' ('Description','IPAddress','DHCPEnabled') 'IPEnabled=True' |
                ForEach-Object {@{description=$_.Description; addresses=@($_.IPAddress); dhcp=$_.DHCPEnabled}})
        } catch {}
        try {
            $record.disks=@(Read-WmiFact 'Win32_DiskDrive' ('Model','Size') |
                ForEach-Object {@{model=$_.Model; size=$_.Size}})
        } catch {}
        $record
    }
    if ([version]$os.Version -ge [version]'6.2') {
        # Эти поставщики предоставляют таблицу локальных сокетов. Соединения с указанными портами не открываются.
        try {
            $null=Get-AuditScope 'root\StandardCimv2'
            Read-AuditSection 'tcp' 'collected' {
                @{entries=@(Read-WmiFact 'MSFT_NetTCPConnection' ('LocalAddress','LocalPort','OwningProcess') 'State=2' 'root\StandardCimv2' |
                    ForEach-Object {@{ip=$_.LocalAddress; port=[int]$_.LocalPort; pid=[int]$_.OwningProcess}})}
            }
            Read-AuditSection 'udp' 'collected' {
                @{entries=@(Read-WmiFact 'MSFT_NetUDPEndpoint' ('LocalAddress','LocalPort','OwningProcess') $null 'root\StandardCimv2' |
                    ForEach-Object {@{ip=$_.LocalAddress; port=[int]$_.LocalPort; pid=[int]$_.OwningProcess}})}
            }
        } catch {
            $reason = Probe-Failure $_
            $sections.tcp = @{status='unavailable'; reason=$reason}
            $sections.udp = @{status='unavailable'; reason=$reason}
        }
    }
    $configured = Read-MachineRegistryEvidence $architecture
    if ($configured.coverage.status -eq 'unavailable') { $warnings += 'software_unavailable' }
    if ($data.system_file_plan -and $data.system_file_plan.Count -le 16 -and
        $os.WindowsDirectory -match '\A[A-Za-z]:\\[\p{L}\p{N}_. -]+(?:\\[\p{L}\p{N}_. -]+)*\z' -and
        $os.WindowsDirectory -notmatch '[. ](?:\\|\z)') {
        Read-AuditSection 'system_files' 'partial' {
            $budget = [Diagnostics.Stopwatch]::StartNew()
            $files = @(foreach ($relative in $data.system_file_plan) {
                if ($relative -notmatch '\ASystem32\\(?:drivers\\)?[A-Za-z0-9_]+\.(?:dll|sys|exe)\z') { continue }
                $path = $os.WindowsDirectory + '\' + $relative
                $entry = @{path=$path; relative_path=$relative; status='skipped'}
                if ($budget.Elapsed.TotalSeconds -lt 8) {
                    try {
                        $file = Read-SystemFileMetadata $path
                        if ($null -eq $file) { $entry.status = 'absent' }
                        elseif ($file.Version) { $entry.status = 'collected'; $entry.version = $file.Version }
                        else { $entry.status = 'no_version' }
                        if ($null -ne $file.FileSize) { $entry.size = [long]$file.FileSize }
                    } catch { $entry.status = 'unavailable' }
                }
                $entry
            })
            @{files=$files; source='WMI:CIM_DataFile'; scope='system_sample'}
        }
    }
    $snapshot = @{protocol=$data.protocol; request_id=$data.request_id; address=$data.address;
      platform='windows'; host=$os.CSName; os=$os.Caption; os_source='cim'; release=$os.Version;
      windows_directory=$os.WindowsDirectory;
      build=$os.BuildNumber; architecture=$architecture; revision=$revision; product_type=[int]$os.ProductType;
      service_pack=[int]$os.ServicePackMajorVersion; role=$(if ($os.ProductType -eq 1) {'workstation'} else {'server'});
      software=$configured.software; updates=$updates; update_scope='wmi_qfe'; warnings=$warnings; rpc_sections=$sections;
      software_coverage=@{registry=$configured.coverage}}
    # Сохранять проверенные инвентарные данные, если дополнительный поставщик превышает предельный срок.
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    if ([version]$os.Version -ge [version]'6.3') {
        $sections.defender = @{status='unavailable'; reason='timeout'}
    }
    [Console]::WriteLine('AUDIT_RPC_CHECKPOINT ' + ($snapshot | ConvertTo-Json -Depth 7 -Compress))
    [Console]::Out.Flush()
    Write-RpcSoftwareEvidence
    if ([version]$os.Version -ge [version]'6.3') {
        Read-AuditSection 'defender' 'partial' {
            $status = Read-WmiFact 'MSFT_MpComputerStatus' ('AMProductVersion','AMEngineVersion','RealTimeProtectionEnabled') $null 'root\Microsoft\Windows\Defender'
            if (-not $status -or $null -eq $status.RealTimeProtectionEnabled) { throw 'Defender status missing' }
            @{realtime=$status.RealTimeProtectionEnabled; platform=$status.AMProductVersion; engine=$status.AMEngineVersion;
              source='WMI:MSFT_MpComputerStatus'}
        }
        [Console]::WriteLine('AUDIT_RPC_DEFENDER ' + ($sections.defender | ConvertTo-Json -Depth 4 -Compress))
    }
    Write-RpcRootFileEvidence
    if ($sections.services.status -eq 'unavailable') {
        try {
            $serviceRoot = 'SYSTEM\CurrentControlSet\Services'
            $names = @((Read-Registry 'EnumKey' $serviceRoot '').sNames | Where-Object { $_ -match '\A[^\\/\x00-\x1f]{1,256}\z' })
            $priority = 'RpcSs','Winmgmt','EventLog','BITS','wuauserv','LanmanServer','MpsSvc','WinDefend'
            $orderedNames = @($priority | Where-Object { $_ -in $names }) + @($names | Where-Object { $_ -notin $priority })
            $started = [Diagnostics.Stopwatch]::StartNew()
            $examined = 0
            $errors = 0
            $configured = @(foreach ($name in $orderedNames) {
                if ($started.Elapsed.TotalSeconds -ge 6) { break }
                $examined++
                try {
                    $path = "$serviceRoot\$name"
                    $type = (Read-Registry 'GetDWORDValue' $path 'Type').uValue
                    if ($null -eq $type -or -not ($type -band 48)) { continue }
                    $start = (Read-Registry 'GetDWORDValue' $path 'Start').uValue
                    $startup = if ($null -ne $start) { @{0='Boot'; 1='System'; 2='Auto'; 3='Manual'; 4='Disabled'}[[int]$start] }
                    @{name=$name; display=$name; startup=$startup}
                } catch { $errors++ }
            })
            if ($configured.Count) {
                $serviceEvidence = @{status='partial'; reason=$sections.services.reason; value=@{
                    entries=$configured; scope='registry_configuration'; source='StdRegProv (HKLM)';
                    keys_examined=$examined; keys_total=$orderedNames.Count; errors=$errors
                }}
                [Console]::WriteLine('AUDIT_RPC_SERVICES ' + ($serviceEvidence | ConvertTo-Json -Depth 5 -Compress))
                [Console]::Out.Flush()
            }
        } catch {}
    }
    Write-RpcDirectoryFileEvidence $os.WindowsDirectory
} catch {
    $details = $_.FullyQualifiedErrorId
    for ($exception = $_.Exception; $exception; $exception = $exception.InnerException) {
        $details += " $($exception.HResult) $($exception.ErrorCode) $($exception.Message)"
    }
    if ($_.CategoryInfo.Category -in 'PermissionDenied', 'AuthenticationError' -or
        $details -match '0x80070005|0x8007052e|0x80041003|-2147024891|-2147023570|-2147217405|AccessDenied') {
        [Console]::WriteLine('AUDIT_ACCESS_DENIED')
    } elseif ($details -match '0x800706ba|0x800706be|0x800706d9|-2147023174|-2147023170|-2147023143') {
        [Console]::WriteLine('AUDIT_RPC_UNAVAILABLE')
    } else {
        [Console]::WriteLine($stage)
    }
    exit 2
} finally {
    foreach ($provider in $providers.Values) { $provider.Dispose() }
}
