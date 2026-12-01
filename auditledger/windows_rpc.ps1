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
function Read-Registry($Method, $Path, $Name) {
    $provider = $providers['registry']
    if (-not $provider) {
        $scope = Get-AuditScope 'root\default'
        $provider = [System.Management.ManagementClass]::new($scope, [System.Management.ManagementPath]::new('StdRegProv'), $null)
        $providers['registry'] = $provider
    }
    $arguments = $provider.GetMethodParameters($Method)
    try {
        $arguments['hDefKey'] = [uint32]2147483650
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
function Read-RegistryValueTypes($Path) {
    $description = Read-Registry 'EnumValues' $Path ''
    $types = @{}
    if ($null -eq $description.sNames -and $null -eq $description.Types) { return $types }
    if ($description.sNames.Count -ne $description.Types.Count) { throw 'Incomplete registry value metadata' }
    for ($index = 0; $index -lt $description.sNames.Count; $index++) {
        $types[[string]$description.sNames[$index]] = [int]$description.Types[$index]
    }
    return $types
}
function Read-RegistryText($Path, $Name, $Types) {
    if (-not $Types.ContainsKey($Name)) { return $null }
    $method = switch ($Types[$Name]) {
        1 { 'GetStringValue' }
        2 { 'GetExpandedStringValue' }
        default { throw 'Unexpected registry value type' }
    }
    return (Read-Registry $method $Path $Name).sValue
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
$stage = 'AUDIT_RPC_SESSION_FAILED'
try {
    $null = Get-AuditScope 'root\cimv2'
    $stage = 'AUDIT_RPC_OS_FAILED'
    # Older Windows providers lack OSArchitecture, so do not request it in a projection.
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
    $warnings = @()
    $updates = @()
    try {
        $updates = @(Read-WmiFact 'Win32_QuickFixEngineering' 'HotFixID' | ForEach-Object { $_.HotFixID })
    } catch { $warnings += 'updates_unavailable' }
    $build = @{build=$os.BuildNumber; version=$os.Version}
    $versionKey = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    try { $revision=(Read-Registry 'GetDWORDValue' $versionKey 'UBR').uValue } catch { $revision=$null }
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
        # These providers expose the local socket table. No connections are opened to the reported ports.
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
    $software=[Collections.Generic.List[object]]::new()
    $registryErrors=0
    $registryEnumerated=$false
    $registryLimited=$false
    $registryBudget=[Diagnostics.Stopwatch]::StartNew()
    $uninstall='Microsoft\Windows\CurrentVersion\Uninstall'
    $roots=@("SOFTWARE\$uninstall")
    if ($architecture -match '64') { $roots+= "SOFTWARE\Wow6432Node\$uninstall" }
    :RegistryViews foreach ($root in $roots) {
        try {
            $keys=(Read-Registry 'EnumKey' $root '').sNames
            $registryEnumerated=$true
        } catch { $registryErrors++; continue }
        foreach ($key in $keys) {
            if ($registryBudget.Elapsed.TotalSeconds -ge 16 -or $software.Count -ge 4096) {
                $registryLimited=$true
                break RegistryViews
            }
            try {
                $path="$root\$key"
                $valueTypes = Read-RegistryValueTypes $path
                $name = Read-RegistryText $path 'DisplayName' $valueTypes
                if (-not $name) { continue }
            } catch { $registryErrors++; continue }
            try { $version = Read-RegistryText $path 'DisplayVersion' $valueTypes }
            catch { $registryErrors++; $version=$null }
            try { $vendor = Read-RegistryText $path 'Publisher' $valueTypes }
            catch { $registryErrors++; $vendor=$null }
            $software.Add(@{name=$name; version=$version; vendor=$vendor; source='registry'; reference="HKLM\$path"})
        }
    }
    $registryStatus=if (-not $registryEnumerated) {'unavailable'} elseif ($registryErrors -or $registryLimited) {'partial'} else {'complete'}
    if ($registryStatus -eq 'unavailable') { $warnings += 'software_unavailable' }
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
    if ($sections.services.status -eq 'unavailable') {
        $serviceError = $sections.services.reason
        try {
            $serviceRoot = 'SYSTEM\CurrentControlSet\Services'
            $names = (Read-Registry 'EnumKey' $serviceRoot '').sNames
            $started = [Diagnostics.Stopwatch]::StartNew()
            $configured = @(foreach ($name in 'RpcSs','Winmgmt','EventLog','BITS','wuauserv','LanmanServer','MpsSvc','WinDefend') {
                if ($started.Elapsed.TotalSeconds -ge 6) { break }
                if ($name -notin $names) { continue }
                try {
                    $path = "$serviceRoot\$name"
                    $type = (Read-Registry 'GetDWORDValue' $path 'Type').uValue
                    if ($null -eq $type -or -not ($type -band 48)) { continue }
                    $start = (Read-Registry 'GetDWORDValue' $path 'Start').uValue
                    $startup = if ($null -ne $start) { @{0='Boot'; 1='System'; 2='Auto'; 3='Manual'; 4='Disabled'}[[int]$start] }
                    @{name=$name; display=$name; startup=$startup}
                } catch {}
            })
            if ($configured.Count) {
                $sections.services = @{status='partial'; reason=$serviceError; value=@{
                    entries=$configured; scope='registry_sample'; source='StdRegProv (HKLM)'
                }}
            }
        } catch {}
    }
    if ([version]$os.Version -ge [version]'6.3') {
        Read-AuditSection 'defender' 'partial' {
            $status = Read-WmiFact 'MSFT_MpComputerStatus' ('AMProductVersion','AMEngineVersion','RealTimeProtectionEnabled') $null 'root\Microsoft\Windows\Defender'
            if (-not $status -or $null -eq $status.RealTimeProtectionEnabled) { throw 'Defender status missing' }
            @{realtime=$status.RealTimeProtectionEnabled; platform=$status.AMProductVersion; engine=$status.AMEngineVersion;
              source='WMI:MSFT_MpComputerStatus'}
        }
    }
    @{protocol=$data.protocol; request_id=$data.request_id; address=$data.address;
      platform='windows'; host=$os.CSName; os=$os.Caption; os_source='cim'; release=$os.Version;
      build=$os.BuildNumber; architecture=$architecture; revision=$revision; product_type=[int]$os.ProductType;
      service_pack=[int]$os.ServicePackMajorVersion; role=$(if ($os.ProductType -eq 1) {'workstation'} else {'server'});
      software=$software.ToArray(); updates=$updates; update_scope='wmi_qfe'; warnings=$warnings; rpc_sections=$sections;
      software_coverage=@{registry=@{status=$registryStatus; records=$software.Count; errors=$registryErrors;
                                     limited=$registryLimited}}} | ConvertTo-Json -Depth 7 -Compress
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
