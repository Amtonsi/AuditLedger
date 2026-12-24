$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$computerName = (Get-CimInstance Win32_OperatingSystem).CSName
if (-not $computerName) { $computerName = $env:COMPUTERNAME }
$result = @{host=$computerName}
$legacyNetwork = [Environment]::OSVersion.Version -lt [Version]'6.2'
function Read-Section($Name, [scriptblock]$Read) {
    try { $result[$Name]=@{status='collected';value=(& $Read)} }
    catch { $result[$Name]=@{status='unavailable'} }
}

Read-Section 'build' {
    $v=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os=Get-CimInstance Win32_OperatingSystem
    $kernel=Get-Item -LiteralPath "$env:windir\System32\ntoskrnl.exe"
    @{edition=$v.EditionID; display_version=$v.DisplayVersion; build=[int]$v.CurrentBuildNumber;
      revision=$v.UBR; kernel=$kernel.VersionInfo.FileVersion; boot=$os.LastBootUpTime.ToString('o')}
}
Read-Section 'servicing' {
    if ($legacyNetwork) {
        # Windows 7 содержит DISM, но не поставляется с модулем Dism для PowerShell.
        $lines=@(& "$env:windir\System32\dism.exe" /English /Online /Get-Packages /Format:Table)
        if ($LASTEXITCODE -ne 0 -or -not ($lines -match '^\s*Package Identity\s*\|\s*State\s*\|')) {
            throw 'DISM package table is unavailable.'
        }
        $packages=@(foreach ($line in $lines) {
            if ($line -match '^\s*([^|]+?)\s*\|\s*(Installed|Install Pending)\s*\|\s*([^|]+?)\s*\|') {
                @{name=$Matches[1]; state=$Matches[2].Replace(' ',''); type=$Matches[3]}
            }
        })
    } else {
        $packages=@(Get-WindowsPackage -Online | Where-Object {$_.PackageState -in 'Installed','InstallPending'} |
            ForEach-Object {@{name=$_.PackageName; state=[string]$_.PackageState; type=[string]$_.ReleaseType}})
    }
    $licensed=@(Get-CimInstance SoftwareLicensingProduct -Filter "Name LIKE '%ESU%' OR Description LIKE '%ESU%'" |
        Where-Object {$_.LicenseStatus -eq 1}).Count
    $pending='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    @{packages=$packages; esu_licensed=$licensed; reboot_pending=(Test-Path -LiteralPath $pending)}
}
Read-Section 'password_policy' {
    $domainJoined=[bool](Get-CimInstance Win32_ComputerSystem).PartOfDomain
    $name=Join-Path ([IO.Path]::GetTempPath()) ('auditledger-'+[guid]::NewGuid().ToString('N'))
    $cfg=$name+'.inf'
    $log=$name+'.log'
    $fields='MinimumPasswordAge','MaximumPasswordAge','MinimumPasswordLength','PasswordComplexity',
        'PasswordHistorySize','LockoutBadCount','ResetLockoutCount','LockoutDuration','ClearTextPassword'
    $values=@{}
    $source='secedit /export'
    try {
        $options=@('/export','/cfg',$cfg,'/areas','SECURITYPOLICY','/log',$log)
        if ($domainJoined) { $options+='/mergedpolicy'; $source+=' /mergedpolicy' }
        & "$env:windir\System32\secedit.exe" @options | Out-Null
        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $cfg -PathType Leaf)) {
            foreach ($line in [IO.File]::ReadAllLines($cfg)) {
                if ($line -match '^\s*(\w+)\s*=\s*(-?\d+)\s*$' -and $Matches[1] -in $fields) {
                    $values[$Matches[1]]=[int]$Matches[2]
                }
            }
        }
    } finally { Remove-Item -LiteralPath $cfg,$log -Force -ErrorAction SilentlyContinue }
    $modalFields='MinimumPasswordLength','PasswordHistorySize','MinimumPasswordAge','MaximumPasswordAge',
        'LockoutDuration','ResetLockoutCount','LockoutBadCount'
    if (@($modalFields | Where-Object {-not $values.ContainsKey($_)}).Count) {
        try {
            Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class AuditLedgerAccountPolicy {
    [DllImport("Netapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern int NetUserModalsGet(string server, int level, out IntPtr buffer);
    [DllImport("Netapi32.dll", ExactSpelling=true)]
    private static extern int NetApiBufferFree(IntPtr buffer);

    public static UInt32[] ReadLocal(int level, int length) {
        IntPtr buffer;
        int status = NetUserModalsGet(null, level, out buffer);
        try {
            if (status != 0) throw new Win32Exception(status);
            UInt32[] fields = new UInt32[length];
            for (int index = 0; index < length; index++)
                fields[index] = unchecked((UInt32)Marshal.ReadInt32(buffer, index * 4));
            return fields;
        } finally {
            if (buffer != IntPtr.Zero) NetApiBufferFree(buffer);
        }
    }
}
'@
            $password=[AuditLedgerAccountPolicy]::ReadLocal(0, 5)
            $lockout=[AuditLedgerAccountPolicy]::ReadLocal(3, 3)
            $local=@{
                MinimumPasswordLength=[int]$password[0]; PasswordHistorySize=[int]$password[4];
                MinimumPasswordAge=[int]($password[2]/86400);
                MaximumPasswordAge=$(if ($password[1] -eq [uint32]::MaxValue) {-1}else{[int]($password[1]/86400)});
                LockoutDuration=$(if ($lockout[0] -eq [uint32]::MaxValue) {-1}else{[int]($lockout[0]/60)});
                ResetLockoutCount=[int]($lockout[1]/60); LockoutBadCount=[int]$lockout[2]
            }
            if ($values.Count) { $source+=' + NetUserModalsGet (локальная политика)' }
            else { $source='NetUserModalsGet (локальная политика)' }
            foreach ($key in $local.Keys) {
                if (-not $values.ContainsKey($key)) { $values[$key]=$local[$key] }
            }
        } catch { if (-not $values.Count) { throw } }
    }
    if (-not $values.Count) { throw 'Account policy is unavailable' }
    $missing=@($fields | Where-Object {-not $values.ContainsKey($_)})
    @{domain_joined=$domainJoined; values=$values; source=$source; missing=$missing}
}
if ($result.password_policy.status -eq 'collected' -and $result.password_policy.value.missing.Count) {
    $result.password_policy.status='partial'
}
Read-Section 'firewall' {
    if ($legacyNetwork) {
        $policy=New-Object -ComObject HNetCfg.FwPolicy2
        $profiles=@{Domain=1; Private=2; Public=4}
        return @{profiles=@(foreach ($name in 'Domain','Private','Public') {
            $id=$profiles[$name]
            $action=$policy.DefaultInboundAction($id)
            @{name=$name; enabled=[bool]$policy.FirewallEnabled($id);
              inbound=$(switch ($action) {0 {'Block'} 1 {'Allow'} default {'Unknown'}})}
        })}
    }
    @{profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
        @{name=$_.Name; enabled=([string]$_.Enabled -eq 'True'); inbound=[string]$_.DefaultInboundAction}
    })}
}
Read-Section 'smb' {
    if ($legacyNetwork -and [Environment]::OSVersion.Version.Major -eq 6) {
        $base='HKLM:\SYSTEM\CurrentControlSet\Services'
        $server=Get-ItemProperty -LiteralPath "$base\LanmanServer\Parameters"
        $client=Get-ItemProperty -LiteralPath "$base\LanmanWorkstation\Parameters"
        return @{smb1=($null -eq $server.SMB1 -or $server.SMB1 -eq 1);
          server_sign=$(if ($null -ne $server.RequireSecuritySignature) {$server.RequireSecuritySignature -eq 1});
          client_sign=$(if ($null -ne $client.RequireSecuritySignature) {$client.RequireSecuritySignature -eq 1});
          source='LanmanServer and LanmanWorkstation registry parameters'}
    }
    $s=Get-SmbServerConfiguration
    $c=Get-SmbClientConfiguration
    @{smb1=$s.EnableSMB1Protocol; server_sign=$s.RequireSecuritySignature;
      client_sign=$c.RequireSecuritySignature; guest=$c.EnableInsecureGuestLogons}
}
Read-Section 'defender' {
    if ($legacyNetwork -and !(Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
        $service=Get-CimInstance Win32_Service -Filter "Name='WinDefend'"
        return @{installed=[bool]$service; service_state=$service.State; start_mode=$service.StartMode;
          source='Win32_Service'}
    }
    $d=Get-MpComputerStatus
    @{antivirus=$d.AntivirusEnabled; realtime=$d.RealTimeProtectionEnabled;
      signatures=$d.AntivirusSignatureVersion; age=$d.AntivirusSignatureAge}
}
if ($result.defender.value.source -eq 'Win32_Service' -and $result.defender.value.installed) {
    $result.defender.status='partial'
}
Read-Section 'remote_desktop' {
    $key='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    @{enabled=((Get-ItemProperty -LiteralPath $key).fDenyTSConnections -eq 0);
      nla=((Get-ItemProperty -LiteralPath ($key+'\WinStations\RDP-Tcp')).UserAuthentication -eq 1)}
}
Read-Section 'secure_boot' { @{enabled=(Confirm-SecureBootUEFI)} }
Read-Section 'disk_protection' {
    if ($legacyNetwork) {
        $errors=0
        $volumes=@(foreach ($volume in Get-WmiObject -Namespace 'root\CIMV2\Security\MicrosoftVolumeEncryption' -Class Win32_EncryptableVolume) {
            $conversion=$null
            try {
                $state=Invoke-WmiMethod -InputObject $volume -Name GetConversionStatus
                if ($state.ReturnValue -ne 0) { throw 'BitLocker conversion status is unavailable.' }
                if ($null -eq $state.ConversionStatus -or $state.ConversionStatus -notin 0,1,2,3,4,5) {
                    throw 'BitLocker did not return a known conversion status.'
                }
                $conversion=$state.ConversionStatus
            } catch { $errors++ }
            $protection=switch ($volume.ProtectionStatus) {0 {'Off'} 1 {'On'} default {'Unknown'}}
            if ($protection -eq 'Unknown') { $errors++ }
            @{volume=$volume.DriveLetter; protection=$protection;
              state=$(switch ($conversion) {
                  0 {'FullyDecrypted'} 1 {'FullyEncrypted'} 2 {'EncryptionInProgress'} 3 {'DecryptionInProgress'}
                  4 {'EncryptionPaused'} 5 {'DecryptionPaused'} default {'Unknown'}
              })}
        })
        return @{volumes=$volumes; errors=$errors}
    }
    @{volumes=@(Get-BitLockerVolume | ForEach-Object {
        @{volume=$_.MountPoint; protection=[string]$_.ProtectionStatus; state=[string]$_.VolumeStatus}
    })}
}
if ($result.disk_protection.value.errors -gt 0) { $result.disk_protection.status='partial' }
Read-Section 'uac' {
    $p=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    @{enabled=($p.EnableLUA -eq 1); secure_desktop=($p.PromptOnSecureDesktop -eq 1); prompt=[int]$p.ConsentPromptBehaviorAdmin}
}
Read-Section 'hardware' {
    $system=Get-CimInstance Win32_ComputerSystem
    @{manufacturer=$system.Manufacturer; model=$system.Model; memory=[long]$system.TotalPhysicalMemory;
      bios=(Get-CimInstance Win32_BIOS).SMBIOSBIOSVersion;
      processors=@(Get-CimInstance Win32_Processor | ForEach-Object {
        @{name=$_.Name; cores=$_.NumberOfCores; threads=$_.NumberOfLogicalProcessors}});
      disks=@(Get-CimInstance Win32_DiskDrive | ForEach-Object {@{model=$_.Model; size=[long]$_.Size}});
      interfaces=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | ForEach-Object {
        @{description=$_.Description; addresses=@($_.IPAddress); dhcp=$_.DHCPEnabled}})}
}

$services=[System.Collections.Generic.List[object]]::new()
Read-Section 'services' {
    foreach ($entry in Get-CimInstance Win32_Service) {$services.Add($entry)}
    @{entries=@(foreach ($service in $services) {
        $path=''
        $command=[string]$service.PathName
        if ($command -match '^\s*"?([^"]+?\.exe)(?:"|\s|$)') { $path=$Matches[1] }
        @{name=$service.Name; display=$service.DisplayName; state=$service.State; startup=$service.StartMode;
          identity=$service.StartName; binary=$path;
          unquoted_path=([bool]$path -and $path.Contains(' ') -and -not $command.TrimStart().StartsWith('"'))}
    })}
}
$processes=@{}
Get-Process | ForEach-Object {$processes[[string]$_.Id]=$_.ProcessName}
$byProcess=@{}
foreach ($service in $services) {
    if ($service.ProcessId -le 0) {continue}
    $id=[string]$service.ProcessId
    $byProcess[$id]=@($byProcess[$id])+@($service.Name)
}
function Port-Record($Protocol,$Endpoint) {
    $id=[string]$Endpoint.OwningProcess
    @{protocol=$Protocol; ip=$Endpoint.LocalAddress; port=[int]$Endpoint.LocalPort;
      pid=[int]$Endpoint.OwningProcess; process=$processes[$id]; services=@($byProcess[$id] | Where-Object {$_})}
}
function Read-LegacyEndpoints([string]$Protocol) {
    if ($legacySocketStatus -ne 0) { throw 'netstat failed.' }
    foreach ($line in $legacySockets) {
        if ($line -notmatch '^\s*(TCP|UDP)\s+(\S+)\s+(\S+)\s+(?:\S+\s+)?(\d+)\s*$' -or $Matches[1] -ne $Protocol) { continue }
        $local=$Matches[2]
        $remote=$Matches[3]
        $owner=[int]$Matches[4]
        # У числового TCP-прослушивателя удалённый узел не задан, а внешний порт равен нулю.
        if ($Protocol -eq 'TCP' -and $remote -notin '0.0.0.0:0','[::]:0') { continue }
        if ($local -match '^(.+):(\d+)$') {
            $address=$Matches[1].Trim('[',']')
            Port-Record $Protocol @{LocalAddress=$address; LocalPort=[int]$Matches[2]; OwningProcess=$owner}
        }
    }
}
if ($legacyNetwork) {
    $legacySockets=@(& "$env:windir\System32\netstat.exe" -ano)
    $legacySocketStatus=$LASTEXITCODE
}
Read-Section 'tcp' {
    if ($legacyNetwork) { return @{entries=@(Read-LegacyEndpoints 'TCP' | Sort-Object port,ip)} }
    @{entries=@(Get-NetTCPConnection -State Listen | Sort-Object LocalPort,LocalAddress |
        ForEach-Object {Port-Record 'TCP' $_})}
}
Read-Section 'udp' {
    if ($legacyNetwork) { return @{entries=@(Read-LegacyEndpoints 'UDP' | Sort-Object port,ip)} }
    @{entries=@(Get-NetUDPEndpoint | Sort-Object LocalPort,LocalAddress | ForEach-Object {Port-Record 'UDP' $_})}
}
Read-Section 'processes' {
    $running=@(Get-CimInstance Win32_Process -Property Name,ProcessId,ParentProcessId,ExecutablePath |
        Sort-Object ProcessId)
    $files=@{}
    @{total=$running.Count; entries=@(foreach ($process in $running | Select-Object -First 4096) {
        $path=[string]$process.ExecutablePath
        if ($path -and -not $files.ContainsKey($path)) {
            try { $files[$path]=(Get-Item -LiteralPath $path -ErrorAction Stop).VersionInfo }
            catch { $files[$path]=$null }
        }
        $file=$null
        if ($path) {$file=$files[$path]}
        @{pid=[int]$process.ProcessId; parent=[int]$process.ParentProcessId; name=$process.Name; path=$path;
          vendor=[string]$file.CompanyName; product=[string]$file.ProductName;
          version=[string]$file.ProductVersion; file_version=[string]$file.FileVersion;
          services=@($byProcess[[string]$process.ProcessId] | Where-Object {$_})}
    })}
}
$result
