$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$computerName = (Get-CimInstance Win32_OperatingSystem).CSName
if (-not $computerName) { $computerName = $env:COMPUTERNAME }
$missing=[System.Collections.Generic.List[string]]::new()
$native=@{}
$cim=@{}
$profiles=@{}
$groups=@{}
$memberships=@{}
$assigned=@{}
function Date-Value($Value) {
    if ($Value -is [datetime]) { $Value.ToString('o') }
    else { $null }
}
try {
    foreach ($user in Get-LocalUser) { $native[$user.SID.Value]=$user }
} catch { $missing.Add('Get-LocalUser') }
try {
    foreach ($user in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True') { $cim[$user.SID]=$user }
} catch { $missing.Add('Win32_UserAccount') }
try {
    foreach ($profile in Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special }) {
        $profiles[$profile.SID]=$profile
    }
} catch { $missing.Add('Win32_UserProfile') }
try {
    foreach ($group in Get-LocalGroup) {
        $sid=$group.SID.Value
        $groups[$sid]=@{name=$group.Name; sid=$sid; description=$group.Description; status='collected'}
        try {
            $members=@(Get-LocalGroupMember -SID $group.SID)
            $groups[$sid].members=$members.Count
            foreach ($member in $members) {
                $identity=$member.SID.Value
                if ($identity -and ($native.ContainsKey($identity) -or $cim.ContainsKey($identity))) {
                    $memberships[$identity]=@($memberships[$identity])+@($sid)
                }
            }
        } catch { $groups[$sid].status='unavailable' }
    }
} catch { $missing.Add('Get-LocalGroup') }
if (@($groups.Values | Where-Object { $_.status -ne 'collected' }).Count) {
    $missing.Add('Часть членства в локальных группах')
}
$temp=Join-Path ([IO.Path]::GetTempPath()) ('auditledger-rights-'+[guid]::NewGuid().ToString('N'))
$cfg=$temp+'.inf'
$log=$temp+'.log'
$principalNames=@{}
foreach ($entry in @($native.Values)+@($cim.Values)) {
    $sid=[string]$entry.SID
    $principalNames[$entry.Name]=$sid
    $principalNames[($env:COMPUTERNAME+'\'+$entry.Name)]=$sid
}
foreach ($entry in $groups.Values) {
    $principalNames[$entry.name]=$entry.sid
    $principalNames[('BUILTIN\'+$entry.name)]=$entry.sid
    $principalNames[($env:COMPUTERNAME+'\'+$entry.name)]=$entry.sid
}
try {
    $options=@('/export','/cfg',$cfg,'/areas','USER_RIGHTS','/log',$log)
    if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { $options+='/mergedpolicy' }
    & "$env:windir\System32\secedit.exe" @options | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $cfg -PathType Leaf)) { throw 'No rights export' }
    $rightsRows=0
    foreach ($line in [IO.File]::ReadAllLines($cfg)) {
        if ($line -match '^\s*(Se[A-Za-z0-9]+(?:Privilege|Right))\s*=\s*(.*)$') {
            $right=$Matches[1]
            $identities=$Matches[2].Split(',')
            $rightsRows++
            foreach ($token in $identities) {
                $sid=$token.Trim().TrimStart('*')
                if ($principalNames.ContainsKey($sid)) { $sid=$principalNames[$sid] }
                if ($sid -match '^S-1-\d+(?:-\d+){1,15}$') {
                    $assigned[$sid]=@($assigned[$sid])+@($right)
                }
            }
        }
    }
    if (-not $rightsRows) { throw 'No privileges in export' }
} catch { $missing.Add('Назначения прав пользователя') }
finally { Remove-Item -LiteralPath $cfg,$log -Force -ErrorAction SilentlyContinue }

$records=@(foreach ($sid in @($native.Keys)+@($cim.Keys) | Sort-Object -Unique) {
    $local=$native[$sid]
    $wmi=$cim[$sid]
    $profile=$profiles[$sid]
    $scopes=@($memberships[$sid] | Where-Object { $_ })
    $direct=@($assigned[$sid] | Where-Object { $_ } | Sort-Object -Unique)
    $inherited=@(foreach ($scope in $scopes) {
        foreach ($right in $assigned[$scope]) { if ($right) { $right } }
    })
    @{
        sid=$sid; name=$(if($local){$local.Name}else{$wmi.Name}); full_name=$local.FullName;
        description=$(if($local){$local.Description}else{$wmi.Description});
        source=$(if($local){[string]$local.PrincipalSource}else{'Local'});
        enabled=$(if($local){[bool]$local.Enabled}elseif($wmi){-not $wmi.Disabled});
        locked=$(if($wmi){[bool]$wmi.Lockout});
        password_required=$(if($local){[bool]$local.PasswordRequired}elseif($wmi){[bool]$wmi.PasswordRequired});
        password_changeable=$(if($local){[bool]$local.UserMayChangePassword}elseif($wmi){[bool]$wmi.PasswordChangeable});
        password_expires_flag=$(if($wmi){[bool]$wmi.PasswordExpires});
        password_last_set=(Date-Value $local.PasswordLastSet); password_expires=(Date-Value $local.PasswordExpires);
        account_expires=(Date-Value $local.AccountExpires); last_logon=(Date-Value $local.LastLogon);
        has_profile=[bool]$profile; profile_loaded=$(if($profile){[bool]$profile.Loaded}else{$null});
        account_type=$wmi.AccountType; status=$wmi.Status; builtin_rid=$(if($sid -match '-(500|501|503|504)$'){[int]$Matches[1]}else{$null});
        member_groups=@(foreach ($scope in $scopes) { @{name=$groups[$scope].name; sid=$scope} });
        admin_group=$(if ($groups['S-1-5-32-544'].status -eq 'collected') {$scopes -contains 'S-1-5-32-544'}else{$null});
        direct_rights=$direct; group_rights=@($inherited | Sort-Object -Unique)
    }
})
$status=if (-not $records.Count -and $missing.Count) {'unavailable'} elseif ($missing.Count) {'partial'} else {'collected'}
@{host=$computerName; local_accounts=@{status=$status;
  value=@{accounts=$records;groups=@($groups.Values | Sort-Object { $_.name });missing=$missing.ToArray()}}}
