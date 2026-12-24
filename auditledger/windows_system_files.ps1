$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$computerName = (Get-CimInstance Win32_OperatingSystem).CSName
if (-not $computerName) { $computerName = $env:COMPUTERNAME }
$root=$env:windir
$folders=@($root,"$root\System32","$root\SysWOW64","$root\System32\drivers","$root\System32\wbem",
           "$root\System32\OpenSSH","$root\System32\WindowsPowerShell\v1.0","$root\Temp")
$wideAccess=@('S-1-1-0','S-1-5-11','S-1-5-32-545','S-1-5-32-546')
$folderFacts=@(foreach ($folder in $folders) {
    try {
        if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
            @{path=$folder; status='absent'}
            continue
        }
        $item=Get-Item -LiteralPath $folder -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            @{path=$folder; status='skipped'}
            continue
        }
        $acl=Get-Acl -LiteralPath $folder
        $write=@(foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -in $wideAccess -and
                ($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]6)) {
                $rule.IdentityReference.Value
            }
        })
        $files=@(Get-ChildItem -LiteralPath $folder -Force -File)
        $binaries=@($files | Where-Object {$_.Extension -in '.exe','.dll','.sys' -and
                                         -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)})
        @{path=$folder; status='collected'; owner=$acl.Owner; files=$files.Count;
          binaries=$binaries.Count; broad_write=@($write | Sort-Object -Unique)}
    } catch {@{path=$folder;status='unavailable'}}
})
$tracked=@('System32\ntoskrnl.exe','System32\ntdll.dll','System32\lsasrv.dll','System32\services.exe',
           'System32\netapi32.dll','System32\drivers\mrxsmb.sys',
           'System32\spoolsv.exe','System32\searchindexer.exe','System32\drivers\srv2.sys',
           'System32\drivers\tcpip.sys','System32\OpenSSH\ssh-agent.exe','System32\OpenSSH\sshd.exe',
           'System32\WindowsPowerShell\v1.0\powershell.exe','SysWOW64\ntdll.dll',
           'Microsoft.NET\Framework64\v4.0.30319\System.Data.dll','Microsoft.NET\Framework\v4.0.30319\System.Data.dll')
$fileFacts=@(foreach ($path in $tracked) {
    $full=Join-Path $root $path
    try {
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
        $item=Get-Item -LiteralPath $full
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {continue}
        $signature=Get-AuthenticodeSignature -LiteralPath $full
        @{path=$full; relative_path=$path; name=$item.Name; size=[long]$item.Length; version=$item.VersionInfo.FileVersion;
          vendor=$item.VersionInfo.CompanyName; modified=$item.LastWriteTimeUtc.ToString('o');
          sha256=(Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant();
          signature=[string]$signature.Status}
    } catch {@{path=$full;status='unavailable'}}
})
@{host=$computerName;system_files=@{status='collected';value=@{folders=$folderFacts;files=$fileFacts}}}
