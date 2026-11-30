param([string]$Ignored)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$request = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__AUDIT_REQUEST__')) | ConvertFrom-Json
$currentVersion = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$registryFields = @{
    $currentVersion = @('CurrentBuild','CurrentBuildNumber','UBR','InstallationType','ProductName','EditionID','DisplayVersion','ReleaseId')
    'SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' = @('Release','Version')
    'SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Client' = @('Release','Version')
}
$nativeView = if ([Environment]::Is64BitOperatingSystem) { '64_bit' } else { '32_bit' }
$architecture = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
$architecture = switch ($architecture) {
    'AMD64' { 'x64' }
    'ARM64' { 'arm64' }
    'x86' { 'x86' }
    default { 'unknown' }
}

function Read-RegistryFact($Target) {
    if ($Target.view -notin @('32_bit','64_bit') -or ($Target.view -eq '64_bit' -and $nativeView -eq '32_bit') -or
        -not $registryFields.ContainsKey([string]$Target.key) -or $Target.name -notin $registryFields[[string]$Target.key]) {
        return @{status='unavailable'}
    }
    $view = if ($Target.view -eq '32_bit') { [Microsoft.Win32.RegistryView]::Registry32 } else { [Microsoft.Win32.RegistryView]::Registry64 }
    try {
        $hive = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
        try {
            $entry = $hive.OpenSubKey([string]$Target.key, $false)
            if ($null -eq $entry) { return @{status='absent'} }
            try {
                if ($Target.name -notin $entry.GetValueNames()) { return @{status='absent'} }
                $kind = $entry.GetValueKind([string]$Target.name)
                $value = $entry.GetValue([string]$Target.name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord -and $null -ne $value -and $value -ge 0) {
                    return @{status='complete';type='reg_dword';value=[string]$value}
                }
                if ($kind -eq [Microsoft.Win32.RegistryValueKind]::String -and $value -and $value.Length -le 300) {
                    return @{status='complete';type='reg_sz';value=$value}
                }
            } finally { $entry.Dispose() }
        } finally { $hive.Dispose() }
    } catch { return @{status='unavailable'} }
    return @{status='unavailable'}
}

function Read-SystemFileVersion($Target) {
    if ($Target.view -ne $nativeView -or ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess)) {
        return @{status='unavailable'}
    }
    $root = [IO.Path]::GetFullPath($env:SystemRoot).TrimEnd('\')
    $path = [string]$Target.path
    if (-not $path.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase) -or $path.Length -gt 240) {
        return @{status='unavailable'}
    }
    $relative = $path.Substring($root.Length + 1)
    if ($relative -notmatch '^(?:System32|SysWOW64|Microsoft\.NET)\\(?:[A-Za-z0-9_. -]+\\)*[A-Za-z0-9_. -]+\.(?:exe|dll|sys)$' -or
        ($relative.Split('\') | Where-Object { $_ -in '.','..' -or $_ -match '(?:[. ]$|^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$))' })) {
        return @{status='unavailable'}
    }
    try {
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($root))
        if ($drive.DriveType -ne [IO.DriveType]::Fixed) { return @{status='unavailable'} }
        $cursor = $drive.RootDirectory.FullName
        foreach ($part in $path.Substring($cursor.Length).Split('\')) {
            $cursor = [IO.Path]::Combine($cursor, $part)
            if ([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) {
                return @{status='unavailable'}
            }
        }
        $file = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
        if ($file.FileVersion) {
            return @{status='complete';value=('{0}.{1}.{2}.{3}' -f $file.FileMajorPart,$file.FileMinorPart,$file.FileBuildPart,$file.FilePrivatePart)}
        }
    } catch [IO.FileNotFoundException] { return @{status='absent'} }
      catch [IO.DirectoryNotFoundException] { return @{status='absent'} }
      catch { return @{status='unavailable'} }
    return @{status='unavailable'}
}

$os = Get-CimInstance -ClassName Win32_OperatingSystem -Property CSName,Version
$revision = Read-RegistryFact @{key=$currentVersion;name='UBR';view=$nativeView}
$identity = @{host=([string]$os.CSName).Split('.')[0].ToLowerInvariant();version=[string]$os.Version;arch=$architecture;ubr=$null}
if ($revision.status -eq 'complete' -and $revision.type -eq 'reg_dword') { $identity.ubr = [long]$revision.value }
$expected = $request.identity
if ($identity.host -ne $expected.host -or $identity.version -ne $expected.version -or
    $identity.arch -ne $expected.arch -or $identity.ubr -ne $expected.ubr) {
    return @{identity=$identity;facts=@()}
}
if (@($request.targets).Count -gt 32) { throw 'Unexpected number of Windows facts' }
$facts = @(foreach ($target in $request.targets) {
    $fact = switch ($target.kind) {
        'file' { Read-SystemFileVersion $target }
        'registry' { Read-RegistryFact $target }
        default { @{status='unavailable'} }
    }
    $fact.id = $target.id
    $fact
})
@{identity=$identity;facts=$facts}
