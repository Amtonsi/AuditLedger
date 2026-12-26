param(
    [string]$FileRootsJson = '{"paths":[],"all_local_disks":true}',
    [switch]$DeepLocalInventory,
    [switch]$FileWalkOnly
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$software = New-Object 'System.Collections.Generic.List[object]'
$warnings = New-Object 'System.Collections.Generic.List[string]'
$coverage = [ordered]@{}
$output = @{estimatedBytes=0}
$view = if ([Environment]::Is64BitOperatingSystem) { 'Registry64' } else { 'Registry32' }
$uninstall = @('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
if ([Environment]::Is64BitOperatingSystem) {
    $uninstall += 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
}

function Get-InventoryText([string]$Value, [int]$Limit) {
    $value.Substring(0, [Math]::Min($value.Length, $Limit))
}

function Get-PeArchitecture([string]$Path) {
    try {
        $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try {
            $reader = [IO.BinaryReader]::new($stream)
            if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) { return '' }
            $stream.Position = 60
            $offset = $reader.ReadUInt32()
            if ($offset -lt 64 -or $offset -gt $stream.Length - 26) { return '' }
            $stream.Position = $offset
            if ($reader.ReadUInt32() -ne 0x4550) { return '' }
            $machine = $reader.ReadUInt16()
            $stream.Position = $offset + 24
            $magic = $reader.ReadUInt16()
            $cli = switch ($magic) { 0x10B { 208 } 0x20B { 224 } default { 0 } }
            if (!$cli) { return '' }
            $stream.Position = $offset + 20
            if ($reader.ReadUInt16() -ge ($cli + 8) -and $stream.Length -ge ($offset + 24 + $cli + 8)) {
                $stream.Position = $offset + 24 + $cli
                if ($reader.ReadUInt32()) { return '' }
            }
            switch ($machine) { 0x014C { 'x86' } 0x8664 { 'x64' } 0xAA64 { 'arm64' } default { '' } }
        } finally { $stream.Dispose() }
    } catch { '' }
}

function Read-InventorySource([string]$Name, [scriptblock]$Read) {
    $state = @{records=0; errors=0; limited=$false}
    if ($Name -eq 'registry') { $state.capabilities = @('install_location') }
    try {
        & $Read $state | ForEach-Object {
            $_.source = $Name
            $_.name = Get-InventoryText $_.name 320
            $_.version = Get-InventoryText $_.version 160
            $_.vendor = Get-InventoryText $_.vendor 320
            $_.reference = Get-InventoryText $_.reference 384
            if ($_.scope) { $_.scope = Get-InventoryText $_.scope 192 }
            if ($Name -eq 'appx' -and $_.architecture -in 'X64', 'X86', 'Arm64', 'Neutral') {
                $_.architecture = ([string]$_.architecture).ToLowerInvariant()
            }
            # Учитывать экранирование JSON и оставлять место для метаданных покрытия и обновления.
            $size = 220 + 6 * ($_.name.Length + $_.version.Length + $_.vendor.Length + $_.reference.Length + $_.scope.Length)
            if ($Name -in 'registry', 'user_registry') {
                foreach ($field in 'value', 'install_home', 'install_location') {
                    if ($_.Contains($field)) {
                        $size += 24 + 6 * $_[$field].Length
                    }
                }
            }
            if (($Name -eq 'files' -or $state.records -lt 1500) -and $software.Count -lt 6000 -and ($output.estimatedBytes + $size) -le 5MB) {
                $software.Add($_)
                $state.records++
                $output.estimatedBytes += $size
            } else {
                $state.limited = $true
            }
        }
    } catch { $state.errors++ }
    $state.status = if ($state.limited -or $state.profiles_unloaded -gt 0) { 'partial' }
        elseif ($state.errors -eq 0) { 'complete' }
        elseif ($state.records -gt 0) { 'partial' }
        else { 'unavailable' }
    $coverage[$Name] = $state
}

function Read-Uninstall($Hive, [string]$Prefix, [string]$Scope, $State) {
    function Read-UninstallText($Key, [string]$Name) {
        $raw = $Key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($raw -is [string]) {
            if ($raw.Length -gt 32768) { throw 'Registry string exceeds the inventory limit' }
            $raw.TrimEnd([char]0)
        }
    }
    if ($Scope -eq 'machine' -and !$Prefix) {
        $currentPath = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        try {
            $currentKey = $Hive.OpenSubKey($currentPath, $false)
            if ($null -ne $currentKey) {
                try {
                    $root = Read-UninstallText $currentKey 'SystemRoot'
                    if ($root) {
                        @{name='SystemRoot'; version=''; vendor=''; reference=$currentPath; scope=$Scope;
                          value=(Get-InventoryText $root 384)}
                    }
                } finally { $currentKey.Dispose() }
            }
        } catch { $State.errors++ }
    }
    foreach ($path in $uninstall) {
        try {
            $branch = $Hive.OpenSubKey($Prefix + $path, $false)
            if ($null -eq $branch) { continue }
            try {
                foreach ($key in $branch.GetSubKeyNames()) {
                    try {
                        $item = $branch.OpenSubKey($key, $false)
                        if ($null -eq $item) { continue }
                        try {
                            $name = Read-UninstallText $item 'DisplayName'
                            if ($name) {
                                $record = @{name=$name; version=[string](Read-UninstallText $item 'DisplayVersion');
                                    vendor=[string](Read-UninstallText $item 'Publisher'); reference=$path+'\'+$key; scope=$Scope}
                                $installHome = Read-UninstallText $item 'InstallHome'
                                $location = Read-UninstallText $item 'InstallLocation'
                                if ($null -ne $installHome) { $record.install_home = $installHome }
                                if ($null -ne $location) { $record.install_location = $location }
                                $record
                            }
                        } finally { $item.Dispose() }
                    } catch { $State.errors++ }
                }
            } finally { $branch.Dispose() }
        } catch { $State.errors++ }
    }
}

function Open-ApplicationRegistry([string]$Hive, [string]$View) {
    [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, $View)
}

function Get-NodeProgramFolders {
    $option = [System.Environment+SpecialFolderOption]::DoNotVerify
    [Environment]::GetFolderPath([System.Environment+SpecialFolder]::ProgramFiles, $option)
    [Environment]::GetFolderPath([System.Environment+SpecialFolder]::ProgramFilesX86, $option)
}

function Open-NodeDirectoryCursor([string]$Path, [string]$Pattern) {
    # Check the fixed drive and every component before each non-recursive listing.
    $directory = Get-LocalInventoryItem $Path
    if ($directory -isnot [IO.DirectoryInfo]) { throw 'Unverified application directory' }
    $entries = $directory.EnumerateFileSystemInfos($Pattern, [IO.SearchOption]::TopDirectoryOnly)
    return ,$entries.GetEnumerator()
}

function Test-NodePackageScopeEmpty($NodeHome, $ProgramFiles) {
    if ($NodeHome.status -ne 'complete' -or !$NodeHome.ContainsKey('native') -or
        !$NodeHome.ContainsKey('wow64')) { return $false }
    if ($null -eq $NodeHome.native -and $null -eq $NodeHome.wow64) { return $true }
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    $allowed = @(Get-NodeProgramFolders)
    $roots = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($registration in $NodeHome.native, $NodeHome.wow64) {
        if ($null -eq $registration) { continue }
        if ($registration.hive -cne 'HKEY_LOCAL_MACHINE' -or $registration.key -cne 'SOFTWARE\Node.js') { return $false }
        $registered = $registration.value
        # Preserving Unicode installation metadata must not widen directory enumeration.
        if ($registered -isnot [string] -or $registered.EndsWith('\\') -or
            $registered -cmatch '[^\x20-\x7e]') { return $false }
        $approved = $null
        foreach ($folder in $allowed) {
            if (!$folder -or $folder -cnotmatch '^[A-Za-z]:\\' -or
                $folder -notin @($ProgramFiles.directory, $ProgramFiles.directory_x86)) { continue }
            if ([string]::Equals($registered.TrimEnd('\'), ($folder + '\nodejs'), [StringComparison]::OrdinalIgnoreCase)) {
                $approved = $folder
                break
            }
        }
        if (!$approved) { return $false }
        # The registry chooses among verified locations. It never supplies a path for IO.
        [void]$roots.Add($approved)
    }

    $pending = [Collections.Generic.Stack[object]]::new()
    foreach ($root in $roots) { $pending.Push(@{path=$root; depth=-2}) }
    $visited = 0
    $directories = 0
    while ($pending.Count) {
        $frame = $pending.Pop()
        $directories++
        if ($directories -gt 64 -or $elapsed.ElapsedMilliseconds -gt 1000) { return $false }
        # Only an exhausted, successful listing can establish that either named child is absent.
        $pattern = if ($frame.depth -eq -2) { 'nodejs' } elseif ($frame.depth -eq -1) { 'node_modules' } else { '*' }
        $cursor = Open-NodeDirectoryCursor $frame.path $pattern
        $found = $false
        try {
            while ($cursor.MoveNext()) {
                $visited++
                if ($visited -gt 512 -or $elapsed.ElapsedMilliseconds -gt 1000) { return $false }
                $entry = $cursor.Current
                $name = $entry.Name
                $attributes = $entry.Attributes
                if (!$name -or $name -match '[\\/:*?"<>|\x00-\x1f]|[. ]\z' -or
                    $null -eq $attributes -or ($attributes -band [IO.FileAttributes]::ReparsePoint) -or
                    [string]::Equals($name, 'package.json', [StringComparison]::OrdinalIgnoreCase)) { return $false }
                $isDirectory = $attributes -band [IO.FileAttributes]::Directory
                if ($frame.depth -lt 0) {
                    if ($found -or !$isDirectory -or
                        ![string]::Equals($name, $pattern, [StringComparison]::OrdinalIgnoreCase)) { return $false }
                    $found = $true
                }
                if ($isDirectory -and $frame.depth -lt 3) {
                    $pending.Push(@{path=($frame.path + '\' + $name); depth=($frame.depth + 1)})
                }
            }
        } finally {
            if ($cursor -is [IDisposable]) { $cursor.Dispose() }
        }
    }
    return $elapsed.ElapsedMilliseconds -le 1000
}

function Get-InventoryApplicationMetadata([string]$View, $Budget, [bool]$FileWalkOnly) {
    if ($FileWalkOnly) { return @{} }

    function Get-ApplicationPath($Value) {
        # Windows PowerShell 5.1 serializes an implicit empty pipeline as {}.
        if ($Value -isnot [string] -or $Value.Length -gt 384 -or
            $Value -match '[\x00-\x1f\x7f-\x9f]') { return $null }
        try { $size = [Text.UTF8Encoding]::new($false, $true).GetByteCount($Value) } catch { return $null }
        if ($size -lt 4 -or $size -gt 384) { return $null }
        $Value
    }

    function Read-ApplicationPath($Base, [string]$Path, [string]$Name) {
        $key = $Base.OpenSubKey($Path, $false)
        if ($null -eq $key) { return $null }
        try {
            $raw = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -eq $raw) { return $null }
            $value = Get-ApplicationPath $raw
            if ($null -eq $value) { throw 'Invalid installation path' }
            $value
        } finally { $key.Dispose() }
    }

    function New-ApplicationRoot([string]$Hive, [string]$Key, [string]$Value, [switch]$Node) {
        # Read-ApplicationPath already checked the UTF-8 size of the original value.
        $directory = if ($Node -and $Value.EndsWith('\')) { $Value.Substring(0, $Value.Length - 1) } else { $Value }
        if ($Key.Length -gt 384 -or $Key -match '[^\x20-\x7e]' -or
            $directory -cnotmatch '^[A-Za-z]:\\[\x20-\x7e\p{L}\p{N}]+\z' -or
            $directory.Substring(3) -match '[:/*?"<>|]') { throw 'Invalid application root' }
        foreach ($part in $directory.Substring(3).Split('\')) {
            if (!$part -or $part.EndsWith('.') -or $part.EndsWith(' ')) { throw 'Invalid application root' }
        }
        @{hive=$Hive; key=$Key; value=$Value}
    }

    function Read-NodeHome($Base) {
        $key = 'SOFTWARE\Node.js'
        $path = Read-ApplicationPath $Base $key 'InstallPath'
        if ($null -eq $path) { return $null }
        New-ApplicationRoot 'HKEY_LOCAL_MACHINE' $key $path -Node
    }

    function Get-ApplicationSubkeys($Branch, [int]$Limit) {
        if ($Branch.SubKeyCount -gt $Limit) { throw 'Too many registry entries' }
        $names = @($Branch.GetSubKeyNames())
        if ($names.Count -gt $Limit) { throw 'Too many registry entries' }
        foreach ($name in $names) {
            if (!$name -or $name.Length -gt 255 -or $name -match '[\\/\x00-\x1f\x7f]') {
                throw 'Invalid registry entry'
            }
            $name
        }
    }

    function Read-MozillaDirectory($Base, [string]$Path, [string]$Hive, [switch]$Thunderbird) {
        $branch = $Base.OpenSubKey($Path, $false)
        if ($null -eq $branch) { return $null }
        try {
            $result = $null
            # The native Firefox reader requires end-of-list within 32 calls.
            $limit = if ($Thunderbird) { 32 } else { 31 }
            foreach ($name in Get-ApplicationSubkeys $branch $limit) {
                try { $value = Read-ApplicationPath $branch $name 'Install Directory' }
                catch { if ($Thunderbird) { continue }; throw }
                if ($null -eq $value) { continue }
                if ($Thunderbird) { return $value }
                if ($null -ne $result) { throw 'Ambiguous Firefox directory' }
                $result = New-ApplicationRoot $Hive ($Path + '\' + $name) $value
            }
            $result
        } finally { $branch.Dispose() }
    }

    $facts = @{
        program_files=@{directory=(Get-ApplicationPath $env:ProgramFiles);
                        directory_x86=(Get-ApplicationPath ([Environment]::GetEnvironmentVariable('ProgramFiles(x86)')))}
        java_home=$null; thunderbird_home=$null
        firefox_home=@{status='unavailable'; native=$null; wow64=$null; users=$null}
        nodejs_home=@{status='unavailable'; native=$null; wow64=$null}
        nodejs_packages=@{status='unavailable'}
    }
    $machine = $wow = $users = $null
    try {
        try { $machine = Open-ApplicationRegistry 'LocalMachine' $View } catch {}
        try { $wow = Open-ApplicationRegistry 'LocalMachine' 'Registry32' } catch {}
        try {
            $facts.java_home = Read-ApplicationPath $machine 'SYSTEM\ControlSet001\Control\Session Manager\Environment' 'JAVA_HOME'
        } catch {}
        try {
            $facts.thunderbird_home = Read-MozillaDirectory $machine 'Software\Mozilla\Mozilla Thunderbird' 'HKEY_LOCAL_MACHINE' -Thunderbird
        } catch {}
        try {
            $native = Read-NodeHome $machine
            $redirected = Read-NodeHome $wow
            $facts.nodejs_home = @{status='complete'; native=$native; wow64=$redirected}
            if (Test-NodePackageScopeEmpty $facts.nodejs_home $facts.program_files) {
                $facts.nodejs_packages.status = 'complete'
            }
        } catch {}
        try {
            $firefox = 'Software\Mozilla\Mozilla Firefox'
            $native = Read-MozillaDirectory $machine $firefox 'HKEY_LOCAL_MACHINE'
            $redirected = Read-MozillaDirectory $wow $firefox 'HKEY_LOCAL_MACHINE'
            $users = Open-ApplicationRegistry 'Users' $View
            $roots = @(foreach ($user in Get-ApplicationSubkeys $users 32) {
                $userHome = Read-MozillaDirectory $users ($user + '\' + $firefox) 'HKEY_USERS'
                if ($null -ne $userHome) { $userHome }
            })
            $facts.firefox_home = @{status='complete'; native=$native; wow64=$redirected; users=$roots}
        } catch {}
    } finally {
        foreach ($key in $machine, $wow, $users) { if ($null -ne $key) { $key.Dispose() } }
    }
    $bytes = [Text.Encoding]::UTF8.GetByteCount(($facts | ConvertTo-Json -Depth 6 -Compress))
    if ($Budget.estimatedBytes + $bytes -gt 5MB) { return @{} }
    $Budget.estimatedBytes += $bytes
    $facts
}

function Open-LocalUserHive([string]$Path) {
    if (-not ('AuditLedger.RegistryHive' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace AuditLedger {
    public static class RegistryHive {
        private const int FileNotFound = 2;
        private const int PathNotFound = 3;
        private const int NoMoreItems = 259;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegLoadAppKey(string file, out SafeRegistryHandle handle,
            int access, int options, int reserved);

        public static SafeRegistryHandle OpenReadOnly(string file) {
            const int keyRead = 0x20019;
            const int privateProcess = 0x1;
            SafeRegistryHandle handle;
            int status = RegLoadAppKey(file, out handle, keyRead, privateProcess, 0);
            if (status != 0) {
                if (handle != null) handle.Dispose();
                throw new System.ComponentModel.Win32Exception(status);
            }
            return handle;
        }

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int OROpenHive(string path, out IntPtr hive);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("offreg.dll")]
        private static extern int ORCloseHive(IntPtr hive);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int OROpenKey(IntPtr hive, string path, out IntPtr key);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("offreg.dll")]
        private static extern int ORCloseKey(IntPtr key);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int OREnumKey(IntPtr key, uint index, StringBuilder name, ref uint length,
            IntPtr className, IntPtr classLength, IntPtr lastWrite);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int ORGetValue(IntPtr key, string subkey, string name, out uint type,
            [Out] byte[] data, ref uint size);

        private static void RequireSuccess(int result) {
            if (result != 0) throw new Win32Exception(result);
        }

        private static string ReadText(IntPtr key, string subkey, string name) {
            uint type, size = 0;
            int result = ORGetValue(key, subkey, name, out type, null, ref size);
            if (result == FileNotFound || result == PathNotFound) return "";
            RequireSuccess(result);
            if (type != 1 && type != 2) return "";
            if (size > 65536 || (size % 2) != 0) throw new InvalidDataException("Invalid uninstall string.");
            if (size == 0) return "";
            var data = new byte[size];
            RequireSuccess(ORGetValue(key, subkey, name, out type, data, ref size));
            return Encoding.Unicode.GetString(data, 0, (int)size).TrimEnd('\0');
        }

        public static IEnumerable<string[]> ReadOfflineUninstall(string hivePath, string[] uninstallPaths) {
            IntPtr hive;
            RequireSuccess(OROpenHive(hivePath, out hive));
            try {
                foreach (string path in uninstallPaths) {
                    IntPtr key;
                    int result = OROpenKey(hive, path, out key);
                    if (result == FileNotFound || result == PathNotFound) continue;
                    RequireSuccess(result);
                    try {
                        var name = new StringBuilder(256);
                        for (uint index = 0; ; index++) {
                            uint length = (uint)name.Capacity;
                            result = OREnumKey(key, index, name, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                            if (result == NoMoreItems) break;
                            RequireSuccess(result);
                            string subkey = name.ToString();
                            string displayName = ReadText(key, subkey, "DisplayName");
                            if (displayName.Length == 0) continue;
                            yield return new[] {displayName, ReadText(key, subkey, "DisplayVersion"),
                                ReadText(key, subkey, "Publisher"), path + @"\" + subkey};
                        }
                    } finally { ORCloseKey(key); }
                }
            } finally { ORCloseHive(hive); }
        }
    }
}
'@
    }
    [AuditLedger.RegistryHive]::OpenReadOnly($Path)
}

function Read-LocalUserUninstall([string]$Path, [string]$Scope, $State) {
    try { $handle = Open-LocalUserHive $Path }
    catch {
        $failure = $_.Exception
        while ($failure.InnerException) { $failure = $failure.InnerException }
        if ($failure -isnot [ComponentModel.Win32Exception] -or $failure.NativeErrorCode -notin (1009, 1017)) {
            throw
        }
        foreach ($record in [AuditLedger.RegistryHive]::ReadOfflineUninstall($Path, $uninstall)) {
            @{name=$record[0]; version=$record[1]; vendor=$record[2]; reference=$record[3]; scope=$Scope}
        }
        return
    }
    try {
        $hive = [Microsoft.Win32.RegistryKey]::FromHandle($handle)
        try { Read-Uninstall $hive '' $Scope $State }
        finally { $hive.Dispose() }
    } finally { $handle.Dispose() }
}

function Get-InstallerProperty($Object, [string]$Property, [object[]]$Arguments) {
    $Object.GetType().InvokeMember($Property, [Reflection.BindingFlags]::GetProperty, $null, $Object, $Arguments)
}

function Get-LocalInventoryItem([string]$Path) {
    if ($Path -notmatch '^[a-z]:\\' -or $Path.Substring(2) -match '[:*?]' -or
        $Path -match '(?:^|\\)\.\.?(?:\\|$)') { return }
    $drive = New-Object System.IO.DriveInfo($Path.Substring(0,3))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { return }
    $item = $drive.RootDirectory
    $current = $item.FullName
    foreach ($part in $Path.Substring(3).Split('\', [StringSplitOptions]::RemoveEmptyEntries)) {
        $current = Join-Path -Path $current -ChildPath $part
        $item = Get-Item -LiteralPath $current -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
    }
    $item
}

function Get-InventoryFileEvidence($Item, $SeenProducts) {
    $info = $Item.VersionInfo
    $version = if ($info.ProductVersion) { $info.ProductVersion } else { $info.FileVersion }
    if (!$info.ProductName -or !$version) { return }
    $path = $Item.FullName
    $architecture = Get-PeArchitecture $path
    if ($null -ne $SeenProducts) {
        $role = if ($path -match '\\(WinSxS|Windows\.old|SoftwareDistribution|Package Cache|Windows\\(Installer|Servicing))\\') { 'cache' }
            elseif ($Item.Name -in ('7za.exe', 'msedge.exe')) { $Item.Name } else { '' }
        $identity = $info.ProductName + [char]0 + $version + [char]0 + $info.CompanyName + [char]0 + $architecture + [char]0 + $role
        if (!$SeenProducts.Add($identity)) { return }
    }
    @{name=$info.ProductName; version=$version; vendor=$info.CompanyName; reference=$path; architecture=$architecture}
}

function Get-InventoryDiskStamp([string[]]$Roots, [string]$Build, [string]$Revision) {
    try {
        $machine = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
        try { $volumes = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3') }
        catch { $volumes = @(Get-WmiObject -Class Win32_LogicalDisk -Filter 'DriveType = 3') }
        if (!$machine -or !$Roots.Count) { return }
        $identity = @($machine, $Build, $Revision)
        foreach ($root in $Roots) {
            $volume = @($volumes | Where-Object {$_.DeviceID -ieq $root.Substring(0,2)})
            if ($volume.Count -ne 1 -or !$volume[0].VolumeSerialNumber) { return }
            $identity += ($root + $volume[0].VolumeSerialNumber)
        }
        $hash = [Security.Cryptography.SHA256]::Create()
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes(($identity | ConvertTo-Json -Compress))
            [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
        } finally { $hash.Dispose() }
    } catch { return }
}

function Add-FileReadError($State, $ErrorRecord) {
    $State.errors++
    if ($ErrorRecord.Exception.GetBaseException() -is [UnauthorizedAccessException] -or
        $ErrorRecord.CategoryInfo.Category -eq [Management.Automation.ErrorCategory]::PermissionDenied) {
        $State.access_denied++
    }
}

function Invoke-InventoryFileWalk([string[]]$Roots, $Cursor, [string]$Stamp, $State, $Progress, [int]$Seconds) {
    $frames = [Collections.Generic.List[object]]::new()
    $rootIndex = 0
    if ($Cursor.version -eq 1 -and $Cursor.stamp -ceq $Stamp -and $Cursor.root -ge 0 -and
        $Cursor.root -lt $Roots.Count -and $Cursor.frames.Count -le 128 -and
        $Cursor.frames[0].path -ceq $Roots[$Cursor.root]) {
        foreach ($frame in $Cursor.frames) {
            $frames.Add(@{path=[string]$frame.path; after=[string]$frame.after})
        }
        $rootIndex = [int]$Cursor.root
    }
    $Progress.stamp = $Stamp
    $Progress.resumed = $frames.Count -gt 0
    $Progress.next = $null
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    $ordinal = [StringComparer]::Ordinal
    $extensions = @('.exe','.dll','.sys','.ocx','.cpl','.scr','.com')
    $seenProducts = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    try {
        while ($rootIndex -lt $Roots.Count) {
            if (!$frames.Count) { $frames.Add(@{path=$Roots[$rootIndex]; after=''}) }
            if ($deadline.Elapsed.TotalSeconds -ge $Seconds) { $State.limited = $true; return }
            $frame = $frames[$frames.Count-1]
            if (!$frame.ContainsKey('names')) {
                try {
                    $directory = Get-LocalInventoryItem $frame.path
                    if ($directory -isnot [IO.DirectoryInfo]) { throw 'Directory no longer available' }
                    $items = [Collections.Generic.Dictionary[string,IO.FileSystemInfo]]::new($ordinal)
                    foreach ($item in $directory.EnumerateFileSystemInfos()) {
                        if ($deadline.Elapsed.TotalSeconds -ge $Seconds) { $State.limited = $true; return }
                        if ($ordinal.Compare($item.Name, $frame.after) -gt 0) { $items.Add($item.Name, $item) }
                    }
                    [string[]]$names = @($items.Keys)
                    [Array]::Sort($names, $ordinal)
                    $frame.names = $names
                    $frame.items = $items
                    $frame.index = 0
                } catch {
                    Add-FileReadError $State $_
                    $frame.names = @()
                    $frame.index = 0
                }
            }
            if ($frame.index -ge $frame.names.Count) {
                $State.directories_seen++
                $frames.RemoveAt($frames.Count-1)
                if (!$frames.Count) { $rootIndex++ }
                continue
            }
            $name = $frame.names[$frame.index]
            $item = $frame.items[$name]
            try {
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { $State.reparse_skipped++ }
                elseif ($item -is [IO.DirectoryInfo]) {
                    if ($frames.Count -ge 128 -or $item.FullName.Length -gt 384) { $State.errors++ }
                    else { $frames.Add(@{path=$item.FullName; after=''}) }
                } else {
                    if ($item.Extension -in $extensions) {
                        Get-InventoryFileEvidence $item $seenProducts
                        if ($State.limited) { return }
                        $State.binaries_seen++
                    }
                    $State.files_seen++
                }
            } catch { Add-FileReadError $State $_ }
            $frame.after = $name
            $frame.index++
        }
    } finally {
        if ($State.limited -and $frames.Count) {
            $Progress.next = @{version=1; stamp=$Stamp; root=$rootIndex; frames=@($frames | ForEach-Object {
                @{path=$_.path; after=$_.after}
            })}
        }
    }
}

$osSource = 'cim'
$current = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
} catch {
    $osSource = 'wmi'
    try { $os = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop } catch { $osSource = 'registry' }
}
if ($osSource -eq 'registry') {
    if (!$current) { throw 'Windows operating-system facts are unavailable.' }
    $options = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions'
    $version = if ($null -ne $current.CurrentMajorVersionNumber) {
        "$($current.CurrentMajorVersionNumber).$($current.CurrentMinorVersionNumber).$($current.CurrentBuildNumber)"
    } else { [string]$current.CurrentVersion }
    $type = switch ($options.ProductType) { 'WinNT' { 1 } 'LanmanNT' { 2 } 'ServerNT' { 3 } default { 0 } }
    $os = [pscustomobject]@{CSName=$env:COMPUTERNAME; Caption=$current.ProductName;
        Version=$version; BuildNumber=$current.CurrentBuildNumber; ProductType=$type; ServicePackMajorVersion=$null;
        OSArchitecture=$(if ([Environment]::Is64BitOperatingSystem) {'64-bit'} else {'32-bit'})}
}

$applicationMetadata = Get-InventoryApplicationMetadata $view $output $FileWalkOnly
if (!$FileWalkOnly) {
    Read-InventorySource 'registry' {
        param($state)
        $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        try { Read-Uninstall $machine '' 'machine' $state } finally { $machine.Dispose() }
    }

    Read-InventorySource 'user_registry' {
        param($state)
        $users = [Microsoft.Win32.RegistryKey]::OpenBaseKey('Users', $view)
        $state.profiles = 0
        $state.profiles_unloaded = 0
        $state.profiles_offline_read = 0
        try {
            $loaded = $users.GetSubKeyNames()
            try { $profiles = Get-CimInstance Win32_UserProfile }
            catch { $profiles = Get-WmiObject Win32_UserProfile }
            foreach ($profile in $profiles | Where-Object { -not $_.Special }) {
                $state.profiles++
                if ($profile.SID -notin $loaded) {
                    if (!$DeepLocalInventory) { $state.profiles_unloaded++; continue }
                    try {
                        # Разрешать локальный файл без точек повторной обработки перед открытием куста только для чтения, доступного лишь этому процессу.
                        $file = Get-LocalInventoryItem (Join-Path $profile.LocalPath 'NTUSER.DAT')
                        if ($file -isnot [IO.FileInfo]) { $state.profiles_unloaded++; continue }
                        $errorsBefore = $state.errors
                        Read-LocalUserUninstall $file.FullName $profile.SID $state
                        if ($state.errors -eq $errorsBefore) { $state.profiles_offline_read++ }
                        else { $state.profiles_unloaded++ }
                    } catch {
                        $state.profiles_unloaded++
                        $state.errors++
                    }
                    continue
                }
                Read-Uninstall $users ($profile.SID + '\') $profile.SID $state
            }
        } finally { $users.Dispose() }
    }

    Read-InventorySource 'msi' {
        param($state)
        $installer = New-Object -ComObject WindowsInstaller.Installer
        try {
            $products = @(Get-InstallerProperty $installer 'ProductsEx' @('', 'S-1-1-0', 7))
        } catch {
            # ProductsEx может вернуть общий E_FAIL при отсутствии доступа к другим профилям.
            $state.errors++
            $warnings.Add('msi_ex_unavailable')
            $state.failed_operation = 'ProductsEx'
            $state.hresult = $_.Exception.GetBaseException().HResult
            $products = @(Get-InstallerProperty $installer 'ProductsEx' @('', '', 7))
            $state.scope = 'machine/current-user'
            $state.fallback = 'Installer.ProductsEx'
        }
        foreach ($product in $products) {
            try {
                if ((Get-InstallerProperty $product 'InstallProperty' @('State')) -ne '5') { continue }
                @{name=(Get-InstallerProperty $product 'InstallProperty' @('InstalledProductName'));
                  version=(Get-InstallerProperty $product 'InstallProperty' @('VersionString'));
                  vendor=(Get-InstallerProperty $product 'InstallProperty' @('Publisher'));
                  reference=(Get-InstallerProperty $product 'ProductCode' @()); scope=''}
            } catch { $state.errors++ }
        }
    }

    function Read-AppxPackageManager($State, [switch]$CurrentUser) {
        $manager = [Windows.Management.Deployment.PackageManager,Windows.Management.Deployment,ContentType=WindowsRuntime]::new()
        $types = [Windows.Management.Deployment.PackageTypes,Windows.Management.Deployment,ContentType=WindowsRuntime]
        $selected = $types::Main -bor $types::Framework -bor $types::Optional
        $packages = if ($CurrentUser) { $manager.FindPackagesForUserWithPackageTypes('', $selected) }
                    else { $manager.FindPackagesWithPackageTypes($selected) }
        foreach ($package in $packages) {
            try {
                $id = $package.Id
                $version = $id.Version
                $row = @{name=$id.Name; version=('{0}.{1}.{2}.{3}' -f $version.Major, $version.Minor, $version.Build, $version.Revision);
                         vendor=$id.Publisher; architecture=[string]$id.Architecture; reference=$id.FullName;
                         framework=[bool]$package.IsFramework}
                if ($CurrentUser) {
                    $row.scope = 'current-user'
                } else {
                    # Размещение на диске не подтверждает регистрацию пакета у пользователя.
                    $installed = @($manager.FindUsers($id.FullName) | Where-Object InstallState -eq Installed).Count
                    if (!$installed) { continue }
                    $row.registrations = $installed
                }
                $row
            } catch { $State.errors++ }
        }
    }

    Read-InventorySource 'appx' {
        param($state)
        try {
            # Буферизовать вывод команды, чтобы неудачный запрос не дублировал восстановленные записи.
            $packages = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main,Framework,Optional -ErrorAction Stop)
        } catch {
            try { Read-AppxPackageManager $state } catch { $state.errors++ }
            if (!$state.errors -or $state.records -or $state.limited) { return }
            # Список текущего пользователя не даёт числа регистраций по всем профилям.
            $state.scope = 'current-user'
            try {
                $packages = @(Get-AppxPackage -PackageTypeFilter Main,Framework,Optional -ErrorAction Stop)
            } catch {
                Read-AppxPackageManager $state -CurrentUser
                return
            }
        }
        $packages | ForEach-Object {
            $row = @{name=$_.Name; version=[string]$_.Version; vendor=$_.Publisher; architecture=[string]$_.Architecture;
                     reference=$_.PackageFullName; framework=[bool]$_.IsFramework}
            if ($state.scope -eq 'current-user') {
                $row.scope = 'current-user'
                $row
            } else {
                $installed = @($_.PackageUserInformation | Where-Object { $_.InstallState -eq 'Installed' }).Count
                if ($installed) {
                    $row.registrations = $installed
                    $row
                }
            }
        }
    }

    Read-InventorySource 'services' {
        param($state)
        function Initialize-ServiceVersionResource {
            if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw 'Version API unavailable' }
            if ('AuditLedger.ServiceVersionResource' -as [type]) { return }
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace AuditLedger {
    public static class ServiceVersionResource {
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("version.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        private static extern uint GetFileVersionInfoSizeW(string path, out uint handle);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("version.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        private static extern bool GetFileVersionInfoW(string path, uint handle, uint length, IntPtr data);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("version.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        private static extern bool VerQueryValueW(IntPtr data, string query, out IntPtr value, out uint length);

        private static bool Inside(IntPtr data, uint size, IntPtr field, uint bytes) {
            long offset = field.ToInt64() - data.ToInt64();
            return offset >= 0 && bytes <= size && offset <= size - bytes;
        }

        public static string[] Read(string path) {
            uint handle;
            uint size = GetFileVersionInfoSizeW(path, out handle);
            if (size == 0) {
                int error = Marshal.GetLastWin32Error();
                if (error == 5 || error == 32) throw new Win32Exception(error);
                return null;
            }
            if (size > 1048576) throw new InvalidOperationException();
            IntPtr data = Marshal.AllocHGlobal((int)size);
            try {
                if (!GetFileVersionInfoW(path, 0, size, data)) throw new Win32Exception();
                IntPtr languages;
                uint bytes;
                if (!VerQueryValueW(data, @"\VarFileInfo\Translation", out languages, out bytes)) return null;
                if (bytes > 256 || bytes % 4 != 0 || !Inside(data, size, languages, bytes))
                    throw new InvalidOperationException();
                string[] names = {"ProductName", "FileVersion", "ProductVersion", "CompanyName"};
                string[] result = new string[names.Length];
                for (int i = 0; i < bytes; i += 4) {
                    string table = @"\StringFileInfo\" + ((ushort)Marshal.ReadInt16(languages, i)).ToString("x4")
                        + ((ushort)Marshal.ReadInt16(languages, i + 2)).ToString("x4") + @"\";
                    for (int n = 0; n < names.Length; n++) {
                        IntPtr field;
                        uint chars;
                        if (!String.IsNullOrEmpty(result[n]) ||
                            !VerQueryValueW(data, table + names[n], out field, out chars)) continue;
                        if (chars > 32768 || !Inside(data, size, field, chars * 2))
                            throw new InvalidOperationException();
                        result[n] = Marshal.PtrToStringUni(field, (int)chars).TrimEnd('\0').Trim();
                    }
                }
                return result;
            } finally { Marshal.FreeHGlobal(data); }
        }
    }
}
'@
        }
        $readerTried = $false
        $readerReady = $false
        foreach ($service in Get-CimInstance Win32_Service) {
            $record = @{name=$service.DisplayName; version=''; vendor=''; reference=$service.Name; scope=$service.State}
            if ([string]$service.PathName -match '^\s*(?:"([^"]+\.exe)"|([^"]+?\.exe)(?:\s|$))') {
                $path = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
                # Normalize separators before applying all local-drive and reparse-point checks.
                $binary = [Environment]::ExpandEnvironmentVariables($path).Replace('/', '\')
                if ($binary -notmatch '\\svchost\.exe$') {
                    try {
                        $item = Get-LocalInventoryItem $binary
                        if ($item -is [IO.FileInfo]) {
                            $info = $item.VersionInfo
                            $version = ([string]$info.FileVersion).Trim()
                            $product = ([string]$info.ProductName).Trim()
                            $productVersion = ([string]$info.ProductVersion).Trim()
                            $vendor = ([string]$info.CompanyName).Trim()
                            # .NET Framework can discard a translated table when FileVersion is absent.
                            if (!$version -and (!$product -or !$productVersion)) {
                                if (!$readerTried) {
                                    $readerTried = $true
                                    try { Initialize-ServiceVersionResource; $readerReady = $true }
                                    catch { $state.errors++ }
                                }
                                if ($readerReady) {
                                    try {
                                        $fields = [AuditLedger.ServiceVersionResource]::Read($item.FullName)
                                        if ($fields) {
                                            if (!$product) { $product = $fields[0] }
                                            if ($fields[1]) { $version = $fields[1] }
                                            if (!$productVersion) { $productVersion = $fields[2] }
                                            if (!$vendor) { $vendor = $fields[3] }
                                        }
                                    } catch { $state.errors++ }
                                }
                            }
                            # Keep ordinary short versions. A localized suffix can be
                            # replaced only by numeric parts from the same file.
                            $prefix = $null
                            if ($version -cmatch '^([0-9]+\.[0-9]+)[ \t]+[A-Za-z]+[ \t]+[0-9]+$') {
                                $prefix = $Matches[1] + '.'
                            }
                            if ($version.Contains('(') -or $prefix) {
                                $parts = @($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
                                $valid = $true
                                foreach ($part in $parts) {
                                    if ($part -isnot [int] -or $part -lt 0 -or $part -gt 65535) { $valid = $false; break }
                                }
                                if ($valid) {
                                    $fixedVersion = $parts -join '.'
                                    if ($fixedVersion -ne '0.0.0.0' -and
                                        (!$prefix -or $fixedVersion.StartsWith($prefix, [StringComparison]::Ordinal))) {
                                        $version = $fixedVersion
                                    }
                                }
                            }
                            if (!$version) { $version = $productVersion }
                            if ($product -and $version) {
                                $record.version = $version
                                $record.vendor = $vendor
                            }
                        }
                    } catch {
                        # Сохранять регистрацию службы, даже если её двоичный файл нельзя прочитать.
                        $state.errors++
                    }
                }
            }
            $record
        }
    }
}

$filePolicy = ConvertFrom-Json -InputObject $FileRootsJson
$wholeDisk = $filePolicy.all_local_disks -eq $true
$fileWalkProgress = @{}
[string[]]$roots = @(if ($wholeDisk) {
    @([IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq [IO.DriveType]::Fixed } |
        ForEach-Object { $_.RootDirectory.FullName } | Sort-Object)
} else { @($filePolicy.paths) })
if ($roots.Count -or $wholeDisk) {
    Read-InventorySource 'files' {
        param($state)
        $deadline = [Diagnostics.Stopwatch]::StartNew()
        $pending = New-Object 'System.Collections.Generic.Stack[System.IO.DirectoryInfo]'
        $visited = 0
        $state.files_seen=0; $state.directories_seen=0; $state.binaries_seen=0; $state.reparse_skipped=0
        $state.access_denied=0
        $extensions = @('.exe','.dll','.sys','.ocx','.cpl','.scr','.com')
        # Сканирование файлов локальным агентом оставляет время для сбора остальных разделов и отправки до истечения срока запроса.
        $timeLimit = if ($wholeDisk -and $DeepLocalInventory) {110 * 60} elseif ($wholeDisk) {420} else {20}
        if ($wholeDisk -and $null -ne $filePolicy.file_walk) {
            $stamp = Get-InventoryDiskStamp $roots $os.BuildNumber $current.UBR
            if ($stamp) {
                $passSeconds = if ($DeepLocalInventory) {45} else {$timeLimit}
                Invoke-InventoryFileWalk $roots $filePolicy.file_walk $stamp $state $fileWalkProgress $passSeconds
                return
            }
        }
        $seenProducts = if ($wholeDisk) { ,([System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)) }
        foreach ($root in $roots) {
            try {
                $directory = Get-LocalInventoryItem $root
                if ($directory -isnot [IO.DirectoryInfo]) { $state.errors++; continue }
                $pending.Push($directory)
            } catch { Add-FileReadError $state $_ }
        }
        if (!$roots.Count -and $wholeDisk) { $state.errors++ }
        while ($pending.Count) {
            $directory = $pending.Pop()
            $state.directories_seen++
            try {
                foreach ($item in $directory.EnumerateFileSystemInfos()) {
                    $visited++
                    if ($deadline.Elapsed.TotalSeconds -ge $timeLimit -or
                        (!$wholeDisk -and ($visited -gt 50000 -or $state.records -ge 1200))) {
                        $state.limited = $true
                        return
                    }
                    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { $state.reparse_skipped++; continue }
                    if ($item -is [IO.DirectoryInfo]) {
                        $pending.Push($item)
                    } else {
                        $state.files_seen++
                        if ($item.Extension -notin $extensions) { continue }
                        $state.binaries_seen++
                        try {
                            Get-InventoryFileEvidence $item $seenProducts
                        } catch {
                            Add-FileReadError $state $_
                        }
                    }
                }
            } catch { Add-FileReadError $state $_ }
        }
    }
    $coverage.files.roots = $roots
    $coverage.files.all_local_disks = $wholeDisk
} else {
    $coverage.files = @{status='not_configured'; records=0}
}

$updates = @()
if (!$FileWalkOnly) {
    try {
        $updates = @(Get-HotFix | Where-Object { $_.HotFixID } | ForEach-Object { [string]$_.HotFixID })
    } catch { $warnings.Add('updates_unavailable') }
}

@{platform='windows'; host=[string]$os.CSName; os=[string]$os.Caption; release=[string]$os.Version;
  build=[string]$os.BuildNumber; architecture=[string]$os.OSArchitecture; os_source=$osSource;
  role=$(if ($os.ProductType -eq 1) { 'workstation' } elseif ($os.ProductType -in 2,3) { 'server' } else { 'unknown' });
  product_type=$os.ProductType; service_pack=$os.ServicePackMajorVersion; installation_type=$current.InstallationType;
  revision=$current.UBR; display_version=$current.DisplayVersion;
  manager='registry'; software=$software.ToArray(); software_coverage=$coverage;
  file_walk_progress=$fileWalkProgress;
  updates=$updates; warnings=$warnings.ToArray()} + $applicationMetadata
