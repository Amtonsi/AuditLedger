param([string]$FileRootsJson = '{"paths":[],"all_local_disks":true}')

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
    try {
        & $Read $state | ForEach-Object {
            $_.source = $Name
            $_.name = Get-InventoryText $_.name 320
            $_.version = Get-InventoryText $_.version 160
            $_.vendor = Get-InventoryText $_.vendor 320
            $_.reference = Get-InventoryText $_.reference 384
            if ($_.scope) { $_.scope = Get-InventoryText $_.scope 192 }
            # Allow for JSON escaping and leave space for coverage and update metadata.
            $size = 220 + 6 * ($_.name.Length + $_.version.Length + $_.vendor.Length + $_.reference.Length + $_.scope.Length)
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
                            $name = [string]$item.GetValue('DisplayName')
                            if ($name) {
                                @{name=$name; version=[string]$item.GetValue('DisplayVersion');
                                  vendor=[string]$item.GetValue('Publisher'); reference=$path+'\'+$key; scope=$Scope}
                            }
                        } finally { $item.Dispose() }
                    } catch { $State.errors++ }
                }
            } finally { $branch.Dispose() }
        } catch { $State.errors++ }
    }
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
                    $State.errors++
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
            } catch { $State.errors++ }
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
    try {
        $loaded = $users.GetSubKeyNames()
        foreach ($profile in Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special }) {
            $state.profiles++
            if ($profile.SID -notin $loaded) {
                $state.profiles_unloaded++
                continue
            }
            Read-Uninstall $users ($profile.SID + '\') $profile.SID $state
        }
    } finally { $users.Dispose() }
}

Read-InventorySource 'msi' {
    param($state)
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $products = Get-InstallerProperty $installer 'ProductsEx' @('', 'S-1-1-0', 7)
    foreach ($product in $products) {
        try {
            if ((Get-InstallerProperty $product 'InstallProperty' @('State')) -ne '5') { continue }
            @{name=(Get-InstallerProperty $product 'InstallProperty' @('InstalledProductName'));
              version=(Get-InstallerProperty $product 'InstallProperty' @('VersionString'));
              vendor=(Get-InstallerProperty $product 'InstallProperty' @('Publisher'));
              reference=(Get-InstallerProperty $product 'ProductCode' @())}
        } catch { $state.errors++ }
    }
}

function Read-AppxPackageManager($State) {
    $manager = [Windows.Management.Deployment.PackageManager,Windows.Management.Deployment,ContentType=WindowsRuntime]::new()
    $types = [Windows.Management.Deployment.PackageTypes,Windows.Management.Deployment,ContentType=WindowsRuntime]
    $selected = $types::Main -bor $types::Framework -bor $types::Optional
    foreach ($package in $manager.FindPackagesWithPackageTypes($selected)) {
        try {
            $id = $package.Id
            # A package staged on disk may have no installed user registrations.
            $installed = @($manager.FindUsers($id.FullName) | Where-Object InstallState -eq Installed).Count
            if (!$installed) { continue }
            $version = $id.Version
            @{name=$id.Name; version=('{0}.{1}.{2}.{3}' -f $version.Major, $version.Minor, $version.Build, $version.Revision);
              vendor=$id.Publisher; architecture=[string]$id.Architecture; reference=$id.FullName;
              framework=[bool]$package.IsFramework; registrations=$installed}
        } catch { $State.errors++ }
    }
}

Read-InventorySource 'appx' {
    param($state)
    try {
        # Buffer the command output so a failed query cannot duplicate recovered records.
        $packages = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main,Framework,Optional -ErrorAction Stop)
    } catch {
        Read-AppxPackageManager $state
        return
    }
    $packages | ForEach-Object {
        $installed = @($_.PackageUserInformation | Where-Object { $_.InstallState -eq 'Installed' }).Count
        if ($installed) {
            @{name=$_.Name; version=[string]$_.Version; vendor=$_.Publisher; architecture=[string]$_.Architecture;
              reference=$_.PackageFullName; framework=[bool]$_.IsFramework; registrations=$installed}
        }
    }
}

Read-InventorySource 'services' {
    param($state)
    foreach ($service in Get-CimInstance Win32_Service) {
        $record = @{name=$service.DisplayName; version=''; vendor=''; reference=$service.Name; scope=$service.State}
        if ([string]$service.PathName -match '^\s*"?([^"]+?\.exe)(?:"|\s|$)') {
            $binary = [Environment]::ExpandEnvironmentVariables($Matches[1])
            if ($binary -notmatch '\\svchost\.exe$') {
                try {
                    $item = Get-LocalInventoryItem $binary
                    if ($item -is [IO.FileInfo]) {
                        $record.version = [string]$item.VersionInfo.ProductVersion
                        if (-not $record.version) { $record.version = [string]$item.VersionInfo.FileVersion }
                        $record.vendor = [string]$item.VersionInfo.CompanyName
                    }
                } catch {
                    # Keep the service registration even when its binary cannot be read.
                    $state.errors++
                }
            }
        }
        $record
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
        $extensions = @('.exe','.dll','.sys','.ocx','.cpl','.scr','.com')
        $timeLimit = if ($wholeDisk) {420} else {20}
        if ($wholeDisk -and $null -ne $filePolicy.file_walk) {
            $stamp = Get-InventoryDiskStamp $roots $os.BuildNumber $current.UBR
            if ($stamp) {
                Invoke-InventoryFileWalk $roots $filePolicy.file_walk $stamp $state $fileWalkProgress $timeLimit
                return
            }
        }
        $seenProducts = if ($wholeDisk) { ,([System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)) }
        foreach ($root in $roots) {
            try {
                $directory = Get-LocalInventoryItem $root
                if ($directory -isnot [IO.DirectoryInfo]) { $state.errors++; continue }
                $pending.Push($directory)
            } catch { $state.errors++ }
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
                            $state.errors++
                        }
                    }
                }
            } catch { $state.errors++ }
        }
    }
    $coverage.files.roots = $roots
    $coverage.files.all_local_disks = $wholeDisk
} else {
    $coverage.files = @{status='not_configured'; records=0}
}

$updates = @()
try {
    $updates = @(Get-HotFix | Where-Object { $_.HotFixID } | ForEach-Object { [string]$_.HotFixID })
} catch { $warnings.Add('updates_unavailable') }

@{platform='windows'; host=[string]$os.CSName; os=[string]$os.Caption; release=[string]$os.Version;
  build=[string]$os.BuildNumber; architecture=[string]$os.OSArchitecture; os_source=$osSource;
  role=$(if ($os.ProductType -eq 1) { 'workstation' } elseif ($os.ProductType -in 2,3) { 'server' } else { 'unknown' });
  product_type=$os.ProductType; service_pack=$os.ServicePackMajorVersion; installation_type=$current.InstallationType;
  revision=$current.UBR; display_version=$current.DisplayVersion;
  manager='registry'; software=$software.ToArray(); software_coverage=$coverage;
  file_walk_progress=$fileWalkProgress;
  updates=$updates; warnings=$warnings.ToArray()}
