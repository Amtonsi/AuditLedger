# Common build environment for the Rust target and its MinGW dependencies.
# Use the unit separator understood by Cargo so a path can contain spaces.
function Set-AuditLedgerBuildPaths {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Repository,
        [string]$ToolchainRoot,
        [switch]$SlimWindowsErrors
    )
    $separator = [char]31
    $rust = @()
    if ($env:CARGO_ENCODED_RUSTFLAGS) {
        $rust = @($env:CARGO_ENCODED_RUSTFLAGS.Split($separator))
    } elseif ($env:RUSTFLAGS) {
        $rust = @($env:RUSTFLAGS.Trim() -split '\s+' | Where-Object { $_ })
    }
    if ($SlimWindowsErrors) {
        $rust += @('--cfg', 'windows_slim_errors')
    }

    $roots = [ordered]@{}
    foreach ($entry in @(
        @{Location=$env:USERPROFILE; Token='profile'}
        @{Location=$ToolchainRoot; Token='tools'}
        @{Location=$Repository; Token='source'}
        @{Location=$env:CARGO_HOME; Token='cargo'}
        @{Location=$env:RUSTUP_HOME; Token='rustup'}
        @{Location=$env:CARGO_TARGET_DIR; Token='target'}
        @{Location=$env:TEMP; Token='temp'}
        @{Location=$env:TMP; Token='temp'}
        @{Location=$env:TMPDIR; Token='temp'}
    )) {
        if (!$entry.Location) { continue }
        $location = [IO.Path]::GetFullPath($entry.Location)
        if ($location -eq [IO.Path]::GetPathRoot($location)) { continue }
        $roots[$location.TrimEnd('\','/')] = '/_/' + $entry.Token
    }

    # The last matching prefix wins. Map a nested source/cache before it
    # can leave the rest of a developer's directories in an artifact.
    $native = @()
    foreach ($root in @($roots.Keys | Sort-Object Length)) {
        foreach ($prefix in @($root,$root.Replace('\','/')) | Select-Object -Unique) {
            $mapping = $prefix + '=' + $roots[$root]
            $rust += '--remap-path-prefix=' + $mapping
            $native += '-ffile-prefix-map=' + $mapping
        }
    }
    $env:CARGO_ENCODED_RUSTFLAGS = $rust -join $separator
    # cc-rs can parse shell-quoted flags. Only enable it when required,
    # or when a caller has already selected this mode.
    $quoted = $env:CC_SHELL_ESCAPED_FLAGS -and $env:CC_SHELL_ESCAPED_FLAGS -cnotin '0','false','no'
    if ($quoted -or ($native -match '\s')) {
        function ConvertTo-AuditLedgerShellArgument([string]$Value) {
            return "'" + $Value.Replace("'", "'\''") + "'"
        }
        if (!$quoted) {
            # This switch changes how cc-rs reads *all* its flag variables.
            # Keep their original ASCII-whitespace argument boundaries.
            $variables = [Environment]::GetEnvironmentVariables('Process')
            foreach ($name in $variables.Keys) {
                if ($name -notmatch '^(?:(?:HOST|TARGET)_)?(?:C|CXX|CPP|AR|RANLIB)FLAGS(?:_.+)?$') { continue }
                $parts = @($variables[$name] -split '[ \t\r\n\f]+' | Where-Object { $_ } |
                    ForEach-Object { ConvertTo-AuditLedgerShellArgument $_ })
                [Environment]::SetEnvironmentVariable($name, ($parts -join ' '), 'Process')
            }
        }
        $env:CC_SHELL_ESCAPED_FLAGS = '1'
        $native = @($native | ForEach-Object { ConvertTo-AuditLedgerShellArgument $_ })
    }
    $options = $native -join ' '
    $env:CFLAGS_x86_64_pc_windows_gnu = (@($env:CFLAGS_x86_64_pc_windows_gnu,$options) -join ' ').Trim()
    $env:CXXFLAGS_x86_64_pc_windows_gnu = (@($env:CXXFLAGS_x86_64_pc_windows_gnu,$options) -join ' ').Trim()
}
