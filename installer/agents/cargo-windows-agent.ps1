[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$CargoArguments
)
$ErrorActionPreference = 'Stop'
$repository = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$workspace = if ($env:AUDITLEDGER_TOOLCHAIN_ROOT) {
    (Resolve-Path -LiteralPath $env:AUDITLEDGER_TOOLCHAIN_ROOT -ErrorAction Stop).Path
} else {
    Split-Path -Parent $repository
}
$toolchain = Join-Path $workspace 'toolchains\rustup-win7\toolchains\1.77.2-x86_64-pc-windows-gnu'
$targetBin = Join-Path $toolchain 'lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained'
$winlibs = Join-Path $workspace 'toolchains\winlibs-16.2.0\mingw64\bin'
$env:RUSTC = Join-Path $toolchain 'bin\rustc.exe'
$env:CARGO_HOME = Join-Path $workspace '.cargo-home'
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = Join-Path $targetBin 'x86_64-w64-mingw32-gcc.exe'
$env:CC_x86_64_pc_windows_gnu = Join-Path $winlibs 'gcc.exe'
$env:CXX_x86_64_pc_windows_gnu = Join-Path $winlibs 'g++.exe'
$env:AR_x86_64_pc_windows_gnu = Join-Path $winlibs 'ar.exe'
. (Join-Path $repository 'installer\build-paths.ps1')
Set-AuditLedgerBuildPaths -Repository $repository -ToolchainRoot $workspace -SlimWindowsErrors
$env:Path = @($winlibs, (Join-Path $toolchain 'bin'), $targetBin, $env:Path) -join ';'
& (Join-Path $toolchain 'bin\cargo.exe') @CargoArguments
exit $LASTEXITCODE
