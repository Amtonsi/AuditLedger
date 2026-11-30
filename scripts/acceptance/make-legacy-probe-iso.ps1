param([Parameter(Mandatory)][string]$Output)

$ErrorActionPreference = 'Stop'
$isoPath = [IO.Path]::GetFullPath($Output)
$collector = (Resolve-Path (Join-Path $PSScriptRoot '..\..\auditledger\windows_legacy_inventory.js')).Path
$media = Join-Path ([IO.Path]::GetTempPath()) ('AuditLedger-Legacy-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $media
try {
    Copy-Item -LiteralPath $collector -Destination (Join-Path $media 'INVENT.JS')
    @'
@echo off
setlocal
set "REPORT=%TEMP%\AuditLedger-Legacy.json"
echo Collecting Windows inventory using WMI and the registry...
cscript.exe //NoLogo "%~dp0INVENT.JS" > "%REPORT%"
if errorlevel 1 (
    echo Inventory collection failed.
    exit /b 1
)
echo Inventory saved to "%REPORT%"
ver
echo Use the AuditLedger server to validate the exported JSON.
'@ | Set-Content -LiteralPath (Join-Path $media 'COLLECT.CMD') -Encoding ASCII
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

public static class AuditLedgerIso {
    public static void Write(object image, string path) {
        var stream = (IStream)image;
        var bytes = new byte[65536];
        IntPtr size = Marshal.AllocCoTaskMem(sizeof(int));
        try {
            using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write)) {
                while (true) {
                    stream.Read(bytes, bytes.Length, size);
                    int count = Marshal.ReadInt32(size);
                    if (count == 0) break;
                    file.Write(bytes, 0, count);
                }
            }
        } finally {
            Marshal.FreeCoTaskMem(size);
        }
    }
}
'@
    $image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $image.FileSystemsToCreate = 1
    $image.VolumeName = 'AUDITLEDGER'
    $image.Root.AddTree($media, $false)
    $result = $image.CreateResultImage()
    [AuditLedgerIso]::Write($result.ImageStream, $isoPath)
    Get-FileHash -LiteralPath $isoPath -Algorithm SHA256
} finally {
    foreach ($name in 'INVENT.JS', 'COLLECT.CMD') {
        $file = Join-Path $media $name
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
    }
    Remove-Item -LiteralPath $media
}
