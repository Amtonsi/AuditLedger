import base64
import json
import os
import re
import struct
import subprocess
import unittest
from pathlib import Path

from auditledger import managed_collectors


def translated_product_resource():
    """A data-only PE fixture with one read-only .rsrc section and no entry point or code."""
    def aligned(data, boundary=4):
        return data + bytes(-len(data) % boundary)

    def block(key, value=b"", children=(), text=False):
        if isinstance(value, str):
            value = (value + "\0").encode("utf-16le")
        result = aligned(bytes(6) + (key + "\0").encode("utf-16le")) + value
        for child in children:
            result = aligned(result) + child
        return struct.pack("<HHH", len(result), len(value) // (2 if text else 1), int(text)) + result[6:]

    fields = [block(k, v, text=True) for k, v in (
        ("ProductName", "Sample"), ("ProductVersion", "9.8.7"), ("CompanyName", "Тест"),
    )]
    strings = block("StringFileInfo", children=[block("041904b0", children=fields, text=True)], text=True)
    translations = block("VarFileInfo", children=[block("Translation", struct.pack("<HH", 0x419, 1200))], text=True)
    fixed = struct.pack("<13I", 0xFEEF04BD, 0x10000, *([0] * 11))
    payload = block("VS_VERSION_INFO", fixed, [strings, translations])
    tree = b"".join(struct.pack("<IIHHHHII", 0, 0, 0, 0, 0, 1, key, offset) for key, offset in (
        (16, 0x80000018), (1, 0x80000030), (0x419, 72),
    ))
    resources = tree + struct.pack("<IIII", 0x1000 + 88, len(payload), 0, 0) + payload
    section = aligned(resources, 512)
    header = bytearray(512)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 128)
    struct.pack_into("<4sHHIIIHH", header, 128, b"PE\0\0", 0x14C, 1, 0, 0, 0, 224, 0x2102)
    opt = 152
    struct.pack_into("<H", header, opt, 0x10B)
    struct.pack_into("<I", header, opt + 8, len(section))
    struct.pack_into("<IIIH", header, opt + 28, 0x10000000, 4096, 512, 6)
    struct.pack_into("<H", header, opt + 48, 6)
    struct.pack_into("<II", header, opt + 56, 8192, 512)
    struct.pack_into("<H", header, opt + 68, 3)
    struct.pack_into("<I", header, opt + 92, 16)
    struct.pack_into("<II", header, opt + 112, 4096, len(resources))
    struct.pack_into("<8sIIIIIIHHI", header, opt + 224, b".rsrc", len(resources), 4096, len(section),
                     512, 0, 0, 0, 0, 0x40000040)
    return bytes(header) + section


@unittest.skipUnless(os.name == "nt", "Windows PowerShell fixture")
class WindowsServicesParityTests(unittest.TestCase):
    def collect(self, scenario):
        # Load only the pure collector fragments. Every service and key below is synthetic.
        fixture = r"""
$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($env:AUDIT_TEST_COLLECTOR, [ref]$tokens, [ref]$errors)
if ($errors) { throw 'Invalid collector syntax' }
foreach ($name in 'Get-InventoryText', 'Read-InventorySource', 'Read-Uninstall') {
    $definition = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $n.Name -eq $name}, $true)
    . ([scriptblock]::Create($definition.Extent.Text))
}
$source = $ast.Find({param($n) $n -is [Management.Automation.Language.CommandAst] -and
    $n.GetCommandName() -eq 'Read-InventorySource' -and $n.CommandElements[1].Value -eq 'services'}, $true)
$readServices = [scriptblock]::Create($source.Extent.Text)
$software = [Collections.Generic.List[object]]::new()
$output = @{estimatedBytes=0}
$coverage = @{}
""" + scenario + r"""
@{coverage=$coverage; software=$software.ToArray(); bytes=$output.estimatedBytes} | ConvertTo-Json -Depth 6 -Compress
"""
        script = Path(managed_collectors.__file__).with_name("windows_inventory.ps1")
        result = subprocess.run(
            [managed_collectors.powershell(), "-NoProfile", "-NonInteractive", "-EncodedCommand",
             managed_collectors.encoded(fixture)],
            env={**os.environ, "AUDIT_TEST_COLLECTOR": str(script)}, timeout=20, capture_output=True, check=True,
        )
        return json.loads(result.stdout)

    def test_service_file_version_precedes_product_and_partial_reads_keep_registration(self):
        report = self.collect(r"""
$api = @{attempts=0}
function Add-Type { $api.attempts++; throw 'Sample policy denial' }
Update-TypeData -TypeName 'Synthetic.VersionedFile' -MemberType ScriptProperty -MemberName VersionInfo -Value {
    $this.FakeVersion
}
function Get-CimInstance([string]$ClassName) {
    if ($ClassName -ne 'Win32_Service') { throw 'Unexpected service query' }
    foreach ($id in 'plain','fixed','label','conflict','zero','annotated','product','unnamed','unversioned','empty','denied','svchost') {
        @{Name=$id; DisplayName="Service $id"; State='Running'; PathName=('"C:\Synthetic Lab\' + $id + '.exe" -s')}
    }
}
function Get-LocalInventoryItem([string]$Path) {
    $info = @{ProductName='Sample'; CompanyName=' Vendor '; ProductVersion=' 9.0 '; FileVersion=' 1.2.3 '}
    switch ([IO.Path]::GetFileNameWithoutExtension($Path)) {
        'fixed' {
            $info.FileVersion='1.2 (build info)'
            $info.FileMajorPart=1; $info.FileMinorPart=2; $info.FileBuildPart=3; $info.FilePrivatePart=0
        }
        'label' {
            $info.FileVersion='1.2 Build 7'
            $info.FileMajorPart=1; $info.FileMinorPart=2; $info.FileBuildPart=3; $info.FilePrivatePart=25
        }
        'conflict' {
            $info.FileVersion='1.2 Build 7'
            $info.FileMajorPart=9; $info.FileMinorPart=2; $info.FileBuildPart=3; $info.FilePrivatePart=0
        }
        'zero' {
            $info.FileVersion='0.0 Build 7'
            $info.FileMajorPart=0; $info.FileMinorPart=0; $info.FileBuildPart=0; $info.FilePrivatePart=0
        }
        'annotated' { $info.FileVersion='1.2 (build info)' }
        'product' { $info.FileVersion='  ' }
        'unnamed' { $info.ProductName='  ' }
        'unversioned' { $info.FileVersion=''; $info.ProductVersion=$null }
        'empty' { $info = @{} }
        'denied' { throw 'Sample read failure' }
        'svchost' { throw 'A shared host must be skipped' }
    }
    # A FileInfo object with a synthetic property, without opening the path.
    $item = [IO.FileInfo]::new($Path)
    $item.PSObject.TypeNames.Insert(0,'Synthetic.VersionedFile')
    Add-Member -InputObject $item -MemberType NoteProperty -Name FakeVersion -Value $info
    $item
}
& $readServices
$coverage['api_attempts'] = $api.attempts
""")
        rows = {row["reference"]: row for row in report["software"]}
        self.assertEqual(report["coverage"]["api_attempts"], 1)
        self.assertEqual(report["coverage"]["services"],
                         {"records": 12, "errors": 2, "limited": False, "status": "partial"})
        for name, version in {"plain": "1.2.3", "fixed": "1.2.3.0", "annotated": "1.2 (build info)",
                              "label": "1.2.3.25", "conflict": "1.2 Build 7", "zero": "0.0 Build 7",
                              "product": "9.0"}.items():
            self.assertEqual((rows[name]["version"], rows[name]["vendor"]), (version, "Vendor"))
        for name in ("unnamed", "unversioned", "empty", "denied", "svchost"):
            self.assertEqual((rows[name]["version"], rows[name]["vendor"]), ("", ""))
        for name, row in rows.items():
            self.assertEqual((row["name"], row["scope"], row["source"]), (f"Service {name}", "Running", "services"))

    def test_missing_file_version_uses_declared_translation_without_loading_the_image(self):
        source = Path(managed_collectors.__file__).with_name("windows_inventory.ps1").read_text("utf-8")
        services = source.split("Read-InventorySource 'services' {", 1)[1].split("\n}\n\n$filePolicy", 1)[0]
        self.assertEqual(re.findall(r'\bDllImport\("([^"]+)"', services), ["version.dll"] * 3)
        self.assertEqual(services.count("DefaultDllImportSearchPaths(DllImportSearchPath.System32)"), 3)
        self.assertEqual(re.findall(r"private static extern \w+ (\w+)\(", services),
                         ["GetFileVersionInfoSizeW", "GetFileVersionInfoW", "VerQueryValueW"])
        self.assertNotRegex(services, r"(?i)LoadLibrary|Start-Process|Invoke-Expression|Assembly\]::Load|&\s*\$")
        self.assertLess(services.index("Get-LocalInventoryItem $binary"), services.index("::Read($item.FullName)"))
        report = self.collect(r"""
Update-TypeData -TypeName 'Synthetic.EmptyMetadata' -MemberType ScriptProperty -MemberName VersionInfo -Value { @{} }
function Get-CimInstance([string]$ClassName) {
    @{Name='example'; DisplayName='Example service'; State='Stopped'; PathName='C:\Synthetic\metadata.exe'}
}
function Get-LocalInventoryItem([string]$Path) {
    if ($Path -ne 'C:\Synthetic\metadata.exe') { throw 'Unexpected fixture path' }
    $item = [IO.FileInfo]::new($resource)
    $item.PSObject.TypeNames.Insert(0, 'Synthetic.EmptyMetadata')
    $item
}
$resource = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllBytes($resource, [Convert]::FromBase64String('RESOURCE_BYTES'))
    & $readServices
    $coverage['unicode_vendor'] = $software[0].vendor -ceq 'Тест'
    $software[0].Remove('vendor')
} finally { [IO.File]::Delete($resource) }
""".replace("RESOURCE_BYTES", base64.b64encode(translated_product_resource()).decode("ascii")))
        self.assertEqual(report["coverage"]["services"]["status"], "complete")
        self.assertTrue(report["coverage"]["unicode_vendor"])
        self.assertEqual(report["software"][0]["version"], "9.8.7")
        self.assertEqual(report["software"][0]["name"], "Example service")

    def test_service_paths_are_normalized_before_local_checks_and_arguments_are_never_run(self):
        report = self.collect(r"""
$env:SYNTHETIC_WINDOWS = 'C:\Synthetic'
$seen = [Collections.Generic.List[string]]::new()
function Get-CimInstance([string]$ClassName) {
    foreach ($command in @(
        '  "C:\Synthetic Lab\file.ExE" /p',
        'C:/Synthetic Lab/service.exe --test',
        '%SYNTHETIC_WINDOWS%\cmd.exe /c argument.exe',
        'C:/Synthetic/svchost.EXE -k test',
        '"C:\Synthetic Lab\incomplete.exe -option',
        'not-an-executable.dll'
    )) {
        @{Name='example'; DisplayName='Example'; State='Stopped'; PathName=$command}
    }
}
function Get-LocalInventoryItem([string]$Path) { $seen.Add($Path) }
& $readServices
$coverage['checked'] = $seen.ToArray()
""")
        self.assertEqual(report["coverage"]["checked"], [
            r"C:\Synthetic Lab\file.ExE", r"C:\Synthetic Lab\service.exe", r"C:\Synthetic\cmd.exe",
        ])
        self.assertEqual(report["coverage"]["services"]["records"], 6)

    def test_machine_scalar_optional_fields_and_budget_match_native_inventory(self):
        report = self.collect(r"""
function New-TestKey($Values, $Children=@{}) {
    $key = [pscustomobject]@{Values=$Values; Children=$Children}
    Add-Member -InputObject $key -MemberType ScriptMethod -Name GetValue -Value {
        param($Name, $Default, $Options)
        if ($Options -ne [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) {
            throw 'Registry strings must be read literally'
        }
        $this.Values[$Name]
    }
    Add-Member -InputObject $key -MemberType ScriptMethod -Name OpenSubKey -Value {
        param($Path, $Write)
        if ($Write) { throw 'Unexpected write request' }
        $this.Children[$Path]
    }
    Add-Member -InputObject $key -MemberType ScriptMethod -Name GetSubKeyNames -Value { $this.Children.Keys }
    Add-Member -InputObject $key -MemberType ScriptMethod -Name Dispose -Value {}
    $key
}
$uninstall = @('Synthetic\Uninstall')
$children = @{
    A=(New-TestKey @{DisplayName='empty'; InstallLocation=''; InstallHome=''})
    B=(New-TestKey @{DisplayName='absent'; DisplayVersion=123; InstallLocation=7})
    C=(New-TestKey @{DisplayName='literal'; DisplayVersion='1'; Publisher='V';
        InstallLocation=('L' * 400); InstallHome='%SAMPLE%\Raw'})
    D=(New-TestKey @{DisplayName=7})
}
$hive = New-TestKey @{} @{
    'SOFTWARE\Microsoft\Windows NT\CurrentVersion'=(New-TestKey @{SystemRoot='C:\Example'})
    'Synthetic\Uninstall'=(New-TestKey @{} $children)
}
Read-InventorySource 'registry' { param($state) Read-Uninstall $hive '' 'machine' $state }
Read-InventorySource 'user_registry' { param($state) Read-Uninstall $hive '' 'sample' $state }
""")
        machine = {row["name"]: row for row in report["software"] if row["source"] == "registry"}
        user = {row["name"]: row for row in report["software"] if row["source"] == "user_registry"}
        self.assertEqual(set(user), {"empty", "absent", "literal"})
        self.assertEqual(set(machine), set(user) | {"SystemRoot"})
        self.assertEqual(machine["SystemRoot"]["value"], r"C:\Example")
        self.assertEqual(machine["SystemRoot"]["reference"], r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        self.assertEqual(report["coverage"]["registry"]["capabilities"], ["install_location"])
        self.assertNotIn("capabilities", report["coverage"]["user_registry"])
        for rows in (machine, user):
            self.assertEqual(rows["empty"]["install_location"], "")
            self.assertEqual(rows["empty"]["install_home"], "")
            self.assertNotIn("install_location", rows["absent"])
            self.assertNotIn("install_home", rows["absent"])
            self.assertEqual(rows["absent"]["version"], "")
            self.assertEqual(rows["literal"]["install_location"], "L" * 400)
            self.assertEqual(rows["literal"]["install_home"], r"%SAMPLE%\Raw")
            self.assertNotIn("value", rows["literal"])
        expected = sum(
            220 + 6 * sum(len(row[k]) for k in ("name", "version", "vendor", "reference", "scope"))
            + sum(24 + 6 * len(row[k]) for k in ("install_location", "install_home", "value") if k in row)
            for row in report["software"]
        )
        self.assertEqual(report["bytes"], expected)
