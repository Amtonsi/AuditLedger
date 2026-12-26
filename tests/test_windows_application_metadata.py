import base64
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from auditledger import managed_collectors, managed_inventory


@unittest.skipUnless(os.name == "nt", "Windows PowerShell fixture")
class WindowsApplicationMetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Only the pure metadata logic is loaded. The registry and directory probes are fakes.
        fixture = r"""
$ErrorActionPreference = 'Stop'
$tokens=$null; $errors=$null
$tree = [Management.Automation.Language.Parser]::ParseFile($env:METADATA_SCRIPT, [ref]$tokens, [ref]$errors)
if ($errors) { throw 'Invalid collector syntax' }
foreach ($functionName in 'Get-InventoryApplicationMetadata','Test-NodePackageScopeEmpty') {
    $fn = $tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $n.Name -eq $functionName}, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
}
function Get-NodeProgramFolders { 'C:\Example'; 'C:\Example (x86)'; 'D:\Программы' }
function Open-NodeDirectoryCursor($Path, $Pattern) {
    $script:checks++
    $children = @()
    if ($scenario -eq 'listing-failed') { throw 'Access denied' }
    if ($Pattern -ne '*') {
        if ($scenario -ne 'missing-root') { $children = @(@{Name=$Pattern; Attributes=16}) }
    } else {
        switch ($scenario) {
            'link' { $children = @(@{Name='link'; Attributes=1040}) }
            'many-entries' { $children = @(1..513 | ForEach-Object { @{Name="file$_"; Attributes=32} }) }
            'many-dirs' {
                if ($Path.EndsWith('\node_modules')) {
                    $children = @(1..65 | ForEach-Object { @{Name="dir$_"; Attributes=16} })
                }
            }
            'manifest' { $children = @(@{Name='PACKAGE.JSON'; Attributes=32}) }
        }
    }
    return ,$children.GetEnumerator()
}
$assignment = $tree.EndBlock.Statements | Where-Object {
    $_ -is [Management.Automation.Language.AssignmentStatementAst] -and
    $_.Left.Extent.Text -eq '$applicationMetadata'
}
$runMetadata = [scriptblock]::Create($assignment.Extent.Text)
$assemble = [scriptblock]::Create($tree.EndBlock.Statements[-1].Extent.Text)
$view='Registry64'; $os=@{}; $current=@{}; $coverage=@{}; $updates=@(); $fileWalkProgress=@{}
$software=[Collections.Generic.List[object]]::new()
$warnings=[Collections.Generic.List[string]]::new()
function New-MetadataKey($Values=@{}, $Children=@{}) {
    $key = [pscustomobject]@{Fields=$Values; Nodes=$Children; Names=@($Children.Keys)}
    Add-Member -InputObject $key -MemberType ScriptProperty -Name SubKeyCount -Value { $this.Names.Count }
    Add-Member -InputObject $key -MemberType ScriptMethod -Name GetSubKeyNames -Value { $this.Names }
    Add-Member -InputObject $key -MemberType ScriptMethod -Name OpenSubKey -Value {
        param($KeyName, $Write)
        if ($Write -ne $false) { throw 'Unexpected write' }
        $this.Nodes[$KeyName]
    }
    Add-Member -InputObject $key -MemberType ScriptMethod -Name GetValue -Value {
        param($Field, $Default, $Options)
        if ($Options -ne [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) {
            throw 'The registry value must not be expanded'
        }
        $this.Fields[$Field]
    }
    Add-Member -InputObject $key -MemberType ScriptMethod -Name Dispose -Value {}
    $key
}
function Open-ApplicationRegistry($Hive, $View) {
    $script:calls++
    if ($scenario -eq 'denied' -or ($scenario -eq 'wow-denied' -and $View -eq 'Registry32')) {
        throw 'Mock read denied'
    }
    $script:hives[$Hive + $View]
}
function New-MozillaBranch($Directory) {
    New-MetadataKey @{} @{'1.0'=(New-MetadataKey @{'Install Directory'=$Directory})}
}
$firefoxPath = 'Software\Mozilla\Mozilla Firefox'
$thunderbirdPath = 'Software\Mozilla\Mozilla Thunderbird'
$javaPath = 'SYSTEM\ControlSet001\Control\Session Manager\Environment'
$nodePath = 'SOFTWARE\Node.js'
$reports = @{}
foreach ($scenario in 'valid','unicode','unicode-invalid','empty','wow-only','denied','wow-denied','two-browsers','many-versions',
        'many-users','boundary','malformed','empty-node','wrong-type','no-value','walk','no-budget',
        'missing-root','clean','link','listing-failed','many-entries','many-dirs','manifest','mixed','duplicate') {
    $script:calls=0
    $script:checks=0
    $env:ProgramFiles = 'C:\Example'
    [Environment]::SetEnvironmentVariable('ProgramFiles(x86)', 'C:\Example (x86)')
    $nativeRoot = New-MetadataKey @{} @{
        $javaPath=(New-MetadataKey @{JAVA_HOME='D:\Программы\Java'})
        $thunderbirdPath=(New-MozillaBranch 'C:\Mail')
        $firefoxPath=(New-MozillaBranch 'C:\Browser')
        $nodePath=(New-MetadataKey @{InstallPath='D:\Node\'})
    }
    $root32 = New-MetadataKey @{} @{$firefoxPath=(New-MozillaBranch 'C:\Other')}
    $userRoot = New-MetadataKey @{} @{('Example\' + $firefoxPath)=(New-MozillaBranch 'D:\Browser')}
    $userRoot.Names=@('Example')
    if ($scenario -in 'missing-root','clean','link','listing-failed','many-entries','many-dirs','manifest','mixed','duplicate') {
        $nativeRoot.Nodes[$nodePath].Fields.InstallPath='C:\Example\nodejs\'
    }
    switch ($scenario) {
        'unicode' {
            $env:ProgramFiles='D:\Программы'
            $nativeRoot.Nodes[$nodePath].Fields.InstallPath='D:\Программы\nodejs\'
            $root32.Nodes[$nodePath]=New-MetadataKey @{InstallPath='D:\Программы\nodejs'}
            $nativeRoot.Nodes[$firefoxPath]=New-MozillaBranch 'C:\Программы\Браузер'
            $root32.Nodes[$firefoxPath]=New-MozillaBranch 'D:\Программы (x86)\Ёж'
            $userRoot.Nodes['Example\' + $firefoxPath]=New-MozillaBranch 'D:\Профили\Алиса\Браузер'
        }
        'unicode-invalid' {
            $nativeRoot.Nodes[$nodePath].Fields.InstallPath='D:\Программы\..\Node'
            $nativeRoot.Nodes[$firefoxPath]=New-MozillaBranch ('D:\Программы\' + [char]0x202e + 'Browser')
        }
        'mixed' { $root32.Nodes[$nodePath]=New-MetadataKey @{InstallPath='C:\Example\Other'} }
        'duplicate' { $root32.Nodes[$nodePath]=New-MetadataKey @{InstallPath='c:\EXAMPLE\NODEJS'} }
        'empty' {
            $nativeRoot=New-MetadataKey
            $root32=New-MetadataKey
            $userRoot=New-MetadataKey
            $env:ProgramFiles=$null
            [Environment]::SetEnvironmentVariable('ProgramFiles(x86)', $null)
        }
        'wow-only' {
            $nativeRoot.Nodes.Remove($nodePath)
            $root32.Nodes[$nodePath]=New-MetadataKey @{InstallPath='C:\Node'}
        }
        'two-browsers' {
            $branch=$nativeRoot.Nodes[$firefoxPath]
            $branch.Nodes['2.0']=New-MetadataKey @{'Install Directory'='C:\Second'}
            $branch.Names=@('1.0','2.0')
        }
        'many-versions' { $nativeRoot.Nodes[$firefoxPath].Names=@(1..32 | ForEach-Object { "v$_" }) }
        'many-users' { $userRoot.Names=@(1..33 | ForEach-Object { "User$_" }) }
        'boundary' {
            $env:ProgramFiles='X:\' + 'a' * 381
            $nativeRoot.Nodes[$javaPath].Fields.JAVA_HOME='D:\' + 'я' * 190 + 'a'
            $nativeRoot.Nodes[$nodePath].Fields.InstallPath='D:\' + 'я' * 190 + '\'
            $nativeRoot.Nodes[$firefoxPath].Nodes['1.0'].Fields['Install Directory']='D:\' + 'я' * 190 + 'a'
            $userRoot.Names=@(1..32 | ForEach-Object { "User$_" })
            $nativeRoot.Nodes[$firefoxPath].Names=@('1.0') + @(1..30 | ForEach-Object { "v$_" })
        }
        'malformed' {
            $env:ProgramFiles='X:\' + 'a' * 382
            $nativeRoot.Nodes[$javaPath].Fields.JAVA_HOME='D:\' + 'я' * 191
            $nativeRoot.Nodes[$thunderbirdPath].Nodes['1.0'].Fields['Install Directory']='D:\Mail'+[char]0x85
            $nativeRoot.Nodes[$firefoxPath].Nodes['1.0'].Fields['Install Directory']='C:\A\..\B'
            $nativeRoot.Nodes[$nodePath].Fields.InstallPath='\\example.invalid\share'
        }
        'wrong-type' { $nativeRoot.Nodes[$nodePath].Fields.InstallPath=123 }
        'empty-node' { $nativeRoot.Nodes[$nodePath].Fields.InstallPath='' }
        'no-value' { $nativeRoot.Nodes[$nodePath].Fields.Remove('InstallPath') }
    }
    $script:hives=@{LocalMachineRegistry64=$nativeRoot; LocalMachineRegistry32=$root32; UsersRegistry64=$userRoot}
    $output=@{estimatedBytes=0}
    if ($scenario -eq 'no-budget') { $output.estimatedBytes=5MB }
    [switch]$FileWalkOnly=($scenario -eq 'walk')
    . $runMetadata
    $report = & $assemble
    if ($report.software.Count -ne 0 -or $report.ContainsKey('textfilecontent54')) {
        throw 'Directory metadata is not installed software or package evidence'
    }
    $facts=@{}
    foreach ($field in 'program_files','java_home','thunderbird_home','firefox_home','nodejs_home','nodejs_packages') {
        if ($report.ContainsKey($field)) { $facts[$field]=$report[$field] }
    }
    if ($facts.Count -ne $applicationMetadata.Count) { throw 'Unexpected application metadata' }
    $reports[$scenario]=@{facts=$facts; calls=$script:calls; bytes=$output.estimatedBytes; checks=$script:checks}
}
[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($reports | ConvertTo-Json -Depth 8 -Compress)))
"""
        script = Path(managed_collectors.__file__).with_name("windows_inventory.ps1")
        result = subprocess.run(
            [managed_collectors.powershell(), "-NoProfile", "-NonInteractive", "-EncodedCommand",
             managed_collectors.encoded(fixture)],
            env={**os.environ, "METADATA_SCRIPT": str(script)}, timeout=30, capture_output=True, check=True,
        )
        cls.reports = json.loads(base64.b64decode(result.stdout))

    def facts(self, case):
        return self.reports[case]["facts"]

    def test_only_bounded_directory_metadata_and_no_file_claims(self):
        facts = self.facts("valid")
        self.assertEqual(set(facts), {"program_files", "java_home", "thunderbird_home",
                                      "firefox_home", "nodejs_home", "nodejs_packages"})
        self.assertEqual(facts["program_files"], {"directory": r"C:\Example", "directory_x86": r"C:\Example (x86)"})
        self.assertEqual(facts["java_home"], r"D:\Программы\Java")
        self.assertEqual(facts["thunderbird_home"], r"C:\Mail")
        self.assertEqual(facts["firefox_home"]["native"]["value"], r"C:\Browser")
        self.assertEqual(facts["firefox_home"]["wow64"]["value"], r"C:\Other")
        self.assertEqual(facts["firefox_home"]["users"], [
            {"hive": "HKEY_USERS", "key": r"Example\Software\Mozilla\Mozilla Firefox\1.0", "value": r"D:\Browser"}
        ])
        self.assertEqual(facts["nodejs_home"]["native"]["value"], "D:\\Node\\")
        self.assertEqual(facts, managed_inventory._application_facts(facts))
        self.assertGreater(self.reports["valid"]["bytes"], 0)

    def test_unicode_paths_survive_the_two_views_and_user_list_without_new_directory_reads(self):
        facts = self.facts("unicode")
        self.assertEqual(facts["firefox_home"]["native"]["value"], r"C:\Программы\Браузер")
        self.assertEqual(facts["firefox_home"]["wow64"]["value"], r"D:\Программы (x86)\Ёж")
        self.assertEqual(facts["firefox_home"]["users"][0]["value"], r"D:\Профили\Алиса\Браузер")
        self.assertEqual(facts["nodejs_home"]["native"]["value"], "D:\\Программы\\nodejs\\")
        self.assertEqual(facts["nodejs_home"]["wow64"]["value"], r"D:\Программы\nodejs")
        self.assertEqual(facts, managed_inventory._application_facts(facts))
        self.assertEqual(self.reports["unicode"]["checks"], 0)
        self.assertEqual(facts["nodejs_packages"]["status"], "unavailable")
        for key in ("firefox_home", "nodejs_home"):
            self.assertEqual(self.facts("unicode-invalid")[key]["status"], "unavailable")

    def test_unregistered_and_unapproved_node_paths(self):
        self.assertEqual(self.facts("empty")["nodejs_home"], {"status": "complete", "native": None, "wow64": None})
        self.assertEqual(self.facts("empty")["nodejs_packages"], {"status": "complete"})
        self.assertEqual(self.facts("no-value")["nodejs_packages"], {"status": "complete"})
        self.assertEqual(self.facts("empty")["firefox_home"]["users"], [])
        self.assertEqual(self.facts("wow-only")["nodejs_home"]["wow64"]["value"], r"C:\Node")
        for case in ("valid", "wow-only", "denied", "wow-denied", "wrong-type", "empty-node", "malformed"):
            with self.subTest(case=case):
                self.assertEqual(self.reports[case]["checks"], 0)
                self.assertEqual(self.facts(case)["nodejs_packages"], {"status": "unavailable"})
                if case not in ("valid", "wow-only"):
                    self.assertEqual(self.facts(case)["nodejs_home"],
                                     {"status": "unavailable", "native": None, "wow64": None})

    def test_only_successful_empty_node_listings_are_complete(self):
        for case in ("missing-root", "clean", "duplicate"):
            self.assertEqual(self.facts(case)["nodejs_packages"], {"status": "complete"})
        self.assertEqual(self.reports["duplicate"]["checks"], 3)
        self.assertEqual(self.reports["mixed"]["checks"], 0)
        for case in ("mixed", "link", "listing-failed", "many-entries", "many-dirs", "manifest"):
            with self.subTest(case=case):
                self.assertEqual(self.facts(case)["nodejs_packages"], {"status": "unavailable"})
                self.assertLessEqual(self.reports[case]["checks"], 64)

    def test_node_listing_covers_exactly_the_native_depth_with_empty_fixture_files(self):
        fixture = r"""
$ErrorActionPreference = 'Stop'
$tokens=$null; $errors=$null
$tree=[Management.Automation.Language.Parser]::ParseFile($env:METADATA_SCRIPT,[ref]$tokens,[ref]$errors)
foreach ($functionName in 'Open-NodeDirectoryCursor','Test-NodePackageScopeEmpty') {
    $fn=$tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $n.Name -eq $functionName}, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
}
function Get-NodeProgramFolders { $script:base }
function Get-LocalInventoryItem([string]$Path) {
    if ($Path -cne $script:base -and !$Path.StartsWith($script:base + '\', [StringComparison]::Ordinal)) {
        throw 'Outside fixture'
    }
    [IO.DirectoryInfo]::new($Path)
}
$answers=@{}
foreach ($case in 'missing-node','missing-modules','empty','not-directory','d0','d1','d2','d3','d4') {
    $script:base = [IO.Path]::Combine($env:FIXTURE_ROOT, $case)
    $entry = @{hive='HKEY_LOCAL_MACHINE'; key='SOFTWARE\Node.js'; value=$script:base+'\nodejs'}
    $fact = @{status='complete'; native=$entry; wow64=$null}
    $answers[$case] = Test-NodePackageScopeEmpty $fact @{directory=$script:base;directory_x86=$null}
}
$answers | ConvertTo-Json -Compress
"""
        script = Path(managed_collectors.__file__).with_name("windows_inventory.ps1")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "missing-node").mkdir()
            (root / "missing-modules" / "nodejs").mkdir(parents=True)
            (root / "empty" / "nodejs" / "node_modules").mkdir(parents=True)
            (root / "not-directory" / "nodejs").mkdir(parents=True)
            (root / "not-directory" / "nodejs" / "node_modules").touch()
            for depth in range(5):
                folder = root / f"d{depth}" / "nodejs" / "node_modules"
                folder = folder.joinpath(*(["child"] * depth))
                folder.mkdir(parents=True)
                (folder / "Package.JSON").touch()
            result = subprocess.run(
                [managed_collectors.powershell(), "-NoProfile", "-NonInteractive", "-EncodedCommand",
                 managed_collectors.encoded(fixture)],
                env={**os.environ, "METADATA_SCRIPT": str(script), "FIXTURE_ROOT": tmp},
                timeout=30, capture_output=True, check=True,
            )
        self.assertEqual(json.loads(result.stdout), {
            "missing-node": True, "missing-modules": True, "empty": True, "not-directory": False,
            "d0": False, "d1": False, "d2": False, "d3": False, "d4": True,
        })

    def test_errors_ambiguity_and_size_limits_never_publish_partial_roots(self):
        for case in ("denied", "wow-denied", "two-browsers", "many-versions", "many-users", "malformed"):
            with self.subTest(case=case):
                self.assertEqual(self.facts(case)["firefox_home"],
                                 {"status": "unavailable", "native": None, "wow64": None, "users": None})
        self.assertEqual(self.facts("boundary")["firefox_home"]["status"], "complete")
        for key in ("firefox_home", "nodejs_home"):
            self.assertEqual(len(self.facts("boundary")[key]["native"]["value"].encode("utf-8")), 384)
        self.assertEqual(len(self.facts("boundary")["program_files"]["directory"]), 384)
        self.assertEqual(len(self.facts("boundary")["java_home"].encode("utf-8")), 384)
        self.assertIsNone(self.facts("malformed")["program_files"]["directory"])
        self.assertIsNone(self.facts("malformed")["java_home"])
        self.assertIsNone(self.facts("malformed")["thunderbird_home"])

    def test_file_walk_skips_registry_and_full_report_respects_existing_budget(self):
        self.assertEqual(self.reports["walk"], {"facts": {}, "bytes": 0, "calls": 0, "checks": 0})
        self.assertEqual(self.facts("no-budget"), {})
        self.assertEqual(self.reports["no-budget"]["bytes"], 5 * 1024 * 1024)
