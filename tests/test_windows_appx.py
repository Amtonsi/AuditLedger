import json
import os
import subprocess
import unittest
from pathlib import Path

from auditledger import managed_collectors


@unittest.skipUnless(os.name == "nt", "Windows PowerShell fixture")
class WindowsAppxTests(unittest.TestCase):
    def test_appx_fallback_preserves_registered_packages_and_coverage(self):
        fixture = r"""
$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($env:AUDIT_TEST_COLLECTOR, [ref]$tokens, [ref]$errors)
if ($errors) { throw ($errors | Out-String) }
foreach ($name in 'Get-InventoryText', 'Read-InventorySource') {
    $definition = $ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq $name}, $true)
    . ([scriptblock]::Create($definition.Extent.Text))
}
$source = $ast.Find({param($node) $node -is [Management.Automation.Language.CommandAst] -and
    $node.GetCommandName() -eq 'Read-InventorySource' -and $node.CommandElements[1].Value -eq 'appx'}, $true)
$read = [scriptblock]::Create($source.Extent.Text)

function Get-AppxPackage {
    [CmdletBinding()] param([switch]$AllUsers, [string[]]$PackageTypeFilter)
    if ($scenario -eq 'primary') {
        @{Name='Test.App'; Version='1.2.3.4'; Publisher='CN=Test'; Architecture='X64';
          PackageFullName='Test.App_1.2.3.4_x64__test'; IsFramework=$false;
          PackageUserInformation=@(@{InstallState='Installed'}, @{InstallState='Staged'})}
        return
    }
    # Simulate a command writing to the pipeline before Windows reports the error.
    @{Name='Incomplete'}
    throw [IO.FileNotFoundException]::new('AppX test failure')
}

function Read-AppxPackageManager($state) {
    if ($scenario -eq 'unavailable') { throw 'WinRT has no access' }
    @{name='Test.Framework'; version='5.6.7.8'; vendor='CN=Test'; architecture='X64';
      reference='Test.Framework_5.6.7.8_x64__test'; framework=$true; registrations=2}
    if ($scenario -eq 'partial') { $state.errors++ }
}

$results = @{}
foreach ($scenario in 'primary','recovered','partial','unavailable') {
    $software = [Collections.Generic.List[object]]::new()
    $output = @{estimatedBytes=0}
    $coverage = @{}
    & $read
    $results[$scenario] = @{coverage=$coverage.appx; software=$software.ToArray()}
}
$results | ConvertTo-Json -Depth 6 -Compress
"""
        script = Path(managed_collectors.__file__).with_name("windows_inventory.ps1")
        result = subprocess.run(
            [managed_collectors.powershell(), "-NoProfile", "-NonInteractive", "-EncodedCommand",
             managed_collectors.encoded(fixture)],
            env={**os.environ, "AUDIT_TEST_COLLECTOR": str(script)},
            check=True, capture_output=True, timeout=20,
        )
        output = json.loads(result.stdout)
        self.assertEqual(output["primary"]["coverage"]["status"], "complete")
        self.assertEqual(output["primary"]["software"][0]["registrations"], 1)
        self.assertEqual(output["recovered"]["coverage"]["status"], "complete")
        self.assertEqual(output["recovered"]["coverage"]["records"], 1)
        self.assertEqual(output["recovered"]["software"][0]["name"], "Test.Framework")
        self.assertEqual(output["recovered"]["software"][0]["registrations"], 2)
        self.assertEqual(output["partial"]["coverage"]["status"], "partial")
        self.assertEqual(output["unavailable"]["coverage"]["status"], "unavailable")
        self.assertEqual(output["unavailable"]["software"], [])
