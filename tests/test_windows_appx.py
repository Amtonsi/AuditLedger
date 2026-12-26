import json
import os
import subprocess
import unittest
from pathlib import Path

from auditledger import managed_collectors


@unittest.skipUnless(os.name == "nt", "Windows PowerShell fixture")
class WindowsAppxTests(unittest.TestCase):
    def inventory_scenarios(self, source, scenarios, fakes):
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
    $node.GetCommandName() -eq 'Read-InventorySource' -and $node.CommandElements[1].Value -eq $env:TEST_SOURCE}, $true)
$read = [scriptblock]::Create($source.Extent.Text)

""" + fakes + r"""
$results = @{}
foreach ($scenario in ($env:TEST_SCENARIOS -split ',')) {
    $software = [Collections.Generic.List[object]]::new()
    $output = @{estimatedBytes=0}
    $coverage = @{}
    $warnings = [Collections.Generic.List[string]]::new()
    & $read
    $results[$scenario] = @{coverage=$coverage[$env:TEST_SOURCE]; software=$software.ToArray(); warnings=$warnings.ToArray()}
}
$results | ConvertTo-Json -Depth 6 -Compress
"""
        script = Path(managed_collectors.__file__).with_name("windows_inventory.ps1")
        result = subprocess.run(
            [managed_collectors.powershell(), "-NoProfile", "-NonInteractive", "-EncodedCommand",
             managed_collectors.encoded(fixture)],
            env={**os.environ, "AUDIT_TEST_COLLECTOR": str(script),
                 "TEST_SOURCE": source, "TEST_SCENARIOS": ",".join(scenarios)},
            check=True, capture_output=True, timeout=20,
        )
        return json.loads(result.stdout)

    def test_appx_fallback_preserves_registered_packages_and_coverage(self):
        output = self.inventory_scenarios(
            "appx", ["primary", "recovered", "partial", "unavailable", "current-user", "current-winrt", "late-error"],
            r"""
function Get-AppxPackage {
    [CmdletBinding()] param([switch]$AllUsers, [string[]]$PackageTypeFilter)
    if ($scenario -eq 'current-user' -and !$AllUsers) {
        @{Name='User.App'; Version='1.2.3.4'; Publisher='CN=Test'; Architecture='Neutral';
          PackageFullName='User.App_1.2.3.4_neutral__test'; IsFramework=$false}
        return
    }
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

function Read-AppxPackageManager($state, [switch]$CurrentUser) {
    if ($CurrentUser -and $scenario -eq 'current-winrt') {
        @{name='User.WinRT'; version='1.2.3.4'; vendor='CN=Test'; architecture='X64';
          reference='User.WinRT_1.2.3.4_x64__test'; scope='current-user'; framework=$false}
        return
    }
    if ($scenario -in 'current-user', 'current-winrt') { throw 'WinRT needs current-user scope' }
    if ($scenario -eq 'unavailable') { throw 'WinRT has no access' }
    @{name='Test.Framework'; version='5.6.7.8'; vendor='CN=Test'; architecture='X64';
      reference='Test.Framework_5.6.7.8_x64__test'; framework=$true; registrations=2}
    if ($scenario -eq 'late-error') { throw 'WinRT stopped after one package' }
    if ($scenario -eq 'partial') { $state.errors++ }
}
""")
        self.assertEqual(output["primary"]["coverage"]["status"], "complete")
        self.assertEqual(output["primary"]["software"][0]["registrations"], 1)
        self.assertEqual(output["primary"]["software"][0]["architecture"], "x64")
        self.assertEqual(output["current-user"]["software"][0]["architecture"], "neutral")
        self.assertEqual(output["recovered"]["coverage"]["status"], "complete")
        self.assertEqual(output["recovered"]["coverage"]["records"], 1)
        self.assertEqual(output["recovered"]["software"][0]["name"], "Test.Framework")
        self.assertEqual(output["recovered"]["software"][0]["registrations"], 2)
        self.assertEqual(output["partial"]["coverage"]["status"], "partial")
        self.assertEqual(output["unavailable"]["coverage"]["status"], "unavailable")
        self.assertEqual(output["unavailable"]["software"], [])
        self.assertEqual(output["late-error"]["coverage"]["status"], "partial")
        self.assertEqual(len(output["late-error"]["software"]), 1)
        self.assertNotIn("scope", output["late-error"]["coverage"])
        for case, name in (("current-user", "User.App"), ("current-winrt", "User.WinRT")):
            with self.subTest(case=case):
                coverage = output[case]["coverage"]
                self.assertEqual((coverage["status"], coverage["scope"], coverage["errors"]),
                                 ("partial", "current-user", 1))
                rows = output[case]["software"]
                self.assertEqual(len(rows), 1)
                self.assertEqual((rows[0]["name"], rows[0]["scope"]), (name, "current-user"))
                self.assertNotIn("registrations", rows[0])

    def test_msi_current_user_scope_preserves_the_original_error_and_filters_advertised_products(self):
        output = self.inventory_scenarios("msi", ["primary", "current", "unavailable", "empty", "partial"], r"""
function New-Object { param($ComObject) return 'mock' }
function Get-InstallerProperty($Object, $Property, $Arguments) {
    if ($Property -eq 'ProductsEx') {
        if ($Arguments[0] -ne '' -or $Arguments[2] -ne 7) { throw 'bad context' }
        if ($Arguments[1] -eq 'S-1-1-0') {
            if ($scenario -eq 'empty') { return }
            if ($scenario -eq 'partial') { 'broken' }
            if ($scenario -in 'current', 'unavailable') { throw [Exception]::new('all user data unavailable') }
        } elseif ($Arguments[1] -ne '' -or $scenario -ne 'current') { throw 'no current user access' }
        'advertised'
        'installed'
        return
    }
    if ($Object -eq 'broken') { throw 'single property inaccessible' }
    if ($Property -eq 'ProductCode') { return 'test-product' }
    switch ($Arguments[0]) {
        State { if ($Object -eq 'advertised') { '1' } else { '5' } }
        InstalledProductName { 'Product' }
        VersionString { '1.2.3' }
        Publisher { 'Vendor' }
    }
}
""")
        self.assertEqual(output["primary"]["coverage"]["status"], "complete")
        self.assertEqual(output["empty"]["coverage"]["status"], "complete")
        self.assertEqual(output["empty"]["software"], [])
        self.assertNotIn("scope", output["partial"]["coverage"])
        self.assertEqual(output["partial"]["coverage"]["status"], "partial")
        self.assertEqual(output["unavailable"]["coverage"]["status"], "unavailable")
        self.assertEqual(output["unavailable"]["software"], [])
        self.assertNotIn("fallback", output["unavailable"]["coverage"])
        for key in ("current", "unavailable", "primary", "empty", "partial"):
            with self.subTest(scenario=key):
                expected = ["msi_ex_unavailable"] if key in ("current", "unavailable") else []
                self.assertEqual(output[key]["warnings"], expected)

        self.assertEqual(output["primary"]["software"], output["current"]["software"])
        self.assertEqual(len(output["current"]["software"]), 1)
        coverage = output["current"]["coverage"]
        self.assertEqual((coverage["status"], coverage["records"], coverage["errors"]), ("partial", 1, 1))
        self.assertEqual((coverage["scope"], coverage["fallback"]), ("machine/current-user", "Installer.ProductsEx"))
        self.assertEqual(coverage["failed_operation"], "ProductsEx")
        self.assertIsInstance(coverage["hresult"], int)
