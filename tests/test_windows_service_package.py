import json
import os
from io import BytesIO
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]


class WindowsServicePackageTests(unittest.TestCase):
    def test_native_payload_and_service_image_contract(self):
        nsi = (ROOT / "installer/agents/windows.nsi").read_text(encoding="utf-8")
        installer = (ROOT / "auditledger/install_endpoint_agent.ps1").read_text(encoding="utf-8")
        bundle = (ROOT / "auditledger/endpoint_agents.py").read_text(encoding="utf-8")
        self.assertIn('File "${PAYLOAD}\\auditledger-agent.exe"', nsi)
        self.assertIn("'auditledger-agent.exe'", installer)
        self.assertIn('"auditledger-agent.exe"', bundle)
        self.assertIn("service --profile", installer)
        self.assertIn("$os.CSName -ine $hostname", installer)
        self.assertIn("Add-Type -AssemblyName System.Web.Extensions", installer)
        self.assertNotIn("Add-Type -Path", installer)
        self.assertNotIn("WindowsAgentService.cs", bundle)
        self.assertNotIn("endpoint_agent.ps1\",", bundle)
        self.assertNotIn("Add-Type -Path (Join-Path $PSScriptRoot 'WindowsAgentService.cs')", installer)

    def test_native_zip_payload_has_exact_windows_contract(self):
        from auditledger import endpoint_agents

        scripts = {
            "collect_windows_snapshot.ps1",
            "windows_inventory.ps1",
            "windows_host_audit.ps1",
            "windows_system_files.ps1",
            "windows_local_accounts.ps1",
            "install_endpoint_agent.ps1",
        }
        executable = ROOT / "windows-agent/target/release/auditledger-agent.exe"
        self.assertTrue(executable.is_file())
        for filename in scripts:
            self.assertTrue((ROOT / "auditledger" / filename).is_file(), filename)

        agent_id = "123e4567-e89b-12d3-a456-426614174000"
        credential = "A" * 43
        with patch.object(endpoint_agents.http_settings, "agent_fallback_port", return_value=9443), \
             patch.object(endpoint_agents.server_certificates, "directory", return_value=None):
            package = endpoint_agents.bundle(agent_id, credential, "CONTROL-10", "windows")
        with ZipFile(BytesIO(package)) as archive:
            self.assertEqual(set(archive.namelist()), scripts | {
                "auditledger-agent.exe", "agent.json", "README.txt",
            })
            self.assertEqual(archive.read("auditledger-agent.exe"), executable.read_bytes())
            self.assertTrue(archive.read("auditledger-agent.exe").startswith(b"MZ"))
            for filename in scripts:
                source = (ROOT / "auditledger" / filename).read_bytes()
                expected = source if source.startswith(b"\xef\xbb\xbf") else b"\xef\xbb\xbf" + source
                self.assertEqual(archive.read(filename), expected, filename)
            self.assertEqual(json.loads(archive.read("agent.json")), {
                "id": agent_id,
                "credential": credential,
                "hostname": "CONTROL-10",
                "platform": "windows",
                "fallback_port": 9443,
            })
            self.assertIn(b"install_endpoint_agent.ps1", archive.read("README.txt"))

    def test_windows_setup_stops_before_profile_on_unsupported_systems(self):
        installer = (ROOT / "installer/agents/windows.nsi").read_text(encoding="utf-8")
        startup = installer.split("Function .onInit", 1)[1].split("FunctionEnd", 1)[0]
        checks = startup.split("${GetParameters}", 1)[0]
        for guard in ("${IfNot} ${AtLeastWin7}", "${IfNot} ${RunningX64}",
                      "${If} ${AtMostWin7}\n  ${AndIfNot} ${AtLeastServicePack} 1"):
            with self.subTest(guard=guard):
                self.assertIn(guard, checks)
                refusal = checks.split(guard, 1)[1].split("${EndIf}", 1)[0]
                self.assertIn("SetErrorLevel 2", refusal)
                self.assertIn("Abort", refusal)
        self.assertNotIn('StrCpy $CmdPath "$SYSDIR', startup)

    def test_stock_windows7_ps2_bootstrap_contract(self):
        installer = (ROOT / "auditledger/install_endpoint_agent.ps1").read_text(encoding="utf-8")
        nsi = (ROOT / "installer/agents/windows.nsi").read_text(encoding="utf-8")
        guide = (ROOT / "installer/agents/README.md").read_text(encoding="utf-8")
        self.assertIn("[Version]'2.0'", installer)
        self.assertIn("System.Web.Script.Serialization.JavaScriptSerializer", installer)
        self.assertIn("[Collections.IDictionary]", installer)
        self.assertIn("Invoke-WmiMethod", installer)
        self.assertIn("New-Object 'Collections.Generic.List[string]'", installer)
        self.assertIn("Install-AtomicProfile $installedProfile", installer)
        self.assertIn("$serializer.Serialize($config)", installer)
        self.assertIn("Complete-AtomicFile", installer)
        self.assertNotIn("ConvertFrom-Json", installer)
        self.assertNotIn("Get-CimInstance", installer)
        self.assertNotIn("Invoke-CimMethod", installer)
        self.assertNotIn("::new", installer)
        self.assertNotIn("[PSCustomObject]", installer)
        for document in (installer, nsi, guide):
            self.assertNotIn("PowerShell 5.1", document)
            self.assertNotIn("нужны SP1, WMF 5.1", document)
        self.assertIn("WMF 5.1 не требуется", guide)
        self.assertIn("PowerShell 2.0", nsi)
        self.assertIn("PowerShell 2.0", guide)

    @unittest.skipUnless(os.name == "nt", "Windows installer fixture")
    def test_install_upgrade_and_rollback_with_mock_scm(self):
        script = ROOT / "scripts/acceptance/test-windows-service-installer.ps1"
        result = subprocess.run([
            "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)
        ], capture_output=True, timeout=120)
        self.assertEqual(result.returncode, 0, (result.stdout + result.stderr)[-1600:])


if __name__ == "__main__":
    unittest.main()
