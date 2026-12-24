import gzip
import json
import os
from pathlib import Path
import subprocess
import unittest


@unittest.skipUnless(__import__("os").name == "nt", "Windows full snapshot collector")
class WindowsAgentBaseTests(unittest.TestCase):
    def test_raw_gzip_full_base_preserves_sections_and_non_file_software(self):
        script = Path(__file__).resolve().parents[1] / "auditledger/collect_windows_snapshot.ps1"
        environment = os.environ.copy()
        environment.pop("COMPUTERNAME", None)
        result = subprocess.run(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script),
             "-InMemory", "-DeepLocalInventory", "-SkipFileWalk", "-RawGzip"],
            capture_output=True,
            timeout=300,
            env=environment,
        )
        self.assertEqual(result.returncode, 0)
        self.assertGreater(len(result.stdout), 2)
        self.assertEqual(result.stdout[:2], b"\x1f\x8b")
        snapshot = json.loads(gzip.decompress(result.stdout))
        self.assertEqual(snapshot["format"], "auditledger-windows-offline/1")
        self.assertFalse(snapshot["file_walk_only"])
        for section in ("services", "system_files", "local_accounts"):
            self.assertIn(section, snapshot["sections"])
        self.assertTrue(snapshot["netbios_name"])
        self.assertEqual(snapshot["netbios_name"], snapshot["inventory"]["host"])
        self.assertTrue(any(row.get("source") in {"registry", "user_registry", "msi"}
                            for row in snapshot["inventory"]["software"]))
        self.assertEqual(snapshot["inventory"]["software_coverage"]["files"]["status"], "not_configured")
        self.assertIn("if ($result.host -ne $inventory.host) { throw 'Unexpected host identity.' }",
                      script.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
