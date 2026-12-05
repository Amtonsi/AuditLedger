import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "acceptance" / "check-vm-range.py"


class RangeAcceptanceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.targets = ["192.0.2.10", "192.0.2.11"]
        self.report = {
            "operation_status": "completed", "exit_code": 0,
            "coverage": {"scheduled": 2, "checked": 2, "discovered": 2, "received": 2},
            "targets": {ip: {"status": "complete", "snapshot": True} for ip in self.targets},
            "exports": {},
        }
        for format_name in ("pdf", "xml", "html"):
            name = f"range.{format_name}.age"
            data = b"age-encryption.org/v1\n" + format_name.encode()
            (self.directory / name).write_bytes(data)
            self.report["exports"][format_name] = {
                "name": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            }

    def verify(self):
        result = self.directory / "result.json"
        result.write_text(json.dumps(self.report), encoding="utf-8")
        return subprocess.run([sys.executable, SCRIPT, result, *self.targets], capture_output=True,
                              text=True, timeout=10, check=False)

    def test_accepts_complete_result_and_rejects_changed_export(self):
        self.assertEqual(self.verify().returncode, 0)
        with (self.directory / "range.pdf.age").open("ab") as pdf:
            pdf.write(b"changed")
        rejected = self.verify()
        self.assertEqual(rejected.returncode, 1)
        self.assertIn("pdf: archive differs", rejected.stdout)

    def test_completed_job_with_a_partial_snapshot_fails(self):
        self.report["coverage"]["discovered"] = 1
        self.report["targets"][self.targets[1]]["status"] = "partial"
        rejected = self.verify()
        self.assertEqual(rejected.returncode, 1)
        self.assertIn("discovered: expected 2, found 1", rejected.stdout)
        self.assertIn("192.0.2.11: no complete inventory snapshot", rejected.stdout)
