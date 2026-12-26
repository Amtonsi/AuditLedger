from copy import deepcopy
from hashlib import sha256
from importlib import import_module
from pathlib import Path
import tempfile
from zipfile import ZipFile
from unittest import TestCase

smoke = import_module("scripts.acceptance.staged-package-smoke")


class StagedPackageTests(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.seed = Path(temp.name)
        self.zip = self.seed / "fstec-scanoval.zip"
        self.parts = []
        with ZipFile(self.zip, "w") as archive:
            for index in (1, 2):
                filename = f"part{index}.xml"
                content = (f'<fixture xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" '
                           f'number="{index}">' + "<definition/>" * 21 + "</fixture>").encode()
                archive.writestr(filename, content)
                self.parts.append({"filename": filename, "sha256": sha256(content).hexdigest(),
                                   "published_date": "2026-01-01", "part": index, "records": 21})
        (self.seed / "seed.xml").write_bytes(b"<seed/>")
        self.manifest = {
            "catalogs": {"bdu": {"records": 31}, "bda": {"records": 12}, "cve": {"records": 151}},
            "oval": {"fixture": {"platform": "windows", "file": "seed.xml", "rules": 2}},
            "fstec_oval": {"records": 42, "sha256": sha256(self.zip.read_bytes()).hexdigest(),
                           "published_date": "2026-01-01", "file": self.zip.name},
        }
        self.imported = deepcopy(self.manifest["catalogs"])
        self.imported.update(oval={"fixture": {"profile": "fixture", "platform": "windows",
                                               "records": 2, "sha256": sha256(b"<seed/>").hexdigest()}},
                             fstec_oval={**self.manifest["fstec_oval"], "parts": self.parts})

    def test_checks_native_payload_before_starting_local_services(self):
        from unittest.mock import patch

        server = self.seed / "auditledger-server.exe"
        for name in ("auditledger-server.exe", "audit-worker.exe", "audit_worker.dll", "postgres/bin/pg_ctl.exe",
                     "postgres/bin/postgres.exe", "postgres/bin/psql.exe", "catalogs/manifest.json", "age/age.exe"):
            path = self.seed / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(b"fixture")
        expected = sha256(b"fixture").hexdigest()
        with patch.object(smoke.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "complete"):
                smoke.verify_native_payload(self.seed, expected)
            (self.seed / "auditledger").mkdir()
            (self.seed / "auditledger/windows_rpc.ps1").write_bytes(b"script")
            with self.assertRaisesRegex(ValueError, "checksum"):
                smoke.verify_native_payload(self.seed, "0" * 64)
            run.assert_not_called()
            run.side_effect = smoke.subprocess.CalledProcessError(1, "native-payload-smoke")
            with self.assertRaises(smoke.subprocess.CalledProcessError):
                smoke.verify_native_payload(self.seed, expected)
            run.side_effect = None
            self.assertEqual(expected, smoke.verify_native_payload(self.seed, expected.upper()))
            run.assert_called_with([server, "native-payload-smoke"], check=True, timeout=60)

    def check(self, installed):
        return smoke.check_catalogs(self.manifest, installed, self.seed)

    def test_extra_temporary_file_in_the_seed_fails_during_import(self):
        files = {"files": ["seed.xml", self.zip.name]}
        (self.seed / "manifest.json").write_bytes(b"{}")
        before = smoke.seed_layout(self.seed, files)
        (self.seed / "seed.xml").write_bytes(b"changed size")
        self.assertNotEqual(before, smoke.seed_layout(self.seed, files))
        (self.seed / ".cve-inner-test.tmp").write_bytes(b"scratch")
        with self.assertRaisesRegex(RuntimeError, "file list"):
            smoke.seed_layout(self.seed, files)

    def test_checks_each_part_against_the_archive(self):
        for change in ({"part": 1}, {"filename": "part1.xml"}, {"records": 20}, {"records": True},
                       {"published_date": "2026-01-02"}, {"sha256": "0" * 64}):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                bad = deepcopy(self.imported)
                bad["fstec_oval"]["parts"][1].update(change)
                self.check(bad)
        with self.assertRaises(RuntimeError):
            bad = deepcopy(self.imported)
            bad["fstec_oval"]["parts"][0]["records"] += 1
            bad["fstec_oval"]["parts"][1]["records"] -= 1
            self.check(bad)
        self.parts.pop()
        with self.assertRaises(RuntimeError):
            self.check(self.imported)

    def test_rejects_an_altered_profile_or_archive(self):
        for filename in ("seed.xml", self.zip.name):
            with self.subTest(filename=filename), self.assertRaises(RuntimeError):
                file = self.seed / filename
                original = file.read_bytes()
                try:
                    file.write_bytes(b"modified")
                    self.check(self.imported)
                finally:
                    file.write_bytes(original)

    def test_compares_counts_and_profiles_without_keeping_raw_records(self):
        result = self.check(self.imported)
        self.assertEqual(result["catalogs"], {"bdu": 31, "bda": 12, "cve": 151})
        self.assertEqual(result["oval_profiles"], ["fixture"])
        self.assertEqual(result["fstec_oval"]["parts"], 2)

    def test_no_pass_for_empty_partial_or_inconsistent_imports(self):
        for source, field, value in (
            ("bdu", "records", 30), ("bda", "records", 0), ("cve", "records", "151"),
            ("fstec_oval", "sha256", "b" * 64), ("fstec_oval", "parts", []),
            ("fstec_oval", "published_date", "2026-01-02"), ("fstec_oval", "records", 41),
        ):
            with self.subTest(source=source, field=field), self.assertRaises(RuntimeError):
                bad = deepcopy(self.imported)
                bad[source][field] = value
                self.check(bad)
        with self.assertRaises(RuntimeError):
            self.check({**self.imported, "oval": {}})
