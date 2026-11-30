import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from auditledger import oval_fstec, oval_profiles
from auditledger.sources.base import CatalogError


class FstecTests(unittest.TestCase):
    def archive(self, path, numbers, day=11):
        with ZipFile(path, "w") as archive:
            for number in numbers:
                archive.writestr(f"AllForFSTEC_2026_11_{day}_create_sign_part{number}.xml", f"""<oval_definitions
                    xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                    xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5"
                    xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
                    <generator><c:schema_version>5.11</c:schema_version>
                      <c:timestamp>2026-11-{day}T11:08:01</c:timestamp></generator>
                    <definitions><definition id="oval:test.fstec:def:{number}" version="1" class="vulnerability"/>
                    </definitions><ds:Signature/></oval_definitions>""")
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def test_multipart_profile_resolution_and_bad_update_preserve_active(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            first, bad = root / "first.zip", root / "bad.zip"
            checksum = self.archive(first, (2, 1))
            with self.assertRaises(CatalogError):
                oval_fstec.import_archive(first, root, expected_sha256="1" * 64)
            edition = oval_fstec.import_archive(first, root, expected_sha256=checksum)
            self.assertEqual(edition["records"], 2)
            self.assertEqual(edition["verification"], "pinned-sha256")
            self.assertFalse(edition["xml_signatures_verified"])
            p = edition["parts"][0]
            raw, provenance = oval_profiles.resolve(root, p["profile"], p["sha256"], "windows")
            self.assertIn(b"oval:test.fstec:def:1", raw)
            self.assertEqual(provenance["source_sha256"], checksum)
            wrong = self.archive(bad, (1,), day=12)
            with self.assertRaises(CatalogError):
                oval_fstec.import_archive(bad, root, expected_sha256=wrong)
            self.assertEqual(oval_fstec.active(root)["sha256"], checksum)
