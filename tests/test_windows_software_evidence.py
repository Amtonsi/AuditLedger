"""Check the evidence fields shared with the native Windows snapshot importer."""
import json
import unittest

from auditledger import managed_inventory


def inventory(rows, **coverage):
    facts = {"platform": "windows", "host": "fixture", "os": "Windows 10",
             "release": "10.0.19045", "build": "19045", "architecture": "x64",
             "role": "workstation", "software": rows, "software_coverage": coverage}
    return managed_inventory.windows_report(json.dumps(facts).encode())


class SoftwareEvidenceTests(unittest.TestCase):
    def test_install_location_requires_an_explicit_machine_registry_capability(self):
        row = {"name": "Example", "source": "registry", "reference": "key", "registry_view": 32,
               "install_location": r"C:\Example", "value": "1.0", "install_home": "home"}
        for capabilities, valid in [(["other", "install_location", "install_location"], True),
                                    ([], False), ("install_location", False), ([True], False),
                                    ({"install_location": True}, False), (None, False)]:
            with self.subTest(capabilities=capabilities):
                report = inventory([row], registry={"capabilities": capabilities})
                registry = report["software_coverage"]["registry"]
                self.assertEqual(registry.get("capabilities"), ["install_location"] if valid else None)
                saved, = report["software"][0]["evidence"]
                self.assertEqual(saved.get("install_location"), row["install_location"] if valid else None)
                for field in ("value", "install_home", "registry_view"):
                    self.assertEqual(saved[field], row[field])
        for source in ("msi", "files", "user_registry"):
            saved = inventory([{**row, "source": source}], registry={"capabilities": ["install_location"]})
            self.assertNotIn("install_location", saved["software"][0]["evidence"][0])

    def test_file_and_product_versions_are_distinct_and_only_valid_for_files(self):
        row = {"name": "Example", "source": "files", "reference": "example.exe", "value": {},
               "install_home": "   ", "product_version": "A" * 180, "file_version": " 1.0 "}
        report = inventory([row, {**row, "file_version": "2.0"}, row, {**row, "source": "msi"}])
        files, application = report["software"]
        self.assertEqual((files["kind"], application["kind"]), ("file", "application"))
        v1, v2 = files["evidence"]
        other, = application["evidence"]
        self.assertEqual(v1["product_version"], "A" * 160)
        self.assertEqual((v1["file_version"], v2["file_version"]), ("1.0", "2.0"))
        self.assertEqual(other, {"source": "msi", "reference": "example.exe"})
        self.assertNotIn("value", v1)
        self.assertNotIn("install_home", v1)

    def test_msi_diagnostics_preserve_only_typed_bounded_properties(self):
        valid = [{"property": name, "native_status": status} for name, status in (
            ("InstallState", 0), ("InstalledProductName", 1605), ("VersionString", 5),
            ("Publisher", 2**32 - 1))]
        invalid = [None, {}, {"property": "ProductCode", "native_status": 0},
                   {**valid[0], "message": "PRIVATE"}, {"property": [], "native_status": 5}]
        invalid += [{**valid[0], "native_status": code} for code in (False, "5", 5.0, -1, 2**32)]
        result = managed_inventory.windows_coverage({"msi": {
            "status": "partial", "failures": valid + invalid, "failures_dropped": 0}})["msi"]
        self.assertEqual(result["failures"], valid)
        self.assertEqual(result["failures_dropped"], 0)
        self.assertNotIn("PRIVATE", str(result))
        for previous, expected in [(2, 10), (-1, 8), (False, 8), (2**32 - 1, 2**32 - 1), (2**32, 8)]:
            with self.subTest(previous=previous):
                result = managed_inventory.windows_coverage({"msi": {
                    "status": "unavailable", "failures": valid * 10, "failures_dropped": previous}})["msi"]
                self.assertEqual(result["failures"], valid * 8)
                self.assertEqual(result["failures_dropped"], expected)
        self.assertEqual(managed_inventory.windows_coverage({"msi": {
            "status": "complete", "records": 3}})["msi"], {"status": "complete", "records": 3})
