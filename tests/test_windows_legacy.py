import json
import tempfile
import unittest
from pathlib import Path

from auditledger import bdu_assessment, folder_snapshots, managed_inventory, windows_audit, windows_platform
from auditledger.model import canonical
from auditledger.sources.base import CatalogError
from auditledger.windows_legacy import COLLECTOR, import_capture


class LegacyWindowsTest(unittest.TestCase):
    def capture(self, source):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "inventory.json")
            path.write_text(json.dumps(source), encoding="utf-8")
            return import_capture(path)

    def test_preserves_legacy_registry_views_and_only_structured_msi_errors(self):
        source = self.xp_capture()
        row = dict(source["software"][0], registry_view=32)
        source["software"] = [row, {**row, "registry_view": 64}, row.copy()]
        diagnostic = {"status": "partial", "records": 3, "errors": 1, "stage": "ProductsEx",
                      "failed_operation": "ProductsEx", "hresult": -2147467259,
                      "fallback": "Installer.Products", "scope": "machine/current-user"}
        source["software_coverage"] = {"msi": {**diagnostic, "message": "private-detail"}}
        report = self.capture(source)
        self.assertEqual(report["software_coverage"]["msi"], diagnostic)
        self.assertEqual([e["registry_view"] for e in report["software"][0]["evidence"]], [32, 64])
        self.assertNotIn("private-detail", json.dumps(report))
        for invalid in (True, "32", -1, 65):
            source["software"] = [{**row, "registry_view": invalid}]
            with self.subTest(invalid=invalid):
                self.assertNotIn("registry_view", self.capture(source)["software"][0]["evidence"][0])

    def test_legacy_msi_errors_limit_coverage_even_when_diagnostics_are_invalid(self):
        # Keep the row count consistent so only the explicit error can limit completeness.
        source = self.xp_capture()
        source["software"] = [
            {"name": f"Example {index}", "version": "2.0", "source": "msi"} for index in range(3)
        ]
        for status, errors, expected in (
            ("partial", 1, "partial"),
            ("unavailable", 1, "unavailable"),
            ("complete", 1, "partial"),
            ("complete", 0, "complete"),
        ):
            for code in (True, [], -(2**31) - 1, 2**32, "0"):
                source["software_coverage"] = {"msi": {
                    "status": status, "records": 3, "errors": errors, "stage": "untrusted", "hresult": code,
                    "failed_operation": ["Product"], "scope": "unknown", "fallback": "untrusted",
                }}
                with self.subTest(status=status, errors=errors, code=code):
                    self.assertEqual(self.capture(source)["software_coverage"]["msi"],
                                     {"status": expected, "records": 3, "errors": errors})

    def test_normalizes_a_windows_xp_capture_without_claiming_os_assessment(self):
        report = self.capture(self.xp_capture())
        self.assertEqual(report["product"], "Windows XP")
        self.assertEqual(report["architecture"], "x86")
        self.assertEqual(report["service_pack"], 3)
        self.assertEqual(report["updates"], ["KB123456"])
        self.assertEqual(report["coverage"]["services"], "unavailable")
        self.assertEqual(report["software"][0]["evidence"][0]["source"], "registry")
        self.assertEqual(report["assessment"], {"os": "not_evaluated", "applications": "not_run"})

    def test_legacy_update_status_reaches_receipt_in_both_formats(self):
        for state in ("collected", "partial", "unavailable"):
            legacy = self.xp_capture()
            legacy.update(updates=[], software_coverage={})
            legacy["coverage"]["updates"] = state
            modern = {"format": folder_snapshots.COLLECTOR, "platform": "windows", "sections": {},
                      "inventory": dict(legacy, os_source="wmi")}
            for source in (legacy, modern):
                with self.subTest(format=source["format"], state=state):
                    report = folder_snapshots.parse(canonical(source), "192.0.2.13")
                    receipt = managed_inventory.inventory_receipt(report, "offline")
                    self.assertEqual(receipt["sections"]["updates"], state)
                    self.assertNotIn("facts_captured_at", report)

    def test_legacy_software_sources_do_not_hide_incomplete_coverage(self):
        source = self.xp_capture()
        source["services"] = [{"name": "test", "display_name": "Example"}]
        source["coverage"]["services"] = "collected"
        source["software"].append({"name": "Example", "source": "services", "reference": "test"})
        source["software_coverage"] = {"msi": {"status": "complete", "records": 3}}
        report = folder_snapshots.parse(canonical(source), "192.0.2.13")
        coverage = report["software_coverage"]
        self.assertEqual(coverage["services"], {"status": "complete", "records": 1})
        self.assertEqual(coverage["msi"], {"status": "partial", "records": 3})
        self.assertEqual(report["warnings"].count("windows_software_incomplete"), 1)
        source["software_coverage"]["services"] = {"status": "unavailable", "records": 0}
        self.assertEqual(self.capture(source)["software_coverage"]["services"]["status"], "unavailable")

    def test_legacy_mixed_and_invalid_rows_mark_only_known_observations(self):
        source = self.xp_capture()
        source["coverage"]["services"] = "collected"
        source["software_coverage"] = {"msi": {"status": "complete", "records": 1}}
        source["software"] = [{"source": "msi", "name": "Test package", "scope": "machine/current-user"}]
        self.assertEqual(self.capture(source)["software_coverage"]["msi"]["status"], "partial")
        source["software"] = [{"source": "registry", "name": "Test package"}, {"name": "invalid"}]
        source["updates"] = ["KB1", None]
        source["services"] = [{"name": "valid"}, {"name": ""}]
        source["local_accounts"] = [{"name": "valid"}, {}]
        report = folder_snapshots.parse(canonical(source), "192.0.2.13")
        receipt = managed_inventory.inventory_receipt(report, "offline")
        self.assertEqual(report["updates"], ["KB1"])
        self.assertEqual(len(report["software"]), 1)
        for name in ("software.registry", "updates", "services", "local_accounts"):
            self.assertEqual(receipt["sections"][name], "partial", name)
        for warning in ("software_rows_invalid", "updates_rows_invalid", "windows_software_incomplete"):
            self.assertIn(warning, report["warnings"])

    def test_legacy_empty_and_unavailable_are_distinct_without_source_counters(self):
        source = self.xp_capture()
        for updates, software, expected in (([], [], "collected"), ([False], [{"name": ""}], "unavailable")):
            with self.subTest(expected=expected):
                report = folder_snapshots.parse(canonical(dict(source, updates=updates, software=software)), "192.0.2.13")
                receipt = managed_inventory.inventory_receipt(report, "offline")
                for section in ("updates", "software.registry"):
                    self.assertEqual(receipt["sections"][section], expected)
                self.assertEqual(receipt["sections"]["software.msi"], "unavailable")
                self.assertEqual(receipt["sections"]["software.appx"], "not_applicable")

    def test_legacy_software_source_coverage_reaches_the_offline_audit(self):
        source = self.xp_capture()
        source["software"].append({"name": "MSI Test", "version": "2.0", "source": "msi"})
        source["software"].append({"name": "Legacy agent", "source": "services", "reference": "LegacyAgent"})
        source["software_coverage"] = {
            "msi": {"status": "complete", "records": 1, "errors": 0},
            "user_registry": {"status": "partial", "records": 0, "profiles": 2, "profiles_unloaded": 1},
            "services": {"status": "complete", "records": 1},
        }
        report = folder_snapshots.parse(canonical(source), "192.0.2.13")
        self.assertEqual(report["software_coverage"]["msi"], {"status": "complete", "records": 1, "errors": 0})
        self.assertEqual(report["software_coverage"]["user_registry"]["profiles_unloaded"], 1)
        self.assertEqual(report["software_coverage"]["user_registry"]["status"], "partial")
        self.assertEqual(report["software_coverage"]["appx"]["status"], "not_applicable")
        self.assertEqual(report["software_coverage"]["files"]["status"], "unavailable")
        self.assertEqual(report["software_coverage"]["services"], {"status": "complete", "records": 1})
        self.assertIn("windows_audit_incomplete", report["warnings"])
        software = next(row for row in report["software"] if row["name"] == "MSI Test")
        self.assertEqual(software["evidence"][0]["source"], "msi")

    def test_xp_reports_controls_absent_from_the_platform_as_not_applicable(self):
        report = folder_snapshots.parse(canonical(self.xp_capture()), "192.0.2.14")
        sections = report["audit"]["sections"]
        for name in ("servicing", "uac", "disk_protection", "secure_boot"):
            self.assertEqual(sections[name], {"status": "not_applicable"}, name)
        self.assertEqual(sections["defender"]["status"], "unavailable")

    def test_legacy_file_walk_keeps_large_counts_and_partial_coverage(self):
        source = self.xp_capture()
        source["software_coverage"] = {"files": {
            "status": "partial", "records": 12_345, "errors": 1, "roots": ["C:\\"],
            "all_local_disks": True, "files_seen": 90_000,
        }}
        report = folder_snapshots.parse(canonical(source), "192.0.2.13")
        files = report["software_coverage"]["files"]
        self.assertEqual(files["status"], "partial")
        self.assertEqual(files["records"], 12_345)
        self.assertEqual(files["files_seen"], 90_000)
        self.assertTrue(files["all_local_disks"])

    def test_differentiates_a_server_that_shares_the_xp_x64_build(self):
        source = self.xp_capture()
        source.update(release="5.2.3790", build="3790", architecture="x64", role="server",
                      os="Microsoft(R) Windows(R) Server 2003 R2 Standard", service_pack=2)
        source["coverage"]["registry64"] = "collected"
        self.assertEqual(self.capture(source)["product"], "Windows Server 2003 R2")
        source["role"] = "workstation"
        with self.assertRaisesRegex(CatalogError, "Сборка и редакция"):
            self.capture(source)

    def test_recognizes_supported_server_versions_and_separates_windows_11(self):
        versions = {
            "6.0.6002": "Windows Server 2008", "6.1.7601": "Windows Server 2008 R2", "6.2.9200": "Windows Server 2012",
            "6.3.9600": "Windows Server 2012 R2", "10.0.14393": "Windows Server 2016",
            "10.0.17763": "Windows Server 2019", "10.0.20348": "Windows Server 2022", "10.0.26100": "Windows Server 2025",
        }
        for version, name in versions.items():
            with self.subTest(version=version):
                source = self.xp_capture()
                source.update(release=version, build=version.split(".")[2], architecture="x64",
                              role="server", os=name, service_pack=0)
                source["coverage"]["registry64"] = "collected"
                self.assertEqual(self.capture(source)["product"], name)
        profile = windows_platform.identify("10.0.26100", "26100", "x64", "workstation", "Microsoft Windows 11 Pro")
        self.assertEqual(profile.product, "Windows 11 Version 24H2")

    def test_controller_marks_local_accounts_not_applicable(self):
        source = self.xp_capture()
        source.update(release="6.3.9600", build="9600", architecture="x64", role="domain_controller",
                      os="Microsoft Windows Server 2012 R2", service_pack=0)
        source["coverage"].update(registry64="collected", local_accounts="not_applicable")
        source["configuration"] = {"smb": {"server_sign": False}, "remote_desktop": {"enabled": True, "nla": None}}
        report = self.capture(source)
        self.assertEqual(report["role"], "domain_controller")
        self.assertEqual(len(report["configuration_findings"]), 1)
        self.assertEqual(report["configuration_findings"][0]["title"], "Подпись SMB не обязательна")
        imported = folder_snapshots.parse(canonical(source), "192.0.2.13")
        self.assertEqual(imported["audit"]["sections"]["local_accounts"], {"status": "not_applicable"})

    def test_cve_and_bdu_require_a_known_revision_and_matching_product(self):
        report = {"os": "Windows 11 Pro", "release": "10.0.26100", "build": "26100",
                  "architecture": "x64", "role": "workstation", "revision": 321,
                  "audit": {"sections": {}}, "software": []}
        affected = {"vendor": "Microsoft", "product": "Windows 11 Version 24H2", "platforms": ["x64-based Systems"],
                    "versions": [{"version": "10.0.26100.0", "lessThan": "10.0.26100.400", "status": "affected"}]}
        cve = {"external_id": "CVE-2026-10000", "containers": [{"origin": "cna", "data": {"affected": [affected]}}]}
        bdu = {"external_id": "BDU:2026-1", "products": [{"children": [
            {"name": "name", "text": "Microsoft Windows 11"}, {"name": "vendor", "text": "Microsoft"},
            {"name": "version", "text": "До 10.0.26100.400"}, {"name": "platform", "text": "x64"},
        ]}]}
        self.assertEqual(windows_audit.evaluate_catalog(report, [cve])[0]["scope"], "os")
        self.assertEqual(len(list(bdu_assessment.bdu_only(bdu_assessment.evaluate(report, [bdu]), set()))), 1)
        for changed in ({"revision": None}, {"revision": 400}, {"role": "server", "os": "Windows Server 2025"}):
            with self.subTest(changed=changed):
                target = {**report, **changed}
                self.assertEqual(windows_audit.evaluate_catalog(target, [cve]), [])
                self.assertEqual(list(bdu_assessment.bdu_only(bdu_assessment.evaluate(target, [bdu]), set())), [])

    def test_evaluates_an_observed_windows_build_absent_from_the_profile_table(self):
        report = {"os": "Microsoft Windows 11 Pro", "release": "10.0.26300", "build": "26300",
                  "architecture": "x64", "role": "workstation", "product_type": 1, "revision": 9974,
                  "display_version": "26H2", "software": [], "audit": {"sections": {}}}
        profile = windows_platform.from_report(report)
        self.assertEqual(profile.product, "Windows 11 Version 26H2")
        self.assertNotIn(26300, windows_platform.CLIENT_BUILDS[(10, 0)])
        self.assertIn("windows 11 version 26h2 for x64-based systems", windows_audit.catalog_names(report))
        affected = {"vendor": "Microsoft", "product": "Windows 11 Version 26H2 for x64-based Systems",
                    "platforms": ["x64-based Systems"],
                    "versions": [{"version": "10.0.26300.0", "lessThan": "10.0.26300.10000", "status": "affected"}]}
        self.assertIsNotNone(windows_audit.windows_range(affected, profile.installed, profile))
        for changed in ({"revision": 10000}, {"display_version": "25H2"}, {"architecture": "arm64"}):
            other = windows_platform.from_report({**report, **changed})
            self.assertIsNone(windows_audit.windows_range(affected, other.installed, other))
        other = windows_platform.from_report({**report, "release": "10.0.29000", "build": "29000"})
        self.assertIsNone(windows_audit.windows_range(affected, other.installed, other))

    def test_requires_the_x64_registry_coverage(self):
        source = self.xp_capture()
        source.update(release="6.1.7601", build="7601", architecture="x64",
                      os="Microsoft Windows 7 Professional", service_pack=1)
        with self.assertRaisesRegex(CatalogError, "статусы сбора"):
            self.capture(source)
        source["coverage"]["registry64"] = "partial"
        self.assertEqual(self.capture(source)["product"], "Windows 7")

    def test_xp_oval_uses_vendor_file_version_and_keeps_indeterminate_states(self):
        source = self.xp_capture()
        source.update(service_pack=2, updates=[], system_files=[{
            "relative_path": "System32\\netapi32.dll", "path": "C:\\WINDOWS\\System32\\netapi32.dll",
            "version": "5.1.2600.2180"}])
        result = self.capture(source)
        item, = result["oval_findings"]
        self.assertEqual(item["id"], "CVE-2008-4250")
        self.assertEqual(result["oval"]["counts"]["true"], 1)
        source["updates"] = ["KB958644"]
        result = self.capture(source)
        self.assertEqual(result["oval_findings"], [])
        self.assertNotIn("true", result["oval"]["counts"])
        source["system_files"][0]["version"] = "5.1.2600.3462"
        self.assertEqual(self.capture(source)["oval"]["counts"]["false"], 1)
        source.update(service_pack=3, updates=[])
        self.assertNotIn("true", self.capture(source)["oval"]["counts"])

    def test_xp_smb_supersedence_does_not_turn_conflicting_facts_into_findings(self):
        source = self.xp_capture()
        source.update(service_pack=2, updates=["KB980232"], system_files=[{
            "relative_path": "System32\\drivers\\mrxsmb.sys",
            "path": "C:\\WINDOWS\\System32\\drivers\\mrxsmb.sys", "version": "5.1.2600.2180"}])
        self.assertEqual(self.capture(source)["oval_findings"], [])
        source["updates"] = []
        result = self.capture(source)
        self.assertEqual({row["id"] for row in result["oval_findings"]}, {"CVE-2008-4037", "CVE-2010-0269"})

    @staticmethod
    def xp_capture():
        return {
            "format": COLLECTOR, "platform": "windows", "host": "test-xp", "role": "workstation",
            "architecture": "x86", "os": "Microsoft Windows XP Professional", "release": "5.1.2600",
            "build": "2600", "service_pack": 3, "updates": ["KB123456", "KB123456"], "services": [],
            "local_accounts": [], "software": [{"name": "Приложение", "version": "1.2.3",
                "vendor": "Test vendor", "source": "registry", "reference": "SOFTWARE\\Uninstall\\Fixture"}],
            "coverage": {"updates": "collected", "services": "unavailable", "local_accounts": "collected",
                         "registry32": "collected"},
        }
