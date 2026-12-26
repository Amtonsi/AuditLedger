"""Offline tests for the common Windows report, including damaged and conflicting facts."""

from copy import deepcopy
import json
from pathlib import Path
from unittest import TestCase, mock

from auditledger import folder_snapshots, managed_collectors, managed_inventory, windows_audit
from auditledger.model import canonical
from auditledger.sources.base import CatalogError


class WindowsImportValidationTests(TestCase):
    def setUp(self):
        fixture = Path(__file__).with_name("fixtures") / "windows_inventory_equivalence.json"
        self.doc = json.loads(fixture.read_text(encoding="utf-8"))
        self.inventory = self.doc["inventory"]
        self.enterContext(mock.patch.object(windows_audit, "reachability", side_effect=AssertionError("offline only")))
        self.enterContext(mock.patch.object(windows_audit, "findings", return_value=[]))

    def offline(self, expected=None):
        return folder_snapshots.parse(canonical(self.doc), "192.0.2.44", expected)

    def rpc(self):
        data = {**self.inventory, "protocol": managed_collectors.INVENTORY_PROTOCOL,
                "rpc_sections": self.doc["sections"]}
        for field in ("dns_name", "netbios_name"):
            if field in self.doc:
                data[field] = self.doc[field]
        return managed_inventory.windows_report(canonical(data), rpc=True)

    def test_paths_and_typed_application_metadata_are_not_lost(self):
        native = {"hive": "HKEY_LOCAL_MACHINE", "key": r"Software\Mozilla\Mozilla Firefox\1.0",
                  "value": r"C:\Example\Browser"}
        user = {"hive": "HKEY_USERS", "key": "Example\\" + native["key"], "value": r"D:\Apps\Browser"}
        node = {"hive": "HKEY_LOCAL_MACHINE", "key": r"SOFTWARE\Node.js", "value": "C:\\Tools\\Node\\"}
        facts = {
            "program_files": {"directory": r"C:\Program Files", "directory_x86": r"C:\Program Files (x86)"},
            "java_home": r"D:\Программы\Java", "thunderbird_home": r"C:\Mail",
            "firefox_home": {"status": "complete", "native": native, "wow64": None, "users": [user]},
            "nodejs_home": {"status": "partial", "native": node, "wow64": None},
            "nodejs_packages": {"status": "unavailable"},
        }
        self.inventory.update(deepcopy(facts))
        self.inventory["program_files"]["irrelevant"] = "ignored"
        self.inventory["nodejs_home"]["native"]["key"] = r"Software\Node.js"
        for parse in (self.offline, self.rpc):
            with self.subTest(parser=parse.__name__):
                report = parse()
                self.assertEqual({key: report.get(key) for key in facts}, facts)
                self.assertNotIn("textfilecontent54", report)

    def test_nested_unicode_paths_are_byte_bounded_and_do_not_allow_traversal(self):
        browser = {"hive": "HKEY_LOCAL_MACHINE", "key": r"Software\Mozilla\Mozilla Firefox\1.0",
                   "value": r"C:\Программы\Браузер"}
        node = {"hive": "HKEY_LOCAL_MACHINE", "key": r"SOFTWARE\Node.js", "value": "D:\\Программы\\Node\\"}
        user = {**browser, "hive": "HKEY_USERS", "key": "Example\\" + browser["key"],
                "value": r"D:\Профили\Мария\Браузер"}
        limit = "D:\\" + "я" * 190 + "x"
        homes = {
            "firefox_home": {"status": "complete", "native": browser, "wow64": {**browser, "value": limit},
                             "users": [user]},
            "nodejs_home": {"status": "complete", "native": node, "wow64": {**node, "value": limit}},
        }
        self.inventory.update(deepcopy(homes))
        for parse in (self.offline, self.rpc):
            report = parse()
            self.assertEqual({key: report[key] for key in homes}, homes)
        for invalid in (limit + "x", limit + "\\", r"D:\Мои\..\Node", r"D:\Мои/../Node", r"D:\Мои\Node:ads",
                        "D:\\Мои\\\x85Node", "D:\\Мои\\\u202eNode", "D:\\Мои\\N\x00ode",
                        r"\\host\Мои\Node", "D:\\Мои\\\\Node", "D:\\Мои\\Node\\\\", "D:\\Мои\\Node."):
            with self.subTest(invalid=repr(invalid[-10:])):
                self.inventory["firefox_home"]["users"][0]["value"] = invalid
                self.inventory["nodejs_home"]["wow64"]["value"] = invalid
                for parse in (self.offline, self.rpc):
                    self.assertFalse(homes.keys() & parse().keys())

    def test_invalid_metadata_is_ignored_without_losing_valid_inventory(self):
        node = {"hive": "HKEY_LOCAL_MACHINE", "key": r"SOFTWARE\Node.js", "value": r"C:\Apps\..\Other"}
        malformed = {
            "program_files": {"directory": None, "directory_x86": "D:\\"},
            "java_home": "D:\\" + "я" * 191, "thunderbird_home": ["wrong type"],
            "firefox_home": {"status": "complete", "native": None, "wow64": None, "users": [None] * 33},
            "nodejs_home": {"status": "partial", "native": node, "wow64": None},
            "nodejs_packages": {"status": "complete", "other": []},
            "textfilecontent54": {r"C:\Example\notes.txt": {"status": "complete", "lines": []}},
        }
        self.inventory.update(malformed)
        for parse in (self.offline, self.rpc):
            with self.subTest(parser=parse.__name__):
                report = parse()
                self.assertFalse(set(malformed) & report.keys())
                self.assertTrue(report["software"])

    def test_compatibility_version_requires_exact_vendor_and_matching_build(self):
        base = {"source": "files", "name": "Example", "reference": r"C:\Example\file.dll",
                "vendor": "Microsoft Corporation", "version": "6.2.22631.7", "product_version": "10.0.22631.5"}
        for fields, normalize in (
            ({}, True), ({"file_version": "6.2.22631.8"}, True),
            ({"vendor": "Example"}, False), ({"product_version": "10.0.22000.7"}, False),
            ({"version": "6.2.22631.4294967296"}, False), ({"version": "6.2.22631.４"}, False),
            ({"version": "6.2.22631.+4"}, False), ({"version": "6.2.22631"}, False),
        ):
            row = {**base, **fields}
            self.inventory["software"] = [row]
            for parse in (self.offline, self.rpc):
                with self.subTest(parser=parse.__name__, fields=fields):
                    package, = parse()["software"]
                    self.assertEqual(package["version"], row["product_version"] if normalize else row["version"])
                    self.assertEqual(package["evidence"][0].get("file_version"),
                                     row.get("file_version", row["version"] if normalize else None))

    def test_unreadable_rows_cannot_erase_the_other_sections(self):
        for name, table in (("services", "entries"), ("local_accounts", "accounts"), ("tcp", "entries"),
                            ("udp", "entries"), ("firewall", "profiles"), ("disk_protection", "volumes"),
                            ("system_files", "folders"), ("system_files", "files")):
            original = self.doc["sections"][name]
            saved = original["value"][table][0]
            for raw in (None, [None, saved], "damaged"):
                self.doc["sections"][name] = {"status": "collected", "value": {table: raw}}
                with self.subTest(name=name, table=table, container=type(raw).__name__):
                    result = self.offline()["audit"]["sections"]
                    self.assertEqual(result[name]["status"], "partial")
                    self.assertEqual(len(result[name]["value"][table]), int(isinstance(raw, list)))
                    if isinstance(raw, list):
                        row = result[name]["value"][table][0]
                        self.assertEqual(canonical({field: row[field] for field in saved}), canonical(saved))
                    self.assertEqual(result["hardware"], self.doc["sections"]["hardware"])
            self.doc["sections"][name] = original

    def test_conflicting_display_versions_do_not_certify_build(self):
        value = self.doc["sections"]["build"]["value"]
        for version, status in (("22H2", "partial"), (" 23h2 ", "collected"), (None, "collected")):
            value["display_version"] = version
            for parse in (self.offline, self.rpc):
                with self.subTest(parser=parse.__name__, version=version):
                    result = parse()["audit"]["sections"]["build"]
                    self.assertEqual(result["status"], status)
                    self.assertEqual(result["value"]["display_version"], version)
                    if status == "partial":
                        self.assertEqual(result["value"], value)

    def test_fqdn_matches_registered_short_name_without_inventing_netbios(self):
        self.doc.pop("netbios_name")
        self.doc.pop("dns_name")
        self.inventory["host"] = "QA-WIN11.Example.Invalid."
        identity = {"dns_name": "qa-win11.example.invalid", "netbios_name": ""}
        for report in (self.offline("QA-WIN11"), self.rpc()):
            self.assertEqual(report["node_identity"], identity)
            self.assertEqual(report["host"], self.inventory["host"])
        with self.assertRaises(CatalogError):
            self.offline("qa-win11.other.invalid")
        self.inventory["host"] = "QA-WIN11.bad_domain"
        with self.assertRaises(CatalogError):
            self.offline("QA-WIN11")

    def test_same_short_label_does_not_merge_competing_full_names(self):
        self.inventory["host"] = "qa-win11.other.invalid"
        for parse in (self.offline, self.rpc):
            with self.subTest(parser=parse.__name__), self.assertRaises(CatalogError):
                parse()
        self.inventory["host"] = "QA-WIN11"
        self.inventory["dns_name"] = "qa-win11.other.invalid"
        with self.assertRaises(CatalogError):
            self.offline("QA-WIN11")

    def test_only_readable_rows_can_support_a_complete_receipt(self):
        package = {"source": "registry", "name": "Valid"}
        for software, updates, status, warning in (
            (None, None, "unavailable", "unavailable"),
            ([None, {"name": "No source"}], [None, "  "], "unavailable", "unavailable"),
            ([package, False, {"name": "X", "source": []}], ["KB1", 42], "partial", "rows_invalid"),
            ([package, {"name": " ", "source": "registry"}], ["", "KB1"], "partial", "rows_invalid"),
        ):
            self.inventory.update(software=software, updates=updates)
            self.inventory["software_coverage"]["files"] = {"status": "not_configured"}
            for parse in (self.offline, self.rpc):
                with self.subTest(parser=parse.__name__, status=status):
                    report = parse()
                    receipt = managed_inventory.inventory_receipt(report, "rpc")["sections"]
                    self.assertEqual(receipt["updates"], status)
                    self.assertEqual(receipt["software.registry"], status)
                    self.assertEqual(receipt["software.msi"], status)
                    self.assertEqual(receipt["software.files"], "not_configured")
                    self.assertEqual(report["warnings"].count("updates_" + warning), 1)
                    self.assertEqual(report["warnings"].count("software_" + warning), 1)
                    self.assertEqual(report["updates"], ["KB1"] if status == "partial" else [])
                    self.assertEqual([row["name"] for row in report["software"]],
                                     ["Valid"] if status == "partial" else [])

    def test_explicit_unavailability_preserves_the_failed_source_and_usable_rows(self):
        for warning in ("unavailable", "truncated"):
            self.inventory["warnings"] = ["updates_" + warning, "software_" + warning]
            for with_coverage in (True, False):
                coverage = self.inventory.pop("software_coverage") if not with_coverage else None
                for parse in (self.offline, self.rpc):
                    with self.subTest(warning=warning, parser=parse.__name__, coverage=with_coverage):
                        report = parse()
                        receipt = managed_inventory.inventory_receipt(report, "rpc")["sections"]
                        expected = "unavailable" if warning == "unavailable" else "partial"
                        self.assertEqual(receipt["updates"], expected)
                        if with_coverage:
                            self.assertEqual(receipt["software.registry"], "partial")
                        else:
                            self.assertEqual(receipt["software"], expected)
                        self.assertTrue(report["updates"])
                        self.assertTrue(report["software"])
                if coverage is not None:
                    self.inventory["software_coverage"] = coverage

    def test_scope_in_a_single_application_record_limits_the_entire_source(self):
        for source, scope in (("appx", "current-user"), ("msi", "machine/current-user")):
            for supplied in (scope, "other", None, [], 1):
                self.inventory["software"] = [{"name": "Valid", "source": source, "scope": supplied}]
                self.inventory["software_coverage"][source] = {"status": "complete", "records": 1}
                for parse in (self.offline, self.rpc):
                    with self.subTest(parser=parse.__name__, source=source, valid=supplied == scope):
                        summary = parse()["software_coverage"][source]
                        if supplied == scope:
                            self.assertEqual(summary, {"status": "partial", "scope": scope, "records": 1})
                        else:
                            self.assertEqual(summary, {"status": "complete", "records": 1})

    def test_empty_scope_needs_an_observed_rpc_plan_before_expansion(self):
        row = self.doc["sections"]["system_files"]["value"]["files"][0]
        for scope in (None, "", " ", "\t"):
            for supplied in ([], [row]):
                with self.subTest(scope=scope, count=len(supplied)):
                    value = {"scope": scope, "source": "WMI:CIM_DataFile", "files": supplied}
                    self.doc["sections"]["system_files"] = {"status": "collected", "value": value}
                    first = self.rpc()["audit"]["sections"]["system_files"]
                    if supplied:
                        self.assertEqual(first["status"], "partial")
                        self.assertEqual(first["value"]["scope"], "system_sample")
                        self.assertEqual(len(first["value"]["files"]), 6)
                    else:
                        self.assertEqual(first["value"], value)
                    self.doc["sections"]["system_files"] = deepcopy(first)
                    self.assertEqual(self.rpc()["audit"]["sections"]["system_files"], first)

    def test_installation_metadata_requires_clean_bounded_strings_and_exact_registry_shapes(self):
        allowed = "D:\\" + "a" * 381
        for invalid in ("D:\\a\0b", "C:\\a\tb", "C:\\a\x7f", "C:\\a\x85", allowed + "b", 7):
            self.inventory.update(program_files={"directory": allowed, "directory_x86": invalid},
                                  java_home=invalid, thunderbird_home=invalid)
            with self.subTest(case=type(invalid).__name__):
                report = self.rpc()
                self.assertEqual(set(report["program_files"]), {"directory"})
                self.assertNotIn("java_home", report)
                self.assertNotIn("thunderbird_home", report)
        root = {"hive": "HKEY_USERS", "key": r"Example\Software\Mozilla\Mozilla Firefox\1.0",
                "value": r"C:\App"}
        for invalid in (None, [], {**root, "extra": True}, {**root, "key": root["key"] + r"\subkey"},
                        {**root, "value": r"C:\App\..\Other"}, {**root, "value": "C:\\App\\"}):
            self.inventory["firefox_home"] = {"status": "complete", "native": None, "wow64": None,
                                              "users": [invalid]}
            self.assertNotIn("firefox_home", self.rpc())

    def test_source_cannot_be_complete_when_its_evidence_contradicts_that_status(self):
        for source, contradiction in (
            ("registry", {"limited": True}), ("services", {"errors": 1}),
            ("user_registry", {"profiles_unloaded": 1}), ("registry", {"records": 4}),
            ("registry", {"records": 0}), ("msi", {"native_status": 5}),
            ("files", {"failures_dropped": 1}), ("msi", {"errors": 1, "failed_operation": "ProductsEx"}),
        ):
            for parse in (self.offline, self.rpc):
                with self.subTest(source=source, issue=tuple(contradiction), parser=parse.__name__):
                    before = self.inventory["software_coverage"]
                    self.inventory["software_coverage"] = {
                        **before, source: {"status": "complete", "records": 1, **contradiction},
                    }
                    try:
                        report = parse()
                        limited = report["software_coverage"][source]
                        self.assertEqual(limited["status"], "partial")
                        self.assertEqual(limited["records"], contradiction.get("records", 1))
                        self.assertEqual(report["warnings"].count("windows_software_incomplete"), 1)
                        self.assertEqual(report["software_coverage"]["appx"]["status"], "complete")
                        if "failed_operation" in contradiction:
                            self.assertEqual(limited["failed_operation"], "ProductsEx")
                    finally:
                        self.inventory["software_coverage"] = before

    def test_record_check_counts_input_observations_and_allows_omitted_count(self):
        row = {"name": "Repeated", "source": "registry", "version": "1"}
        self.inventory["software"] = [dict(row, reference="First"), dict(row, reference="Second")]
        for extra, expected in (({}, "complete"), ({"records": 2}, "complete"), ({"records": 1}, "partial")):
            self.inventory["software_coverage"] = {"registry": {"status": "complete", **extra}}
            for parse in (self.offline, self.rpc):
                with self.subTest(records=extra.get("records"), parser=parse.__name__):
                    report = parse()
                    self.assertEqual(report["software_coverage"]["registry"]["status"], expected)
                    self.assertEqual(len(report["software"]), 1)
                    self.assertEqual(len(report["software"][0]["evidence"]), 2)

    def test_omitted_software_limits_only_sources_claiming_positive_counts(self):
        self.inventory.pop("software")
        self.inventory["software_coverage"] = {
            "registry": {"status": "complete", "records": 0},
            "user_registry": {"status": "complete"},
            "appx": {"status": "complete", "records": 1},
            "msi": {"status": "partial", "records": 2},
            "services": {"status": "unavailable", "records": 3},
            "files": {"status": "not_configured"},
        }
        for parse in (self.offline, self.rpc):
            with self.subTest(parser=parse.__name__):
                report = parse()
                coverage = report["software_coverage"]
                self.assertEqual(report["software"], [])
                self.assertEqual(coverage["appx"]["status"], "partial")
                self.assertEqual(coverage["appx"]["records"], 1)
                for source in ("registry", "user_registry", "msi", "services", "files"):
                    self.assertEqual(coverage[source]["status"], self.inventory["software_coverage"][source]["status"])
                self.assertEqual(report["warnings"].count("windows_software_incomplete"), 1)
                self.assertNotIn("software_unavailable", report["warnings"])

    def test_optional_lists_and_repeated_warnings_do_not_create_duplicate_counts(self):
        for key in ("updates", "software"):
            self.inventory.pop(key)
        self.inventory["warnings"] = []
        self.inventory["software_coverage"] = {
            source: {"status": "complete", "records": 0} for source in managed_inventory.WINDOWS_SOURCES
        }
        for count, expected in ((0, []), (1, ["windows_software_incomplete"])):
            self.inventory["software_coverage"]["appx"]["records"] = count
            for parse in (self.offline, self.rpc):
                with self.subTest(parser=parse.__name__, count=count):
                    report = parse()
                    self.assertEqual(report["warnings"], [*expected, "windows_audit_incomplete"])
                    self.assertEqual(report["software_coverage"]["registry"]["status"], "complete")
        self.inventory.update(updates=[None], software=[False],
                              warnings=["updates_unavailable", "software_unavailable"] * 2)
        for parse in (self.offline, self.rpc):
            warnings = parse()["warnings"]
            self.assertEqual(warnings.count("updates_unavailable"), 1)
            self.assertEqual(warnings.count("software_unavailable"), 1)

    def test_identity_precedence_preserves_reported_short_names_and_verified_fqdn(self):
        self.doc.pop("dns_name")
        self.doc.pop("netbios_name")
        self.inventory.update(dns_name="QA-WIN11.EXAMPLE.INVALID.", netbios_name="Inventory")
        self.assertEqual(self.offline()["node_identity"],
                         {"dns_name": "qa-win11.example.invalid", "netbios_name": "INVENTORY"})
        self.doc.update(dns_name="qa-win11.example.invalid", netbios_name="Envelope")
        self.assertEqual(self.offline()["node_identity"],
                         {"dns_name": "qa-win11.example.invalid", "netbios_name": "ENVELOPE"})
        self.inventory["dns_name"] = "nested"
        self.doc["dns_name"] = "outer"
        self.assertEqual(self.offline()["node_identity"]["dns_name"], "outer")
        self.doc.pop("dns_name")
        self.assertEqual(self.offline()["node_identity"]["dns_name"], "nested")
        self.doc.update(dns_name="qa-win11.example.invalid")
        self.inventory["dns_name"] = "qa-win11.other.invalid"
        for expected in (None, "QA-WIN11", "qa-win11.example.invalid", "qa-win11.other.invalid"):
            with self.subTest(expected=expected), self.assertRaises(CatalogError):
                self.offline(expected)
