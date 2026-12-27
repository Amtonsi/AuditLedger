"""The strict archive comparator must not confuse omitted facts with agreement."""
import copy
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from auditledger import windows_audit
from scripts.acceptance import compare_windows_software as tool


REG = r"HKEY_LOCAL_MACHINE\SOFTWARE\PRIVATE!Setting"
FILE = r"C:\PRIVATE\File.dll"
TIME = "2026-01-01T10:00:00.0000001Z"


def encode(value):
    return json.dumps(value).encode()


def pair():
    values = {
        "build": {"build": "22631", "revision": 2},
        "servicing": {"packages": [], "reboot_pending": False},
        "password_policy": {"values": {"minimum": 10}},
        "firewall": {"profiles": [{"enabled": True}]},
        "smb": {"server_sign": True, "client_sign": True},
        "defender": {"realtime": True},
        "remote_desktop": {"enabled": False, "nla": True},
        "secure_boot": {"enabled": True},
        "disk_protection": {"volumes": []},
        "uac": {"enabled": True},
        "hardware": {"memory": 4096, "processors": [{"model": "PRIVATE"}], "disks": [], "interfaces": []},
        "services": {"entries": [{"name": "PRIVATE_SERVICE"}]},
        "tcp": {"entries": []},
        "udp": {"entries": []},
        "system_files": {"folders": [], "files": []},
        "local_accounts": {"accounts": []},
        "processes": {"entries": [{"pid": 7, "path": FILE}], "total": 1},
    }
    assert set(values) == set(windows_audit.SECTIONS)
    sections = {key: {"status": "collected", "value": value} for key, value in values.items()}
    source = {
        "host": "PRIVATE_HOST", "platform": "windows", "release": "10.0.22631", "build": "22631",
        "architecture": "64-bit", "os": "Windows 11 Pro", "revision": 2, "product_type": 1,
        "role": "workstation", "software": [{"source": key, "name": "PRIVATE_PRODUCT",
                                             "reference": "PRIVATE_REFERENCE"} for key in tool.SOURCES],
        "software_coverage": {key: {"status": "complete", "records": 1} for key in tool.SOURCES},
        "updates": ["PRIVATE_UPDATE"], "warnings": [], "partial": False,
        "registry_facts": {REG: [{"windows_view": "32_bit", "status": "absent"},
                                 {"windows_view": "64_bit", "status": "complete", "type": "reg_sz",
                                  "value": "PRIVATE_VALUE"}]},
        "textfilecontent54": {FILE: {"status": "complete", "lines": ["PRIVATE_TEXT", "other"]}},
    }
    top = {"format": "auditledger-windows-offline/1", "platform": "windows",
           "captured_at": TIME, "inventory": source, "sections": sections}
    direct = copy.deepcopy(source)
    direct.update(rpc_sections=copy.deepcopy(sections), facts_captured_at="2026-01-01T13:00:00.00000010+03:00")
    return top, direct


def report(top, direct):
    return tool.compare(encode(top), encode(direct), require_inventory=True)["inventory"]


class StrictInventoryTests(unittest.TestCase):
    def test_legacy_xp_keeps_a_missing_appx_report_distinct_from_explicit_inapplicability(self):
        top, direct = pair()
        for source in (top["inventory"], direct):
            source.update(os="Windows XP Professional", release="5.1.2600", build="2600",
                          architecture="x86", service_pack=3)
            source["software"] = [row for row in source["software"] if row["source"] != "appx"]
            source["software_coverage"]["appx"] = {"status": "not_applicable", "records": 0}
        for sections in (top["sections"], direct["rpc_sections"]):
            sections["build"]["value"]["build"] = "2600"
            for name in ("servicing", "secure_boot", "uac", "disk_protection"):
                del sections[name]
        del top["inventory"]["software_coverage"]["appx"]
        with self.assertRaises(ValueError):
            tool.compare(encode(top), encode(direct))
        for expected in ("not_applicable", "missing"):
            full = tool.compare(encode(top), encode(direct), require_inventory=True)
            self.assertEqual(full["sources"]["appx"]["agent_status"], "missing")
            self.assertEqual(full["sources"]["appx"]["agentless_status"], expected)
            self.assertFalse(full["sources"]["appx"]["scope_equal"])
            self.assertFalse(full["sources"]["appx"]["limits_equal"])
            self.assertFalse(full["all_sources_complete"])
            self.assertFalse(full["exact_observations"])
            self.assertFalse(full["inventory"]["complete_match"])
            self.assertEqual(full["inventory"]["sections"]["missing_both"], 4)
            self.assertEqual(full["total"]["equal"], 5)
            direct["software_coverage"].pop("appx", None)
        direct["software"].append({"source": "appx", "name": "PRIVATE", "reference": "PRIVATE"})
        with self.assertRaises(ValueError):
            report(top, direct)
        direct["software"].pop()
        del direct["software_coverage"]["msi"]
        with self.assertRaises(ValueError):
            report(top, direct)

    def test_modern_platform_still_requires_coverage_for_every_source(self):
        top, direct = pair()
        direct["software"] = [row for row in direct["software"] if row["source"] != "appx"]
        del direct["software_coverage"]["appx"]
        with self.assertRaises(ValueError):
            report(top, direct)

    def test_default_unchanged_and_strict_counts_compare_typed_observations(self):
        top, direct = pair()
        direct["registry_facts"][REG].reverse()
        direct["software"].reverse()
        base = tool.compare(encode(top), encode(direct))
        self.assertNotIn("inventory", base)
        full = tool.compare(encode(top), encode(direct), require_inventory=True)
        self.assertNotIn("PRIVATE", json.dumps(full))
        inv = full.pop("inventory")
        self.assertEqual(full, base)
        self.assertTrue(inv["complete_match"])
        self.assertFalse(inv["same_state_proven"])
        self.assertEqual(inv["sections"]["complete"], 17)
        self.assertEqual(inv["sections"]["equal"], 17)
        self.assertEqual(inv["registry_facts"]["equal"], 2)
        self.assertEqual(inv["textfilecontent54"]["equal"], 1)
        self.assertTrue(inv["time"]["equal"])

    def test_missing_partial_and_unavailable_are_independent_of_raw_equality(self):
        for status in ("missing", "partial", "unavailable", "not_applicable", "empty"):
            with self.subTest(status=status):
                top, direct = pair()
                for sections in (top["sections"], direct["rpc_sections"]):
                    if status == "missing":
                        del sections["tcp"]
                    elif status == "partial":
                        sections["tcp"]["status"] = status
                    elif status == "empty":
                        sections["tcp"]["value"] = {}
                    else:
                        sections["tcp"] = {"status": status}
                inv = report(top, direct)
                self.assertFalse(inv["complete_match"])
                self.assertEqual(inv["sections"]["complete"], 16)
                row = inv["sections"]["by_section"]["tcp"]
                self.assertEqual(row["agent_status"], "collected" if status == "empty" else status)
                if status == "missing":
                    self.assertEqual(inv["sections"]["equal"], 16)
                    self.assertFalse(row["value_equal"])
        top, direct = pair()
        del direct["rpc_sections"]
        inv = report(top, direct)
        self.assertEqual(inv["sections"]["agent_only"], 17)
        self.assertEqual(inv["sections"]["agentless"], 0)
        self.assertFalse(inv["complete_match"])

    def test_platform_can_explain_explicit_inapplicability_but_cannot_create_a_report(self):
        top, direct = pair()
        for source in (top["inventory"], direct):
            source.update(os="Windows 7 Pro", release="6.1.7601", build="7601", service_pack=1)
        for sections in (top["sections"], direct["rpc_sections"]):
            sections["secure_boot"] = {"status": "not_applicable"}
        self.assertTrue(report(top, direct)["sections"]["by_section"]["secure_boot"]["complete"])
        del direct["rpc_sections"]["secure_boot"]
        self.assertFalse(report(top, direct)["sections"]["by_section"]["secure_boot"]["complete"])

    def test_raw_aggregate_never_discloses_which_control_path_or_value_changed(self):
        top, direct = pair()
        direct["rpc_sections"]["uac"]["value"]["enabled"] = 1
        direct["rpc_sections"]["tcp"]["reason"] = "PRIVATE_DETAIL"
        direct["registry_facts"][REG][1]["value"] = "PRIVATE_OTHER"
        direct["textfilecontent54"][FILE]["lines"].reverse()
        direct["software_coverage"]["msi"]["PRIVATE_FIELD"] = "PRIVATE_DETAIL"
        inv = report(top, direct)
        self.assertNotIn("PRIVATE", json.dumps(inv))
        self.assertFalse(inv["complete_match"])
        self.assertEqual(inv["sections"]["different"], 2)
        self.assertFalse(inv["sections"]["by_section"]["uac"]["value_equal"])
        self.assertEqual(inv["registry_facts"]["equal"], 1)
        self.assertEqual(inv["textfilecontent54"]["equal"], 0)
        self.assertFalse(inv["controls"]["match"])

    def test_paths_and_view_bindings_matter_and_unavailable_is_not_absent(self):
        for field, key in (("registry_facts", REG), ("textfilecontent54", FILE)):
            top, direct = pair()
            direct[field][key + "2"] = direct[field].pop(key)
            self.assertEqual(report(top, direct)[field]["equal"], 0)
            for source in (top["inventory"], direct):
                source[field] = {key: ([{"windows_view": "64_bit", "status": "unavailable"}]
                                       if field == "registry_facts" else {"status": "unavailable"})}
            self.assertFalse(report(top, direct)["complete_match"])
        top, direct = pair()
        for row in direct["registry_facts"][REG]:
            row["windows_view"] = "32_bit" if row["windows_view"] == "64_bit" else "64_bit"
        self.assertEqual(report(top, direct)["registry_facts"]["equal"], 0)

    def test_outer_identity_controls_are_compared_without_reporting_the_names(self):
        top, direct = pair()
        top.update(dns_name="PRIVATE_HOST.example", netbios_name="PRIVATE_HOST")
        inv = report(top, direct)
        self.assertFalse(inv["complete_match"])
        self.assertEqual(inv["controls"]["agent_only"], 2)
        direct.update(dns_name=top["dns_name"], netbios_name=top["netbios_name"])
        self.assertTrue(report(top, direct)["complete_match"])
        direct["dns_name"] = "PRIVATE_OTHER.example"
        inv = report(top, direct)
        self.assertFalse(inv["complete_match"])
        self.assertNotIn("PRIVATE", json.dumps(inv))

    def test_an_observed_absence_is_distinct_from_an_omission_or_duplicate_view(self):
        top, direct = pair()
        for source in (top["inventory"], direct):
            source["textfilecontent54"][FILE] = {"status": "absent"}
        self.assertTrue(report(top, direct)["complete_match"])
        direct["registry_facts"][REG].append(direct["registry_facts"][REG][0])
        with self.assertRaises(ValueError):
            report(top, direct)

    def test_unreported_and_empty_fact_sets_do_not_provide_positive_evidence(self):
        for field in ("registry_facts", "textfilecontent54"):
            top, direct = pair()
            del direct[field]
            self.assertFalse(report(top, direct)["complete_match"])
            del top["inventory"][field]
            inv = report(top, direct)
            self.assertFalse(inv[field]["declared"])
            self.assertFalse(inv[field]["complete_match"])
            self.assertEqual(inv["complete_match"], field == "textfilecontent54")
            direct[field] = top["inventory"][field] = {}
            inv = report(top, direct)
            self.assertTrue(inv[field]["declared"])
            self.assertFalse(inv["complete_match"])
            self.assertEqual(inv[field]["agent_status"], "empty")

    def test_incomplete_control_flags_and_forged_counts_block_success(self):
        changes = (lambda d: d.update(partial=True),
                   lambda d: d.update(warnings=["updates_truncated"]),
                   lambda d: d["software_coverage"]["msi"].update(status="partial"),
                   lambda d: d["software_coverage"]["msi"].update(records_source="observed_rows"),
                   lambda d: d["software_coverage"]["files"].update(access_denied=1, errors=0),
                   lambda d: d["software_coverage"]["msi"].update(contexts={
                       "machine": {"status": "complete", "records": 2},
                       "users": {"status": "complete", "records": 0}}),
                   lambda d: d["rpc_sections"]["processes"]["value"].update(enumeration="partial"),
                   lambda d: d["rpc_sections"]["processes"]["value"].update(total=2))
        for index, change in enumerate(changes):
            with self.subTest(change=index):
                top, direct = pair()
                change(direct)
                top["sections"] = direct["rpc_sections"]
                top["inventory"] = {k: v for k, v in direct.items() if k not in ("rpc_sections", "facts_captured_at")}
                self.assertFalse(report(top, direct)["complete_match"])

    def test_complete_msi_requires_consistent_contexts_and_no_failure(self):
        for field, value in (("hresult", -2147467259), ("failed_operation", "ProductsEx"),
                             ("fallback", "Installer.Products"), ("contexts", {
                                 "machine": {"status": "complete", "records": 1, "enumerated": 0},
                                 "users": {"status": "complete", "records": 0}})):
            with self.subTest(field=field):
                top, direct = pair()
                for src in (top["inventory"], direct):
                    src["software_coverage"]["msi"][field] = value
                self.assertFalse(report(top, direct)["complete_match"])
        for change, expected in (({}, True), ({"hresult": 0, "query_ok": 1, "enumerated": 2}, True),
                                 ({"query_ok": 0}, False), ({"query_errors": 1}, False),
                                 ({"status": "partial"}, False), ({"hresult": -2147467259}, False)):
            with self.subTest(change=change):
                top, direct = pair()
                for src in (top["inventory"], direct):
                    src["software_coverage"]["msi"]["contexts"] = {
                        "machine": {"status": "complete", "records": 1, **change},
                        "users": {"status": "complete", "records": 0}}
                self.assertIs(report(top, direct)["complete_match"], expected)

    def test_equal_malformed_application_facts_are_not_complete(self):
        for key, value, valid in (("java_home", None, True), ("java_home", 3, False),
                                  ("program_files", {"directory": r"C:\PRIVATE", "directory_x86": None}, True),
                                  ("nodejs_packages", {"status": "complete"}, True),
                                  ("nodejs_packages", {"status": "typo"}, False),
                                  ("nodejs_packages", {"status": "complete", "errors": 1}, False),
                                  ("nodejs_home", {"status": "complete", "native": None}, False)):
            with self.subTest(key=key, value=value):
                top, direct = pair()
                for src in (top["inventory"], direct):
                    src[key] = value
                self.assertTrue(tool.compare(encode(top), encode(direct))["exact_observations"])
                self.assertIs(report(top, direct)["complete_match"], valid)

    def test_equal_status_does_not_override_contradictory_section_evidence(self):
        for key, value, valid in (
            ("build", {"build": 22631}, True), ("build", {"build": "22000"}, False),
            ("build", {"build": 22631, "revision": 0}, False),
            ("smb", {"entries": []}, False), ("smb", {"client_sign": True}, False),
            ("remote_desktop", {"enabled": True}, False),
            ("remote_desktop", {"enabled": True, "nla": 0}, False),
            ("uac", {"status": "unavailable", "value": {}}, False),
            ("system_files", {"folders": [], "files": [{"status": "skipped"}]}, False),
            ("system_files", {"folders": [], "files": [{"status": "absent"}]}, True),
            ("processes", {"entries": [{"pid": 7, "path": FILE}]}, True),
            ("processes", {"entries": [{"pid": 4, "path_status": "not_applicable"}]}, True),
            ("processes", {"entries": [], "enumeration": "partial"}, False),
            ("processes", {"entries": [{"pid": 7, "path_status": "unavailable"}]}, False),
            ("processes", {"entries": [{"pid": 7, "path": FILE, "path_status": "unavailable"}],
                           "total": 1}, False),
            ("processes", {"entries": [{"pid": 7, "path": FILE}], "total": 1,
                           "missing_executable_path": [7]}, False),
        ):
            with self.subTest(key=key, value=value):
                top, direct = pair()
                for sections in (top["sections"], direct["rpc_sections"]):
                    sections[key]["value"] = value
                result = report(top, direct)
                self.assertEqual(result["sections"]["equal"], 17)
                self.assertIs(result["sections"]["by_section"][key]["complete"], valid)
                self.assertIs(result["complete_match"], valid)

    def test_explicit_collection_failures_and_inconsistent_time_sources(self):
        for reason in ("timeout", "read_error", "access_denied", "partial"):
            with self.subTest(reason=reason):
                top, direct = pair()
                for sections in (top["sections"], direct["rpc_sections"]):
                    sections["smb"]["reason"] = reason
                self.assertFalse(report(top, direct)["complete_match"])
        for source_a, source_b, expected in (("unknown", "unknown", False), ("reported", "reported", True),
                                             ("agent", "other", False)):
            with self.subTest(source_a=source_a, source_b=source_b):
                top, direct = pair()
                top["facts_time_source"] = source_a
                direct["facts_time_source"] = source_b
                self.assertIs(report(top, direct)["complete_match"], expected)

    def test_directory_totals_follow_the_returned_references(self):
        for expected, valid in (((1, 0), True), ((0, 1), False), ((1, 1), False), ((0, 0), False)):
            with self.subTest(expected=expected):
                top, direct = pair()
                for src in (top["inventory"], direct):
                    next(row for row in src["software"] if row["source"] == "files")["reference"] = FILE
                    src["software_coverage"]["files"].update(
                        scope="wmi_directories", directories=[
                            {"path": path, "status": "collected", "records": count}
                            for path, count in zip((r"C:\private", r"C:\PRIVATE\other"), expected)])
                self.assertIs(report(top, direct)["complete_match"], valid)

    def test_drive_roots_and_wmi_directories_can_be_combined(self):
        top, direct = pair()
        for src in (top["inventory"], direct):
            next(row for row in src["software"] if row["source"] == "files")["reference"] = r"C:\Example.dll"
            src["software_coverage"]["files"].update(
                scope="wmi_directories", roots=["C:\\"], directories=[
                    {"path": path, "status": "collected", "records": 0}
                    for path in (r"C:\private", r"C:\PRIVATE\other")])
        self.assertTrue(report(top, direct)["complete_match"])
        for src in (top["inventory"], direct):
            src["software_coverage"]["files"]["roots"] = ["D:\\"]
        self.assertFalse(report(top, direct)["complete_match"])

    def test_missing_received_conflicting_or_different_times_cannot_prove_equivalence(self):
        for change in ({}, {"facts_captured_at": TIME, "facts_time_source": "received"},
                       {"facts_captured_at": "2026-01-01T10:00:00.0000002Z"},
                       {"facts_captured_at": TIME, "captured_at": "2026-01-01T10:00:01Z"}):
            top, direct = pair()
            del direct["facts_captured_at"]
            direct.update(change)
            inv = report(top, direct)
            self.assertFalse(inv["time"]["equal"])
            self.assertFalse(inv["complete_match"])
        top, direct = pair()
        top["facts_time_source"] = "received"
        self.assertFalse(report(top, direct)["complete_match"])
        del top["captured_at"], direct["facts_captured_at"]
        self.assertFalse(report(top, direct)["time"]["equal"])

    def test_invalid_shapes_are_generic_input_errors_in_strict_mode_only(self):
        for field, value in (("rpc_sections", []), ("rpc_sections", {"tcp": None}),
                             ("rpc_sections", {"tcp": {"status": "PRIVATE"}}),
                             ("rpc_sections", {"tcp": {"status": "collected", "value": []}}),
                             ("rpc_sections", {"tcp": {"status": "collected", "value": {"entries": 3}}}),
                             ("rpc_sections", {"processes": {"status": "collected", "value": {"total": True}}}),
                             ("partial", 1), ("facts_captured_at", "PRIVATE"),
                             ("registry_facts", {REG: [True]}),
                             ("textfilecontent54", {FILE: {"status": "complete", "lines": [False]}})):
            with self.subTest(field=field):
                top, direct = pair()
                direct[field] = value
                self.assertTrue(tool.compare(encode(top), encode(direct))["exact_observations"])
                with self.assertRaisesRegex(ValueError, "^Invalid or unrelated Windows inventory inputs$"):
                    report(top, direct)

    def test_strict_cli_exit_codes_no_overwrite_and_no_disclosure(self):
        with TemporaryDirectory() as d, redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
            left, right, output = [Path(d) / name for name in ("PRIVATE_AGENT", "PRIVATE_DIRECT", "PRIVATE_OUT")]
            args = ["--require-inventory", "--snapshot", str(left), "--collector", str(right), "--output", str(output)]
            top, direct = pair()
            left.write_bytes(encode(top))
            right.write_bytes(encode(direct))
            self.assertEqual(tool.main(args), 0)
            original = output.read_bytes()
            self.assertEqual(tool.main(args), 2)
            self.assertEqual(output.read_bytes(), original)
            self.assertNotIn(b"PRIVATE", original)
            del direct["rpc_sections"]
            args[-1] += "2"
            right.write_bytes(encode(direct))
            self.assertEqual(tool.main(args), 1)
            self.assertFalse(json.loads(Path(args[-1]).read_bytes())["inventory"]["complete_match"])
            args[-1] += "3"
            right.write_bytes(b'{"PRIVATE":true,"PRIVATE":false}')
            self.assertEqual(tool.main(args), 2)
            self.assertFalse(Path(args[-1]).exists())
            self.assertNotIn("PRIVATE", stdout.getvalue() + stderr.getvalue())
