"""Offline verification using fictitious inventories, including a sensitive marker."""
import copy
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from scripts.acceptance import compare_windows_software as tool


def encode(value):
    return json.dumps(value, ensure_ascii=False).encode()


def pair():
    rows = [{"name": "PRIVATE_PROGRAM", "source": s, "reference": "PRIVATE_REFERENCE",
             "version": "2.0", "scope": "Running" if s == "services" else ""}
            for s in tool.SOURCES if s != "files"]
    entries = {s: {"status": "complete", "records": 1} for s in tool.SOURCES}
    entries["files"] = {"status": "not_configured", "records": 0}
    entries["msi"].update(status="partial", errors=1, scope="machine/current-user", native_status=5)
    agent = {"host": "PRIVATE_HOST", "platform": "windows", "release": "10.0.22631", "build": "22631",
             "architecture": "64-разрядная", "os": "Windows 11 Pro", "revision": 2,
             "product_type": 1, "role": "workstation", "software": rows, "software_coverage": entries,
             "updates": ["PRIVATE_UPDATE", "KB2"], "warnings": []}
    other = copy.deepcopy(agent)
    other["host"] = other["host"].lower()
    other["architecture"] = "64-bit"
    other["software"].reverse()
    other["updates"].reverse()
    del other["software_coverage"]["msi"]["native_status"]
    other["software_coverage"]["msi"]["hresult"] = -2147467259
    return {"format": "auditledger-windows-offline/1", "platform": "windows", "inventory": agent}, other


class SoftwareParityTests(unittest.TestCase):
    def test_matching_services_need_distinct_nonblank_names_to_prove_completeness(self):
        top, direct = pair()
        agent = top["inventory"]
        platform = tool.windows_platform.from_report(agent)
        for entries, expected in (
            ([], True),
            ([{"name": "Example"}], True),
            ([{"name": "Example", "display": "Shared", "state": "Running", "startup": "Auto",
               "identity": "PRIVATE", "binary": None, "unquoted_path": False},
              {"name": "Other", "display": "Shared", "state": None, "pid": 0}], True),
            ([{}], False),
            ([{"display": "Example"}], False),
            ([{"name": None}], False),
            ([{"name": 1}], False),
            ([{"name": " \t"}], False),
            ([{"name": "Example"}, {"name": "Example"}], False),
            ([{"name": "Example", "state": "Running"}, {"name": "EXAMPLE", "state": "Stopped"}], False),
        ):
            with self.subTest(entries=entries):
                section = {"services": {"status": "collected", "value": {"entries": entries}}}
                summary = tool.compare_sections(section, copy.deepcopy(section), platform, agent, direct)
                result = summary["by_section"]["services"]
                self.assertTrue(result["entry_equal"])
                self.assertTrue(result["value_equal"])
                self.assertEqual(summary["equal"], 1)
                self.assertIs(result["complete"], expected)
                self.assertEqual(summary["complete"], int(expected))
                self.assertNotIn("PRIVATE", json.dumps(summary))

    def test_service_name_validation_does_not_normalize_the_compared_rows(self):
        top, direct = pair()
        agent = top["inventory"]
        platform = tool.windows_platform.from_report(agent)
        left = {"services": {"status": "collected", "value": {"entries": [{"name": "Example"}]}}}
        right = {"services": {"status": "collected", "value": {"entries": [{"name": "EXAMPLE"}]}}}
        summary = tool.compare_sections(left, right, platform, agent, direct)
        self.assertEqual(summary["different"], 1)
        self.assertEqual(summary["complete"], 0)
        self.assertFalse(summary["by_section"]["services"]["entry_equal"])
        self.assertFalse(summary["by_section"]["services"]["value_equal"])

    def test_equal_partial_rows_do_not_hide_different_collection_counts(self):
        for key, field in (("msi", "failures_dropped"), ("files", "files_seen"),
                           ("files", "directories_seen"), ("files", "binaries_seen"),
                           ("files", "access_denied"), ("files", "reparse_skipped")):
            with self.subTest(field=field):
                a, b = pair()
                for source in (a["inventory"], b):
                    source["software_coverage"]["files"].update(
                        status="partial", roots=["C:\\"], all_local_disks=True, errors=2)
                    source["software_coverage"][key][field] = 1
                self.assertTrue(tool.compare(encode(a), encode(b))["exact_observations"])
                b["software_coverage"][key][field] = 0
                result = tool.compare(encode(a), encode(b))
                self.assertTrue(result["same_rows"])
                self.assertFalse(result["sources"][key]["limits_equal"])
                self.assertFalse(result["same_limits"])
                self.assertFalse(result["exact_observations"])
                self.assertNotIn("PRIVATE", json.dumps(result))

    def test_appx_not_applicable_is_only_accepted_on_pre_windows_8(self):
        for version, os, arch, status, match in (
            ("5.1.2600", "Windows XP Professional", "x86", "not_applicable", True),
            ("6.1.7601", "Windows 7", "x64", "not_applicable", True),
            ("10.0.22631", "Windows 11", "x64", "not_applicable", False),
            ("10.0.22631", "Windows 11", "x64", "unavailable", False),
        ):
            with self.subTest(version=version, status=status):
                a, b = pair()
                for source in (a["inventory"], b):
                    source.update(release=version, build=version.split(".")[2], os=os, architecture=arch)
                    source["software"] = [r for r in source["software"] if r["source"] != "appx"]
                    source["software_coverage"]["appx"] = {"status": status, "records": 0}
                result = tool.compare(encode(a), encode(b))
                self.assertIs(result["exact_observations"], match)
                self.assertFalse(result["all_sources_complete"])

    def test_equal_raw_paths_still_require_lossless_normalization(self):
        a, b = pair()
        node = {"hive": "HKEY_LOCAL_MACHINE", "key": r"Software\Node.js", "value": "D:\\Программы\\PRIVATE\\"}
        for source in (a["inventory"], b):
            source["nodejs_home"] = {"status": "complete", "native": node, "wow64": None}
        result = tool.compare(encode(a), encode(b))
        self.assertTrue(result["exact_observations"])
        self.assertEqual(result["application_paths_preserved"], {"agent": True, "agentless": True})
        node["value"] = r"D:\Программы\..\PRIVATE"
        result = tool.compare(encode(a), encode(b))
        self.assertEqual(result["application_metadata"]["nodejs_home"], "equal")
        self.assertEqual(result["application_paths_preserved"], {"agent": False, "agentless": False})
        self.assertFalse(result["exact_observations"])
        self.assertNotIn("PRIVATE", json.dumps(result))

    def test_msi_fallback_does_not_invent_a_warning_on_the_other_side(self):
        a, b = pair()
        a["inventory"]["warnings"] = ["msi_ex_unavailable"]
        result = tool.compare(encode(a), encode(b))
        self.assertTrue(result["same_limits"])
        self.assertTrue(result["software_and_updates_match"])
        self.assertFalse(result["same_warnings"])
        self.assertFalse(result["exact_observations"])
        self.assertEqual(result["collection_warnings"], {"agent": ["msi_ex_unavailable"], "agentless": []})
        self.assertEqual(result["warning_counts"]["agent_only"], 1)
        b["warnings"].append("msi_ex_unavailable")
        self.assertTrue(tool.compare(encode(a), encode(b))["exact_observations"])

    def test_warning_messages_are_private_but_comparison_is_strict(self):
        a, b = pair()
        del b["warnings"]
        result = tool.compare(encode(a), encode(b))
        self.assertEqual(result["warnings_reported"], {"agent": True, "agentless": False})
        self.assertFalse(result["same_warnings"])
        self.assertFalse(result["exact_observations"])
        a["inventory"]["warnings"] = ["PRIVATE_A", "PRIVATE_B"]
        for warnings, same in ((["PRIVATE_B", "PRIVATE_A"], True), (["PRIVATE_A", "PRIVATE_C"], False),
                               (["PRIVATE_A", "PRIVATE_B", "PRIVATE_B"], False)):
            b["warnings"] = warnings
            result = tool.compare(encode(a), encode(b))
            self.assertEqual(result["same_warnings"], same)
            self.assertEqual(result["exact_observations"], same)
            self.assertNotIn("PRIVATE", json.dumps(result))
        for value in (None, 0, False, "", "  ", {}, []):
            b["warnings"] = [value]
            with self.assertRaises(ValueError):
                tool.compare(encode(a), encode(b))

    def test_equal_rows_do_not_conceal_reduced_collection(self):
        for warning in ("software_unavailable", "software_truncated", "software_rows_invalid",
                        "updates_unavailable", "updates_truncated", "updates_rows_invalid"):
            with self.subTest(warning=warning):
                a, b = pair()
                b["warnings"].append(warning)
                result = tool.compare(encode(a), encode(b))
                self.assertTrue(result["same_rows"])
                self.assertFalse(result["software_and_updates_match"])
                self.assertFalse(result["exact_observations"])
        a, b = pair()
        b["update_scope"] = "wmi_qfe"
        result = tool.compare(encode(a), encode(b))
        self.assertFalse(result["same_updates"])
        self.assertFalse(result["exact_observations"])

    def test_empty_missing_and_partial_are_distinguishable_without_private_data(self):
        a, b = pair()
        for raw in (a["inventory"], b):
            raw.update(updates=[], java_home=None, program_files={}, nodejs_packages={"status": "unavailable"})
        b["warnings"].extend(["updates_rows_invalid", "PRIVATE_TIP"])
        result = tool.compare(encode(a), encode(b))
        self.assertFalse(result["exact_observations"])
        self.assertEqual((result["updates"]["agent_status"], result["updates"]["agentless_status"]),
                         ("complete", "partial"))
        states = result["application_states"]["agent"]
        self.assertEqual((states["java_home"], states["program_files"], states["nodejs_packages"],
                          states["firefox_home"]), ("null", "empty", "unavailable", "omitted"))
        self.assertNotIn("PRIVATE", json.dumps(result))
        a["inventory"]["warnings"] = ["PRIVATE_TIP", "updates_rows_invalid"]
        self.assertTrue(tool.compare(encode(a), encode(b))["exact_observations"])
        for raw in (a["inventory"], b):
            raw["warnings"] = ["updates_unavailable"]
        result = tool.compare(encode(a), encode(b))
        self.assertEqual(result["updates"]["agent_status"], "unavailable")
        self.assertFalse(result["exact_observations"])

    def test_equal_rows_with_different_enumeration_scope_are_not_equivalent(self):
        for source, extra in (("user_registry", {"profiles_unloaded": 1}),
                              ("registry", {"capabilities": ["install_location"]}),
                              ("files", {"roots": ["PRIVATE_PATH"]})):
            with self.subTest(source=source):
                a, b = pair()
                b["software_coverage"][source].update(extra)
                result = tool.compare(encode(a), encode(b))
                self.assertFalse(result["same_limits"])
                self.assertFalse(result["exact_observations"])
                self.assertNotIn("PRIVATE", json.dumps(result))

    def test_equal_but_overstated_coverage_does_not_pass(self):
        for key, extra in (("user_registry", {"profiles_unloaded": 1}),
                           ("msi", {"native_status": 5}), ("msi", {"failures_dropped": 1})):
            with self.subTest(key=key, extra=extra):
                a, b = pair()
                for data in (a["inventory"], b):
                    data["software_coverage"][key] = {"status": "complete", "records": 1, **extra}
                result = tool.compare(encode(a), encode(b))
                self.assertTrue(result["same_rows"])
                self.assertFalse(result["exact_observations"])
                self.assertFalse(result["all_sources_complete"])
                self.assertEqual(result["overstated_sources"], {"agent": [key], "agentless": [key]})

    def test_matching_partial_inputs_do_not_claim_coverage_or_emit_private_values(self):
        a, b = pair()
        result = tool.compare(encode(a), encode(b))
        self.assertTrue(result["exact_observations"])
        self.assertFalse(result["all_sources_complete"])
        self.assertEqual(result["total"]["equal"], 5)
        self.assertEqual(result["updates"]["equal"], 2)
        self.assertEqual(result["sources"]["msi"]["agent_status"], "partial")
        self.assertNotIn("private", json.dumps(result).lower())

    def test_metadata_differences_do_not_hide_an_exact_software_match(self):
        a, b = pair()
        a["inventory"].update(java_home=None, program_files={"directory": "PRIVATE"})
        b.update(thunderbird_home=None, program_files={"directory": "PRIVATE2"})
        result = tool.compare(encode(a), encode(b))
        self.assertTrue(result["software_and_updates_match"])
        self.assertFalse(result["exact_observations"])
        self.assertEqual(result["application_metadata"],
                         {"java_home": "missing", "thunderbird_home": "extra", "program_files": "different"})
        self.assertNotIn("PRIVATE", json.dumps(result))
        b["java_home"] = None
        self.assertEqual(tool.compare(encode(a), encode(b))["application_metadata"]["java_home"], "equal")

    def test_duplicate_scope_and_typed_values_change_the_result(self):
        for old, new in ((True, 1), (1, 1.0), (None, ""), ("A", "a"), ("1.0", "1.1")):
            with self.subTest(old=old, new=new):
                a, b = pair()
                a["inventory"]["software"][0]["property"] = old
                b["software"][-1]["property"] = new
                result = tool.compare(encode(a), encode(b))
                self.assertEqual(result["total"]["equal"], 4)
                self.assertFalse(result["exact_observations"])
        a, b = pair()
        b["software"].append(b["software"][-1])
        b["software_coverage"]["registry"]["records"] += 1
        result = tool.compare(encode(a), encode(b))
        self.assertEqual(result["total"]["agentless_only"], 1)
        self.assertFalse(result["exact_observations"])
        a, b = pair()
        next(row for row in b["software"] if row["source"] == "services")["scope"] = "Stopped"
        result = tool.compare(encode(a), encode(b))
        self.assertEqual(result["service_state_only"], 1)
        self.assertFalse(result["same_rows"])

    def test_missing_access_identical_empty_lists_and_different_updates_do_not_pass(self):
        a, b = pair()
        b["software_coverage"]["msi"]["scope"] = "unknown"
        self.assertFalse(tool.compare(encode(a), encode(b))["same_limits"])
        a, b = pair()
        b["updates"].append("KB2")
        self.assertFalse(tool.compare(encode(a), encode(b))["same_updates"])
        a, b = pair()
        b["warnings"].append("updates_unavailable")
        self.assertFalse(tool.compare(encode(a), encode(b))["exact_observations"])
        a, b = pair()
        for inventory in (a["inventory"], b):
            inventory["software"] = []
            for status in inventory["software_coverage"].values():
                status.update(records=0, status="unavailable")
        result = tool.compare(encode(a), encode(b))
        self.assertTrue(result["same_rows"])
        self.assertFalse(result["exact_observations"])

    def test_input_validation_rejects_unrelated_or_ambiguous_inventories(self):
        for key, value in (("host", "OTHER"), ("build", "19045"), ("revision", 3), ("architecture", "x86"),
                           ("software", None), ("software_coverage", {}), ("updates", [None])):
            with self.subTest(key=key):
                a, b = pair()
                b[key] = value
                with self.assertRaises(ValueError):
                    tool.compare(encode(a), encode(b))
        for bad in ({"records": True}, {"errors": False}, {"status": "complete", "errors": 1},
                    {"limited": 1}, {"status": "complete", "scope": "current-user"}):
            with self.subTest(bad=bad):
                a, b = pair()
                b["software_coverage"]["appx"].update(bad)
                with self.assertRaises(ValueError):
                    tool.compare(encode(a), encode(b))
        a, b = pair()
        a["file_walk_only"] = True
        with self.assertRaises(ValueError):
            tool.compare(encode(a), encode(b))

    def test_cli_exit_codes_are_distinct_and_existing_files_are_kept(self):
        with TemporaryDirectory() as d:
            left, right, output = [Path(d) / name for name in ("PRIVATE_AGENT", "PRIVATE_COLLECTOR", "PRIVATE_OUT")]
            args = ["--snapshot", str(left), "--collector", str(right), "--output", str(output)]
            a, b = pair()
            left.write_bytes(encode(a))
            right.write_bytes(encode(b))
            self.assertEqual(tool.main(args), 0)
            original = output.read_bytes()
            stream = io.StringIO()
            with redirect_stdout(stream), redirect_stderr(stream):
                self.assertEqual(tool.main(args), 2)
                self.assertEqual(output.read_bytes(), original)
                args[-1] += "2"
                b["updates"] = []
                right.write_bytes(encode(b))
                self.assertEqual(tool.main(args), 1)
                args[-1] += "3"
                right.write_bytes(b'{"host":"PRIVATE_HOST","host":"PRIVATE_OTHER"}')
                self.assertEqual(tool.main(args), 2)
                self.assertFalse(Path(args[-1]).exists())
            self.assertNotIn("PRIVATE", stream.getvalue())
