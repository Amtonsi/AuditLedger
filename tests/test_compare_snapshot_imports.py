"""The snapshot and server response are both synthetic. No machine access."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from scripts.acceptance import compare_snapshot_imports as tool


def encode(doc):
    return json.dumps(doc, ensure_ascii=False).encode()


def example(version="10.0.19045", caption="Windows 10 Pro", arch="x64"):
    facts = {"platform": "windows", "os": caption, "role": "workstation", "host": "PRIVATE",
             "build": version.split(".")[2], "release": version, "architecture": arch,
             "software_coverage": {}, "software": [
                 {"name": "Пример", "source": "registry", "reference": "PRIVATE", "registry_view": view}
                 for view in (32, 64)]}
    if not version.startswith("5."):
        facts["registry_facts"] = {r"HKEY_LOCAL_MACHINE\PRIVATE!key": [
            {"windows_view": "32_bit", "status": "absent"}]}
    doc = {"format": "auditledger-windows-offline/1", "platform": "windows", "inventory": facts,
           "captured_at": "2026-01-01T01:00:00.123456+01:00", "sections": {
               "services": {"status": "partial", "value": {"entries": [{"pid": 0, "state": None}]}},
               "tcp": {"status": "collected", "value": {"entries": []}}}}
    exported = tool.folder_snapshots.parse(encode(doc), "192.0.2.1")
    exported["facts_captured_at"] = "2026-01-01T00:00:00.123456000Z"
    exported["windows_oval"] = {"ignored": "PRIVATE"}
    return doc, {"report": exported}


class CompareImports(TestCase):
    def test_warning_counts_survive_import_comparison_but_raw_duplicates_may_be_folded(self):
        for code in (tool.WARNING, tool.MSI_WARNING, "updates_truncated", "software_rows_invalid"):
            raw, _ = example()
            raw["inventory"]["warnings"] = [code, code]
            local = tool.folder_snapshots.parse(encode(raw), "192.0.2.1")
            self.assertEqual(local["warnings"].count(code), 1)
            for left, right in ((1, 1), (1, 2), (2, 1), (2, 2)):
                with self.subTest(code=code, left=left, right=right):
                    parsed = json.loads(encode(local))
                    exported = json.loads(encode(local))
                    parsed["warnings"] += [code] * (left - 1)
                    exported["warnings"] += [code] * (right - 1) + ["PRIVATE", "PRIVATE"]
                    exported["warnings"].reverse()
                    with mock.patch.object(tool.folder_snapshots, "parse", return_value=parsed):
                        result = tool.compare(encode(raw), encode({"report": exported}))
                    self.assertEqual(result["warning_match"], left == right)
                    self.assertEqual(result["updates_match"], code not in tool.UPDATE_WARNINGS or left == right)
                    self.assertEqual(result["exact"], left == right)
                    self.assertNotIn("PRIVATE", json.dumps(result))

    def test_blank_or_padded_warning_code_is_invalid_before_or_after_import(self):
        for source in ("raw", "python", "server"):
            for blank in ("", " \t\u00a0", " updates_unavailable", "msi_ex_unavailable\t"):
                with self.subTest(source=source, blank=blank):
                    raw, export = example()
                    local = json.loads(encode(export["report"]))
                    target = {"raw": raw["inventory"], "python": local, "server": export["report"]}[source]
                    target.setdefault("warnings", []).append(blank)
                    with mock.patch.object(tool.folder_snapshots, "parse", return_value=local):
                        with self.assertRaisesRegex(ValueError, "^Invalid snapshot or server export$"):
                            tool.compare(encode(raw), encode(export))

    def test_same_corruption_in_both_imports_is_checked_against_source(self):
        def edit(section, field, value):
            if value is None:
                del section[field]
            else:
                section[field] = value

        cases = (
            ("services", "status", "collected", "source_sections_match"),
            ("servicing", "reason", None, "source_sections_match"),
            ("servicing", "code", None, "source_sections_match"),
            ("servicing", "code", True, "source_sections_match"),
            ("firewall", "reason", "timeout", "source_sections_match"),
            ("secure_boot", "status", "not_applicable", "source_sections_match"),
            ("registry", "records", 999, "coverage_match"),
            ("registry", "status", "complete", "coverage_match"),
            ("registry", "errors", False, "coverage_match"),
            ("registry", "limited", None, "coverage_match"),
            ("msi", "failures", [], "coverage_match"),
            ("appx", "scope", None, "coverage_match"),
            ("nodejs_packages", "status", "complete", "application_fields_match"),
            ("node_identity", "dns_name", "other.invalid", "node_identity_match"),
            ("report", "nodejs_home", None, "application_fields_match"),
            ("report", "warnings", None, "warning_match"),
        )
        doc, _ = example()
        doc["dns_name"] = "device.invalid"
        doc["sections"].update(
            servicing={"status": "unavailable", "reason": "dism_initialize", "code": 1},
            firewall={"status": "unavailable", "reason": "access_denied"},
            secure_boot={"status": "unavailable"},
        )
        doc["inventory"].update(
            warnings=["updates_truncated"], nodejs_packages={"status": "partial"},
            nodejs_home={"status": "unavailable", "native": None, "wow64": None},
            software_coverage={
                "registry": {"status": "partial", "records": 2, "errors": 0, "limited": True},
                "msi": {"status": "partial", "records": 0, "failures": [
                    {"property": "Publisher", "native_status": 5}]},
                "appx": {"status": "complete", "records": 0, "scope": "current-user"},
            },
        )
        raw = encode(doc)
        original = tool.folder_snapshots.parse(raw, "192.0.2.1")
        self.assertTrue(tool.compare(raw, encode({"report": original}))["exact"])
        for key, field, value, flag in cases:
            with self.subTest(key=key, field=field, value=value):
                report = json.loads(encode(original))
                if key == "report" and field == "warnings":
                    report["warnings"].remove("updates_truncated")
                elif key == "report":
                    edit(report, field, value)
                elif key in report["audit"]["sections"]:
                    edit(report["audit"]["sections"][key], field, value)
                elif key in report["software_coverage"]:
                    edit(report["software_coverage"][key], field, value)
                else:
                    edit(report[key], field, value)
                with mock.patch.object(tool.folder_snapshots, "parse", return_value=report):
                    result = tool.compare(raw, encode({"report": report}))
                self.assertEqual(result["sections"]["matched"], 17)
                self.assertFalse(result[flag])
                self.assertFalse(result["exact"])
                self.assertNotIn("PRIVATE", json.dumps(result))
                self.assertNotIn(".invalid", json.dumps(result))

    def test_documented_normalization_of_coverage_and_diagnostics(self):
        for version, caption in (("5.1.2600", "Windows XP Professional"), ("6.1.7601", "Windows 7"),
                                 ("10.0.19045", "Windows 10 Pro")):
            with self.subTest(version=version):
                doc, _ = example(version, caption, "x86")
                doc["inventory"]["software_coverage"].update(
                    registry={"status": "complete", "records": 2, "errors": 0, "limited": False},
                    appx={"status": "unavailable", "records": 0, "errors": 0, "limited": False},
                    msi={"status": "complete", "records": 0, "errors": 1})
                doc["sections"].update(
                    secure_boot={"status": "unavailable", "reason": "firmware_type", "code": -1},
                    processes={"status": "collected", "value": {"total": 1, "entries": [{"pid": 5}]}},
                    hardware={"status": "collected", "value": {}},
                )
                raw = encode(doc)
                report = tool.folder_snapshots.parse(raw, "192.0.2.1")
                self.assertEqual(report["software_coverage"]["msi"]["status"], "partial")
                self.assertEqual(report["audit"]["sections"]["processes"]["status"], "partial")
                self.assertEqual(report["audit"]["sections"]["secure_boot"]["status"],
                                 "unavailable" if version.startswith("10.") else "not_applicable")
                self.assertTrue(tool.compare(raw, encode({"report": report}))["exact"])

    def test_agreeing_imports_cannot_invent_a_section_or_hide_msi_contexts(self):
        doc, _ = example()
        doc["inventory"]["software_coverage"]["msi"] = {
            "status": "partial", "records": 0, "contexts": {
                "machine": {"status": "unavailable", "query_ok": 0, "query_errors": 1, "records": 0,
                            "errors": 1, "enumerated": 0, "hresult": -2147467259, "failed_operation": "ProductsEx"},
                "users": {"status": "complete", "query_ok": 1, "records": 0},
            },
        }
        raw = encode(doc)
        original = tool.folder_snapshots.parse(raw, "192.0.2.1")
        correct = tool.compare(raw, encode({"report": original}))
        self.assertTrue(correct["exact"])
        self.assertEqual(correct["sections"]["supplied"], 2)
        for change in ("invented", "lost_context", "altered_counter"):
            with self.subTest(change=change):
                report = json.loads(encode(original))
                if change == "invented":
                    report["audit"]["sections"]["firewall"] = {"status": "collected", "value": {}}
                elif change == "lost_context":
                    del report["software_coverage"]["msi"]["contexts"]
                else:
                    report["software_coverage"]["msi"]["contexts"]["machine"]["query_ok"] = False
                with mock.patch.object(tool.folder_snapshots, "parse", return_value=report):
                    result = tool.compare(raw, encode({"report": report}))
                self.assertFalse(result["exact"])
                self.assertFalse(result["source_sections_match" if change == "invented" else "coverage_match"])

    def test_imported_counts_must_record_origin_and_preserve_explicit_zero(self):
        for records in (None, 0, 2):
            with self.subTest(records=records):
                doc, _ = example()
                source = {"status": "partial"}
                if records is not None:
                    source["records"] = records
                doc["inventory"]["software_coverage"]["registry"] = source
                raw = encode(doc)
                report = tool.folder_snapshots.parse(raw, "192.0.2.1")
                self.assertTrue(tool.compare(raw, encode({"report": report}))["exact"])
                target = report["software_coverage"]["registry"]
                self.assertEqual(target["records"], 2 if records is None else records)
                if records is None:
                    del target["records_source"]
                else:
                    target["records_source"] = "observed_rows"
                with mock.patch.object(tool.folder_snapshots, "parse", return_value=report):
                    result = tool.compare(raw, encode({"report": report}))
                self.assertFalse(result["coverage_match"])
                self.assertFalse(result["exact"])

    def test_derived_defaults_do_not_mask_invented_sections_or_unreported_limits(self):
        doc, _ = example()
        doc["inventory"]["software_coverage"]["registry"] = {"status": "complete", "records": 2, "errors": 1}
        raw = encode(doc)
        original = tool.folder_snapshots.parse(raw, "192.0.2.1")
        self.assertTrue(tool.compare(raw, encode({"report": original}))["exact"])
        for change in ("build", "extra", "missing", "overclaim"):
            with self.subTest(change=change):
                report = json.loads(encode(original))
                if change == "build":
                    report["audit"]["sections"]["build"]["value"]["version"] = "0"
                elif change == "extra":
                    report["software_coverage"]["appx"] = {"status": "complete", "records": 1}
                elif change == "missing":
                    del report["software_coverage"]["msi"]
                else:
                    report["software_coverage"]["registry"]["status"] = "complete"
                with mock.patch.object(tool.folder_snapshots, "parse", return_value=report):
                    result = tool.compare(raw, encode({"report": report}))
                self.assertFalse(result["source_sections_match" if change == "build" else "coverage_match"])
                self.assertFalse(result["exact"])

    def test_reported_msi_error_can_lower_an_optimistic_context_status(self):
        doc, _ = example()
        doc["inventory"]["software_coverage"]["msi"] = {
            "status": "complete", "records": 0, "contexts": {"users": {"status": "complete", "query_errors": 1}}}
        raw = encode(doc)
        report = tool.folder_snapshots.parse(raw, "192.0.2.1")
        self.assertEqual(report["software_coverage"]["msi"]["contexts"]["users"]["status"], "partial")
        self.assertTrue(tool.compare(raw, encode({"report": report}))["exact"])

    def test_snapshot_without_provider_counts_does_not_acquire_artificial_coverage(self):
        doc, _ = example()
        del doc["inventory"]["software_coverage"]
        raw = encode(doc)
        report = tool.folder_snapshots.parse(raw, "192.0.2.1")
        correct = tool.compare(raw, encode({"report": report}))
        self.assertTrue(correct["exact"])
        self.assertEqual(correct["evidence"]["input"], 2)
        report["software_coverage"] = {}
        with mock.patch.object(tool.folder_snapshots, "parse", return_value=report):
            result = tool.compare(raw, encode({"report": report}))
        self.assertFalse(result["coverage_match"])
        self.assertFalse(result["exact"])

    def test_shared_loss_of_file_versions_is_not_hidden_by_matching_program_names(self):
        doc, _ = example()
        doc["inventory"]["software"] = [
            {"name": "PRIVATE", "source": "files", "reference": "PRIVATE", "version": "1.2",
             "file_version": "1.2.3.4", "product_version": "1.2.0.0"}]
        raw = encode(doc)
        original = tool.folder_snapshots.parse(raw, "192.0.2.1")
        self.assertTrue(tool.compare(raw, encode({"report": original}))["exact"])
        for field in ("file_version", "product_version"):
            with self.subTest(field=field):
                report = json.loads(encode(original))
                del report["software"][0]["evidence"][0][field]
                with mock.patch.object(tool.folder_snapshots, "parse", return_value=report):
                    result = tool.compare(raw, encode({"report": report}))
                self.assertFalse(result["software_bindings_match"])
                self.assertFalse(result["exact"])
                self.assertNotIn("PRIVATE", json.dumps(result))

    def test_legacy_sections_can_be_completed_without_inventing_collected_values(self):
        doc, _ = example("5.1.2600", "Windows XP Professional", "x86")
        omitted = {"servicing", "uac", "secure_boot", "disk_protection"}
        for key in tool.windows_audit.SECTIONS.keys() - omitted:
            doc["sections"].setdefault(key, {"status": "unavailable"})
        doc["sections"]["firewall"] = {"status": "unknown"}
        doc["sections"]["remote_desktop"] = {"status": "partial", "value": {"enabled": False, "nla": None}}
        self.assertEqual(len(doc["sections"]), 13)
        for statuses in ({}, {"secure_boot": {"status": "not_applicable"}}):
            doc["sections"].update(statuses)
            raw = encode(doc)
            report = tool.folder_snapshots.parse(raw, "192.0.2.1")
            result = tool.compare(raw, encode({"report": report}))
            self.assertTrue(result["exact"])
            self.assertEqual(result["sections"]["matched"], 17)
            self.assertEqual(result["sections"]["supplied"], 13 + len(statuses))

    def test_shared_section_loss_cannot_be_hidden_by_normalized_placeholders(self):
        for failure in ("empty", "unknown", "unsupported", "lost", "changed", "invalid_row", "invented"):
            with self.subTest(failure=failure):
                doc, _ = example()
                if failure == "empty":
                    doc["sections"].clear()
                elif failure == "unknown":
                    doc["sections"]["services"]["status"] = "unknown"
                elif failure == "invented":
                    doc["sections"]["services"] = {"status": "unavailable"}
                elif failure == "unsupported":
                    doc["sections"]["PRIVATE"] = doc["sections"].pop("services")
                elif failure == "invalid_row":
                    doc["sections"]["services"]["value"]["entries"].append(None)
                raw = encode(doc)
                report = tool.folder_snapshots.parse(raw, "192.0.2.1")
                sections = report["audit"]["sections"]
                if failure == "lost":
                    sections["services"] = {"status": "unavailable"}
                elif failure == "invented":
                    sections["services"] = {"status": "collected", "value": {"entries": []}}
                elif failure == "changed":
                    sections["services"]["value"]["entries"][0]["pid"] = False
                with mock.patch.object(tool.folder_snapshots, "parse", return_value=report):
                    result = tool.compare(raw, encode({"report": report}))
                self.assertEqual(result["sections"]["matched"], 17)
                self.assertFalse(result["exact"])
                self.assertNotIn("PRIVATE", json.dumps(result))

    def test_shared_evidence_swaps_preserve_pair_counts_but_not_software_identity(self):
        for failure in ("swap", "view", "version"):
            with self.subTest(failure=failure):
                doc, _ = example()
                rows = doc["inventory"]["software"]
                rows[0].update(name="A", reference="PRIVATE_1", version="1.0")
                rows[1].update(name="B", reference="PRIVATE_2", source="user_registry")
                raw = encode(doc)
                report = tool.folder_snapshots.parse(raw, "192.0.2.1")
                a, b = report["software"]
                if failure == "swap":
                    a["evidence"], b["evidence"] = b["evidence"], a["evidence"]
                elif failure == "view":
                    a["evidence"][0].pop("registry_view")
                else:
                    a["version"] = "2.0"
                with mock.patch.object(tool.folder_snapshots, "parse", return_value=report):
                    result = tool.compare(raw, encode({"report": report}))
                self.assertEqual(result["evidence"]["server"]["matched"], 2)
                self.assertFalse(result["exact"])
                self.assertNotIn("PRIVATE", json.dumps(result))

    def test_shared_update_loss_is_not_equivalent_to_deduplication(self):
        doc, _ = example()
        doc["inventory"]["updates"] = ["KB1", "KB2", "KB1"]
        raw = encode(doc)
        report = tool.folder_snapshots.parse(raw, "192.0.2.1")
        self.assertTrue(tool.compare(raw, encode({"report": report}))["exact"])
        report["updates"] = ["KB1"]
        with mock.patch.object(tool.folder_snapshots, "parse", return_value=report):
            result = tool.compare(raw, encode({"report": report}))
        self.assertFalse(result["updates_match"])
        self.assertFalse(result["exact"])
        self.assertNotIn("KB", json.dumps(result))

    def test_common_truncation_or_invalid_source_update_is_not_exact(self):
        for ids in (["KB" + str(i) for i in range(4097)], ["KB1", None], ["KB1", "X" * 81]):
            with self.subTest(size=len(ids)):
                doc, _ = example()
                doc["inventory"]["updates"] = ids
                raw = encode(doc)
                report = tool.folder_snapshots.parse(raw, "192.0.2.1")
                result = tool.compare(raw, encode({"report": report}))
                self.assertFalse(result["updates_match"])
                self.assertFalse(result["exact"])
                self.assertNotIn("KB", json.dumps(result))

    def test_shared_loss_of_a_nested_installation_path_is_visible_without_disclosing_it(self):
        doc, _ = example()
        user = {"hive": "HKEY_USERS", "key": r"Example\Software\Mozilla\Mozilla Firefox\1.0",
                "value": r"D:\Программы\PRIVATE"}
        node = {"hive": "HKEY_LOCAL_MACHINE", "key": r"Software\Node.js", "value": "C:\\Программы\\Node\\"}
        doc["inventory"].update(
            firefox_home={"status": "complete", "native": None, "wow64": None, "users": [user]},
            nodejs_home={"status": "complete", "native": None, "wow64": node},
            program_files={"directory": r"C:\Программы", "directory_x86": None}, java_home=None,
        )
        raw = encode(doc)
        parsed = tool.folder_snapshots.parse(raw, "192.0.2.1")
        good = tool.compare(raw, encode({"report": parsed}))
        self.assertTrue(good["exact"])
        self.assertEqual(good["application_fields"]["python"], 3)
        for key in ("firefox_home", "nodejs_home", "program_files"):
            with self.subTest(key=key):
                altered = json.loads(encode(parsed))
                if key == "firefox_home":
                    altered[key]["users"] = []
                elif key == "nodejs_home":
                    altered[key]["wow64"]["value"] = r"C:\Other"
                else:
                    del altered[key]
                with mock.patch.object(tool.folder_snapshots, "parse", return_value=altered):
                    result = tool.compare(raw, encode({"report": altered}))
                self.assertFalse(result["application_paths_match"])
                self.assertFalse(result["exact"])
                self.assertNotIn("PRIVATE", json.dumps(result))

    def test_msi_warning_in_offline_snapshot_reaches_the_import_comparison(self):
        raw, export = example()
        source = raw["inventory"]
        source["warnings"] = ["msi_ex_unavailable"]
        source["software_coverage"]["msi"] = {"status": "complete", "records": 0}
        report = tool.folder_snapshots.parse(encode(raw), "192.0.2.1")
        self.assertIn("msi_ex_unavailable", report["warnings"])
        self.assertEqual(report["software_coverage"]["msi"]["status"], "partial")
        export["report"] = report
        self.assertTrue(tool.compare(encode(raw), encode(export))["exact"])
        report["warnings"].remove("msi_ex_unavailable")
        self.assertFalse(tool.compare(encode(raw), encode(export))["warning_match"])

    def test_msi_warning_cannot_be_lost_by_both_importers_or_invented(self):
        code = "msi_ex_unavailable"
        for original, local, server in ((True, True, True), (True, True, False), (True, False, True),
                                        (True, False, False), (False, True, True)):
            with self.subTest(original=original, local=local, server=server):
                raw, export = example()
                raw["inventory"]["warnings"] = [code] if original else []
                parsed = tool.folder_snapshots.parse(encode(raw), "192.0.2.1")
                for report, enabled in ((parsed, local), (export["report"], server)):
                    report["warnings"] = [w for w in report["warnings"] if w != code]
                    if enabled:
                        report["warnings"].append(code)
                with mock.patch.object(tool.folder_snapshots, "parse", return_value=parsed):
                    result = tool.compare(encode(raw), encode(export))
                self.assertEqual(result["warning_match"], original == local == server)
                self.assertEqual(result["exact"], original == local == server)

    def test_imported_collection_warnings_cannot_disappear_or_appear_unnoticed(self):
        for warning in ("updates_unavailable", "updates_rows_invalid", "updates_truncated",
                        "software_unavailable", "software_rows_invalid", "software_truncated",
                        "windows_software_incomplete", "msi_ex_unavailable"):
            with self.subTest(warning=warning):
                raw, export = example()
                report = export["report"]
                if warning in report["warnings"]:
                    report["warnings"].remove(warning)
                else:
                    report["warnings"].append(warning)
                result = tool.compare(encode(raw), encode(export))
                self.assertFalse(result["warning_match"])
                self.assertFalse(result["exact"])
        raw, export = example()
        export["report"]["warnings"].extend(["PRIVATE_DETAIL", "windows_bdu_unavailable", "windows_cve_unavailable"])
        result = tool.compare(encode(raw), encode(export))
        self.assertTrue(result["exact"])
        self.assertNotIn("PRIVATE", json.dumps(result))

    def test_application_fields_node_identity_and_updates_cannot_be_silently_discarded(self):
        raw, _ = example()
        raw["inventory"].update(program_files={"directory": r"C:\PRIVATE"},
                                java_home=r"C:\PRIVATE_JAVA", updates=["KB1", "KB2"])
        for field, check in (("program_files", "application_fields_match"), ("java_home", "application_fields_match"),
                             ("updates", "updates_match"), ("node_identity", "node_identity_match")):
            with self.subTest(field=field):
                report = tool.folder_snapshots.parse(encode(raw), "192.0.2.1")
                export = {"report": report}
                report["updates"].reverse()
                matched = tool.compare(encode(raw), encode(export))
                self.assertTrue(matched["exact"])
                self.assertEqual(matched["application_fields"], {"python": 2, "server": 2})
                self.assertEqual(matched["updates"], {"python": 2, "server": 2})
                if field == "updates":
                    report[field].append("KB1")
                else:
                    del report[field]
                result = tool.compare(encode(raw), encode(export))
                self.assertFalse(result[check])
                self.assertFalse(result["exact"])
                self.assertNotIn("PRIVATE", json.dumps(result))

    def test_versions_timezone_and_duplicate_pairs_are_preserved(self):
        with mock.patch("socket.socket", side_effect=AssertionError), \
                mock.patch.object(tool.folder_snapshots, "read_catalogs", side_effect=AssertionError):
            for version, caption, arch in (("5.1.2600", "Windows XP Professional", "x86"),
                                             ("6.1.7601", "Windows 7", "x64"), ("10.0.19045", "Windows 10", "x64")):
                with self.subTest(version=version):
                    raw, export = example(version, caption, arch)
                    export["report"]["software"][0]["evidence"].reverse()
                    result = tool.compare(encode(raw), encode(export))
                    self.assertTrue(result["exact"])
                    self.assertEqual(result["sections"]["matched"], 17)
                    self.assertEqual(result["evidence"]["server"]["matched"], 2)
                    self.assertEqual(result["registry_observations"], int(not version.startswith("5.")))
                    self.assertNotIn("PRIVATE", json.dumps(result))

    def test_unequal_typed_values_missing_fields_and_clock_drift_are_visible(self):
        for key, new in [
            ("host", "different"), ("os", "Windows 11"), ("build", "19044"), ("architecture", "x86"),
            ("facts_captured_at", "2026-01-01T00:00:00.123456001Z"), ("warnings", []),
            ("registry_facts", {}), ("pid", False), ("pid", 0.0), ("state", "missing"),
            ("section", "missing"), ("section", "extra"), ("evidence", "lost"), ("evidence", "added"),
        ]:
            with self.subTest(key=key, new=new):
                doc, output = example()
                report = output["report"]
                sections = report["audit"]["sections"]
                service = sections["services"]["value"]["entries"][0]
                if key == "pid":
                    service["pid"] = new
                elif key == "state":
                    del service["state"]
                elif key == "section":
                    if new == "extra":
                        sections["PRIVATE"] = {"status": "unavailable"}
                    else:
                        del sections["build"]
                elif key == "evidence":
                    rows = report["software"][0]["evidence"]
                    if new == "lost":
                        rows.pop()
                    else:
                        rows.append(rows[0])
                else:
                    report[key] = new
                result = tool.compare(encode(doc), encode(output))
                self.assertFalse(result["exact"])
                self.assertNotIn("PRIVATE", json.dumps(result))
                if key == "evidence":
                    self.assertEqual(result["evidence"]["server"]["missing" if new == "lost" else "extra"], 1)

    def test_only_outer_spaces_in_original_os_caption_are_normalized(self):
        doc, output = example("6.1.7601", "Windows 7", "x64")
        for caption, match in [("Windows 7 ", True), ("  Windows 7 ", True),
                               ("Windows  7", False), ("Windows 7 Pro", False)]:
            with self.subTest(caption=caption):
                doc["inventory"]["os"] = caption
                self.assertIs(tool.compare(encode(doc), encode(output))["exact"], match)
        doc["inventory"]["os"] = "Windows 7"
        doc["inventory"]["host"] += " "
        self.assertFalse(tool.compare(encode(doc), encode(output))["exact"])
        doc["inventory"]["host"] = "PRIVATE"
        output["report"]["os"] += " "
        self.assertFalse(tool.compare(encode(doc), encode(output))["exact"])

    def test_hidden_duplicate_and_invalid_values_in_an_otherwise_valid_export_are_rejected(self):
        doc, output = example()
        prefix = encode(output)[:-1]
        for extra in (b'"x":1,"x":1', b'"x":NaN', b'"x":1e999', b'"x":"\\ud800"'):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                tool.compare(encode(doc), prefix + b"," + extra + b"}")

    def test_equal_reference_pairs_cannot_hide_changed_software_or_diagnostics(self):
        for field in ("version", "vendor", "registry_view", "product_version", "msi"):
            with self.subTest(field=field):
                doc, export = example()
                report = export["report"]
                software = report["software"][0]
                if field in ("version", "vendor"):
                    software[field] = "edited"
                elif field == "msi":
                    report["software_coverage"]["msi"]["failures"] = [
                        {"property": "VersionString", "native_status": 5}]
                else:
                    software["evidence"][0][field] = 64 if field == "registry_view" else "other"
                result = tool.compare(encode(doc), encode(export))
                self.assertEqual(result["evidence"]["server"]["matched"], 2)
                self.assertFalse(result["exact"])
                self.assertFalse(result["coverage_match" if field == "msi" else "software_match"])

    def test_correct_windows_tick_is_preserved_and_one_tick_difference_is_rejected(self):
        doc, export = example()
        doc["captured_at"] = "2026-01-01T01:00:00.1234567+01:00"
        for fraction in ("1234567", "123456700", "1234568"):
            with self.subTest(fraction=fraction):
                export["report"]["facts_captured_at"] = f"2026-01-01T00:00:00.{fraction}Z"
                result = tool.compare(encode(doc), encode(export))
                self.assertIs(result["exact"], fraction != "1234568")

    def test_raw_utf8_bom_and_compact_zone_do_not_hide_a_tick_difference(self):
        doc, export = example()
        for stamp in ("2026-01-01T01:00:00.1234567+0100", "20260101t010000,1234567+0100"):
            doc["captured_at"] = stamp
            for fraction in ("123456700", "123456800"):
                with self.subTest(stamp=stamp, fraction=fraction):
                    export["report"]["facts_captured_at"] = f"2026-01-01T00:00:00.{fraction}Z"
                    raw = b"\xef\xbb\xbf" + encode(doc)
                    self.assertIs(tool.compare(raw, encode(export))["exact"], fraction == "123456700")

    def test_no_pairs_or_identical_loss_by_both_importers_is_not_success(self):
        doc, output = example()
        rows = doc["inventory"]["software"]
        rows.append(rows[0])
        result = tool.compare(encode(doc), encode(output))
        self.assertFalse(result["exact"])
        for name in ("python", "server"):
            self.assertEqual(result["evidence"][name]["missing"], 1)
        rows.clear()
        output["report"]["software"].clear()
        self.assertFalse(tool.compare(encode(doc), encode(output))["exact"])

    def test_malformed_rows_and_ambiguous_json_never_pass(self):
        doc, output = example()
        for invalid in [b'{"report":{},"report":{}}', b'{"key":NaN}', b'{"key":1e999}', b'{"key":"\\ud800"}',
                        b'\xff', b'[]', b'{"report":null}', b'{' * 1100]:
            with self.subTest(invalid=invalid[:16]), self.assertRaises(ValueError):
                tool.compare(encode(doc), invalid)
        for invalid in (None, "PRIVATE", {}, [0], [False]):
            doc, _ = example()
            doc["inventory"]["warnings"] = invalid
            with self.subTest(warning=invalid), self.assertRaisesRegex(
                    ValueError, "^Invalid snapshot or server export$"):
                tool.compare(encode(doc), encode(output))
        for source in (True, False):
            for invalid in (None, {}, {"reference": "PRIVATE", "source": " "}, {"source": "msi", "reference": 2}):
                doc, output = example()
                rows = doc["inventory"]["software"] if source else output["report"]["software"][0]["evidence"]
                rows.append(invalid)
                with self.subTest(source=source, invalid=invalid), self.assertRaises(ValueError):
                    tool.compare(encode(doc), encode(output))

    def test_cli_exclusive_creation_redaction_limits_and_exit_codes(self):
        with TemporaryDirectory() as folder, redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            raw, exported, dest = [Path(folder) / ("PRIVATE_" + s) for s in ("raw", "export", "result")]
            args = ["--snapshot", str(raw), "--server-export", str(exported), "--output", str(dest)]
            doc, server = example()
            raw.write_bytes(encode(doc))
            exported.write_bytes(encode(server))
            self.assertEqual(tool.main(args), 0)
            original = dest.read_bytes()
            self.assertNotIn(b"PRIVATE", original)
            server["report"]["host"] = "OTHER"
            exported.write_bytes(encode(server))
            self.assertEqual(tool.main(args), 2)
            self.assertEqual(dest.read_bytes(), original)
            dest.unlink()
            self.assertEqual(tool.main(args), 1)
            self.assertFalse(json.loads(dest.read_bytes())["exact"])
            dest.unlink()
            with mock.patch.object(tool, "MAX_EXPORT", 2):
                self.assertEqual(tool.main(args), 2)
            with mock.patch.object(tool, "compare", side_effect=RuntimeError("PRIVATE")):
                self.assertEqual(tool.main(args), 2)
            for invalid in (b"{", b'{"report": {}}', b'{"report": {"audit": null}}'):
                exported.write_bytes(invalid)
                self.assertEqual(tool.main(args), 2)
            exported.unlink()
            self.assertEqual(tool.main(args), 2)
            self.assertEqual(tool.main([*args, "--PRIVATE"]), 2)
            self.assertFalse(dest.exists())
            for bad in ("PRIVATE", "Traceback", folder):
                self.assertNotIn(bad, out.getvalue() + err.getvalue())
