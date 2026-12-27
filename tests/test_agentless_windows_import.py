"""Offline contracts for already supplied Windows inventory, without contacting a host."""

from copy import deepcopy
from unittest import TestCase, mock

from auditledger import folder_snapshots, managed_collectors, managed_inventory, windows_audit, windows_legacy
from auditledger.model import canonical


def facts(**updates):
    return {
        "platform": "windows", "os": "Microsoft Windows 10 Pro", "host": "QA-TEST",
        "os_source": "wmi", "role": "workstation", "product_type": 1, "architecture": "x64",
        "release": "10.0.19045", "build": "19045", "revision": 0, "service_pack": 0,
        "software": [], "updates": [], **updates,
    }


def section(value, status="collected"):
    return {"status": status, "value": value}


class AgentlessWindowsImportTests(TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(windows_audit, "findings", return_value=[]))
        self.enterContext(mock.patch.object(windows_audit, "reachability", side_effect=AssertionError("no network")))

    @staticmethod
    def rpc(sections, **updates):
        return managed_inventory.windows_report(canonical(facts(rpc_sections=sections, **updates)), rpc=True)

    def test_confirmed_build_merges_only_missing_fields_without_changing_status(self):
        status = {"status": "unavailable", "reason": "access_denied"}
        expected = {"version": "10.0.19045", "build": "19045", "service_pack": 0, "revision": 0}
        inputs = (
            ({}, section(expected, "partial")),
            ({"build": status}, status),
            ({"build": section({"build": 19045, "source": "wmi"}, "partial")},
             section({**expected, "build": 19045, "source": "wmi"}, "partial")),
            ({"build": section({"revision": None})}, section({**expected, "revision": None})),
            ({"build": section({"build": "19044"})}, section({"build": "19044"}, "partial")),
            ({"build": section({"revision": False})}, section({"revision": False}, "partial")),
            ({"build": section({"version": "10.0.19044"})}, section({"version": "10.0.19044"}, "partial")),
        )
        for supplied, observed in inputs:
            with self.subTest(supplied=supplied):
                report = self.rpc(supplied)
                self.assertEqual(report["audit"]["sections"]["build"], observed)
        unknown = self.rpc({}, build="00000")
        self.assertEqual(unknown["audit"]["sections"]["build"], {"status": "unavailable"})

    def test_domain_controller_scope_requires_a_verified_platform(self):
        dc = {"role": "server", "product_type": 2, "release": "10.0.20348",
              "build": "20348", "os": "Microsoft Windows Server 2022"}
        for supplied in ({}, {"local_accounts": {"status": "not_applicable"}}):
            with self.subTest(supplied=supplied):
                accounts = self.rpc(supplied, **dc)["audit"]["sections"]["local_accounts"]
                self.assertEqual(accounts, {"status": "not_applicable"})
                wrong = self.rpc(supplied, **{**dc, "build": "20349"})
                self.assertEqual(wrong["audit"]["sections"]["local_accounts"], {"status": "unavailable"})
        explicit = {"status": "not_applicable", "reason": "provider_unavailable"}
        self.assertEqual(self.rpc({"local_accounts": explicit}, **dc)["audit"]["sections"]["local_accounts"], explicit)
        unavailable = {"status": "unavailable", "reason": "access_denied"}
        result = self.rpc({"local_accounts": unavailable}, **dc)
        self.assertEqual(result["audit"]["sections"]["local_accounts"], unavailable)

    def test_missing_and_damaged_account_lists_do_not_mean_explicitly_empty(self):
        account = {"name": "Пример", "enabled": False, "locked": True, "password_required": False}
        for value, status, count in (
            ({}, "partial", 0), ({"accounts": None}, "partial", 0),
            ({"accounts": []}, "collected", 0),
            ({"accounts": [account, None, "bad"], "groups": [{"name": "Группа"}]}, "partial", 1),
        ):
            with self.subTest(value=value):
                row = self.rpc({"local_accounts": section(value)})["audit"]["sections"]["local_accounts"]
                self.assertEqual(row["status"], status)
                self.assertEqual(len(row["value"]["accounts"]), count)
                if count:
                    stored = row["value"]["accounts"][0]
                    for key, field in account.items():
                        self.assertEqual(stored[key], field)
                    self.assertEqual(row["value"]["groups"], value["groups"])

    def test_measured_process_paths_and_unreadable_rows_stay_distinct(self):
        rows = [{"pid": 4, "path": None}, {"pid": 100, "path": " "},
                {"pid": 120, "parent": 0, "path": "app.exe"}, None]
        value = {"total": len(rows), "entries": rows}
        stored = self.rpc({"processes": section(value)})["audit"]["sections"]["processes"]
        self.assertEqual(stored["status"], "partial")
        data = stored["value"]
        self.assertEqual(data["enumeration"], "partial")
        self.assertEqual(data["total"], 4)
        self.assertEqual(data["missing_executable_path"], [100])
        self.assertEqual(data["executable_path_not_applicable"], [4])
        self.assertEqual([row["path_status"] for row in data["entries"]],
                         ["not_applicable", "unavailable", "collected"])
        self.assertEqual(data["entries"][-1]["parent"], 0)
        for status in ("collected", "partial"):
            result = self.rpc({"processes": section({"total": 1, "entries": [rows[2]]}, status)})
            self.assertEqual(result["audit"]["sections"]["processes"]["status"], status)
        old = section({"entries": [rows[2]]}, "partial")
        self.assertEqual(self.rpc({"processes": old})["audit"]["sections"]["processes"], old)

    def test_invalid_rows_only_affect_their_own_section(self):
        row = {"name": "Объект"}
        for name, field in (("services", "entries"), ("tcp", "entries"), ("udp", "entries"),
                            ("firewall", "profiles"), ("disk_protection", "volumes"),
                            ("system_files", "files"), ("system_files", "folders")):
            for raw, saved in (([row, None], [row]), ("broken", [])):
                with self.subTest(name=name, field=field, raw=raw):
                    report = self.rpc({name: section({field: raw, "note": "one"}), "uac": section({"prompt": 0})})
                    sections = report["audit"]["sections"]
                    self.assertEqual(sections[name], section({field: saved, "note": "one"}, "partial"))
                    self.assertEqual(sections["uac"], section({"prompt": 0}))

    def test_rpc_file_coverage_does_not_invent_partial_data_or_erase_failure_reason(self):
        protocol = managed_collectors.INVENTORY_PROTOCOL
        failure = {"status": "unavailable", "reason": "timeout"}
        for supplied, expected in (({}, {"status": "unavailable"}), ({"system_files": failure}, failure)):
            report = self.rpc(supplied, protocol=protocol)
            self.assertEqual(report["audit"]["sections"]["system_files"], expected)
        sample = {"source": "WMI:CIM_DataFile", "scope": "system_sample", "files": []}
        files = {**section(sample, "partial"), "reason": "read_error"}
        report = self.rpc({"system_files": files}, protocol=protocol)
        actual = report["audit"]["sections"]["system_files"]
        self.assertEqual(actual["reason"], "read_error")
        self.assertEqual(actual["status"], "partial")
        self.assertEqual(len(actual["value"]["files"]), len(managed_collectors.RPC_SYSTEM_FILES))

    def test_split_documents_keep_valid_rows_and_ignore_another_host(self):
        documents = [
            {"host": "QA-TEST", "services": section({"entries": [{"name": "Служба"}]}),
             "processes": section({"total": 1, "entries": [{"pid": 9, "path": None}]})},
            {"host": "OTHER", "services": section({"entries": [{"name": "Другой"}]})},
            {"host": "QA-TEST", "local_accounts": section({"accounts": [{"name": "A"}, None]})},
        ]
        reader = mock.Mock(side_effect=[("collected", canonical(doc)) for doc in documents])
        audit = windows_audit.collect_sections(reader, "192.0.2.1", "qa-test", probe_ports=False)
        self.assertEqual(set(audit["sections"]), set(windows_audit.SECTIONS))
        self.assertEqual(audit["sections"]["services"], documents[0]["services"])
        self.assertEqual(audit["sections"]["processes"]["status"], "partial")
        self.assertEqual(audit["sections"]["local_accounts"]["value"]["accounts"][0]["name"], "A")
        self.assertEqual(reader.call_count, 3)

    def test_all_seventeen_sections_survive_unknown_field_and_identity_normalization(self):
        supplied = {key: section({"origin": key}) for key in windows_audit.SECTIONS}
        supplied["hardware"]["value"].update(memory=1024, processors=[{"name": "CPU"}], disks=[], interfaces=[])
        supplied["local_accounts"]["value"]["accounts"] = []
        supplied["smb"]["value"].update(server_sign=True, client_sign=True)
        supplied["remote_desktop"]["value"].update(enabled=False, nla=True)
        supplied["unexpected"] = section({"name": "drop"})
        original = deepcopy(supplied)
        report = self.rpc(supplied, netbios_name="qa-test", dns_name="QA-TEST.EXAMPLE.INVALID.")
        stored = report["audit"]["sections"]
        self.assertEqual(set(stored), set(windows_audit.SECTIONS))
        self.assertEqual(len(stored), 17)
        self.assertEqual([stored[key]["value"]["origin"] for key in stored], list(stored))
        self.assertEqual(supplied, original)
        self.assertEqual(report["node_identity"], {"netbios_name": "QA-TEST", "dns_name": "qa-test.example.invalid"})

    def test_file_scope_and_diagnostics_survive_without_an_optional_roots_list(self):
        readable = {"path": r"C:\Example\Archive", "status": "collected", "records": 1}
        skipped = {"path": r"C:\Example\Other", "status": "skipped", "records": 0}
        files = {"status": "complete", "scope": "wmi_directories", "records": 1,
                 "directories": [{**readable, "unexpected": "drop"}, skipped]}
        package = {"name": "Example", "source": "files", "reference": r"C:\Example\Archive\Example"}
        for scope in ("drive_roots", "wmi_directories"):
            with self.subTest(scope=scope):
                report = self.rpc({}, software=[package], software_coverage={"files": {**files, "scope": scope}})
                expected = {"status": "partial", "scope": scope, "records": 1}
                if scope == "wmi_directories":
                    expected["directories"] = [readable, skipped]
                self.assertEqual(report["software_coverage"]["files"], expected)
                self.assertEqual(managed_inventory.inventory_receipt(report, "rpc")["sections"]["software.files"],
                                 "partial")
                self.assertEqual(report["software"][0]["evidence"][0]["reference"], package["reference"])
        counters = {"status": "partial", "records": 0, "errors": 3, "access_denied": 2,
                    "all_local_disks": True, "files_seen": 18, "directories_seen": 4,
                    "binaries_seen": 0, "reparse_skipped": 1}
        self.assertEqual(self.rpc({}, software_coverage={"files": counters})["software_coverage"]["files"],
                         counters)

    def test_explicit_unreadable_coverage_cannot_certify_software_complete(self):
        row = {"source": "registry", "name": "Example", "reference": "A"}
        for field, value in (("records", True), ("records", "1"), ("records", 1.0), ("records", None),
                             ("errors", -1), ("errors", 32769), ("profiles_unloaded", True)):
            with self.subTest(field=field, value=value):
                coverage = {"registry": {"status": "complete", "records": 1, field: value},
                            "services": {"status": "complete", "records": 0}}
                report = self.rpc({}, software=[row], software_coverage=coverage)
                self.assertEqual(report["software_coverage"]["registry"]["status"], "partial")
                self.assertEqual(report["software_coverage"]["services"], coverage["services"])
                self.assertEqual(report["software"][0]["evidence"], [{"source": "registry", "reference": "A"}])

    def test_missing_record_count_uses_observed_rows_without_masking_explicit_disagreement(self):
        row = {"source": "registry", "name": "Example", "reference": "A"}
        for extra, records, status in (({}, 2, "complete"), ({"records": 0}, 0, "partial")):
            with self.subTest(extra=extra):
                report = self.rpc({}, software=[row, dict(row, reference="B")],
                                  software_coverage={"registry": {"status": "complete", **extra}})
                expected = {"status": status, "records": records}
                if not extra:
                    expected["records_source"] = "observed_rows"
                self.assertEqual(report["software_coverage"]["registry"], expected)
                self.assertEqual(len(report["software"]), 1)
                self.assertEqual(len(report["software"][0]["evidence"]), 2)

    def test_partial_sources_keep_observed_row_counts_without_overriding_explicit_values(self):
        for source in managed_inventory.WINDOWS_SOURCES:
            row = {"source": source, "name": "Example", "reference": "A"}
            for supplied in ({}, {"records": 0}, {"records": 2}):
                with self.subTest(source=source, supplied=supplied):
                    info = {"status": "partial", "limited": True, **supplied}
                    report = self.rpc({}, software=[row, dict(row, reference="B")],
                                      software_coverage={source: info})
                    expected = info if supplied else {**info, "records": 2, "records_source": "observed_rows"}
                    self.assertEqual(report["software_coverage"][source], expected)
                    receipt = managed_inventory.inventory_receipt(report, "rpc")
                    self.assertEqual(receipt["sections"]["software." + source], "partial")

    def test_registry_supplement_preserves_registry_evidence_of_a_mixed_source_application(self):
        original = {"name": "Example", "version": "1", "source": "registry", "reference": "A"}
        other = {**original, "source": "msi", "reference": "Other provider"}
        registry = {**original, "reference": "B", "registry_view": 64}
        for order in ([registry, other], [other, registry]):
            with self.subTest(first=order[0]["source"]):
                report = self.rpc({}, software=[original],
                                  software_coverage={"registry": {"status": "partial", "records": 1}})
                extra = facts(software=order, software_coverage={
                    "registry": {"status": "complete", "records": 1}, "msi": {"status": "complete", "records": 1},
                })
                with mock.patch.object(managed_collectors, "read_rpc", return_value=("collected", canonical(extra))):
                    managed_inventory.supplement_wmi_registry(report, None, {"computer": "QA-TEST"})
                self.assertEqual(report["software"][0]["evidence"], [
                    {"source": "registry", "reference": "A"},
                    {"source": "registry", "reference": "B", "registry_view": 64},
                ])
                self.assertEqual(report["wmi_registry"]["records"], 1)
                self.assertEqual(report["wmi_registry"]["added_records"], 1)
                self.assertEqual(report["software_coverage"]["registry"], {"status": "partial", "records": 2})
                self.assertEqual(report["software_coverage"]["msi"]["status"], "unavailable")

    def test_per_row_provenance_survives_an_omitted_source_summary(self):
        registry = {"source": "registry", "name": "Product", "version": "1", "reference": "Key",
                    "registry_view": 64, "install_location": r"C:\NotCertified"}
        legacy = {"name": "Older", "version": "2", "vendor": "Vendor"}
        file = {"source": "files", "name": "Program", "reference": r"C:\Example\Program",
                "version": "1", "file_version": "1.2", "product_version": "1.0"}
        rows = [registry, legacy, file, {**legacy, "name": "Unknown source", "source": [],
                                       "reference": "drop"}]
        for rpc in (False, True):
            with self.subTest(rpc=rpc):
                report = managed_inventory.windows_report(canonical(facts(rpc_sections={}, software=rows)), rpc=rpc)
                first, old, third, other = report["software"]
                self.assertEqual(first["evidence"], [{"source": "registry", "reference": "Key",
                                                      "registry_view": 64}])
                self.assertEqual(old, legacy)
                self.assertEqual(third["evidence"], [{"source": "files", "reference": file["reference"],
                                                      "file_version": "1.2", "product_version": "1.0"}])
                self.assertEqual(other, {**legacy, "name": "Unknown source"})
                self.assertNotIn("software_coverage", report)
                receipt = managed_inventory.inventory_receipt(report, "rpc" if rpc else "offline")
                self.assertNotIn("software.registry", receipt["sections"])

    def test_empty_optional_file_version_cannot_erase_an_observed_compatibility_version(self):
        row = {"source": "files", "name": "Program", "reference": r"C:\Example\Program",
               "vendor": "Microsoft Corporation", "version": "6.2.22631.7", "product_version": "10.0.22631.5"}
        for supplied in (None, "", "  ", False, {}, "6.2.22631.8"):
            with self.subTest(supplied=supplied):
                report = self.rpc({}, software=[{**row, "file_version": supplied}],
                                  software_coverage={"files": {"status": "complete", "records": 1}})
                package, = report["software"]
                self.assertEqual(package["version"], row["product_version"])
                evidence, = package["evidence"]
                self.assertEqual(evidence["file_version"], supplied if supplied == "6.2.22631.8" else row["version"])

    def test_msi_contexts_keep_typed_counters_and_failure_status_on_both_imports(self):
        machine = {"status": "complete", "query_ok": 1, "query_errors": 0,
                   "enumerated": 2, "records": 2, "errors": 0}
        users = {"status": "unavailable", "query_ok": 0, "query_errors": 1, "enumerated": 0,
                 "records": 0, "errors": 1, "failed_operation": "ProductsEx", "hresult": -2147467259}
        contexts = {"machine": machine, "users": {**users, "message": "private-detail"},
                    "unrecognized": {"records": 8}}
        rows = [{"name": "Example " + str(i), "source": "msi"} for i in range(2)]
        for before, after in (("partial", "partial"), ("complete", "partial"), ("unavailable", "unavailable")):
            coverage = {"msi": {"status": before, "records": 2, "contexts": contexts}}
            xp = facts(format=windows_legacy.COLLECTOR, os="Microsoft Windows XP Professional",
                       architecture="x86", release="5.1.2600", build="2600", service_pack=3,
                       services=[], local_accounts=[], software=rows, software_coverage=coverage,
                       coverage={"updates": "collected", "services": "unavailable",
                                 "local_accounts": "collected", "registry32": "collected"})
            for name, report in (("legacy", windows_legacy.parse_capture(canonical(xp))),
                                 ("rpc", self.rpc({}, software=rows, software_coverage=coverage))):
                with self.subTest(status=before, parser=name):
                    self.assertEqual(report["software_coverage"]["msi"], {
                        "status": after, "records": 2, "contexts": {"machine": machine, "users": users},
                    })
                    self.assertNotIn(b"private-detail", canonical(report))

    def test_malformed_msi_contexts_cannot_certify_full_coverage_or_store_arbitrary_text(self):
        users = {"status": "complete", "records": False, "errors": -1, "query_ok": 0.0,
                 "query_errors": "0", "enumerated": 32769, "failed_operation": "private-detail",
                 "hresult": 4294967296}
        contexts = {"machine": {"status": "complete", "query_errors": 1}, "users": users}
        report = self.rpc({}, software_coverage={"msi": {"status": "complete", "records": 0, "contexts": contexts}})
        self.assertEqual(report["software_coverage"]["msi"], {
            "status": "partial", "records": 0,
            "contexts": {"machine": {"status": "partial", "query_errors": 1}, "users": {"status": "partial"}},
        })

    def test_incomplete_primary_keeps_distinct_secondary_registry_observations(self):
        def package(name, path):
            return {"name": name, "source": "registry", "reference": path, "version": "1"}

        a = package("A", "Key A")
        b = package("A", "Second key for A")
        c = package("B", "Key B")
        primary = {"status": "partial", "records": 1, "errors": 2, "limited": True}
        for status in ("partial", "complete"):
            with self.subTest(status=status):
                report = self.rpc({}, software=[a], software_coverage={"registry": primary})
                supplement = facts(software=[a, b, c], software_coverage={
                    "registry": {"status": status, "records": 3},
                })
                payload = canonical(supplement)
                with mock.patch.object(managed_collectors, "read_rpc", return_value=("collected", payload)) as read:
                    managed_inventory.supplement_wmi_registry(report, None, {"computer": "QA-TEST"})
                    read.assert_called_once_with(None, {"computer": "QA-TEST"}, registry_only=True)
                self.assertTrue(report["wmi_registry"]["used"])
                self.assertEqual(report["wmi_registry"]["status"], status)
                self.assertEqual(report["wmi_registry"]["original"], "partial")
                self.assertEqual(report["wmi_registry"]["records"], 3)
                self.assertEqual(report["wmi_registry"]["added_records"], 2)
                self.assertEqual([r["name"] for r in report["software"]], ["A", "B"])
                self.assertEqual([item["reference"] for r in report["software"] for item in r["evidence"]],
                                 ["Key A", "Second key for A", "Key B"])
                self.assertEqual(report["software_coverage"]["registry"], {**primary, "records": 3})
                self.assertIn("windows_software_incomplete", report["warnings"])
                receipt = managed_inventory.inventory_receipt(report, "winrm")
                self.assertEqual(receipt["sections"]["software.registry"], "partial")
                self.assertEqual(receipt["sections"]["registry.wmi"], "collected" if status == "complete" else status)

    def test_same_location_with_conflicting_versions_or_views_preserves_distinct_evidence(self):
        first = {"name": "A", "version": "1", "vendor": "Company", "source": "registry",
                 "reference": "Key A", "registry_view": 64}
        second = {**first, "version": "2"}
        other_view = {**first, "registry_view": 32}
        report = self.rpc({}, software=[first], software_coverage={"registry": {"status": "partial", "records": 1}})
        extra = facts(software=[first, second, second, other_view, first],
                      software_coverage={"registry": {"status": "complete", "records": 5}})
        with mock.patch.object(managed_collectors, "read_rpc", return_value=("collected", canonical(extra))):
            managed_inventory.supplement_wmi_registry(report, None, {"computer": "QA-TEST"})
        self.assertEqual(report["wmi_registry"]["added_records"], 2)
        self.assertEqual(report["software_coverage"]["registry"], {"status": "partial", "records": 3})
        self.assertEqual([(row["version"], item["registry_view"]) for row in report["software"]
                          for item in row["evidence"]], [("1", 64), ("1", 32), ("2", 64)])

    def test_unrelated_or_duplicate_supplement_never_overwrites_primary_observations(self):
        a = {"name": "A", "source": "registry", "reference": "Key A"}
        b = {"name": "B", "source": "registry", "reference": "Key B"}
        for changes, expected in (
            ({"host": "OTHER", "software": [b]}, "untrusted"),
            ({"revision": 9, "software": [b]}, "untrusted"),
            ({"software": [a]}, "complete"),
        ):
            with self.subTest(changes=changes):
                report = self.rpc({}, software=[a], software_coverage={"registry": {"status": "partial", "records": 1}})
                before = deepcopy(report)
                extra = facts(**changes, software_coverage={"registry": {"status": "complete", "records": 1}})
                with mock.patch.object(managed_collectors, "read_rpc", return_value=("collected", canonical(extra))):
                    managed_inventory.supplement_wmi_registry(report, None, {"computer": "QA-TEST"})
                result = report.pop("wmi_registry")
                self.assertEqual(result["status"], expected)
                self.assertFalse(result["used"])
                self.assertEqual(report, before)

    def test_invalid_process_count_cannot_report_a_complete_list(self):
        for total in (True, -1, 2**64, None):
            with self.subTest(total=total):
                value = {"total": total, "entries": [{"name": "A", "pid": 7, "path": "a.exe"}]}
                report = self.rpc({"processes": section(value)})
                sample = report["audit"]["sections"]["processes"]
                self.assertEqual(sample["status"], "partial")
                self.assertEqual(sample["value"], {**value, "enumeration": "partial"})

    def test_verified_header_and_split_sections_agree_without_adding_requests(self):
        payloads = [{"processes": section({"total": 1, "entries": [{"pid": 0}]}, "partial")},
                    {"system_files": {"status": "unavailable", "reason": "provider_unavailable"}},
                    {"local_accounts": section({"accounts": []})}]
        reader = mock.Mock(side_effect=[("collected", canonical({"host": "QA-TEST", **doc})) for doc in payloads])
        split = windows_audit.collect_sections(reader, "192.0.2.1", "QA-TEST", probe_ports=False, inventory=facts())
        combined = self.rpc({k: v for doc in payloads for k, v in doc.items()})
        self.assertEqual(split["sections"], combined["audit"]["sections"])
        self.assertEqual(split["sections"]["processes"]["status"], "partial")
        self.assertEqual(reader.call_count, 3)

    def test_unreadable_top_level_arrays_do_not_drop_inventory_or_split_update_ids(self):
        service = section({"entries": [{"name": "Пример"}]})
        for damaged in (None, "KB123", 42, {"name": "A"}):
            with self.subTest(damaged=damaged):
                report = self.rpc({"services": service}, warnings=None, updates=damaged, software=damaged)
                self.assertEqual(report["updates"], [])
                self.assertEqual(report["software"], [])
                self.assertEqual(report["audit"]["sections"]["services"], service)
                self.assertEqual(report["warnings"].count("updates_unavailable"), 1)
                self.assertEqual(report["warnings"].count("software_unavailable"), 1)
                receipt = managed_inventory.inventory_receipt(report, "rpc")
                self.assertEqual(receipt["sections"]["updates"], "unavailable")
                self.assertEqual(receipt["sections"]["software"], "unavailable")
        warnings = ["software_unavailable", "updates_unavailable"]
        broken = self.rpc({}, warnings=warnings, updates=None, software=None)
        for warning in warnings:
            self.assertEqual(broken["warnings"].count(warning), 1)
        empty = self.rpc({}, warnings=[], updates=[], software=[])
        for warning in warnings:
            self.assertNotIn(warning, empty["warnings"])

    def test_receipt_handles_old_file_rows_without_fabricating_a_request_plan(self):
        for value, expected in (
            ({}, {}),
            ({"files": [{"relative_path": "A"}]}, {"unreported": 1}),
            ({"files": [{"status": "absent"}, {"status": None}, {"status": {}}]},
             {"absent": 1, "unreported": 2}),
        ):
            with self.subTest(value=value):
                report = self.rpc({"system_files": section({"scope": "system_sample", **value}, "partial")})
                original = deepcopy(report)
                receipt = managed_inventory.inventory_receipt(report, "rpc")
                self.assertEqual(receipt["system_files"], {"requested": sum(expected.values()), "outcomes": expected})
                self.assertEqual(report, original)

    def test_invalid_secondary_list_cannot_replace_the_primary_source(self):
        report = self.rpc({}, software_coverage={"registry": {"status": "unavailable"}})
        extra = facts(software=None, software_coverage={"registry": {"status": "complete", "records": 1}})
        with mock.patch.object(managed_collectors, "read_rpc", return_value=("collected", canonical(extra))):
            managed_inventory.supplement_wmi_registry(report, None, {"computer": "QA-TEST"})
        self.assertEqual(report["software_coverage"]["registry"]["status"], "unavailable")
        self.assertEqual(report["wmi_registry"]["status"], "unavailable")
        self.assertFalse(report["wmi_registry"]["used"])

    def test_rpc_file_plan_requires_proof_and_never_overrides_foreign_scope(self):
        names = list(managed_collectors.RPC_SYSTEM_FILES)
        defaults = {"protocol": managed_collectors.INVENTORY_PROTOCOL}
        actual = [{"relative_path": names[0], "path": "C:\\Windows\\" + names[0], "status": "absent"}]
        for value, fields in (
            ({"files": []}, {}), ({"folders": [{"path": "D:\\"}]}, {}),
            ({"files": [{"path": "D:\\other.bin"}]}, {}),
            ({"files": actual}, {"protocol": "other"}), ({"files": actual}, {"registry_only": True}),
            ({"files": actual}, {"system_file_plan": names[::-1]}), ({"files": actual}, {"expected": None}),
            ({"files": actual, "scope": "custom"}, {}), ({"files": actual, "source": "custom"}, {}),
            ({"files": actual, "system_file_plan": names[:1]}, {}), ({"files": actual, "expected": 6}, {}),
            ({"files": actual, "additional_observations": "previous"}, {}),
        ):
            with self.subTest(value=value, fields=fields):
                supplied = section(value, "partial")
                report = self.rpc({"system_files": supplied}, **{**defaults, **fields})
                self.assertEqual(report["audit"]["sections"]["system_files"], supplied)
        bad = section({"scope": "system_sample", "source": "WMI:CIM_DataFile", "files": None})
        report = self.rpc({"system_files": bad}, **defaults)
        self.assertEqual(report["audit"]["sections"]["system_files"]["value"]["files"], [])
        for fields in ({"system_file_plan": names}, {"expected": names}):
            report = self.rpc({"system_files": section({"files": []})}, **fields, **defaults)
            sample = report["audit"]["sections"]["system_files"]["value"]
            self.assertNotIn("source", sample)
            self.assertEqual([row["status"] for row in sample["files"]], ["unreported"] * len(names))

    def test_rpc_file_evidence_preserves_conflicts_extra_data_and_exact_counts(self):
        names = managed_collectors.RPC_SYSTEM_FILES
        protocol = managed_collectors.INVENTORY_PROTOCOL

        def observation(i, status, **extra):
            return {"relative_path": names[i], "path": "C:\\Windows\\" + names[i], "status": status, **extra}

        known = observation(0, "collected", version="1.0", size=0, provider="original")
        known["relative_path"] = names[0].upper()
        conflict = [observation(1, "collected", version="1.0", size=size) for size in (1, True)]
        denied = observation(2, "unavailable", reason="access_denied", version="stale", size=10)
        unknown = observation(3, "collected", version="v" * 161)
        invalid = observation(4, "no_version", path="D:\\elsewhere", size=33)
        extra = {"relative_path": "Other\\third.dll", "version": "0.3"}
        previous = {"path": "retained"}
        value = {"files": [known, known, *conflict, denied, unknown, invalid, extra],
                 "folders": [{"path": "D:\\"}], "additional_observations": [previous], "collector": "sample"}
        report = self.rpc({"system_files": section(value)}, protocol=protocol)
        sample = report["audit"]["sections"]["system_files"]
        self.assertEqual(sample["status"], "partial")
        data = sample["value"]
        self.assertEqual(data["additional_observations"], [previous, extra])
        self.assertEqual(data["folders"], value["folders"])
        self.assertEqual(data["collector"], value["collector"])
        self.assertNotIn("source", data)
        rows = data["files"]
        self.assertEqual(rows[0], {**known, "relative_path": names[0]})
        self.assertEqual(rows[1]["observations"], conflict)
        self.assertEqual(rows[2]["reason"], "access_denied")
        self.assertEqual(rows[3]["observations"], [unknown])
        self.assertEqual(rows[4]["observations"], [invalid])
        self.assertTrue(all("version" not in row and "size" not in row for row in rows[1:]))
        receipt = managed_inventory.inventory_receipt(report, "rpc")
        self.assertEqual(receipt["system_files"], {"requested": len(names),
                         "outcomes": {"collected": 1, "unavailable": 1, "unreported": 4}})
        again = self.rpc({"system_files": sample}, protocol=protocol)
        self.assertEqual(again["audit"]["sections"]["system_files"], sample)

    def test_rpc_old_envelope_and_untrusted_paths_cannot_claim_plan_results(self):
        protocol = managed_collectors.INVENTORY_PROTOCOL
        names = managed_collectors.RPC_SYSTEM_FILES
        row = {"relative_path": names[0], "path": "C:\\Данные\\" + names[0], "status": "no_version", "size": 0}
        sample = {"files": [row], "folders": [{"path": "D:\\other"}]}
        report = self.rpc({"system_files": section(section(sample, "partial"))}, protocol=protocol)
        self.assertEqual(report["audit"]["sections"]["system_files"], section(sample, "partial"))
        kernel = next(name for name in names if "k" in name.lower())
        mismatch = {**row, "relative_path": kernel, "path": "C:\\Windows\\" + kernel.replace("k", "K")}
        report = self.rpc({"system_files": section({"files": [row, mismatch]})}, protocol=protocol)
        entries = report["audit"]["sections"]["system_files"]["value"]["files"]
        self.assertEqual(entries[0], row)
        self.assertEqual(entries[names.index(kernel)]["status"], "unreported")
        self.assertEqual(entries[names.index(kernel)]["observations"], [mismatch])

    def test_registry_supplement_keeps_short_host_check_and_denies_conflicting_dns(self):
        package = {"name": "B", "source": "registry", "reference": "Key B"}
        for computer, fields, accepted in (
            ("QA-TEST", {"dns_name": "qa-test.example.invalid."}, True),
            ("QA-TEST", {}, True),
            ("QA-TEST", {"dns_name": "qa-test.different.invalid"}, False),
            ("qa-test.different.invalid", {}, False),
            ("QA-TEST", {"host": "OTHER", "netbios_name": "QA-TEST", "dns_name": "qa-test.example.invalid"}, False),
        ):
            with self.subTest(computer=computer, fields=fields):
                report = self.rpc({}, dns_name="QA-TEST.EXAMPLE.INVALID",
                                  software_coverage={"registry": {"status": "partial", "records": 0}})
                extra = facts(**fields, software=[package], software_coverage={"registry": {"status": "complete"}})
                with mock.patch.object(managed_collectors, "read_rpc", return_value=("collected", canonical(extra))):
                    managed_inventory.supplement_wmi_registry(report, None, {"computer": computer})
                self.assertEqual(report["wmi_registry"]["used"], accepted)
                self.assertEqual(report["wmi_registry"]["status"], "complete" if accepted else "untrusted")
                self.assertEqual([row["name"] for row in report["software"]], ["B"] if accepted else [])

    def test_windows_11_native_failure_stages_match_in_agent_and_agentless_reports(self):
        win11 = {"os": "Microsoft Windows 11 Pro", "release": "10.0.22631", "build": "22631"}
        for key, reason, code in (
            ("secure_boot", "firmware_type", 5),
            ("secure_boot", "secure_boot_variable", 5),
            ("servicing", "dism_initialize", -1_073_217_536),
            ("servicing", "dism_open_session", -1_073_217_534),
            ("servicing", "dism_get_packages", -1_073_217_533),
            ("servicing", "esu_query", -2_147_217_406),
            ("servicing", "cbs_reboot", 5),
        ):
            with self.subTest(reason=reason):
                failure = {"status": "unavailable", "reason": reason, "code": code}
                document = {"format": folder_snapshots.COLLECTOR, "platform": "windows",
                            "inventory": facts(**win11), "sections": {key: failure}}
                for report in (self.rpc({key: failure}, **win11),
                               folder_snapshots.parse(canonical(document), "192.0.2.9")):
                    self.assertEqual(report["audit"]["sections"][key], failure)
                    self.assertIn("windows_audit_incomplete", report["warnings"])

    def test_native_diagnostics_require_fixed_stage_unavailable_status_and_bounded_integer(self):
        failure = {"status": "unavailable", "reason": "secure_boot_variable"}

        def normalize(entry):
            return windows_audit.normalize_sections({"secure_boot": entry})["secure_boot"]

        self.assertEqual(normalize(failure), failure)
        for code in (-(2**31), -1, 0, 2**31, 2**32 - 1):
            with self.subTest(code=code):
                supplied = {**failure, "code": code}
                self.assertEqual(normalize(supplied), supplied)
        for code in (-(2**31) - 1, 2**32, None, True, False, "5", 5.0, [], {}):
            with self.subTest(kind=type(code).__name__):
                self.assertEqual(normalize({**failure, "code": code}), failure)
        for supplied in (section({}), section({}, "partial"), {"status": "not_applicable"}):
            with self.subTest(status=supplied["status"]):
                self.assertEqual(normalize({**failure, "code": 5, **supplied}), supplied)
        for reason in ("access_denied", "provider_unavailable", "timeout", "read_error"):
            legacy = {"status": "unavailable", "reason": reason}
            self.assertEqual(normalize({**legacy, "code": 5}), legacy)
        for reason in (None, False, [], {}, " ".join(("unrecognized", "stage"))):
            result = normalize({"status": "unavailable", "reason": reason, "code": 5})
            self.assertEqual(set(result), {"status"})
