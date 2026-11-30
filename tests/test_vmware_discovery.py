import base64
from datetime import datetime, timezone
import gzip
from ipaddress import ip_address
import json
import os
from pathlib import Path
from random import Random
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from pydantic import ValidationError

from auditledger import bdu_assessment, managed_audit_report, managed_collectors, managed_inventory, snapshot_storage, windows_audit
from auditledger.model import canonical, sha256
from auditledger.sources.base import CatalogError


class VmwareDiscoveryTests(TestCase):
    def test_windows_ssh_transports_full_probe_outside_command_line(self):
        profile = SimpleNamespace(file_roots=(r"C:\Portable tools",))
        short, request = managed_collectors.windows_ssh_command(profile, "Write-Output 'ok'")
        self.assertTrue(short.startswith("cmd.exe "))
        self.assertIsNone(request)

        script = "# " + Random(0).randbytes(12000).hex()
        command, request = managed_collectors.windows_ssh_command(profile, script)
        self.assertTrue(command.startswith("powershell.exe "))
        self.assertLess(len(command), 8000)
        self.assertTrue(request.endswith(b"\n"))
        probe = json.loads(gzip.decompress(base64.b64decode(request)))
        self.assertEqual(probe, managed_collectors.windows_probe(profile, script))

    def test_transport_timeout_does_not_log_command_arguments(self):
        secret = "synthetic-transport-argument"
        with self.assertRaises(subprocess.TimeoutExpired) as caught:
            managed_collectors.bounded_command(
                [sys.executable, "-c", "import time; time.sleep(10)", secret], timeout=0.2,
            )
        self.assertEqual(caught.exception.cmd, "inventory transport")
        self.assertNotIn(secret, str(caught.exception))

    def test_encrypted_snapshot_rejects_modified_ciphertext_or_moved_record(self):
        report = {"role": "workstation", "software": [{"name": "Private inventory"}]}
        row = {"project_id": "p", "operation_id": "op", "asset": "192.0.2.4", "report": report,
               "sha256": sha256(canonical(report))}
        with TemporaryDirectory() as folder:
            key = Path(folder) / "storage.key"
            snapshot_storage.create_key(key)
            with patch.dict(os.environ, {snapshot_storage.KEY_SETTING: str(key)}):
                stored = snapshot_storage.seal(row, snapshot_storage.load_key(required=True))
                self.assertNotEqual(stored["nonce"], snapshot_storage.seal(row, key.read_bytes())["nonce"])
                self.assertNotIn("Private inventory", json.dumps(stored))
                self.assertEqual(snapshot_storage.open_snapshot({**row, "report": stored})["report"], report)
                with self.assertRaises(CatalogError):
                    snapshot_storage.open_snapshot({**row, "asset": "192.0.2.5", "report": stored})
                ciphertext = bytearray(base64.b64decode(stored["data"]))
                ciphertext[-1] ^= 1
                corrupt = {**stored, "data": base64.b64encode(ciphertext).decode("ascii")}
                with self.assertRaises(CatalogError):
                    snapshot_storage.open_snapshot({**row, "report": corrupt})

    def test_only_current_in_scope_leases_supply_ssh_identities(self):
        def lease(ip, name, end):
            return (
                f'lease {ip} {{\n'
                '  starts 6 2026/11/28 06:00:00;\n'
                f'  ends 6 2026/11/28 {end};\n'
                f'  client-hostname "{name}";\n'
                '}\n'
            )

        with TemporaryDirectory() as folder:
            root = Path(folder)
            profile = managed_inventory.HostProfile(username="AuditLedger", dns_suffixes=["vmware.audit.test"],
                                                    transport="ssh", identity_file=str(root / "key"),
                                                    known_hosts=str(root / "known_hosts"))
            leases = root / "vmnetdhcp.leases"
            leases.write_text(
                lease("192.0.2.5", "WINDOWS-PC", "08:00:00")
                + lease("192.0.2.6", "OLD-PC", "08:00:00")
                + lease("192.0.2.6", "OLD-PC", "06:30:00")
                + lease("192.0.2.7", "other.example", "08:00:00")
                + lease("192.0.2.8", "OUTSIDE", "08:00:00"), encoding="ascii")
            result = managed_inventory.discover_vmware(
                leases, ip_address("192.0.2.5"), ip_address("192.0.2.7"), profile,
                now=datetime(2026, 11, 28, 7, 0, tzinfo=timezone.utc))
        self.assertEqual(result["checked"], 3)
        self.assertEqual(result["hosts"], [{"asset": "192.0.2.5", "hostname": "windows-pc.vmware.audit.test",
                                            "addresses": ["192.0.2.5"]}])

    def test_windows_file_scope_accepts_only_local_directories(self):
        auth = dict(username="AuditLedger", dns_suffixes=["vmware.audit.test"], transport="winrm",
                    password_file=str(Path.cwd() / "secret"))
        profile = managed_inventory.HostProfile(**auth, file_roots=[
            "C:\\Program Files\\Vendor\\", "c:\\program files\\vendor", "D:\\Apps",
        ])
        self.assertEqual(profile.file_roots, [r"C:\Program Files\Vendor", r"D:\Apps"])
        full = managed_inventory.HostProfile(**auth)
        self.assertEqual(json.loads(managed_collectors.windows_probe(full)["file_roots_json"]),
                         {"paths": [], "all_local_disks": True})
        self.assertFalse(json.loads(managed_collectors.windows_probe(profile)["file_roots_json"])["all_local_disks"])
        self.assertFalse(json.loads(managed_collectors.windows_probe(full, "read_only_probe")["file_roots_json"])
                         ["all_local_disks"])
        for root in (r"\\server\share", r"C:\Apps\..", "D:\\", r"C:\Apps\*", r"C:\Apps:stream", r"C:\NUL"):
            with self.subTest(root=root), self.assertRaises(ValidationError):
                managed_inventory.HostProfile(**auth, file_roots=[root])

    def test_windows_report_merges_product_evidence_and_reports_incomplete_sources(self):
        product = dict(name="Example", version="1.0", vendor="Vendor")
        report = managed_inventory.windows_report(json.dumps({
            "platform": "windows", "os": "Windows",
            "software": [
                dict(**product, source="registry", reference="machine-path"),
                dict(**product, source="msi", reference="product-code"),
                dict(**product, source="user_registry", reference="user-path", scope="user-1"),
                dict(**product, source="user_registry", reference="user-path", scope="user-2"),
                dict(**product, source="appx", reference="full-package-name", registrations=2),
                dict(**product, source="services", reference="service-name"),
                dict(**product, source="files", reference="file1.exe"),
                dict(**product, source="files", reference="file2.exe"),
            ],
            "software_coverage": {
                "registry": {"status": "complete", "records": 1},
                "msi": {"status": "complete", "records": 1},
                "user_registry": {"status": "partial", "records": 2, "profiles": 3, "profiles_unloaded": 1},
                "appx": {"status": "complete", "records": 1},
                "services": {"status": "complete", "records": 1},
                "files": {"status": "partial", "records": 2, "limited": True},
            },
        }))
        grouped = {item["kind"]: item for item in report["software"]}
        self.assertEqual(set(grouped), {"application", "appx", "service", "file"})
        self.assertEqual([item["source"] for item in grouped["application"]["evidence"]],
                         ["registry", "msi", "user_registry", "user_registry"])
        self.assertEqual(grouped["appx"]["evidence"][0]["registrations"], 2)
        self.assertEqual(len(grouped["file"]["evidence"]), 2)
        self.assertEqual(report["software_coverage"]["user_registry"]["profiles_unloaded"], 1)
        self.assertTrue(report["software_coverage"]["files"]["limited"])
        self.assertEqual(report["warnings"], ["windows_software_incomplete"])

    def test_windows_catalog_checks_architecture_version_and_conflicts(self):
        product = {"vendor": "Microsoft", "product": "Windows 10 Version 22H2", "platforms": ["x64-based Systems"]}
        version = {"version": "10.0.19045.0", "lessThan": "10.0.19045.6456", "status": "affected"}
        installed = (10, 0, 19045, 2006)
        self.assertEqual(windows_audit.windows_range({**product, "versions": [version]}, installed)["until"], "10.0.19045.6456")
        self.assertIsNone(windows_audit.windows_range({**product, "platforms": ["32-bit"],
                                                    "versions": [version]}, installed))
        self.assertIsNone(windows_audit.windows_range({**product, "versions": [
            version, {"version": "10.0.19045.2006", "status": "unaffected"}]}, installed))

    def test_windows_cna_exact_revision_overrides_a_broader_candidate(self):
        windows = {"vendor": "Microsoft", "product": "Windows 10 Version 22H2", "platforms": ["x64-based Systems"]}
        platform = SimpleNamespace(product=windows["product"], architecture="x64", installed=(10, 0, 19045, 2006),
                                   names=lambda: {windows["product"].lower()})
        report = {"architecture": "64-bit", "software": [], "audit": {"sections": {}}}
        affected = {**windows, "versions": [{"version": "10.0.19045.0", "lessThan": "10.0.19045.6456", "status": "affected"}]}
        exception = {**windows, "versions": [{"version": "10.0.19045.2006", "status": "unaffected"}]}
        row = {"external_id": "CVE-2099-10001", "containers": [{"origin": "cna", "data": {"affected": [affected, exception]}}]}
        review = []
        with patch.object(windows_audit.windows_platform, "from_report", return_value=platform):
            self.assertEqual(windows_audit.evaluate_catalog(report, [row], review=review), [])
        self.assertEqual([(r["id"], r["status"]) for r in review], [(row["external_id"], "not_applicable")])

    def test_windows_catalog_uses_bounded_status_changes_on_the_same_build(self):
        product = {"vendor": "Microsoft", "product": "Windows 10 Version 22H2", "platforms": ["x64-based Systems"]}
        versions = [{"version": "10.0.19045.1", "lessThan": "10.0.19045.3000", "status": "affected",
                    "changes": [{"at": "10.0.19045.2006", "status": "unaffected"},
                                {"at": "10.0.19045.1000", "status": "affected"}]}]
        report = {**product, "versions": versions}
        self.assertEqual(windows_audit.windows_range(report, (10, 0, 19045, 2005))["until"], "10.0.19045.2006")
        self.assertIsNone(windows_audit.windows_range(report, (10, 0, 19045, 2006)))

    def test_windows_ports_distinguish_reachability_and_risk(self):
        raw = {"smb": {"value": {"server_sign": False}},
               "tcp": {"value": {"entries": [{"port": 445, "ip": "0.0.0.0"}, {"port": 443, "ip": "127.0.0.1"}]}},
               "udp": {"value": {"entries": [{"port": 5355, "ip": "0.0.0.0"}]}}}
        with patch.object(windows_audit, "reachability", return_value={445:"reachable"}):
            mapped = {row["port"]: row for row in windows_audit.describe_ports(raw, "192.0.2.5")}
        self.assertEqual(mapped[445]["severity"], "high")
        self.assertEqual(mapped[443]["reachability"], "local")
        self.assertEqual(mapped[5355]["reachability"], "unverified")

    def test_application_cve_uses_installed_product_version_and_process_identity(self):
        registry = {"kind": "application", "name": "Microsoft Edge", "version": "158.0.4370.45",
                    "vendor": "Microsoft Corporation"}
        update_file = {**registry, "kind": "file", "version": "1.3.319.43"}
        process = {"pid": 20, "name": "msedge.exe", "product": "Microsoft Edge", "vendor": "Microsoft Corporation",
                   "version": registry["version"]}
        report = {"architecture": "64-bit", "software": [update_file, registry],
                  "audit": {"sections": {"processes": {"value": {"entries": [
                      process, {**process, "pid": 21, "vendor": "Unrelated Inc."}]}}}}}
        affected = {"product": "Microsoft Edge (Chromium-based)", "vendor": "Microsoft",
                    "versions": [{"version": "1.0.0.0", "lessThan": "150.0.0.0", "status": "affected"}]}
        data = {"affected": [affected], "descriptions": [{"lang": "en", "value": "Publisher description"}]}
        row = {"external_id": "CVE-2026-123456", "containers": [{"origin": "cna", "data": data}]}
        self.assertEqual(windows_audit.evaluate_catalog(report, [row]), [])
        affected["versions"][0]["lessThan"] = "159.0.0.0"
        matches = windows_audit.evaluate_catalog(report, [row])
        entry, = matches
        self.assertEqual(entry["version"], registry["version"])
        self.assertEqual(entry["description"], "Publisher description")
        _, processes = windows_audit.coverage_and_processes(report, matches, {("microsoft edge", "microsoft")})
        self.assertEqual(processes[0]["cve_ids"], ["CVE-2026-123456"])
        self.assertEqual(processes[1]["catalog_status"], "unverified")

    def test_catalog_honors_most_recent_status_change_in_application_range(self):
        affected = {"product": "Example", "platforms": ["Windows"],
                    "versions": [{"version": "1.0", "lessThan": "4.0", "status": "affected", "changes": [
                        {"at": "3.0", "status": "unaffected"}, {"at": "2.0", "status": "affected"}]}]}
        self.assertIsNotNone(windows_audit.application_range(affected, (2, 5, 0, 0)))
        self.assertIsNone(windows_audit.application_range(affected, (3, 5, 0, 0)))

    def test_catalog_supports_zero_start_and_simple_open_ranges(self):
        candidate = windows_audit.product_version("22.01")
        limit = windows_audit.product_version("25.01")
        for rule in ({"version": "0", "lessThan": "25.01"}, {"version": "< 25.01"}):
            affected = {"product": "7-Zip", "versions": [{**rule, "status": "affected", "versionType": "custom"}]}
            self.assertEqual(windows_audit.application_range(affected, candidate),
                             {"from": "0", "until": "25.01", "inclusive": False, "exact": False})
            self.assertIsNone(windows_audit.application_range(affected, limit))
        bound = {"versions": [{"version": "<= 25.01", "status": "affected"}]}
        self.assertTrue(windows_audit.application_range(bound, limit)["inclusive"])

    def test_reference_suite_for_windows_catalog_attribution(self):
        name, vendor = "Reference Tool", "Reference Publisher"
        cve = {"vendor": vendor, "product": name,
               "versions": [{"version": "4.2 (x64)", "status": "affected"}]}
        bdu = {"name": name, "vendor": vendor, "version": "4.2", "platform": "x64"}
        reference = {"name": name, "vendor": vendor, "version": "4.2", "source": "files",
                     "reference": r"D:\Portable\reference.exe", "architecture": "x64"}
        cases = (
            ("x64 binary", {}, {}, {}, True, True),
            ("x86 binary on x64 host", {"architecture": "x86"}, {}, {}, False, False),
            ("arm64 binary", {"architecture": "arm64"}, {}, {}, False, False),
            ("unknown architecture", {"architecture": ""}, {}, {}, False, False),
            ("wrong publisher", {"vendor": "Unrelated Publisher"}, {}, {}, False, False),
            ("wrong product", {"name": "Reference Tool Pro"}, {}, {}, False, False),
            ("newer version", {"version": "4.3"}, {}, {}, False, False),
            ("unusable version", {"version": "0.0"}, {}, {}, False, False),
            ("old component cache", {"reference": r"C:\Windows\WinSxS\reference.exe"}, {}, {}, False, False),
            ("catalog limits platform", {}, {"platforms": ["Linux"]}, {"platform": "Linux"}, False, False),
            ("x64 package", {"source": "appx", "reference": "ReferenceTool_4.2.0.0_x64__publisher", "architecture": ""},
             {}, {}, True, True),
            ("x64 program and vendor unaffected", {}, {"versions": [{"version": "4.2", "status": "unaffected"}]},
             {}, False, True),
            ("x64 version in numeric interval", {}, {"platforms": ["Windows x64"], "versions": [
                {"version": "0", "lessThan": "4.3", "status": "affected"}]}, {"version": "до 4.3"}, True, True),
        )
        for label, observed, cve_rule, bdu_rule, expected_cve, expected_bdu in cases:
            with self.subTest(label=label):
                report = {"architecture": "64-bit", "audit": {"sections": {}},
                          "software": managed_inventory.windows_software([{**reference, **observed}], True)}
                cve_record = {"external_id": "CVE-2026-10001", "containers": [
                    {"origin": "cna", "data": {"affected": [{**cve, **cve_rule}]}}]}
                bdu_record = {"external_id": "BDU:2026-10001", "products": [
                    {"children": [{"name": key, "text": value} for key, value in {**bdu, **bdu_rule}.items()]}]}
                matched = windows_audit.evaluate_catalog(report, [cve_record])
                assessments = bdu_assessment.evaluate(report, [bdu_record])
                self.assertEqual(bool(matched), expected_cve)
                self.assertEqual(bool(list(bdu_assessment.bdu_only(assessments, set()))), expected_bdu)
                if matched:
                    self.assertEqual(matched[0]["version_evidence"][0]["architecture"], "x64")

    def test_architecture_specific_finding_does_not_leak_into_other_inventory_rows(self):
        x86 = {"name": "Reference Tool", "vendor": "Reference Publisher", "version": "4.2", "kind": "file",
               "evidence": [{"source": "files", "reference": r"D:\Portable\x86\reference.exe", "architecture": "x86"}]}
        x64 = {**x86, "evidence": [{"source": "files", "reference": r"D:\Portable\x64\reference.exe", "architecture": "x64"}]}
        report = {"architecture": "64-bit", "audit": {"sections": {}}, "software": [x86, x64]}
        cve = {"external_id": "CVE-2026-10001", "containers": [{"origin": "cna", "data": {"affected": [
            {"vendor": x86["vendor"], "product": x86["name"], "versions": [{"version": "4.2 (x64)", "status": "affected"}]},
        ]}}]}
        match, = windows_audit.evaluate_catalog(report, [cve])
        self.assertEqual([row["reference"] for row in match["version_evidence"]], [x64["evidence"][0]["reference"]])
        lookup = managed_audit_report.inventory_assessment({"vulnerability_matches": [match], "application_assessment": [
            {**x86, "ids": [match["id"]], "bdu_ids": [], "status": "matched"}]})
        self.assertEqual(lookup(x86)["ids"], [])
        self.assertEqual(lookup(x86)["status"], "unverified")
        self.assertEqual(lookup(x64)["ids"], [match["id"]])

        rows = cve["containers"][0]["data"]["affected"]
        rows[0]["versions"].append({"version": "3.0", "lessThan": "4.5", "status": "affected"})
        rows[0]["platforms"] = ["x64"]
        rows.append({**rows[0], "platforms": ["x86"], "versions": [
            {"version": "3.0", "lessThan": "4.4", "status": "affected"}]})
        match, = windows_audit.evaluate_catalog(report, [cve])
        self.assertEqual(set(managed_audit_report.affected_range_labels(match["range"])),
                         {"точная версия 4.2 (x64)", "3.0 ≤ версия < 4.4 (x86)"})
        self.assertEqual({row["reference"] for row in match["version_evidence"]},
                         {x86["evidence"][0]["reference"], x64["evidence"][0]["reference"]})
        bdu = {"external_id": "BDU:2026-10001", "products": [
            {"children": [{"name": key, "text": value} for key, value in {
                "name": x86["name"], "vendor": x86["vendor"], "version": upper, "platform": architecture}.items()]}
            for architecture, upper in (("x86", "до 4.4"), ("x64", "до 4.5"))]}
        assessed = bdu_assessment.evaluate(report, [bdu])
        standalone, = bdu_assessment.bdu_only(assessed, set())
        self.assertEqual(set(managed_audit_report.affected_range_labels(standalone["range"])),
                         {"до 4.4 (x86)", "до 4.5 (x64)"})
        self.assertEqual({row["reference"] for row in standalone["version_evidence"]},
                         {x86["evidence"][0]["reference"], x64["evidence"][0]["reference"]})

    def test_onenote_macos_range_does_not_exclude_the_separate_windows_product(self):
        portable_name = {"name": "Microsoft OneNote", "vendor": "Microsoft Corporation", "version": "16.0.14326.22594",
                         "kind": "appx"}
        windows_name = {**portable_name, "name": "Microsoft OneNote 2016", "version": "16.0.5400.0", "kind": "application"}
        report = {"architecture": "64-bit", "software": [portable_name, windows_name], "audit": {"sections": {}}}
        affected = [{"vendor": "Microsoft", "product": "Microsoft OneNote", "versions": [
            {"version": "1.0.0", "lessThan": "16.96.25033028", "status": "affected"}]},
            {"vendor": "Microsoft", "product": "Microsoft OneNote 2016", "platforms": ["Windows"], "versions": [
                {"version": "16.0.0", "lessThan": "16.0.5495.1001", "status": "affected"}]}]
        cve = {"external_id": "CVE-2025-29822", "containers": [{"origin": "cna", "data": {"affected": affected}}]}
        matched, = windows_audit.evaluate_catalog(report, [cve])
        self.assertEqual(matched["product"], windows_name["name"])

    def test_cached_binaries_are_inventoried_without_applicability_inference(self):
        cached = {"kind": "file", "name": "Example", "version": "1.2", "vendor": "Example Inc.",
                  "evidence": [{"reference": r"C:\Windows\WinSxS\example.exe"}]}
        active = {**cached, "evidence": [{"reference": r"C:\Program Files\Example\example.exe"}]}
        self.assertFalse(windows_audit.application_targets({"software": [cached]}))
        self.assertIn("example", windows_audit.application_targets({"software": [active]}))

    def test_file_only_match_is_preliminary_and_explicit_exclusion_wins(self):
        item = {"kind": "file", "name": "Example", "version": "2.0", "vendor": "Example Inc.",
                "evidence": [{"source": "files", "reference": r"C:\Portable\example.exe"}]}
        report = {"architecture": "64-bit", "software": [item], "audit": {"sections": {}}}
        affected = {"product": "Example", "vendor": "Example Inc.", "platforms": ["Windows"],
                    "versions": [{"version": "1.0", "lessThan": "3.0", "status": "affected"}]}
        data = {"affected": [affected], "descriptions": [{"lang": "en", "value": "Example description"}]}
        row = {"external_id": "CVE-2026-123456", "containers": [{"origin": "cna", "data": data}]}
        result, = windows_audit.evaluate_catalog(report, [row])
        self.assertEqual(result["assignment"]["basis"], "observed_file")
        self.assertIn("Предварительное", managed_audit_report.assignment_label(result))
        data["affected"].append({**affected, "versions": [{"version": "2.0", "status": "unaffected"}]})
        self.assertEqual(windows_audit.evaluate_catalog(report, [row]), [])
        data["affected"].pop()
        self.assertEqual(windows_audit.evaluate_catalog({**report, "software": [{**item, "vendor": ""}]}, [row]), [])

    def test_portable_executable_is_evaluated_alongside_newer_installed_copy(self):
        portable = {"kind": "file", "name": "Example", "version": "1.3", "vendor": "Example Inc.", "evidence": [
            {"source": "files", "reference": r"C:\Windows\WinSxS\example.exe"},
            {"source": "files", "reference": r"D:\Tools\Portable\example.exe"},
        ]}
        installed = {**portable, "kind": "application", "version": "3.0", "evidence": []}
        updater = {**portable, "version": "1.1",
                   "evidence": [{"source": "files", "reference": r"C:\Program Files\Example\ExampleUpdater.exe"}]}
        update_helper = {**updater, "version": "1.2", "evidence": [
            {"source": "files", "reference": r"C:\Program Files\Example\ExampleUpdate\1.2\RegisterShell.exe"},
        ]}
        report = {"software": [installed, updater, update_helper, portable], "architecture": "64-bit",
                  "audit": {"sections": {}}}
        vendor = {"affected": [{"product": "Example", "vendor": "Example Inc.", "platforms": ["Windows"],
                                "versions": [{"version": "1.0", "lessThan": "2.0", "status": "affected"}]}]}
        result, = windows_audit.evaluate_catalog(report, [
            {"external_id": "CVE-2026-123456", "containers": [{"origin": "cna", "data": vendor}]},
        ])
        self.assertEqual((result["version"], result["assignment"]["basis"]), ("1.3", "observed_file"))
        self.assertEqual(result["version_evidence"][0]["reference"], r"D:\Tools\Portable\example.exe")
        self.assertIn(("example inc", (1, 3, 0, 0)), bdu_assessment.targets(report)["example"])

    def test_windows_report_prioritizes_findings_and_links_each_card(self):
        low = {"id": "CVE-2026-10001", "product": windows_audit.WINDOWS_PRODUCT, "version": "10.0.19045.1",
               "scope": "os", "score": 2.0, "severity": "low", "range": {"raw": "10.0.19045.1", "inclusive": True}}
        high = {**low, "id": "CVE-2026-10002", "score": 9.8, "severity": "critical",
                "primary_bdu": {"id": "BDU:2026-10002", "solution": "Для Astra Linux обновите пакет из репозитория."},
                "remediation": "Установите исправление Windows.", "bdu_ids": ["BDU:2026-10002"]}
        clean = {"name": "A Clean", "vendor": "Example Inc.", "version": "1.0", "kind": "application"}
        portable = {**clean, "name": "Z Portable", "kind": "file",
                    "evidence": [{"source": "files", "reference": r"D:\Portable\tool.exe"}]}
        assessed = {**portable, "ids": [], "bdu_ids": ["BDU:2026-10002"], "status": "matched"}
        quiet = {**clean, "ids": [], "bdu_ids": [], "status": "no_match"}
        snapshot = {"hostname": "win.lab.example", "asset": "192.0.2.5", "transport": "ssh", "identity": "AuditLedger",
                    "report": {"os": "Windows 10", "software": [clean, portable], "audit": {
                        "vulnerability_matches": [low, high], "application_assessment": [quiet, assessed],
                        "catalog_status": "evaluated"}}}
        html = managed_audit_report.render_html(snapshot)
        self.assertLess(html.index('href="#finding-1"'), html.index('href="#finding-2"'))
        self.assertEqual(set(re.findall(r'href="#(finding-\d+)"', html)),
                         set(re.findall(r'id="(finding-\d+)"', html)))
        self.assertIn('https://bdu.fstec.ru/vul/2026-10002', html)
        self.assertIn("Установите исправление Windows.", html)
        self.assertNotIn("Для Astra Linux обновите пакет", html)
        for section in ('id="applications"', 'id="file-inventory"'):
            tail = html.split(section, 1)[1]
            self.assertLess(tail.index("Z Portable"), tail.index("A Clean"))
        self.assertIn(r"D:\Portable\tool.exe", html.split('id="file-control"', 1)[1])
        pdf = managed_audit_report.render(snapshot)
        self.assertTrue(pdf.startswith(b"%PDF"))
        self.assertIn(b"https://www.cve.org/CVERecord?id=CVE-2026-10002", pdf)
        self.assertGreater(pdf.count(b"/Subtype /Link"), 20)

    def test_portable_7zip_matches_publisher_names_in_both_catalogs(self):
        path = r"D:\Portable\7z.exe"
        report = {"architecture": "64-bit", "audit": {"sections": {}}, "software": [
            {"name": "7-Zip", "version": "22.01", "vendor": "Igor Pavlov", "kind": "file",
             "evidence": [{"source": "files", "reference": path}]},
        ]}
        cve = {"external_id": "CVE-2023-40481", "containers": [{"origin": "cna", "data": {"affected": [
            {"product": "7-Zip", "vendor": "7-Zip", "versions": [{"version": "22.01", "status": "affected"}]},
        ]}}]}
        criteria = {"name": "7-Zip", "vendor": "Павлов Игорь", "version": "до 23.00", "platform": "Не указана"}
        bdu = {"external_id": "BDU:2023-04886", "products": [
            {"children": [{"name": key, "text": value} for key, value in criteria.items()]},
        ]}
        match, = windows_audit.evaluate_catalog(report, [cve])
        self.assertEqual(match["assignment"]["basis"], "observed_file")
        self.assertEqual(match["version_evidence"][0]["reference"], path)
        assessed = bdu_assessment.evaluate(report, [bdu])
        self.assertEqual(bdu_assessment.qualify([bdu["external_id"]], match, assessed),
                         ([(bdu["external_id"], "direct")], []))

    def test_catalog_requires_the_correct_7zip_binary_variant(self):
        files = [{"name": "7-Zip", "vendor": "Igor Pavlov", "version": "26.01", "kind": "file",
                  "evidence": [{"source": "files", "reference": rf"D:\Portable\{name}"}]}
                 for name in ("7za.exe", "7z.exe")]
        report = {"architecture": "64-bit", "audit": {"sections": {}}, "software": files[:1]}
        variants = ["CVE-2026-104086", "CVE-2026-130067", "CVE-2026-58052", "CVE-2026-125742", "CVE-2026-14266"]
        records = [{"external_id": code, "containers": [{"origin": "cna", "data": {"affected": [
            {"vendor": "7-Zip", "product": "7-Zip", "versions": [{"version": "26.01", "status": "affected"}]},
        ]}}]} for code in variants]
        self.assertEqual({item["id"] for item in windows_audit.evaluate_catalog(report, records)}, set(variants[-2:]))
        report["software"].append(files[1])
        matches = windows_audit.evaluate_catalog(report, records)
        assessments, _ = windows_audit.coverage_and_processes(report, matches, set())
        lookup = managed_audit_report.inventory_assessment({"vulnerability_matches": matches,
                                                           "application_assessment": assessments})
        self.assertEqual(set(lookup(files[0])["ids"]), set(variants[-2:]))
        self.assertEqual(set(lookup(files[1])["ids"]), set(variants))

    def test_sqlite_catalog_distinguishes_core_library_from_other_packages(self):
        file = {"name": "SQLite", "vendor": "SQLite Development Team", "version": "3.50.4+release.1", "kind": "file",
                "evidence": [{"source": "files", "reference": r"C:\Program Files\App\sqlite3.dll"}]}
        cached = {**file, "evidence": [{"source": "files", "reference": r"C:\Windows\WinSxS\app\sqlite3.dll"}]}
        report = {"architecture": "64-bit", "audit": {"sections": {}}, "software": [cached, file]}
        records = [{"external_id": code, "containers": [{"origin": "cna", "data": {"affected": [
            {"vendor": "SQLite", "product": "SQLite", "versions": [{"version": "3.50.4", "status": "affected"}]},
        ]}}]} for code in ("CVE-2026-119375", "CVE-2026-119586")]
        match, = windows_audit.evaluate_catalog(report, records)
        self.assertEqual(match["id"], "CVE-2026-119375")
        self.assertTrue(match["assignment"]["conditional"])
        fields = {"name": "SQLite", "vendor": "Hipp Wyrick Company Inc", "version": "от 3.50 до 3.50.4 включительно"}
        cards = [{"external_id": f"BDU:2026-1000{index}", "cve_ids": [code],
                  "products": [{"children": [{"name": k, "text": v} for k, v in fields.items()]}]}
                 for index, code in enumerate(("CVE-2026-119375", "CVE-2022-21227", "CVE-2026-51303"))]
        catalogued, = bdu_assessment.bdu_only(bdu_assessment.evaluate(report, cards), set())
        self.assertEqual(catalogued["id"], "BDU:2026-10000")
        assessments, _ = windows_audit.coverage_and_processes(report, [match], set())
        lookup = managed_audit_report.inventory_assessment({"vulnerability_matches": [match],
                                                           "application_assessment": assessments})
        self.assertEqual(lookup(file)["ids"], ["CVE-2026-119375"])
        self.assertEqual(lookup(cached)["ids"], [])

    def test_sql_server_client_libraries_are_not_engine_evidence(self):
        product = {"name": "Microsoft SQL Server", "version": "8.00.2040", "vendor": "Microsoft Corporation",
                   "kind": "file", "evidence": [{"source": "files", "reference": r"C:\Windows\SysWOW64\sqlwoa.dll"}]}
        engine = {**product, "evidence": [{"source": "files", "reference": r"D:\MSSQL\Binn\sqlservr.exe"}]}
        self.assertNotIn("microsoft sql server", windows_audit.application_targets({"software": [product]}))
        self.assertIn("microsoft sql server", windows_audit.application_targets({"software": [product, engine]}))

    def test_vmware_tools_component_card_is_bound_to_vgauth(self):
        code = "CVE-2026-123918"
        product = {"name": "VMware Tools", "vendor": "Broadcom Inc.", "version": "13.1.5", "kind": "file"}
        result = {"product": "VMware Tools", "vendor": "vmware", "version": "13.1.5", "scope": "application", "id": code}
        lookup = managed_audit_report.inventory_assessment({"vulnerability_matches": [result], "application_assessment": [
            {**product, "ids": [code], "status": "matched"}]})
        for path in (r"C:\Windows\System32\vmGuestLib.dll", r"C:\Users\Admin\AppData\Local\Temp\setup.exe"):
            self.assertEqual(lookup({**product, "evidence": [{"source": "files", "reference": path}]})["ids"], [])
        known = {**product, "evidence": [{"source": "files", "reference": r"C:\VMware Tools\VGAuthService.exe"}]}
        self.assertEqual(lookup(known)["ids"], [code])

    def test_bdu_primary_requires_compatible_product_platform_and_version(self):
        item = {"kind": "application", "name": "Example", "version": "2.0", "vendor": "Example Inc."}
        report = {"architecture": "64-bit", "software": [item], "audit": {"sections": {}}}

        def card(code, platform, version):
            fields = {"name": "Example", "vendor": "Example Inc.", "platform": platform, "version": version}
            return {"external_id": code, "products": [{"children": [{"name": k, "text": v} for k, v in fields.items()]}]}

        raw = [card("BDU:2026-00001", "Windows", "до 3.0"), card("BDU:2026-00002", "MacOS", "до 3.0"),
               card("BDU:2026-00003", "Windows", "-"), card("BDU:2026-00004", "Windows", "до 2.0")]
        assessments = bdu_assessment.evaluate(report, raw)
        result, rejected = bdu_assessment.qualify([row["external_id"] for row in raw],
                                                 {"product": "Example", "vendor": "example inc", "version": "2.0"},
                                                 assessments)
        self.assertEqual(result, [("BDU:2026-00001", "direct"), ("BDU:2026-00003", "correlation")])
        self.assertEqual(rejected, ["BDU:2026-00002", "BDU:2026-00004"])
        self.assertEqual(managed_audit_report.card_heading({"id": "CVE-2026-12345",
                         "primary_bdu": {"id": "BDU:2026-00001"}}), "BDU:2026-00001 · CVE-2026-12345")

    def test_zero_file_version_is_not_evidence_for_an_affected_app(self):
        file = {"kind": "file", "name": "Microsoft Photos", "vendor": "Microsoft Corporation", "version": "0.0.0.0"}
        package = {"kind": "appx", "name": "Microsoft.Windows.Photos", "version": "2026.11090.22001.0",
                   "vendor": "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"}
        report = {"architecture": "64-bit", "software": [file, package], "audit": {"sections": {}}}
        self.assertFalse(windows_audit.application_targets({"software": [file]}))
        self.assertEqual(list(windows_audit.application_targets(report)["microsoft photos"]),
                         [("microsoft", (2026, 11090, 22001, 0))])

    def test_windows_local_accounts_preserve_unavailable_and_actual_flags(self):
        data = windows_audit.normalize_accounts({"accounts": [
            {"name": "AuditLedger", "sid": "S-1-5-21-1-2-3-1000", "enabled": True,
             "locked": False, "admin_group": True, "profile_loaded": {}, "last_logon": {},
             "password_required": True},
        ]})
        account, = data["accounts"]
        self.assertIsNone(account["profile_loaded"])
        self.assertIsNone(account["last_logon"])
        self.assertFalse(account["locked"])
        self.assertTrue(account["admin_group"])

    def test_audit_pdf_accepts_an_unavailable_profile_in_a_saved_snapshot(self):
        content = managed_audit_report.render({
            "hostname": "win.lab.example", "asset": "192.0.2.5", "transport": "ssh", "identity": "AuditLedger",
            "report": {
                "os": "Windows 10", "software": [],
                "audit": {"sections": {"local_accounts": {"status": "collected", "value": {"accounts": [
                    {"name": "LocalUser", "sid": "S-1-5-21-1-2-3-1000", "enabled": False,
                     "has_profile": False, "profile_loaded": {}, "member_groups": []},
                ]}}}},
            },
        })
        self.assertTrue(content.startswith(b"%PDF"))
