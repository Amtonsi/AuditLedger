"""Compare pure parsers on one input. The fixture is shared with the native importer."""

from copy import deepcopy
import json
from pathlib import Path
from unittest import TestCase, mock

from auditledger import folder_snapshots, managed_collectors, managed_inventory, windows_audit
from auditledger.model import canonical


FIXTURE = Path(__file__).with_name("fixtures") / "windows_inventory_equivalence.json"
ASSET = "192.0.2.44"


def rpc_input(document):
    return {
        **deepcopy(document["inventory"]),
        "protocol": managed_collectors.INVENTORY_PROTOCOL,
        "dns_name": document["dns_name"],
        "netbios_name": document["netbios_name"],
        "rpc_sections": deepcopy(document["sections"]),
    }


def parse_rpc(payload):
    report = managed_inventory.windows_report(canonical(payload), rpc=True)
    # This is the same local annotation as collect_host after parsing an RPC reply.
    report["audit"]["ports"] = windows_audit.describe_ports(report["audit"]["sections"], ASSET, probe=False)
    return report


def differences(left, right, path="$"):
    """Report every mismatched JSON path, including False vs 0 and absent vs null."""
    if type(left) is not type(right):
        yield path
    elif isinstance(left, dict):
        for key in sorted(left.keys() | right.keys()):
            child = f"{path}.{key}"
            if key not in left or key not in right:
                yield child
            else:
                yield from differences(left[key], right[key], child)
    elif isinstance(left, list):
        for i in range(max(len(left), len(right))):
            child = f"{path}[{i}]"
            if i >= len(left) or i >= len(right):
                yield child
            else:
                yield from differences(left[i], right[i], child)
    elif left != right:
        yield path


class WindowsInventoryEquivalenceTests(TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(windows_audit, "reachability", side_effect=AssertionError("offline only")))
        self.document = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def parse_offline(self):
        return folder_snapshots.parse(canonical(self.document), ASSET, self.document["netbios_name"])

    def assert_same_json(self, left, right):
        self.assertEqual(list(differences(left, right)), [])

    def test_all_fields_and_receipts_match_except_explicit_transport_metadata(self):
        original = deepcopy(self.document)
        supplied = self.document["sections"]
        self.assertEqual(len(supplied), 17)
        self.assertEqual(set(supplied), set(windows_audit.SECTIONS))
        offline = self.parse_offline()
        rpc = parse_rpc(rpc_input(self.document))
        self.assert_same_json(self.document, original)
        self.assertEqual(offline["collector"], folder_snapshots.COLLECTOR)
        self.assertNotIn("collector", rpc)
        self.assert_same_json(offline, {**rpc, "collector": folder_snapshots.COLLECTOR})

        receipt = managed_inventory.inventory_receipt(offline, "offline")
        other = managed_inventory.inventory_receipt(rpc, "rpc")
        self.assertEqual(receipt["transport"], "offline")
        self.assertEqual(other["transport"], "rpc")
        self.assert_same_json(receipt, {**other, "transport": "offline"})
        for name, source in supplied.items():
            with self.subTest(section=name):
                self.assertEqual(receipt["sections"][name], source["status"])
        self.assert_same_json(receipt["system_files"], {
            "requested": 6, "outcomes": {"collected": 2, "absent": 1, "no_version": 1,
                                         "unavailable": 1, "skipped": 1},
        })

    def test_both_parsers_keep_observed_values_and_software_evidence(self):
        facts = self.document["inventory"]
        for report in (self.parse_offline(), parse_rpc(rpc_input(self.document))):
            with self.subTest(collector=report.get("collector", "rpc")):
                for key in ("host", "release", "role", "product_type", "build", "service_pack", "revision",
                            "display_version", "installation_type", "architecture", "os_source", "registry_facts",
                            "software_coverage"):
                    self.assert_same_json(report[key], facts[key])
                self.assert_same_json(report["updates"], sorted(facts["updates"]))
                self.assertEqual(report["warnings"], ["windows_software_incomplete", "windows_audit_incomplete"])
                self.assertEqual(len(report["software"]), 5)
                expected = {item["source"]: item for item in facts["software"]}
                observed = [(row, item) for row in report["software"] for item in row["evidence"]]
                self.assertCountEqual([item["source"] for _, item in observed], list(expected))
                for row, item in observed:
                    source = expected[item["source"]]
                    for field in ("name", "vendor", "version"):
                        self.assertEqual(row[field], source[field])
                    self.assert_same_json(item, {key: value for key, value in source.items()
                                                if key not in ("name", "vendor", "version", "framework")})
                    if item["source"] == "appx":
                        self.assertEqual(row["kind"], "framework" if source["framework"] else "appx")
                audit = report["audit"]
                self.assertEqual([row["reachability"] for row in audit["ports"]], ["local", "unverified"])
                sections = audit["sections"]
                self.assert_same_json(sections["secure_boot"], self.document["sections"]["secure_boot"])
                self.assert_same_json(sections["system_files"], self.document["sections"]["system_files"])
                self.assertIs(sections["hardware"]["value"]["interfaces"][0]["dhcp"], False)
                processes = sections["processes"]["value"]
                self.assert_same_json(processes["executable_path_not_applicable"], [0, 4])
                self.assert_same_json(processes["missing_executable_path"], [240])
                self.assert_same_json([item["parent"] for item in processes["entries"]], [0, 0, 4, 120])

    def test_absent_section_has_no_fallback_to_a_different_report(self):
        offline = self.parse_offline()
        rpc = rpc_input(self.document)
        del rpc["rpc_sections"]["services"]
        report = parse_rpc(rpc)
        self.assert_same_json(report["audit"]["sections"]["services"], {"status": "unavailable"})
        self.assertEqual(offline["audit"]["sections"]["services"]["status"], "collected")
        receipt = managed_inventory.inventory_receipt(report, "rpc")
        self.assertEqual(receipt["sections"]["services"], "unavailable")
        self.assertEqual(receipt["sections"]["software.services"], "collected")
        self.assert_same_json(report["software"], offline["software"])

    def test_type_and_value_changes_are_visible_even_when_python_equality_would_hide_them(self):
        baseline = parse_rpc(rpc_input(self.document))
        changed = rpc_input(self.document)
        changed["rpc_sections"]["hardware"]["value"]["interfaces"][0]["dhcp"] = 0
        changed["rpc_sections"]["processes"]["value"]["entries"][3]["parent"] = 4
        report = parse_rpc(changed)
        self.assertEqual(list(differences(baseline, report)), [
            "$.audit.sections.hardware.status",
            "$.audit.sections.hardware.value.interfaces[0].dhcp",
            "$.audit.sections.processes.value.entries[3].parent",
        ])
        self.assertEqual(report["audit"]["sections"]["hardware"]["status"], "partial")

    def test_limited_update_source_remains_partial_when_hotfix_ids_are_identical(self):
        payload = rpc_input(self.document)
        baseline = parse_rpc(payload)
        limited = parse_rpc({**payload, "update_scope": "wmi_qfe"})
        self.assertEqual(list(differences(baseline, limited)), ["$.update_scope"])
        original = managed_inventory.inventory_receipt(baseline, "rpc")
        receipt = managed_inventory.inventory_receipt(limited, "rpc")
        self.assertEqual(list(differences(original, receipt)), ["$.sections.updates"])
        self.assertEqual(receipt["sections"]["updates"], "partial")

    def test_registry_sample_keeps_partial_unknown_and_unavailable_results_distinct(self):
        for name, first, second in (("smb", "server_sign", "client_sign"),
                                    ("remote_desktop", "enabled", "nla")):
            flags = {first: False, second: True}
            failure = {"status": "unavailable", "reason": "access_denied"}
            for supplied, expected in (
                ({"status": "collected", "value": {}}, {"status": "unavailable"}),
                ({"status": "partial", "reason": "timeout", "value": {first: None}},
                 {"status": "unavailable", "reason": "timeout"}),
                ({**failure, "value": flags}, failure),
                ({"status": "partial", "value": flags, "reason": "read_error"},
                 {"status": "partial", "value": {**flags, "missing": []}, "reason": "read_error"}),
                ({"status": "collected", "value": {first: False, second: 0}},
                 {"status": "partial", "value": {first: False, second: 0, "missing": [second]}}),
            ):
                with self.subTest(name=name, supplied=supplied):
                    self.document["sections"][name] = supplied
                    for report in (self.parse_offline(), parse_rpc(rpc_input(self.document))):
                        self.assert_same_json(report["audit"]["sections"][name], expected)
        for field in ("guest", "smb1"):
            with self.subTest(field=field):
                sample = {field: False, "source": "StdRegProv (HKLM)"}
                self.document["sections"]["smb"] = {"status": "partial", "value": sample}
                expected = {"status": "partial", "value": {**sample, "missing": ["server_sign", "client_sign"]}}
                for report in (self.parse_offline(), parse_rpc(rpc_input(self.document))):
                    self.assert_same_json(report["audit"]["sections"]["smb"], expected)

    def test_build_conflict_or_unavailable_is_never_masked_by_the_header(self):
        for supplied, expected in (
            ({"status": "unavailable", "reason": "timeout"}, {"status": "unavailable", "reason": "timeout"}),
            ({"status": "collected", "value": {"build": 22000}},
             {"status": "partial", "value": {"build": 22000}}),
            ({"status": "partial", "value": {"revision": None}},
             {"status": "partial", "value": {"build": "22631", "version": "10.0.22631",
                                             "service_pack": 0, "revision": None}}),
        ):
            with self.subTest(supplied=supplied):
                self.document["sections"]["build"] = supplied
                for report in (self.parse_offline(), parse_rpc(rpc_input(self.document))):
                    self.assert_same_json(report["audit"]["sections"]["build"], expected)

    def test_verified_header_without_build_section_provides_only_partial_information(self):
        del self.document["sections"]["build"]
        expected = {"status": "partial", "value": {
            "version": "10.0.22631", "build": "22631", "revision": 0, "service_pack": 0,
        }}
        for report in (self.parse_offline(), parse_rpc(rpc_input(self.document))):
            self.assert_same_json(report["audit"]["sections"]["build"], expected)
        payload = rpc_input(self.document)
        payload["build"] = "00000"
        self.assert_same_json(parse_rpc(payload)["audit"]["sections"]["build"], {"status": "unavailable"})
