"""Synthetic, cross-date inventory comparisons. No target access."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from xml.etree import ElementTree as ET

from scripts.acceptance import registry_evidence as registry, replay_scanoval
from scripts.acceptance.registry_evidence import DEF, SC, WIN_DEF, WIN_FACTS


def fixtures():
    rules = ET.Element(DEF + "oval_definitions")
    objects = ET.SubElement(rules, DEF + "objects")
    obj = ET.SubElement(objects, WIN_DEF + "registry_object", id="oval:fixture:obj:1", version="2")
    ET.SubElement(obj, WIN_DEF + "hive").text = "HKEY_LOCAL_MACHINE"
    ET.SubElement(obj, WIN_DEF + "key").text = r"SOFTWARE\Fixture"
    ET.SubElement(obj, WIN_DEF + "name").text = "Example"
    facts = ET.Element(SC + "oval_system_characteristics")
    info = ET.SubElement(facts, SC + "system_info")
    ET.SubElement(info, SC + "primary_host_name").text = "NODE"
    ET.SubElement(info, SC + "os_version").text = "10.0.0"
    ET.SubElement(info, SC + "architecture").text = "x64"
    group = ET.SubElement(facts, SC + "collected_objects")
    record = ET.SubElement(group, SC + "object", id=obj.get("id"), version="2", flag="complete")
    ET.SubElement(record, SC + "reference", item_ref="1")
    item = ET.SubElement(ET.SubElement(facts, SC + "system_data"), WIN_FACTS + "registry_item", id="1")
    for field, text in (("hive", "HKEY_LOCAL_MACHINE"), ("key", r"Software\Fixture"),
                        ("name", "EXAMPLE"), ("windows_view", "64_bit"), ("type", "reg_sz"),
                        ("value", "private-data")):
        ET.SubElement(item, WIN_FACTS + field).text = text
    entry = {"windows_view": "64_bit", "status": "complete", "type": "reg_sz", "value": "private-data"}
    inv = {"host": "node", "release": "10.0.0", "architecture": "64-разрядная",
           "registry_facts": {r"HKEY_LOCAL_MACHINE\SOFTWARE\Fixture!Example": [entry]}}
    return rules, facts, inv, obj, record, item, entry


class RegistryEvidenceTests(unittest.TestCase):
    def test_only_literal_matching_views_are_compared_and_output_contains_no_facts(self):
        rules, facts, inv, obj, _, item, entry = fixtures()
        result = registry.compare_registry(rules, facts, inv)
        self.assertEqual(result["counts"], {"typed_value": 1})
        self.assertFalse(result["same_state_proven"])
        self.assertNotIn("private-data", json.dumps(result))
        self.assertNotIn("fixture", json.dumps(result).lower())
        entry["value"] = "PRIVATE-DATA"
        self.assertEqual(registry.compare_registry(rules, facts, inv)["unresolved"], 1)
        ET.SubElement(obj, WIN_DEF + "behaviors", windows_view="32_bit")
        self.assertEqual(registry.compare_registry(rules, facts, inv)["counts"], {"missing_observation": 1})
        entry["windows_view"] = "32_bit"
        self.assertEqual(registry.compare_registry(rules, facts, inv)["counts"], {"ambiguous_reference": 1})
        item.find(WIN_FACTS + "windows_view").text = "32_bit"
        entry["status"] = "unavailable"
        self.assertEqual(registry.compare_registry(rules, facts, inv)["counts"], {"unavailable_observation": 1})

    def test_absent_default_is_never_an_empty_string_or_a_key(self):
        rules, facts, inv, obj, record, item, entry = fixtures()
        entry.clear()
        entry.update(windows_view="64_bit", status="absent")
        inv["registry_facts"] = {r"HKEY_LOCAL_MACHINE\Software\Fixture!": [entry]}
        obj.find(WIN_DEF + "name").text = None
        item.find(WIN_FACTS + "name").text = None
        item.find(WIN_FACTS + "type").text = "reg_none"
        value = item.find(WIN_FACTS + "value")
        value.text = None
        value.set("status", "does not exist")
        result = registry.compare_registry(rules, facts, inv)
        self.assertEqual(result["counts"], {"absent_default_representation": 1})
        self.assertEqual((result["exact"], result["unresolved"]), (0, 0))
        value.set("status", "exists")
        self.assertEqual(registry.compare_registry(rules, facts, inv)["counts"], {"presence_difference": 1})
        record.set("flag", "does not exist")
        self.assertEqual(registry.compare_registry(rules, facts, inv)["unresolved"], 1)
        record.remove(record[0])
        self.assertEqual(registry.compare_registry(rules, facts, inv)["counts"], {"absent": 1})
        obj.find(WIN_DEF + "name").set(registry.NIL, "true")
        self.assertEqual(registry.compare_registry(rules, facts, inv)["counts"], {"missing_observation": 1})

    def test_expansion_requires_the_same_view_in_the_snapshot_and_never_uses_the_host(self):
        rules, facts, inv, _, _, item, entry = fixtures()
        entry.update(type="reg_expand_sz", value=r"%SystemRoot%\App")
        item.find(WIN_FACTS + "value").text = r"D:\Fixture\App"
        ref = {"status": "complete", "windows_view": "32_bit", "type": "reg_sz", "value": r"D:\Fixture"}
        inv["registry_facts"][registry.ROOT_KEY] = [ref]
        self.assertEqual(registry.compare_registry(rules, facts, inv)["unresolved"], 1)
        ref["windows_view"] = "64_bit"
        for raw in (r"%SystemRoot%\App", r"%SYSTEMDRIVE%\Fixture\App"):
            entry["value"] = raw
            result = registry.compare_registry(rules, facts, inv)
            self.assertEqual(result["counts"], {"expanded_representation": 1})
            self.assertEqual((result["exact"], result["unresolved"]), (0, 0))
        entry["value"] = r"%OTHER%\App"
        self.assertEqual(registry.compare_registry(rules, facts, inv)["unresolved"], 1)
        entry["value"] = r"%SystemRoot%\App"
        inv["registry_facts"][registry.ROOT_KEY.upper()] = [{**ref, "value": r"E:\Fixture"}]
        self.assertEqual(registry.compare_registry(rules, facts, inv)["unresolved"], 1)

    def test_rejects_wrong_machine_and_never_guesses_an_unrecorded_instance(self):
        rules, facts, inv, obj, record, _, _ = fixtures()
        for key, value in (("host", "other"), ("release", "11"), ("architecture", "x86")):
            with self.assertRaises(ValueError):
                registry.compare_registry(rules, facts, {**inv, key: value})
        record.set("variable_instance", "2")
        self.assertEqual(registry.compare_registry(rules, facts, inv)["counts"], {"ambiguous_reference": 1})
        record.set("version", "3")
        self.assertEqual(registry.compare_registry(rules, facts, inv)["counts"], {"missing_reference": 1})
        obj.find(WIN_DEF + "key").set("operation", "pattern match")
        self.assertEqual(registry.compare_registry(rules, facts, inv)["excluded_registry_objects"], 1)

    def test_absent_claim_cannot_use_an_unrelated_item_as_confirmation(self):
        rules, facts, inv, _, record, item, entry = fixtures()
        record.set("flag", "does not exist")
        entry.clear()
        entry.update(windows_view="64_bit", status="absent")
        item.set("status", "does not exist")
        item.find(WIN_FACTS + "windows_view").text = "32_bit"
        self.assertEqual(registry.compare_registry(rules, facts, inv)["counts"], {"ambiguous_reference": 1})
        item.find(WIN_FACTS + "windows_view").text = "64_bit"
        item.find(WIN_FACTS + "key").text = "Other"
        self.assertEqual(registry.compare_registry(rules, facts, inv)["unresolved"], 1)
        item.find(WIN_FACTS + "key").text = r"Software\Fixture"
        item.remove(item.find(WIN_FACTS + "value"))
        item.remove(item.find(WIN_FACTS + "type"))
        self.assertEqual(registry.compare_registry(rules, facts, inv)["counts"], {"absent": 1})

    def test_nil_value_or_duplicate_name_is_not_an_empty_string_or_key_proof(self):
        rules, facts, inv, obj, _, item, entry = fixtures()
        entry["value"] = ""
        value = item.find(WIN_FACTS + "value")
        value.text = None
        self.assertEqual(registry.compare_registry(rules, facts, inv)["counts"], {"typed_value": 1})
        value.set(registry.NIL, "true")
        self.assertEqual(registry.compare_registry(rules, facts, inv)["unresolved"], 1)
        name = obj.find(WIN_DEF + "name")
        name.text = None
        name.set(registry.NIL, "true")
        entry.clear()
        entry.update(windows_view="64_bit", status="complete")
        inv["registry_facts"] = {r"HKEY_LOCAL_MACHINE\Software\Fixture": [entry]}
        ET.SubElement(item, WIN_FACTS + "name").text = "Example"
        self.assertEqual(registry.compare_registry(rules, facts, inv)["unresolved"], 1)
        for field in ("name", "type", "value"):
            for node in item.findall(WIN_FACTS + field):
                item.remove(node)
        self.assertEqual(registry.compare_registry(rules, facts, inv)["counts"], {"key": 1})

    def test_reference_identity_cannot_be_ambiguous_even_when_first_value_matches(self):
        rules, facts, inv, *_ = fixtures()
        info = facts.find(SC + "system_info")
        ET.SubElement(info, SC + "architecture").text = "x86"
        with self.assertRaisesRegex(ValueError, "hostname"):
            registry.compare_registry(rules, facts, inv)
        info.remove(info[-1])
        ET.SubElement(facts, SC + "system_info")
        with self.assertRaisesRegex(ValueError, "hostname"):
            registry.compare_registry(rules, facts, inv)

    def test_strict_cli_never_passes_explanations_or_no_comparable_objects(self):
        for total, exact, code in ((1, 0, 1), (0, 0, 1), (1, 1, 0)):
            with self.subTest(total=total, exact=exact), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "summary.json"
                report = {"definitions": 1, "tests": 1, "exact": {"definitions": True, "tests": True},
                          "registry_comparison": {"literal_objects": total, "exact": exact, "counts": {}}}
                argv = ["replay", "--definitions", "a", "--facts", "b", "--results", "c",
                        "--inventory", "sample", "--native-test", "bin", "--output", str(output)]
                with mock.patch("sys.argv", argv), mock.patch.object(replay_scanoval, "replay", return_value=report), \
                        contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(replay_scanoval.main(), code)
                self.assertEqual(json.loads(output.read_bytes()), report)
