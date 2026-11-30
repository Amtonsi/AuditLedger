from copy import deepcopy
from unittest import TestCase
from unittest.mock import Mock
from xml.etree.ElementTree import SubElement, tostring

from auditledger import oval_windows_facts
from auditledger.oval_altex import DEF, SC, WIN_DEF, WIN_FACTS
from auditledger.sources.base import CatalogError
from test_oval_altex import fixture


DEFINITION = "oval:fixture:def:1"
IDENTITY = {"host": "example", "version": "10.0.19045", "ubr": 2006, "arch": "x64"}
CURRENT_VERSION = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"


def windows_fixture(kind="file", path=r"C:\Windows\System32\ntdll.dll"):
    field = "version" if kind == "file" else "value"
    facts, rules = fixture(kind, field, "10.0.19045.2007", None, flag="not collected",
                           datatype="version", operation="less than", definitions_namespace=WIN_DEF,
                           facts_namespace=WIN_FACTS)
    obj = rules.find(f"{DEF}objects")[0]
    if kind == "file":
        obj.find(f"{WIN_DEF}filepath").text = path
    info = facts.find(f"{SC}system_info")
    info.find(f"{SC}os_version").text = IDENTITY["version"]
    reference = SubElement(facts.find(f"{SC}collected_objects"), f"{SC}object", id="oval:fixture:obj:2",
                           flag="complete", version="1")
    SubElement(reference, f"{SC}reference", item_ref="2")
    item = SubElement(facts.find(f"{SC}system_data"), f"{WIN_FACTS}registry_item", id="2", status="exists")
    for tag, value in {"hive": "HKEY_LOCAL_MACHINE", "key": CURRENT_VERSION, "name": "UBR",
                       "type": "reg_dword", "windows_view": "64_bit"}.items():
        SubElement(item, f"{WIN_FACTS}{tag}").text = value
    SubElement(item, f"{WIN_FACTS}value", datatype="int").text = str(IDENTITY["ubr"])
    return facts, rules


class WindowsFactsTests(TestCase):
    def test_rechecks_only_selected_rule_with_matching_identity(self):
        facts, rules = windows_fixture()
        other = deepcopy(rules.find(f"{DEF}definitions")[0])
        other.set("id", "oval:fixture:def:2")
        rules.find(f"{DEF}definitions").append(other)
        collect = Mock(return_value={"identity": IDENTITY, "facts": [{"id": 0, "status": "complete",
                                                                    "value": "10.0.19045.2006"}]})
        _, report = oval_windows_facts.evaluate_targeted(tostring(facts), tostring(rules), [DEFINITION], collect)
        self.assertEqual([row["id"] for row in report["results"]], [DEFINITION])
        self.assertEqual(report["counts"], {"true": 1})
        self.assertEqual(collect.call_args.args[0], IDENTITY)
        self.assertEqual(collect.call_args.args[1][0]["kind"], "file")
        self.assertEqual(report["evaluation"]["targeted"]["collected"], 1)

    def test_changed_revision_cannot_update_old_results(self):
        facts, rules = windows_fixture()
        collect = Mock(return_value={"identity": {**IDENTITY, "ubr": 2007}, "facts": []})
        with self.assertRaisesRegex(CatalogError, "ревизия"):
            oval_windows_facts.evaluate_targeted(tostring(facts), tostring(rules), [DEFINITION], collect)

    def test_untrusted_file_objects_never_reach_the_collector(self):
        for path in (r"\\host\share\example.dll", r"C:\Windows\System32\..\ntdll.dll", r"C:\Users\test.dll"):
            with self.subTest(path=path):
                facts, rules = windows_fixture(path=path)
                collect = Mock()
                _, report = oval_windows_facts.evaluate_targeted(tostring(facts), tostring(rules), [DEFINITION], collect)
                collect.assert_not_called()
                self.assertEqual(report["counts"], {"unknown": 1})
                entry = report["evaluation"]["targeted"]["before"][0]["tests"][0]
                self.assertEqual(entry["method"], "unsupported")

    def test_denied_probe_keeps_the_rule_unknown(self):
        facts, rules = windows_fixture()
        collect = Mock(return_value={"identity": IDENTITY, "facts": [{"id": 0, "status": "unavailable"}]})
        _, report = oval_windows_facts.evaluate_targeted(tostring(facts), tostring(rules), [DEFINITION], collect)
        self.assertEqual(report["counts"], {"unknown": 1})
        self.assertEqual(report["evaluation"]["targeted"]["collected"], 0)

    def test_only_exact_supported_registry_values_can_be_read(self):
        facts, rules = windows_fixture("registry")
        obj = rules.find(f"{DEF}objects")[0]
        obj.find(f"{WIN_DEF}key").text = CURRENT_VERSION
        obj.find(f"{WIN_DEF}name").text = "UBR"
        state = rules.find(f"{DEF}states")[0].find(f"{WIN_DEF}value")
        state.attrib.update(datatype="int", operation="less than")
        state.text = "3000"
        collect = Mock(return_value={"identity": IDENTITY, "facts": [{"id": 0, "status": "complete", "type": "reg_dword",
                                                                    "value": "2006"}]})
        _, report = oval_windows_facts.evaluate_targeted(tostring(facts), tostring(rules), [DEFINITION], collect)
        self.assertEqual(report["counts"], {"true": 1})
        self.assertEqual(collect.call_args.args[1][0]["name"], "UBR")
        obj.find(f"{WIN_DEF}name").set("operation", "pattern match")
        collect.reset_mock()
        _, out = oval_windows_facts.evaluate_targeted(tostring(facts), tostring(rules), [DEFINITION], collect)
        collect.assert_not_called()
        self.assertEqual(out["counts"], {"unknown": 1})

