"""No actual systems or collection needed to exercise status propagation."""
from collections import Counter
import json
import unittest
import xml.etree.ElementTree as ET

from auditledger.oval_altex import WIN_DEF
from scripts.acceptance import unknown_evidence
from scripts.acceptance.unknown_evidence import D, S, diagnostic_rows


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.rules = ET.fromstring(f"""<oval_definitions xmlns="{D[1:-1]}" xmlns:w="urn:synthetic">
          <definitions>
            <definition id="first" version="1" class="inventory"><criteria operator="AND">
              <criteria operator="OR"><criterion test_ref="file"/><criterion test_ref="known"/></criteria>
              <criterion test_ref="reg" negate="true"/>
              <criterion test_ref="reg"/>
            </criteria></definition>
            <definition id="second" version="3" class="miscellaneous">
              <criteria><extend_definition definition_ref="first" negate="true"/></criteria>
            </definition>
          </definitions>
          <tests>
             <w:file_test version="2" id="file"><w:object object_ref="f"/></w:file_test>
             <w:registry_test version="1" id="reg"><w:object object_ref="r"/></w:registry_test>
             <w:variable_test version="1" id="known"><w:object object_ref="v"/></w:variable_test>
          </tests>
          <objects>
             <w:file_object version="3" id="f"/>
             <w:registry_object version="1" id="r"><w:key var_ref="PrivateValue"/></w:registry_object>
             <w:variable_object version="1" id="v"/>
          </objects>
        </oval_definitions>""")
        self.facts = ET.fromstring(f"""<oval_system_characteristics xmlns="{S[1:-1]}">
          <collected_objects>
            <object id="r" version="2" flag="error"/>
            <object id="r" version="1" flag="does not exist"/>
            <object id="f" version="3" flag="complete"/>
          </collected_objects>
        </oval_system_characteristics>""")
        self.expected = {("first", "1", "1"): "true", ("second", "3", "1"): "false"}
        self.current = dict.fromkeys(self.expected, "unknown")
        self.reference = {("reg", "1", "1"): "false", ("file", "2", "1"): "true"}
        self.trace = {"known": ["true", "comparison"], "file": ["unknown", "collection"],
                      "reg": ["unknown", "object_missing"]}

    def run_report(self):
        return diagnostic_rows(self.rules, self.facts, self.reference, self.expected, self.current, self.trace)

    def test_only_outcome_relevant_unknowns_and_duplicate_leaves_count_once(self):
        for prior, group in self.run_report().items():
            with self.subTest(prior=prior):
                self.assertEqual((group["rows"], group["traced"], group["distinct_unknown_tests"]), (1, 1, 1))
                self.assertEqual(group["by"]["kind"], {"registry": 1})
                self.assertEqual(group["by"]["shape"], {"variable": 1})
                self.assertEqual(group["by"]["reference_flag"], {"does not exist": 1})
                self.assertEqual(group["by"]["reference_test"], {"false": 1})
                self.assertEqual(group["by"]["unknown_tests"], {"1": 1})
                self.assertEqual(group["involves"]["reason"], {"object_missing": 1})

    def test_joint_contributors_are_not_counted_as_multiple_outcomes(self):
        self.trace["known"][0] = "false"
        group = self.run_report()["true"]
        self.assertEqual(group["by"]["kind"], {"mixed": 1})
        self.assertEqual(group["involves"]["kind"], {"registry": 1, "file": 1})
        self.assertEqual(group["by"]["reason"], {"mixed": 1})
        self.assertEqual(group["by"]["unknown_tests"], {"2": 1})
        self.assertEqual(group["distinct_unknown_tests"], 2)

    def test_incomplete_or_inconsistent_trace_never_guesses(self):
        for status in ("true", None):
            with self.subTest(status=status):
                if status:
                    self.trace["reg"][0] = status
                else:
                    del self.trace["reg"]
                group = self.run_report()["true"]
                self.assertEqual((group["traced"], group["untraced"]), (0, 1))
                self.assertEqual(group["by"]["reason"], {"untraced": 1})

    def test_a_partial_tree_cannot_trace_a_sibling_unknown(self):
        root = self.rules.find(f"{D}definitions/{D}definition/{D}criteria")
        self.trace["undefined"] = ["true", "comparison"]
        for tag, attrs in (
            ("extend_definition", {"definition_ref": "undefined"}),
            ("extend_definition", {"definition_ref": "first"}),
            ("criterion", {"test_ref": "undefined"}),
            ("criterion", {"test_ref": "known", "variable_instance": "2"}),
            ("criterion", {"test_ref": "known", "negate": "invalid"}),
            ("criteria", {"operator": "invalid"}),
        ):
            with self.subTest(tag=tag, attrs=attrs):
                node = ET.SubElement(root, D + tag, attrs)
                for group in self.run_report().values():
                    self.assertEqual((group["traced"], group["untraced"]), (0, 1))
                    self.assertEqual(group["distinct_unknown_tests"], 0)
                root.remove(node)
        # A recorded non-Boolean result is different from a missing branch.
        self.trace["known"][0] = "not evaluated"
        self.assertEqual(self.run_report()["true"]["traced"], 1)

    def test_confirmed_or_matching_unknown_are_not_discrepancies(self):
        self.current["first", "1", "1"] = "true"
        self.expected["second", "3", "1"] = "unknown"
        self.assertEqual(sum(g["rows"] for g in self.run_report().values()), 0)

    def test_aggregate_contains_no_untrusted_labels_or_original_names(self):
        self.trace["reg"][1] = "PrivateReason"
        self.rules.find(f"{D}definitions/{D}definition").set("class", "PrivateLabel")
        report = self.run_report()
        self.assertEqual(report["true"]["by"]["reason"], {"other": 1})
        self.assertNotIn("Private", json.dumps(report))

    def test_snapshot_uses_its_own_versioned_flags_not_the_archived_flags(self):
        for flags, observed in [
            (None, "unmapped"), ([], "missing"), ([("r", "5", "complete")], "other_version"),
            ([("r", "1", "incomplete")], "incomplete"),
            ([("r", "1", "complete"), ("r", "1", "error")], "mixed"),
        ]:
            with self.subTest(observed=observed):
                report = diagnostic_rows(self.rules, self.facts, self.reference, self.expected, self.current,
                                         self.trace, flags)
                self.assertEqual(report["true"]["by"]["snapshot_flag"], {observed: 1})
                self.assertEqual(report["true"]["by"]["reference_flag"], {"does not exist": 1})
        with self.assertRaises(ValueError):
            diagnostic_rows(self.rules, self.facts, self.reference, self.expected, self.current,
                            self.trace, [("r", "1", "PrivateFlag")])

    def test_full_trace_can_go_beyond_display_evidence_limits(self):
        group = self.rules.find(f"{D}definitions/{D}definition/{D}criteria")
        group.clear()
        for _ in range(40):
            ET.SubElement(group, D + "criterion", test_ref="known")
        ET.SubElement(group, D + "criterion", test_ref="reg")
        self.assertEqual(self.run_report()["true"]["by"]["reason"], {"object_missing": 1})

    def test_an_archived_error_can_be_on_a_different_branch_from_the_answer(self):
        root = self.rules.find(f"{D}definitions/{D}definition/{D}criteria")
        root.clear()
        root.set("operator", "OR")
        ET.SubElement(root, D + "criterion", test_ref="known")
        ET.SubElement(root, D + "criterion", test_ref="reg")
        self.trace["known"] = ["false", "comparison"]
        self.reference["reg", "1", "1"] = "error"
        self.reference["known", "1", "1"] = "true"
        got = self.run_report()
        for row in got.values():
            self.assertEqual(row["by"]["reference_support"], {"separate": 1})
            self.assertEqual(row["by"]["other_branch_kind"], {"variable": 1})
            self.assertEqual(row["by"]["other_branch_status"], {"false": 1})
            self.assertEqual(row["by"]["reference_test"], {"error": 1})
            self.assertEqual(row["distinct_referenced_objects"], 1)
            self.assertEqual(row["most_reused_object_rows"], 1)

    def test_reference_support_requires_its_own_complete_decision(self):
        self.assertEqual(self.run_report()["true"]["by"]["reference_support"], {"untraced": 1})
        self.reference["known", "1", "1"] = "true"
        self.reference["reg", "1", "1"] = "true"
        self.rules.find(f"{D}definitions/{D}definition/{D}criteria")[1].attrib.pop("negate")
        self.trace["reg"] = ["unknown", "comparison"]
        for group in self.run_report().values():
            self.assertEqual(group["by"]["reference_support"], {"only_unknown": 1})
            self.assertEqual(group["by"]["other_branch_kind"], {"none": 1})
            self.assertEqual(group["comparison_by_kind"], {"registry": 1})

    def registry_paths(self):
        for node in self.rules.iter():
            node.tag = node.tag.replace("{urn:synthetic}", WIN_DEF)
        obj = self.rules.find(f"{D}objects/{WIN_DEF}registry_object")
        obj.remove(obj[0])
        ET.SubElement(obj, WIN_DEF + "hive").text = "HKEY_LOCAL_MACHINE"
        ET.SubElement(obj, WIN_DEF + "key").text = "PrivateKey"
        ET.SubElement(obj, WIN_DEF + "name").text = "PrivateName"
        counts = Counter()
        report = diagnostic_rows(self.rules, self.facts, self.reference, self.expected, self.current,
                                 self.trace, path_counts=counts)
        self.assertEqual(report, self.run_report())
        return obj, counts

    def test_later_coverage_counts_rows_without_using_the_observed_value(self):
        obj, counts = self.registry_paths()
        address = r"HKEY_LOCAL_MACHINE\PrivateKey!PrivateName"
        row = {"windows_view": "64_bit", "status": "complete", "value": "PrivateContent"}
        inventory = {"architecture": "x64", "registry_facts": {address: [row]}}

        def check(bucket):
            summary = unknown_evidence.later_registry_coverage(self.rules, counts, inventory)
            self.assertNotIn("Private", json.dumps(summary))
            fields = dict.fromkeys(("all", "some", "none", "untraced"), 0)
            fields[bucket] = 1
            self.assertEqual(summary, {"true": fields, "false": fields})

        check("all")  # The unrelated file behind a decisive OR is not required.
        row["value"] = "Different"
        check("all")
        row["status"] = "absent"
        check("all")
        row["status"] = "incomplete"
        check("none")
        row.update(status="complete", windows_view="32_bit")
        check("none")
        inventory["architecture"] = "x86"
        check("all")
        inventory["architecture"] = "x64"
        ET.SubElement(obj, WIN_DEF + "behaviors", windows_view="32_bit")
        check("all")
        inventory["registry_facts"][address.lower()] = [{**row, "status": "absent"}]
        check("none")  # Conflicting aliases for the same address and view.
        del inventory["registry_facts"][address.lower()]
        obj.find(WIN_DEF + "key").set("var_ref", "PrivateVariable")
        check("none")
        obj.find(WIN_DEF + "key").attrib.clear()
        test = self.rules.find(f"{D}tests/{WIN_DEF}registry_test")
        ET.SubElement(test, WIN_DEF + "object", object_ref="r")
        check("none")

    def test_later_coverage_preserves_reuse_partial_and_untraced_rows(self):
        self.trace["known"][0] = "false"
        self.expected["second", "3", "1"] = "true"
        for key, status in [(("first", "1", "2"), "false"), (("second", "3", "2"), "unknown")]:
            self.expected[key] = status
            self.current[key] = "unknown"
        _, counts = self.registry_paths()
        self.assertEqual(len(counts), 2)
        inventory = {"architecture": "x64", "registry_facts": {
            r"hkey_local_machine\privatekey!privatename": [{"windows_view": "64_bit", "status": "absent"}]}}
        summary = unknown_evidence.later_registry_coverage(self.rules, counts, inventory)
        self.assertEqual(summary, {"true": {"all": 0, "some": 2, "none": 0, "untraced": 0},
                                   "false": {"all": 0, "some": 0, "none": 0, "untraced": 1}})
        # The extra counter cannot relax the existing source-integrity checks.
        self.rules.find(f"{D}definitions/{D}definition").set("version", "12")
        with self.assertRaisesRegex(ValueError, "identity or version"):
            diagnostic_rows(self.rules, self.facts, self.reference, self.expected, self.current,
                            self.trace, path_counts=Counter())

    def test_bad_identity_or_status_cannot_be_converted_to_evidence(self):
        self.trace["reg"][0] = "PrivateStatus"
        with self.assertRaises(ValueError):
            self.run_report()
        self.current.clear()
        with self.assertRaises(ValueError):
            self.run_report()
