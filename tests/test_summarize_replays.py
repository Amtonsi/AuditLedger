"""Test only synthetic counts. No registry values, snapshots or OVAL files are needed."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from scripts.acceptance import summarize_replays as summary


def comparison(expected, actual):
    pairs = Counter(zip(expected, actual, strict=True))
    matches = {label: pairs.pop((label, label), 0) for label in summary.RESULTS}
    return {"matched": sum(matches.values()), "matched_by_result": matches,
            "matched_boolean": matches["true"] + matches["false"], "different": sum(pairs.values()),
            "missing": 0, "extra": 0,
            "changes": [{"from": a, "to": b, "count": n} for (a, b), n in pairs.items()]}


def report(system, profile):
    expected = ["false", "false", "true", "true", "unknown", "not evaluated", "error", "not applicable", "false"]
    tests = ["true", *expected[1:]]
    current = ["false", "unknown", "true", "false", *expected[4:8], "true"]
    reference = {"definitions": comparison(expected, expected), "tests": comparison(expected, tests)}
    coverage = {"available": 4, "incomplete": 3, "missing": 1, "diagnostics": {
        "confirmed_absent": 1, "not_applicable": 1, "error": 2, "not_collected": 1, "partial": 0,
        "mentions_absence": 1, "mentions_error": 1, "gaps": {"file": 2, "registry": 2}}}
    origin = {"same_state_proven": False, "host_version_architecture_match": True, "summary_system": f"windows{system}"}
    return {
        "schema": "auditledger.oval-replay/1", "rules_sha256": str(profile) * 64,
        "facts_sha256": f"{system + profile:064x}", "reference_sha256": f"{system + profile + 30:064x}",
        "same_rule_content": True, "same_fact_content": True, "report_round_trip": {"python": True, "rust": True},
        "definitions": len(expected), "tests": len(tests), "exact": {"definitions": True, "tests": False},
        "comparisons": {"reference_python": reference, "reference_rust": deepcopy(reference),
                        "python_rust": {"definitions": comparison(expected, expected),
                                        "tests": comparison(tests, tests)}},
        "coverage": coverage, "collection_errors": {"objects": 2, "linked": 1, "mentions_both": 1, "other": 1},
        "test_differences": {"examples": ["PRIVATE"]},
        "independent_snapshot": {
            **origin, "snapshot_sha256": f"{system + 60:064x}", "inventory_sha256": f"{system + 80:064x}",
            "equal_outcomes": False, "counts": dict(Counter(current)), "coverage": deepcopy(coverage),
            "definitions": comparison(expected, current),
            "history": {"archive_sha256": "b" * 64, "profile_index": profile, "rows": len(expected),
                        "before_different": 3, "after_different": 3, "fixed": 1, "regressed": 1,
                        "changes": [{"reference": "false", "before": before, "current": after, "count": 1}
                                    for before, after in [("unknown", "false"), ("false", "unknown"),
                                                          ("unknown", "true")]],
                        "opposite": [{"class": "inventory", "reference": "true", "current": "false",
                                      "unchanged": True, "count": 1},
                                     {"class": "patch", "reference": "false", "current": "true",
                                      "unchanged": False, "count": 1}]}},
        "registry_comparison": {
            **origin, "snapshot_sha256": f"{system + 100:064x}", "literal_objects": 3, "excluded_registry_objects": 2,
            "exact": 2, "representation_differences": 1, "unresolved": 0,
            "counts": {"typed_value": 1, "absent": 1, "expanded_representation": 1}, "node": "PRIVATE"},
    }


def unknown_groups(*rows):
    """Several tests can use one object. Its recorded instances can have mixed flags."""
    import xml.etree.ElementTree as ET
    from scripts.acceptance.unknown_evidence import D, diagnostic_rows

    rules = ET.Element(D + "oval_definitions")
    definitions, tests, objects = [ET.SubElement(rules, D + name) for name in ("definitions", "tests", "objects")]
    ET.SubElement(objects, "registry_object", id="shared", version="1")
    archived, reference, trace = {}, {}, {}
    for index, refs in enumerate(rows):
        archived[str(index), "1", "1"] = "false"
        definition = ET.SubElement(definitions, D + "definition", id=str(index), version="1")
        criteria = ET.SubElement(definition, D + "criteria")
        for ref in refs:
            ET.SubElement(criteria, D + "criterion", test_ref=ref)
            if ref not in trace:
                trace[ref] = ("unknown", "comparison")
                reference[ref, "1", "1"] = "false"
                test = ET.SubElement(tests, "registry_test", id=ref, version="1")
                ET.SubElement(test, "object", object_ref="shared")
    flags = [("shared", "1", "complete"), ("shared", "1", "error")]
    groups = diagnostic_rows(rules, None, reference, archived, dict.fromkeys(archived, "unknown"), trace, flags)
    return groups, {"false": {"unknown": len(rows)}, "true": {"unknown": 0}}


class UnknownValidationTests(TestCase):
    def test_unknown_groups_must_match_the_two_reference_answers(self):
        groups, matrix = unknown_groups("a")
        groups["unknown"] = deepcopy(groups["false"])
        with self.assertRaises(ValueError):
            summary.validated_unknown(groups, matrix)

    def test_one_reused_test_cannot_change_kind_between_rows(self):
        groups, matrix = unknown_groups("a", "a")
        group = groups["false"]
        self.assertEqual(group["distinct_unknown_tests"], 1)
        for section in ("by", "involves"):
            group[section]["kind"] = {"registry": 1, "file": 1}
        group["comparison_by_kind"] = {"registry": 1, "file": 1}
        with self.assertRaises(ValueError):
            summary.validated_unknown(groups, matrix)

    def test_peak_reuse_must_be_feasible_within_each_kind(self):
        # Three kinds with 3, 3, 2 rows at a peak of two need five tests.
        groups, matrix = unknown_groups("a", "b", "c", "d", "a", "b", "c", "d")
        group = groups["false"]
        for section in ("by", "involves"):
            group[section]["kind"] = {"registry": 3, "file": 3, "other": 2}
        group["comparison_by_kind"] = dict(group["by"]["kind"])
        with self.assertRaises(ValueError):
            summary.validated_unknown(groups, matrix)

    def test_open_upper_bucket_and_reused_objects_are_valid(self):
        groups, matrix = unknown_groups("abcdefg", "ah", "i")
        row = summary.validated_unknown(groups, matrix)["false"]
        self.assertEqual(row["by"]["unknown_tests"], {"1": 1, "2": 1, "5+": 1})
        self.assertEqual(row["by"]["snapshot_flag"], {"mixed": 3})
        self.assertEqual(row["distinct_unknown_tests"], 9)
        self.assertEqual(row["distinct_referenced_objects"], 1)
        self.assertEqual((row["most_reused_test_rows"], row["most_reused_object_rows"]), (2, 3))

    def test_impossible_contributors_and_contradictory_branches_are_rejected(self):
        original, matrix = unknown_groups("a")
        for path, value in (
            ("distinct_unknown_tests", 900),
            ("by.unknown_tests", {"2": 1}),
            ("by.unknown_tests", {"5+": 1}),
            ("by.kind", {"mixed": 1}),
            ("involves.kind", {"registry": 1, "file": 1}),
            ("involves.snapshot_flag", {}),
            ("comparison_by_kind", {"cmdlet": 1}),
            ("comparison_by_kind", {"mixed": 1}),
            ("by.other_branch_kind", {"service": 1}),
            ("by.other_branch_status", {"true": 1}),
            ("by.reference_support", {"untraced": 1}),
        ):
            with self.subTest(path=path):
                groups = deepcopy(original)
                fields = path.split(".")
                target = groups["false"] if len(fields) == 1 else groups["false"][fields[0]]
                target[fields[-1]] = value
                with self.assertRaises(ValueError):
                    summary.validated_unknown(groups, matrix)

    def test_distinct_tests_and_peak_reuse_must_fit_the_row_counts(self):
        for refs, peak in [(("a", "b"), 2), (("a", "a"), 1)]:
            with self.subTest(refs=refs):
                groups, matrix = unknown_groups(*refs)
                summary.validated_unknown(groups, matrix)
                groups["false"]["most_reused_test_rows"] = peak
                with self.assertRaises(ValueError):
                    summary.validated_unknown(groups, matrix)


class SummaryTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for system in (7, 10):
            for profile in (1, 2):
                path = self.root / f"windows{system}-part{profile}.json"
                path.write_text(json.dumps(report(system, profile)), encoding="utf-8")
        self.first = self.root / "windows7-part1.json"

    def detailed_inputs(self):
        for system in (7, 10):
            for index in (1, 2):
                doc = report(system, index)
                doc["test_differences"] = {
                    "totals": {"all_on_existing_files": 1},
                    "examples": [{"id": "oval:PRIVATE:tst:1", "version": "1", "instance": "1", "reference": "false",
                                  "python": "true", "rust": "true", "evidence": {
                                      "code": "all_on_existing_files", "existing_passed": 1,
                                      "absent_reported_false": 1}}],
                }
                (self.root / f"windows{system}-part{index}.json").write_text(json.dumps(doc), encoding="utf-8")

    def test_details_reconcile_each_profile_each_direction_and_the_preceding_matrix(self):
        self.detailed_inputs()
        basic = summary.summarize(self.root)
        self.assertNotIn("by_profile", basic)
        output = self.root / "details.json"
        summary.main(["--input", str(self.root), "--output", str(output), "--details"])
        text = output.read_text(encoding="utf-8")
        detail = json.loads(text)
        self.assertNotIn("PRIVATE", text)
        self.assertNotIn("sha256", text)
        self.assertNotIn("b" * 64, text)
        self.assertIs(detail["same_state_proven"], False)
        self.assertEqual(set(detail["by_profile"]),
                         {f"windows{system}-part{index}" for system in (7, 10) for index in (1, 2)})
        self.assertEqual(detail["total"]["independent_snapshot"]["matrix"],
                         basic["total"]["independent_snapshot"]["matrix"])
        for multiplier, section in [(1, detail["by_profile"]["windows7-part1"]),
                                    (2, detail["by_system"]["windows10"]), (4, detail["total"])]:
            tests = section["same_facts"]["tests"]
            self.assertEqual(tests["rows"], 9 * multiplier)
            self.assertEqual(tests["matrix"]["false"]["true"], multiplier)
            self.assertEqual(tests["difference_reasons"]["all_on_existing_files"], multiplier)
            independent = section["independent_snapshot"]
            self.assertEqual(independent["before_matrix"]["false"]["unknown"], 2 * multiplier)
            self.assertEqual(independent["before_matrix"]["false"]["true"], 0)
            self.assertEqual(independent["matrix"]["false"]["true"], multiplier)
            self.assertEqual(independent["opposite_by_direction"]["true_to_false"]["inventory"], multiplier)
            self.assertEqual(independent["opposite_by_direction"]["false_to_true"]["patch"], multiplier)
            self.assertEqual(independent["difference_categories"]["boolean_to_unknown"], multiplier)
            self.assertEqual(independent["difference_categories"]["opposite_boolean"], 2 * multiplier)
            for view in (independent, tests, section["same_facts"]["definitions"]):
                self.assertEqual(sum(view["difference_categories"].values()), view["different"])
                self.assertEqual(sum(sum(row.values()) for row in view["matrix"].values()), view["rows"])
        self.assertEqual(summary.summarize(self.root), basic)

    def test_details_require_complete_comparisons_and_consistent_difference_samples(self):
        self.detailed_inputs()
        raw = json.loads(self.first.read_bytes())
        for fault in ("missing_pair", "extra_pair", "missing_kind", "missing_reasons", "wrong_count",
                      "unknown_reason", "wrong_direction", "duplicate_example", "missing_opposite",
                      "missing_example", "missing_current_row", "missing_profile", "extra_profile"):
            with self.subTest(fault=fault):
                doc = deepcopy(raw)
                reason = doc["test_differences"]
                extra = self.root / "windows7-part3.json"
                if fault == "missing_pair":
                    del doc["comparisons"]["python_rust"]
                elif fault == "extra_pair":
                    doc["comparisons"]["second_copy"] = doc["comparisons"]["reference_rust"]
                elif fault == "missing_kind":
                    del doc["comparisons"]["reference_python"]["tests"]
                elif fault == "missing_reasons":
                    del reason["totals"]
                elif fault == "wrong_count":
                    reason["totals"]["all_on_existing_files"] = 2
                elif fault == "unknown_reason":
                    reason["totals"] = {"PRIVATE": 1}
                elif fault == "wrong_direction":
                    reason["examples"][0].update(reference="true", python="false", rust="false")
                elif fault == "duplicate_example":
                    reason["examples"].append(deepcopy(reason["examples"][0]))
                elif fault == "missing_opposite":
                    doc["independent_snapshot"]["history"]["opposite"].pop()
                elif fault == "missing_example":
                    reason["examples"].clear()
                elif fault == "missing_current_row":
                    doc["independent_snapshot"]["definitions"]["missing"] = 1
                elif fault == "extra_profile":
                    extra.write_text(json.dumps(raw), encoding="utf-8")
                self.first.write_text(json.dumps(doc), encoding="utf-8")
                if fault == "missing_profile":
                    self.first.unlink()
                with self.assertRaises(ValueError):
                    summary.summarize(self.root, details=True)
                extra.unlink(missing_ok=True)
        with self.assertRaises(ValueError):
            summary.summarize(self.root, unknown=True, details=True)

    def test_all_result_transitions_have_one_category_without_counting_equal_states(self):
        cells = Counter((left, right) for left in summary.RESULTS for right in summary.RESULTS)
        self.assertEqual(summary.difference_categories(cells), {
            "opposite_boolean": 2, "boolean_to_unknown": 2, "boolean_to_not_evaluated": 2,
            "boolean_to_not_applicable": 2, "boolean_to_error": 2, "inconclusive_to_boolean": 8,
            "different_inconclusive": 12,
        })

    def test_file_reason_needs_counts_for_both_kinds_of_file(self):
        self.detailed_inputs()
        doc = json.loads(self.first.read_bytes())
        data = doc["test_differences"]["examples"][0]["evidence"]
        for field in ("existing_passed", "absent_reported_false"):
            for value in (None, 0, -1, 1.0, True, "1"):
                with self.subTest(field=field, value=value):
                    if value is None:
                        data.pop(field)
                    else:
                        data[field] = value
                    with self.assertRaises(ValueError):
                        summary.part(doc, 1, "windows7", details=True)
                    data[field] = 1
        data.update(existing_passed=2, absent_reported_false=3)
        result = summary.part(doc, 1, "windows7", details=True)
        self.assertEqual(result["same_facts"]["tests"]["different"], 1)

    def test_sample_identity_uses_both_version_and_instance(self):
        self.detailed_inputs()
        doc = json.loads(self.first.read_bytes())
        for ref in ("reference_python", "reference_rust"):
            doc["comparisons"][ref]["tests"] = comparison(["false"] * 2, ["true"] * 2)
        doc["comparisons"]["python_rust"]["tests"] = comparison(["true"] * 2, ["true"] * 2)
        doc["tests"] = 2
        reasons = doc["test_differences"]
        reasons["totals"]["all_on_existing_files"] = 2
        examples = reasons["examples"]
        examples.append(deepcopy(examples[0]))
        with self.assertRaises(ValueError):
            summary.part(doc, 1, "windows7", details=True)
        for key in ("version", "instance"):
            examples[1] = {**examples[0], key: "2"}
            test = summary.part(doc, 1, "windows7", details=True)["same_facts"]["tests"]
            self.assertEqual(test["different"], 2)

    def test_reason_example_keys_cannot_hide_duplicates_or_invalid_numeric_fields(self):
        self.detailed_inputs()
        reasons = json.loads(self.first.read_bytes())["test_differences"]
        row = reasons["examples"][0]
        cells = Counter({("false", "true"): 2})
        for field, invalid in (("id", "  "), ("id", row["id"] + " "), ("id", "oval:demo:def:1"),
                               ("version", "01"), ("version", "0"), ("version", 1),
                               ("instance", " "), ("instance", "-1"), ("instance", "１")):
            with self.subTest(field=field, invalid=invalid):
                altered = {**row, field: invalid}
                source = {"totals": {"all_on_existing_files": 2}, "examples": [row, altered]}
                with self.assertRaises(ValueError):
                    summary.difference_reasons(source, 2, cells)

    def test_sample_cannot_assign_the_only_eligible_transition_to_two_reasons(self):
        self.detailed_inputs()
        doc = json.loads(self.first.read_bytes())
        expected = ["false"] + ["unknown"] * 25
        actual = ["true"] * 26
        for ref in ("reference_python", "reference_rust"):
            doc["comparisons"][ref]["tests"] = comparison(expected, actual)
        doc["comparisons"]["python_rust"]["tests"] = comparison(actual, actual)
        doc["tests"] = len(expected)
        reasons = doc["test_differences"]
        reasons["totals"].update(unclassified=25)
        example = reasons["examples"][0]
        reasons["examples"] = [{**example, "instance": str(i + 1), "reference": expected[i], "evidence": None}
                               for i in range(25)]
        with self.assertRaises(ValueError):
            summary.part(doc, 1, "windows7", details=True)
        reasons["examples"][0] = example
        data = summary.part(doc, 1, "windows7", details=True)
        self.assertEqual(data["same_facts"]["tests"]["difference_reasons"], reasons["totals"])

    def test_write_public_counts_and_preserve_differences(self):
        output = self.root / "public.json"
        args = ["--input", str(self.root), "--output", str(output)]
        summary.main(args)
        text = output.read_text(encoding="utf-8")
        self.assertNotIn("PRIVATE", text)
        self.assertNotIn("sha256", text)
        self.assertNotIn("b" * 64, text)
        data = json.loads(text)
        self.assertIs(data["same_state_proven"], False)
        combined = data["total"]
        self.assertEqual(data["by_system"]["windows7"]["same_facts"]["tests"]["rows"], 18)
        self.assertEqual(combined["same_facts"]["tests"]["matched"], 32)
        self.assertEqual(combined["same_facts"]["tests"]["matched_boolean"], 16)
        self.assertEqual(combined["same_facts"]["collection_errors"]["linked"], 4)
        self.assertEqual(combined["registry"]["representation_differences"], 4)
        saved = combined["independent_snapshot"]
        self.assertEqual(saved["matrix"]["unknown"]["unknown"], 4)
        self.assertEqual(saved["matrix"]["false"]["unknown"], 4)
        self.assertEqual(saved["matrix"]["unknown"]["false"], 0)
        self.assertEqual(saved["matched_boolean"], 8)
        self.assertEqual(saved["matched"], 24)
        self.assertEqual(saved["different"], 12)
        self.assertEqual((saved["fixed"], saved["regressed"]), (4, 4))
        self.assertEqual((saved["opposite"], saved["unchanged_opposite"]), (8, 4))
        with self.assertRaises(FileExistsError):
            summary.main(args)
        self.assertEqual(output.read_text(encoding="utf-8"), text)

    def test_reconciliation_keeps_boolean_direction_and_shared_unknowns_separate(self):
        self.detailed_inputs()
        shared = unknown_groups("a")[0]
        for path in self.root.glob("windows*-part*.json"):
            doc = json.loads(path.read_bytes())
            doc["independent_snapshot"]["unknown_evidence"] = shared
            path.write_text(json.dumps(doc), encoding="utf-8")
        out = self.root / "reconciliation.json"
        summary.main(["--input", str(self.root), "--output", str(out), "--reconcile"])
        contents = out.read_text(encoding="utf-8")
        self.assertNotIn("PRIVATE", contents)
        audit = json.loads(contents)
        self.assertFalse(audit["same_state_proven"])
        self.assertEqual(len(audit["by_profile"]), 4)
        for entry, copies in [(audit["by_profile"]["windows7-part1"], 1),
                              (audit["by_system"]["windows10"], 2), (audit["total"], 4)]:
            self.assertEqual(entry["same_facts"]["tests"]["different"], copies)
            self.assertEqual(entry["same_facts"]["tests"]["all_on_existing_files"], copies)
            current = entry["independent_snapshot"]
            self.assertEqual(current["rows"], 9 * copies)
            self.assertEqual(current["different"], 3 * copies)
            self.assertEqual(current["unknown_total"], 2 * copies)
            self.assertEqual(current["unknown_shared"], copies)
            self.assertEqual(current["boolean_to_unknown"], copies)
            self.assertEqual(current["reference_true"]["rows"], 2 * copies)
            self.assertEqual(current["reference_true"]["false"], copies)
            self.assertEqual(current["reference_false"]["unknown"], copies)
            self.assertEqual(current["opposite_by_direction"]["true_to_false"]["inventory"], copies)
            self.assertEqual(current["unknown_by_reason"]["comparison"], copies)
        doc = json.loads(self.first.read_bytes())
        doc["independent_snapshot"]["unknown_evidence"]["false"]["rows"] += 1
        self.first.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaises(ValueError):
            summary.summarize(self.root, reconcile=True)

    def test_later_registry_summary_is_opt_in_and_cannot_change_historical_counts(self):
        shared = unknown_groups("a")[0]
        for path in self.root.glob("windows*-part*.json"):
            doc = json.loads(path.read_bytes())
            doc["independent_snapshot"]["unknown_evidence"] = shared
            doc["later_registry_coverage"] = {
                "true": dict(all=0, some=0, none=0, untraced=0),
                "false": dict(all=1, some=0, none=0, untraced=0),
            }
            doc["private_survey"] = "PRIVATE"
            path.write_text(json.dumps(doc), encoding="utf-8")
        historical = summary.summarize(self.root, unknown=True)
        output = self.root / "detail.json"
        summary.main(["--input", str(self.root), "--output", str(output), "--unknown", "--with-later-registry"])
        text = output.read_text(encoding="utf-8")
        self.assertNotIn("PRIVATE", text)
        result = json.loads(text)
        self.assertFalse(result["same_state_proven"])
        self.assertEqual(result["schema"], "auditledger.unknown-evidence/2")
        result["schema"] = "auditledger.unknown-evidence/1"
        self.assertEqual(result["total"].pop("later_registry_coverage"), dict(all=4, some=0, none=0, untraced=0))
        for pair in [result["by_reference"], *result["by_profile"].values()]:
            for group in pair.values():
                self.assertEqual(group.pop("later_registry_coverage"),
                                 dict(all=group["rows"], some=0, none=0, untraced=0))
        self.assertEqual(result, historical)
        with self.assertRaises(FileExistsError):
            summary.main(["--input", str(self.root), "--output", str(output), "--unknown", "--with-later-registry"])
        with self.assertRaises(ValueError):
            summary.summarize(self.root, later_registry=True)
        doc = json.loads(self.first.read_bytes())
        for bucket in [
            None, {}, {"all": 1}, dict(all=True, some=0, none=0, untraced=0),
            dict(all=1, some=0, none=0, untraced=0, PRIVATE=0),
            dict(all=0, some=1, none=0, untraced=0), dict(all=0, some=0, none=0, untraced=1),
            dict(all=1, some=0, none=1, untraced=0), dict(all=2, some=0, none=-1, untraced=0),
        ]:
            with self.subTest(bucket=bucket):
                entry = deepcopy(doc)
                if bucket is None:
                    del entry["later_registry_coverage"]
                else:
                    entry["later_registry_coverage"]["false"] = bucket
                self.first.write_text(json.dumps(entry), encoding="utf-8")
                with self.assertRaises(ValueError):
                    summary.summarize(self.root, unknown=True, later_registry=True)
                self.assertEqual(summary.summarize(self.root, unknown=True), historical)

    def test_later_registry_counts_cannot_cover_other_evidence_kinds(self):
        groups, matrix = unknown_groups("ab", "c", "def")
        row = summary.validated_unknown(groups, matrix)["false"]
        valid = dict(all=1, some=1, none=1, untraced=0)
        self.assertEqual(summary.validated_later_registry(valid, row), valid)
        row["by"]["kind"] = {"mixed": 2, "file": 1}
        row["involves"]["kind"] = {"registry": 2, "file": 3}
        with self.assertRaises(ValueError):
            summary.validated_later_registry(valid, row)
        self.assertEqual(summary.validated_later_registry(dict(all=0, some=2, none=1, untraced=0), row)["some"], 2)
        row["involves"]["kind"]["registry"] = 1
        with self.assertRaises(ValueError):
            summary.validated_later_registry(dict(all=0, some=2, none=1, untraced=0), row)

    def test_unknown_summary_preserves_profile_boundaries_and_strips_original_identifiers(self):
        import xml.etree.ElementTree as ET
        from scripts.acceptance.unknown_evidence import D, diagnostic_rows

        rules = ET.fromstring(f"""<oval_definitions xmlns="{D[1:-1]}" xmlns:w="urn:fixture">
          <definitions><definition id="PRIVATE" version="1" class="inventory">
          <criteria><criterion test_ref="sample"/></criteria></definition></definitions>
          <tests><w:registry_test id="sample" version="1"><w:object object_ref="r"/></w:registry_test></tests>
          <objects><w:registry_object id="r" version="1"/></objects>
          </oval_definitions>""")
        key = "PRIVATE", "1", "1"
        groups = diagnostic_rows(rules, None, {("sample", "1", "1"): "false"},
                                 {key: "false"}, {key: "unknown"}, {"sample": ["unknown", "object_missing"]}, [])
        for path in self.root.glob("windows*-part*.json"):
            doc = json.loads(path.read_bytes())
            doc["independent_snapshot"]["unknown_evidence"] = groups
            path.write_text(json.dumps(doc), encoding="utf-8")
        output = self.root / "unknown.json"
        summary.main(["--input", str(self.root), "--output", str(output), "--unknown"])
        text = output.read_text(encoding="utf-8")
        self.assertNotIn("PRIVATE", text)
        self.assertNotIn("sample", text)
        result = json.loads(text)
        self.assertEqual(result["total"]["rows"], 4)
        self.assertEqual(result["by_reference"]["false"]["traced"], 4)
        self.assertEqual(result["by_reference"]["true"]["rows"], 0)
        self.assertEqual(result["total"]["by"]["reference_support"], {"only_unknown": 4})
        self.assertEqual(result["total"]["involves"]["kind"], {"registry": 4})
        self.assertEqual(len(result["by_profile"]), 4)
        self.assertNotIn("distinct_referenced_objects", result["total"])
        for path, value in [
            ("rows", 2), ("traced", True), ("by.reason", {"PRIVATE": 1}),
            ("by.kind", {}), ("by.class", {"inventory": -1}),
            ("involves.kind.registry", 2), ("most_reused_object_rows", 2),
            ("comparison_by_kind", {"file": 1}), ("by.reference_support", {"PRIVATE": 1}),
        ]:
            with self.subTest(path=path):
                doc = json.loads(self.first.read_bytes())
                doc["independent_snapshot"]["unknown_evidence"] = json.loads(json.dumps(groups))
                entry = doc["independent_snapshot"]["unknown_evidence"]["false"]
                keys = path.split(".")
                for field in keys[:-1]:
                    entry = entry[field]
                entry[keys[-1]] = value
                self.first.write_text(json.dumps(doc), encoding="utf-8")
                with self.assertRaises(ValueError):
                    summary.summarize(self.root, unknown=True)

    def test_bad_counts_incoherent_part_or_mixed_inputs_are_rejected(self):
        for path, value in [
            ("schema", "wrong"), ("same_fact_content", 1), ("report_round_trip.rust", 1),
            ("definitions", 8), ("tests", True), ("exact.tests", True), ("rules_sha256", "e" * 64),
            ("comparisons.reference_rust.tests.different", True), ("comparisons.reference_rust.tests.extra", 1),
            ("comparisons.reference_python.tests.missing", 1), ("comparisons.python_rust.tests.matched_boolean", 0),
            ("comparisons.reference_rust.tests.matched_by_result.unknown", 0), ("coverage.missing", -1),
            ("coverage.diagnostics.gaps.file", 1), ("collection_errors.mentions_both", False),
            ("collection_errors.other", 0), ("registry_comparison.literal_objects", 0),
            ("registry_comparison.counts.absent", 2), ("registry_comparison.counts.PRIVATE", 0),
            ("registry_comparison.same_state_proven", True), ("registry_comparison.snapshot_sha256", "e" * 64),
            ("independent_snapshot.summary_system", "windows10"), ("registry_comparison.summary_system", None),
            ("independent_snapshot.inventory_sha256", "c" * 64),
            ("independent_snapshot.host_version_architecture_match", False),
            ("independent_snapshot.counts.unknown", 1), ("independent_snapshot.definitions.changes.0.to", "bad"),
            ("independent_snapshot.definitions.matched_by_result.error", True),
            ("independent_snapshot.history.rows", 8), ("independent_snapshot.history.profile_index", 2),
            ("independent_snapshot.history.profile_index", True),
            ("independent_snapshot.history.archive_sha256", "d" * 64),
            ("independent_snapshot.history.fixed", 2), ("independent_snapshot.history.changes", []),
            ("independent_snapshot.history.changes.0.current", "unknown"),
            ("independent_snapshot.history.opposite.0.class", "PRIVATE"),
            ("independent_snapshot.history.opposite.0.unchanged", False),
        ]:
            with self.subTest(path=path):
                doc = report(7, 1)
                *route, key = path.split(".")
                target = doc
                for part in route:
                    target = target[int(part)] if isinstance(target, list) else target[part]
                target[key] = value
                self.first.write_text(json.dumps(doc), encoding="utf-8")
                with self.assertRaises(ValueError):
                    summary.summarize(self.root)

    def test_reject_paired_duplicates_and_wrong_marginals_even_if_each_counter_balances(self):
        for mode in ("agent", "facts", "reference", "rules", "rows", "history", "engines"):
            with self.subTest(mode=mode):
                for index in (1, 2):
                    doc = report(7, index)
                    saved = doc["independent_snapshot"]
                    if mode == "agent":
                        duplicate = report(10, index)["independent_snapshot"]
                        saved["snapshot_sha256"] = duplicate["snapshot_sha256"]
                        saved["inventory_sha256"] = duplicate["inventory_sha256"]
                    elif mode in ("facts", "reference"):
                        key = mode + "_sha256"
                        doc[key] = report(10, index)[key]
                    elif mode == "rules":
                        doc["rules_sha256"] = "9" * 64
                    elif mode == "rows":
                        saved["counts"]["unknown"] -= 1
                        saved["counts"]["error"] += 1
                    elif mode == "history":
                        saved["history"]["changes"][0]["reference"] = "true"
                    else:
                        matches = doc["comparisons"]["python_rust"]["tests"]["matched_by_result"]
                        matches["true"] -= 1
                        matches["false"] += 1
                    path = self.root / f"windows7-part{index}.json"
                    path.write_text(json.dumps(doc), encoding="utf-8")
                with self.assertRaises(ValueError):
                    summary.summarize(self.root)

    def test_swapping_whole_pairs_between_operating_systems_is_rejected(self):
        for system in (7, 10):
            for profile in (1, 2):
                path = self.root / f"windows{system}-part{profile}.json"
                other = 10 if system == 7 else 7
                path.write_text(json.dumps(report(other, profile)), encoding="utf-8")
        with self.assertRaises(ValueError):
            summary.summarize(self.root)

    def test_same_rules_cannot_drop_a_literal_registry_object_on_one_system(self):
        doc = report(7, 1)
        # Moving a disputed row to the exclusions makes two of two look exact.
        doc["registry_comparison"].update(
            literal_objects=2, excluded_registry_objects=3, representation_differences=0,
            counts={"typed_value": 1, "absent": 1})
        self.first.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaises(ValueError):
            summary.summarize(self.root)

    def test_type_or_value_differences_require_present_reference_objects(self):
        doc = report(7, 1)
        doc["registry_comparison"].update(
            exact=1, representation_differences=0, unresolved=2,
            counts={"absent": 1, "type_or_value_difference": 2})
        self.first.write_text(json.dumps(doc), encoding="utf-8")
        self.assertEqual(summary.summarize(self.root)["total"]["registry"]["unresolved"], 2)

        # Of four available objects, two are absent and one is not applicable.
        doc["coverage"]["diagnostics"]["confirmed_absent"] = 2
        self.first.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaises(ValueError):
            summary.summarize(self.root)

    def test_literal_registry_counts_must_fit_the_reference_coverage(self):
        for mode in ("absent", "present", "missing"):
            with self.subTest(mode=mode):
                for profile in (1, 2):
                    doc = report(7, profile)
                    facts = doc["coverage"]["diagnostics"]
                    if mode == "absent":
                        facts.update(confirmed_absent=0)
                    elif mode == "present":
                        facts.update(confirmed_absent=4, not_applicable=0)
                    else:
                        # Two requested values lack a reference, but only one object is missing.
                        doc["registry_comparison"].update(exact=1, representation_differences=0, unresolved=2,
                                                           counts={"absent": 1, "missing_reference": 2})
                    path = self.root / f"windows7-part{profile}.json"
                    path.write_text(json.dumps(doc), encoding="utf-8")
                with self.assertRaises(ValueError):
                    summary.summarize(self.root)

    def test_inconclusive_agreement_does_not_become_a_boolean_match(self):
        for system in (7, 10):
            for index in (1, 2):
                doc = report(system, index)
                results = ["unknown"] * doc["definitions"]
                for engine in doc["comparisons"].values():
                    engine["definitions"] = comparison(results, results)
                saved = doc["independent_snapshot"]
                saved.update(counts={"unknown": len(results)}, equal_outcomes=True,
                             definitions=comparison(results, results))
                saved["history"].update(before_different=0, after_different=0, fixed=0, regressed=0,
                                        opposite=[], changes=[])
                path = self.root / f"windows{system}-part{index}.json"
                path.write_text(json.dumps(doc), encoding="utf-8")
        combined = summary.summarize(self.root)["total"]
        for section in (combined["same_facts"]["definitions"], combined["independent_snapshot"]):
            self.assertEqual(section["matched"], 36)
            self.assertEqual(section["matched_boolean"], 0)
            self.assertEqual(section["different"], 0)

    def test_missing_file_duplicate_json_key_or_legacy_report_is_not_published(self):
        output = self.root / "not_created.json"
        raw = report(7, 1)
        del raw["comparisons"]["reference_rust"]["tests"]["matched_by_result"]
        for content in (json.dumps(raw), '{"x":1,"x":1}', None):
            if content:
                self.first.write_text(content, encoding="utf-8")
            else:
                self.first.unlink()
            with self.assertRaises((ValueError, FileNotFoundError)):
                summary.main(["--input", str(self.root), "--output", str(output)])
            self.assertFalse(output.exists())
