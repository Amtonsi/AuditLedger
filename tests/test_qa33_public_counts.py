"""Check the four archived public reports without private data or a running service."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import re
from unittest import TestCase

from scripts.acceptance import summarize_replays as summary


DOCS = Path(__file__).resolve().parents[1] / "docs" / "acceptance"
SYSTEMS = ("windows7", "windows10")
PROFILES = [f"{system}-part{index}" for system in SYSTEMS for index in (1, 2)]


def saved(name):
    return json.loads((DOCS / name).read_bytes(), object_pairs_hook=summary.unique)


class PublicCountsTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.details = saved("scanoval-matrix-qa33.json")
        cls.results = saved("scanoval-reconciliation.json")
        cls.unknown = saved("oval-unknown-windows.json")
        cls.legacy = saved("snapshots-scanoval.json")

    def check_counts(self, block):
        if isinstance(block, dict):
            for item in block.values():
                self.check_counts(item)
        else:
            self.assertIs(type(block), int)
            self.assertGreaterEqual(block, 0)

    def test_archived_totals_are_sums_of_the_four_profiles(self):
        for doc, schema in [(self.details, "replay-details/1"), (self.results, "replay-reconciliation/1"),
                            (self.unknown, "unknown-evidence/2"), (self.legacy, "replay-summary/1")]:
            with self.subTest(schema=schema):
                self.assertEqual(doc["schema"], "auditledger." + schema)
                self.assertIs(doc["same_state_proven"], False)
                for key in doc.keys() - {"schema", "same_state_proven"}:
                    self.check_counts(doc[key])
                if doc is not self.legacy:
                    self.assertCountEqual(doc["by_profile"], PROFILES)
                if doc is self.unknown:
                    self.assertEqual(summary.unknown_summary(doc["by_profile"], later_registry=True), doc)
                    continue
                self.assertCountEqual(doc["by_system"], SYSTEMS)
                self.assertEqual(doc["total"], summary.add(*doc["by_system"].values()))
                if doc is not self.legacy:
                    for system in SYSTEMS:
                        parts = [doc["by_profile"][f"{system}-part{i}"] for i in (1, 2)]
                        self.assertEqual(doc["by_system"][system], summary.add(*parts))

    def test_each_matrix_has_the_advertised_margins_and_direction(self):
        for profile, part in self.details["by_profile"].items():
            with self.subTest(profile=profile):
                same = part["same_facts"]
                current = part["independent_snapshot"]
                for record in (same["definitions"], same["tests"], current):
                    matrix = record["matrix"]
                    self.assertCountEqual(matrix, summary.RESULTS)
                    for row in matrix.values():
                        self.assertCountEqual(row, summary.RESULTS)
                    cells = Counter({(i, j): n for i, row in matrix.items() for j, n in row.items()})
                    diagonal = {i: row[i] for i, row in matrix.items()}
                    self.assertEqual(record["rows"], cells.total())
                    self.assertEqual(record["matched_by_result"], diagonal)
                    self.assertEqual(record["matched"], sum(diagonal.values()))
                    self.assertEqual(record["matched_boolean"], diagonal["true"] + diagonal["false"])
                    self.assertEqual(record["different"], cells.total() - sum(diagonal.values()))
                    self.assertEqual(record["difference_categories"], summary.difference_categories(cells))
                previous = current["before_matrix"]
                self.assertCountEqual(previous, summary.RESULTS)
                for label, row in current["matrix"].items():
                    self.assertCountEqual(previous[label], summary.RESULTS)
                    self.assertEqual(sum(previous[label].values()), sum(row.values()))
                    self.assertEqual(sum(row.values()), sum(same["definitions"]["matrix"][label].values()))
                self.assertEqual(current["before_different"], current["rows"] -
                                 sum(row[k] for k, row in previous.items()))
                self.assertEqual(current["after_different"], current["different"])
                self.assertEqual(current["before_different"] - current["fixed"] + current["regressed"],
                                 current["different"])
                directions = current["opposite_by_direction"]
                self.assertCountEqual(directions, ("true_to_false", "false_to_true"))
                for classes in directions.values():
                    self.assertCountEqual(classes, summary.CLASSES)
                self.assertEqual(sum(directions["true_to_false"].values()), current["matrix"]["true"]["false"])
                self.assertEqual(sum(directions["false_to_true"].values()), current["matrix"]["false"]["true"])
                self.assertEqual(summary.add(*directions.values()), current["opposite_by_class"])
                self.assertEqual(sum(current["opposite_by_class"].values()), current["opposite"])

    def test_legacy_files_and_new_tables_describe_the_same_archive(self):
        # Recreate the old format by removing just the documented additions.
        projected = deepcopy(self.details)
        projected["schema"] = "auditledger.replay-summary/1"
        del projected["by_profile"]
        for area in [projected["total"], *projected["by_system"].values()]:
            for key in ("definitions", "tests"):
                del area["same_facts"][key]["matrix"], area["same_facts"][key]["difference_categories"]
            del area["same_facts"]["tests"]["difference_reasons"]
            for key in ("before_matrix", "difference_categories", "opposite_by_direction"):
                del area["independent_snapshot"][key]
        self.assertEqual(self.legacy, projected)

        historical = saved("windows-20261227.json")["oval"]
        self.assertIs(historical["same_state_proven"], False)
        total = self.legacy["total"]
        for key in ("definitions", "tests"):
            self.assertEqual(historical["same_facts"][key], total["same_facts"][key])
        for key, number in historical["independent"].items():
            self.assertEqual(number, total["independent_snapshot"][key])
        evidence = self.unknown["total"]
        self.assertEqual(historical["unknown_rows"], evidence["rows"])
        self.assertEqual(historical["unknown_traced"], evidence["traced"])
        self.assertEqual(historical["unknown_causes"], evidence["by"]["reason"])

    def test_evidence_is_for_the_same_profile_and_answer_as_the_matrix(self):
        for name in PROFILES:
            with self.subTest(profile=name):
                matrix = self.details["by_profile"][name]
                evidence = self.unknown["by_profile"][name]
                result = self.results["by_profile"][name]
                self.assertEqual(summary.reconcile_part(matrix, evidence), result)
                for group in evidence.values():
                    summary.validated_later_registry(group["later_registry_coverage"], group)
        total = self.results["total"]["independent_snapshot"]
        self.assertEqual((total["rows"], total["matched"], total["different"]), (96178, 57557, 38621))
        self.assertEqual((total["unknown_total"], total["unknown_shared"], total["boolean_to_unknown"]),
                         (38136, 28, 38108))
        self.assertEqual(self.unknown["total"]["by"]["reason"], {"object_missing": 38094, "comparison": 14})
        self.assertEqual(self.unknown["by_reference"]["true"]["by"]["reason"], {"object_missing": 71})

    def test_documented_profile_link_provides_the_four_parts(self):
        page = (DOCS / "oval-unknown-windows.md").read_text(encoding="utf-8")
        target, = re.findall(r"\[Полный расчёт по частям каталога\]\(([\w.-]+\.json)\)", page)
        self.assertCountEqual(saved(target).get("by_profile", {}), PROFILES)

    def test_the_two_groups_of_thirteen_have_different_denominators(self):
        report = self.results["total"]["independent_snapshot"]
        reference = report["reference_true"]
        support = self.unknown["by_reference"]["true"]["by"]["reference_support"]
        self.assertEqual((support["separate"], sum(support.values())), (13, reference["unknown"]))
        self.assertEqual((reference["false"], reference["unknown"], reference["not evaluated"]), (13, 71, 2))
        self.assertEqual(reference["rows"] - reference["true"], 86)
        table = (DOCS / "scanoval-reconciliation.md").read_text(encoding="utf-8")
        block = table.split("| Ответ AuditLedger при «да» у ScanOVAL |", 1)[1].split("\n\n", 1)[0]
        values = [[int(n.strip(" *")) for n in row.split("|")[2:-1]] for row in block.splitlines()[2:]]
        self.assertEqual(values, [[49, 22, 0, 71], [9, 4, 0, 13], [0, 0, 2, 2], [58, 26, 2, 86]])
