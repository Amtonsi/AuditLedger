"""Historical comparisons use only archived outcomes and synthetic catalogue parts."""
from contextlib import redirect_stderr
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from scripts.acceptance import replay_scanoval as replay
from scripts.acceptance import snapshot_history as history


SHARED = "oval:fixture:def:1"
OTHER = "oval:fixture:def:2"
KEY = (SHARED, "1", "1")


def part(number):
    secondary = f'<definition id="{OTHER}" version="1" class="vulnerability"/>' if number == 2 else ""
    kind = "inventory" if number == 2 else "vulnerability"
    return f"""<oval_definitions xmlns="{replay.oval.NS['d']}" xmlns:c="{replay.oval.NS['c']}">
      <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-01-01T00:00:00</c:timestamp></generator>
      <definitions><definition id="{SHARED}" version="1" class="{kind}"/>{secondary}</definitions>
      <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>
    </oval_definitions>""".encode()


class SnapshotHistoryTests(unittest.TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.archive = Path(root.name) / "edition.zip"
        with ZipFile(self.archive, "w") as result:
            for n in (1, 2):
                result.writestr(f"AllForFSTEC_2026_01_01_create_sign_part{n}.xml", part(n))
        self.digest = replay.sha(self.archive.read_bytes())
        self.parts = []
        self.results = []
        for n in (1, 2):
            name = f"fstec-windows-part{n}"
            self.parts.append({"profile": name, "results_sha256": str(n) * 64,
                               "signature": {"source_sha256": self.digest, "profile": name}})
            self.results.append({"id": SHARED, "version": "1", "instance": str(n),
                                 "title": "private", "result": "false" if n == 1 else "unknown"})
        self.results.append({"id": OTHER, "version": "1", "instance": "1", "result": "true"})
        self.export = {"evaluation": {"parts": self.parts}, "results": self.results, "policy_results": [],
                       "results_sha256": {p["profile"]: p["results_sha256"] for p in self.parts}, "total": 3}

    def compare(self, expected, actual, n=1):
        return history.compare(self.export, self.archive, replay.sha(part(n)), expected, actual)

    def test_legacy_overlap_is_resolved_by_source_order_and_version(self):
        summary = self.compare({KEY: "true"}, {KEY: "false"})
        self.assertEqual(summary["opposite"], [{"class": "vulnerability", "reference": "true",
                                               "current": "false", "unchanged": True, "count": 1}])
        self.assertEqual(summary["before_different"], 1)
        self.assertEqual(summary["after_different"], 1)
        self.assertEqual(summary["fixed"], 0)
        self.assertNotIn("private", json.dumps(summary))
        self.assertNotIn(SHARED, json.dumps(summary))
        second = (OTHER, "1", "1")
        summary = self.compare({KEY: "false", second: "true"}, {KEY: "false", second: "false"}, n=2)
        self.assertEqual((summary["fixed"], summary["regressed"]), (1, 1))
        self.assertFalse(summary["opposite"][0]["unchanged"])
        self.assertEqual(summary["before_different"], summary["after_different"])
        self.assertEqual(summary["archive_sha256"], self.digest)
        self.assertEqual(summary["profile_index"], 2)
        self.assertEqual(summary["changes"][0],
                         {"reference": "false", "before": "unknown", "current": "false", "count": 1})

    def make_modern(self):
        for n, p in enumerate(self.parts, 1):
            p.update(rules_sha256=replay.sha(part(n)), reassigned_instances=n - 1)
        for row, idx in zip(self.results, (0, 1, 1), strict=True):
            row.update(source_profile=self.parts[idx]["profile"], source_instance="1")

    def test_incomplete_modern_metadata_cannot_fall_back_to_legacy(self):
        self.make_modern()
        for field in ("source_instance", "source_profile"):
            for row in self.results:
                del row[field]
        with self.assertRaises(ValueError):
            self.compare({KEY: "false"}, {KEY: "false"})
        for missing in (("rules_sha256",), ("reassigned_instances",), ("rules_sha256", "reassigned_instances")):
            self.make_modern()
            for field in missing:
                del self.parts[1][field]
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                self.compare({KEY: "false"}, {KEY: "false"})

    def test_declared_reassignments_must_match_the_archive_layout(self):
        self.make_modern()
        for total in (True, 0, 2):
            self.parts[1]["reassigned_instances"] = total
            with self.subTest(total=total), self.assertRaises(ValueError):
                self.compare({KEY: "false"}, {KEY: "false"})

    def test_modern_origin_is_checked_even_if_display_instances_look_correct(self):
        self.make_modern()
        self.results[1]["class"] = "inventory"
        self.assertEqual(self.compare({KEY: "false"}, {KEY: "true"})["regressed"], 1)
        self.results[0]["source_profile"] = self.parts[1]["profile"]
        with self.assertRaises(ValueError):
            self.compare({KEY: "false"}, {KEY: "true"})

    def test_total_requires_an_integer_even_for_one_row(self):
        layout = {KEY: (self.parts[0]["profile"], "vulnerability")}
        for total in (True, 1.0, "1", None):
            with self.subTest(total=total), self.assertRaises(ValueError):
                history.stored_rows({"results": self.results[:1], "total": total}, layout, 1, False)

    def test_catalogue_record_count_requires_an_integer(self):
        original = history.oval_fstec.import_archive
        for count in (True, 1.0):
            def invalid_count(*args, **kwargs):
                edition = original(*args, **kwargs)
                edition["parts"][0]["records"] = count
                return edition

            with self.subTest(count=count), patch.object(history.oval_fstec, "import_archive", side_effect=invalid_count):
                with self.assertRaisesRegex(ValueError, "rules count"):
                    self.compare({KEY: "false"}, {KEY: "true"})

    def test_nonstandard_classes_are_compared_before_aggregation(self):
        layout = {KEY: (self.parts[0]["profile"], "private-class")}
        row = {**self.results[0], "class": "private-class"}
        export = {"results": [row], "total": 1}
        self.assertEqual(history.stored_rows(export, layout, 1, False), ({KEY: "false"}, {KEY: "other"}))
        row["class"] = "unrelated-class"
        with self.assertRaises(ValueError):
            history.stored_rows(export, layout, 1, False)

    def test_class_and_section_must_match_even_outside_selected_profile(self):
        for modern in (False, True):
            if modern:
                self.make_modern()
            row = self.results[1]
            for kind in ("patch", "vulnerability", None, ""):
                row["class"] = kind
                with self.subTest(modern=modern, kind=kind), self.assertRaises(ValueError):
                    self.compare({KEY: "false"}, {KEY: "true"})
            del row["class"]
            self.export["policy_results"].append(self.results.pop(1))
            with self.subTest(modern=modern), self.assertRaises(ValueError):
                self.compare({KEY: "false"}, {KEY: "true"})
            self.results.insert(1, self.export["policy_results"].pop())

    def test_policy_rows_belong_only_in_policy_results(self):
        for kind in ("patch", "compliance"):
            layout = {KEY: (self.parts[0]["profile"], kind)}
            row = {**self.results[0], "class": kind}
            export = {"total": 1, "results": [], "policy_results": [row]}
            self.assertEqual(history.stored_rows(export, layout, 1, False), ({KEY: "false"}, {KEY: kind}))
            export["results"] = export.pop("policy_results")
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                history.stored_rows(export, layout, 1, False)

    def test_refuses_ambiguous_or_unrelated_history(self):
        original = deepcopy(self.export)
        for update in (
            lambda x: x["evaluation"]["parts"][1]["signature"].update(source_sha256="a" * 64),
            lambda x: x["evaluation"]["parts"].reverse(),
            lambda x: x["evaluation"]["parts"][0].update(rules_sha256="b" * 64),
            lambda x: x["results"].pop(),
            lambda x: x["results"][0].update(result="untrusted"),
            lambda x: x["results"][1].update(instance="1"),
            lambda x: x["results"][1].update(version="2"),
            lambda x: x["results"][1].update(source_profile="partial"),
            lambda x: x.update(total=2),
        ):
            self.export = deepcopy(original)
            update(self.export)
            with self.subTest(), self.assertRaises(ValueError):
                self.compare({KEY: "false"}, {KEY: "true"})
        self.export = original
        with self.assertRaises(ValueError):
            self.compare({}, {KEY: "true"})
        with self.assertRaises(ValueError):
            self.compare({KEY: "true"}, {})
        with self.assertRaises(ValueError):
            history.compare(self.export, self.archive, "a" * 64, {KEY: "false"}, {KEY: "true"})

    def test_old_answers_or_a_changed_source_cannot_influence_the_replay(self):
        root = self.archive.parent
        snapshot = root / "saved.json"
        engine = root / "engine.exe"
        engine.touch()
        original = json.dumps({"report": {"platform": "windows", "windows_oval": self.export}})
        snapshot.write_text(original, encoding="utf8")

        def run(command, *, cwd, **kwargs):
            inventory = (cwd / "inventory.json").read_bytes()
            self.assertEqual(json.loads(inventory), {"platform": "windows"})
            self.assertEqual(sorted(item.name for item in cwd.iterdir()), ["definitions.xml", "inventory.json"])
            decision = {"inventory_sha256": replay.sha(inventory), "rules_sha256": replay.sha(part(1)),
                        "definitions": [[*KEY, "true"]], "coverage": {}, "registry_views": []}
            (cwd / "native.json").write_text(json.dumps(decision), encoding="utf8")

        with patch.object(replay.subprocess, "run", side_effect=run):
            summary = replay.snapshot_outcomes(engine, snapshot, part(1), {KEY: "true"}, history_archive=self.archive)
            self.assertTrue(summary["equal_outcomes"])
            self.assertEqual(summary["history"]["fixed"], 1)

        def alter(command, **kwargs):
            run(command, **kwargs)
            snapshot.write_text(original + "\n", encoding="utf8")

        with patch.object(replay.subprocess, "run", side_effect=alter), self.assertRaisesRegex(ValueError, "changed"):
            replay.snapshot_outcomes(engine, snapshot, part(1), {KEY: "true"}, history_archive=self.archive)

    def test_history_cli_requires_a_snapshot(self):
        args = ["replay", "--native-test", "test", "--facts", "a", "--results", "b",
                "--definitions", "c", "--output", "d", "--history-archive", "fixture.zip"]
        with patch("sys.argv", args), redirect_stderr(StringIO()), patch.object(replay, "replay") as run:
            with self.assertRaises(SystemExit):
                replay.main()
            run.assert_not_called()
