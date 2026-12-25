"""Interoperability checks use synthetic offline XML only."""

from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from scripts.acceptance import replay_scanoval as replay

SC, RULES, RESULTS = (replay.oval.NS[n] for n in ("s", "d", "r"))
COMMON = replay.oval.NS["c"]
RULES_XML = f"""<oval_definitions xmlns="{RULES}" xmlns:w="{RULES}#windows">
  <definitions><definition id="oval:demo:def:1" version="1" class="vulnerability">
    <criteria><criterion test_ref="oval:demo:tst:7"/></criteria></definition></definitions>
  <tests><w:file_test id="oval:demo:tst:7" version="2" check="all" check_existence="at_least_one_exists">
    <w:object object_ref="oval:demo:obj:1"/><w:state state_ref="oval:demo:ste:1"/></w:file_test></tests>
  <objects><w:file_object id="oval:demo:obj:1" version="1">
    <w:filepath>C:\\Example\\file.dll</w:filepath></w:file_object></objects>
  <states><w:file_state id="oval:demo:ste:1" version="1">
    <w:version datatype="version" operation="equals">1.2</w:version></w:file_state></states>
</oval_definitions>"""
FACTS_XML = f"""<oval_system_characteristics xmlns="{SC}" xmlns:w="{SC}#windows">
  <generator><timestamp xmlns="{COMMON}">2026-01-01T10:01:00</timestamp></generator>
  <system_info><primary_host_name>do-not-export.example</primary_host_name></system_info>
  <collected_objects><object id="oval:demo:obj:1" version="1" flag="complete">
    <reference item_ref="41"/><reference item_ref="42"/></object></collected_objects>
  <system_data><w:file_item id="41" status="exists"><w:version datatype="version">1.2</w:version></w:file_item>
    <w:file_item id="42" status="does not exist"/></system_data></oval_system_characteristics>"""
ARCHIVE_XML = f"""<oval_results xmlns="{RESULTS}">{RULES_XML}<results><system>
  <definitions><definition definition_id="oval:demo:def:1" version="1" result="true"/></definitions>
  <tests><test test_id="oval:demo:tst:7" version="2" check="all" result="false">
    <tested_item item_id="41" result="true"/><tested_item item_id="42" result="false"/>
  </test></tests>{FACTS_XML.replace("10:01:00", "10:00:00")}</system></results></oval_results>"""


class ArchiveReplayTests(TestCase):
    def run_replay(self, archived=ARCHIVE_XML, facts=FACTS_XML, rules=RULES_XML):
        with TemporaryDirectory() as folder:
            paths = [Path(folder) / name for name in ("rules.xml", "facts.xml", "archive.xml")]
            for path, text in zip(paths, (rules, facts, archived), strict=True):
                path.write_bytes(text.encode())
            native = {"tests": {("oval:demo:tst:7", "2", "1"): "true"},
                      "definitions": {("oval:demo:def:1", "1", "1"): "true"}}
            with mock.patch.object(replay, "native_outcomes", return_value=native):
                return replay.replay(*paths, Path("unit-test"))

    def test_criterion_conflict_stays_visible_even_when_definitions_match(self):
        result = self.run_replay()
        self.assertEqual(result["exact"], {"definitions": True, "tests": False})
        self.assertIs(result["generator_timestamp_equal"], False)
        self.assertEqual(result["test_differences"]["totals"], {"all_on_existing_files": 1})
        self.assertEqual(result["test_differences"]["examples"][0]["evidence"]["absent_reported_false"], 1)
        self.assertNotIn("do-not-export", json.dumps(result))
        self.assertNotIn("file.dll", json.dumps(result))

    def test_requires_object_binding_and_per_item_proof_for_a_conflict(self):
        for change in (
            ARCHIVE_XML.replace('item_id="42"', 'item_id="49"'),
            ARCHIVE_XML.replace('<tested_item item_id="42" result="false"/>', ""),
            ARCHIVE_XML.replace('item_id="41" result="true"', 'item_id="41" result="false"'),
            ARCHIVE_XML.replace('check="all" result="false"', 'check="at least one" result="false"'),
        ):
            with self.subTest():
                self.assertEqual(self.run_replay(change)["test_differences"]["totals"], {"unclassified": 1})

    def test_refuses_unrelated_rules_and_facts_before_comparing(self):
        for field, source in (
            ("facts", FACTS_XML.replace("do-not-export", "different")),
            ("facts", FACTS_XML.replace("1.2", "1.3")),
            ("facts", FACTS_XML.replace("</generator>", "<product_name>other</product_name></generator>")),
            ("facts", FACTS_XML.replace('item_ref="42"', 'item_ref="44"')),
            ("rules", RULES_XML.replace("1.2", "1.3")),
            ("rules", RULES_XML.replace('check="all"', 'check="only one"')),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "do not match"):
                self.run_replay(**{field: source})

    def test_rejects_missing_duplicate_and_multi_system_data(self):
        for xml in (
            ARCHIVE_XML.replace("oval_system_characteristics", "other"),
            ARCHIVE_XML.replace('item_id="42"', 'item_id="41"'),
            ARCHIVE_XML.replace("</system>", "</system><system/>"),
            ARCHIVE_XML.replace('test_id="oval:demo:tst:7"', 'test_id="invalid"'),
        ):
            with self.subTest(), self.assertRaises(ValueError):
                replay.reference(BytesIO(xml.encode()))

    def test_digest_covers_the_parsed_bytes_and_enforces_the_stream_limit(self):
        payload = ARCHIVE_XML.encode()
        stream = replay.CheckedStream(BytesIO(payload), len(payload))
        self.assertEqual(replay.reference(stream)["tests"][("oval:demo:tst:7", "2", "1")], "false")
        self.assertEqual(stream.hexdigest(), replay.sha(payload))
        self.assertEqual(self.run_replay()["reference_sha256"], replay.sha(payload))
        with self.assertRaisesRegex(ValueError, "size"):
            replay.reference(replay.CheckedStream(BytesIO(payload), len(payload) - 1))

    def test_rejects_ambiguous_sections_before_running_the_engines(self):
        for xml in (
            ARCHIVE_XML.replace("</objects>", "</objects><objects/>"),
            ARCHIVE_XML.replace("</tests><oval_system_characteristics", "</tests><tests/><oval_system_characteristics"),
            ARCHIVE_XML.replace("</definitions>", "</definitions><definitions/>"),
            ARCHIVE_XML.replace("</generator>", "</generator><generator/>"),
        ):
            self.assertNotEqual(xml, ARCHIVE_XML)
            with self.subTest(), self.assertRaisesRegex(ValueError, "Duplicate"):
                self.run_replay(archived=xml)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.run_replay(rules=RULES_XML.replace("</objects>", "</objects><objects/>"))

    def test_independent_snapshot_receives_no_reference_or_prior_answers(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "sample.json"
            path.write_text(json.dumps({"report": {"platform": "windows", "host": "private-host",
                                                   "windows_oval": {"counts": {"false": 451}},
                                                   "evaluation": {"decision": "old"}}}), encoding="utf-8")
            expected = {("oval:demo:def:1", "1", "1"): "false"}

            def native(command, *, cwd, **kwargs):
                self.assertIn("oval_windows_facts::tests::native_snapshot_replay", command)
                self.assertEqual(sorted(p.name for p in cwd.iterdir()), ["definitions.xml", "inventory.json"])
                inventory = (cwd / "inventory.json").read_bytes()
                self.assertEqual(json.loads(inventory), {"host": "private-host", "platform": "windows"})
                out = {"inventory_sha256": replay.sha(inventory), "rules_sha256": replay.sha(RULES_XML.encode()),
                       "definitions": [["oval:demo:def:1", "1", "1", "unknown"]],
                       "coverage": {"incomplete": 1, "available": 0, "missing": 0}, "registry_views": []}
                (cwd / "native.json").write_text(json.dumps(out), encoding="utf-8")

            with mock.patch.object(replay.subprocess, "run", side_effect=native):
                result = replay.snapshot_outcomes(path, path, RULES_XML.encode(), expected)
            self.assertFalse(result["same_state_proven"])
            self.assertFalse(result["equal_outcomes"])
            self.assertEqual(result["definitions"]["different"], 1)
            self.assertEqual(result["definitions"]["changes"], [{"from": "false", "to": "unknown", "count": 1}])
            self.assertNotIn("private-host", json.dumps(result))

    def test_refuses_malformed_ambiguous_and_non_windows_inventory(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "sample.json"
            for content in ('{}', '{"report":[]}', '{"report":{"platform":"linux"}}',
                            '{"report":{"platform":"linux","platform":"windows"}}'):
                path.write_text(content, encoding="utf-8")
                with self.subTest(), self.assertRaises(ValueError):
                    replay.saved_inventory(path)

    def test_same_facts_success_cannot_hide_independent_difference(self):
        with TemporaryDirectory() as folder:
            output = Path(folder) / "summary.json"
            command = ["replay", "--facts", "facts", "--definitions", "rules", "--results", "export",
                       "--native-test", "test", "--snapshot", "agent", "--output", str(output)]
            proof = {"definitions": 1, "tests": 1,
                     "exact": {"definitions": True, "tests": True},
                     "independent_snapshot": {"equal_outcomes": False, "definitions": {"different": 1}}}
            with mock.patch.object(replay, "replay", return_value=proof), mock.patch("sys.argv", command):
                self.assertEqual(replay.main(), 1)
                self.assertEqual(json.loads(output.read_bytes()), proof)
                with self.assertRaises(SystemExit):
                    replay.main()

    def test_counts_an_unmatched_instance_in_both_directions(self):
        one = {("oval:demo:tst:7", "2", "1"): "true"}
        two = {("oval:demo:tst:7", "2", "2"): "true"}
        self.assertEqual(replay.summarize(one, two),
                         {"matched": 0, "different": 0, "missing": 1, "extra": 1, "changes": []})
